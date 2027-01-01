/**
 * The service and both vendor clients against a fake vendor API: integration
 * tests with the network mocked at the `HttpClient`.
 */
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { Hex } from "effect/encoding";
import { HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http";
import { describe, expect } from "vite-plus/test";
import * as Cipher from "../Cipher.ts";
import { IdentifierStore, makeIdentifier, memoryIdentifierStore } from "../Identifier.ts";
import { CurrentSession } from "../SessionContext.ts";
import { FUZZ_TIMEOUT_MS, failingSeeds } from "../testing/Fuzz.ts";
import { memoryUserServiceStore } from "../testing/MemoryStores.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { atTestEpoch, TEST_EPOCH } from "../testing/TestEpoch.ts";
import type * as Types from "../Types.ts";
import { UserServiceStore } from "../User.ts";
import * as IdentityVerification from "./index.ts";

const { IdentityVerificationService, isVerified, attemptOf, verifiedIdentityOf } =
  IdentityVerification;

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const secret = (value: string) => Redacted.make(value);

// --- A vendor API: `routes` answers, `calls` records ------------------------

interface Call {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string;
}

const makeVendor = () => {
  const calls: Array<Call> = [];
  const answers = MutableHashMap.empty<string, { status: number; body: Types.Json }>();
  return {
    calls,
    answer: (route: string, body: Types.Json, status = 200) => {
      MutableHashMap.set(answers, route, { status, body });
    },
    layer: Layer.succeed(
      HttpClient.HttpClient,
      HttpClient.make(
        Effect.fnUntraced(function* (request) {
          const web = yield* Effect.orDie(HttpClientRequest.toWeb(request));
          const url = new URL(web.url);
          const body = yield* Effect.promise(() => web.text());
          calls.push({ method: web.method, url: web.url, headers: web.headers, body });
          const found = MutableHashMap.get(answers, `${web.method} ${url.pathname}`);

          return HttpClientResponse.fromWeb(
            request,
            Option.match(found, {
              onNone: () => Response.json({}, { status: 404 }),
              onSome: (answer) => Response.json(answer.body, { status: answer.status }),
            }),
          );
        }),
      ),
    ),
  };
};
type Vendor = ReturnType<typeof makeVendor>;

/** The value, or a defect that fails the test. */
const some = <A>(option: Option.Option<A>) => Effect.orDie(Effect.fromOption(option));

const lastCall = (vendor: Vendor) => some(Array.last(vendor.calls));

// --- Users -------------------------------------------------------------------

const ada = { id: "ada", attributes: {} };

const stores = Layer.merge(
  Layer.sync(UserServiceStore, () => memoryUserServiceStore()),
  Layer.sync(IdentifierStore, () => memoryIdentifierStore()),
);

const seed = Effect.fn("seed")(function* (id = ada.id, verified = true) {
  const now = yield* DateTime.now;
  yield* (yield* UserServiceStore).update({ id, attributes: {}, createdAt: now, updatedAt: now });
  yield* (yield* IdentifierStore).create(
    makeIdentifier({ userId: id, type: "email", value: `${id}@example.com`, verified, now }),
  );
});

const stored = Effect.fn("stored")(function* (id = ada.id) {
  return yield* some(yield* (yield* UserServiceStore).get(id));
});

const reasonOf = <A>(exit: Exit.Exit<A, unknown>) =>
  Option.match(Exit.findErrorOption(exit), {
    onNone: () => "none",
    onSome: (error) => {
      if (error instanceof IdentityVerification.IdentityVerificationError) return error.reason;
      return Predicate.hasProperty(error, "_tag") ? String(error._tag) : "untagged";
    },
  });

const run = <A, E>(
  provider: IdentityVerification.IdentityVerificationProvider,
  vendor: Vendor,
  effect: Effect.Effect<
    A,
    E,
    IdentityVerification.IdentityVerificationService | UserServiceStore | IdentifierStore
  >,
) =>
  Effect.andThen(atTestEpoch, effect).pipe(
    Effect.provide(
      IdentityVerificationService.layer(provider).pipe(
        Layer.provideMerge(stores),
        Layer.provide(vendor.layer),
      ),
    ),
  );

// --- Webhooks ------------------------------------------------------------------

const signature = (key: string, body: string, at: number) =>
  Cipher.hmac("sha256", key, `${at}.${body}`).pipe(
    Effect.map((mac) => `t=${at},v1=${Hex.encode(mac)}`),
    Effect.provide(testCryptoLayer),
  );

const EPOCH_SECONDS = TEST_EPOCH / 1000;
const STRIPE_SECRET = "whsec_test_secret";
const PERSONA_SECRET = "wbhsec_test";

const stripeEvent = Effect.fn("stripeEvent")(function* (
  id: string,
  type = "identity.verification_session.verified",
) {
  const body = encodeJson({ id: "evt_1", type, data: { object: { id } } });
  return {
    headers: { "stripe-signature": yield* signature(STRIPE_SECRET, body, EPOCH_SECONDS) },
    body,
  };
});

const personaEvent = Effect.fn("personaEvent")(function* (id: string, type = "inquiry") {
  const body = encodeJson({
    data: { type: "event", id: "evt_1", attributes: { payload: { data: { type, id } } } },
  });
  return {
    headers: { "Persona-Signature": yield* signature(PERSONA_SECRET, body, EPOCH_SECONDS) },
    body,
  };
});

// --- Vendor answers --------------------------------------------------------------

const SESSIONS = "/v1/identity/verification_sessions";

const session = (overrides: Types.JsonObject = {}): Types.JsonObject => ({
  id: "vs_1",
  object: "identity.verification_session",
  status: "requires_input",
  client_reference_id: "ada",
  client_secret: "vs_1_secret",
  url: "https://verify.stripe.com/start/1",
  last_error: null,
  redaction: null,
  ...overrides,
});

const INQUIRIES = "/api/v1/inquiries";

const inquiry = (status: string, attributes: Types.JsonObject = {}): Types.JsonObject => ({
  data: {
    type: "inquiry",
    id: "inq_1",
    attributes: { status, "reference-id": "ada", ...attributes },
  },
  meta: { "one-time-link": "https://inquiry.withpersona.com/verify?code=1" },
});

const stripe = IdentityVerification.stripeIdentity({
  apiKey: secret("rk_test"),
  webhookSecret: secret(STRIPE_SECRET),
  birthDate: true,
});

const personaProvider = (completedAs?: "approved") =>
  IdentityVerification.persona({
    apiKey: secret("persona_test"),
    webhookSecret: secret(PERSONA_SECRET),
    templateId: "itmpl_1",
    ...(completedAs !== undefined && { completedAs }),
  });

/** A vendor whose session `vs_1` was started for Ada. */
const startedStripe = Effect.fn("startedStripe")(function* (vendor: Vendor) {
  vendor.answer(`POST ${SESSIONS}`, session());
  yield* seed();
  return yield* (yield* IdentityVerificationService).start({ userId: "ada" });
});

describe("start", () => {
  it.effect("opens a Stripe session for the user and records the attempt, no personal data", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        vendor.answer(`POST ${SESSIONS}`, session());
        yield* seed();
        const handoff = yield* (yield* IdentityVerificationService).start({
          userId: "ada",
          returnUrl: "https://app.example/verified",
        });
        expect(Redacted.value(handoff.url)).toBe("https://verify.stripe.com/start/1");
        expect(Option.map(handoff.clientSecret, Redacted.value)).toEqual(
          Option.some("vs_1_secret"),
        );
        const { body, headers } = yield* lastCall(vendor);
        expect([...new URLSearchParams(body)]).toEqual([
          ["type", "document"],
          ["options[document][require_matching_selfie]", "true"],
          ["client_reference_id", "ada"],
          ["return_url", "https://app.example/verified"],
        ]);
        expect(headers.get("authorization")).toBe("Bearer rk_test");
        expect(headers.get("stripe-version")).toBe("2026-12-16.endive");
        expect((yield* stored()).attributes).toEqual({
          identityVerification: {
            provider: "stripe-identity",
            id: "vs_1",
            status: "pending",
            startedAt: TEST_EPOCH,
          },
        });
      }),
    );
  });

  it.effect("carries on with the session left unfinished, after a failed check too", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        vendor.answer(
          `GET ${SESSIONS}/vs_1`,
          session({
            url: "https://verify.stripe.com/start/2",
            last_error: { code: "document_expired", reason: "The document is expired." },
          }),
        );
        const handoff = yield* (yield* IdentityVerificationService).start({ userId: "ada" });
        expect(Redacted.value(handoff.url)).toBe("https://verify.stripe.com/start/2");
        expect(vendor.calls.filter((call) => call.method === "POST")).toHaveLength(1);
        expect(attemptOf(yield* stored())).toMatchObject(
          Option.some({ status: "failed", reason: "document_expired" }),
        );
      }),
    );
  });

  it.effect.each([
    ["processing", "in-progress"],
    ["verified", "already-verified"],
  ] as const)("opens no second session while the first is %s", ([status, reason]) => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        vendor.answer(`GET ${SESSIONS}/vs_1`, session({ status, url: null }));
        const service = yield* IdentityVerificationService;
        expect(reasonOf(yield* Effect.exit(service.start({ userId: "ada" })))).toBe(reason);
        vendor.answer(`POST ${SESSIONS}`, session({ id: "vs_2" }));
        expect((yield* service.start({ userId: "ada", restart: true })).id).toBe("vs_2");
      }),
    );
  });

  it.effect("refuses an account with no verified address, and an impersonator", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        const service = yield* IdentityVerificationService;
        yield* seed("squatter", false);
        expect(reasonOf(yield* Effect.exit(service.start({ userId: "squatter" })))).toBe(
          "UnverifiedAccountError",
        );
        yield* seed();
        const now = yield* DateTime.now;
        const impersonated = service.start({ userId: "ada" }).pipe(
          Effect.provideService(CurrentSession, {
            id: "digest",
            userId: "ada",
            expiresAt: now,
            createdAt: now,
            lastActivityAt: now,
            attributes: { impersonatedBy: "admin" },
          }),
        );
        expect(reasonOf(yield* Effect.exit(impersonated))).toBe("ImpersonationForbiddenError");
        expect(vendor.calls).toEqual([]);
      }),
    );
  });
});

describe("handleWebhook", () => {
  it.effect("records an approval once, and the guard then lets the user through", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        const service = yield* IdentityVerificationService;
        vendor.answer(`GET ${SESSIONS}/vs_1`, session({ status: "verified", url: null }));
        const event = yield* stripeEvent("vs_1");
        const first = yield* some(yield* service.handleWebhook(event));
        expect(first).toMatchObject({ id: "vs_1", status: "approved", changed: true });
        expect((yield* some(yield* service.handleWebhook(event))).changed).toBe(false);

        const user = yield* stored();
        expect(verifiedIdentityOf(user)).toEqual(
          Option.some({ provider: "stripe-identity", id: "vs_1", verifiedAt: TEST_EPOCH }),
        );
        yield* IdentityVerification.requireVerified(user, { maxAge: "1 day" });
        yield* TestClock.adjust("2 days");
        const stale = yield* Effect.exit(
          IdentityVerification.requireVerified(user, { maxAge: "1 day" }),
        );
        expect(reasonOf(stale)).toBe("not-verified");
      }),
    );
  });

  it.effect("believes the vendor's API, not the event", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        vendor.answer(`GET ${SESSIONS}/vs_1`, session({ status: "processing" }));
        const service = yield* IdentityVerificationService;
        yield* service.handleWebhook(yield* stripeEvent("vs_1"));
        expect(isVerified(yield* stored(), TEST_EPOCH)).toBe(false);
      }),
    );
  });

  it.effect("ignores a verification that names a user but was not started for them", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        vendor.answer(`GET ${SESSIONS}/vs_9`, session({ id: "vs_9", status: "verified" }));
        const service = yield* IdentityVerificationService;
        expect(yield* service.handleWebhook(yield* stripeEvent("vs_9"))).toEqual(Option.none());
        expect(isVerified(yield* stored(), TEST_EPOCH)).toBe(false);
      }),
    );
  });

  it.effect("asks the vendor nothing about an event of another kind", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        const service = yield* IdentityVerificationService;
        const event = yield* stripeEvent("pi_1", "payment_intent.succeeded");
        expect(yield* service.handleWebhook(event)).toEqual(Option.none());
        expect(vendor.calls).toEqual([]);
      }),
    );
  });

  it.effect("fails with AuthError, for the vendor to redeliver, when the API is down", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        vendor.answer(`GET ${SESSIONS}/vs_1`, {}, 503);
        const service = yield* IdentityVerificationService;
        const exit = yield* Effect.exit(service.handleWebhook(yield* stripeEvent("vs_1")));
        expect(reasonOf(exit)).toBe("AuthError");
      }),
    );
  });

  it.effect("keeps an approval through a restart and a redaction", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        const service = yield* IdentityVerificationService;
        vendor.answer(`GET ${SESSIONS}/vs_1`, session({ status: "verified" }));
        yield* service.refresh("ada");
        vendor.answer(`POST ${SESSIONS}`, session({ id: "vs_2" }));
        yield* service.start({ userId: "ada", restart: true });
        vendor.answer(
          `GET ${SESSIONS}/vs_2`,
          session({ id: "vs_2", last_error: { code: "selfie_face_mismatch" } }),
        );
        yield* service.refresh("ada");
        expect(isVerified(yield* stored(), TEST_EPOCH)).toBe(true);

        vendor.answer(
          `POST ${SESSIONS}/vs_1/redact`,
          session({ redaction: { status: "processing" } }),
        );
        yield* service.redact("ada");
        expect(vendor.calls.slice(-2).map((call) => new URL(call.url).pathname)).toEqual([
          `${SESSIONS}/vs_2/redact`,
          `${SESSIONS}/vs_1/redact`,
        ]);
        vendor.answer(
          `GET ${SESSIONS}/vs_1`,
          session({ status: "canceled", redaction: { status: "redacted" } }),
        );
        yield* service.handleWebhook(
          yield* stripeEvent("vs_1", "identity.verification_session.redacted"),
        );
        expect(isVerified(yield* stored(), TEST_EPOCH)).toBe(true);
      }),
    );
  });
});

describe("persona", () => {
  const started = Effect.fn("started")(function* (vendor: Vendor) {
    vendor.answer(`POST ${INQUIRIES}`, inquiry("created"), 201);
    yield* seed();
    const service = yield* IdentityVerificationService;
    return yield* service.start({ userId: "ada", returnUrl: "https://app.example/verified" });
  });

  it.effect("opens an inquiry with a one-time link, and links again while it is pending", () => {
    const vendor = makeVendor();
    return run(
      personaProvider(),
      vendor,
      Effect.gen(function* () {
        const handoff = yield* started(vendor);
        expect(Redacted.value(handoff.url)).toBe("https://inquiry.withpersona.com/verify?code=1");
        const { body, headers } = yield* lastCall(vendor);
        expect(body).toBe(
          encodeJson({
            data: {
              attributes: {
                "inquiry-template-id": "itmpl_1",
                "reference-id": "ada",
                "redirect-uri": "https://app.example/verified",
              },
            },
            meta: { "auto-create-one-time-link": true },
          }),
        );
        expect(headers.get("persona-version")).toBe("2026-09-29");
        vendor.answer(`GET ${INQUIRIES}/inq_1`, inquiry("pending"));
        vendor.answer(`POST ${INQUIRIES}/inq_1/generate-one-time-link`, inquiry("pending"));
        yield* (yield* IdentityVerificationService).start({ userId: "ada" });
        expect(new URL((yield* lastCall(vendor)).url).pathname).toBe(
          `${INQUIRIES}/inq_1/generate-one-time-link`,
        );
      }),
    );
  });

  it.effect("takes completed for undecided, and an approval back when it is declined", () => {
    const vendor = makeVendor();
    return run(
      personaProvider(),
      vendor,
      Effect.gen(function* () {
        yield* started(vendor);
        const service = yield* IdentityVerificationService;
        const event = yield* personaEvent("inq_1");
        const statusAfter = Effect.fnUntraced(function* (status: string) {
          vendor.answer(`GET ${INQUIRIES}/inq_1`, inquiry(status));
          const update = yield* some(yield* service.handleWebhook(event));

          return [update.status, isVerified(update.user, TEST_EPOCH)];
        });
        expect(yield* statusAfter("completed")).toEqual(["processing", false]);
        expect(yield* statusAfter("a-status-of-the-future")).toEqual(["processing", false]);
        expect(yield* statusAfter("approved")).toEqual(["approved", true]);
        expect(yield* statusAfter("declined")).toEqual(["declined", false]);
        expect(reasonOf(yield* Effect.exit(service.start({ userId: "ada" })))).toBe("declined");
      }),
    );
  });

  it.effect("takes completed for approved only where the configuration says so", () => {
    const vendor = makeVendor();
    return run(
      personaProvider("approved"),
      vendor,
      Effect.gen(function* () {
        yield* started(vendor);
        vendor.answer(`GET ${INQUIRIES}/inq_1`, inquiry("completed"));
        yield* (yield* IdentityVerificationService).refresh("ada");
        expect(isVerified(yield* stored(), TEST_EPOCH)).toBe(true);
      }),
    );
  });

  it.effect("reads the person, and erases the inquiry", () => {
    const vendor = makeVendor();
    return run(
      personaProvider(),
      vendor,
      Effect.gen(function* () {
        yield* started(vendor);
        const service = yield* IdentityVerificationService;
        expect(reasonOf(yield* Effect.exit(service.person("ada")))).toBe("not-verified");
        vendor.answer(
          `GET ${INQUIRIES}/inq_1`,
          inquiry("approved", {
            fields: {
              "name-first": { type: "string", value: "Ada" },
              "name-last": { type: "string", value: null },
              birthdate: { type: "date", value: "1815-12-10" },
            },
          }),
        );
        yield* service.refresh("ada");
        expect(yield* service.person("ada")).toMatchObject({
          firstName: Option.some("Ada"),
          lastName: Option.none(),
          birthDate: Option.some("1815-12-10"),
        });
        yield* service.redact("ada");
        expect((yield* lastCall(vendor)).method).toBe("DELETE");
        const event = yield* personaEvent("rep_1", "report");
        expect(yield* service.handleWebhook(event)).toEqual(Option.none());
      }),
    );
  });
});

describe("stripeIdentity person", () => {
  it.effect("asks for the outputs and the date of birth, and pads the date", () => {
    const vendor = makeVendor();
    return run(
      stripe,
      vendor,
      Effect.gen(function* () {
        yield* startedStripe(vendor);
        const service = yield* IdentityVerificationService;
        vendor.answer(
          `GET ${SESSIONS}/vs_1`,
          session({
            status: "verified",
            verified_outputs: {
              first_name: "Ada",
              last_name: "Lovelace",
              dob: { day: 1, month: 2, year: 1990 },
            },
          }),
        );
        yield* service.refresh("ada");
        expect(yield* service.person("ada")).toMatchObject({
          firstName: Option.some("Ada"),
          birthDate: Option.some("1990-02-01"),
        });
        expect(new URL((yield* lastCall(vendor)).url).searchParams.getAll("expand[]")).toEqual([
          "verified_outputs",
          "verified_outputs.dob",
        ]);
      }),
    );
  });
});

describe("verifyWebhookSignature", () => {
  // Made by stripe-node 23.4.0's `webhooks.generateTestHeaderString`.
  const body =
    '{"id":"evt_1","type":"identity.verification_session.verified","data":{"object":{"id":"vs_1"}}}';
  const good = "t=1767225600,v1=93e555e5cd1d85ef19419eaf7f93452007f436de25270b91a849a8086c080f32";

  const verify = (
    header: string,
    options: Partial<IdentityVerification.WebhookSignatureOptions> = {},
    text = body,
  ) =>
    IdentityVerification.verifyWebhookSignature(
      { headers: new Headers({ "Stripe-Signature": header }), body: text },
      { header: "stripe-signature", secret: secret(STRIPE_SECRET), ...options },
    ).pipe(Effect.exit, Effect.map(reasonOf), Effect.provide(testCryptoLayer));

  it.effect("accepts Stripe's own signature, and either secret during a rotation", () =>
    Effect.gen(function* () {
      expect(yield* verify(good)).toBe("none");
      const old = `v1=${"0".repeat(64)}`;
      expect(yield* verify(`t=1767225600,${old},${good.slice(13)},v0=abc`)).toBe("none");
      expect(yield* verify(`t=1767225601,${old} ${good}`)).toBe("none");
      expect(yield* verify(good, { secret: [secret("new"), secret(STRIPE_SECRET)] })).toBe("none");
    }),
  );

  it.effect("refuses anything else", () =>
    Effect.gen(function* () {
      const refused = "webhook-signature";
      expect(yield* verify("")).toBe(refused);
      expect(yield* verify(good, {}, `${body} `)).toBe(refused);
      expect(yield* verify(good, { secret: secret("whsec_other") })).toBe(refused);
      expect(yield* verify(good, { secret: [] })).toBe(refused);
      expect(yield* verify(good.replace("v1=", "v0="))).toBe(refused);
      expect(yield* verify(good.replace("t=1767225600", "t=1767225601"))).toBe(refused);
    }),
  );

  it.effect("refuses a stale signature, and one from the future, under a tolerance", () =>
    Effect.gen(function* () {
      const tolerance = "5 minutes";
      yield* TestClock.setTime(1767225600_000 + 300_000);
      expect(yield* verify(good, { tolerance })).toBe("none");
      yield* TestClock.adjust(1);
      expect(yield* verify(good, { tolerance })).toBe("webhook-signature");
      yield* TestClock.setTime(1767225600_000 - 300_001);
      expect(yield* verify(good, { tolerance })).toBe("webhook-signature");
    }),
  );

  it.effect(
    "a mutated body never verifies",
    () =>
      Effect.gen(function* () {
        expect(
          yield* failingSeeds([body], (mutant) =>
            Effect.map(
              verify(good, {}, mutant),
              (outcome) => outcome === (mutant === body ? "none" : "webhook-signature"),
            ),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});
