import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Schema from "effect/Schema";
import type * as Types from "../../Types.ts";
import { sha256Hex } from "../../testing/Sha256.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { MAX_IDENTIFIER_LENGTH, MAX_NAME_LENGTH } from "../HttpApiSchema.ts";
import type { AuthLifecycleConfig } from "../../AuthLifecycle.ts";
import { Hooks, makePlugin } from "../../Hooks.ts";
import { CaptchaError, PwnedPasswordError, EmailVerificationError } from "../../Errors.ts";
import {
  SessionDocumentBody,
  flatten,
  type Handler,
  authRequest,
  PW,
  makeFixture,
  handlerFor,
  parseJson,
  authBody,
  firstValue,
  signUp,
  signIn,
  PW2,
  asCookie,
  getRequest,
  CURRENT_SESSION,
  jsonApiRequest,
  sessionBody,
  UserIdBody,
  JsonFields,
  observe,
} from "../../testing/HttpFixture.ts";

/** A JSON:API data document's primary resource, flattened as {@link flatten} does. */
const resourceBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => {
  const document = Schema.decodeUnknownSync(SessionDocumentBody)(await response.json());
  return Schema.decodeSync(schema)(flatten(document.data));
};

/** A sign-up body, its user read field by field. */
const SignUpBody = Schema.Struct({
  user: Schema.Record(Schema.String, Schema.Json),
  needsEmailVerification: Schema.Json,
});

// As long as VICTIM, so bodies match in length.
const signUpAs = (handler: Handler, email: string) =>
  handler(
    authRequest("sign-up", {
      email,
      password: PW,
      name: "Probe",
      attributes: { plan: "free" },
    }),
  );

/**
 * Everything a caller can compare across two sign-up responses: the status,
 * every header (and `Set-Cookie` on its own) and the body, byte for byte.
 * Under `antiEnumeration` no session is issued, so both are a `202` that
 * names no user.
 */
const observeWithCookies = async (res: Response) => ({
  status: res.status,
  headers: [...res.headers.entries()],
  setCookie: res.headers.getSetCookie(),
  body: await res.text(),
});

// --- tests --------------------------------------------------------------------
describe("anti-enumeration sign-up over HTTP", () => {
  const VICTIM = "victim@example.com";
  const FRESH = "fresh1@example.com";

  // How sign-up finds VICTIM held by another user. The fixture's store holds
  // the owner back until the sign-up for VICTIM reaches `createUser`, after
  // its pre-check found the address free.
  type Arrange = NonNullable<Parameters<typeof makeFixture>[0]>["emailPasswordStore"];
  const takenAt: ReadonlyArray<{
    readonly name: string;
    readonly preCheck: boolean;
    readonly store?: Arrange;
  }> = [
    { name: "the pre-check", preCheck: true },
    {
      name: "the claim, lost to a concurrent sign-up",
      preCheck: false,
      store: (base, state) => ({
        ...base,
        createUser: (input) =>
          Effect.suspend(() => {
            if (input.identifier?.value === VICTIM) {
              state.claimEmail(state.createUser({}).id, VICTIM);
            }
            return base.createUser(input);
          }),
      }),
    },
    {
      name: "a store reporting created: false",
      preCheck: false,
      store: (base, state) => ({
        ...base,
        createUser: (input) =>
          input.identifier?.value === VICTIM
            ? Effect.sync(() => {
                const owner = state.createUser({});
                state.claimEmail(owner.id, VICTIM);
                return { user: owner, created: false };
              })
            : base.createUser(input),
      }),
    },
  ];
  // With verification on, the address's holder gets the existing-account
  // notice when one is configured, and nothing otherwise.
  const lifecycles = [
    { verification: false, notice: false },
    { verification: true, notice: true },
    { verification: true, notice: false },
  ];
  const cases = takenAt.flatMap((taken) =>
    lifecycles.map((lifecycle) => Object.assign({}, taken, lifecycle)),
  );

  it.each(cases)(
    "an address found taken by $name answers as a fresh one does (requireEmailVerification: $verification, notice: $notice)",
    async ({ preCheck, store, verification, notice }) => {
      const notices: string[] = [];
      const lifecycle: AuthLifecycleConfig = {
        ...(verification && { requireEmailVerification: true }),
        ...(notice && {
          sendExistingAccountNotice: (email: string) => Effect.sync(() => void notices.push(email)),
        }),
      };
      const fixture = makeFixture({
        emailPassword: { antiEnumeration: true },
        lifecycle,
        ...(store !== undefined && { emailPasswordStore: store }),
      });
      const handler = handlerFor(fixture);

      let fresh: Awaited<ReturnType<typeof observeWithCookies>>;
      if (preCheck) {
        // The first sign-up for VICTIM is the fresh one; the second finds it taken.
        fresh = await observeWithCookies(await signUpAs(handler, VICTIM));
      } else {
        fresh = await observeWithCookies(await signUpAs(handler, FRESH));
      }
      const taken = await observeWithCookies(await signUpAs(handler, VICTIM));

      expect(taken).toEqual(fresh);
      expect(fresh.status).toBe(202);
      expect(fresh.setCookie).toEqual([]);
      // No primary data: neither answer names a user, real or stand-in.
      expect(parseJson(fresh.body)).toEqual({
        meta: { needsEmailVerification: verification },
      });

      // Only the fresh sign-up gets a verification record and link, and it
      // names a real user; the stand-in gets neither, so VICTIM's holder is
      // never sent a link that can't verify.
      const records = fixture.verificationRecords();
      expect(records.map((record) => record.email)).toEqual(
        verification ? [preCheck ? VICTIM : FRESH] : [],
      );
      expect(records.every((record) => fixture.userExists(record.userId))).toBe(true);
      expect(fixture.sentVerificationTokens.map((token) => sha256Hex(token))).toEqual(
        records.map((record) => record.token),
      );
      expect(notices).toEqual(verification && notice ? [VICTIM] : []);
    },
  );
});

describe("sign-up for an address held unverified over HTTP", () => {
  const HELD = "held@example.com";
  const holder: Types.User = {
    id: "user-holder",
    name: "Holder Name",
    image: "https://example.com/holder.png",
    createdAt: DateTime.makeUnsafe("2020-01-01T00:00:00Z"),
    updatedAt: DateTime.makeUnsafe("2021-01-01T00:00:00Z"),
    attributes: { plan: "enterprise", secret: "holder-only" },
  };

  const lifecycles: ReadonlyArray<AuthLifecycleConfig> = [{}, { requireEmailVerification: true }];

  it.each(
    lifecycles.map((lifecycle) => ({
      lifecycle,
      verification: lifecycle.requireEmailVerification === true,
    })),
  )(
    "answers with only what the caller submitted (requireEmailVerification: $verification)",
    async ({ lifecycle, verification }) => {
      const fixture = makeFixture({ lifecycle });
      fixture.seedUnverifiedEmailUser(holder, HELD);
      const handler = handlerFor(fixture);

      const res = await handler(
        authRequest("sign-up", {
          email: " Held@Example.com ",
          password: PW,
          name: "Probe",
          attributes: { plan: "free" },
        }),
      );
      // No session, so a `202` that names no user.
      expect(res.status).toBe(202);
      expect(res.headers.getSetCookie()).toEqual([]);
      const text = await res.text();

      // Nothing the holder's record stores reaches the caller.
      Array.forEach(
        [
          holder.id,
          holder.name,
          holder.image,
          "enterprise",
          "holder-only",
          String(DateTime.toEpochMillis(holder.createdAt)),
          String(DateTime.toEpochMillis(holder.updatedAt)),
        ],
        (value) => {
          expect(text).not.toContain(value);
        },
      );

      expect(parseJson(text)).toEqual({ meta: { needsEmailVerification: true } });

      // The verification is re-issued to the holder when sign-up sends one:
      // its token verifies the holder's address.
      expect(fixture.sentVerificationTokens).toHaveLength(verification ? 1 : 0);
      // At most one token, checked above: verifying each verifies the one sent.
      await Array.reduce(
        fixture.sentVerificationTokens,
        Promise.resolve(),
        async (previous, token) => {
          await previous;
          const verify = await handler(authRequest("verify-email", { token }));
          expect(verify.status).toBe(201);
          const verified = await authBody(verify, SignUpBody);
          expect(verified.user["id"]).toBe(holder.id);
          expect(verified.user["emailVerified"]).toBe(true);
        },
      );
    },
  );

  it.effect("answers an address held verified with 409", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ lifecycle: { requireEmailVerification: true } });
      fixture.seedUnverifiedEmailUser(holder, HELD);
      const handler = handlerFor(fixture);
      // The holder verifies the address through the token a sign-up re-issued.
      yield* Effect.promise(() => handler(authRequest("sign-up", { email: HELD, password: PW })));
      const verify = yield* Effect.promise(() =>
        handler(authRequest("verify-email", { token: firstValue(fixture.sentVerificationTokens) })),
      );
      expect(verify.status).toBe(201);

      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: HELD, password: PW })),
      );
      expect(res.status).toBe(409);
      expect(yield* Effect.promise(() => res.text())).not.toContain(holder.id);
    }),
  );
});

describe("change-password and update-user", () => {
  it.effect("changes the password and honors revokeOtherSessions", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: PW, newPassword: PW2, revokeOtherSessions: true },
            asCookie(sid1),
          ),
        ),
      );
      expect(res.status).toBe(204);

      // The other session was revoked; the current one survives.
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);

      // The old password no longer works; the new one does.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW2 })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("revokes other sessions by default", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest("change-password", { currentPassword: PW, newPassword: PW2 }, asCookie(sid1)),
        ),
      );
      expect(res.status).toBe(204);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid1))))).status,
      ).toBe(200);
    }),
  );

  it.effect("keeps other sessions when revokeOtherSessions is false", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: PW, newPassword: PW2, revokeOtherSessions: false },
            asCookie(sid1),
          ),
        ),
      );
      expect(res.status).toBe(204);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(200);
    }),
  );

  it.effect("answers 400 when a beforeChangePassword plugin refuses the new password", () =>
    Effect.gen(function* () {
      const hooks = makePlugin({
        beforeChangePassword: () =>
          Effect.fail(
            new PwnedPasswordError({ message: "This password has appeared in a breach" }),
          ),
      }).pipe(Layer.provide(Hooks.Default));
      const handler = handlerFor(makeFixture({ hooks }));
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest("change-password", { currentPassword: PW, newPassword: PW2 }, asCookie(sid)),
        ),
      );
      expect(res.status).toBe(400);
      expect(yield* Effect.promise(() => res.text())).toContain("PWNED_PASSWORD");
      // Password unchanged.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("lets an account without a password set one on a fresh session", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      const sid1 = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const sid2 = yield* Effect.promise(() => signIn(handler, "a@b.com"));
      fixture.clearPasswords();

      const res = yield* Effect.promise(() =>
        handler(authRequest("change-password", { newPassword: PW2 }, asCookie(sid1))),
      );
      expect(res.status).toBe(204);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid2))))).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW2 })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("answers 403 when the current password is omitted for an account that has one", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(authRequest("change-password", { newPassword: PW2 }, asCookie(sid))),
      );
      expect(res.status).toBe(403);
      expect(yield* Effect.promise(() => res.text())).toContain("REAUTHENTICATION_REQUIRED");
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("rejects a wrong current password with 400", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: "not-the-password", newPassword: PW2 },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(400);
      // Password unchanged.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect("updates the user's profile via PATCH /users/me", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/users/me",
            { data: { type: "users", id: "me", attributes: { name: "Ada Lovelace" } } },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(200);
      const body = yield* Effect.promise(() =>
        resourceBody(
          res,
          Schema.Struct({ name: Schema.optional(Schema.String), email: Schema.String }),
        ),
      );
      expect(body.name).toBe("Ada Lovelace");
      expect(body.email).toBe("a@b.com");

      // The update is visible on subsequent session reads.
      const session = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const read = yield* Effect.promise(() =>
        sessionBody(
          session,
          Schema.Struct({ user: Schema.Struct({ name: Schema.optional(Schema.String) }) }),
        ),
      );
      expect(read.user.name).toBe("Ada Lovelace");
    }),
  );

  it.effect(
    `refuses a name over ${MAX_NAME_LENGTH} characters with 400 and keeps the profile`,
    () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const patch = (name: string) =>
          handler(
            jsonApiRequest(
              "/users/me",
              { data: { type: "users", id: "me", attributes: { name } } },
              asCookie(sid),
            ),
          );

        expect((yield* Effect.promise(() => patch("n".repeat(MAX_NAME_LENGTH)))).status).toBe(200);
        expect((yield* Effect.promise(() => patch("x".repeat(MAX_NAME_LENGTH + 1)))).status).toBe(
          400,
        );
        const session = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, asCookie(sid))),
        );
        const read = yield* Effect.promise(() =>
          sessionBody(
            session,
            Schema.Struct({ user: Schema.Struct({ name: Schema.optional(Schema.String) }) }),
          ),
        );
        expect(read.user.name).toBe("n".repeat(MAX_NAME_LENGTH));
      }),
  );

  it.effect(`refuses a sign-up whose email is over ${MAX_IDENTIFIER_LENGTH} characters`, () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const email = `${"a".repeat(MAX_IDENTIFIER_LENGTH)}@b.com`;
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email, password: PW })),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("requires authentication for PATCH /users/me", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest("/users/me", {
            data: { type: "users", id: "me", attributes: { name: "x" } },
          }),
        ),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("answers 404 for another user's profile", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const otherUp = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "o@b.com", password: PW })),
      );
      const otherId = (yield* Effect.promise(() => authBody(otherUp, UserIdBody))).user.id;

      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            `/users/${otherId}`,
            { data: { type: "users", id: otherId, attributes: { name: "x" } } },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(404);
    }),
  );

  it.effect("refuses a write to the attributes bag", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const res = yield* Effect.promise(() =>
        handler(
          jsonApiRequest(
            "/users/me",
            { data: { type: "users", id: "me", attributes: { attributes: { role: "admin" } } } },
            asCookie(sid),
          ),
        ),
      );
      expect(res.status).toBe(400);
      const session = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const read = yield* Effect.promise(() =>
        sessionBody(session, Schema.Struct({ user: Schema.Struct({ attributes: JsonFields }) })),
      );
      expect(read.user.attributes["role"]).toBeUndefined();
    }),
  );
});

describe("email verification roundtrip", () => {
  it.effect("sends a verification email and verifies the token", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const send = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      expect(send.status).toBe(202);
      expect(yield* Effect.promise(() => send.text())).toBe("");
      expect(fixture.sentVerificationTokens).toHaveLength(1);

      const token = firstValue(fixture.sentVerificationTokens);
      const verify = yield* Effect.promise(() => handler(authRequest("verify-email", { token })));
      expect(verify.status).toBe(201);
      const body = yield* Effect.promise(() =>
        authBody(verify, Schema.Struct({ user: Schema.Struct({ emailVerified: Schema.Boolean }) })),
      );
      expect(body.user.emailVerified).toBe(true);
      // Auto sign-in after verification sets a session cookie.
      expect(verify.headers.get("set-cookie")).toContain("conduit_session=");

      // Tokens are single use.
      const replay = yield* Effect.promise(() => handler(authRequest("verify-email", { token })));
      expect(replay.status).toBe(400);
    }),
  );

  // The default 60 s resend cooldown holds the second send back, and the
  // answer stays the one an unknown address gets, so it names no account.
  it.effect("holds a resend back inside the cooldown with the same answer", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const first = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      const second = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      const unknown = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "no@one.com" })),
      );
      expect([first.status, second.status, unknown.status]).toEqual([202, 202, 202]);
      expect(yield* Effect.promise(() => second.text())).toBe(
        yield* Effect.promise(() => unknown.text()),
      );
      expect(fixture.sentVerificationTokens).toHaveLength(1);
      // The link sent first still verifies.
      const verify = yield* Effect.promise(() =>
        handler(authRequest("verify-email", { token: firstValue(fixture.sentVerificationTokens) })),
      );
      expect(verify.status).toBe(201);
    }),
  );

  // An unverified account's send is detached, so a vendor failure is the
  // scheduler's to report and the answer is the one any other address gets.
  it.effect("answers an unverified account alike when its send fails", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({
        verificationSendEmail: () =>
          Effect.fail(new EmailVerificationError({ message: "mail provider down" })),
      });
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const known = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "a@b.com" })),
      );
      const unknown = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "no@one.com" })),
      );
      expect([known.status, unknown.status]).toEqual([202, 202]);
      expect(yield* Effect.promise(() => known.text())).toBe(
        yield* Effect.promise(() => unknown.text()),
      );
    }),
  );

  it.effect("acknowledges uniformly for unknown emails (anti-enumeration)", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);

      const res = yield* Effect.promise(() =>
        handler(authRequest("send-verification", { email: "no@one.com" })),
      );
      expect(res.status).toBe(202);
      expect(yield* Effect.promise(() => res.text())).toBe("");
      expect(fixture.sentVerificationTokens).toHaveLength(0);
    }),
  );
});

describe("password reset roundtrip", () => {
  it.effect("requests a reset, resets the password, and invalidates the token", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);
      yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const request = yield* Effect.promise(() =>
        handler(authRequest("request-reset", { email: "a@b.com" })),
      );
      expect(request.status).toBe(202);
      expect(yield* Effect.promise(() => request.text())).toBe("");
      expect(fixture.sentResetTokens).toHaveLength(1);

      const token = firstValue(fixture.sentResetTokens);
      const reset = yield* Effect.promise(() =>
        handler(authRequest("reset-password", { token, newPassword: PW2 })),
      );
      expect(reset.status).toBe(204);

      // Old password fails, new password works.
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW })),
        )).status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW2 })),
        )).status,
      ).toBe(201);

      // Reset tokens are single use.
      const replay = yield* Effect.promise(() =>
        handler(authRequest("reset-password", { token, newPassword: "another-pw-789" })),
      );
      expect(replay.status).toBe(400);
    }),
  );

  it.effect("acknowledges uniformly for unknown emails (anti-enumeration)", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture);

      const res = yield* Effect.promise(() =>
        handler(authRequest("request-reset", { email: "no@one.com" })),
      );
      expect(res.status).toBe(202);
      expect(yield* Effect.promise(() => res.text())).toBe("");
      expect(fixture.sentResetTokens).toHaveLength(0);
    }),
  );
});

describe("POST /otp-challenges hands its captchaToken to beforeSendCode", () => {
  /** Hooks whose send gate admits only the captcha token `"ok"`, as a captcha would. */
  const captchaHooks = makePlugin({
    beforeSendCode: (attempt) =>
      attempt.captchaToken === "ok"
        ? Effect.succeed(attempt)
        : Effect.fail(new CaptchaError({ message: "Captcha verification failed" })),
  }).pipe(Layer.provide(Hooks.Default));

  it.each([
    { flow: "send-magic-link", fields: { email: "cap@example.com" } },
    { flow: "send-email-otp", fields: { email: "cap@example.com", purpose: "sign-in" } },
    { flow: "send-phone-otp", fields: { phoneNumber: "+15550100", purpose: "sign-in" } },
  ] as const)("$flow answers 400 without a token and 202 with one", async ({ flow, fields }) => {
    const fixture = makeFixture({ hooks: captchaHooks });
    const handler = handlerFor(fixture, { features: true });
    const sent = () =>
      fixture.sentMagicLinkTokens.length + fixture.sentOtps.length + fixture.sentPhoneOtps.length;

    expect((await handler(authRequest(flow, fields))).status).toBe(400);
    expect((await handler(authRequest(flow, { ...fields, captchaToken: "bad" }))).status).toBe(400);
    expect(sent()).toBe(0);
    expect((await handler(authRequest(flow, { ...fields, captchaToken: "ok" }))).status).toBe(202);
    expect(sent()).toBe(1);
  });

  it.effect(
    "POST /password-resets answers 400 without a token and 202 with one, for any address",
    () =>
      Effect.gen(function* () {
        const fixture = makeFixture({ hooks: captchaHooks });
        const handler = handlerFor(fixture);
        yield* Effect.promise(() => signUp(handler, "cap@example.com"));

        const refused = yield* Effect.promise(() =>
          Promise.all(
            ["cap@example.com", "nobody@example.com"].flatMap((email) => [
              handler(authRequest("request-reset", { email })),
              handler(authRequest("request-reset", { email, captchaToken: "bad" })),
            ]),
          ),
        );
        expect(refused.map((res) => res.status)).toEqual([400, 400, 400, 400]);
        expect(fixture.sentResetTokens).toHaveLength(0);
        expect(
          (yield* Effect.promise(() =>
            handler(authRequest("request-reset", { email: "cap@example.com", captchaToken: "ok" })),
          )).status,
        ).toBe(202);
        expect(fixture.sentResetTokens).toHaveLength(1);
      }),
  );
});

// Where a passwordless send hides whether the address has an account, a
// repeat request within the resend cooldown must answer an unknown address
// exactly as it answers a known one: the same status, body and headers.
describe("passwordless send within the resend cooldown", () => {
  /** Everything a caller can observe of a response. */

  const cases = [
    {
      flow: "magic link sign-in",
      disableSignUp: true,
      path: "send-magic-link",
      payload: (email: string, _phone: string) => ({ email }),
    },
    {
      flow: "email OTP sign-in",
      disableSignUp: true,
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "sign-in" }),
    },
    {
      flow: "email OTP forget-password",
      disableSignUp: false,
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "forget-password" }),
    },
    {
      flow: "phone OTP sign-in",
      disableSignUp: true,
      path: "send-phone-otp",
      payload: (_email: string, phoneNumber: string) => ({ phoneNumber, purpose: "sign-in" }),
    },
  ] as const;

  it.each(cases)(
    "answers a known and an unknown address alike: $flow (disableSignUp: $disableSignUp)",
    async ({ disableSignUp, path, payload }) => {
      const fixture = makeFixture({ passwordless: { disableSignUp, resendCooldown: 60_000 } });
      const handler = handlerFor(fixture, { features: true });

      const up = await handler(
        authRequest("sign-up", { email: "member@example.com", password: PW }),
      );
      expect(up.status).toBe(201);
      const user = (await authBody(up, UserIdBody)).user;
      fixture.registerPhone(user.id, "+15557770001");
      const sentBefore =
        fixture.sentMagicLinkTokens.length + fixture.sentOtps.length + fixture.sentPhoneOtps.length;

      const twice = async (email: string, phoneNumber: string) => [
        await observe(await handler(authRequest(path, payload(email, phoneNumber)))),
        await observe(await handler(authRequest(path, payload(email, phoneNumber)))),
      ];
      const known = await twice("member@example.com", "+15557770001");
      const unknown = await twice("missing@example.com", "+15557770002");

      expect(unknown).toEqual(known);
      expect(known.map((response) => response.status)).toEqual([202, 429]);
      // Only the account holder was sent anything.
      expect(
        fixture.sentMagicLinkTokens.length + fixture.sentOtps.length + fixture.sentPhoneOtps.length,
      ).toBe(sentBefore + 1);
    },
  );
});

// Every unauthenticated send is capped per recipient and purpose (5 an
// hour by default), across clients, and the cap answers an unknown address
// exactly as it answers a known one: the same status, body and headers.
describe("send past the per-recipient cap", () => {
  /** Everything a caller can observe of a response. */

  const cases = [
    {
      flow: "magic link sign-in",
      path: "send-magic-link",
      payload: (email: string, _phone: string) => ({ email }),
      capped: 429,
    },
    {
      flow: "email OTP sign-in",
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "sign-in" }),
      capped: 429,
    },
    {
      flow: "email OTP forget-password",
      path: "send-email-otp",
      payload: (email: string, _phone: string) => ({ email, purpose: "forget-password" }),
      capped: 429,
    },
    {
      flow: "phone OTP sign-in",
      path: "send-phone-otp",
      payload: (_email: string, phoneNumber: string) => ({ phoneNumber, purpose: "sign-in" }),
      capped: 429,
    },
    {
      flow: "password reset",
      path: "request-reset",
      payload: (email: string, _phone: string) => ({ email }),
      capped: 429,
    },
    {
      // The resend answers every address alike, so a capped one does too.
      flow: "email verification resend",
      path: "send-verification",
      payload: (email: string, _phone: string) => ({ email }),
      capped: 202,
    },
  ] as const;

  it.each(cases)(
    "refuses the 6th send alike for a known and an unknown address: $flow",
    async ({ path, payload, capped }) => {
      const fixture = makeFixture({
        passwordless: { disableSignUp: true, resendCooldown: 0 },
        verificationResendCooldown: 0,
      });
      const handler = handlerFor(fixture, { features: true });

      const up = await handler(
        authRequest("sign-up", { email: "member@example.com", password: PW }),
      );
      expect(up.status).toBe(201);
      const user = (await authBody(up, UserIdBody)).user;
      fixture.registerPhone(user.id, "+15557770001");
      const sent = () =>
        fixture.sentMagicLinkTokens.length +
        fixture.sentOtps.length +
        fixture.sentPhoneOtps.length +
        fixture.sentResetTokens.length +
        fixture.sentVerificationTokens.length;
      const sentBefore = sent();

      const six = async (
        email: string,
        phoneNumber: string,
        left = 6,
      ): Promise<Array<Awaited<ReturnType<typeof observe>>>> =>
        left === 0
          ? []
          : [
              await observe(await handler(authRequest(path, payload(email, phoneNumber)))),
              ...(await six(email, phoneNumber, left - 1)),
            ];
      const known = await six("member@example.com", "+15557770001");
      const unknown = await six("missing@example.com", "+15557770002");

      expect(unknown).toEqual(known);
      expect(known.map((response) => response.status)).toEqual([202, 202, 202, 202, 202, capped]);
      // Only the account holder was sent anything, five times.
      expect(sent()).toBe(sentBefore + 5);
    },
  );
});
