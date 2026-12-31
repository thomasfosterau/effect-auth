/**
 * The transmitter against receivers played by a scripted `HttpClient`: stream
 * management, who is told about whom, and delivery with its retries.
 */
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { HttpClient, HttpClientResponse } from "effect/http";
import { describe, expect } from "vite-plus/test";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { Hooks } from "../Hooks.ts";
import type { AuthError } from "../Errors.ts";
import { IdentifierStore, makeIdentifier } from "../Identifier.ts";
import { JwtService } from "../Jwt.ts";
import { PasswordHasher } from "../password/Password.ts";
import { SessionService } from "../SessionService.ts";
import { atTestEpoch, TEST_EPOCH } from "../testing/TestEpoch.ts";
import * as Testing from "../testing/index.ts";
import type * as Types from "../Types.ts";
import { UserServiceStore } from "../User.ts";
import {
  EventType,
  type SecurityEvent,
  SharedSignalsPlugin,
  type SsfStreamError,
  type SsfStreamInput,
  type SsfStreamReceiver,
  SsfStreamStore,
  SsfTransmitter,
  type SsfTransmitterConfig,
} from "./index.ts";
import { ApplyingReceivedEvent } from "./ReceivedEvent.ts";

const ISSUER = "https://app.example/api/auth";
const PUSH = "urn:ietf:rfc:8935";

const acme: SsfStreamReceiver = {
  id: "acme",
  audience: "https://acme.example",
  token: Redacted.make("acme-token"),
};
const globex: SsfStreamReceiver = {
  id: "globex",
  audience: "https://globex.example",
  token: Redacted.make("globex-token"),
};

const input = (overrides: Partial<SsfStreamInput> = {}): SsfStreamInput => ({
  delivery: { method: PUSH, endpoint_url: "https://acme.example/events" },
  ...overrides,
});

const revoked: SecurityEvent = { _tag: EventType.CaepSessionRevoked };

interface Push {
  readonly at: number;
  readonly url: string;
  readonly authorization?: string;
  readonly contentType?: string;
  readonly claims: Types.JsonObject;
}

const decodeClaims = Schema.decodeUnknownSync(Schema.fromJsonString(Schema.JsonObject));

/** A receiver endpoint answering `respond`, and the pushes it got. */
const endpoint = (respond: (attempt: number) => Effect.Effect<Response>) => {
  const pushes: Array<Push> = [];
  const client = HttpClient.make((request) =>
    Effect.gen(function* () {
      const token =
        request.body._tag === "Uint8Array" ? new TextDecoder().decode(request.body.body) : "";
      pushes.push({
        at: (yield* Clock.currentTimeMillis) - TEST_EPOCH,
        url: request.url,
        ...(request.headers["authorization"] !== undefined && {
          authorization: request.headers["authorization"],
        }),
        ...(request.body._tag === "Uint8Array" && { contentType: request.body.contentType }),
        claims: decodeClaims(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()),
      });

      return HttpClientResponse.fromWeb(request, yield* respond(pushes.length));
    }),
  );
  return { pushes, layer: Layer.succeed(HttpClient.HttpClient, client) };
};

const status = (code: number) => () => Effect.succeed(new Response(null, { status: code }));

const world = (
  http: Layer.Layer<HttpClient.HttpClient>,
  config: Partial<SsfTransmitterConfig> = {},
) => {
  const stores = Layer.mergeAll(Testing.memoryStores, SsfStreamStore.layerMemory, http);
  const transmitter = SsfTransmitter.layer({
    issuer: ISSUER,
    receivers: [acme, globex],
    ...config,
  }).pipe(Layer.provide(JwtService.layer({ issuer: ISSUER })), Layer.provideMerge(stores));
  const hooks = SharedSignalsPlugin.pipe(
    Layer.provide(Hooks.Default),
    Layer.provideMerge(transmitter),
  );
  return EmailPasswordService.layer().pipe(
    Layer.provide(PasswordHasher.layer({ iterations: 1 })),
    Layer.provideMerge(SessionService.layer(Testing.defaultSessionConfig)),
    Layer.provideMerge(hooks),
  );
};

/** Deliveries run inside `emit`, so a test reads their outcome at once. */
const inline = Effect.provide(Testing.inlineDeliveryScheduler);

const seedUser = Effect.fn("seedUser")(function* (id: string, verified = true) {
  const now = yield* DateTime.now;
  yield* (yield* UserServiceStore).update({ id, createdAt: now, updatedAt: now, attributes: {} });
  yield* (yield* IdentifierStore).create(
    makeIdentifier({ userId: id, type: "email", value: `${id}@example.com`, verified, now }),
  );
});

const emailOf = (id: string) => ({ format: "email" as const, email: `${id}@example.com` });

/** Ada on a new stream of `receiver`'s. */
const streamWithAda = Effect.fn("streamWithAda")(function* (overrides?: Partial<SsfStreamInput>) {
  const transmitter = yield* SsfTransmitter;
  yield* seedUser("ada");
  const stream = yield* transmitter.createStream(acme, input(overrides));
  yield* transmitter.addSubject(acme, stream.stream_id, emailOf("ada"));

  return stream;
});

const failureCode = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.flip(Effect.asVoid(effect)), (error) =>
    "code" in error ? error.code : error._tag,
  );

describe("stream management", () => {
  it.effect("creates a stream for the token's receiver, and shows it to no other", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const transmitter = yield* SsfTransmitter;
      const found = yield* transmitter.authenticate("globex-token");
      expect(Option.map(found, ({ id }) => id)).toEqual(Option.some("globex"));
      expect(yield* transmitter.authenticate("nobody")).toEqual(Option.none());

      const stream = yield* transmitter.createStream(
        acme,
        input({
          events_requested: [EventType.CaepSessionRevoked, "https://example.com/unknown"],
          delivery: {
            method: PUSH,
            endpoint_url: "https://acme.example/events",
            authorization_header: "Bearer push-secret",
          },
        }),
      );
      expect(stream).toMatchObject({
        iss: ISSUER,
        aud: acme.audience,
        events_delivered: [EventType.CaepSessionRevoked],
        // The header is a secret of the receiver's: never read back.
        delivery: { method: PUSH, endpoint_url: "https://acme.example/events" },
      });
      expect(stream.delivery).not.toHaveProperty("authorization_header");
      const stored = yield* (yield* SsfStreamStore).get(stream.stream_id);
      expect(Option.map(stored, (row) => row.authorizationHeader?.startsWith("v2."))).toEqual(
        Option.some(true),
      );

      expect(yield* transmitter.getStream(acme, stream.stream_id)).toEqual(stream);
      expect(yield* transmitter.listStreams(globex)).toEqual([]);
      const id = stream.stream_id;
      const others = yield* Effect.forEach(
        [
          transmitter.getStream(globex, id),
          transmitter.updateStream(globex, id, input()),
          transmitter.replaceStream(globex, id, input()),
          transmitter.deleteStream(globex, id),
          transmitter.getStatus(globex, id),
          transmitter.setStatus(globex, { stream_id: id, status: "disabled" }),
          transmitter.addSubject(globex, id, emailOf("ada")),
          transmitter.requestVerification(globex, id),
        ],
        (call: Effect.Effect<unknown, SsfStreamError | AuthError>) => failureCode(call),
        { concurrency: 1 },
      );
      expect(Array.dedupe(others)).toEqual(["stream_not_found"]);
      yield* transmitter.deleteStream(acme, id);
      expect(yield* transmitter.listStreams(acme)).toEqual([]);
    }).pipe(Effect.provide(world(endpoint(status(202)).layer))),
  );

  it.effect("refuses endpoints on internal hosts, other methods and foreign members", () =>
    Effect.gen(function* () {
      const transmitter = yield* SsfTransmitter;
      const to = (endpoint_url: string) => input({ delivery: { method: PUSH, endpoint_url } });
      const codes = yield* Effect.forEach(
        [
          to("http://acme.example/events"),
          to("https://127.0.0.1/events"),
          to("https://169.254.169.254/latest"),
          to("https://localhost/events"),
          to("https://user:pass@acme.example/events"),
          to("not a url"),
          {},
          input({ delivery: { method: PUSH } }),
          input({ delivery: { method: "urn:ietf:rfc:8936" } }),
          input({ aud: "https://globex.example" }),
          input({ iss: "https://evil.example" }),
          input({
            delivery: {
              method: PUSH,
              endpoint_url: "https://acme.example/events",
              authorization_header: "Bearer a\r\nx-injected: 1",
            },
          }),
        ],
        (stream) => failureCode(transmitter.createStream(acme, stream)),
        { concurrency: 1 },
      );
      expect(Array.dedupe(codes)).toEqual(["invalid_request"]);
      // At once: of 12 concurrent requests, the receiver's 10 streams.
      const burst = yield* Effect.forEach(
        Array.replicate(input(), 12),
        (stream) => Effect.result(transmitter.createStream(acme, stream)),
        { concurrency: "unbounded" },
      );
      expect(Array.getSuccesses(burst)).toHaveLength(10);
      expect(yield* failureCode(transmitter.createStream(acme, input()))).toBe(
        "stream_limit_reached",
      );
    }).pipe(Effect.provide(world(endpoint(status(202)).layer))),
  );

  it.effect(
    "an update keeps the push secret for the same endpoint and drops it for another",
    () => {
      const { pushes, layer } = endpoint(status(202));
      return Effect.gen(function* () {
        yield* atTestEpoch;
        const transmitter = yield* SsfTransmitter;
        const delivery = {
          method: PUSH,
          endpoint_url: "https://acme.example/events",
          authorization_header: "Bearer push-secret",
        };
        const { stream_id: id } = yield* streamWithAda({ delivery, description: "first" });
        const emit = transmitter.emit(revoked, { userId: "ada" });
        yield* emit;
        yield* transmitter.updateStream(acme, id, input({ description: "second" }));
        yield* emit;
        yield* transmitter.updateStream(
          acme,
          id,
          input({ delivery: { method: PUSH, endpoint_url: "https://acme.example/moved" } }),
        );
        yield* emit;
        expect(pushes.map(({ url, authorization }) => [url, authorization])).toEqual([
          ["https://acme.example/events", "Bearer push-secret"],
          ["https://acme.example/events", "Bearer push-secret"],
          ["https://acme.example/moved", undefined],
        ]);
        const replaced = yield* transmitter.replaceStream(acme, id, input());
        expect(replaced).not.toHaveProperty("description");
      }).pipe(inline, Effect.provide(world(layer)));
    },
  );
});

const opaque = (id: string) => ({ format: "opaque", id });

describe("whom a stream is told about", () => {
  it.effect("the users its receiver added, by a verified identifier or this issuer's sub", () => {
    const { pushes, layer } = endpoint(status(202));
    return Effect.gen(function* () {
      yield* atTestEpoch;
      const transmitter = yield* SsfTransmitter;
      const { stream_id: id } = yield* streamWithAda();
      yield* seedUser("grace");
      yield* seedUser("mallory", false);
      yield* transmitter.addSubject(acme, id, { format: "iss_sub", iss: ISSUER, sub: "grace" });
      // An unverified address names nobody, and the answer does not say so.
      yield* transmitter.addSubject(acme, id, emailOf("mallory"));
      yield* transmitter.addSubject(acme, id, emailOf("nobody"));
      yield* seedUser("bystander");
      yield* Effect.forEach(
        ["ada", "grace", "mallory", "bystander"],
        (userId) => transmitter.emit(revoked, { userId, sessionId: `${userId}-session` }),
        { concurrency: 1 },
      );
      expect(pushes.map(({ claims }) => claims["sub_id"])).toEqual([
        { format: "complex", user: emailOf("ada"), session: opaque("ada-session") },
        {
          format: "complex",
          user: { format: "iss_sub", iss: ISSUER, sub: "grace" },
          session: opaque("grace-session"),
        },
      ]);
      yield* transmitter.removeSubject(acme, id, emailOf("ada"));
      yield* transmitter.emit(revoked, { userId: "ada" });
      expect(pushes).toHaveLength(2);
    }).pipe(inline, Effect.provide(world(layer)));
  });

  it.effect("names a user by their id once the address the receiver used moved on", () => {
    const { pushes, layer } = endpoint(status(202));
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* streamWithAda();
      yield* (yield* IdentifierStore).deleteByUser("ada");
      yield* (yield* SsfTransmitter).emit(revoked, { userId: "ada" });
      expect(pushes[0]?.claims["sub_id"]).toEqual({ format: "iss_sub", iss: ISSUER, sub: "ada" });
    }).pipe(inline, Effect.provide(world(layer)));
  });

  it.effect('under defaultSubjects "ALL", everyone but those removed', () => {
    const { pushes, layer } = endpoint(status(202));
    return Effect.gen(function* () {
      yield* atTestEpoch;
      const transmitter = yield* SsfTransmitter;
      yield* seedUser("ada");
      yield* seedUser("grace");
      const { stream_id: id } = yield* transmitter.createStream(acme, input());
      yield* transmitter.removeSubject(acme, id, emailOf("grace"));
      yield* transmitter.emit(revoked, { userId: "ada" });
      yield* transmitter.emit(revoked, { userId: "grace" });
      expect(pushes.map(({ claims }) => claims["sub_id"])).toEqual([
        { format: "iss_sub", iss: ISSUER, sub: "ada" },
      ]);
    }).pipe(inline, Effect.provide(world(layer, { defaultSubjects: "ALL" })));
  });
});

describe("delivery", () => {
  it.effect("never delays the caller, however long the receiver takes", () => {
    const { layer } = endpoint(() => Effect.never);
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* streamWithAda();
      yield* (yield* SsfTransmitter).emit(revoked, { userId: "ada" });
      expect((yield* Clock.currentTimeMillis) - TEST_EPOCH).toBe(0);
    }).pipe(Effect.provide(world(layer)));
  });

  it.effect("retries a failing receiver with growing waits, the same claims each time", () => {
    const { pushes, layer } = endpoint((attempt) => status(attempt < 4 ? 503 : 202)());
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* streamWithAda();
      const emitting = yield* Effect.forkChild(
        (yield* SsfTransmitter).emit(revoked, { userId: "ada" }),
      );
      // Signing is a real promise, so each step gives it a real moment.
      yield* TestClock.adjust("100 millis").pipe(
        Effect.andThen(TestClock.withLive(Effect.sleep("2 millis"))),
        Effect.repeat({ until: () => emitting.pollUnsafe() !== undefined, times: 1000 }),
      );
      yield* Fiber.join(emitting);
      expect(pushes).toHaveLength(4);
      const gaps = Array.zipWith(
        pushes,
        Array.drop(pushes, 1),
        (left, right) => right.at - left.at,
      );
      expect(gaps[0]).toBeGreaterThanOrEqual(1000);
      expect(gaps[1]).toBeGreaterThanOrEqual(2000);
      expect(gaps[2]).toBeGreaterThanOrEqual(4000);
      expect(Array.dedupe(pushes.map(({ claims }) => claims["jti"]))).toHaveLength(1);
      expect(pushes[0]).toMatchObject({ contentType: "application/secevent+jwt" });
      expect(pushes[0]?.claims).not.toHaveProperty("exp");
      expect(pushes[0]?.claims).not.toHaveProperty("sub");
      yield* TestClock.adjust("1 hour");
      expect(yield* (yield* SsfTransmitter).flush).toMatchObject({ delivered: 0 });
    }).pipe(inline, Effect.provide(world(layer)));
  });

  const once = { retry: Schedule.recurs(0) };

  it.effect("leaves what background retries could not deliver to flush, with backoff", () => {
    const { pushes, layer } = endpoint((attempt) => status(attempt < 3 ? 500 : 202)());
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* streamWithAda();
      const transmitter = yield* SsfTransmitter;
      yield* transmitter.emit(revoked, { userId: "ada" });
      expect(yield* transmitter.flush).toEqual({ delivered: 0, deferred: 0, dropped: 0 });
      yield* TestClock.adjust("1 minute");
      expect(yield* transmitter.flush).toEqual({ delivered: 0, deferred: 1, dropped: 0 });
      yield* TestClock.adjust("1 minute");
      expect(yield* transmitter.flush).toEqual({ delivered: 0, deferred: 0, dropped: 0 });
      yield* TestClock.adjust("1 minute");
      expect(yield* transmitter.flush).toEqual({ delivered: 1, deferred: 0, dropped: 0 });
      expect(pushes).toHaveLength(3);
    }).pipe(inline, Effect.provide(world(layer, once)));
  });

  it.effect("gives up on a SET the receiver refuses for good, or past maxAge", () => {
    const { pushes, layer } = endpoint((attempt) =>
      attempt === 1
        ? Effect.succeed(Response.json({ err: "invalid_request" }, { status: 400 }))
        : status(500)(),
    );
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* streamWithAda();
      const transmitter = yield* SsfTransmitter;
      yield* transmitter.emit(revoked, { userId: "ada" });
      yield* TestClock.adjust("1 hour");
      expect(yield* transmitter.flush).toEqual({ delivered: 0, deferred: 0, dropped: 0 });
      yield* transmitter.emit(revoked, { userId: "ada" });
      yield* TestClock.adjust("8 days");
      expect(yield* transmitter.flush).toEqual({ delivered: 0, deferred: 0, dropped: 1 });
      expect(pushes).toHaveLength(2);
    }).pipe(inline, Effect.provide(world(layer, once)));
  });

  it.effect("holds a paused stream's SETs until it is enabled, and drops a disabled one's", () => {
    const { pushes, layer } = endpoint(status(202));
    return Effect.gen(function* () {
      yield* atTestEpoch;
      const { stream_id } = yield* streamWithAda();
      const transmitter = yield* SsfTransmitter;
      const emit = transmitter.emit(revoked, { userId: "ada" });
      const paused = yield* transmitter.setStatus(acme, {
        stream_id,
        status: "paused",
        reason: "maintenance",
      });
      expect(paused).toEqual({ stream_id, status: "paused", reason: "maintenance" });
      yield* emit;
      yield* transmitter.flush;
      expect(pushes).toHaveLength(0);
      yield* transmitter.setStatus(acme, { stream_id, status: "enabled" });
      expect(pushes).toHaveLength(1);
      yield* transmitter.setStatus(acme, { stream_id, status: "paused" });
      yield* emit;
      yield* transmitter.setStatus(acme, { stream_id, status: "disabled" });
      yield* emit;
      yield* transmitter.setStatus(acme, { stream_id, status: "enabled" });
      yield* TestClock.adjust("1 hour");
      yield* transmitter.flush;
      expect(pushes).toHaveLength(1);
    }).pipe(inline, Effect.provide(world(layer)));
  });

  it.effect(
    "sends a verification event with the receiver's state, at most once an interval",
    () => {
      const { pushes, layer } = endpoint(status(202));
      return Effect.gen(function* () {
        yield* atTestEpoch;
        const transmitter = yield* SsfTransmitter;
        const { stream_id: id } = yield* transmitter.createStream(acme, input());
        yield* transmitter.requestVerification(acme, id, "their-state");
        expect(pushes[0]?.claims).toMatchObject({
          sub_id: { format: "opaque", id },
          events: { [EventType.SsfVerification]: { state: "their-state" } },
        });
        expect(yield* failureCode(transmitter.requestVerification(acme, id))).toBe(
          "too_many_requests",
        );
        yield* TestClock.adjust("1 minute");
        yield* transmitter.requestVerification(acme, id);
        expect(pushes).toHaveLength(2);
      }).pipe(inline, Effect.provide(world(layer)));
    },
  );
});

describe("SharedSignalsPlugin", () => {
  it.effect(
    "sends session-revoked for each session ended and credential-change on a password change",
    () => {
      const { pushes, layer } = endpoint(status(202));
      return Effect.gen(function* () {
        yield* atTestEpoch;
        const transmitter = yield* SsfTransmitter;
        const passwords = yield* EmailPasswordService;
        const password = "correct horse battery staple";
        const { user, session: first } = yield* passwords.signUp({
          email: "ada@example.com",
          password,
        });
        const { session, token } = yield* (yield* SessionService).createSession(user.id);
        const { stream_id: id } = yield* transmitter.createStream(acme, input());
        const subject = { format: "iss_sub" as const, iss: ISSUER, sub: user.id };
        yield* transmitter.addSubject(acme, id, subject);
        yield* passwords.changePassword({
          userId: user.id,
          currentPassword: password,
          newPassword: "another horse battery staple",
          currentSessionId: session.id,
        });
        yield* (yield* SessionService).invalidateSession(token);
        const ended = (sessionId = "none") => [
          { format: "complex", user: subject, session: { format: "opaque", id: sessionId } },
          { [EventType.CaepSessionRevoked]: { event_timestamp: TEST_EPOCH / 1000 } },
        ];
        expect(pushes.map(({ claims }) => [claims["sub_id"], claims["events"]])).toEqual([
          // The password change ends the user's other session.
          ended(first?.id),
          [
            subject,
            {
              [EventType.CaepCredentialChange]: {
                event_timestamp: TEST_EPOCH / 1000,
                initiating_entity: "user",
                credential_type: "password",
                change_type: "update",
              },
            },
          ],
          ended(session.id),
        ]);
      }).pipe(inline, Effect.provide(world(layer)));
    },
  );

  it.effect("sends a revocation of every session, but not one a received event made", () => {
    const { pushes, layer } = endpoint(status(202));
    return Effect.gen(function* () {
      yield* atTestEpoch;
      yield* streamWithAda();
      const sessions = yield* SessionService;
      yield* sessions
        .invalidateUserSessions("ada")
        .pipe(Effect.provideService(ApplyingReceivedEvent, true));
      expect(pushes).toEqual([]);
      yield* sessions.invalidateUserSessions("ada");
      expect(pushes.map(({ claims }) => [claims["sub_id"], claims["events"]])).toEqual([
        [
          emailOf("ada"),
          { [EventType.CaepSessionRevoked]: { event_timestamp: TEST_EPOCH / 1000 } },
        ],
      ]);
    }).pipe(inline, Effect.provide(world(layer)));
  });
});

describe("SsfTransmitter.layer", () => {
  it.effect("dies on an issuer that is no https URL, and on receivers it cannot tell apart", () =>
    Effect.gen(function* () {
      const configs: ReadonlyArray<Partial<SsfTransmitterConfig>> = [
        { issuer: "http://app.example" },
        { issuer: "https://app.example?tenant=1" },
        { receivers: [acme, acme] },
        { receivers: [{ ...acme, token: Redacted.make(" ") }] },
      ];
      const builds = yield* Effect.forEach(
        configs,
        (config) =>
          Effect.exit(Effect.scoped(Layer.build(world(endpoint(status(202)).layer, config)))),
        { concurrency: 1 },
      );
      expect(builds.map((exit) => Exit.hasDies(exit))).toEqual([true, true, true, true]);
    }),
  );
});
