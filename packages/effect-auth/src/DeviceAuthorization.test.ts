import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import {
  DeviceAuthorizationService,
  DeviceAuthorizationStore,
  DevicePollError,
  DeviceCodeError,
  DeviceClientError,
  DeviceUserCodeConfigError,
  deviceGrantOf,
  normalizeUserCode,
  type DeviceAuthorizationRecord,
} from "./DeviceAuthorization.ts";
import * as Errors from "./Errors.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { SessionService } from "./SessionService.ts";
import { Hooks } from "./Hooks.ts";
import type * as Types from "./Types.ts";
import { memoryDeviceAuthorizationStore, memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

const records = MutableHashMap.empty<string, DeviceAuthorizationRecord>();
const sessions = MutableHashMap.empty<string, Types.Session>();
const users = MutableHashMap.empty<string, Types.User>();

const store = memoryDeviceAuthorizationStore(records);

const sessionStore: typeof SessionStore.Service = {
  create: (session) =>
    Effect.sync(() => {
      MutableHashMap.set(sessions, session.id, session);
      return session;
    }),
  get: (sessionId) => Effect.sync(() => MutableHashMap.get(sessions, sessionId)),
  update: (session) =>
    Effect.sync(() => {
      MutableHashMap.set(sessions, session.id, session);
      return session;
    }),
  setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
    memorySessionStore(sessions).setAttributes(sessionId, update),
  touch: (sessionId: string, touch: SessionTouch) =>
    memorySessionStore(sessions).touch(sessionId, touch),
  delete: (sessionId) => Effect.sync(() => void MutableHashMap.remove(sessions, sessionId)),
  deleteByUserId: (userId) =>
    Effect.sync(() => {
      MutableHashMap.forEach(sessions, (session, id) => {
        if (session.userId === userId) MutableHashMap.remove(sessions, id);
      });
    }),
  listByUserId: (userId) =>
    Effect.sync(() =>
      Array.fromIterable(MutableHashMap.values(sessions)).filter(
        (value) => value.userId === userId,
      ),
    ),
};

const userStore: typeof UserStore.Service = {
  get: (userId) => Effect.sync(() => MutableHashMap.get(users, userId)),
};

/** The signed-in user's own session on the verification page. */
const approverSession = (attributes: Types.Session["attributes"] = {}): Types.Session => {
  const now = DateTime.nowUnsafe();
  return {
    id: "approver-session",
    userId: "user-1",
    expiresAt: DateTime.add(now, { minutes: 1 }),
    createdAt: now,
    lastActivityAt: now,
    attributes,
  };
};
const approver = approverSession();

const sessionConfig: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: 1000 * 60 * 60, idlePeriod: 1000 * 60 * 60 },
};

const storeLayer = Layer.mergeAll(
  Layer.succeed(DeviceAuthorizationStore)(store),
  Layer.succeed(SessionStore)(sessionStore),
  Layer.succeed(UserStore)(userStore),
  Hooks.Default,
);

const sessionServiceLayer = SessionService.layer(sessionConfig).pipe(Layer.provide(storeLayer));

const deviceAuthorizationServiceLayer = DeviceAuthorizationService.layer({
  verificationUri: "https://example.com/device",
  clients: [{ id: "cli", name: "Example CLI", scopes: ["read", "write"] }],
  interval: "5 seconds",
}).pipe(Layer.provide(Layer.mergeAll(storeLayer, sessionServiceLayer)));

const layer = Layer.mergeAll(storeLayer, sessionServiceLayer, deviceAuthorizationServiceLayer);

const run = <A, E>(
  transform: (
    svc: typeof DeviceAuthorizationService.Service,
  ) => Effect.Effect<A, E, DeviceAuthorizationStore | SessionService | Hooks>,
) =>
  Effect.gen(function* () {
    const svc = yield* DeviceAuthorizationService;
    return yield* transform(svc);
  }).pipe(Effect.provide(layer));

const buildWithUserCode = (userCodeLength: number, userCodeAlphabet?: string) =>
  Effect.runPromiseExit(
    Effect.asVoid(DeviceAuthorizationService).pipe(
      Effect.provide(
        DeviceAuthorizationService.layer({
          verificationUri: "https://example.com/device",
          clients: [],
          userCodeLength,
          ...(userCodeAlphabet !== undefined && { userCodeAlphabet }),
        }).pipe(Layer.provide(Layer.mergeAll(storeLayer, sessionServiceLayer))),
      ),
    ),
  );

describe("DeviceAuthorizationService", () => {
  beforeEach(() => {
    MutableHashMap.clear(records);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(users);
    const now = DateTime.nowUnsafe();
    MutableHashMap.set(users, "user-1", {
      id: "user-1",
      createdAt: now,
      updatedAt: now,
      attributes: {},
    });
  });

  it.effect("begins a request with a device + user code", () =>
    Effect.gen(function* () {
      const result = yield* run((svc) => svc.begin({ clientId: "cli" }));
      expect(result.deviceCode).toBeTruthy();
      expect(result.userCode).toMatch(/^[A-Z0-9]+-[A-Z0-9]+$/);
      expect(result.verificationUri).toBe("https://example.com/device");
      expect(result.verificationUriComplete).toBe(
        `https://example.com/device?user_code=${encodeURIComponent(result.userCode)}`,
      );
      expect(result.interval).toBe(5);
      // The store is keyed by hash; the returned deviceCode is the raw value.
      const record = Option.getOrUndefined(
        MutableHashMap.get(records, sha256Hex(result.deviceCode)),
      );
      expect(record?.status).toBe("pending");
    }),
  );

  it.effect("returns authorization_pending before approval", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      const pending = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(pending, DevicePollError);
      expect(pending.error).toBe("authorization_pending");
    }),
  );

  it.effect(
    "refuses another client's poll with invalid_grant and leaves the request as it was",
    () =>
      Effect.gen(function* () {
        const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
        const before = Option.getOrUndefined(
          MutableHashMap.get(records, sha256Hex(begun.deviceCode)),
        );
        const refused = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode, "other")));
        assert.instanceOf(refused, DevicePollError);
        expect(refused.error).toBe("invalid_grant");
        // Nothing was written: the owning client's next poll is not slowed.
        expect(MutableHashMap.get(records, sha256Hex(begun.deviceCode))).toEqual(
          Option.some(before),
        );
        const pending = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode, "cli")));
        assert.instanceOf(pending, DevicePollError);
        expect(pending.error).toBe("authorization_pending");
      }),
  );

  it.effect("returns a session after approval", () =>
    Effect.gen(function* () {
      // Fresh request so the success poll is the first poll (no slow_down).
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      yield* run((svc) => svc.approve(begun.userCode, approver));
      const result = yield* run((svc) => svc.poll(begun.deviceCode));
      expect(result.user.id).toBe("user-1");
      expect(result.session.userId).toBe("user-1");
    }),
  );

  it.effect("consumes the request on success (user code single use)", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      yield* run((svc) => svc.approve(begun.userCode, approver));
      yield* run((svc) => svc.poll(begun.deviceCode));

      const again = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(again, DevicePollError);
      expect(again.error).toBe("expired_token");
    }),
  );

  it.effect("enforces slow_down when polled faster than the interval", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      // First poll sets lastPolledAt.
      yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      const tooSoon = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(tooSoon, DevicePollError);
      expect(tooSoon.error).toBe("slow_down");
    }),
  );

  it.effect("returns access_denied after deny", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      yield* run((svc) => svc.deny(begun.userCode, "user-1"));
      const denied = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(denied, DevicePollError);
      expect(denied.error).toBe("access_denied");
    }),
  );

  it.effect("returns expired_token once the request has expired", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      const deviceHash = sha256Hex(begun.deviceCode);
      const record = Option.getOrUndefined(MutableHashMap.get(records, deviceHash));
      assert(record !== undefined, "begin stored the request");
      MutableHashMap.set(records, deviceHash, {
        ...record,
        expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1 }),
      });
      const expired = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(expired, DevicePollError);
      expect(expired.error).toBe("expired_token");
    }),
  );

  it.effect("rejects approving an unknown user code", () =>
    Effect.gen(function* () {
      const err = yield* run((svc) => Effect.flip(svc.approve("ZZZZ-ZZZZ", approver)));
      expect(err).toBeInstanceOf(DeviceCodeError);
    }),
  );

  it("normalizes user codes (case / separators)", () => {
    expect(normalizeUserCode("bdwm-hqpk")).toBe("BDWMHQPK");
  });

  it("concurrent polls only mint one session (atomic consumption)", async () => {
    const begun = await Effect.runPromise(run((svc) => svc.begin({ clientId: "cli" })));
    await Effect.runPromise(run((svc) => svc.approve(begun.userCode, approver)));

    // Run two polls "concurrently". With sync stores they serialise on the JS
    // event loop, but claimApproval is a conditional-delete so exactly one wins.
    const results = await Promise.all(
      [0, 1].map(() =>
        Effect.runPromise(
          Effect.gen(function* () {
            const svc = yield* DeviceAuthorizationService;
            return yield* Effect.result(svc.poll(begun.deviceCode));
          }).pipe(Effect.provide(layer)),
        ),
      ),
    );

    const successes = results.filter(Result.isSuccess);
    const expired = results.filter(
      (result) =>
        Result.isFailure(result) &&
        result.failure instanceof DevicePollError &&
        result.failure.error === "expired_token",
    );
    expect(successes).toHaveLength(1);
    expect(expired).toHaveLength(1);
    // Exactly one session was created — no duplicate mint.
    expect(MutableHashMap.size(sessions)).toBe(1);
  });

  it.effect("slow_down does not reset the polling window and escalates the interval", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      const hash = sha256Hex(begun.deviceCode);

      // Seed lastPolledAt to 1 second ago — within the 5 s interval.
      const record = Option.getOrUndefined(MutableHashMap.get(records, hash));
      assert(record !== undefined, "begin stored the request");
      const lastPolled = DateTime.subtract(yield* DateTime.now, { milliseconds: 1000 });
      MutableHashMap.set(records, hash, { ...record, lastPolledAt: lastPolled });

      const err = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(err, DevicePollError);
      expect(err.error).toBe("slow_down");

      const updated = Option.getOrUndefined(MutableHashMap.get(records, hash));
      assert(updated !== undefined, "the request is still stored");

      // lastPolledAt must NOT advance — the rejected poll must not reset the window.
      expect(updated.lastPolledAt).toBe(lastPolled);
      // Interval escalates by 5 s per RFC 8628 §3.5.
      expect(updated.interval).toBe(record.interval + 5);
    }),
  );

  it.effect("refuses a client that is not registered", () =>
    Effect.gen(function* () {
      const err = yield* run((svc) => Effect.flip(svc.begin({ clientId: "intruder" })));
      assert.instanceOf(err, DeviceClientError);
      expect(err.error).toBe("invalid_client");
      expect(MutableHashMap.size(records)).toBe(0);
    }),
  );

  it.effect("refuses a scope the client is not registered for", () =>
    Effect.gen(function* () {
      const err = yield* run((svc) =>
        Effect.flip(svc.begin({ clientId: "cli", scopes: ["read", "admin"] })),
      );
      assert.instanceOf(err, DeviceClientError);
      expect(err.error).toBe("invalid_scope");
      expect(MutableHashMap.size(records)).toBe(0);
    }),
  );

  it.effect("looks up the client and scopes a pending code asks for", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli", scopes: ["read"] }));
      const request = yield* run((svc) => svc.lookup(begun.userCode.toLowerCase()));
      expect(request).toMatchObject({
        id: sha256Hex(begun.deviceCode),
        clientId: "cli",
        clientName: "Example CLI",
        scopes: ["read"],
        status: "pending",
      });
      // The id is the device code's digest, never the device code.
      expect(request.id).not.toBe(begun.deviceCode);
    }),
  );

  it.effect("answers the decided request from approve and deny", () =>
    Effect.gen(function* () {
      const approved = yield* run((svc) => svc.begin({ clientId: "cli", scopes: ["write"] }));
      const answer = yield* run((svc) => svc.approve(approved.userCode, approver));
      expect(answer).toMatchObject({
        clientName: "Example CLI",
        scopes: ["write"],
        status: "approved",
      });
      const denied = yield* run((svc) => svc.begin({ clientId: "cli" }));
      expect((yield* run((svc) => svc.deny(denied.userCode, "user-1"))).status).toBe("denied");
    }),
  );

  it.effect("records the client and scopes on the session it mints", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli", scopes: ["read", "read"] }));
      yield* run((svc) => svc.approve(begun.userCode, approver));
      const result = yield* run((svc) => svc.poll(begun.deviceCode));
      const grant = { clientId: "cli", scopes: ["read"] };
      expect(result.grant).toEqual(grant);
      expect(deviceGrantOf(result.session)).toEqual(Option.some(grant));
      const stored = Option.getOrUndefined(MutableHashMap.get(sessions, result.session.id));
      assert(stored !== undefined, "the session is stored");
      expect(deviceGrantOf(stored)).toEqual(Option.some(grant));
    }),
  );

  it.effect("refuses a second decision: a denial is never turned into an approval", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      yield* run((svc) => svc.deny(begun.userCode, "user-1"));
      const err = yield* run((svc) => Effect.flip(svc.approve(begun.userCode, approver)));
      assert.instanceOf(err, DeviceCodeError);
      const lookup = yield* run((svc) => Effect.flip(svc.lookup(begun.userCode)));
      assert.instanceOf(lookup, DeviceCodeError);
      const poll = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
      assert.instanceOf(poll, DevicePollError);
      expect(poll.error).toBe("access_denied");
    }),
  );

  it.effect("a poll racing a denial never writes the old status back", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      const hash = sha256Hex(begun.deviceCode);
      // A store whose poll-time write is preceded by the user's denial: the
      // poll read `pending`, then the denial lands, then the poll writes.
      const racing: typeof DeviceAuthorizationStore.Service = {
        ...store,
        touch: (deviceCode, touch) =>
          store
            .settle(
              sha256Hex(normalizeUserCode(begun.userCode)),
              {
                status: "denied",
                userId: "user-1",
              },
              DateTime.makeUnsafe(0),
            )
            .pipe(Effect.andThen(store.touch(deviceCode, touch))),
      };
      const racingLayer = DeviceAuthorizationService.layer({
        verificationUri: "https://example.com/device",
        clients: [{ id: "cli", name: "Example CLI" }],
      }).pipe(
        Layer.provide(
          Layer.mergeAll(Layer.succeed(DeviceAuthorizationStore)(racing), sessionServiceLayer),
        ),
      );
      const poll = yield* Effect.flip(
        Effect.flatMap(DeviceAuthorizationService, (svc) => svc.poll(begun.deviceCode)),
      ).pipe(Effect.provide(racingLayer));
      assert.instanceOf(poll, DevicePollError);
      expect(poll.error).toBe("access_denied");
      expect(MutableHashMap.has(records, hash)).toBe(false);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("refuses a request whose client has since been removed", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      yield* run((svc) => svc.approve(begun.userCode, approver));
      const withoutClient = DeviceAuthorizationService.layer({
        verificationUri: "https://example.com/device",
        clients: [],
      }).pipe(Layer.provide(Layer.mergeAll(storeLayer, sessionServiceLayer)));
      const poll = yield* Effect.flip(
        Effect.flatMap(DeviceAuthorizationService, (svc) => svc.poll(begun.deviceCode)),
      ).pipe(Effect.provide(withoutClient));
      assert.instanceOf(poll, DevicePollError);
      expect(poll.error).toBe("expired_token");
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect(
    "refuses an approval from an impersonation or a machine session, leaving the code pending",
    () =>
      Effect.gen(function* () {
        const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
        const impersonating = yield* run((svc) =>
          Effect.flip(svc.approve(begun.userCode, approverSession({ impersonatedBy: "admin-1" }))),
        );
        assert.instanceOf(impersonating, Errors.ImpersonationForbiddenError);
        const machine = yield* run((svc) =>
          Effect.flip(svc.approve(begun.userCode, approverSession({ credentialClass: "machine" }))),
        );
        assert.instanceOf(machine, Errors.InteractiveSessionRequiredError);
        expect((yield* run((svc) => svc.lookup(begun.userCode))).status).toBe("pending");
        const poll = yield* run((svc) => Effect.flip(svc.poll(begun.deviceCode)));
        assert.instanceOf(poll, DevicePollError);
        expect(poll.error).toBe("authorization_pending");
      }),
  );

  it.effect("records the grant for the approving session's user", () =>
    Effect.gen(function* () {
      const begun = yield* run((svc) => svc.begin({ clientId: "cli" }));
      yield* run((svc) => svc.approve(begun.userCode, approver));
      const result = yield* run((svc) => svc.poll(begun.deviceCode));
      expect(result.session.userId).toBe(approver.userId);
    }),
  );

  it.effect("refuses user-code settings that make codes guessable", () =>
    Effect.gen(function* () {
      const refused = yield* Effect.promise(() =>
        Promise.all([
          // 6 × log2(30) ≈ 29 bits, under the floor.
          buildWithUserCode(6),
          buildWithUserCode(12, "AA"),
          buildWithUserCode(12, "abcd"),
          buildWithUserCode(12, "A-B"),
          buildWithUserCode(40, "A"),
          buildWithUserCode(8.5),
        ]),
      );
      Array.forEach(refused, (exit) => {
        assert(Exit.isFailure(exit));
        expect(Cause.squash(exit.cause)).toBeInstanceOf(DeviceUserCodeConfigError);
      });
      // 8 × log2(30) ≈ 39 bits, the default, and 32 binary digits.
      const accepted = yield* Effect.promise(() =>
        Promise.all([buildWithUserCode(8), buildWithUserCode(32, "01")]),
      );
      expect(accepted.map(Exit.isSuccess)).toEqual([true, true]);
    }),
  );
});
