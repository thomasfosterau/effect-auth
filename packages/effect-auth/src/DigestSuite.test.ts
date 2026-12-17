import { describe, expect, it } from "vite-plus/test";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as CryptoProfile from "./CryptoProfile.ts";
import { Hooks } from "./Hooks.ts";
import { make as makeOneTimeTokens, type OneTimeTokenRecord } from "./OneTimeToken.ts";
import { OneTimeTokenStore } from "./OneTimeTokenStore.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { PresentedDpopKey } from "./SessionBinding.ts";
import { make as makeSessions } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { memorySessionStore, memoryUserStore, memoryUserTable } from "./testing/MemoryStores.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";
import { allTokenDigests } from "./TokenHash.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";

const SHA384_ID = /^sha384:[0-9a-f]{96}$/;

const cnsa2 = <A, E, R>(self: Effect.Effect<A, E, R>) =>
  Effect.provideService(self, CryptoProfile.CryptoProfile, "cnsa2");

const user: Types.User = {
  id: "user-1",
  createdAt: DateTime.makeUnsafe(0),
  updatedAt: DateTime.makeUnsafe(0),
  attributes: {},
};

/** Present a DPoP key `jkt` proved over a token stored under any of `sessionIds`. */
const presenting = (sessionIds: ReadonlyArray<string>) =>
  Effect.provideService(PresentedDpopKey, Option.some({ thumbprint: "jkt", sessionIds }));

const sessionConfig: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: 60 * 60 * 1000, idlePeriod: 60 * 60 * 1000 },
};

/** A one-time token store over one map, shared by every service built over it. */
const oneTimeTokenStore = (
  tokens: MutableHashMap.MutableHashMap<string, OneTimeTokenRecord>,
): typeof OneTimeTokenStore.Service => ({
  create: (record) => Effect.sync(() => (MutableHashMap.set(tokens, record.token, record), record)),
  get: (token) => Effect.sync(() => MutableHashMap.get(tokens, token)),
  consume: (token) =>
    Effect.sync(() => {
      const found = MutableHashMap.get(tokens, token);
      MutableHashMap.remove(tokens, token);
      return found;
    }),
  delete: (token) => Effect.sync(() => void MutableHashMap.remove(tokens, token)),
  deleteByUserId: () => Effect.void,
});

const run = <A, E>(
  program: Effect.Effect<
    A,
    E,
    SessionStore | UserStore | OneTimeTokenStore | Hooks | PlatformCrypto.Services
  >,
) => {
  const table = memoryUserTable();
  MutableHashMap.set(table.users, user.id, user);
  return Effect.runPromise(
    program.pipe(
      Effect.provide(
        Context.make(SessionStore, memorySessionStore()).pipe(
          Context.add(UserStore, memoryUserStore(table)),
          Context.add(OneTimeTokenStore, oneTimeTokenStore(MutableHashMap.empty())),
        ),
      ),
      Effect.provide(Hooks.Default),
      PlatformCrypto.provide,
    ),
  );
};

describe("the cnsa2 digest suite", () => {
  it("issues SHA-384 session ids, and still reads the SHA-256 ones issued before", () =>
    run(
      Effect.gen(function* () {
        const before = yield* makeSessions(sessionConfig);
        const after = yield* cnsa2(makeSessions(sessionConfig));

        const old = yield* before.createSession(user.id);
        expect(old.session.id).toBe(sha256Hex(old.token));
        const fresh = yield* after.createSession(user.id);
        expect(fresh.session.id).toMatch(SHA384_ID);

        expect((yield* after.validateSession(old.token)).session.id).toBe(old.session.id);
        expect((yield* after.validateSession(fresh.token)).session.id).toBe(fresh.session.id);
        // The default profile reads only the digests it writes.
        expectFailTag(
          yield* Effect.exit(before.validateSession(fresh.token)),
          "SessionNotFoundError",
        );

        // Signing out finds the session under the digest it was stored under.
        yield* after.invalidateSession(old.token);
        expectFailTag(yield* Effect.exit(after.validateSession(old.token)), "SessionNotFoundError");
        yield* after.invalidateSession(fresh.token);
        expectFailTag(
          yield* Effect.exit(after.validateSession(fresh.token)),
          "SessionNotFoundError",
        );
      }),
    ));

  it("reads a session once per validation, whichever digest holds it", () =>
    run(
      Effect.gen(function* () {
        const store = yield* SessionStore;
        const reads = { count: 0 };
        const counting: typeof SessionStore.Service = {
          ...store,
          get: (id) => Effect.suspend(() => ((reads.count += 1), store.get(id))),
        };
        const before = yield* Effect.provideService(
          makeSessions(sessionConfig),
          SessionStore,
          counting,
        );
        const after = yield* Effect.provideService(
          cnsa2(makeSessions(sessionConfig)),
          SessionStore,
          counting,
        );
        const old = yield* before.createSession(user.id);
        const fresh = yield* after.createSession(user.id);

        const readsFor = <A, E>(validation: Effect.Effect<A, E>) =>
          Effect.map(
            Effect.andThen(
              Effect.sync(() => (reads.count = 0)),
              validation,
            ),
            () => reads.count,
          );
        expect(yield* readsFor(after.validateSession(fresh.token))).toBe(1);
        // The SHA-384 digest misses, the SHA-256 one finds it: no third read.
        expect(yield* readsFor(after.validateSession(old.token))).toBe(2);
        expect(yield* readsFor(before.validateSession(old.token))).toBe(1);
      }),
    ));

  it("accepts a DPoP-bound session's key proved over any digest of its token", () =>
    run(
      Effect.gen(function* () {
        const sessions = yield* cnsa2(makeSessions(sessionConfig));
        const { token } = yield* sessions.createSession(user.id).pipe(presenting([]));

        const ids = yield* allTokenDigests(token);
        expect((yield* sessions.validateSession(token).pipe(presenting(ids))).user.id).toBe(
          user.id,
        );
        // The SHA-256 digest alone names no session issued under cnsa2.
        const sha256Only = sessions.validateSession(token).pipe(presenting([sha256Hex(token)]));
        expectFailTag(yield* Effect.exit(sha256Only), "SessionNotFoundError");
      }),
    ));

  it("spends a single-use token issued before the switch exactly once", () =>
    run(
      Effect.gen(function* () {
        const before = yield* makeOneTimeTokens({});
        const after = yield* cnsa2(makeOneTimeTokens({}));

        const old = yield* before.generate("subject-1");
        expect((yield* after.verify(old)).subject).toBe("subject-1");
        expectFailTag(yield* Effect.exit(after.verify(old)), "OneTimeTokenError");

        const fresh = yield* after.generate("subject-2");
        expect(Exit.isFailure(yield* Effect.exit(before.verify(fresh)))).toBe(true);
        expect((yield* after.verify(fresh)).subject).toBe("subject-2");
      }),
    ));

  it("stores no SHA-256 digest of a token issued under cnsa2", () => {
    const tokens = MutableHashMap.empty<string, OneTimeTokenRecord>();
    return Effect.runPromise(
      Effect.gen(function* () {
        const service = yield* cnsa2(makeOneTimeTokens({}));
        const token = yield* service.generate("subject");
        const [key] = Array.from(MutableHashMap.keys(tokens));
        expect(key).toMatch(SHA384_ID);
        expect(Option.isNone(MutableHashMap.get(tokens, sha256Hex(token)))).toBe(true);
      }).pipe(
        Effect.provideService(OneTimeTokenStore, oneTimeTokenStore(tokens)),
        PlatformCrypto.provide,
      ),
    );
  });
});
