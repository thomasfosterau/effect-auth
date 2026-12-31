import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { memoryApiKeyStore, memoryEmailPasswordStore } from "./testing/MemoryStores.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { testJwsKeyPair, testSignJws } from "./testing/TestJws.ts";
import { UserNotFoundError } from "./Errors.ts";
import { Hooks } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { UserServiceStore, UserService } from "./User.ts";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import {
  EmailPasswordService,
  EmailPasswordStore,
  exemptFromSecondFactor,
  type SecondFactorGate,
} from "./email/EmailPassword.ts";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import { PasswordHasher } from "./password/Password.ts";
import { EmailVerificationService } from "./email/EmailVerification.ts";
import { PasswordResetService } from "./password/PasswordReset.ts";
import * as HttpServer from "./http/HttpServer.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import { type OAuthCreateUserInput, OAuthUserStore } from "./oauth/OAuth.ts";
import { GoogleOneTapError, GoogleOneTapService, GoogleOneTapNonceStore } from "./GoogleOneTap.ts";
import * as GoogleOneTap from "./GoogleOneTap.ts";
import type * as Types from "./Types.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { globalFetchHttpClient, runPromiseHttp } from "./testing/HttpClient.ts";
import * as Clock from "effect/Clock";
import * as TestClock from "effect/testing/TestClock";
import { atTestEpoch } from "./testing/TestEpoch.ts";

const CLIENT_ID = "client-123.apps.googleusercontent.com";
const JWKS_ENDPOINT = "https://fake-google.test/certs";

// --- A fake Google: an ES256 key + JWT signer + JWKS document -----------------

const { publicKeyJwk, privateKeyPem } = testJwsKeyPair("ES256");
const KID = "test-key-1";
const JWKS = {
  keys: [{ ...publicKeyJwk, kid: KID, alg: "ES256" }],
};

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** A JSON response body, decoded against the shape the test reads from it. */
const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

const NonceDocument = Schema.Struct({
  data: Schema.Struct({ type: Schema.String, id: Schema.String }),
});

const b64 = (value: Schema.Json): string =>
  Buffer.from(encodeJson(value), "utf8").toString("base64url");

const signCredential = (claims: Schema.JsonObject): string => {
  const header = { alg: "ES256", kid: KID, typ: "JWT" };
  const signingInput = `${b64(header)}.${b64(claims)}`;
  const signature = testSignJws("ES256", Buffer.from(signingInput, "utf8"), privateKeyPem);
  return `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
};

/** Hash a nonce the same way GoogleOneTap.ts does (SHA-256 hex). */
const hashNonce = sha256Hex;

const validClaims = (overrides: Schema.JsonObject = {}): Schema.JsonObject =>
  Object.assign(
    {
      iss: "https://accounts.google.com",
      aud: CLIENT_ID,
      sub: "google-user-1",
      email: "alice@gmail.test",
      email_verified: true,
      name: "Alice",
      picture: "https://img.test/alice.png",
      exp: Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000) + 300,
      iat: Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000),
    },
    overrides,
  );

/** Swap `globalThis.fetch` for a canned JWKS response while `thunk` runs. */
const withJwks = async <A>(thunk: () => Promise<A>): Promise<A> => {
  const original = globalThis.fetch;
  globalThis.fetch = () => Promise.resolve(Response.json(JWKS));
  return new Promise<A>((resolve) => resolve(thunk())).finally(() => {
    globalThis.fetch = original;
  });
};

// ---------------------------------------------------------------------------
// In-memory nonce store for tests
// ---------------------------------------------------------------------------

const makeMemoryNonceStore = (): typeof GoogleOneTapNonceStore.Service => {
  const store = MutableHashMap.empty<string, { expiresAt: DateTime.Utc }>();
  return {
    create: (nonce, expiresAt) =>
      Effect.sync(() => {
        MutableHashMap.set(store, nonce, { expiresAt });
      }),
    consume: (nonce) =>
      Effect.sync(() => {
        const found = MutableHashMap.get(store, nonce);
        MutableHashMap.remove(store, nonce);
        return found;
      }),
  };
};

// --- Service-level tests --------------------------------------------------------

const makeStores = () => {
  const users = MutableHashMap.empty<string, Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const identifiers = memoryIdentifierStore(identifierRecords);
  let userSeq = 0;
  /** The `identifier` each `createUser` call was given. */
  const createdWith: Array<OAuthCreateUserInput["identifier"]> = [];

  const userStore: typeof OAuthUserStore.Service = {
    getUser: (userId) => {
      const orUndefined = Option.getOrUndefined(MutableHashMap.get(users, userId));
      return orUndefined
        ? Effect.succeed(orUndefined)
        : Effect.fail(new UserNotFoundError({ message: "nf", userId }));
    },
    createUser: (input) =>
      Effect.gen(function* () {
        createdWith.push(input.identifier);
        const now = yield* DateTime.now;

        const user: Types.User = {
          id: `u${++userSeq}`,
          ...(input.name !== undefined && { name: input.name }),
          ...(input.image !== undefined && { image: input.image }),
          createdAt: now,
          updatedAt: now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        return { user, created: true };
      }),
  };
  const coreUserStore: typeof UserStore.Service = {
    get: (userId) => Effect.sync(() => MutableHashMap.get(users, userId)),
  };
  const sessionsCleared: Array<string> = [];
  const sessionManager: typeof SessionService.Service = {
    createSession: (userId) =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;

        return {
          session: {
            id: `s-${userId}`,
            userId,
            expiresAt: DateTime.add(now, { milliseconds: 3600_000 }),
            createdAt: now,
            lastActivityAt: now,
            attributes: {},
          },
          token: `token-${userId}`,
        };
      }),
    validateSession: () => Effect.die("unused"),
    invalidateSession: () => Effect.die("unused"),
    invalidateUserSessions: (userId) => Effect.sync(() => void sessionsCleared.push(userId)),
    listSessions: () => Effect.succeed([]),
    revokeSessionById: () => Effect.succeed(false),
    revokeOtherSessions: () => Effect.void,
    setSessionAttributes: () => Effect.die("unused"),
  };

  const nonceStore = makeMemoryNonceStore();
  const passwordHashes = MutableHashMap.empty<string, string>();

  const layer = Layer.mergeAll(
    Layer.succeed(OAuthUserStore)(userStore),
    Layer.succeed(IdentifierStore)(identifiers),
    Layer.succeed(UserStore)(coreUserStore),
    Layer.succeed(SessionService)(sessionManager),
    Layer.succeed(EmailPasswordStore)(
      memoryEmailPasswordStore({ users: MutableHashMap.empty(), passwordHashes }),
    ),
    Layer.succeed(GoogleOneTapNonceStore)(nonceStore),
    Hooks.Default,
    PlatformCrypto.layer,
  );
  return { layer, users, identifiers, createdWith, nonceStore, passwordHashes, sessionsCleared };
};

describe("GoogleOneTapService", () => {
  const config = { clientId: CLIENT_ID, jwksEndpoint: JWKS_ENDPOINT };

  it("verifies a credential and provisions the user once", async () => {
    const { layer, users, identifiers, createdWith, nonceStore } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));

    const nonce1 = "test-nonce-1";
    const nonce2 = "test-nonce-2";
    await Effect.runPromise(
      Effect.all(
        [
          nonceStore.create(
            hashNonce(nonce1),
            DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
          ),
          nonceStore.create(
            hashNonce(nonce2),
            DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
          ),
        ],
        { concurrency: 1 },
      ),
    );

    const { first, second } = await withJwks(() =>
      Effect.runPromise(
        Effect.gen(function* () {
          const firstSignIn = yield* service.signIn(
            signCredential(validClaims({ nonce: hashNonce(nonce1) })),
            nonce1,
          );
          const secondSignIn = yield* service.signIn(
            signCredential(validClaims({ nonce: hashNonce(nonce2) })),
            nonce2,
          );

          return { first: firstSignIn, second: secondSignIn };
        }).pipe(Effect.provide(layer)),
      ),
    );

    expect(first.isNewUser).toBe(true);
    const emailIdentifier = await Effect.runPromise(
      identifiers.getByValue("email", "alice@gmail.test"),
    );
    expect(Option.getOrUndefined(emailIdentifier)?.userId).toBe(first.user.id);
    expect(Option.getOrUndefined(emailIdentifier)?.verified).toBe(true);
    // The store was handed the address to create the user with.
    expect(createdWith).toEqual([
      {
        type: "email",
        value: "alice@gmail.test",
        verified: true,
        verifiedAt: expect.objectContaining({ _tag: "Utc" }),
      },
    ]);
    expect(first.user.name).toBe("Alice");
    expect(first.session?.userId).toBe(first.user.id);
    expect(first.claims["sub"]).toBe("google-user-1");
    expect(second.isNewUser).toBe(false);
    expect(second.user.id).toBe(first.user.id);
    expect(MutableHashMap.size(users)).toBe(1);
  });

  it("answers a second-factor challenge for an enrolled user unless One Tap is exempt", async () => {
    const { layer, nonceStore } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));
    const challenged: Array<string> = [];
    const signIn = (nonce: string, gate: Layer.Layer<SecondFactorGate>) =>
      Effect.gen(function* () {
        yield* nonceStore.create(
          hashNonce(nonce),
          DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
        );
        return yield* service.signIn(
          signCredential(validClaims({ nonce: hashNonce(nonce) })),
          nonce,
        );
      }).pipe(Effect.provide(Layer.merge(layer, gate)));

    const gated = await withJwks(() =>
      Effect.runPromise(signIn("test-nonce-gated", enrolledGate(challenged))),
    );
    expect(gated.secondFactor).toEqual(testChallenge);
    expect(gated.session).toBeUndefined();
    expect(challenged).toEqual([gated.user.id]);

    const exempt = await withJwks(() =>
      Effect.runPromise(
        signIn(
          "test-nonce-exempt",
          Layer.merge(enrolledGate(challenged), exemptFromSecondFactor("google-one-tap")),
        ),
      ),
    );
    expect(exempt.secondFactor).toBeUndefined();
    expect(exempt.session?.userId).toBe(gated.user.id);
  });

  it("accepts the bare `accounts.google.com` issuer", async () => {
    const { layer, identifiers, nonceStore } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));
    const nonce = "test-nonce-bare-iss";
    await Effect.runPromise(
      nonceStore.create(
        hashNonce(nonce),
        DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
      ),
    );
    const result = await withJwks(() =>
      Effect.runPromise(
        service
          .signIn(
            signCredential(validClaims({ iss: "accounts.google.com", nonce: hashNonce(nonce) })),
            nonce,
          )
          .pipe(Effect.provide(layer)),
      ),
    );
    const emailIdentifier = await Effect.runPromise(
      identifiers.getByValue("email", "alice@gmail.test"),
    );
    expect(Option.getOrUndefined(emailIdentifier)?.userId).toBe(result.user.id);
  });

  it.effect(
    "rejects wrong audience, wrong issuer, expiry, unverified email, and bad signatures",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const { layer, nonceStore } = makeStores();
        const service = yield* Effect.provide(
          GoogleOneTap.make(config),
          Layer.merge(layer, globalFetchHttpClient),
        );
        const now = yield* Clock.currentTimeMillis;
        const nowSec = Math.floor(now / 1000);
        const expiresAt = DateTime.add(DateTime.makeUnsafe(now), { milliseconds: 60_000 });
        const nonces = ["n1", "n2", "n3", "n4", "n5"] as const;
        const claimsAtTestClock = (overrides: Schema.JsonObject = {}) =>
          validClaims(Object.assign({ exp: nowSec + 300, iat: nowSec }, overrides));
        const cases: ReadonlyArray<readonly [string, string]> = [
          [
            signCredential(claimsAtTestClock({ aud: "someone-else", nonce: hashNonce(nonces[0]) })),
            nonces[0],
          ],
          [
            signCredential(
              claimsAtTestClock({ iss: "https://evil.test", nonce: hashNonce(nonces[1]) }),
            ),
            nonces[1],
          ],
          [
            signCredential(claimsAtTestClock({ exp: nowSec - 10, nonce: hashNonce(nonces[2]) })),
            nonces[2],
          ],
          [
            signCredential(
              claimsAtTestClock({ email_verified: false, nonce: hashNonce(nonces[3]) }),
            ),
            nonces[3],
          ],
          [
            `${signCredential(claimsAtTestClock({ nonce: hashNonce(nonces[4]) })).slice(0, -8)}AAAAAAAA`,
            nonces[4],
          ],
        ];

        const original = globalThis.fetch;
        globalThis.fetch = () => Promise.resolve(Response.json(JWKS));
        const errors = yield* Effect.forEach(
          cases,
          ([credential, nonce]) =>
            Effect.gen(function* () {
              yield* nonceStore.create(hashNonce(nonce), expiresAt);
              return yield* Effect.flip(
                service.signIn(credential, nonce).pipe(Effect.provide(layer)),
              );
            }),
          { concurrency: 1 },
        ).pipe(
          Effect.ensuring(
            Effect.sync(() => {
              globalThis.fetch = original;
            }),
          ),
        );
        expect(errors).toHaveLength(cases.length);
        Array.forEach(errors, (err) => expect(err).toBeInstanceOf(GoogleOneTapError));
      }),
  );

  it("clears a squatter's password, sessions and credentials when Google proves the address", async () => {
    const { layer, users, identifiers, nonceStore, passwordHashes, sessionsCleared } = makeStores();
    // A squatter signed up with the address and a password they know; it was
    // never verified.
    const now = DateTime.nowUnsafe();
    MutableHashMap.set(users, "user-squat", {
      id: "user-squat",
      createdAt: now,
      updatedAt: now,
      attributes: {},
    });
    await Effect.runPromise(
      identifiers.create(
        makeIdentifier({
          userId: "user-squat",
          type: "email",
          value: "alice@gmail.test",
          now: DateTime.nowUnsafe(),
        }),
      ),
    );
    MutableHashMap.set(passwordHashes, "user-squat", "squatter-hash");

    // The squatter also minted an API key, which the first proof removes.
    const apiKeys = memoryApiKeyStore();
    await Effect.runPromise(
      apiKeys.create({
        id: "squatter-key",
        start: "abcdef",
        keyHash: "squatter-key-hash",
        userId: "user-squat",
        enabled: true,
        metadata: {},
        createdAt: DateTime.makeUnsafe(0),
        updatedAt: DateTime.makeUnsafe(0),
      }),
    );

    const service = await runPromiseHttp(
      Effect.provide(
        GoogleOneTap.make(config).pipe(Effect.provideService(ApiKeyStore, apiKeys)),
        layer,
      ),
    );
    const nonce = "squat-nonce";
    await Effect.runPromise(
      nonceStore.create(
        hashNonce(nonce),
        DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
      ),
    );
    const result = await withJwks(() =>
      Effect.runPromise(
        service
          .signIn(signCredential(validClaims({ nonce: hashNonce(nonce) })), nonce)
          .pipe(Effect.provide(layer)),
      ),
    );

    expect(result.user.id).toBe("user-squat");
    expect(MutableHashMap.has(passwordHashes, "user-squat")).toBe(false);
    expect(sessionsCleared).toEqual(["user-squat"]);
    const identifier = await Effect.runPromise(identifiers.getByValue("email", "alice@gmail.test"));
    expect(await Effect.runPromise(apiKeys.listByUserId("user-squat"))).toEqual([]);
    expect(Option.getOrUndefined(identifier)?.verified).toBe(true);
  });

  it("rejects a replayed id_token (nonce already consumed)", async () => {
    const { layer, nonceStore } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));
    const nonce = "replay-nonce";
    await Effect.runPromise(
      nonceStore.create(
        hashNonce(nonce),
        DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
      ),
    );

    const credential = signCredential(validClaims({ nonce: hashNonce(nonce) }));

    // First sign-in succeeds and consumes the nonce
    await withJwks(() =>
      Effect.runPromise(service.signIn(credential, nonce).pipe(Effect.provide(layer))),
    );

    // Second attempt with the same credential + nonce is rejected
    const err = await withJwks(() =>
      Effect.runPromise(Effect.flip(service.signIn(credential, nonce)).pipe(Effect.provide(layer))),
    );
    assert.instanceOf(err, GoogleOneTapError);
    expect(err.message).toMatch(/unknown|already.used/i);
  });

  it("signs in one of concurrent requests presenting one credential and nonce", async () => {
    const { layer, nonceStore } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));
    const nonce = "racing-nonce";
    await Effect.runPromise(
      nonceStore.create(
        hashNonce(nonce),
        DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
      ),
    );
    const credential = signCredential(validClaims({ nonce: hashNonce(nonce) }));

    const results = await withJwks(() =>
      Effect.runPromise(
        Effect.all(
          [
            Effect.result(service.signIn(credential, nonce)),
            Effect.result(service.signIn(credential, nonce)),
          ],
          { concurrency: "unbounded" },
        ).pipe(Effect.provide(layer)),
      ),
    );
    expect(results.filter(Result.isSuccess)).toHaveLength(1);
  });

  it.effect("stores a nonce under its digest, never the raw value", () =>
    Effect.gen(function* () {
      const { layer, nonceStore } = makeStores();
      const service = yield* Effect.promise(() =>
        runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer)),
      );
      const nonce = yield* service.createNonce.pipe(Effect.provide(layer));
      expect(Option.isNone(yield* nonceStore.consume(nonce))).toBe(true);
      expect(Option.isSome(yield* nonceStore.consume(hashNonce(nonce)))).toBe(true);
    }),
  );

  it("rejects a nonce that was never issued", async () => {
    const { layer } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));
    const nonce = "never-issued";
    const credential = signCredential(validClaims({ nonce: hashNonce(nonce) }));

    const err = await withJwks(() =>
      Effect.runPromise(Effect.flip(service.signIn(credential, nonce)).pipe(Effect.provide(layer))),
    );
    assert.instanceOf(err, GoogleOneTapError);
    expect(err.message).toMatch(/unknown|already.used/i);
  });

  it.effect("accepts a nonce at expiry and rejects it 1 ms later", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const { layer, nonceStore } = makeStores();
      const service = yield* Effect.provide(
        GoogleOneTap.make(config),
        Layer.merge(layer, globalFetchHttpClient),
      );
      const nonce = "expiry-boundary-nonce";
      const now = yield* Clock.currentTimeMillis;
      const nowSec = Math.floor(now / 1000);
      const expiresAt = DateTime.makeUnsafe(now);
      yield* nonceStore.create(hashNonce(nonce), expiresAt);
      const credential = signCredential(
        validClaims({ exp: nowSec + 300, iat: nowSec, nonce: hashNonce(nonce) }),
      );

      const original = globalThis.fetch;
      globalThis.fetch = () => Promise.resolve(Response.json(JWKS));
      const { atExpiry, expired } = yield* Effect.gen(function* () {
        const atExpiryResult = yield* service.signIn(credential, nonce).pipe(Effect.provide(layer));
        yield* nonceStore.create(hashNonce(nonce), expiresAt);
        yield* TestClock.adjust("1 millis");
        const expiredResult = yield* Effect.flip(
          service.signIn(credential, nonce).pipe(Effect.provide(layer)),
        );

        return { atExpiry: atExpiryResult, expired: expiredResult };
      }).pipe(
        Effect.ensuring(
          Effect.sync(() => {
            globalThis.fetch = original;
          }),
        ),
      );
      expect(atExpiry.user.id).toBe("u1");
      assert.instanceOf(expired, GoogleOneTapError);
      expect(expired.message).toMatch(/expired/i);
    }),
  );

  it("rejects when nonce in id_token does not match the supplied nonce", async () => {
    const { layer, nonceStore } = makeStores();
    const service = await runPromiseHttp(Effect.provide(GoogleOneTap.make(config), layer));
    const nonce = "correct-nonce";
    await Effect.runPromise(
      nonceStore.create(
        hashNonce(nonce),
        DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
      ),
    );

    // Token signed with a different nonce hash
    const credential = signCredential(validClaims({ nonce: hashNonce("wrong-nonce") }));

    const err = await withJwks(() =>
      Effect.runPromise(Effect.flip(service.signIn(credential, nonce)).pipe(Effect.provide(layer))),
    );
    expect(err).toBeInstanceOf(GoogleOneTapError);
  });
});

// --- HTTP layer ------------------------------------------------------------------

const makeHttpFixture = () => {
  const usersById = MutableHashMap.empty<string, Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const identifierStore = memoryIdentifierStore(identifierRecords);
  const sessions = MutableHashMap.empty<string, Types.Session>();
  let userSeq = 0;

  const oauthUserStore: typeof OAuthUserStore.Service = {
    getUser: (userId) => {
      const orUndefined = Option.getOrUndefined(MutableHashMap.get(usersById, userId));
      return orUndefined
        ? Effect.succeed(orUndefined)
        : Effect.fail(new UserNotFoundError({ message: "nf", userId }));
    },
    createUser: (input) =>
      Effect.sync(() => {
        const now = DateTime.nowUnsafe();
        const user: Types.User = {
          id: `u${++userSeq}`,
          ...(input.name !== undefined && { name: input.name }),
          ...(input.image !== undefined && { image: input.image }),
          createdAt: now,
          updatedAt: now,
          attributes: {},
        };
        MutableHashMap.set(usersById, user.id, user);
        return { user, created: true };
      }),
  };
  const userStore = {
    get: (userId: string) => Effect.sync(() => MutableHashMap.get(usersById, userId)),
  };
  const userServiceStore = {
    get: userStore.get,
    update: (user: Types.User) =>
      Effect.sync(() => (MutableHashMap.set(usersById, user.id, user), user)),
    ...memoryUserUpdates(usersById),
    delete: () => Effect.void,
  };
  const sessionStore: typeof SessionStore.Service = {
    create: (state: Types.Session) =>
      Effect.sync(() => (MutableHashMap.set(sessions, state.id, state), state)),
    get: (id: string) => Effect.sync(() => MutableHashMap.get(sessions, id)),
    update: (state: Types.Session) =>
      Effect.sync(() => (MutableHashMap.set(sessions, state.id, state), state)),
    setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
      memorySessionStore(sessions).setAttributes(sessionId, update),
    touch: (sessionId: string, touch: SessionTouch) =>
      memorySessionStore(sessions).touch(sessionId, touch),
    delete: (id: string) => Effect.sync(() => void MutableHashMap.remove(sessions, id)),
    deleteByUserId: () => Effect.void,
    listByUserId: () => Effect.succeed([]),
  };

  const nonceStore = makeMemoryNonceStore();

  const sessionServiceLayer = SessionService.layer({
    sessionExpiresIn: { activePeriod: 3600_000, idlePeriod: 3600_000 },
  }).pipe(
    Layer.provide(
      Layer.mergeAll(
        Layer.succeed(SessionStore)(sessionStore),
        Layer.succeed(UserStore)(userStore),
        Hooks.Default,
      ),
    ),
  );

  // SAFETY: the `undefined` services complete `AuthServices` for
  // `HttpServer.make`; no One Tap route these tests drive calls them.
  const base = Layer.mergeAll(
    sessionServiceLayer,
    UserService.layer().pipe(Layer.provide(Layer.succeed(UserServiceStore)(userServiceStore))),
    Layer.succeed(UserServiceStore)(userServiceStore),
    Layer.succeed(IdentifierStore)(identifierStore),
    Hooks.Default,
    Layer.mock(AuthLifecycleService, {}),
    Layer.mock(EmailPasswordService, {}),
    Layer.mock(PasswordHasher, { algorithm: "unused" }),
    Layer.mock(EmailVerificationService, {}),
    Layer.mock(PasswordResetService, {}),
  );

  const oneTapDeps = Layer.mergeAll(
    Layer.succeed(OAuthUserStore)(oauthUserStore),
    Layer.succeed(IdentifierStore)(identifierStore),
    Layer.succeed(UserStore)(userStore),
    Layer.succeed(GoogleOneTapNonceStore)(nonceStore),
    Layer.succeed(EmailPasswordStore)(memoryEmailPasswordStore()),
    sessionServiceLayer,
  );

  const oneTapLayer = Layer.mergeAll(
    GoogleOneTapService.layer({ clientId: CLIENT_ID, jwksEndpoint: JWKS_ENDPOINT }).pipe(
      Layer.provide([oneTapDeps, globalFetchHttpClient]),
    ),
    Layer.succeed(OAuthUserStore)(oauthUserStore),
    Layer.succeed(GoogleOneTapNonceStore)(nonceStore),
  );

  return {
    handler: HttpServer.make({
      services: Layer.mergeAll(base, oneTapLayer),
      cookie: { secure: false, lastLoginMethod: true },
      ipRateLimit: false,
    }).handler,
    handlerWithoutOneTap: HttpServer.make({
      services: base,
      cookie: { secure: false },
      ipRateLimit: false,
    }).handler,
    nonceStore,
  };
};

/** `POST /google-one-tap-nonces`: mint a nonce. */
const nonceRequest = (): Request =>
  new Request("http://test/google-one-tap-nonces", { method: "POST" });

/** `POST /sessions` with a `google-one-tap` credential. */
const signInRequest = (idToken: string, nonce: string): Request =>
  new Request("http://test/sessions", {
    method: "POST",
    headers: { "content-type": "application/vnd.api+json" },
    body: encodeJson({
      data: {
        type: "sessions",
        attributes: { credential: { method: "google-one-tap", idToken, nonce } },
      },
    }),
  });

/** The nonce a `google-one-tap-nonces` document carries as its id. */
const nonceOf = async (response: Response): Promise<string> =>
  (await jsonBody(response, NonceDocument)).data.id;

describe("HTTP Google One Tap endpoint", () => {
  it.effect("POST /google-one-tap-nonces returns a nonce", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const res = yield* Effect.promise(() => fx.handler(nonceRequest()));
      expect(res.status).toBe(201);
      // The single-use nonce is this caller's alone.
      expect(res.headers.get("cache-control")).toBe("no-store");
      const body = yield* Effect.promise(() => jsonBody(res, NonceDocument));
      expect(body.data.type).toBe("google-one-tap-nonces");
      expect(Predicate.isString(body.data.id)).toBe(true);
      expect(body.data.id.length).toBeGreaterThan(0);
    }),
  );

  it("signs in with a valid credential + nonce and sets cookies", async () => {
    const fx = makeHttpFixture();

    // Obtain a server-issued nonce
    const nonce = await nonceOf(await fx.handler(nonceRequest()));

    const res = await withJwks(() =>
      fx.handler(signInRequest(signCredential(validClaims({ nonce: hashNonce(nonce) })), nonce)),
    );
    expect(res.status).toBe(201);
    const body = await jsonBody(
      res,
      Schema.Struct({
        included: Schema.Array(
          Schema.Struct({ attributes: Schema.Struct({ email: Schema.String }) }),
        ),
      }),
    );
    expect(body.included[0]?.attributes.email).toBe("alice@gmail.test");
    const cookies = res.headers.getSetCookie();
    expect(cookies.some((cooky) => cooky.startsWith("conduit_session="))).toBe(true);
    expect(cookies.some((cooky) => cooky.startsWith("conduit_session_last_method=google"))).toBe(
      true,
    );
  });

  it("answers 401 for an invalid credential", async () => {
    const fx = makeHttpFixture();
    const nonce = await nonceOf(await fx.handler(nonceRequest()));

    const res = await withJwks(() =>
      fx.handler(
        signInRequest(
          signCredential(validClaims({ aud: "someone-else", nonce: hashNonce(nonce) })),
          nonce,
        ),
      ),
    );
    expect(res.status).toBe(401);
  });

  it("answers 401 for a replayed credential (nonce already used)", async () => {
    const fx = makeHttpFixture();
    const nonce = await nonceOf(await fx.handler(nonceRequest()));
    const credential = signCredential(validClaims({ nonce: hashNonce(nonce) }));

    // First sign-in consumes the nonce
    const first = await withJwks(() => fx.handler(signInRequest(credential, nonce)));
    expect(first.status).toBe(201);

    // Replay with the same credential and nonce is rejected
    const replay = await withJwks(() => fx.handler(signInRequest(credential, nonce)));
    expect(replay.status).toBe(401);
  });

  it.effect("returns 404 when One Tap is not configured", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const res = yield* Effect.promise(() => fx.handlerWithoutOneTap(signInRequest("x", "y")));
      expect(res.status).toBe(404);
    }),
  );
});
