import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Struct from "effect/Struct";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { UsernameService, UsernameError, type UsernameConfig } from "./Username.ts";
import {
  type AuthResult,
  type EmailPasswordConfig,
  EmailPasswordService,
  EmailPasswordStore,
  SecondFactorGate,
} from "./email/EmailPassword.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
  type IdentifierType,
} from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import * as Password from "./password/Password.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { Hooks } from "./Hooks.ts";
import type * as Types from "./Types.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";

const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
const sessionConfig: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: 1000 * 60 * 60, idlePeriod: 1000 * 60 * 60 },
};

// Shared in-memory state, reset per test. Login handles (emails, usernames)
// live in the identifier store now, not on the user record.
const usersById = MutableHashMap.empty<string, Types.User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const passwordHashes = MutableHashMap.empty<string, string>();
const sessions = MutableHashMap.empty<string, Types.Session>();
let seq = 0;

const identifierStore = memoryIdentifierStore(identifierRecords);

const findIdentifier = (type: IdentifierType, value: string): Option.Option<Identifier> =>
  Array.findFirst(
    MutableHashMap.values(identifierRecords),
    (record) => record.type === type && record.value === value,
  );

const emailPasswordStore: typeof EmailPasswordStore.Service = {
  createUser: (input) =>
    Effect.sync(() => {
      const now = DateTime.nowUnsafe();
      const user: Types.User = {
        id: `user-${++seq}`,
        ...(input.name !== undefined && { name: input.name }),
        createdAt: now,
        updatedAt: now,
        attributes: input.attributes ?? {},
      };
      MutableHashMap.set(usersById, user.id, user);
      return { user, created: true };
    }),
  getPasswordHash: (userId) => Effect.sync(() => MutableHashMap.get(passwordHashes, userId)),
  clearPasswordHash: (userId: string) =>
    Effect.sync(() => void MutableHashMap.remove(passwordHashes, userId)),
  setPasswordHash: (userId, hash) =>
    Effect.sync(() => void MutableHashMap.set(passwordHashes, userId, hash)),
};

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
  get: (userId) => Effect.sync(() => MutableHashMap.get(usersById, userId)),
};

const hasherLayer = Layer.succeed(PasswordHasher)(hasher);

// Stage 0: raw stores + hasher + Hooks (no construction-time deps of their own).
const storesLayer = Layer.mergeAll(
  Layer.succeed(IdentifierStore)(identifierStore),
  Layer.succeed(EmailPasswordStore)(emailPasswordStore),
  Layer.succeed(SessionStore)(sessionStore),
  Layer.succeed(UserStore)(userStore),
  hasherLayer,
  Hooks.Default,
);

// Stage 1: SessionService.layer needs SessionStore | UserStore | Hooks.
const sessionServiceLayer = SessionService.layer(sessionConfig).pipe(Layer.provide(storesLayer));

const stage1 = Layer.mergeAll(storesLayer, sessionServiceLayer);

// Stage 2: EmailPasswordService.layer needs EmailPasswordStore | IdentifierStore |
// UserStore | PasswordHasher | SessionService | Hooks, all now available from stage1.
const emailPasswordServiceLayer = EmailPasswordService.layer({}).pipe(Layer.provide(stage1));

const baseDeps = Layer.mergeAll(stage1, emailPasswordServiceLayer);

const gate = (required: boolean): typeof SecondFactorGate.Service => ({
  required: () => Effect.succeed(required),
  begin: () =>
    Effect.succeed({
      token: "2fa-token",
      expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
    }),
});

type UsernameDeps =
  | IdentifierStore
  | UserStore
  | EmailPasswordService
  | EmailPasswordStore
  | PasswordHasher
  | SessionService
  | Hooks;

const run = <A, E>(
  transform: (svc: typeof UsernameService.Service) => Effect.Effect<A, E, UsernameDeps>,
  opts?: { config?: UsernameConfig; gate?: typeof SecondFactorGate.Service },
) => {
  // UsernameService.layer needs IdentifierStore | UserStore | EmailPasswordService |
  // EmailPasswordStore | PasswordHasher | SessionService | Hooks at construction time —
  // all satisfied by baseDeps.
  const usernameLayer = UsernameService.layer(opts?.config).pipe(Layer.provide(baseDeps));
  const layer = opts?.gate
    ? Layer.mergeAll(usernameLayer, baseDeps, Layer.succeed(SecondFactorGate)(opts.gate))
    : Layer.mergeAll(usernameLayer, baseDeps);
  return Effect.runPromise(
    Effect.gen(function* () {
      const svc = yield* UsernameService;
      return yield* transform(svc);
    }).pipe(Effect.provide(layer)),
  );
};

describe("UsernameService", () => {
  beforeEach(() => {
    MutableHashMap.clear(usersById);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    seq = 0;
  });

  it.effect("signs up, normalizing and reserving the username", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "Alice_01",
            email: "alice@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      // Usernames carry no external proof-of-ownership: created verified.
      expect(findIdentifier("username", "alice_01")).toEqual(
        Option.some(expect.objectContaining({ userId: result.user.id, verified: true })),
      );
      expect(result.session).toBeDefined();
    }),
  );

  it.effect("never stores a role, a ban or a SCIM key from the sign-up's attributes", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "mallory",
            email: "mallory@example.com",
            password: "password-123-strong",
            attributes: { role: "admin", banned: false, scimExternalId: "idp-1", plan: "pro" },
          }),
        ),
      );
      expect(result.user.attributes).toEqual({ plan: "pro" });
      expect(
        Option.getOrUndefined(MutableHashMap.get(usersById, result.user.id))?.attributes,
      ).toEqual({ plan: "pro" });
    }),
  );

  it.effect("rejects a duplicate username (case-insensitive)", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "bob",
            email: "bob@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      const err = yield* Effect.promise(() =>
        run((svc) =>
          Effect.flip(
            svc.signUp({
              username: "BOB",
              email: "bob2@example.com",
              password: "password-123-strong",
            }),
          ),
        ),
      );
      expect(err).toBeInstanceOf(UsernameError);
    }),
  );

  it.effect("rejects an invalid username (charset / length)", () =>
    Effect.gen(function* () {
      const bad = yield* Effect.promise(() =>
        run((svc) =>
          Effect.flip(
            svc.signUp({
              username: "a b!",
              email: "x@example.com",
              password: "password-123-strong",
            }),
          ),
        ),
      );
      expect(bad).toBeInstanceOf(UsernameError);
      const short = yield* Effect.promise(() =>
        run((svc) =>
          Effect.flip(
            svc.signUp({ username: "ab", email: "y@example.com", password: "password-123-strong" }),
          ),
        ),
      );
      expect(short).toBeInstanceOf(UsernameError);
    }),
  );

  it.effect("signs in with the correct password", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "carol",
            email: "carol@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      const result = yield* Effect.promise(() =>
        run((svc) => svc.signIn({ username: "Carol", password: "password-123-strong" })),
      );
      expect(result.session).toBeDefined();
      expect(result.identifier).toEqual({ type: "username", value: "carol" });
      expect(Option.map(findIdentifier("username", "carol"), (found) => found.userId)).toEqual(
        Option.some(result.user.id),
      );
    }),
  );

  it.effect("returns a uniform error for a wrong password or unknown username", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "dave",
            email: "dave@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      const wrong = yield* Effect.promise(() =>
        run((svc) => Effect.flip(svc.signIn({ username: "dave", password: "nope" }))),
      );
      const unknown = yield* Effect.promise(() =>
        run((svc) =>
          Effect.flip(svc.signIn({ username: "ghost", password: "password-123-strong" })),
        ),
      );
      expect(wrong._tag).toBe("InvalidCredentialsError");
      expect(unknown._tag).toBe("InvalidCredentialsError");
    }),
  );

  it.effect("honours the second-factor gate", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "erin",
            email: "erin@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      const result = yield* Effect.promise(() =>
        run((svc) => svc.signIn({ username: "erin", password: "password-123-strong" }), {
          gate: gate(true),
        }),
      );
      expect(result.secondFactor).toBeDefined();
      expect(result.session).toBeUndefined();
    }),
  );

  it.effect("blocks sign-in when email is unverified and requireEmailVerification is enabled", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "hector",
            email: "hector@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      const err = yield* Effect.promise(() =>
        run(
          (svc) => Effect.flip(svc.signIn({ username: "hector", password: "password-123-strong" })),
          { config: { requireEmailVerification: true } },
        ),
      );
      expect(err._tag).toBe("EmailNotVerifiedError");

      // Once the email identifier is marked verified the same credentials succeed.
      const stored = findIdentifier("email", "hector@example.com");
      assert(Option.isSome(stored), "sign-up stored the email identifier");
      const emailIdentifier = stored.value;
      MutableHashMap.set(identifierRecords, emailIdentifier.id, {
        ...emailIdentifier,
        verified: true,
        verifiedAt: yield* DateTime.now,
      });
      const result = yield* Effect.promise(() =>
        run((svc) => svc.signIn({ username: "hector", password: "password-123-strong" }), {
          config: { requireEmailVerification: true },
        }),
      );
      expect(result.session).toBeDefined();
    }),
  );

  it.effect("calls passwordHasher.verify even for an unknown username (constant-work)", () =>
    Effect.gen(function* () {
      let verifyCalls = 0;
      const realHasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const spyHasher: typeof PasswordHasher.Service = {
        algorithm: realHasher.algorithm,
        hash: (password) => realHasher.hash(password),
        verify: (password, hash) => {
          verifyCalls++;
          return realHasher.verify(password, hash);
        },
      };

      const spyHasherLayer = Layer.succeed(PasswordHasher)(spyHasher);

      const spyStoresLayer = Layer.mergeAll(
        Layer.succeed(IdentifierStore)(identifierStore),
        Layer.succeed(EmailPasswordStore)(emailPasswordStore),
        Layer.succeed(SessionStore)(sessionStore),
        Layer.succeed(UserStore)(userStore),
        spyHasherLayer,
        Hooks.Default,
      );

      const spySessionServiceLayer = SessionService.layer(sessionConfig).pipe(
        Layer.provide(spyStoresLayer),
      );

      const spyStage1 = Layer.mergeAll(spyStoresLayer, spySessionServiceLayer);

      const spyEmailPasswordServiceLayer = EmailPasswordService.layer({}).pipe(
        Layer.provide(spyStage1),
      );

      const spyDeps = Layer.mergeAll(spyStage1, spyEmailPasswordServiceLayer);

      const err = yield* Effect.gen(function* () {
        const svc = yield* UsernameService;
        return yield* Effect.flip(svc.signIn({ username: "ghost", password: "any-password" }));
      }).pipe(
        Effect.provide(
          Layer.mergeAll(UsernameService.layer().pipe(Layer.provide(spyDeps)), spyDeps),
        ),
      );

      expect(err._tag).toBe("InvalidCredentialsError");
      expect(verifyCalls).toBeGreaterThanOrEqual(1);
    }),
  );

  it.effect("updates a username with uniqueness enforced", () =>
    Effect.gen(function* () {
      const authResult = yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "frank",
            email: "frank@example.com",
            password: "password-123-strong",
          }),
        ),
      );
      yield* Effect.promise(() =>
        run((svc) =>
          svc.signUp({
            username: "grace",
            email: "grace@example.com",
            password: "password-123-strong",
          }),
        ),
      );

      // Taking another user's username fails.
      const clash = yield* Effect.promise(() =>
        run((svc) => Effect.flip(svc.updateUsername(authResult.user.id, "grace"))),
      );
      expect(clash).toBeInstanceOf(UsernameError);

      // Changing to a free username succeeds and drops the old identifier.
      yield* Effect.promise(() => run((svc) => svc.updateUsername(authResult.user.id, "franklin")));
      expect(Option.map(findIdentifier("username", "franklin"), (found) => found.userId)).toEqual(
        Option.some(authResult.user.id),
      );
      expect(findIdentifier("username", "frank")).toEqual(Option.none());
    }),
  );
});

const claimEmail = (userId: string, email: string): void => {
  const identifier = makeIdentifier({
    userId,
    type: "email",
    value: email,
    verified: false,
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifierRecords, identifier.id, identifier);
};

/**
 * Run `transform` against a `UsernameService` over an `EmailPasswordService` with
 * `antiEnumeration`, its store and hasher replaceable.
 */
const runAntiEnumeration = <A, E>(
  transform: (svc: typeof UsernameService.Service) => Effect.Effect<A, E, UsernameDeps>,
  opts: {
    readonly store?: typeof EmailPasswordStore.Service;
    readonly identifiers?: typeof IdentifierStore.Service;
    readonly hasher?: typeof PasswordHasher.Service;
    readonly emailPassword?: EmailPasswordConfig;
    readonly decorate?: (
      service: typeof EmailPasswordService.Service,
    ) => typeof EmailPasswordService.Service;
  } = {},
) => {
  const stores = Layer.mergeAll(
    Layer.succeed(IdentifierStore)(opts.identifiers ?? identifierStore),
    Layer.succeed(EmailPasswordStore)(opts.store ?? emailPasswordStore),
    Layer.succeed(SessionStore)(sessionStore),
    Layer.succeed(UserStore)(userStore),
    Layer.succeed(PasswordHasher)(opts.hasher ?? hasher),
    Hooks.Default,
  );
  const withSessions = Layer.mergeAll(
    stores,
    SessionService.layer(sessionConfig).pipe(Layer.provide(stores)),
  );
  const emailPassword = EmailPasswordService.layer(
    opts.emailPassword ?? { antiEnumeration: true },
  ).pipe(Layer.provide(withSessions));
  const decorate = opts.decorate;
  const deps = Layer.mergeAll(
    withSessions,
    decorate === undefined
      ? emailPassword
      : Layer.effect(
          EmailPasswordService,
          Effect.gen(function* () {
            return decorate(yield* EmailPasswordService);
          }),
        ).pipe(Layer.provide(emailPassword)),
  );
  return Effect.runPromise(
    Effect.gen(function* () {
      const svc = yield* UsernameService;
      return yield* transform(svc);
    }).pipe(
      Effect.provide(Layer.mergeAll(UsernameService.layer().pipe(Layer.provide(deps)), deps)),
    ),
  );
};

// The same answer: same fields, no session, the submitted address.
const summary = (result: AuthResult) => ({
  keys: Array.sort(Struct.keys(result), Order.String),
  userKeys: Array.sort(Struct.keys(result.user), Order.String),
  session: result.session,
  method: result.method,
});

// A wrapper (tracing, auditing, …) that hands back a copy of the result
// rather than the object `signUp` built.
const copying = (service: typeof EmailPasswordService.Service) => ({
  ...service,
  signUp: (input: Parameters<typeof service.signUp>[0]) =>
    service.signUp(input).pipe(Effect.map((result) => ({ ...result, user: { ...result.user } }))),
});

/** A user who already holds `email`, created outside any sign-up. */
const seedOwner = (email: string): Types.User => {
  const now = DateTime.nowUnsafe();
  const owner: Types.User = {
    id: `owner-${++seq}`,
    createdAt: now,
    updatedAt: now,
    attributes: {},
  };
  MutableHashMap.set(usersById, owner.id, owner);
  claimEmail(owner.id, email);
  return owner;
};

describe("UsernameService under anti-enumeration", () => {
  beforeEach(() => {
    MutableHashMap.clear(usersById);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    seq = 0;
  });

  const PASSWORD = "password-123-strong";

  // The ways sign-up finds the address held by another user. Each seeds the
  // owner for `victim@example.com` and returns the store sign-up runs with.
  const VICTIM = "victim@example.com";
  const takenAddress: ReadonlyArray<{
    readonly name: string;
    readonly arrange: () => {
      readonly owner: Types.User;
      readonly store: typeof EmailPasswordStore.Service;
    };
  }> = [
    {
      name: "the pre-check",
      arrange: () => ({ owner: seedOwner(VICTIM), store: emailPasswordStore }),
    },
    {
      name: "a concurrent sign-up winning the claim",
      arrange: () => {
        let owner = Option.none<Types.User>();
        return {
          get owner() {
            assert(Option.isSome(owner), "the store never ran");
            return owner.value;
          },
          store: {
            ...emailPasswordStore,
            createUser: (input) =>
              Effect.gen(function* () {
                if (input.identifier?.value === VICTIM) owner = Option.some(seedOwner(VICTIM));
                return yield* emailPasswordStore.createUser(input);
              }),
          },
        };
      },
    },
    {
      name: "a store reporting created: false",
      arrange: () => {
        let owner = Option.none<Types.User>();
        return {
          get owner() {
            assert(Option.isSome(owner), "the store never ran");
            return owner.value;
          },
          store: {
            ...emailPasswordStore,
            createUser: (input) =>
              input.identifier?.value === VICTIM
                ? Effect.sync(() => {
                    const seeded = seedOwner(VICTIM);
                    owner = Option.some(seeded);
                    return { user: seeded, created: false };
                  })
                : emailPasswordStore.createUser(input),
          },
        };
      },
    },
  ];

  it.each(takenAddress)(
    "an address found taken by $name answers as a fresh sign-up does and claims no username",
    async ({ arrange }) => {
      const arranged = arrange();
      const fresh = await runAntiEnumeration(
        (svc) =>
          svc.signUp({ username: "fresh_one", email: "fresh@example.com", password: PASSWORD }),
        { store: arranged.store },
      );
      const taken = await runAntiEnumeration(
        (svc) => svc.signUp({ username: "squat_me", email: VICTIM, password: PASSWORD }),
        { store: arranged.store },
      );
      const owner = arranged.owner;
      expect(summary(taken)).toEqual(summary(fresh));
      expect(fresh.identifier).toEqual({ type: "email", value: "fresh@example.com" });
      expect(taken.identifier).toEqual({ type: "email", value: VICTIM });
      expect(taken.user.id).not.toBe(owner.id);

      // The fresh sign-up claims its username; the stand-in claims none, so
      // neither the owner nor a phantom user holds "squat_me".
      expect(Option.map(findIdentifier("username", "fresh_one"), (found) => found.userId)).toEqual(
        Option.some(fresh.user.id),
      );
      expect(findIdentifier("username", "squat_me")).toEqual(Option.none());
      expect(
        Array.fromIterable(MutableHashMap.values(identifierRecords)).filter(
          (identifier) => identifier.userId === owner.id,
        ),
      ).toEqual([expect.objectContaining({ type: "email", value: VICTIM })]);

      // The username stays free for a real sign-up.
      const later = await runAntiEnumeration((svc) =>
        svc.signUp({ username: "squat_me", email: "later@example.com", password: PASSWORD }),
      );
      expect(Option.map(findIdentifier("username", "squat_me"), (found) => found.userId)).toEqual(
        Option.some(later.user.id),
      );
    },
  );

  it.effect(
    "a decorated EmailPasswordService that copies the result still claims no username for the stand-in",
    () =>
      Effect.gen(function* () {
        const owner = seedOwner(VICTIM);
        const fresh = yield* Effect.promise(() =>
          runAntiEnumeration(
            (svc) =>
              svc.signUp({ username: "fresh_one", email: "fresh@example.com", password: PASSWORD }),
            { decorate: copying },
          ),
        );
        const taken = yield* Effect.promise(() =>
          runAntiEnumeration(
            (svc) => svc.signUp({ username: "squat_me", email: VICTIM, password: PASSWORD }),
            { decorate: copying },
          ),
        );

        expect(taken.user.id).not.toBe(owner.id);
        expect(
          Option.map(findIdentifier("username", "fresh_one"), (found) => found.userId),
        ).toEqual(Option.some(fresh.user.id));
        expect(findIdentifier("username", "squat_me")).toEqual(Option.none());
      }),
  );

  it.effect("a stand-in whose address has no holder by the check claims no username", () =>
    Effect.gen(function* () {
      // The owner's address is released between the stand-in answer and the
      // username claim, so the store reports no holder: the stand-in's id is
      // never stored, so the user store does not know it either.
      const owner = seedOwner(VICTIM);
      const releasing = (service: typeof EmailPasswordService.Service) => ({
        ...service,
        signUp: (input: Parameters<typeof service.signUp>[0]) =>
          service.signUp(input).pipe(
            Effect.tap(() =>
              Effect.sync(() => {
                const held = findIdentifier("email", VICTIM);
                if (Option.isSome(held)) MutableHashMap.remove(identifierRecords, held.value.id);
              }),
            ),
          ),
      });
      const taken = yield* Effect.promise(() =>
        runAntiEnumeration(
          (svc) => svc.signUp({ username: "squat_me", email: VICTIM, password: PASSWORD }),
          { decorate: releasing },
        ),
      );

      expect(taken.user.id).not.toBe(owner.id);
      expect(findIdentifier("email", VICTIM)).toEqual(Option.none());
      expect(findIdentifier("username", "squat_me")).toEqual(Option.none());
    }),
  );

  it.effect(
    "a fresh sign-up whose identifier store has not caught up still claims its username",
    () =>
      Effect.gen(function* () {
        // A store whose email reads lag its writes (a cache of negative lookups)
        // reports no holder for the address the sign-up has just claimed; the
        // user store, which does know the new user, settles it.
        const lagging: typeof IdentifierStore.Service = {
          ...identifierStore,
          getByValue: (type, value) =>
            type === "email" ? Effect.succeedNone : identifierStore.getByValue(type, value),
        };
        const fresh = yield* Effect.promise(() =>
          runAntiEnumeration(
            (svc) =>
              svc.signUp({ username: "fresh_one", email: "fresh@example.com", password: PASSWORD }),
            { identifiers: lagging },
          ),
        );

        expect(
          Option.map(findIdentifier("email", "fresh@example.com"), (found) => found.userId),
        ).toEqual(Option.some(fresh.user.id));
        expect(
          Option.map(findIdentifier("username", "fresh_one"), (found) => found.userId),
        ).toEqual(Option.some(fresh.user.id));
      }),
  );

  it.effect(
    "a username taken before sign-up fails the same way for a fresh or a taken address",
    () =>
      Effect.gen(function* () {
        yield* Effect.promise(() =>
          runAntiEnumeration((svc) =>
            svc.signUp({ username: "taken", email: "first@example.com", password: PASSWORD }),
          ),
        );
        seedOwner(VICTIM);
        const fresh = yield* Effect.promise(() =>
          runAntiEnumeration((svc) =>
            Effect.flip(
              svc.signUp({ username: "Taken", email: "fresh@example.com", password: PASSWORD }),
            ),
          ),
        );
        const taken = yield* Effect.promise(() =>
          runAntiEnumeration((svc) =>
            Effect.flip(svc.signUp({ username: "Taken", email: VICTIM, password: PASSWORD })),
          ),
        );
        expect(fresh).toEqual(new UsernameError({ message: "Username is already taken" }));
        expect(taken).toEqual(fresh);
      }),
  );

  it.effect(
    "a username taken during sign-up fails the same way for a fresh or a taken address",
    () =>
      Effect.gen(function* () {
        // The hasher stands in for a concurrent sign-up: hashing runs after the
        // username check on both paths, and it hands the username to someone else.
        const rival = seedOwner("rival@example.com");
        const racingHasher: typeof PasswordHasher.Service = {
          ...hasher,
          hash: (password) =>
            Effect.sync(() => {
              if (Option.isNone(findIdentifier("username", "contested"))) {
                const identifier = makeIdentifier({
                  userId: rival.id,
                  type: "username",
                  value: "contested",
                  verified: true,
                  now: DateTime.nowUnsafe(),
                });
                MutableHashMap.set(identifierRecords, identifier.id, identifier);
              }
            }).pipe(Effect.andThen(hasher.hash(password))),
        };
        seedOwner(VICTIM);
        const fresh = yield* Effect.promise(() =>
          runAntiEnumeration(
            (svc) =>
              Effect.flip(
                svc.signUp({
                  username: "contested",
                  email: "fresh@example.com",
                  password: PASSWORD,
                }),
              ),
            { hasher: racingHasher },
          ),
        );
        const contested = findIdentifier("username", "contested");
        assert(Option.isSome(contested), "the racing sign-up claimed the username");
        MutableHashMap.remove(identifierRecords, contested.value.id);

        const taken = yield* Effect.promise(() =>
          runAntiEnumeration(
            (svc) =>
              Effect.flip(svc.signUp({ username: "contested", email: VICTIM, password: PASSWORD })),
            { hasher: racingHasher },
          ),
        );
        expect(fresh).toEqual(new UsernameError({ message: "Username is already taken" }));
        expect(taken).toEqual(fresh);
        expect(
          Option.map(findIdentifier("username", "contested"), (found) => found.userId),
        ).toEqual(Option.some(rival.id));
      }),
  );
});
