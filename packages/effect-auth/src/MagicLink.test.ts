import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import { EmailPasswordStore, exemptFromSecondFactor } from "./email/EmailPassword.ts";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import {
  memoryApiKeyStore,
  memoryEmailPasswordStore,
  memoryRateLimitStore,
} from "./testing/MemoryStores.ts";
import { type RateLimitEntry, RateLimitStore } from "./RateLimit.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { Hooks } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  type MagicLinkCreateUserInput,
  type MagicLinkToken,
  MagicLinkStore,
  MagicLinkUserStore,
} from "./MagicLink.ts";
import * as MagicLink from "./MagicLink.ts";
import {
  type Identifier,
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
} from "./Identifier.ts";
import { make, SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import type { Session, User, SessionConfig } from "./Types.ts";
import { observable } from "./testing/Passwordless.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";
import { authenticateGate } from "./testing/AuthenticateGate.ts";
import { RateLimitError } from "./Errors.ts";
import type { AuthenticateAttempt } from "./Hooks.ts";
import { looseCollationIdentifierStore } from "./testing/LooseCollation.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { definedKeys } from "./DefinedKeys.ts";

/** The no-op hooks, with the detached sends run in place so a test reads them on return. */
const TestHooks = Layer.merge(Hooks.Default, inlineDeliveryScheduler);

// The `index`th item a test double recorded; a missing one fails the test.
const recorded = <A>(items: ReadonlyArray<A>, index = 0): A => {
  const item = items[index];
  assert(item !== undefined, `expected a recorded item at index ${index}`);
  return item;
};

const users = MutableHashMap.empty<string, User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const magicLinkTokens = MutableHashMap.empty<string, MagicLinkToken>();
const sessions = MutableHashMap.empty<string, Session>();
const sentLinks: Array<{ email: string; token: string }> = [];

const identifierStore = memoryIdentifierStore(identifierRecords);

const sessionStore = {
  create: (session: Session) =>
    Effect.sync(() => {
      MutableHashMap.set(sessions, session.id, session);
      return session;
    }),

  get: (sessionId: string) => Effect.sync(() => MutableHashMap.get(sessions, sessionId)),

  update: (session: Session) =>
    Effect.sync(() => {
      MutableHashMap.set(sessions, session.id, session);
      return session;
    }),

  setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
    memorySessionStore(sessions).setAttributes(sessionId, update),
  touch: (sessionId: string, touch: SessionTouch) =>
    memorySessionStore(sessions).touch(sessionId, touch),
  delete: (sessionId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(sessions, sessionId);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(sessions, (session, id) => {
        if (session.userId === userId) {
          MutableHashMap.remove(sessions, id);
        }
      });
    }),

  listByUserId: (userId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(sessions)).filter(
        (session) => session.userId === userId,
      ),
    ),
};

const userStore = {
  get: (userId: string) => Effect.sync(() => MutableHashMap.get(users, userId)),
};

const addUser = (user: User) => {
  MutableHashMap.set(users, user.id, user);
};

/** Seed an email identifier the way the store would persist it. */
const addEmailIdentifier = (userId: string, email: string, verified: boolean) => {
  const identifier = makeIdentifier({
    userId,
    type: "email",
    value: email,
    verified,
    ...definedKeys({ verifiedAt: verified ? DateTime.nowUnsafe() : undefined }),
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifierRecords, identifier.id, identifier);
};

const findEmailIdentifier = (email: string): Option.Option<Identifier> =>
  Array.findFirst(
    globalThis.Array.from(MutableHashMap.values(identifierRecords)),
    (identifier) => identifier.type === "email" && identifier.value === email,
  );

const magicLinkUserStore = {
  createUser: (input: MagicLinkCreateUserInput) =>
    Effect.sync(() => {
      createdWith.push(input.identifier);
      const user: User = {
        id: `user-${MutableHashMap.size(users) + 1}`,
        ...(input.name !== undefined && { name: input.name }),
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: {},
      };
      addUser(user);
      return { user, created: true };
    }),
};

/** The `identifier` each `createUser` call was given. */
const createdWith: Array<MagicLinkCreateUserInput["identifier"]> = [];

/** Whether `magicLinkStore.get` yields the fiber after reading. */
let slowReads = false;

/** The name of each `MagicLinkStore` call, in order. */
const storeOps: string[] = [];

const magicLinkStore = {
  create: (token: MagicLinkToken) =>
    Effect.sync(() => {
      storeOps.push("create");
      MutableHashMap.set(magicLinkTokens, token.token, token);
      return token;
    }),

  // A read yields the fiber when `slowReads` is set, as a database round
  // trip would, so concurrent redemptions interleave.
  get: (token: string) =>
    Effect.sync(() => {
      storeOps.push("get");
      return MutableHashMap.get(magicLinkTokens, token);
    }).pipe(Effect.tap(() => (slowReads ? Effect.yieldNow : Effect.void))),

  consume: (token: string) =>
    Effect.sync(() => {
      storeOps.push("consume");
      const found = MutableHashMap.get(magicLinkTokens, token);
      MutableHashMap.remove(magicLinkTokens, token);
      return found;
    }),

  getByEmail: (email: string) =>
    Effect.sync(() => {
      storeOps.push("getByEmail");
      return Array.findFirst(
        MutableHashMap.values(magicLinkTokens),
        (token) => token.email === email,
      );
    }),

  delete: (token: string) =>
    Effect.sync(() => {
      storeOps.push("delete");
      MutableHashMap.remove(magicLinkTokens, token);
    }),

  deleteByEmail: (email: string) =>
    Effect.sync(() => {
      storeOps.push("deleteByEmail");
      MutableHashMap.forEach(magicLinkTokens, (magicLink, token) => {
        if (magicLink.email === email) {
          MutableHashMap.remove(magicLinkTokens, token);
        }
      });
    }),
};

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

/** Password hashes, so a test can see a first proof clear one. */
const passwordHashes = MutableHashMap.empty<string, string>();
const emailPasswordStore = memoryEmailPasswordStore({
  users: MutableHashMap.empty(),
  passwordHashes,
});

const makeTestContext = async (
  rateLimits: MutableHashMap.MutableHashMap<string, RateLimitEntry> = MutableHashMap.empty(),
) => {
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        PlatformCrypto.context(),
      ),
    ).pipe(Effect.provide(TestHooks)),
  );

  return Context.merge(
    Context.merge(
      Context.merge(
        Context.make(SessionService, sessionManager),
        Context.make(EmailPasswordStore, emailPasswordStore),
      ),
      Context.make(RateLimitStore, memoryRateLimitStore(rateLimits)),
    ),
    Context.merge(
      Context.merge(
        Context.make(MagicLinkStore, magicLinkStore),
        Context.make(MagicLinkUserStore, magicLinkUserStore),
      ),
      Context.merge(
        Context.merge(
          Context.make(IdentifierStore, identifierStore),
          Context.make(UserStore, userStore),
        ),
        PlatformCrypto.context(),
      ),
    ),
  );
};

const recordingSend = (email: string, token: string) =>
  Effect.sync(() => {
    sentLinks.push({ email, token });
  });

describe("MagicLinkService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(magicLinkTokens);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(passwordHashes);
    sentLinks.splice(0, sentLinks.length);
    storeOps.length = 0;
    slowReads = false;
    createdWith.length = 0;
  });

  it.effect("should store a token and send a magic link for a new email", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("new@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentLinks.length).toBe(1);
      expect(sentLinks[0]?.email).toBe("new@example.com");
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);

      // The store is keyed by hash; the sent token is the raw value.
      const stored = Option.getOrUndefined(
        MutableHashMap.get(magicLinkTokens, sha256Hex(recorded(sentLinks).token)),
      );
      expect(stored).toBeDefined();
      expect(stored?.email).toBe("new@example.com");
      expect(stored === undefined ? 0 : DateTime.toEpochMillis(stored.expiresAt)).toBeGreaterThan(
        DateTime.toEpochMillis(yield* DateTime.now),
      );
    }),
  );

  it.effect("should normalize the email before sending", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("  Person@Example.COM  ");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentLinks.length).toBe(1);
      expect(sentLinks[0]?.email).toBe("person@example.com");
    }),
  );

  it.effect("should invalidate outstanding tokens when a new link is requested", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({
            sendMagicLink: recordingSend,
            resendCooldown: 0,
          });
          yield* service.send("repeat@example.com");
          yield* service.send("repeat@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentLinks.length).toBe(2);
      // Only the latest token remains usable. Compare by hash (store key).
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);
      expect(MutableHashMap.has(magicLinkTokens, sha256Hex(recorded(sentLinks, 1).token))).toBe(
        true,
      );
      expect(MutableHashMap.has(magicLinkTokens, sha256Hex(recorded(sentLinks).token))).toBe(false);
    }),
  );

  it.effect(
    "should not send to unknown emails when sign-up is disabled, storing a marker token",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        // Anti-enumeration: succeeds without sending, and stores an undelivered
        // marker token as it would a link's.
        yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MagicLink.make({
              disableSignUp: true,
              sendMagicLink: recordingSend,
            });
            yield* service.send("stranger@example.com");
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        expect(sentLinks.length).toBe(0);
        expect(
          Array.fromIterable(MutableHashMap.values(magicLinkTokens)).map((token) => token.email),
        ).toEqual(["stranger@example.com"]);
      }),
  );

  // Without a cooldown, the unknown branch must do the store work the
  // known branch does, or its timing reveals the account.
  it.effect(
    "does the same store work to send to a known and an unknown email without a cooldown",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        addUser({
          id: "user-member",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("user-member", "member@example.com", true);

        const { knownOps, unknownOps } = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MagicLink.make({
              disableSignUp: true,
              resendCooldown: 0,
              sendMagicLink: recordingSend,
            });
            yield* service.send("member@example.com");
            const knownAddressOps = storeOps.splice(0);
            yield* service.send("missing@example.com");

            return { knownOps: knownAddressOps, unknownOps: storeOps.splice(0) };
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        expect(unknownOps).toEqual(knownOps);
        expect(knownOps).toEqual(["deleteByEmail", "create"]);
        expect(sentLinks.map((sent) => sent.email)).toEqual(["member@example.com"]);
      }),
  );

  it.effect("should send to existing users when sign-up is disabled", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      addUser({
        id: "user-existing",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-existing", "member@example.com", true);

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({
            disableSignUp: true,
            sendMagicLink: recordingSend,
          });
          yield* service.send("member@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentLinks.length).toBe(1);
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);
    }),
  );

  it.effect(
    "should verify a token, create a user with a verified email identifier and a session",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
            yield* service.send("fresh@example.com");
            return yield* service.verify(recorded(sentLinks).token, {
              sessionAttributes: { device: "test" },
            });
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        // Magic link proves email ownership, so the new user's email identifier
        // is created verified.
        expect(findEmailIdentifier("fresh@example.com")).toEqual(
          Option.some(expect.objectContaining({ userId: result.user.id, verified: true })),
        );
        // The store was handed the address to create the user with.
        expect(createdWith).toEqual([
          {
            type: "email",
            value: "fresh@example.com",
            verified: true,
            verifiedAt: expect.objectContaining({ _tag: "Utc" }),
          },
        ]);
        expect(result.session?.userId).toBe(result.user.id);
        expect(result.session?.attributes).toEqual({
          device: "test",
          authenticationMethods: ["magic-link"],
        });
        expect(MutableHashMap.size(sessions)).toBe(1);
        // One-time use: token consumed.
        expect(MutableHashMap.size(magicLinkTokens)).toBe(0);
      }),
  );

  it.effect("should sign in an existing user without creating a new one", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const existing: User = {
        id: "user-known",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      addUser(existing);
      addEmailIdentifier("user-known", "known@example.com", false);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("known@example.com");
          return yield* service.verify(recorded(sentLinks).token);
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result.user.id).toBe("user-known");
      expect(MutableHashMap.size(users)).toBe(1);
      expect(result.session?.userId).toBe("user-known");
      // The verified link proves ownership: the previously unverified email
      // identifier is promoted to verified.
      expect(
        Option.map(findEmailIdentifier("known@example.com"), (found) => found.verified),
      ).toEqual(Option.some(true));
    }),
  );

  it.effect(
    "answers a second-factor challenge, and no session, for a user the gate requires one of",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        addUser({
          id: "user-enrolled",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("user-enrolled", "enrolled@example.com", true);
        const challenged: Array<string> = [];

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
            yield* service.send("enrolled@example.com");
            return yield* service.verify(recorded(sentLinks).token);
          }),
          testContext,
        ).pipe(Effect.provide(Layer.merge(TestHooks, enrolledGate(challenged))));

        expect(result.secondFactor).toEqual(testChallenge);
        expect(result.session).toBeUndefined();
        expect(result.token).toBeUndefined();
        expect(challenged).toEqual(["user-enrolled"]);
        expect(MutableHashMap.size(sessions)).toBe(0);
        // The link is spent either way.
        expect(MutableHashMap.size(magicLinkTokens)).toBe(0);
      }),
  );

  it.effect("issues a session past the gate when the magic link is exempt from it", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      addUser({
        id: "user-enrolled",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-enrolled", "enrolled@example.com", true);
      const challenged: Array<string> = [];

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("enrolled@example.com");
          return yield* service.verify(recorded(sentLinks).token);
        }),
        testContext,
      ).pipe(
        Effect.provide(
          Layer.mergeAll(TestHooks, enrolledGate(challenged), exemptFromSecondFactor("magic-link")),
        ),
      );

      expect(result.secondFactor).toBeUndefined();
      expect(result.session?.userId).toBe("user-enrolled");
      expect(challenged).toEqual([]);
    }),
  );

  it.effect("never signs a look-alike address into the account a loose store matches it to", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      addUser({
        id: "user-bob",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-bob", "bob@example.com", true);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          // The attacker holds `böb@example.com` (a local part keeps its accents);
          // a case- and accent-insensitive store answers its lookups with Bob's
          // record.
          yield* service.send("böb@example.com");
          return yield* service.verify(recorded(sentLinks).token);
        }).pipe(
          Effect.provideService(IdentifierStore, looseCollationIdentifierStore(identifierRecords)),
        ),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentLinks.map((sent) => sent.email)).toEqual(["böb@example.com"]);
      // The link signs in a new account for the look-alike, never Bob's.
      expect(result.user.id).not.toBe("user-bob");
      expect(Option.map(findEmailIdentifier("böb@example.com"), (found) => found.userId)).toEqual(
        Option.some(result.user.id),
      );
      expect(Option.map(findEmailIdentifier("bob@example.com"), (found) => found.userId)).toEqual(
        Option.some("user-bob"),
      );
    }),
  );

  it.effect("runs beforeAuthenticate with the resolved user before the link is spent", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      addUser({
        id: "user-gated",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-gated", "gated@example.com", true);
      const seen: Array<AuthenticateAttempt> = [];

      const refused = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("gated@example.com");
          return yield* Effect.flip(service.verify(recorded(sentLinks).token));
        }),
        testContext,
      ).pipe(Effect.provide(authenticateGate(seen, true)));

      expect(refused).toBeInstanceOf(RateLimitError);
      expect(seen).toEqual([
        {
          method: "magic-link",
          identifier: { type: "email", value: "gated@example.com" },
          userId: "user-gated",
        },
      ]);
      // Refused before the link was spent: it still works once the gate opens.
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect(
    "clears a squatter's password, sessions and credentials on the address's first proof",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        // A squatter signed up with the address and a password they know, and
        // holds a session; the address was never verified.
        addUser({
          id: "user-squat",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("user-squat", "victim@example.com", false);
        MutableHashMap.set(passwordHashes, "user-squat", "squatter-hash");
        const now = yield* DateTime.now;
        // The squatter added a phone number they never proved, which would let
        // them sign in by phone code; the first proof removes it.
        const squatterPhone = makeIdentifier({
          userId: "user-squat",
          type: "phone",
          value: "+15550000001",
          now,
        });
        MutableHashMap.set(identifierRecords, squatterPhone.id, squatterPhone);
        MutableHashMap.set(sessions, "squatter-session", {
          id: "squatter-session",
          userId: "user-squat",
          expiresAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 3_600_000),
          createdAt: now,
          lastActivityAt: now,
          attributes: {},
        });

        // The squatter also minted an API key, which the first proof removes.
        const apiKeys = memoryApiKeyStore();
        yield* apiKeys.create({
          id: "squatter-key",
          start: "abcdef",
          keyHash: "squatter-key-hash",
          userId: "user-squat",
          enabled: true,
          metadata: {},
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        });

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
            yield* service.send("victim@example.com");
            return yield* service.verify(recorded(sentLinks).token);
          }).pipe(Effect.provideService(ApiKeyStore, apiKeys)),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        // The holder of the address is signed in; the squatter's password and
        // session are gone, so only the session just issued remains.
        expect(result.user.id).toBe("user-squat");
        expect(MutableHashMap.has(passwordHashes, "user-squat")).toBe(false);
        expect(MutableHashMap.has(sessions, "squatter-session")).toBe(false);
        expect(
          Array.fromIterable(MutableHashMap.values(sessions)).map((session) => session.userId),
        ).toEqual(["user-squat"]);
        expect(yield* apiKeys.listByUserId("user-squat")).toEqual([]);
        expect(MutableHashMap.has(identifierRecords, squatterPhone.id)).toBe(false);
        expect(
          Option.map(findEmailIdentifier("victim@example.com"), (found) => found.verified),
        ).toEqual(Option.some(true));
      }),
  );

  it.effect("keeps the password and sessions of an account whose address is already verified", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      addUser({
        id: "user-owner",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-owner", "victim@example.com", true);
      MutableHashMap.set(passwordHashes, "user-owner", "owner-hash");

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("victim@example.com");
          return yield* service.verify(recorded(sentLinks).token);
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, "user-owner"))).toBe(
        "owner-hash",
      );
    }),
  );

  it.effect("should reject expired tokens and delete them", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      // Seed with the hash as key (the service looks up by hash).
      MutableHashMap.set(magicLinkTokens, sha256Hex("expired-token"), {
        token: sha256Hex("expired-token"),
        email: "late@example.com",
        createdAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 10 * 60 * 1000 }),
        expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 60 * 1000 }),
      });

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          return yield* Effect.result(service.verify("expired-token"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MagicLinkError");
      expect(MutableHashMap.size(magicLinkTokens)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("should reject replayed tokens (one-time use)", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("once@example.com");
          const token = recorded(sentLinks).token;
          yield* service.verify(token);
          return yield* Effect.result(service.verify(token));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MagicLinkError");
      // Only the first verification created a session.
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect("signs in only one of concurrent redemptions of one link", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      slowReads = true;

      const results = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("race@example.com");
          const token = recorded(sentLinks).token;
          return yield* Effect.all(
            Array.makeBy(4, () => Effect.result(service.verify(token))),
            { concurrency: "unbounded" },
          );
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(results.filter(Result.isSuccess)).toHaveLength(1);
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect("should fail for unknown tokens", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          return yield* Effect.result(service.verify("missing-token"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MagicLinkError");
    }),
  );

  it.effect("should not create users at verification when sign-up is disabled", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      MutableHashMap.set(magicLinkTokens, sha256Hex("orphan-token"), {
        token: sha256Hex("orphan-token"),
        email: "orphan@example.com",
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 60 * 1000 }),
      });

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({
            disableSignUp: true,
            sendMagicLink: recordingSend,
          });
          return yield* Effect.result(service.verify("orphan-token"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MagicLinkError");
      expect(MutableHashMap.size(users)).toBe(0);
      expect(MutableHashMap.size(identifierRecords)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("should fail with ResendTooSoonError when a resend is within the cooldown window", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({
            sendMagicLink: recordingSend,
            resendCooldown: 60_000,
          });
          yield* service.send("user@example.com");
          return yield* Effect.result(service.send("user@example.com"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("ResendTooSoonError");
      assert(result.failure._tag === "ResendTooSoonError");
      expect(Duration.toMillis(result.failure.retryAfter)).toBeGreaterThan(0);
      expect(Duration.toMillis(result.failure.retryAfter)).toBeLessThanOrEqual(60_000);
      // The original token is preserved — no replacement was issued.
      expect(sentLinks.length).toBe(1);
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);
    }),
  );

  it.effect("should allow a resend after the cooldown window has elapsed", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      // Seed a token whose createdAt is older than the 60 s cooldown.
      const oldToken = sha256Hex("old-magic-token");
      MutableHashMap.set(magicLinkTokens, oldToken, {
        token: oldToken,
        email: "user@example.com",
        createdAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 70_000 }),
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 5 * 60 * 1000 }),
      });

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({
            sendMagicLink: recordingSend,
            resendCooldown: 60_000,
          });
          yield* service.send("user@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      // A fresh link was issued after the cooldown elapsed.
      expect(sentLinks.length).toBe(1);
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);
      // The old token was replaced.
      expect(MutableHashMap.has(magicLinkTokens, oldToken)).toBe(false);
    }),
  );

  it.effect("applies a 60 s cooldown when resendCooldown is not configured", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({ sendMagicLink: recordingSend });
          yield* service.send("repeat@example.com");
          return yield* Effect.result(service.send("repeat@example.com"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      assert(Result.isFailure(result));
      assert(result.failure._tag === "ResendTooSoonError");
      expect(Duration.toMillis(result.failure.retryAfter)).toBeGreaterThan(59_000);
      expect(Duration.toMillis(result.failure.retryAfter)).toBeLessThanOrEqual(60_000);
      expect(sentLinks.length).toBe(1);
    }),
  );

  it.effect("does not apply the cooldown when resendCooldown is 0", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MagicLink.make({
            sendMagicLink: recordingSend,
            resendCooldown: 0,
          });
          yield* service.send("repeat@example.com");
          yield* service.send("repeat@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentLinks.length).toBe(2);
      expect(MutableHashMap.size(magicLinkTokens)).toBe(1);
    }),
  );

  // With sign-up disabled, an unknown email must hit the cooldown exactly
  // as a known one does, or the second request's answer reveals the account.
  it.effect(
    "answers a known and an unknown email alike within the cooldown when sign-up is disabled",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        addUser({
          id: "user-member",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("user-member", "member@example.com", true);

        const { known, unknown } = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MagicLink.make({
              disableSignUp: true,
              resendCooldown: 60_000,
              sendMagicLink: recordingSend,
            });

            const twice = (email: string) =>
              Effect.all([Effect.result(service.send(email)), Effect.result(service.send(email))], {
                concurrency: 1,
              });
            return {
              known: yield* twice("member@example.com"),
              unknown: yield* twice("missing@example.com"),
            };
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        expect(unknown.map(observable)).toEqual(known.map(observable));
        expect(known.map(observable)).toEqual([
          { _tag: "Success" },
          {
            _tag: "Failure",
            error: "ResendTooSoonError",
            message: "Please wait before requesting another magic link",
          },
        ]);
        Array.forEach([known[1], unknown[1]], (result) => {
          expect(result._tag).toBe("Failure");
          assert(Result.isFailure(result));
          assert(Predicate.isTagged(result.failure, "ResendTooSoonError"));
          expect(Duration.toMillis(result.failure.retryAfter)).toBeGreaterThan(0);
          expect(Duration.toMillis(result.failure.retryAfter)).toBeLessThanOrEqual(60_000);
        });
        // Only the account holder is sent a link; the unknown email holds an
        // undelivered token as its cooldown marker.
        expect(sentLinks.map((link) => link.email)).toEqual(["member@example.com"]);
        expect(
          Array.sort(
            globalThis.Array.from(MutableHashMap.values(magicLinkTokens), (token) => token.email),
            Order.String,
          ),
        ).toEqual(["member@example.com", "missing@example.com"]);
        expect(MutableHashMap.size(users)).toBe(1);
      }),
  );
});
