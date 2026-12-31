import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import {
  AccountManagementService,
  AccountManagementStore,
  AccountTokenError,
  type AccountToken,
} from "./AccountManagement.ts";
import {
  AuthError,
  EmailInUseError,
  InvalidCredentialsError,
  ReauthenticationRequiredError,
} from "./Errors.ts";
import { EmailPasswordStore } from "./email/EmailPassword.ts";
import { MultiAlgorithmVerifier, PasswordHasher, pbkdf2Hasher } from "./password/Password.ts";
import { scryptHasher } from "./password/Scrypt.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import { UserServiceStore } from "./User.ts";
import { SessionService } from "./SessionService.ts";
import type * as Types from "./Types.ts";
import { RateLimitStore } from "./RateLimit.ts";
import { memoryRateLimitStore } from "./testing/MemoryStores.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";

interface Harness {
  readonly layer: Layer.Layer<
    | AccountManagementService
    | AccountManagementStore
    | UserServiceStore
    | IdentifierStore
    | SessionService
  >;
  readonly users: MutableHashMap.MutableHashMap<string, Types.User>;
  readonly identifiers: MutableHashMap.MutableHashMap<string, Identifier>;
  readonly tokens: MutableHashMap.MutableHashMap<string, AccountToken>;
  readonly revoked: string[];
  readonly changeEmails: Array<{ newEmail: string; token: string }>;
  readonly deleteSends: Array<{ email: Option.Option<string>; token: string }>;
  readonly beforeDeleteCalls: string[];
  readonly notifiedOld: Array<{ oldEmail: Option.Option<string>; newEmail: string }>;
  readonly notices: Array<{ oldEmail: string; newEmail: string }>;
}

interface HarnessOptions {
  /** Password hashes by user id: provides an `EmailPasswordStore` and a `PasswordHasher`. */
  readonly passwordHashes?: Readonly<Record<string, string>>;
  /** Hashers a `MultiAlgorithmVerifier` accepts, beside the `PasswordHasher`. */
  readonly legacyHashers?: ReadonlyArray<typeof PasswordHasher.Service>;
  readonly sendEmailChangeNotice?: () => Effect.Effect<void, AuthError>;
  readonly recipientSendLimit?: Types.RecipientSendLimit | false;
  readonly changeEmailSendFails?: boolean;
}

/** A session of `userId` created `minutesAgo` minutes ago. */
const sessionFor = (userId: string, minutesAgo = 0, attributes = {}): Types.Session => {
  const createdAt = DateTime.subtract(DateTime.nowUnsafe(), { minutes: minutesAgo });
  return {
    id: `session-${userId}`,
    userId,
    createdAt: createdAt,
    lastActivityAt: createdAt,
    expiresAt: DateTime.add(createdAt, { days: 1 }),
    attributes,
  };
};

/** A passwordless account's proof: a session it signed in on just now. */
const signedIn = (userId: string) => ({ session: sessionFor(userId) });

const makeUser = (id: string): Types.User => {
  const now = DateTime.nowUnsafe();
  return {
    id,
    createdAt: now,
    updatedAt: now,
    attributes: {},
  };
};

const hasher = scryptHasher({ cost: 16384 });
const PASSWORD = "correct horse battery staple";
const hashOf = (password: string, with_ = hasher) =>
  Effect.map(with_.hash(password), (result) => result.hash);

const passwordLayer = (options: HarnessOptions): Layer.Layer<never> => {
  const hashes = options.passwordHashes;
  if (hashes === undefined) return Layer.empty;
  const store: typeof EmailPasswordStore.Service = {
    createUser: () => Effect.die("unused"),
    getPasswordHash: (userId) => Effect.succeed(Option.fromNullishOr(hashes[userId] ?? null)),
    setPasswordHash: () => Effect.die("unused"),
    clearPasswordHash: () => Effect.die("unused"),
  };
  const verifier =
    options.legacyHashers === undefined
      ? Layer.empty
      : MultiAlgorithmVerifier.layer([...options.legacyHashers, hasher]);
  return Layer.mergeAll(
    Layer.succeed(EmailPasswordStore)(store),
    Layer.succeed(PasswordHasher)(hasher),
    verifier,
  );
};

/**
 * Wraps the identifier store for a test: `records` is the live map the store
 * writes to, so a wrapper can simulate a concurrent claim by writing to it.
 */
type WrapIdentifiers = (
  store: typeof IdentifierStore.Service,
  records: MutableHashMap.MutableHashMap<string, Identifier>,
) => typeof IdentifierStore.Service;

const makeHarness = (wrap?: WrapIdentifiers, options: HarnessOptions = {}): Harness => {
  const users = MutableHashMap.empty<string, Types.User>();
  const identifiers = MutableHashMap.empty<string, Identifier>();
  const tokens = MutableHashMap.empty<string, AccountToken>();
  const revoked: string[] = [];
  const changeEmails: Array<{ newEmail: string; token: string }> = [];
  const deleteSends: Array<{ email: Option.Option<string>; token: string }> = [];
  const beforeDeleteCalls: string[] = [];
  const notifiedOld: Array<{ oldEmail: Option.Option<string>; newEmail: string }> = [];
  const notices: Array<{ oldEmail: string; newEmail: string }> = [];

  const addUser = (user: Types.User, email: string) => {
    MutableHashMap.set(users, user.id, user);
    const identifier = makeIdentifier({
      userId: user.id,
      type: "email",
      value: email,
      verified: true,
      verifiedAt: DateTime.nowUnsafe(),
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(identifiers, identifier.id, identifier);
  };
  addUser(makeUser("user-1"), "alice@example.com");
  addUser(makeUser("user-2"), "bob@example.com");

  const userStore: typeof UserServiceStore.Service = {
    get: (userId) => Effect.sync(() => MutableHashMap.get(users, userId)),
    // The services write through the targeted updates: a whole-record write
    // from a read would undo a concurrent ban or role change.
    update: (user) => Effect.die(`unexpected whole-record write of ${user.id}`),
    ...memoryUserUpdates(users),
    delete: (userId) => Effect.sync(() => void MutableHashMap.remove(users, userId)),
  };

  const tokenStore: typeof AccountManagementStore.Service = {
    create: (token) =>
      Effect.sync(() => {
        MutableHashMap.set(tokens, token.token, token);
        return token;
      }),
    get: (token) => Effect.sync(() => MutableHashMap.get(tokens, token)),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(tokens, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(tokens, (rec, text) => {
          if (rec.userId === userId) MutableHashMap.remove(tokens, text);
        });
      }),
  };

  // Minimal SessionService: only `invalidateUserSessions` is exercised.
  const sessionManager: typeof SessionService.Service = {
    createSession: () => Effect.die("unused"),
    validateSession: () => Effect.die("unused"),
    invalidateSession: () => Effect.die("unused"),
    invalidateUserSessions: (userId) => Effect.sync(() => void revoked.push(userId)),
    listSessions: () => Effect.succeed([]),
    revokeSessionById: () => Effect.succeed(false),
    revokeOtherSessions: () => Effect.void,
    setSessionAttributes: () => Effect.die("unused"),
  };

  const layer = AccountManagementService.layer({
    sendChangeEmailVerification: ({ newEmail, token }) =>
      options.changeEmailSendFails === true
        ? Effect.fail(new AuthError({ message: "provider down" }))
        : Effect.sync(() => void changeEmails.push({ newEmail, token })),
    sendEmailChangeNotice: ({ oldEmail, newEmail }) =>
      (options.sendEmailChangeNotice?.() ?? Effect.void).pipe(
        Effect.tap(() => Effect.sync(() => void notices.push({ oldEmail, newEmail }))),
      ),
    sendDeleteAccountVerification: ({ email, token }) =>
      Effect.sync(() => void deleteSends.push({ email, token })),
    beforeDelete: (user) => Effect.sync(() => void beforeDeleteCalls.push(user.id)),
    notifyEmailChanged: ({ oldEmail, newEmail }) =>
      Effect.sync(() => void notifiedOld.push({ oldEmail, newEmail })),
    ...(options.recipientSendLimit !== undefined && {
      recipientSendLimit: options.recipientSendLimit,
    }),
  }).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Layer.succeed(UserServiceStore)(userStore),
        Layer.succeed(IdentifierStore)(
          wrap === undefined
            ? memoryIdentifierStore(identifiers)
            : wrap(memoryIdentifierStore(identifiers), identifiers),
        ),
        Layer.succeed(AccountManagementStore)(tokenStore),
        Layer.succeed(SessionService)(sessionManager),
        Layer.succeed(RateLimitStore)(memoryRateLimitStore()),
        inlineDeliveryScheduler,
        passwordLayer(options),
      ),
    ),
  );

  return {
    layer,
    users,
    identifiers,
    tokens,
    revoked,
    changeEmails,
    deleteSends,
    beforeDeleteCalls,
    notifiedOld,
    notices,
  };
};

const run = <A, E>(
  h: Harness,
  transform: (
    svc: typeof AccountManagementService.Service,
  ) => Effect.Effect<
    A,
    E,
    AccountManagementStore | UserServiceStore | IdentifierStore | SessionService
  >,
) =>
  Effect.gen(function* () {
    const svc = yield* AccountManagementService;
    return yield* transform(svc);
  }).pipe(Effect.provide(h.layer));

describe("AccountManagement — change email", () => {
  it.effect("swaps the email and marks it verified on confirm (happy path)", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "ALICE-NEW@example.com", signedIn("user-1")),
      );
      expect(harness.changeEmails).toHaveLength(1);
      expect(harness.changeEmails[0]?.newEmail).toBe("alice-new@example.com");

      const { user } = yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));
      expect(user.id).toBe("user-1");
      // The old email identifier is gone; the new one belongs to the user and is verified.
      const userEmails = Array.fromIterable(MutableHashMap.values(harness.identifiers)).filter(
        (identifier) => identifier.userId === "user-1" && identifier.type === "email",
      );
      expect(userEmails).toHaveLength(1);
      expect(userEmails[0]?.value).toBe("alice-new@example.com");
      expect(userEmails[0]?.verified).toBe(true);
      expect(
        Array.fromIterable(MutableHashMap.values(harness.identifiers)).some(
          (identifier) => identifier.value === "alice@example.com",
        ),
      ).toBe(false);
      // Sessions revoked on email change (default).
      expect(harness.revoked).toContain("user-1");
      // Old address notified.
      expect(harness.notifiedOld).toEqual([
        { oldEmail: Option.some("alice@example.com"), newEmail: "alice-new@example.com" },
      ]);
    }),
  );

  it.effect("a confirmed change ends every other pending change and deletion token", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      // An earlier holder's change to an address they control, then the owner's own.
      const { token: earlier } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "squatter@evil.test", signedIn("user-1")),
      );
      yield* run(harness, (svc) => svc.requestAccountDeletion("user-1"));
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "alice-owner@example.com", signedIn("user-1")),
      );

      yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

      expect(MutableHashMap.size(harness.tokens)).toBe(0);
      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.confirmEmailChange(earlier, "user-1")),
      );
      expect(err).toBeInstanceOf(AccountTokenError);
    }),
  );

  it.effect(
    "rejects a target email already in use, after the same token write and with nothing sent",
    () =>
      Effect.gen(function* () {
        const harness = makeHarness();
        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.requestEmailChange("user-1", "bob@example.com", signedIn("user-1"))),
        );
        expect(err).toBeInstanceOf(EmailInUseError);
        expect(harness.changeEmails).toHaveLength(0);
        // The store sees the write a free address gets, so the work does not differ.
        const written = Array.fromIterable(MutableHashMap.values(harness.tokens));
        expect(written.map(({ userId, newEmail }) => ({ userId, newEmail }))).toEqual([
          { userId: "user-1", newEmail: "bob@example.com" },
        ]);
      }),
  );

  it.effect("caps change requests per new address, taken or free alike", () =>
    Effect.gen(function* () {
      const harness = makeHarness(undefined, { recipientSendLimit: { max: 2, window: 60_000 } });
      const request = (address: string) =>
        run(harness, (svc) =>
          Effect.flip(svc.requestEmailChange("user-1", address, signedIn("user-1"))).pipe(
            Effect.map((error) => error._tag),
            Effect.orElseSucceed(() => "sent"),
          ),
        );
      const free = [
        yield* request("fresh@example.com"),
        yield* request("FRESH@example.com"),
        yield* request("fresh@example.com"),
      ];
      const taken = [
        yield* request("bob@example.com"),
        yield* request("bob@example.com"),
        yield* request("bob@example.com"),
      ];
      expect(free).toEqual(["sent", "sent", "RateLimitError"]);
      expect(taken).toEqual(["EmailInUseError", "EmailInUseError", "RateLimitError"]);
      expect(harness.changeEmails).toHaveLength(2);
    }),
  );

  it.effect("a failed confirmation send does not fail the request", () =>
    Effect.gen(function* () {
      const harness = makeHarness(undefined, { changeEmailSendFails: true });
      const result = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "new@example.com", signedIn("user-1")),
      );
      expect(result.token).toEqual(expect.any(String));
      expect(harness.changeEmails).toHaveLength(0);
    }),
  );

  it.effect("refuses a confirmation by any account but the requester's, and keeps the token", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "victim@example.com", signedIn("user-1")),
      );

      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.confirmEmailChange(token, "user-2")),
      );

      expect(err).toBeInstanceOf(AccountTokenError);
      expect(err.message).toBe("Invalid or expired token");
      expect(MutableHashMap.size(harness.tokens)).toBe(1);
      expect(
        Array.fromIterable(MutableHashMap.values(harness.identifiers)).some(
          (identifier) => identifier.value === "victim@example.com",
        ),
      ).toBe(false);
    }),
  );

  it.effect("consumes the token on first confirm (single use)", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "alice2@example.com", signedIn("user-1")),
      );
      yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));
      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.confirmEmailChange(token, "user-1")),
      );
      expect(err).toBeInstanceOf(AccountTokenError);
    }),
  );

  it.effect("stores the token's digest, never the token", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "alice4@example.com", signedIn("user-1")),
      );
      expect(MutableHashMap.has(harness.tokens, token)).toBe(false);
      expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);
    }),
  );

  it.effect("rejects an expired token", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "alice3@example.com", signedIn("user-1")),
      );
      // Force expiry.
      const rec = Option.getOrUndefined(MutableHashMap.get(harness.tokens, sha256Hex(token)));
      assert(rec !== undefined, "the change-email token is stored");

      MutableHashMap.set(harness.tokens, sha256Hex(token), {
        ...rec,
        expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1 }),
      });
      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.confirmEmailChange(token, "user-1")),
      );
      expect(err).toBeInstanceOf(AccountTokenError);
    }),
  );
});

const nothingSent = (h: Harness) => {
  expect(h.notices).toEqual([]);
  expect(h.changeEmails).toEqual([]);
  expect(MutableHashMap.size(h.tokens)).toBe(0);
};

describe("AccountManagement — change email: re-authentication", () => {
  const withPassword = async (extra: Partial<HarnessOptions> = {}) =>
    makeHarness(undefined, {
      passwordHashes: { "user-1": await Effect.runPromise(hashOf(PASSWORD)) },
      ...extra,
    });

  it.effect("an account with a password must give it, even on a fresh session", () =>
    Effect.gen(function* () {
      const harness = yield* Effect.promise(() => withPassword());
      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.requestEmailChange("user-1", "new@example.com", signedIn("user-1"))),
      );
      expect(err).toBeInstanceOf(ReauthenticationRequiredError);
      expect(err.code).toBe("REAUTHENTICATION_REQUIRED");
      nothingSent(harness);
    }),
  );

  it.effect("a wrong password is refused and sends nothing", () =>
    Effect.gen(function* () {
      const harness = yield* Effect.promise(() => withPassword());
      const err = yield* run(harness, (svc) =>
        Effect.flip(
          svc.requestEmailChange("user-1", "new@example.com", {
            currentPassword: "wrong password",
          }),
        ),
      );
      expect(err).toBeInstanceOf(InvalidCredentialsError);
      nothingSent(harness);
    }),
  );

  it.effect("the right password starts the change, whatever the session's age", () =>
    Effect.gen(function* () {
      const harness = yield* Effect.promise(() => withPassword());
      yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "new@example.com", {
          currentPassword: PASSWORD,
          session: sessionFor("user-1", 600),
        }),
      );
      expect(harness.changeEmails.map((sent) => sent.newEmail)).toEqual(["new@example.com"]);
    }),
  );

  it.effect("a password hashed by a previous hasher verifies through MultiAlgorithmVerifier", () =>
    Effect.gen(function* () {
      const legacy = pbkdf2Hasher({ iterations: 1000 });
      const harness = makeHarness(undefined, {
        passwordHashes: { "user-1": yield* hashOf(PASSWORD, legacy) },
        legacyHashers: [legacy],
      });
      yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "new@example.com", { currentPassword: PASSWORD }),
      );
      expect(harness.changeEmails).toHaveLength(1);
    }),
  );

  it.each([
    ["no session", {}],
    ["a session older than five minutes", { session: sessionFor("user-1", 6) }],
    ["another user's session", { session: sessionFor("user-2") }],
    [
      "an impersonation session",
      { session: sessionFor("user-1", 0, { impersonatedBy: "admin-1" }) },
    ],
    [
      "a fresh machine session (a device grant's)",
      { session: sessionFor("user-1", 0, { credentialClass: "machine" }) },
    ],
    ["a password, when the account has none", { currentPassword: PASSWORD }],
  ])("a passwordless account is refused with %s", async (_label, proof) => {
    const harness = makeHarness();
    const err = await Effect.runPromise(
      run(harness, (svc) =>
        Effect.flip(svc.requestEmailChange("user-1", "new@example.com", proof)),
      ),
    );
    expect(err).toBeInstanceOf(ReauthenticationRequiredError);
    nothingSent(harness);
  });

  it.effect("a passwordless account's session counts as recent within reauthenticationMaxAge", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "new@example.com", {
          session: sessionFor("user-1", 4),
        }),
      );
      expect(harness.changeEmails).toHaveLength(1);
    }),
  );
});

describe("AccountManagement — change email: the old address is told at request time", () => {
  it.effect(
    "notifies the current address, naming the new one, before the confirmation is sent",
    () =>
      Effect.gen(function* () {
        const harness = makeHarness();
        yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", "new@example.com", signedIn("user-1")),
        );
        expect(harness.notices).toEqual([
          { oldEmail: "alice@example.com", newEmail: "new@example.com" },
        ]);
        // Nothing is confirmed yet, so the after-change notice has not gone.
        expect(harness.notifiedOld).toEqual([]);
      }),
  );

  it.effect("notifies the current address even when the new one is taken", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.requestEmailChange("user-1", "bob@example.com", signedIn("user-1"))),
      );
      expect(err).toBeInstanceOf(EmailInUseError);
      expect(harness.notices).toEqual([
        { oldEmail: "alice@example.com", newEmail: "bob@example.com" },
      ]);
    }),
  );

  it.effect("a failed notice fails the request and issues no token", () =>
    Effect.gen(function* () {
      const harness = makeHarness(undefined, {
        sendEmailChangeNotice: () => Effect.fail(new AuthError({ message: "provider down" })),
      });
      const err = yield* run(harness, (svc) =>
        Effect.flip(svc.requestEmailChange("user-1", "new@example.com", signedIn("user-1"))),
      );
      expect(err).toBeInstanceOf(AuthError);
      expect(harness.changeEmails).toEqual([]);
      expect(MutableHashMap.size(harness.tokens)).toBe(0);
    }),
  );
});

// A double submit: a second confirmation of the same token completes the
// replace between this request's read and its own replace. `verified` is
// the state the concurrent write leaves the new address in.
const doubleSubmit =
  (rejectTakenFirst: boolean, verified = true) =>
  (store: typeof IdentifierStore.Service): typeof IdentifierStore.Service => ({
    ...store,
    replace: (from, to) =>
      Effect.gen(function* () {
        yield* store.replace(
          from,
          makeIdentifier({
            userId: to.userId,
            type: "email",
            value: to.value,
            verified,
            now: DateTime.nowUnsafe(),
          }),
        );
        // A store that claims `to` before it looks at `from` (effect-auth/sql's
        // INSERT first) refuses the now-held value instead of resolving to null.
        if (rejectTakenFirst && Option.isSome(yield* store.getByValue(to.type, to.value))) {
          return yield* new AuthError({ message: "unique index violation" });
        }
        return yield* store.replace(from, to);
      }),
  });

// A user with no email; `owner` claims the new address, unverified, after
// the confirm-time check and before this request's own claim.
const claimedMidConfirm = (owner: string): Harness => {
  const harness = makeHarness((store, records) => ({
    ...store,
    create: (identifier) =>
      Effect.suspend(() => {
        const concurrent = makeIdentifier({
          userId: owner,
          type: "email",
          value: identifier.value,
          now: DateTime.nowUnsafe(),
        });
        MutableHashMap.set(records, concurrent.id, concurrent);
        return store.create(identifier);
      }),
  }));
  MutableHashMap.forEach(harness.identifiers, (identifier, id) => {
    if (identifier.userId === "user-1") MutableHashMap.remove(harness.identifiers, id);
  });
  return harness;
};

const userEmails = (h: Harness, userId: string) =>
  Array.fromIterable(MutableHashMap.values(h.identifiers))
    .filter((identifier) => identifier.userId === userId && identifier.type === "email")
    .map((identifier) => ({ value: identifier.value, verified: identifier.verified }));

describe("AccountManagement — change email: failed claims keep the previous address", () => {
  const NEW_EMAIL = "alice-new@example.com";

  it.effect(
    "a claim taken by another account mid-confirm leaves the previous address in place and verified",
    () =>
      Effect.gen(function* () {
        // Another account claims the new address after the confirm-time check and
        // before this account's replace, so the store's unique index refuses it.
        const harness = makeHarness((store, records) => ({
          ...store,
          replace: (from, to) =>
            Effect.suspend(() => {
              MutableHashMap.set(
                records,
                "rival",
                makeIdentifier({
                  userId: "user-2",
                  type: "email",
                  value: NEW_EMAIL,
                  verified: true,
                  now: DateTime.nowUnsafe(),
                }),
              );
              return store.replace(from, to);
            }),
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );

        expect(err).toBeInstanceOf(AccountTokenError);
        expect(err.message).toBe("Email already in use");
        expect(userEmails(harness, "user-1")).toEqual([
          { value: "alice@example.com", verified: true },
        ]);
        expect(
          Array.fromIterable(MutableHashMap.values(harness.identifiers)).find(
            (value) => value.value === NEW_EMAIL,
          )?.userId,
        ).toBe("user-2");
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);
        expect(harness.revoked).toEqual([]);
        expect(harness.notifiedOld).toEqual([]);
      }),
  );

  it.effect(
    "a store failure on the replace leaves the previous address in place and verified; a retry completes the change",
    () =>
      Effect.gen(function* () {
        let failReplace = true;
        const harness = makeHarness((store) => ({
          ...store,
          replace: (from, to) => {
            if (failReplace) {
              failReplace = false;
              return Effect.fail(new AuthError({ message: "store unavailable" }));
            }
            return store.replace(from, to);
          },
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );

        expect(err).toBeInstanceOf(AuthError);
        expect(userEmails(harness, "user-1")).toEqual([
          { value: "alice@example.com", verified: true },
        ]);

        // The token was not consumed, so the same confirm now succeeds.
        const { user } = yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));
        expect(user.id).toBe("user-1");
        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
        expect(harness.notifiedOld).toEqual([
          { oldEmail: Option.some("alice@example.com"), newEmail: NEW_EMAIL },
        ]);
      }),
  );

  it.effect(
    "a store without transactions that fails between its claim and its release converges on retry",
    () =>
      Effect.gen(function* () {
        // A claim-then-release store whose release fails: the user holds both.
        let failRelease = true;
        const harness = makeHarness((store) => ({
          ...store,
          replace: (from, to) => {
            if (failRelease) {
              failRelease = false;
              return store.create(to).pipe(
                // The memory store holds every identifier type; it never refuses.
                Effect.catchTag("IdentifierRefusedError", Effect.die),
                Effect.andThen(Effect.fail(new AuthError({ message: "store unavailable" }))),
              );
            }
            return store.replace(from, to);
          },
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );
        expect(err).toBeInstanceOf(AuthError);
        expect(userEmails(harness, "user-1")).toEqual([
          { value: "alice@example.com", verified: true },
          { value: NEW_EMAIL, verified: true },
        ]);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);

        // The retry sees the new address as this user's own and releases the old one.
        yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));
        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
      }),
  );

  it.effect(
    "releases every other address the user held, and retries a failed release to completion",
    () =>
      Effect.gen(function* () {
        let failRelease = true;
        const harness = makeHarness((store, records) => ({
          ...store,
          delete: (id) => {
            if (
              failRelease &&
              Option.getOrUndefined(MutableHashMap.get(records, id))?.value ===
                "alice@work.example.com"
            ) {
              failRelease = false;
              return Effect.fail(new AuthError({ message: "store unavailable" }));
            }
            return store.delete(id);
          },
        }));
        const second = makeIdentifier({
          userId: "user-1",
          type: "email",
          value: "alice@work.example.com",
          now: DateTime.add(yield* DateTime.now, { milliseconds: 1000 }),
        });
        MutableHashMap.set(harness.identifiers, second.id, second);
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );
        expect(err).toBeInstanceOf(AuthError);
        // The email of record was replaced; the second address is still to release.
        expect(
          Array.sort(
            userEmails(harness, "user-1").map((email) => email.value),
            Order.String,
          ),
        ).toEqual([NEW_EMAIL, "alice@work.example.com"]);

        yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));
        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
      }),
  );

  it.effect(
    "an email of record released during the confirmation fails with AccountTokenError and keeps the token",
    () =>
      Effect.gen(function* () {
        // The address is released between the read and the replace, and the user
        // does not hold the new one: nothing to converge on.
        const harness = makeHarness((store) => ({
          ...store,
          replace: (from, to) =>
            store.delete(from.id).pipe(Effect.andThen(store.replace(from, to))),
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );

        expect(err).toBeInstanceOf(AccountTokenError);
        expect(err.message).toContain("changed during the confirmation");
        expect(userEmails(harness, "user-1")).toEqual([]);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);
        expect(harness.revoked).toEqual([]);
        expect(harness.notifiedOld).toEqual([]);
      }),
  );

  Array.forEach(
    [
      ["resolves to null", false],
      ["refuses the held value", true],
    ] as const,
    ([label, rejectTakenFirst]) => {
      it.effect(
        `a double-submitted confirmation converges to success when the store ${label}`,
        () =>
          Effect.gen(function* () {
            const harness = makeHarness(doubleSubmit(rejectTakenFirst));
            const { token } = yield* run(harness, (svc) =>
              svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
            );

            const { user } = yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

            expect(user.id).toBe("user-1");
            expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
            expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(false);
            expect(harness.revoked).toEqual(["user-1"]);
            expect(harness.notifiedOld).toEqual([
              { oldEmail: Option.some("alice@example.com"), newEmail: NEW_EMAIL },
            ]);
          }),
      );

      it.effect(
        `a converged confirmation leaves the new address verified when the concurrent write left it unverified and the store ${label}`,
        () =>
          Effect.gen(function* () {
            const harness = makeHarness(doubleSubmit(rejectTakenFirst, false));
            const { token } = yield* run(harness, (svc) =>
              svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
            );

            yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

            expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
            expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(false);
          }),
      );
    },
  );

  it.effect(
    "a store that reports a row already holding the new address, unverified, ends with it verified",
    () =>
      Effect.gen(function* () {
        // The single-table store resolves a stale `from` to the row when the row
        // already holds `to`'s address, as the row stands: here, unverified.
        const harness = makeHarness((store) => ({
          ...store,
          replace: (from, to) =>
            Effect.gen(function* () {
              yield* store.replace(
                from,
                makeIdentifier({
                  userId: to.userId,
                  type: "email",
                  value: to.value,
                  now: yield* DateTime.now,
                }),
              );
              return yield* store.getByValue(to.type, to.value);
            }),
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(false);
      }),
  );

  it.effect(
    "a user who already holds the new address, unverified, ends with it verified and the previous address released",
    () =>
      Effect.gen(function* () {
        const harness = makeHarness();
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );
        const held = makeIdentifier({
          userId: "user-1",
          type: "email",
          value: NEW_EMAIL,
          now: DateTime.add(yield* DateTime.now, { milliseconds: 1000 }),
        });
        MutableHashMap.set(harness.identifiers, held.id, held);

        yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(false);
      }),
  );

  it.effect(
    "a failed verification of a converged address fails and keeps the token; a retry completes the change verified",
    () =>
      Effect.gen(function* () {
        let failSetVerified = true;
        const harness = makeHarness((store) => ({
          ...doubleSubmit(false, false)(store),
          setVerified: (id, verifiedAt) => {
            if (failSetVerified) {
              failSetVerified = false;
              return Effect.fail(new AuthError({ message: "store unavailable" }));
            }
            return store.setVerified(id, verifiedAt);
          },
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );

        expect(err).toBeInstanceOf(AuthError);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);
        expect(harness.revoked).toEqual([]);

        yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));
        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(false);
      }),
  );

  it.effect(
    "an address deleted before its verification fails with AccountTokenError and keeps the token",
    () =>
      Effect.gen(function* () {
        // A concurrent delete removes the converged identifier, so `setVerified`
        // resolves to null.
        const harness = makeHarness((store) => ({
          ...doubleSubmit(false, false)(store),
          setVerified: (id, verifiedAt) =>
            store.delete(id).pipe(Effect.andThen(store.setVerified(id, verifiedAt))),
        }));
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );

        expect(err).toBeInstanceOf(AccountTokenError);
        expect(err.message).toBe("The account's email changed during the confirmation; try again");
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);
        expect(harness.revoked).toEqual([]);
        expect(harness.notifiedOld).toEqual([]);
      }),
  );

  it.effect("a user with no email claims the new address", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      MutableHashMap.forEach(harness.identifiers, (identifier, id) => {
        if (identifier.userId === "user-1") MutableHashMap.remove(harness.identifiers, id);
      });
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
      );
      // No current address to tell.
      expect(harness.notices).toEqual([]);

      yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

      expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
      expect(harness.notifiedOld).toEqual([{ oldEmail: Option.none(), newEmail: NEW_EMAIL }]);
    }),
  );

  it.effect(
    "a double-submitted confirmation by a user with no email converges to success, with the address verified",
    () =>
      Effect.gen(function* () {
        const harness = claimedMidConfirm("user-1");
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const { user } = yield* run(harness, (svc) => svc.confirmEmailChange(token, "user-1"));

        expect(user.id).toBe("user-1");
        expect(userEmails(harness, "user-1")).toEqual([{ value: NEW_EMAIL, verified: true }]);
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(false);
        expect(harness.revoked).toEqual(["user-1"]);
        expect(harness.notifiedOld).toEqual([{ oldEmail: Option.none(), newEmail: NEW_EMAIL }]);
      }),
  );

  it.effect(
    "a user with no email whose claim another account wins mid-confirm fails with Email already in use and keeps the token",
    () =>
      Effect.gen(function* () {
        const harness = claimedMidConfirm("user-2");
        const { token } = yield* run(harness, (svc) =>
          svc.requestEmailChange("user-1", NEW_EMAIL, signedIn("user-1")),
        );

        const err = yield* run(harness, (svc) =>
          Effect.flip(svc.confirmEmailChange(token, "user-1")),
        );

        expect(err).toBeInstanceOf(AccountTokenError);
        expect(err.message).toBe("Email already in use");
        expect(userEmails(harness, "user-1")).toEqual([]);
        expect(
          Array.fromIterable(MutableHashMap.values(harness.identifiers)).find(
            (value) => value.value === NEW_EMAIL,
          )?.userId,
        ).toBe("user-2");
        expect(MutableHashMap.has(harness.tokens, sha256Hex(token))).toBe(true);
        expect(harness.revoked).toEqual([]);
        expect(harness.notifiedOld).toEqual([]);
      }),
  );
});

describe("AccountManagement — delete user", () => {
  it.effect("runs cleanup, revokes sessions, and deletes the user on confirm", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) => svc.requestAccountDeletion("user-2"));
      expect(harness.deleteSends).toEqual([{ email: Option.some("bob@example.com"), token }]);

      const { userId } = yield* run(harness, (svc) => svc.confirmAccountDeletion(token));
      expect(userId).toBe("user-2");
      expect(harness.beforeDeleteCalls).toEqual(["user-2"]);
      expect(harness.revoked).toContain("user-2");
      expect(MutableHashMap.has(harness.users, "user-2")).toBe(false);
      // The user's identifiers are removed too.
      expect(
        Array.fromIterable(MutableHashMap.values(harness.identifiers)).some(
          (identifier) => identifier.userId === "user-2",
        ),
      ).toBe(false);
    }),
  );

  it.effect("rejects a change-email token at the deletion confirm endpoint (wrong purpose)", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { token } = yield* run(harness, (svc) =>
        svc.requestEmailChange("user-1", "alice9@example.com", signedIn("user-1")),
      );
      const err = yield* run(harness, (svc) => Effect.flip(svc.confirmAccountDeletion(token)));
      expect(err).toBeInstanceOf(AccountTokenError);
      // The user still exists.
      expect(MutableHashMap.has(harness.users, "user-1")).toBe(true);
    }),
  );
});
