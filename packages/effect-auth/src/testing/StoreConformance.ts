/**
 * Conformance suites for a store an application brings
 * (`docs/guides/byo-stores.md`). A suite is runner-free data: cases that fail
 * with {@link ConformanceError}. Each case mints its own ids, so cases share
 * one database in any order; pass `seedUser` when rows reference users.
 *
 * @module testing
 */
import type * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as HashSet from "effect/HashSet";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";
import { Base64 } from "effect/encoding";
import { type AccountToken, AccountManagementStore } from "../AccountManagement.ts";
import { type AuditCheckpoint, type AuditRecord, AuditStore } from "../AuditLog.ts";
import * as ApiKey from "../ApiKey.ts";
import {
  type DeviceAuthorizationRecord,
  DeviceAuthorizationStore,
  type DeviceDecision,
} from "../DeviceAuthorization.ts";
import {
  type Approval,
  type DualAuthorizationRequest,
  DualAuthorizationStore,
} from "../DualAuthorization.ts";
import { type EmailVerification, EmailVerificationStore } from "../email/EmailVerification.ts";
import { type EmailOtpPurpose, type EmailOtpRecord, EmailOtpStore } from "../email/EmailOtp.ts";
import { type PhoneOtpPurpose, type PhoneOtpRecord, PhoneOtpStore } from "../PhoneOtp.ts";
import type * as Errors from "../Errors.ts";
import * as Identifier from "../Identifier.ts";
import type { CodeRecord, CodeStore } from "../OtpCode.ts";
import {
  type MultiFactorRecord,
  MultiFactorStore,
  type PendingMultiFactor,
  PendingMultiFactorStore,
} from "../multifactor/MultiFactor.ts";
import {
  ChallengeStore,
  CredentialStore,
  type WebAuthnChallenge,
  type WebAuthnCredential,
} from "../multifactor/WebAuthn.ts";
import {
  type OtpSecondFactorRecord,
  OtpSecondFactorStore,
} from "../multifactor/OtpSecondFactor.ts";
import { GoogleOneTapNonceStore } from "../GoogleOneTap.ts";
import { type OAuthAccount, OAuthAccountStore } from "../oauth/OAuthAccount.ts";
import { MagicLinkStore, type MagicLinkToken } from "../MagicLink.ts";
import { type OneTimeTokenRecord, OneTimeTokenStore } from "../OneTimeToken.ts";
import {
  type OidcAuthorizationCode,
  OidcCodeStore,
  type OidcConsent,
  OidcConsentStore,
  type OidcPushedRequest,
  OidcPushedRequestStore,
  type OidcToken,
  OidcTokenStore,
} from "../OidcProvider.ts";
import { type OidcSessionClient, OidcSessionClientStore } from "../OidcLogout.ts";
import { type PasswordResetToken, PasswordResetStore } from "../password/PasswordReset.ts";
import {
  type Invitation,
  type Member,
  type OrgRole,
  type Organization,
  type OrganizationDomain,
  OrganizationDomainStore,
  InvitationStore,
  MemberStore,
  OrganizationStore,
  type OrganizationStores,
  OrgRoleStore,
  TeamStore,
  type Team,
  type TeamMember,
} from "../Organization.ts";
import { RateLimitStore, type TokenBucketConfig } from "../RateLimit.ts";
import { type SessionLimit, SessionStore } from "../SessionStore.ts";
import { type SsoSession, SsoSessionStore } from "../SsoSession.ts";
import { type TrustedDeviceRecord, TrustedDeviceStore } from "../TrustedDevice.ts";
import { AccountActivityStore, type IdleAccount } from "../AccountActivityStore.ts";
import {
  type ClientCertificateBinding,
  ClientCertificateStore,
} from "../ClientCertificateStore.ts";
import {
  type SsfPendingSet,
  SsfReplayStore,
  type SsfStream,
  SsfStreamStore,
} from "../sharedsignals/StreamStore.ts";
import type * as Types from "../Types.ts";
import { UserServiceStore } from "../User.ts";
import { UserStore } from "../UserStore.ts";

/**
 * A store did not behave as its contract states.
 *
 * @since 0.1.0
 * @category errors
 */
export class ConformanceError extends Schema.TaggedError<
  ConformanceError,
  { readonly brand: unique symbol }
>()("ConformanceError", {
  message: Schema.String,
  /** The contract, as `ConformanceSuite.contract` names it. */
  contract: Schema.String,
  /** The case, as `ConformanceCase.name` names it. */
  case: Schema.String,
}) {}

/**
 * One executable case of a suite.
 *
 * @since 0.1.0
 * @category models
 */
export interface ConformanceCase<E, R> {
  readonly name: string;
  readonly run: Effect.Effect<void, ConformanceError | Errors.AuthError | E, R>;
}

/**
 * A contract's cases.
 *
 * @since 0.1.0
 * @category models
 */
export interface ConformanceSuite<E, R> {
  /** The contract's name, e.g. `"SessionStore"`. */
  readonly contract: string;
  readonly cases: ReadonlyArray<ConformanceCase<E, R>>;
}

/**
 * Options every suite takes.
 *
 * @since 0.1.0
 * @category models
 */
export interface ConformanceOptions<E = never, R = never> {
  /**
   * Write a user row before a case uses its id, for a store whose tables
   * reference the app's users. Omit it when nothing does.
   */
  readonly seedUser?: (user: Types.User) => Effect.Effect<void, E, R>;
}

// ---------------------------------------------------------------------------
// Assertion plumbing
// ---------------------------------------------------------------------------

class Mismatch extends Schema.TaggedError<Mismatch, { readonly brand: unique symbol }>()(
  "Mismatch",
  {
    message: Schema.String,
  },
) {}

/**
 * A value with instants as epoch milliseconds, undefined properties dropped and
 * keys sorted, so two records compare by content alone. An `Option` reads as
 * its value, `None` as `null`, so a case states a miss as `null`.
 */
const canonical = (value: unknown): unknown => {
  if (Option.isOption(value)) return Option.match(value, { onNone: () => null, onSome: canonical });
  if (DateTime.isDateTime(value)) return { $date: DateTime.toEpochMillis(value) };
  if (globalThis.Array.isArray(value)) return value.map(canonical);
  if (Predicate.isObject(value)) {
    return Record.fromEntries(
      Array.sort(
        Record.toEntries(value).filter(([, field]) => field !== undefined),
        Order.mapInput(Order.String, ([key]: readonly [string, unknown]) => key),
      ).map(([key, field]) => [key, canonical(field)]),
    );
  }
  return value;
};

const encodeJson = Schema.encodeUnknownOption(Schema.fromJsonString(Schema.Unknown));

const show = (value: unknown): string =>
  Option.getOrElse(encodeJson(canonical(value)), () => String(value));

const expectEqual = (
  what: string,
  actual: unknown,
  expected: unknown,
): Effect.Effect<void, Mismatch> =>
  show(actual) === show(expected)
    ? Effect.void
    : Effect.fail(
        new Mismatch({ message: `${what}: expected ${show(expected)}, got ${show(actual)}` }),
      );

const expectThat = (what: string, holds: boolean): Effect.Effect<void, Mismatch> =>
  holds ? Effect.void : Effect.fail(new Mismatch({ message: what }));

/** Run `effect` and require it to fail with the tag `tag`. */
const expectFailure = <A, E, R>(
  what: string,
  effect: Effect.Effect<A, E, R>,
  tag: string,
): Effect.Effect<void, Mismatch, R> =>
  Effect.flatMap(Effect.exit(effect), (exit) => {
    if (Exit.isSuccess(exit)) {
      return Effect.fail(
        new Mismatch({ message: `${what}: expected ${tag}, succeeded with ${show(exit.value)}` }),
      );
    }
    const error = Exit.findErrorOption(exit);
    const actual =
      Option.isSome(error) &&
      Predicate.isObjectOrArray(error.value) &&
      Predicate.hasProperty(error.value, "_tag")
        ? String(error.value._tag)
        : "a defect";
    return expectThat(`${what}: expected ${tag}, failed with ${actual}`, actual === tag);
  });

const uuid = (): string => globalThis.crypto.randomUUID();

/** A random 64-hex-digit string: the shape of the SHA-256 digests stores index. */
const digest = (): string => `${uuid()}${uuid()}`.replaceAll("-", "");

/** A millisecond-precision instant, `offset` ms from a fixed base. */
const instant = (offset = 0): DateTime.Utc =>
  DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offset });

const makeUser = (id: string): Types.User => ({
  id,
  name: "Conformance User",
  createdAt: instant(),
  updatedAt: instant(),
  attributes: { conformance: true },
});

const suite = <E, R, S>(
  contract: string,
  options: ConformanceOptions<E, R> = {},
  cases: ReadonlyArray<{
    readonly name: string;
    readonly run: (
      newUser: () => Effect.Effect<string, E, R>,
    ) => Effect.Effect<
      void,
      Mismatch | Errors.AuthError | Identifier.IdentifierRefusedError | E,
      R | S
    >;
  }>,
): ConformanceSuite<E, R | S> => {
  const newUser = (): Effect.Effect<string, E, R> => {
    const id = uuid();
    const seed = options.seedUser;
    return seed === undefined ? Effect.succeed(id) : Effect.as(seed(makeUser(id)), id);
  };
  return {
    contract,
    cases: cases.map(({ name, run }) => ({
      name,
      run: Effect.mapError(run(newUser), (error) =>
        // A store that refuses an identifier a case writes cannot serve the
        // contract the suite checks.
        error instanceof Mismatch || error instanceof Identifier.IdentifierRefusedError
          ? new ConformanceError({
              message: `${contract}: ${name}: ${error.message}`,
              contract,
              case: name,
            })
          : error,
      ),
    })),
  };
};

// ---------------------------------------------------------------------------
// SessionStore
// ---------------------------------------------------------------------------

const makeSession = (userId: string, offset = 0): Types.Session => ({
  id: digest(),
  userId,
  expiresAt: instant(offset + 24 * 60 * 60 * 1000),
  createdAt: instant(offset),
  lastActivityAt: instant(offset),
  attributes: { device: "laptop", nested: { trusted: true, scopes: ["a", "b"] } },
});

/** Run `body` against the store's optional `createWithinLimit`; a store without one passes. */
const withinLimit = <E2, R2>(
  body: (
    store: typeof SessionStore.Service,
    createWithinLimit: NonNullable<(typeof SessionStore.Service)["createWithinLimit"]>,
  ) => Effect.Effect<void, E2, R2>,
): Effect.Effect<void, E2, R2 | SessionStore> =>
  Effect.flatMap(SessionStore, (store) =>
    store.createWithinLimit === undefined ? Effect.void : body(store, store.createWithinLimit),
  );

const sessionIds = (sessions: ReadonlyArray<Types.Session>): ReadonlyArray<string> =>
  Array.sort(
    sessions.map((session) => session.id),
    Order.String,
  );

/**
 * The `SessionStore` contract: sessions round-trip with their instants and
 * attributes, a miss is `None`, deletes of unknown ids are no-ops, and the
 * per-user operations touch that user's sessions only.
 *
 * @since 0.1.0
 * @category suites
 */
export const sessionStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | SessionStore> =>
  suite<E, R, SessionStore>("SessionStore", options, [
    {
      name: "create returns the session, and get reads it back with its dates and attributes",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          const created = yield* store.create(session);
          yield* expectEqual("create", created, session);
          yield* expectEqual("get", yield* store.get(session.id), session);
        }),
    },
    {
      name: "get of an unknown id is null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          yield* expectEqual("get", yield* store.get(digest()), null);
        }),
    },
    {
      name: "update writes expiresAt, lastActivityAt and attributes",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          const changed: Types.Session = {
            ...session,
            expiresAt: instant(48 * 60 * 60 * 1000),
            lastActivityAt: instant(60 * 1000),
            attributes: { device: "phone" },
          };
          yield* expectEqual("update", yield* store.update(changed), changed);
          yield* expectEqual("get after update", yield* store.get(session.id), changed);
        }),
    },
    {
      name: "update of a session deleted meanwhile creates nothing",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const userId = yield* newUser();
          const revoked = makeSession(userId);
          const signedOut = makeSession(userId);
          yield* store.create(revoked);
          yield* store.create(signedOut);
          // Revoked by deleteByUserId and signed out by delete between a read and its write.
          yield* store.deleteByUserId(userId);
          yield* store.update({ ...revoked, attributes: { device: "phone" } });
          yield* store.update({ ...makeSession(userId), id: signedOut.id });
          yield* store.update(makeSession(userId));
          yield* expectEqual("get of the revoked session", yield* store.get(revoked.id), null);
          yield* expectEqual("get of the signed-out session", yield* store.get(signedOut.id), null);
          yield* expectEqual("the user's sessions", yield* store.listByUserId(userId), []);
        }),
    },
    {
      name: "setAttributes merges the named attributes into the stored bag, and writes nothing else",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = {
            ...makeSession(yield* newUser()),
            attributes: { device: "phone", organization: "acme" },
          };
          yield* store.create(session);
          const touch = {
            lastActivityAt: instant(60 * 1000),
            expiresAt: instant(48 * 60 * 60 * 1000),
          };
          yield* store.touch(session.id, touch);
          const updated: Types.Session = {
            ...session,
            ...touch,
            attributes: { device: "laptop", organization: "acme", note: { nested: [1, null] } },
          };
          yield* expectEqual(
            "setAttributes",
            yield* store.setAttributes(session.id, {
              set: { device: "laptop", note: { nested: [1, null] } },
            }),
            updated,
          );
          yield* expectEqual("get after setAttributes", yield* store.get(session.id), updated);
        }),
    },
    {
      name: "setAttributes with unlessPresent writes nothing while the bag holds that key",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          const bind = (value: string) =>
            store.setAttributes(session.id, { set: { bound: value }, unlessPresent: "bound" });
          const outcomes = yield* Effect.forEach(["a", "b", "c", "d"], bind, {
            concurrency: "unbounded",
          });
          yield* expectEqual("writes that landed", Array.getSomes(outcomes).length, 1);
          yield* expectEqual(
            "get after the writes",
            yield* store.get(session.id),
            Option.flatten(Array.findFirst(outcomes, Option.isSome)),
          );
        }),
    },
    {
      name: "concurrent setAttributes calls on one session all land",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          const keys = Array.makeBy(8, (index) => `key${index}`);
          yield* Effect.forEach(
            keys,
            (key, index) => store.setAttributes(session.id, { set: { [key]: index } }),
            { concurrency: "unbounded", discard: true },
          );
          yield* expectEqual("get after the writes", yield* store.get(session.id), {
            ...session,
            attributes: {
              ...session.attributes,
              ...Record.fromEntries(keys.map((key, index) => [key, index])),
            },
          });
        }),
    },
    {
      name: "setAttributes of a deleted or unknown session is null and creates nothing",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          yield* store.delete(session.id);
          const update = { set: { device: "phone" } };
          yield* expectEqual(
            "setAttributes of a deleted session",
            yield* store.setAttributes(session.id, update),
            null,
          );
          yield* expectEqual("get after setAttributes", yield* store.get(session.id), null);
          yield* expectEqual(
            "setAttributes of an unknown id",
            yield* store.setAttributes(digest(), update),
            null,
          );
        }),
    },
    {
      name: "touch moves only lastActivityAt and expiresAt, keeping a concurrent update's attributes",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          // Another writer changes the attributes after the refresh read the session.
          const changed: Types.Session = { ...session, attributes: { organization: "acme" } };
          yield* store.update(changed);
          const touch = {
            lastActivityAt: instant(60 * 1000),
            expiresAt: instant(48 * 60 * 60 * 1000),
          };
          const touched: Types.Session = { ...changed, ...touch };
          yield* expectEqual("touch", yield* store.touch(session.id, touch), touched);
          yield* expectEqual("get after touch", yield* store.get(session.id), touched);
        }),
    },
    {
      name: "touch of a deleted or unknown session is null and creates nothing",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          yield* store.delete(session.id);
          const touch = {
            lastActivityAt: instant(60 * 1000),
            expiresAt: instant(48 * 60 * 60 * 1000),
          };
          yield* expectEqual(
            "touch of a deleted session",
            yield* store.touch(session.id, touch),
            null,
          );
          yield* expectEqual("get after touch", yield* store.get(session.id), null);
          yield* expectEqual("touch of an unknown id", yield* store.touch(digest(), touch), null);
        }),
    },
    {
      name: "touch of a session expired by lastActivityAt is null and leaves it as it was",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const session = makeSession(yield* newUser());
          yield* store.create(session);
          const late = {
            lastActivityAt: instant(24 * 60 * 60 * 1000 + 1),
            expiresAt: instant(48 * 60 * 60 * 1000),
          };
          yield* expectEqual("touch", yield* store.touch(session.id, late), null);
          yield* expectEqual("get after touch", yield* store.get(session.id), session);
        }),
    },
    {
      name: "createWithinLimit evicts the oldest counted sessions to make room, or refuses and writes nothing",
      run: (newUser) =>
        withinLimit((store, createWithinLimit) =>
          Effect.gen(function* () {
            const userId = yield* newUser();
            const oldest = makeSession(userId);
            const middle = makeSession(userId, 1);
            const exempt = { ...makeSession(userId, -1), attributes: { exempt: true } };
            const expired = { ...makeSession(userId, -2), expiresAt: instant(-1) };
            yield* Effect.forEach([oldest, middle, exempt, expired], store.create, {
              concurrency: 1,
              discard: true,
            });
            const limit: SessionLimit = {
              max: 2,
              policy: "evictOldest",
              counts: (session) => session.attributes["exempt"] !== true,
              now: instant(2),
            };
            const next = makeSession(userId, 2);
            const evicted = yield* createWithinLimit(next, limit);
            yield* expectEqual(
              "evicted",
              Option.map(evicted, sessionIds),
              Option.some([oldest.id]),
            );
            yield* expectEqual(
              "held after eviction",
              sessionIds(yield* store.listByUserId(userId)),
              sessionIds([middle, exempt, expired, next]),
            );
            const refused = yield* createWithinLimit(makeSession(userId, 3), {
              ...limit,
              policy: "refuse",
            });
            yield* expectEqual("refused", refused, Option.none());
            yield* expectEqual(
              "held after a refusal",
              sessionIds(yield* store.listByUserId(userId)),
              sessionIds([middle, exempt, expired, next]),
            );
          }),
        ),
    },
    {
      name: "concurrent createWithinLimit calls for one user never pass the cap",
      run: (newUser) =>
        withinLimit((store, createWithinLimit) =>
          Effect.gen(function* () {
            const userId = yield* newUser();
            const limit: SessionLimit = {
              max: 3,
              policy: "refuse",
              counts: () => true,
              now: instant(),
            };
            const outcomes = yield* Effect.all(
              Array.makeBy(8, (index) => createWithinLimit(makeSession(userId, index), limit)),
              { concurrency: "unbounded" },
            );
            yield* expectEqual("issued", Array.getSomes(outcomes).length, 3);
            yield* expectEqual("held", (yield* store.listByUserId(userId)).length, 3);
          }),
        ),
    },
    {
      name: "delete removes one session, and is a no-op for an unknown id",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const userId = yield* newUser();
          const gone = makeSession(userId);
          const kept = makeSession(userId, 1);
          yield* store.create(gone);
          yield* store.create(kept);
          yield* store.delete(gone.id);
          yield* store.delete(digest());
          yield* expectEqual("get of the deleted session", yield* store.get(gone.id), null);
          yield* expectEqual("get of the other session", yield* store.get(kept.id), kept);
        }),
    },
    {
      name: "listByUserId lists that user's sessions only, and [] for a user with none",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          const first = makeSession(userId);
          const second = makeSession(userId, 1);
          yield* store.create(first);
          yield* store.create(second);
          yield* store.create(makeSession(otherId));
          yield* expectEqual(
            "listByUserId",
            sessionIds(yield* store.listByUserId(userId)),
            sessionIds([first, second]),
          );
          yield* expectEqual(
            "listByUserId of a user with none",
            yield* store.listByUserId(uuid()),
            [],
          );
        }),
    },
    {
      name: "deleteByUserId removes that user's sessions only, and is a no-op for a user with none",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SessionStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          yield* store.create(makeSession(userId));
          yield* store.create(makeSession(userId, 1));
          const other = makeSession(otherId);
          yield* store.create(other);
          yield* store.deleteByUserId(userId);
          yield* store.deleteByUserId(uuid());
          yield* expectEqual(
            "listByUserId after deleteByUserId",
            yield* store.listByUserId(userId),
            [],
          );
          yield* expectEqual("the other user's session", yield* store.get(other.id), other);
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// UserStore
// ---------------------------------------------------------------------------

/**
 * Options for {@link userStoreConformance}: `UserStore` only reads, so the
 * suite writes its users through `seedUser`.
 *
 * @since 0.1.0
 * @category models
 */
export interface UserStoreConformanceOptions<E = never, R = never> {
  /** Write `user` as the app's own user writer would. */
  readonly seedUser: (user: Types.User) => Effect.Effect<void, E, R>;
}

/**
 * The `UserStore` contract: a seeded user reads back with its fields,
 * instants and attributes, and a miss is `None`.
 *
 * @since 0.1.0
 * @category suites
 */
export const userStoreConformance = <E = never, R = never>(
  options: UserStoreConformanceOptions<E, R>,
): ConformanceSuite<E, R | UserStore> =>
  suite<E, R, UserStore>("UserStore", undefined, [
    {
      name: "get reads a user back with its name, image, dates and attributes",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserStore;
          const user: Types.User = {
            id: uuid(),
            name: "Ada",
            image: "https://example.test/ada.png",
            createdAt: instant(),
            updatedAt: instant(1000),
            attributes: { role: "admin", nested: { flags: ["a"] } },
          };
          yield* options.seedUser(user);
          yield* expectEqual("get", yield* store.get(user.id), user);
        }),
    },
    {
      name: "get reads a user with no name or image back without them",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserStore;
          const user: Types.User = {
            id: uuid(),
            createdAt: instant(),
            updatedAt: instant(),
            attributes: {},
          };
          yield* options.seedUser(user);
          yield* expectEqual("get", yield* store.get(user.id), user);
        }),
    },
    {
      name: "get of an unknown id is null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserStore;
          yield* expectEqual("get", yield* store.get(uuid()), null);
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// UserServiceStore
// ---------------------------------------------------------------------------

/**
 * The `UserServiceStore` contract's targeted writes: `updateProfile` leaves
 * the attribute bag as stored, `updateAttributes` writes only the keys it
 * names, concurrent attribute writes to one user all land, and both answer
 * `None` for an unknown id. `seedUser` writes the user as the app's own
 * writer would.
 *
 * @since 0.13.0
 * @category suites
 */
export const userServiceStoreConformance = <E = never, R = never>(
  options: UserStoreConformanceOptions<E, R>,
): ConformanceSuite<E, R | UserServiceStore> => {
  const seeded = (attributes: Types.Attributes) =>
    Effect.gen(function* () {
      const user: Types.User = {
        id: uuid(),
        name: "Ada",
        image: "https://example.test/ada.png",
        createdAt: instant(),
        updatedAt: instant(),
        attributes,
      };
      yield* options.seedUser(user);

      return user;
    });
  return suite<E, R, UserServiceStore>("UserServiceStore", undefined, [
    {
      name: "updateProfile writes the named fields and leaves the attribute bag as stored",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserServiceStore;
          const user = yield* seeded({ role: "member" });
          // Another writer changes the bag after this caller's read.
          yield* store.updateAttributes(user.id, {
            set: { banned: true },
            updatedAt: instant(500),
          });
          const answered = yield* store.updateProfile(user.id, {
            name: "Ada Lovelace",
            updatedAt: instant(1000),
          });
          const expected: Types.User = {
            ...user,
            name: "Ada Lovelace",
            updatedAt: instant(1000),
            attributes: { role: "member", banned: true },
          };
          yield* expectEqual("updateProfile", answered, Option.some(expected));
          yield* expectEqual("get", yield* store.get(user.id), Option.some(expected));
        }),
    },
    {
      name: "updateAttributes removes and sets only the keys it names",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserServiceStore;
          const user = yield* seeded({ role: "member", banned: true, banReason: "spam", kept: 1 });
          const answered = yield* store.updateAttributes(user.id, {
            remove: ["banned", "banReason", "absent"],
            set: { banned: false, role: "admin" },
            updatedAt: instant(1000),
          });
          const expected: Types.User = {
            ...user,
            updatedAt: instant(1000),
            attributes: { role: "admin", banned: false, kept: 1 },
          };
          yield* expectEqual("updateAttributes", answered, Option.some(expected));
          yield* expectEqual("get", yield* store.get(user.id), Option.some(expected));
        }),
    },
    {
      name: "concurrent updateAttributes calls on one user all land",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserServiceStore;
          const user = yield* seeded({ role: "member" });
          const keys = Array.makeBy(8, (index) => `key${index}`);
          yield* Effect.forEach(
            keys,
            (key, index) =>
              store.updateAttributes(user.id, { set: { [key]: index }, updatedAt: instant(index) }),
            { concurrency: "unbounded", discard: true },
          );
          const stored = yield* store.get(user.id);
          yield* expectEqual(
            "attributes after concurrent writes",
            Option.map(stored, (found) => found.attributes),
            Option.some({
              role: "member",
              ...Record.fromEntries(keys.map((key, index) => [key, index])),
            }),
          );
        }),
    },
    {
      name: "updateProfile and updateAttributes of an unknown id are None",
      run: () =>
        Effect.gen(function* () {
          const store = yield* UserServiceStore;
          const id = uuid();
          yield* expectEqual(
            "updateProfile",
            yield* store.updateProfile(id, { name: "Nobody", updatedAt: instant() }),
            null,
          );
          yield* expectEqual(
            "updateAttributes",
            yield* store.updateAttributes(id, { set: { banned: true }, updatedAt: instant() }),
            null,
          );
          yield* expectEqual("get", yield* store.get(id), null);
        }),
    },
  ]);
};

// ---------------------------------------------------------------------------
// IdentifierStore
// ---------------------------------------------------------------------------

const email = (userId: string, verified = false): Identifier.Identifier =>
  Identifier.makeIdentifier({
    userId,
    type: "email",
    value: `${uuid()}@example.test`,
    verified,
    now: instant(),
  });

/**
 * What every identifier store reports faithfully, whatever else it derives. The
 * `id` is not among them: a store that keeps the identifier on the user's own
 * row reports the user's id, so every case works from the record as the store
 * reports it (what `create` returns), never from the one it handed in.
 */
const identity = (found: Option.Option<Identifier.Identifier> | Identifier.Identifier) =>
  Option.match(Option.isOption(found) ? found : Option.some(found), {
    onNone: () => null,
    onSome: (identifier) => ({
      userId: identifier.userId,
      type: identifier.type,
      value: identifier.value,
      verified: identifier.verified,
    }),
  });

const values = (identifiers: ReadonlyArray<Identifier.Identifier>) =>
  identifiers.map((identifier) => [identifier.value, identifier.verified]);

/**
 * The `IdentifierStore` contract, over email identifiers so a store that keeps
 * one email on the user's own row qualifies as well as one with an
 * identifiers table: lookups and misses, `(type, value)` uniqueness (which
 * `claimIdentifier` relies on), listing, verification, deletes, and every
 * rule of `replace`.
 *
 * @since 0.1.0
 * @category suites
 */
export const identifierStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | Identifier.IdentifierStore> =>
  suite<E, R, Identifier.IdentifierStore>("IdentifierStore", options, [
    {
      name: "getByValue resolves an identifier by (type, value), and misses with null",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const claim = email(yield* newUser());
          const created = yield* store.create(claim);
          yield* expectEqual("create", identity(created), identity(claim));
          const found = yield* store.getByValue("email", claim.value);
          yield* expectEqual("getByValue", identity(found), identity(claim));
          yield* expectEqual(
            "getByValue's id",
            Option.map(found, (item) => item.id),
            created.id,
          );
          yield* expectEqual(
            "getByValue of an unclaimed value",
            yield* store.getByValue("email", `${uuid()}@example.test`),
            null,
          );
          yield* expectEqual(
            "getByValue under another type",
            yield* store.getByValue("phone", claim.value),
            null,
          );
        }),
    },
    {
      name: "create refuses a claimed (type, value) with AuthError, which claimIdentifier reports as taken",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const owner = yield* newUser();
          const rival = yield* newUser();
          const claim = email(owner);
          yield* store.create(claim);
          const duplicate = { ...email(rival), value: claim.value };
          yield* expectFailure("create of a claimed value", store.create(duplicate), "AuthError");
          yield* expectFailure(
            "claimIdentifier of a claimed value",
            Identifier.claimIdentifier(store, { ...email(rival), value: claim.value }),
            "IdentifierTakenError",
          );
          yield* expectEqual(
            "the claimed value's holder",
            Option.map(yield* store.getByValue("email", claim.value), (found) => found.userId),
            owner,
          );
        }),
    },
    {
      name: "getByValue matches exactly: values differing only by case, accent or width are distinct",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const owner = yield* newUser();
          const rival = yield* newUser();
          const claim = { ...email(owner), value: `bob-${uuid()}@example.test` };
          yield* store.create(claim);
          const lookAlike = claim.value.replace("@example.", "@exämple.");
          yield* expectEqual(
            "getByValue of an accented, an upper-case and a full-width variant",
            yield* Effect.forEach(
              [lookAlike, claim.value.toUpperCase(), claim.value.replace("bob-", "ｂｏｂ-")],
              (value) => store.getByValue("email", value),
              { concurrency: 1 },
            ),
            [null, null, null],
          );
          // The look-alike is a value of its own, which another user can hold.
          yield* store.create({ ...email(rival), value: lookAlike });
          yield* expectEqual(
            "the look-alike's holder",
            Option.map(yield* store.getByValue("email", lookAlike), (found) => found.userId),
            rival,
          );
          yield* expectEqual(
            "the original's holder",
            Option.map(yield* store.getByValue("email", claim.value), (found) => found.userId),
            owner,
          );
        }),
    },
    {
      name: "listByUser lists a user's identifiers, and [] for a user with none",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const claim = email(userId);
          yield* store.create(claim);
          yield* expectEqual("listByUser", (yield* store.listByUser(userId)).map(identity), [
            identity(claim),
          ]);
          yield* expectEqual(
            "listByUser of a seeded user with none",
            yield* store.listByUser(yield* newUser()),
            [],
          );
          yield* expectEqual("listByUser of an unknown user", yield* store.listByUser(uuid()), []);
        }),
    },
    {
      name: "setVerified marks the identifier verified, and is null for an unknown id",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const claim = email(yield* newUser());
          const created = yield* store.create(claim);
          const verified = yield* store.setVerified(created.id, instant(1000));
          yield* expectEqual(
            "setVerified",
            Option.map(verified, (item) => item.verified),
            true,
          );
          yield* expectEqual(
            "getByValue after setVerified",
            Option.map(yield* store.getByValue("email", claim.value), (found) => found.verified),
            true,
          );
          yield* expectEqual(
            "setVerified of an unknown id",
            yield* store.setVerified(uuid(), instant()),
            null,
          );
        }),
    },
    {
      name: "delete removes one identifier, and is a no-op for an unknown id",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          const gone = email(userId);
          const kept = email(otherId);
          const created = yield* store.create(gone);
          yield* store.create(kept);
          yield* store.delete(created.id);
          yield* store.delete(uuid());
          yield* expectEqual(
            "getByValue of the deleted identifier",
            yield* store.getByValue("email", gone.value),
            null,
          );
          yield* expectEqual("listByUser after delete", yield* store.listByUser(userId), []);
          yield* expectEqual(
            "the other user's identifier",
            identity(yield* store.getByValue("email", kept.value)),
            identity(kept),
          );
        }),
    },
    {
      name: "deleteByUser removes that user's identifiers only, and is a no-op for a user with none",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          yield* store.create(email(userId));
          const kept = email(otherId);
          yield* store.create(kept);
          yield* store.deleteByUser(userId);
          yield* store.deleteByUser(uuid());
          yield* expectEqual("listByUser after deleteByUser", yield* store.listByUser(userId), []);
          yield* expectEqual(
            "the other user's identifiers",
            (yield* store.listByUser(otherId)).map(identity),
            [identity(kept)],
          );
        }),
    },
    {
      name: "replace swaps the identifier, and the old value is free to claim again",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          const from = yield* store.create(email(userId));
          const to = email(userId, true);
          const replaced = yield* store.replace(from, to);
          yield* expectEqual(
            "replace",
            Option.map(replaced, (item) => [item.userId, item.value, item.verified]),
            [userId, to.value, true],
          );
          yield* expectEqual("listByUser after replace", values(yield* store.listByUser(userId)), [
            [to.value, true],
          ]);
          yield* expectEqual(
            "getByValue of the old value",
            yield* store.getByValue("email", from.value),
            null,
          );
          yield* expectEqual(
            "getByValue of the new value",
            Option.map(yield* store.getByValue("email", to.value), (found) => found.userId),
            userId,
          );
          const reclaimed = yield* Identifier.claimIdentifier(store, {
            ...email(otherId),
            value: from.value,
          }).pipe(
            Effect.catchTag("IdentifierTakenError", () =>
              Effect.fail(
                new Mismatch({ message: "claim of the released value: still taken after replace" }),
              ),
            ),
          );
          yield* expectEqual("claim of the released value", reclaimed.userId, otherId);
        }),
    },
    {
      name: "replace refuses a value another user holds with AuthError, which replaceIdentifier reports as taken, and keeps the old one",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          const from = yield* store.create(email(userId, true));
          const held = email(otherId);
          yield* store.create(held);
          yield* expectFailure(
            "replace with a held value",
            store.replace(from, { ...email(userId), value: held.value }),
            "AuthError",
          );
          yield* expectFailure(
            "replaceIdentifier with a held value",
            Identifier.replaceIdentifier(store, from, { ...email(userId), value: held.value }),
            "IdentifierTakenError",
          );
          yield* expectEqual(
            "listByUser after the refusal",
            values(yield* store.listByUser(userId)),
            [[from.value, true]],
          );
          yield* expectEqual(
            "the held value's holder",
            Option.map(yield* store.getByValue("email", held.value), (found) => found.userId),
            otherId,
          );
        }),
    },
    {
      name: "replace of an identifier the user no longer holds is null and writes nothing",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const current = yield* store.create(email(userId));
          const stale: Identifier.Identifier = { ...current, value: `${uuid()}@example.test` };
          const to = email(userId);
          yield* expectEqual(
            "replace of a stale identifier",
            yield* store.replace(stale, to),
            null,
          );
          yield* expectFailure(
            "replaceIdentifier of a stale identifier",
            Identifier.replaceIdentifier(store, stale, email(userId)),
            "IdentifierNotFoundError",
          );
          yield* expectEqual(
            "listByUser after the stale replace",
            values(yield* store.listByUser(userId)),
            [[current.value, false]],
          );
          yield* expectEqual(
            "getByValue of the replacement",
            yield* store.getByValue("email", to.value),
            null,
          );
        }),
    },
    {
      name: "of two concurrent replaces of one identifier, at most one succeeds and the user holds one value",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const current = yield* store.create(email(userId));
          const answers = yield* Effect.all(
            [store.replace(current, email(userId)), store.replace(current, email(userId))],
            { concurrency: "unbounded" },
          );
          const won = Array.filter(answers, Option.isSome).length;
          yield* expectThat(`at most one replace succeeds, got ${won}`, won <= 1);
          yield* expectEqual("values the user holds", (yield* store.listByUser(userId)).length, 1);
        }),
    },
    {
      name: "replace refuses a replacement for another user, of another type, with the same id, or of the same value",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* Identifier.IdentifierStore;
          const userId = yield* newUser();
          const otherId = yield* newUser();
          const from = yield* store.create(email(userId));
          const fresh = email(userId);
          yield* expectFailure(
            "replace for another user",
            store.replace(from, email(otherId)),
            "AuthError",
          );
          yield* expectFailure(
            "replace with another type",
            store.replace(
              from,
              Identifier.makeIdentifier({
                userId,
                type: "username",
                value: uuid(),
                now: instant(),
              }),
            ),
            "AuthError",
          );
          yield* expectFailure(
            "replace keeping the id",
            store.replace(from, { ...fresh, id: from.id }),
            "AuthError",
          );
          yield* expectFailure(
            "replace with the same value",
            store.replace(from, { ...email(userId, true), value: from.value }),
            "AuthError",
          );
          yield* expectEqual(
            "listByUser after the refusals",
            values(yield* store.listByUser(userId)),
            [[from.value, false]],
          );
          yield* expectEqual("the other user's identifiers", yield* store.listByUser(otherId), []);
          yield* expectEqual(
            "getByValue of the refused value",
            yield* store.getByValue("email", fresh.value),
            null,
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// ApiKeyStore
// ---------------------------------------------------------------------------

const baseApiKey = (userId: string): ApiKey.ApiKey => ({
  id: uuid(),
  start: "abc123",
  keyHash: digest(),
  userId,
  enabled: true,
  metadata: { purpose: "conformance" },
  createdAt: instant(),
  updatedAt: instant(),
});

/** Every optional field set, so a store's round trip is checked for each. */
const fullApiKeyFields = () => ({
  name: "CI deploy key",
  prefix: "app_",
  expiresAt: instant(24 * 60 * 60 * 1000),
  lastUsedAt: instant(1000),
  permissions: { projects: ["read", "write"] },
  remaining: 10,
  refillAmount: 5,
  refillInterval: 60_000,
  refillMax: 10,
  lastRefillAt: instant(),
  rateLimit: { maxRequests: 100, windowMs: 60_000 },
});

const makeApiKey = (userId: string, full = false): ApiKey.ApiKey =>
  full ? { ...baseApiKey(userId), ...fullApiKeyFields() } : baseApiKey(userId);

/** Concurrent `recordUse` calls the race case sends at one key. */
const apiKeyRacers = 8;

const keyIds = (keys: ReadonlyArray<ApiKey.ApiKey>): ReadonlyArray<string> =>
  Array.sort(
    keys.map((key) => key.id),
    Order.String,
  );

/**
 * The `ApiKeyStore` contract: keys round-trip with every optional field, read
 * by id and by hash, misses are `None`, `update` writes, `recordUse` spends
 * atomically and moves only the usage fields, and the per-user list
 * and the per-user delete touch that user's keys only.
 *
 * @since 0.1.0
 * @category suites
 */
export const apiKeyStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | ApiKey.ApiKeyStore> =>
  suite<E, R, ApiKey.ApiKeyStore>("ApiKeyStore", options, [
    {
      name: "create returns the key, and get and getByHash read it back with every field",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const userId = yield* newUser();
          yield* Effect.forEach(
            [makeApiKey(userId, true), makeApiKey(userId)],
            (key) =>
              Effect.gen(function* () {
                yield* expectEqual("create", yield* store.create(key), key);
                yield* expectEqual("get", yield* store.get(key.id), key);
                yield* expectEqual("getByHash", yield* store.getByHash(key.keyHash), key);
              }),
            { concurrency: 1, discard: true },
          );
        }),
    },
    {
      name: "get and getByHash of an unknown key are null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          yield* expectEqual("get", yield* store.get(uuid()), null);
          yield* expectEqual("getByHash", yield* store.getByHash(digest()), null);
        }),
    },
    {
      name: "update writes every field an owner may edit, and is None for an unknown key",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const key = makeApiKey(yield* newUser(), true);
          yield* store.create(key);
          const changes: ApiKey.ApiKeyChanges = {
            name: "renamed",
            enabled: false,
            expiresAt: instant(9000),
            permissions: { projects: ["read"] },
            metadata: { purpose: "rotated" },
            remaining: 3,
            refillAmount: 2,
            refillInterval: 4000,
            refillMax: 7,
            lastRefillAt: instant(5000),
            rateLimit: { maxRequests: 11, windowMs: 1300 },
            updatedAt: instant(5000),
          };
          const changed: ApiKey.ApiKey = { ...key, ...changes };
          yield* expectEqual("update", yield* store.update(key.id, changes), changed);
          yield* expectEqual("get after update", yield* store.get(key.id), changed);
          const unknown = uuid();
          yield* expectEqual(
            "update of an unknown key",
            yield* store.update(unknown, changes),
            null,
          );
          yield* expectEqual("get of the unknown key", yield* store.get(unknown), null);
        }),
    },
    {
      name: "update leaves every field it is not given as stored, a use spent since the read included",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const key = makeApiKey(yield* newUser(), true);
          yield* store.create(key);
          const usedAt = instant(2000);
          yield* store.recordUse(key.id, { usedAt });
          yield* store.update(key.id, { enabled: false, updatedAt: instant(2500) });
          const renamed: ApiKey.ApiKey = {
            ...key,
            name: "renamed",
            enabled: false,
            remaining: 9,
            lastUsedAt: usedAt,
            updatedAt: instant(3000),
          };
          yield* expectEqual(
            "update",
            yield* store.update(key.id, { name: "renamed", updatedAt: instant(3000) }),
            renamed,
          );
          yield* expectEqual("get after update", yield* store.get(key.id), renamed);
        }),
    },
    {
      name: "delete removes the key, and is a no-op for an unknown id",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const userId = yield* newUser();
          const gone = makeApiKey(userId);
          const kept = makeApiKey(userId);
          yield* store.create(gone);
          yield* store.create(kept);
          yield* store.delete(gone.id);
          yield* store.delete(uuid());
          yield* expectEqual("get of the deleted key", yield* store.get(gone.id), null);
          yield* expectEqual(
            "getByHash of the deleted key",
            yield* store.getByHash(gone.keyHash),
            null,
          );
          yield* expectEqual("get of the other key", yield* store.get(kept.id), kept);
        }),
    },
    {
      name: "listByUserId lists that user's keys only, and [] for a user with none",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const userId = yield* newUser();
          const first = makeApiKey(userId);
          const second = makeApiKey(userId, true);
          yield* store.create(first);
          yield* store.create(second);
          yield* store.create(makeApiKey(yield* newUser()));
          yield* expectEqual(
            "listByUserId",
            keyIds(yield* store.listByUserId(userId)),
            keyIds([first, second]),
          );
          yield* expectEqual(
            "listByUserId of a user with none",
            yield* store.listByUserId(uuid()),
            [],
          );
        }),
    },
    {
      name: "recordUse spends one use and moves only the usage fields",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const key = makeApiKey(yield* newUser(), true);
          yield* store.create(key);
          // An owner's edit lands between a verify's read and its spend.
          const edit: ApiKey.ApiKeyChanges = {
            name: "narrowed",
            permissions: { projects: ["read"] },
            expiresAt: instant(12 * 60 * 60 * 1000),
            updatedAt: instant(1500),
          };
          const edited: ApiKey.ApiKey = { ...key, ...edit };
          yield* store.update(key.id, edit);
          const usedAt = instant(2000);
          const spent: ApiKey.ApiKey = {
            ...edited,
            remaining: 9,
            lastUsedAt: usedAt,
            updatedAt: usedAt,
          };
          yield* expectEqual("recordUse", yield* store.recordUse(key.id, { usedAt }), spent);
          yield* expectEqual("get after recordUse", yield* store.get(key.id), spent);
          const unlimited = makeApiKey(key.userId);
          yield* store.create(unlimited);
          yield* expectEqual(
            "recordUse of a key with no quota",
            yield* store.recordUse(unlimited.id, { usedAt }),
            { ...unlimited, lastUsedAt: usedAt, updatedAt: usedAt },
          );
        }),
    },
    {
      name: "recordUse refuses an unknown, disabled, expired or exhausted key and a stale refill",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const userId = yield* newUser();
          const base = makeApiKey(userId, true);
          const usedAt = instant(2000);
          yield* expectEqual(
            "recordUse of an unknown key",
            yield* store.recordUse(uuid(), { usedAt }),
            null,
          );
          const refusedKeys: ReadonlyArray<readonly [string, ApiKey.ApiKey, ApiKey.ApiKeyUse]> = [
            [
              "a disabled key",
              { ...base, id: uuid(), keyHash: digest(), enabled: false },
              { usedAt },
            ],
            [
              "an expired key",
              { ...base, id: uuid(), keyHash: digest() },
              { usedAt: instant(48 * 60 * 60 * 1000) },
            ],
            [
              "an exhausted key",
              { ...base, id: uuid(), keyHash: digest(), remaining: 0 },
              { usedAt },
            ],
            [
              "a refill computed from an old baseline",
              { ...base, id: uuid(), keyHash: digest(), remaining: 0 },
              {
                usedAt,
                refill: { from: instant(-60_000), to: instant(), amount: 5, max: 10 },
              },
            ],
          ];
          yield* Effect.forEach(
            refusedKeys,
            ([label, key, use]) =>
              Effect.gen(function* () {
                yield* store.create(key);
                yield* expectEqual(
                  `recordUse of ${label}`,
                  yield* store.recordUse(key.id, use),
                  null,
                );
                yield* expectEqual(`get of ${label}`, yield* store.get(key.id), key);
              }),
            { concurrency: 1, discard: true },
          );
        }),
    },
    {
      name: "recordUse applies a due refill once, capped at its max, before the spend",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const key: ApiKey.ApiKey = { ...makeApiKey(yield* newUser(), true), remaining: 0 };
          yield* store.create(key);
          const usedAt = instant(130_000);
          const refill = { from: instant(), to: instant(120_000), amount: 10, max: 3 };
          const spent: ApiKey.ApiKey = {
            ...key,
            remaining: 2,
            lastRefillAt: refill.to,
            lastUsedAt: usedAt,
            updatedAt: usedAt,
          };
          yield* expectEqual(
            "recordUse with a refill",
            yield* store.recordUse(key.id, { usedAt, refill }),
            spent,
          );
          yield* expectEqual(
            "recordUse with the same refill again",
            yield* store.recordUse(key.id, { usedAt, refill }),
            null,
          );
          yield* expectEqual(
            "recordUse after the refill",
            yield* store.recordUse(key.id, { usedAt }),
            {
              ...spent,
              remaining: 1,
            },
          );
        }),
    },
    {
      name: "concurrent recordUse of a key with uses left spends exactly that many",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ApiKey.ApiKeyStore;
          const key: ApiKey.ApiKey = { ...makeApiKey(yield* newUser(), true), remaining: 3 };
          yield* store.create(key);
          const usedAt = instant(2000);
          const spends = yield* Effect.all(
            Array.makeBy(apiKeyRacers, () => store.recordUse(key.id, { usedAt })),
            { concurrency: "unbounded" },
          );
          yield* expectEqual("successful concurrent spends", Array.getSomes(spends).length, 3);
          yield* expectEqual(
            "remaining after them",
            Option.map(yield* store.get(key.id), (found) => found.remaining),
            0,
          );
        }),
    },
    perUserDeleteCase(ApiKey.ApiKeyStore, {
      records: "keys",
      make: (userId: string) => makeApiKey(userId),
      write: (store, key) => store.create(key),
      read: (store, key) => store.get(key.id),
      purge: (store, userId) => store.deleteByUserId(userId),
    }),
  ]);

// ---------------------------------------------------------------------------
// PendingMultiFactorStore
// ---------------------------------------------------------------------------

const makePending = (userId: string): PendingMultiFactor => ({
  token: digest(),
  userId,
  expiresAt: instant(5 * 60 * 1000),
  createdAt: instant(),
});

/**
 * The `PendingMultiFactorStore` contract: challenges round-trip, a miss is
 * `None`, `recordFailedAttempt` counts each challenge's wrong codes from 1
 * without touching the challenge or another challenge's count, `delete`
 * removes the challenge with its count (a no-op for an unknown token),
 * `consume` hands a challenge out once, with its count dropped, to
 * exactly one of concurrent callers, and `deleteByUserId` removes that user's
 * challenges only.
 *
 * @since 0.1.0
 * @category suites
 */
export const pendingMultiFactorStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | PendingMultiFactorStore> =>
  suite<E, R, PendingMultiFactorStore>("PendingMultiFactorStore", options, [
    {
      name: "create returns the challenge, get reads it back, and an unknown token is null",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* PendingMultiFactorStore;
          const pending = makePending(yield* newUser());
          yield* expectEqual("create", yield* store.create(pending), pending);
          yield* expectEqual("get", yield* store.get(pending.token), pending);
          yield* expectEqual("get of an unknown token", yield* store.get(digest()), null);
        }),
    },
    {
      name: "recordFailedAttempt counts each challenge's wrong codes from 1, independently",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* PendingMultiFactorStore;
          const userId = yield* newUser();
          const first = makePending(userId);
          const second = makePending(userId);
          yield* store.create(first);
          yield* store.create(second);
          const counts = [
            yield* store.recordFailedAttempt(first.token),
            yield* store.recordFailedAttempt(first.token),
            yield* store.recordFailedAttempt(second.token),
            yield* store.recordFailedAttempt(first.token),
          ];
          yield* expectEqual("counts", counts, [1, 2, 1, 3]);
          yield* expectEqual("get after counting", yield* store.get(first.token), first);
        }),
    },
    {
      name: "concurrent recordFailedAttempt calls on one challenge each get their own count",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* PendingMultiFactorStore;
          const pending = makePending(yield* newUser());
          yield* store.create(pending);
          const counts = yield* Effect.all(
            Array.makeBy(attemptRacers, () => store.recordFailedAttempt(pending.token)),
            { concurrency: "unbounded" },
          );
          yield* expectEqual(
            "the counts, sorted",
            Array.sort(counts, Order.Number),
            Array.makeBy(attemptRacers, (index) => index + 1),
          );
        }),
    },
    {
      name: "delete removes the challenge and its count, and is a no-op for an unknown token",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* PendingMultiFactorStore;
          const pending = makePending(yield* newUser());
          yield* store.create(pending);
          yield* store.recordFailedAttempt(pending.token);
          yield* store.recordFailedAttempt(pending.token);
          yield* store.delete(pending.token);
          yield* store.delete(digest());
          yield* expectEqual("get of the deleted challenge", yield* store.get(pending.token), null);
          yield* store.create(pending);
          yield* expectEqual(
            "the first count of a challenge recreated under the same token",
            yield* store.recordFailedAttempt(pending.token),
            1,
          );
        }),
    },
    {
      name: "consume drops the challenge's count with it",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* PendingMultiFactorStore;
          const pending = makePending(yield* newUser());
          yield* store.create(pending);
          yield* store.recordFailedAttempt(pending.token);
          yield* expectEqual("consume", yield* store.consume(pending.token), pending);
          yield* store.create(pending);
          yield* expectEqual(
            "the first count of a challenge recreated under the same token",
            yield* store.recordFailedAttempt(pending.token),
            1,
          );
        }),
    },
    perUserDeleteCase<
      PendingMultiFactorStore,
      typeof PendingMultiFactorStore.Service,
      PendingMultiFactor,
      E,
      R
    >(PendingMultiFactorStore, {
      records: "challenge",
      method: "deleteByUserId",
      make: makePending,
      write: (store, pending) => store.create(pending),
      read: (store, pending) => store.get(pending.token),
      purge: (store, userId) => store.deleteByUserId(userId),
    }),
    ...consumeCases<
      PendingMultiFactorStore,
      typeof PendingMultiFactorStore.Service,
      PendingMultiFactor,
      E,
      R
    >(PendingMultiFactorStore, {
      record: "challenge",
      make: makePending,
      write: (store, pending) => store.create(pending),
      read: (store, pending) => store.get(pending.token),
      key: (pending) => pending.token,
      consume: (store, token) => store.consume(token),
    }),
  ]);

// ---------------------------------------------------------------------------
// ChallengeStore (WebAuthn)
// ---------------------------------------------------------------------------

/** Fresh challenge bytes: a random UUID's text, so cases never collide. */
const challengeBytes = (): Uint8Array => new TextEncoder().encode(uuid());

/** A challenge with its bytes as a plain array, so two compare by content. */
const challengeView = (found: Option.Option<WebAuthnChallenge> | WebAuthnChallenge) =>
  Option.match(Option.isOption(found) ? found : Option.some(found), {
    onNone: () => null,
    onSome: (challenge) => ({ ...challenge, challenge: Array.fromIterable(challenge.challenge) }),
  });

/**
 * The WebAuthn `ChallengeStore` contract: a challenge round-trips with its
 * bytes, its ceremony, its expiry and its user (absent for a discoverable
 * authentication challenge), a miss is `None`, `create` under bytes already
 * stored replaces that challenge (ceremony and user included), and `delete`
 * removes it (a no-op for unknown bytes), and `consume` hands a challenge out
 * once, with its ceremony, to exactly one of concurrent callers. The ceremony
 * is what keeps an authentication challenge from being redeemed as a
 * registration, so a store that drops or defaults it fails here.
 *
 * @since 0.3.0
 * @category suites
 */
export const challengeStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | ChallengeStore> =>
  suite<E, R, ChallengeStore>("ChallengeStore", options, [
    {
      name: "create returns the challenge, get reads it back with its ceremony, and a miss is null",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ChallengeStore;
          const userId = yield* newUser();
          const challenges: ReadonlyArray<WebAuthnChallenge> = [
            {
              challenge: challengeBytes(),
              ceremony: "registration",
              expiresAt: instant(60_000),
              userId,
            },
            {
              challenge: challengeBytes(),
              ceremony: "authentication",
              expiresAt: instant(60_000),
              userId,
            },
            {
              challenge: challengeBytes(),
              ceremony: "authentication",
              expiresAt: instant(60_000),
            },
          ];
          yield* Effect.forEach(
            challenges,
            (challenge) =>
              Effect.gen(function* () {
                yield* expectEqual(
                  `create (${challenge.ceremony})`,
                  challengeView(yield* store.create(challenge)),
                  challengeView(challenge),
                );
                yield* expectEqual(
                  `get (${challenge.ceremony}, ${challenge.userId === undefined ? "no user" : "bound"})`,
                  challengeView(yield* store.get(challenge.challenge)),
                  challengeView(challenge),
                );
              }),
            { concurrency: 1, discard: true },
          );
          yield* expectEqual("get of unknown bytes", yield* store.get(challengeBytes()), null);
        }),
    },
    {
      name: "create under stored bytes replaces the challenge, its ceremony and its user",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ChallengeStore;
          const bytes = challengeBytes();
          yield* store.create({
            challenge: bytes,
            ceremony: "registration",
            expiresAt: instant(60_000),
            userId: yield* newUser(),
          });
          const replacement: WebAuthnChallenge = {
            challenge: bytes,
            ceremony: "authentication",
            expiresAt: instant(90_000),
          };
          yield* store.create(replacement);
          yield* expectEqual(
            "get after the replacement",
            challengeView(yield* store.get(bytes)),
            challengeView(replacement),
          );
        }),
    },
    {
      name: "delete removes the challenge, and is a no-op for unknown bytes",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* ChallengeStore;
          const challenge: WebAuthnChallenge = {
            challenge: challengeBytes(),
            ceremony: "registration",
            expiresAt: instant(60_000),
            userId: yield* newUser(),
          };
          yield* store.create(challenge);
          yield* store.delete(challenge.challenge);
          yield* store.delete(challengeBytes());
          yield* expectEqual(
            "get of the deleted challenge",
            yield* store.get(challenge.challenge),
            null,
          );
        }),
    },
    ...consumeCases<ChallengeStore, typeof ChallengeStore.Service, WebAuthnChallenge, E, R>(
      ChallengeStore,
      {
        record: "challenge",
        make: (userId) => ({
          challenge: challengeBytes(),
          ceremony: "authentication",
          expiresAt: instant(60_000),
          userId,
        }),
        write: (store, challenge) => store.create(challenge),
        read: (store, challenge) => store.get(challenge.challenge),
        key: (challenge) => Base64.encode(challenge.challenge),
        consume: (store, key) =>
          store.consume(Result.getOrElse(Base64.decode(key), () => new Uint8Array(0))),
      },
    ),
  ]);

// ---------------------------------------------------------------------------
// OtpSecondFactorStore
// ---------------------------------------------------------------------------

const makeOtpSecondFactor = (userId: string): OtpSecondFactorRecord => ({
  pendingToken: digest(),
  userId,
  otpHash: digest(),
  attempts: 0,
  createdAt: instant(),
  expiresAt: instant(5 * 60 * 1000),
});

/**
 * The `OtpSecondFactorStore` contract: a challenge round-trips, a miss is
 * `None`, `incrementAttempts` gives each of concurrent callers its own count,
 * and `consume` hands a challenge out once, to exactly one of concurrent
 * callers.
 *
 * @since 0.13.0
 * @category suites
 */
export const otpSecondFactorStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OtpSecondFactorStore> =>
  suite<E, R, OtpSecondFactorStore>("OtpSecondFactorStore", options, [
    {
      name: "create returns the challenge, get reads it back, and an unknown token is null",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OtpSecondFactorStore;
          const record = makeOtpSecondFactor(yield* newUser());
          yield* expectEqual("create", yield* store.create(record), record);
          yield* expectEqual("get", yield* store.get(record.pendingToken), record);
          yield* expectEqual("get of an unknown token", yield* store.get(digest()), null);
        }),
    },
    {
      name: "concurrent incrementAttempts calls on one challenge each get their own count",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OtpSecondFactorStore;
          const record = makeOtpSecondFactor(yield* newUser());
          yield* store.create(record);
          const counts = yield* Effect.all(
            Array.makeBy(attemptRacers, () => store.incrementAttempts(record.pendingToken)),
            { concurrency: "unbounded" },
          );
          yield* expectEqual(
            "the counts, sorted",
            Array.sort(counts.map(Option.getOrElse(() => 0)), Order.Number),
            Array.makeBy(attemptRacers, (index) => index + 1),
          );
        }),
    },
    ...consumeCases<
      OtpSecondFactorStore,
      typeof OtpSecondFactorStore.Service,
      OtpSecondFactorRecord,
      E,
      R
    >(OtpSecondFactorStore, {
      record: "challenge",
      make: makeOtpSecondFactor,
      write: (store, record) => store.create(record),
      read: (store, record) => store.get(record.pendingToken),
      key: (record) => record.pendingToken,
      consume: (store, token) => store.consume(token),
    }),
  ]);

// ---------------------------------------------------------------------------
// GoogleOneTapNonceStore
// ---------------------------------------------------------------------------

/** A stored nonce: its digest and its entry. */
interface StoredNonce {
  readonly nonceHash: string;
  readonly expiresAt: DateTime.Utc;
}

/**
 * The `GoogleOneTapNonceStore` contract: `consume` hands a nonce's entry out
 * once and removes it, a spent or unknown digest is `None`, and of concurrent
 * callers passing one digest exactly one receives it.
 *
 * @since 0.13.0
 * @category suites
 */
export const googleOneTapNonceStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | GoogleOneTapNonceStore> =>
  suite<E, R, GoogleOneTapNonceStore>("GoogleOneTapNonceStore", options, [
    ...consumeCases<
      GoogleOneTapNonceStore,
      typeof GoogleOneTapNonceStore.Service,
      StoredNonce,
      E,
      R
    >(GoogleOneTapNonceStore, {
      record: "nonce",
      make: () => ({ nonceHash: digest(), expiresAt: instant(60_000) }),
      write: (store, nonce) => store.create(nonce.nonceHash, nonce.expiresAt),
      // The contract has no read: a second consume is the read.
      read: () => Effect.succeedNone,
      key: (nonce) => nonce.nonceHash,
      consume: (store, nonceHash) =>
        Effect.map(
          store.consume(nonceHash),
          Option.map((entry) => ({ nonceHash, expiresAt: entry.expiresAt })),
        ),
    }),
  ]);

// ---------------------------------------------------------------------------
// OrganizationStore (memberships)
// ---------------------------------------------------------------------------

const makeOrganization = (): Organization => {
  const id = uuid();
  return {
    id,
    name: "Conformance Organization",
    slug: `conformance-${id}`,
    metadata: { conformance: true },
    createdAt: instant(),
  };
};

const makeMember = (organizationId: string, userId: string, role = "member"): Member => ({
  id: uuid(),
  organizationId,
  userId,
  role,
  createdAt: instant(),
});

/** The five organization stores, which the cases write through together. */
const organizationStores = Effect.all(
  {
    organizations: OrganizationStore,
    members: MemberStore,
    invitations: InvitationStore,
    teams: TeamStore,
    orgRoles: OrgRoleStore,
  },
  { concurrency: 1 },
);

/** A fresh organization with one new user's membership in it, both written to the store. */
const newMembership = <E, R>(newUser: () => Effect.Effect<string, E, R>) =>
  Effect.gen(function* () {
    const store = yield* organizationStores;
    const organization = yield* store.organizations.createOrganization(makeOrganization());
    const member = makeMember(organization.id, yield* newUser());
    yield* expectEqual("createMember", yield* store.members.createMember(member), member);

    return { store, organization, member };
  });

/** A fresh team in a fresh organization, both written to the store. */
const newTeam = () =>
  Effect.gen(function* () {
    const store = yield* organizationStores;
    const organization = yield* store.organizations.createOrganization(makeOrganization());
    const now = instant();
    const team: Team = {
      id: uuid(),
      organizationId: organization.id,
      name: "Conformance Team",
      createdAt: now,
      updatedAt: now,
    };
    yield* store.teams.createTeam(team);

    return { store, organization, team };
  });

const makeTeamMember = (teamId: string, userId: string): TeamMember => ({
  id: uuid(),
  teamId,
  userId,
  createdAt: instant(),
});

/** Records in id order, so a case compares a list whose order the contract leaves open. */
const byId = <A extends { readonly id: string }>(records: ReadonlyArray<A>): ReadonlyArray<A> =>
  Array.sort(
    records,
    Order.mapInput(Order.String, (record: A) => record.id),
  );

const makeInvitation = (
  organizationId: string,
  address: string,
  inviterId: string,
): Invitation => ({
  id: uuid(),
  organizationId,
  email: address,
  tokenHash: digest(),
  role: "member",
  status: "pending",
  inviterId,
  expiresAt: instant(7 * 24 * 60 * 60 * 1000),
  createdAt: instant(),
});

const makeOrgRole = (organizationId: string, role: string): OrgRole => ({
  id: uuid(),
  organizationId,
  role,
  permissions: ["team:create", "member:update"],
  createdAt: instant(),
  updatedAt: instant(),
});

/** An organization with one member, one invitation, one team with that member in it, and one custom role. */
const populatedOrganization = (userId: string) =>
  Effect.gen(function* () {
    const store = yield* organizationStores;
    const organization = yield* store.organizations.createOrganization(makeOrganization());
    const member = yield* store.members.createMember(makeMember(organization.id, userId));
    const invitation = yield* store.invitations.createInvitation(
      makeInvitation(organization.id, `${uuid()}@conformance.test`, userId),
    );
    const now = instant();
    const team = yield* store.teams.createTeam({
      id: uuid(),
      organizationId: organization.id,
      name: "Conformance Team",
      createdAt: now,
      updatedAt: now,
    });
    const teamMember = yield* store.teams.addTeamMember(makeTeamMember(team.id, userId));
    const orgRole = yield* store.orgRoles.upsertOrgRole(makeOrgRole(organization.id, "auditor"));

    return { organization, member, invitation, team, teamMember, orgRole };
  });

/**
 * The contract of the five `OrganizationStores`, which one database backs
 * together: what the HTTP tier addresses by id, and the cascades between them. A membership reads back by `(organizationId, userId)` and by its own id
 * (`getMemberById`, behind `/organization-members/:id`), an update is what
 * both lookups then answer, and a deleted or unknown membership is `None`. A
 * team membership keeps the id it was added with (`getTeamMemberById`, behind
 * `/team-members/:id`) until it is removed or its team deleted. A custom role
 * definition reads back by its id (`getOrgRoleById`, behind
 * `/organization-roles/:id`), a replacement under the same id is what both
 * lookups answer, and a deleted definition is `None`.
 *
 * @since 0.3.0
 * @category suites
 */
export const organizationStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OrganizationStores> =>
  suite<E, R, OrganizationStores>("OrganizationStore", options, [
    {
      name: "listMembersByOrganizationPage, when implemented, pages oldest first within one organization",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const page = store.members.listMembersByOrganizationPage;
          if (page === undefined) return;
          const organization = yield* store.organizations.createOrganization(makeOrganization());
          const other = yield* store.organizations.createOrganization(makeOrganization());
          const members = [
            { ...makeMember(organization.id, yield* newUser()), createdAt: instant(3000) },
            { ...makeMember(organization.id, yield* newUser()), createdAt: instant(1000) },
            { ...makeMember(organization.id, yield* newUser()), createdAt: instant(2000) },
          ];
          yield* Effect.forEach(
            [...members, makeMember(other.id, yield* newUser())],
            (member) => store.members.createMember(member),
            { concurrency: 1, discard: true },
          );
          const [newest, oldest, middle] = members;
          yield* expectEqual(
            "the first two",
            yield* page(organization.id, { offset: 0, limit: 2 }),
            [oldest, middle],
          );
          yield* expectEqual("the rest", yield* page(organization.id, { offset: 2, limit: 2 }), [
            newest,
          ]);
          yield* expectEqual(
            "past the end",
            yield* page(organization.id, { offset: 3, limit: 2 }),
            [],
          );
        }),
    },
    {
      name: "getMember and getMemberById read a membership back, and miss with null",
      run: (newUser) =>
        Effect.gen(function* () {
          const { store, organization, member } = yield* newMembership(newUser);
          yield* expectEqual(
            "getMember",
            yield* store.members.getMember(organization.id, member.userId),
            member,
          );
          yield* expectEqual(
            "getMemberById",
            yield* store.members.getMemberById(member.id),
            member,
          );
          yield* expectEqual(
            "getMemberById of an unknown id",
            yield* store.members.getMemberById(uuid()),
            null,
          );
        }),
    },
    {
      name: "createMember refuses a second membership for one (organization, user)",
      run: (newUser) =>
        Effect.gen(function* () {
          const { store, organization, member } = yield* newMembership(newUser);
          yield* expectFailure(
            "createMember of a user already in the organization",
            store.members.createMember({
              ...makeMember(organization.id, member.userId),
              role: "admin",
            }),
            "AuthError",
          );
          yield* expectEqual(
            "the first membership stands",
            yield* store.members.getMember(organization.id, member.userId),
            member,
          );
        }),
    },
    {
      name: "getMemberById tells one user's memberships of two organizations apart",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const userId = yield* newUser();
          const first = yield* store.organizations.createOrganization(makeOrganization());
          const second = yield* store.organizations.createOrganization(makeOrganization());
          const inFirst = makeMember(first.id, userId, "owner");
          const inSecond = makeMember(second.id, userId, "member");
          yield* store.members.createMember(inFirst);
          yield* store.members.createMember(inSecond);
          yield* expectEqual(
            "getMemberById (first)",
            yield* store.members.getMemberById(inFirst.id),
            inFirst,
          );
          yield* expectEqual(
            "getMemberById (second)",
            yield* store.members.getMemberById(inSecond.id),
            inSecond,
          );
        }),
    },
    {
      name: "getMemberById answers the updated membership, and null once it is deleted",
      run: (newUser) =>
        Effect.gen(function* () {
          const { store, organization, member } = yield* newMembership(newUser);
          const updated: Member = {
            ...member,
            role: "admin",
            status: "inactive",
            previousRole: "member",
          };
          yield* store.members.updateMember(updated);
          yield* expectEqual(
            "getMemberById after update",
            yield* store.members.getMemberById(member.id),
            updated,
          );
          yield* store.members.deleteMember(member.id);
          yield* expectEqual(
            "getMemberById after delete",
            yield* store.members.getMemberById(member.id),
            null,
          );
          yield* expectEqual(
            "getMember after delete",
            yield* store.members.getMember(organization.id, member.userId),
            null,
          );
        }),
    },
    {
      name: "an organization reads back by id and by slug with every optional field, through an update, and misses with null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const organization: Organization = {
            ...makeOrganization(),
            logo: "https://conformance.test/logo.png",
            defaultRole: "viewer",
            jitProvisioning: false,
          };
          yield* expectEqual(
            "createOrganization",
            yield* store.organizations.createOrganization(organization),
            organization,
          );
          yield* expectEqual(
            "getOrganizationById",
            yield* store.organizations.getOrganizationById(organization.id),
            organization,
          );
          yield* expectEqual(
            "getOrganizationBySlug",
            yield* store.organizations.getOrganizationBySlug(organization.slug),
            organization,
          );
          const { logo: _logo, ...rest } = organization;
          const updated: Organization = {
            ...rest,
            name: "Renamed Organization",
            slug: `renamed-${organization.id}`,
            metadata: { nested: { list: [1, "two", null] } },
            jitProvisioning: true,
          };
          yield* expectEqual(
            "updateOrganization",
            yield* store.organizations.updateOrganization(updated),
            updated,
          );
          yield* expectEqual(
            "getOrganizationById after update",
            yield* store.organizations.getOrganizationById(organization.id),
            updated,
          );
          yield* expectEqual(
            "getOrganizationBySlug of the old slug",
            yield* store.organizations.getOrganizationBySlug(organization.slug),
            null,
          );
          yield* expectEqual(
            "getOrganizationById of an unknown id",
            yield* store.organizations.getOrganizationById(uuid()),
            null,
          );
        }),
    },
    {
      name: "memberships list and count by organization and by user, each within its own scope",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const organization = yield* store.organizations.createOrganization(makeOrganization());
          const other = yield* store.organizations.createOrganization(makeOrganization());
          const userId = yield* newUser();
          const owner = makeMember(organization.id, userId, "owner");
          const colleague = makeMember(organization.id, yield* newUser());
          const inOrganization = [owner, colleague];
          const elsewhere = makeMember(other.id, userId);
          yield* Effect.forEach(
            [...inOrganization, elsewhere],
            (member) => store.members.createMember(member),
            { concurrency: 1, discard: true },
          );
          yield* expectEqual(
            "listMembersByOrganization",
            byId(yield* store.members.listMembersByOrganization(organization.id)),
            byId(inOrganization),
          );
          yield* expectEqual(
            "listMembersByUser",
            byId(yield* store.members.listMembersByUser(userId)),
            byId([owner, elsewhere]),
          );
          yield* expectEqual(
            "countMembersByOrganization",
            yield* store.members.countMembersByOrganization(organization.id),
            2,
          );
          yield* expectEqual(
            "countMembersByOrganization of an organization with no members",
            yield* store.members.countMembersByOrganization(uuid()),
            0,
          );
        }),
    },
    {
      name: "an invitation reads back, updates, and lists by organization and by email",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const organization = yield* store.organizations.createOrganization(makeOrganization());
          const other = yield* store.organizations.createOrganization(makeOrganization());
          const inviterId = yield* newUser();
          const address = `${uuid()}@conformance.test`;
          const invitation = makeInvitation(organization.id, address, inviterId);
          const elsewhere = makeInvitation(other.id, address, inviterId);
          const toSomeoneElse = makeInvitation(
            organization.id,
            `${uuid()}@conformance.test`,
            inviterId,
          );
          yield* expectEqual(
            "createInvitation",
            yield* store.invitations.createInvitation(invitation),
            invitation,
          );
          yield* store.invitations.createInvitation(elsewhere);
          yield* store.invitations.createInvitation(toSomeoneElse);
          yield* expectEqual(
            "getInvitation",
            yield* store.invitations.getInvitation(invitation.id),
            invitation,
          );
          const resent: Invitation = {
            ...invitation,
            tokenHash: digest(),
            status: "accepted",
            sentAt: instant(60_000),
          };
          yield* expectEqual(
            "updateInvitation",
            yield* store.invitations.updateInvitation(resent),
            resent,
          );
          yield* expectEqual(
            "getInvitation after update",
            yield* store.invitations.getInvitation(invitation.id),
            resent,
          );
          yield* expectEqual(
            "listInvitationsByOrganization",
            byId(yield* store.invitations.listInvitationsByOrganization(organization.id)),
            byId([resent, toSomeoneElse]),
          );
          yield* expectEqual(
            "listInvitationsByEmail",
            byId(yield* store.invitations.listInvitationsByEmail(address)),
            byId([resent, elsewhere]),
          );
          yield* expectEqual(
            "getInvitation of an unknown id",
            yield* store.invitations.getInvitation(uuid()),
            null,
          );
        }),
    },
    {
      name: "updateTeam answers the stored team and null for an unknown one; team lists stay within one organization",
      run: (newUser) =>
        Effect.gen(function* () {
          const { store, organization, team } = yield* newTeam();
          const now = instant();
          const second: Team = {
            id: uuid(),
            organizationId: organization.id,
            name: "Second Team",
            createdAt: now,
            updatedAt: now,
          };
          yield* store.teams.createTeam(second);
          const { team: foreign } = yield* newTeam();
          const userId = yield* newUser();
          yield* store.teams.addTeamMember(makeTeamMember(team.id, userId));
          yield* store.teams.addTeamMember(makeTeamMember(foreign.id, userId));
          const renamed: Team = { ...team, name: "Renamed Team", updatedAt: instant(1) };
          yield* expectEqual("updateTeam", yield* store.teams.updateTeam(renamed), renamed);
          yield* expectEqual("getTeam after update", yield* store.teams.getTeam(team.id), renamed);
          yield* expectEqual(
            "updateTeam of an unknown team",
            yield* store.teams.updateTeam({ ...renamed, id: uuid() }),
            null,
          );
          yield* expectEqual(
            "listTeams",
            byId(yield* store.teams.listTeams(organization.id)),
            byId([renamed, second]),
          );
          yield* expectEqual(
            "listTeamsForMember",
            yield* store.teams.listTeamsForMember(organization.id, userId),
            [renamed],
          );
          yield* expectEqual("getTeam of an unknown id", yield* store.teams.getTeam(uuid()), null);
        }),
    },
    {
      name: "deleteOrganization removes its members, invitations, teams, team memberships and custom roles, and nothing of another organization",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const userId = yield* newUser();
          const doomed = yield* populatedOrganization(userId);
          const kept = yield* populatedOrganization(userId);
          yield* store.organizations.deleteOrganization(doomed.organization.id);
          yield* expectEqual(
            "getOrganizationById",
            yield* store.organizations.getOrganizationById(doomed.organization.id),
            null,
          );
          yield* expectEqual(
            "getMemberById",
            yield* store.members.getMemberById(doomed.member.id),
            null,
          );
          yield* expectEqual(
            "getInvitation",
            yield* store.invitations.getInvitation(doomed.invitation.id),
            null,
          );
          yield* expectEqual("getTeam", yield* store.teams.getTeam(doomed.team.id), null);
          yield* expectEqual(
            "getTeamMemberById",
            yield* store.teams.getTeamMemberById(doomed.teamMember.id),
            null,
          );
          yield* expectEqual(
            "getOrgRoleById",
            yield* store.orgRoles.getOrgRoleById(doomed.orgRole.id),
            null,
          );
          yield* expectEqual("listMembersByUser", yield* store.members.listMembersByUser(userId), [
            kept.member,
          ]);
          yield* expectEqual(
            "the other organization",
            {
              organization: yield* store.organizations.getOrganizationById(kept.organization.id),
              invitation: yield* store.invitations.getInvitation(kept.invitation.id),
              team: yield* store.teams.getTeam(kept.team.id),
              teamMember: yield* store.teams.getTeamMemberById(kept.teamMember.id),
              orgRole: yield* store.orgRoles.getOrgRoleById(kept.orgRole.id),
            },
            {
              organization: kept.organization,
              invitation: kept.invitation,
              team: kept.team,
              teamMember: kept.teamMember,
              orgRole: kept.orgRole,
            },
          );
        }),
    },
    {
      name: "custom roles list by organization, and removes and deletes of unknown records are no-ops",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const { organization, team, teamMember, orgRole } = yield* populatedOrganization(
            yield* newUser(),
          );
          const second = makeOrgRole(organization.id, "billing");
          yield* store.orgRoles.upsertOrgRole(second);
          yield* expectEqual(
            "listOrgRoles",
            byId(yield* store.orgRoles.listOrgRoles(organization.id)),
            byId([orgRole, second]),
          );
          yield* store.teams.removeTeamMember(team.id, yield* newUser());
          yield* store.members.deleteMember(uuid());
          yield* store.teams.deleteTeam(uuid());
          yield* store.orgRoles.deleteOrgRole(organization.id, "no-such-role");
          yield* store.organizations.deleteOrganization(uuid());
          yield* expectEqual("listTeamMembers", yield* store.teams.listTeamMembers(team.id), [
            teamMember,
          ]);
          yield* expectEqual(
            "listOrgRoles after the no-ops",
            byId(yield* store.orgRoles.listOrgRoles(organization.id)),
            byId([orgRole, second]),
          );
        }),
    },
    {
      name: "addTeamMember keeps the given id, and getTeamMemberById reads it back",
      run: (newUser) =>
        Effect.gen(function* () {
          const { store, team } = yield* newTeam();
          const teamMember = makeTeamMember(team.id, yield* newUser());
          yield* expectEqual(
            "addTeamMember",
            yield* store.teams.addTeamMember(teamMember),
            teamMember,
          );
          yield* expectEqual(
            "getTeamMemberById",
            yield* store.teams.getTeamMemberById(teamMember.id),
            teamMember,
          );
          yield* expectEqual("listTeamMembers", yield* store.teams.listTeamMembers(team.id), [
            teamMember,
          ]);
          yield* expectEqual(
            "getTeamMemberById of an unknown id",
            yield* store.teams.getTeamMemberById(uuid()),
            null,
          );
        }),
    },
    {
      name: "getTeamMemberById answers null once the membership is removed or its team deleted",
      run: (newUser) =>
        Effect.gen(function* () {
          const { store, team } = yield* newTeam();
          const removed = makeTeamMember(team.id, yield* newUser());
          const cascaded = makeTeamMember(team.id, yield* newUser());
          yield* store.teams.addTeamMember(removed);
          yield* store.teams.addTeamMember(cascaded);
          yield* store.teams.removeTeamMember(team.id, removed.userId);
          yield* expectEqual(
            "getTeamMemberById after removeTeamMember",
            yield* store.teams.getTeamMemberById(removed.id),
            null,
          );
          yield* expectEqual(
            "getTeamMemberById of the other membership",
            yield* store.teams.getTeamMemberById(cascaded.id),
            cascaded,
          );
          yield* store.teams.deleteTeam(team.id);
          yield* expectEqual(
            "getTeamMemberById after deleteTeam",
            yield* store.teams.getTeamMemberById(cascaded.id),
            null,
          );
        }),
    },
    {
      name: "getOrgRoleById reads a role definition back, through a replacement, until it is deleted",
      run: () =>
        Effect.gen(function* () {
          const store = yield* organizationStores;
          const organization = yield* store.organizations.createOrganization(makeOrganization());
          const defined: OrgRole = {
            id: uuid(),
            organizationId: organization.id,
            role: "auditor",
            permissions: ["team:create"],
            createdAt: instant(),
            updatedAt: instant(),
          };
          yield* expectEqual(
            "upsertOrgRole",
            yield* store.orgRoles.upsertOrgRole(defined),
            defined,
          );
          yield* expectEqual(
            "getOrgRoleById",
            yield* store.orgRoles.getOrgRoleById(defined.id),
            defined,
          );
          const replaced: OrgRole = { ...defined, permissions: [], updatedAt: instant(1) };
          yield* store.orgRoles.upsertOrgRole(replaced);
          yield* expectEqual(
            "getOrgRoleById after a replacement",
            yield* store.orgRoles.getOrgRoleById(defined.id),
            replaced,
          );
          yield* expectEqual(
            "getOrgRole after a replacement",
            yield* store.orgRoles.getOrgRole(organization.id, "auditor"),
            replaced,
          );
          yield* store.orgRoles.deleteOrgRole(organization.id, "auditor");
          yield* expectEqual(
            "getOrgRoleById after deleteOrgRole",
            yield* store.orgRoles.getOrgRoleById(defined.id),
            null,
          );
          yield* expectEqual(
            "getOrgRoleById of an unknown id",
            yield* store.orgRoles.getOrgRoleById(uuid()),
            null,
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// OrganizationDomainStore
// ---------------------------------------------------------------------------

const makeDomainClaim = (
  organizationId: string,
  domain: string,
  createdAt: DateTime.Utc,
): OrganizationDomain => ({
  id: uuid(),
  organizationId,
  domain,
  verificationState: "pending",
  verificationStrategy: "dns",
  verificationToken: digest(),
  createdAt,
});

/**
 * The `OrganizationDomainStore` contract: a claim reads back by id through an
 * update until it is released, `getVerifiedByDomain` answers only a verified
 * claim, `listByDomain` answers every organization's claim on a domain oldest
 * first, and `listByOrganization` only that organization's claims.
 *
 * @since 0.10.0
 * @category suites
 */
export const organizationDomainStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OrganizationDomainStore> =>
  suite<E, R, OrganizationDomainStore>("OrganizationDomainStore", options, [
    {
      name: "a claim reads back by id through an update, and misses with null once released",
      run: () =>
        Effect.gen(function* () {
          const store = yield* OrganizationDomainStore;
          const claim = makeDomainClaim(uuid(), `${uuid()}.test`, instant());
          yield* expectEqual("create", yield* store.create(claim), claim);
          yield* expectEqual("getById", yield* store.getById(claim.id), claim);
          const { verificationToken: _token, ...rest } = claim;
          const attested: OrganizationDomain = {
            ...rest,
            verificationState: "verified",
            verificationStrategy: "manual",
            verifiedAt: instant(1),
            attestedBy: uuid(),
          };
          yield* expectEqual("update", yield* store.update(attested), attested);
          yield* expectEqual("getById after update", yield* store.getById(claim.id), attested);
          yield* store.delete(claim.id);
          yield* expectEqual("getById after delete", yield* store.getById(claim.id), null);
          yield* store.delete(uuid());
        }),
    },
    {
      name: "recordVerification writes the result while the claim is as it was checked",
      run: () =>
        Effect.gen(function* () {
          const store = yield* OrganizationDomainStore;
          const pending = makeDomainClaim(uuid(), `${uuid()}.test`, instant());
          yield* store.create(pending);
          const failed: OrganizationDomain = { ...pending, verificationState: "failed" };
          yield* expectEqual(
            "a failed check",
            yield* store.recordVerification(pending, { verificationState: "failed" }),
            failed,
          );
          const proof = { verificationState: "verified", verifiedAt: instant(1) } as const;
          const verified: OrganizationDomain = { ...pending, ...proof };
          yield* expectEqual(
            "a passed one",
            yield* store.recordVerification(failed, proof),
            verified,
          );
          yield* expectEqual("getById", yield* store.getById(pending.id), verified);
        }),
    },
    {
      name: "recordVerification of a claim changed or released since the check writes nothing",
      run: () =>
        Effect.gen(function* () {
          const store = yield* OrganizationDomainStore;
          const pending = makeDomainClaim(uuid(), `${uuid()}.test`, instant());
          const { verificationToken: _token, ...rest } = pending;
          const attested: OrganizationDomain = {
            ...rest,
            verificationState: "verified",
            verificationStrategy: "manual",
            verifiedAt: instant(1),
          };
          yield* store.create(pending);
          yield* store.update(attested);
          const failed = { verificationState: "failed" } as const;
          yield* expectEqual(
            "after an attestation",
            yield* store.recordVerification(pending, failed),
            null,
          );
          yield* expectEqual("getById", yield* store.getById(pending.id), attested);

          const reissued = makeDomainClaim(uuid(), `${uuid()}.test`, instant());
          yield* store.create(reissued);
          yield* expectEqual(
            "with another token",
            yield* store.recordVerification({ ...reissued, verificationToken: uuid() }, failed),
            null,
          );
          yield* expectEqual("getById", yield* store.getById(reissued.id), reissued);

          yield* store.delete(pending.id);
          yield* expectEqual(
            "after a release",
            yield* store.recordVerification(attested, failed),
            null,
          );
          yield* expectEqual("getById", yield* store.getById(pending.id), null);
        }),
    },
    {
      name: "getVerifiedByDomain answers only the verified claim, and the lists stay within their scope",
      run: () =>
        Effect.gen(function* () {
          const store = yield* OrganizationDomainStore;
          const domain = `${uuid()}.test`;
          const organizationId = uuid();
          const pending = makeDomainClaim(organizationId, domain, instant(2000));
          const verified: OrganizationDomain = {
            ...makeDomainClaim(uuid(), domain, instant(1000)),
            verificationState: "verified",
            verifiedAt: instant(1500),
          };
          const failed: OrganizationDomain = {
            ...makeDomainClaim(uuid(), domain, instant(3000)),
            verificationState: "failed",
          };
          const otherDomain = makeDomainClaim(organizationId, `${uuid()}.test`, instant(500));
          yield* Effect.forEach(
            [pending, verified, failed, otherDomain],
            (claim) => store.create(claim),
            { concurrency: 1, discard: true },
          );
          yield* expectEqual(
            "getVerifiedByDomain",
            yield* store.getVerifiedByDomain(domain),
            verified,
          );
          yield* expectEqual(
            "getVerifiedByDomain of a domain with only pending claims",
            yield* store.getVerifiedByDomain(otherDomain.domain),
            null,
          );
          yield* expectEqual("listByDomain, oldest first", yield* store.listByDomain(domain), [
            verified,
            pending,
            failed,
          ]);
          yield* expectEqual(
            "listByOrganization, oldest first",
            yield* store.listByOrganization(organizationId),
            [otherDomain, pending],
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// EmailOtpStore / PhoneOtpStore
// ---------------------------------------------------------------------------

/** Concurrent attempt counts the race cases send at one code or challenge. */
const attemptRacers = 8;

/** The part of a one-time code store the code suites exercise. */
interface CodeStoreMethods<P, A extends CodeRecord> extends CodeStore<P, A> {
  readonly upsert: (record: A) => Effect.Effect<A, Errors.AuthError>;
}

/** A record's code fields: a fresh digest, no attempts, five minutes to live. */
const codeFields = () => ({
  otpHash: digest(),
  attempts: 0,
  createdAt: instant(),
  expiresAt: instant(5 * 60 * 1000),
});

/** A failure budget counted at `instant(offset)`. */
const failuresAt = (count: number, offset: number): Types.OtpFailures => ({
  count,
  lastFailureAt: instant(offset),
});

/** The cases `EmailOtpStore` and `PhoneOtpStore` share, over two of the store's purposes. */
const codeStoreSuite = <P, A extends CodeRecord, S, E, R>(
  contract: string,
  options: ConformanceOptions<E, R> = {},
  spec: {
    readonly store: Effect.Effect<CodeStoreMethods<P, A>, never, S>;
    readonly purposes: readonly [P, P];
    readonly newAddress: () => string;
    readonly makeRecord: (address: string, purpose: P) => A;
    readonly addressOf: (record: A) => string;
  },
): ConformanceSuite<E, R | S> => {
  const [purpose, other] = spec.purposes;
  return suite<E, R, S>(contract, options, [
    {
      name: "upsert replaces the pair's record, get reads it back, incrementAttempts counts and delete removes it",
      run: () =>
        Effect.gen(function* () {
          const store = yield* spec.store;
          const address = spec.newAddress();
          const first = spec.makeRecord(address, purpose);
          const second = spec.makeRecord(address, purpose);
          yield* expectEqual("upsert", yield* store.upsert(first), first);
          yield* store.upsert(second);
          yield* expectEqual(
            "get after a second upsert",
            yield* store.get(address, purpose),
            second,
          );
          yield* expectEqual("get of the other purpose", yield* store.get(address, other), null);
          const counts = [
            yield* store.incrementAttempts(address, purpose),
            yield* store.incrementAttempts(address, purpose),
          ];
          yield* expectEqual("incrementAttempts", counts, [1, 2]);
          yield* store.delete(address, purpose);
          yield* store.delete(spec.newAddress(), purpose);
          yield* expectEqual("get after delete", yield* store.get(address, purpose), null);
          yield* expectEqual(
            "incrementAttempts of a pair with no code",
            yield* store.incrementAttempts(address, purpose),
            null,
          );
        }),
    },
    {
      name: "concurrent incrementAttempts calls on one code each get their own count",
      run: () =>
        Effect.gen(function* () {
          const store = yield* spec.store;
          const address = spec.newAddress();
          yield* store.upsert(spec.makeRecord(address, purpose));
          const counts = yield* Effect.all(
            Array.makeBy(attemptRacers, () => store.incrementAttempts(address, purpose)),
            { concurrency: "unbounded" },
          );
          yield* expectEqual(
            "the counts, sorted",
            Array.sort(counts.map(Option.getOrElse(() => 0)), Order.Number),
            Array.makeBy(attemptRacers, (index) => index + 1),
          );
        }),
    },
    {
      name: "recordFailure counts each pair's wrong codes from 1, independently, at the time given",
      run: () =>
        Effect.gen(function* () {
          const store = yield* spec.store;
          const address = spec.newAddress();
          const neighbour = spec.newAddress();
          yield* expectEqual(
            "getFailures before any",
            yield* store.getFailures(address, purpose),
            null,
          );
          const counted = [
            yield* store.recordFailure(address, purpose, instant(1)),
            yield* store.recordFailure(address, purpose, instant(2)),
            yield* store.recordFailure(address, other, instant(3)),
            yield* store.recordFailure(neighbour, purpose, instant(4)),
          ];
          yield* expectEqual("recordFailure", counted, [
            failuresAt(1, 1),
            failuresAt(2, 2),
            failuresAt(1, 3),
            failuresAt(1, 4),
          ]);
          yield* expectEqual(
            "getFailures",
            yield* store.getFailures(address, purpose),
            failuresAt(2, 2),
          );
        }),
    },
    {
      name: "the failure budget survives upsert, incrementAttempts and delete of the pair's record",
      run: () =>
        Effect.gen(function* () {
          const store = yield* spec.store;
          const address = spec.newAddress();
          yield* store.upsert(spec.makeRecord(address, purpose));
          yield* store.recordFailure(address, purpose, instant(1));
          yield* store.incrementAttempts(address, purpose);
          // A resend replaces the record; the budget must stay.
          yield* store.upsert(spec.makeRecord(address, purpose));
          yield* store.delete(address, purpose);
          yield* expectEqual(
            "getFailures",
            yield* store.getFailures(address, purpose),
            failuresAt(1, 1),
          );
          yield* expectEqual(
            "recordFailure after the record is gone",
            yield* store.recordFailure(address, purpose, instant(2)),
            failuresAt(2, 2),
          );
        }),
    },
    {
      name: "clearFailures forgets only the pair's budget, and is a no-op without one",
      run: () =>
        Effect.gen(function* () {
          const store = yield* spec.store;
          const address = spec.newAddress();
          yield* store.upsert(spec.makeRecord(address, purpose));
          yield* Effect.forEach(
            [
              [other, 3],
              [purpose, 1],
              [purpose, 2],
            ] as const,
            ([pairPurpose, offset]) => store.recordFailure(address, pairPurpose, instant(offset)),
            { concurrency: 1, discard: true },
          );
          yield* store.clearFailures(address, purpose);
          yield* store.clearFailures(spec.newAddress(), purpose);
          yield* expectEqual(
            "getFailures after clear",
            yield* store.getFailures(address, purpose),
            null,
          );
          yield* expectEqual(
            "getFailures of the other purpose",
            yield* store.getFailures(address, other),
            failuresAt(1, 3),
          );
          yield* expectThat("the record stays", Option.isSome(yield* store.get(address, purpose)));
          yield* expectEqual(
            "the first count after a clear",
            yield* store.recordFailure(address, purpose, instant(4)),
            failuresAt(1, 4),
          );
        }),
    },
    ...consumeCases<S, CodeStoreMethods<P, A>, A, E, R>(spec.store, {
      record: "code",
      make: () => spec.makeRecord(spec.newAddress(), purpose),
      write: (store, record) => store.upsert(record),
      read: (store, record) => store.get(spec.addressOf(record), purpose),
      key: spec.addressOf,
      consume: (store, address) => store.consume(address, purpose),
    }),
  ]);
};

/**
 * The `EmailOtpStore` contract: one record per email and purpose (`upsert`
 * replaces it, `incrementAttempts` counts from 1, `delete` removes it,
 * `consume` hands it out once, to exactly one of concurrent callers, a miss
 * is `None`), and a failure budget per pair that counts wrong codes
 * from 1 at the time given, outlives every write to the pair's record, and is
 * forgotten only by `clearFailures`.
 *
 * @since 0.3.0
 * @category suites
 */
export const emailOtpStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | EmailOtpStore> =>
  codeStoreSuite<EmailOtpPurpose, EmailOtpRecord, EmailOtpStore, E, R>("EmailOtpStore", options, {
    store: EmailOtpStore,
    purposes: ["sign-in", "forget-password"],
    newAddress: () => `${uuid()}@example.com`,
    makeRecord: (address, purpose) => ({ email: address, purpose, ...codeFields() }),
    addressOf: (record) => record.email,
  });

/**
 * The `PhoneOtpStore` contract: as {@link emailOtpStoreConformance}, keyed by
 * phone number and purpose.
 *
 * @since 0.3.0
 * @category suites
 */
export const phoneOtpStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | PhoneOtpStore> =>
  codeStoreSuite<PhoneOtpPurpose, PhoneOtpRecord, PhoneOtpStore, E, R>("PhoneOtpStore", options, {
    store: PhoneOtpStore,
    purposes: ["sign-in", "phone-verification"],
    newAddress: () => `+${uuid()}`,
    makeRecord: (phoneNumber, purpose) => ({ phoneNumber, purpose, ...codeFields() }),
    addressOf: (record) => record.phoneNumber,
  });
// ---------------------------------------------------------------------------
// Single-use consumes
// ---------------------------------------------------------------------------

/** How the consume cases write, read and spend one single-use contract's records. */
interface SingleUse<S, A> {
  /** The record, singular, as the case names say it ("token"). */
  readonly record: string;
  readonly make: (userId: string) => A;
  readonly write: (store: S, record: A) => Effect.Effect<unknown, Errors.AuthError>;
  /** Read `record` back: the record while it is stored, `None` once it is gone. */
  readonly read: (store: S, record: A) => Effect.Effect<unknown, Errors.AuthError>;
  /** The key `consume` takes for `record`. */
  readonly key: (record: A) => string;
  readonly consume: (store: S, key: string) => Effect.Effect<Option.Option<A>, Errors.AuthError>;
}

/** Concurrent callers the race case starts against one record. */
const consumeRacers = 8;

/**
 * The cases every single-use store's `consume` shares: it hands the
 * record back once and removes it, answers `None` for a spent or unknown key,
 * and of concurrent callers passing one key exactly one receives the record.
 */
const consumeCases = <I, S, A, E, R>(store: Effect.Effect<S, never, I>, spec: SingleUse<S, A>) => [
  {
    name: `consume returns the ${spec.record} once and removes it, and is null for an unknown ${spec.record}`,
    run: (newUser: () => Effect.Effect<string, E, R>) =>
      Effect.gen(function* () {
        const service = yield* store;
        const record = spec.make(yield* newUser());
        yield* spec.write(service, record);
        yield* expectEqual("consume", yield* spec.consume(service, spec.key(record)), record);
        yield* expectEqual(
          `read of the consumed ${spec.record}`,
          yield* spec.read(service, record),
          null,
        );
        yield* expectEqual(
          "a second consume",
          yield* spec.consume(service, spec.key(record)),
          null,
        );
        yield* expectEqual(
          `consume of an unknown ${spec.record}`,
          yield* spec.consume(service, digest()),
          null,
        );
      }),
  },
  {
    name: `concurrent consumes of one ${spec.record} hand it to exactly one caller`,
    run: (newUser: () => Effect.Effect<string, E, R>) =>
      Effect.gen(function* () {
        const service = yield* store;
        const record = spec.make(yield* newUser());
        yield* spec.write(service, record);
        const results = yield* Effect.all(
          Array.makeBy(consumeRacers, () => spec.consume(service, spec.key(record))),
          { concurrency: "unbounded" },
        );
        const winners = Array.getSomes(results);
        yield* expectEqual(`callers that received the ${spec.record}`, winners.length, 1);
        yield* expectEqual(`the ${spec.record} the winner received`, winners[0], record);
      }),
  },
];

// ---------------------------------------------------------------------------
// Per-user deletes
// ---------------------------------------------------------------------------

/** How a per-user-delete case writes, reads and deletes one contract's records. */
interface PerUserDelete<S, A> {
  /** The records, plural, as the case name says them ("keys"). */
  readonly records: string;
  /** The per-user delete's name ("deleteByUserId"). */
  readonly method?: string;
  readonly make: (userId: string) => A;
  readonly write: (store: S, record: A) => Effect.Effect<unknown, Errors.AuthError>;
  /** Read `record` back: the record while it is stored, `None` once it is gone. */
  readonly read: (store: S, record: A) => Effect.Effect<unknown, Errors.AuthError>;
  readonly purge: (store: S, userId: string) => Effect.Effect<void, Errors.AuthError>;
}

/**
 * The case every user-keyed credential store's contract shares: the per-user
 * delete removes that user's records only, and is a no-op for a user with
 * none. Deleting a user calls it before the user row goes.
 */
const perUserDeleteCase = <I, S, A, E, R>(store: Context.Key<I, S>, spec: PerUserDelete<S, A>) => ({
  name: `${spec.method ?? "deleteByUserId"} removes that user's ${spec.records} only, and is a no-op for a user with none`,
  run: (newUser: () => Effect.Effect<string, E, R>) =>
    Effect.gen(function* () {
      const service = yield* store;
      const userId = yield* newUser();
      const otherId = yield* newUser();
      const mine = [spec.make(userId), spec.make(userId)];
      const theirs = spec.make(otherId);
      yield* Effect.forEach([...mine, theirs], (record) => spec.write(service, record), {
        concurrency: 1,
        discard: true,
      });
      yield* spec.purge(service, userId);
      yield* spec.purge(service, uuid());
      yield* Effect.forEach(
        mine,
        (record) =>
          Effect.flatMap(spec.read(service, record), (found) =>
            expectEqual(`a deleted user's ${spec.records}`, found, null),
          ),
        { concurrency: 1, discard: true },
      );
      yield* expectEqual(
        `the other user's ${spec.records}`,
        yield* spec.read(service, theirs),
        theirs,
      );
    }),
});

/** A suite of one contract's per-user-delete case. */
const perUserDeleteSuite = <I, S, A, E, R>(
  contract: string,
  options: ConformanceOptions<E, R> = {},
  store: Context.Key<I, S>,
  spec: PerUserDelete<S, A>,
): ConformanceSuite<E, R | I> =>
  suite<E, R, I>(contract, options, [perUserDeleteCase<I, S, A, E, R>(store, spec)]);

const makeOAuthAccount = (userId: string): OAuthAccount => ({
  id: uuid(),
  userId,
  provider: "github",
  providerId: uuid(),
  accessToken: digest(),
  refreshToken: digest(),
  createdAt: instant(),
  updatedAt: instant(),
});

/**
 * The `OAuthAccountStore` contract: `create` is a plain insert, so a
 * provider account already linked is refused with `AuthError` and keeps its
 * user; `update` refreshes a link by its `id` without ever changing its user
 * or creating one; `linkToUser` moves only an unlinked link (or one the user
 * already holds), refusing another user's with `AuthError`; `deleteByUserId`
 * removes every provider link of that user, and only theirs.
 *
 * @since 0.5.0
 * @category suites
 */
export const oauthAccountStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OAuthAccountStore> =>
  suite<E, R, OAuthAccountStore>("OAuthAccountStore", options, [
    {
      name: "create refuses a provider account already linked with AuthError, and the link keeps its user",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OAuthAccountStore;
          const owner = yield* newUser();
          const rival = yield* newUser();
          const link = makeOAuthAccount(owner);
          yield* expectEqual("create", yield* store.create(link), link);
          const duplicate: OAuthAccount = {
            ...makeOAuthAccount(rival),
            providerId: link.providerId,
          };
          yield* expectFailure("create of a linked account", store.create(duplicate), "AuthError");
          yield* expectEqual(
            "get after the refused create",
            yield* store.get(link.provider, link.providerId),
            link,
          );
          yield* expectEqual("the rival's links", yield* store.getByUserId(rival), []);
        }),
    },
    {
      name: "update refreshes tokens and profile by id, never changes userId, and never creates",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OAuthAccountStore;
          const owner = yield* newUser();
          const rival = yield* newUser();
          const link = makeOAuthAccount(owner);
          yield* store.create(link);
          const refreshed: OAuthAccount = {
            ...link,
            userId: rival,
            email: "refreshed@example.test",
            accessToken: digest(),
            refreshToken: digest(),
            expiresAt: instant(60 * 60 * 1000),
            updatedAt: instant(1000),
          };
          const expected: OAuthAccount = { ...refreshed, userId: owner };
          yield* expectEqual("update", yield* store.update(refreshed), expected);
          yield* expectEqual(
            "get after update",
            yield* store.get(link.provider, link.providerId),
            expected,
          );
          yield* expectEqual("the rival's links", yield* store.getByUserId(rival), []);

          const unknown = makeOAuthAccount(owner);
          yield* expectEqual("update of an unknown id", yield* store.update(unknown), null);
          yield* expectEqual(
            "get after updating an unknown id",
            yield* store.get(unknown.provider, unknown.providerId),
            null,
          );
        }),
    },
    {
      name: "linkToUser links an unlinked account, and refuses one another user holds with AuthError",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OAuthAccountStore;
          const owner = yield* newUser();
          const rival = yield* newUser();
          const unlinked = makeOAuthAccount("");
          yield* store.create(unlinked);
          yield* store.linkToUser(owner, unlinked);
          yield* expectEqual(
            "the unlinked account after linkToUser",
            Option.map(
              yield* store.get(unlinked.provider, unlinked.providerId),
              (found) => found.userId,
            ),
            owner,
          );
          yield* store.linkToUser(owner, unlinked);
          const held = makeOAuthAccount(owner);
          yield* store.create(held);
          yield* expectFailure(
            "linkToUser of another user's link",
            store.linkToUser(rival, held),
            "AuthError",
          );
          yield* expectEqual(
            "the held link after the refused linkToUser",
            yield* store.get(held.provider, held.providerId),
            held,
          );
          yield* expectEqual("the rival's links", yield* store.getByUserId(rival), []);
        }),
    },
    perUserDeleteCase<OAuthAccountStore, typeof OAuthAccountStore.Service, OAuthAccount, E, R>(
      OAuthAccountStore,
      {
        records: "provider links",
        make: makeOAuthAccount,
        write: (store, account) => store.create(account),
        read: (store, account) => store.get(account.provider, account.providerId),
        purge: (store, userId) => store.deleteByUserId(userId),
      },
    ),
  ]);

const makePasskey = (userId: string): WebAuthnCredential => ({
  id: digest(),
  userId,
  publicKey: new TextEncoder().encode(uuid()),
  algorithm: -7,
  counter: 0,
  createdAt: instant(),
  backupEligible: true,
  backupState: true,
  aaguid: "fbfc3007-154e-4ecc-8c0b-6e020557d7bd",
  attestation: { format: "packed", trust: "anchored" },
  prfEnabled: true,
});

const passkeyById: Order.Order<WebAuthnCredential> = Order.mapInput(
  Order.String,
  (passkey: WebAuthnCredential) => passkey.id,
);

const passkeyDelete: PerUserDelete<typeof CredentialStore.Service, WebAuthnCredential> = {
  records: "passkeys",
  make: makePasskey,
  write: (store, passkey) => store.create(passkey),
  read: (store, passkey) => store.get(passkey.id),
  purge: (store, userId) => store.deleteByUserId(userId),
};

/**
 * The WebAuthn `CredentialStore` contract: a passkey round-trips through
 * `get`, `getByCredentialId` and `listByUserId` with every field, its backup
 * flags (BE, BS), AAGUID, attestation and PRF support included, and with them absent when
 * they were never recorded; `update` writes the counter and the flags; `delete`
 * removes it, and the id can be registered again; and `deleteByUserId`
 * removes every passkey of that user, and only theirs. The service refuses
 * an assertion whose BE differs from the stored one, so a store that drops or
 * defaults the flags fails here.
 *
 * @since 0.5.0
 * @category suites
 */
export const credentialStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | CredentialStore> =>
  suite<E, R, CredentialStore>("CredentialStore", options, [
    perUserDeleteCase<CredentialStore, typeof CredentialStore.Service, WebAuthnCredential, E, R>(
      CredentialStore,
      passkeyDelete,
    ),
    {
      name: "create returns the passkey, and every read gives it back with its backup flags and AAGUID, or without them when never recorded",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* CredentialStore;
          const userId = yield* newUser();
          const full: WebAuthnCredential = {
            ...makePasskey(userId),
            backupEligible: false,
            backupState: false,
            name: "Security key",
            transports: ["usb", "nfc"],
          };
          const bare: WebAuthnCredential = Struct.omit(makePasskey(userId), [
            "backupEligible",
            "backupState",
            "aaguid",
            "attestation",
            "prfEnabled",
          ]);
          yield* Effect.forEach(
            [full, bare],
            (passkey) =>
              Effect.gen(function* () {
                yield* expectEqual("create", yield* store.create(passkey), passkey);
                yield* expectEqual("get", yield* store.get(passkey.id), passkey);
                yield* expectEqual(
                  "getByCredentialId",
                  yield* store.getByCredentialId(passkey.id),
                  passkey,
                );
              }),
            { concurrency: 1, discard: true },
          );
          const listed = yield* store.listByUserId(userId);
          yield* expectEqual(
            "listByUserId",
            Array.sort(listed, passkeyById),
            Array.sort([full, bare], passkeyById),
          );
          yield* expectEqual("get of an unknown id", yield* store.get(digest()), null);
        }),
    },
    {
      name: "update writes the counter and the backup flags, including on a passkey that had none",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* CredentialStore;
          const userId = yield* newUser();
          const passkey = makePasskey(userId);
          yield* store.create(passkey);
          const signedIn: WebAuthnCredential = { ...passkey, counter: 7, backupState: false };
          yield* store.update(signedIn);
          yield* expectEqual("get after update", yield* store.get(passkey.id), signedIn);

          const legacy: WebAuthnCredential = Struct.omit(makePasskey(userId), [
            "backupEligible",
            "backupState",
          ]);
          yield* store.create(legacy);
          const recorded: WebAuthnCredential = {
            ...legacy,
            counter: 1,
            backupEligible: true,
            backupState: true,
          };
          yield* store.update(recorded);
          yield* expectEqual(
            "get after recording the flags",
            yield* store.get(legacy.id),
            recorded,
          );
        }),
    },
    {
      name: "rename writes only the name, keeping a sign-in recorded since the passkey was read",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* CredentialStore;
          const passkey = makePasskey(yield* newUser());
          yield* store.create(passkey);
          const use = { counter: passkey.counter + 5, backupEligible: true, backupState: true };
          yield* store.recordAuthentication(passkey.id, use);
          const renamed: WebAuthnCredential = { ...passkey, ...use, name: "Laptop" };
          yield* expectEqual("rename", yield* store.rename(passkey.id, "Laptop"), renamed);
          yield* expectEqual("get after rename", yield* store.get(passkey.id), renamed);
          yield* store.delete(passkey.id);
          yield* expectEqual(
            "rename of a deleted passkey",
            yield* store.rename(passkey.id, "Gone"),
            null,
          );
          yield* expectEqual("get after that", yield* store.get(passkey.id), null);
        }),
    },
    {
      name: "delete removes the passkey, and its id can be registered again with new flags",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* CredentialStore;
          const userId = yield* newUser();
          const passkey = makePasskey(userId);
          yield* store.create(passkey);
          yield* store.delete(passkey.id);
          yield* store.delete(digest());
          yield* expectEqual("get of the deleted passkey", yield* store.get(passkey.id), null);
          const again: WebAuthnCredential = {
            ...passkey,
            backupEligible: false,
            backupState: false,
            aaguid: "00000000-0000-0000-0000-000000000000",
            attestation: { format: "none", trust: "none" },
            prfEnabled: false,
          };
          yield* store.create(again);
          yield* expectEqual(
            "get of the re-registered passkey",
            yield* store.get(passkey.id),
            again,
          );
        }),
    },
  ]);

const makeEnrolment = (userId: string): MultiFactorRecord => ({
  userId,
  secret: "JBSWY3DPEHPK3PXP",
  backupCodes: [digest(), digest()],
  verified: true,
  createdAt: instant(),
});

/** `userId`'s stored enrolment, its backup codes as a plain array. */
const storedEnrolment = (userId: string) =>
  Effect.flatMap(MultiFactorStore, (store) =>
    Effect.map(
      store.get(userId),
      Option.map((found) => ({ ...found, backupCodes: [...found.backupCodes] })),
    ),
  );

/**
 * `write` refuses an unverified enrolment and a user with none, and
 * creates no record for the latter.
 */
const refusesUnverifiedAndAbsent = <E, R>(
  newUser: () => Effect.Effect<string, E, R>,
  write: (record: MultiFactorRecord) => Effect.Effect<boolean, Errors.AuthError, MultiFactorStore>,
) =>
  Effect.gen(function* () {
    const store = yield* MultiFactorStore;
    const unverified = { ...makeEnrolment(yield* newUser()), verified: false };
    yield* store.upsert(unverified);
    yield* expectEqual("an unverified record", yield* write(unverified), false);
    const absent = makeEnrolment(yield* newUser());
    yield* expectEqual("no record", yield* write(absent), false);
    yield* expectEqual("no record recreated", yield* store.get(absent.userId), null);
  });

/**
 * The `MultiFactorStore` per-user delete: the record is keyed by user
 * id, so `delete(userId)` removes that user's enrolment, and only theirs. And
 * its compare-and-set spends: `useTotpCounter` and `useBackupCode`
 * accept each TOTP step and each backup code once, to exactly one of
 * concurrent callers, and never recreate a record that is gone; `confirm`
 * verifies only an unverified record holding the secret it names, and
 * `replaceBackupCodes` writes only the codes of a verified one.
 *
 * @since 0.5.0
 * @category suites
 */
export const multiFactorStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | MultiFactorStore> =>
  suite<E, R, MultiFactorStore>("MultiFactorStore", options, [
    perUserDeleteCase<MultiFactorStore, typeof MultiFactorStore.Service, MultiFactorRecord, E, R>(
      MultiFactorStore,
      {
        records: "enrolment",
        method: "delete",
        make: makeEnrolment,
        write: (store, record) => store.upsert(record),
        read: (store, record) => store.get(record.userId),
        purge: (store, userId) => store.delete(userId),
      },
    ),
    {
      name: "useTotpCounter moves the counter only forward, on a verified record that exists",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = makeEnrolment(yield* newUser());
          yield* store.upsert(record);
          yield* expectEqual(
            "first use of step 10",
            yield* store.useTotpCounter(record.userId, 10),
            true,
          );
          yield* expectEqual(
            "step 10 again",
            yield* store.useTotpCounter(record.userId, 10),
            false,
          );
          yield* expectEqual(
            "an earlier step",
            yield* store.useTotpCounter(record.userId, 9),
            false,
          );
          yield* expectEqual("a later step", yield* store.useTotpCounter(record.userId, 11), true);
          yield* expectEqual(
            "the stored counter",
            Option.map(yield* store.get(record.userId), (found) => found.lastUsedCounter),
            11,
          );
          const unverified = { ...makeEnrolment(yield* newUser()), verified: false };
          yield* store.upsert(unverified);
          yield* expectEqual(
            "an unverified record",
            yield* store.useTotpCounter(unverified.userId, 1),
            false,
          );
          const absent = yield* newUser();
          yield* expectEqual("no record", yield* store.useTotpCounter(absent, 1), false);
          yield* expectEqual("no record recreated", yield* store.get(absent), null);
        }),
    },
    {
      name: "concurrent uses of one TOTP step accept exactly one",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = makeEnrolment(yield* newUser());
          yield* store.upsert(record);
          const results = yield* Effect.all(
            Array.makeBy(consumeRacers, () => store.useTotpCounter(record.userId, 42)),
            { concurrency: "unbounded" },
          );
          yield* expectEqual("accepted uses", results.filter((used) => used).length, 1);
        }),
    },
    {
      name: "useBackupCode removes a code once and leaves the others",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = makeEnrolment(yield* newUser());
          const [first, second] = record.backupCodes;
          yield* store.upsert(record);
          yield* expectEqual(
            "first use",
            yield* store.useBackupCode(record.userId, first ?? ""),
            true,
          );
          yield* expectEqual(
            "second use of the same code",
            yield* store.useBackupCode(record.userId, first ?? ""),
            false,
          );
          yield* expectEqual(
            "an unknown code",
            yield* store.useBackupCode(record.userId, digest()),
            false,
          );
          yield* expectEqual(
            "the codes left",
            Option.map(yield* store.get(record.userId), (found) => found.backupCodes),
            [second],
          );
          const absent = yield* newUser();
          yield* expectEqual("no record", yield* store.useBackupCode(absent, first ?? ""), false);
          yield* expectEqual("no record recreated", yield* store.get(absent), null);
        }),
    },
    {
      name: "concurrent uses of backup codes accept each code exactly once",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = makeEnrolment(yield* newUser());
          const [first, second] = record.backupCodes;
          yield* store.upsert(record);
          const results = yield* Effect.all(
            [
              ...Array.makeBy(consumeRacers / 2, () =>
                store.useBackupCode(record.userId, first ?? ""),
              ),
              ...Array.makeBy(consumeRacers / 2, () =>
                store.useBackupCode(record.userId, second ?? ""),
              ),
            ],
            { concurrency: "unbounded" },
          );
          yield* expectEqual("accepted uses", results.filter((used) => used).length, 2);
          yield* expectEqual(
            "the codes left",
            Option.map(yield* store.get(record.userId), (found) => found.backupCodes),
            [],
          );
        }),
    },
    {
      name: "confirm verifies only an unverified record that still holds the secret",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = { ...makeEnrolment(yield* newUser()), verified: false };
          yield* store.upsert(record);
          yield* expectEqual(
            "another secret",
            yield* store.confirm(record.userId, "OTHERSECRET", 7),
            false,
          );
          yield* expectEqual(
            "confirm",
            yield* store.confirm(record.userId, record.secret, 7),
            true,
          );
          yield* expectEqual(
            "the record",
            Option.map(yield* store.get(record.userId), (found) => [
              found.verified,
              found.lastUsedCounter,
              found.backupCodes,
            ]),
            [true, 7, record.backupCodes],
          );
          yield* expectEqual(
            "again, once verified",
            yield* store.confirm(record.userId, record.secret, 3),
            false,
          );
          yield* expectEqual(
            "the counter after the refused confirm",
            Option.map(yield* store.get(record.userId), (found) => found.lastUsedCounter),
            7,
          );
          const absent = yield* newUser();
          yield* expectEqual("no record", yield* store.confirm(absent, record.secret, 1), false);
          yield* expectEqual("no record recreated", yield* store.get(absent), null);
        }),
    },
    {
      name: "replaceBackupCodes writes only the codes, and only of a verified record",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = { ...makeEnrolment(yield* newUser()), lastUsedCounter: 5 };
          yield* store.upsert(record);
          const fresh = [digest(), digest(), digest()];
          yield* expectEqual(
            "replace",
            yield* store.replaceBackupCodes(record.userId, fresh),
            true,
          );
          yield* expectEqual("the record", yield* storedEnrolment(record.userId), {
            ...record,
            backupCodes: fresh,
          });
          yield* refusesUnverifiedAndAbsent(newUser, (target) =>
            store.replaceBackupCodes(target.userId, fresh),
          );
        }),
    },
    {
      name: "resealSecret writes only the secret, and only over the value it expects",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* MultiFactorStore;
          const record = { ...makeEnrolment(yield* newUser()), lastUsedCounter: 5 };
          yield* store.upsert(record);
          yield* expectEqual(
            "a stale expectation",
            yield* store.resealSecret(record.userId, "v2.not-the-stored-value", "v2.resealed"),
            false,
          );
          yield* expectEqual(
            "reseal",
            yield* store.resealSecret(record.userId, record.secret, "v2.resealed"),
            true,
          );
          yield* expectEqual("the record", yield* storedEnrolment(record.userId), {
            ...record,
            backupCodes: [...record.backupCodes],
            secret: "v2.resealed",
          });
          yield* refusesUnverifiedAndAbsent(newUser, (target) =>
            store.resealSecret(target.userId, target.secret, "v2.resealed"),
          );
        }),
    },
  ]);

/**
 * The `TrustedDeviceStore` per-user delete: `deleteByUserId` removes
 * every trusted device of that user, and only theirs.
 *
 * @since 0.5.0
 * @category suites
 */
export const trustedDeviceStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | TrustedDeviceStore> =>
  perUserDeleteSuite("TrustedDeviceStore", options, TrustedDeviceStore, {
    records: "trusted devices",
    make: (userId): TrustedDeviceRecord => ({
      tokenHash: digest(),
      userId,
      createdAt: instant(),
      expiresAt: instant(30 * 24 * 60 * 60 * 1000),
    }),
    write: (store, record) => store.upsert(record),
    read: (store, record) => store.getByTokenHash(record.tokenHash),
    purge: (store, userId) => store.deleteByUserId(userId),
  });

/**
 * The `ClientCertificateStore` per-user delete: `deleteByUserId` removes
 * every smartcard binding of that user, and only theirs.
 *
 * @since 0.13.0
 * @category suites
 */
export const clientCertificateStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | ClientCertificateStore> =>
  perUserDeleteSuite("ClientCertificateStore", options, ClientCertificateStore, {
    records: "certificate bindings",
    make: (userId): ClientCertificateBinding => ({
      id: uuid(),
      userId,
      kind: "fingerprint",
      value: digest(),
      createdAt: instant(),
    }),
    write: (store, record) => store.create(record),
    read: (store, record) => store.findByValue(record.kind, record.value),
    purge: (store, userId) => store.deleteByUserId(userId),
  });

const makeOidcToken = (userId: string): OidcToken => ({
  tokenHash: digest(),
  kind: "refresh",
  clientId: "conformance-client",
  userId,
  scopes: ["openid"],
  authentication: { authTime: instant(), amr: ["pwd"], acr: "1" },
  claims: { idToken: ["email"], userinfo: ["name"] },
  sid: digest(),
  exchangedFrom: digest(),
  actor: {
    principal: { type: "OidcClient", id: "actor" },
    actor: { principal: { type: "User", id: userId } },
  },
  expiresAt: instant(60 * 60 * 1000),
  createdAt: instant(),
});

/** A client's own token names no user, and must not come back naming one. */
const oidcClientTokenCase = <E, R>() => ({
  name: "keeps a client's own token without a user",
  run: (_newUser: () => Effect.Effect<string, E, R>) =>
    Effect.gen(function* () {
      const store = yield* OidcTokenStore;
      const token: OidcToken = {
        tokenHash: digest(),
        kind: "access",
        clientId: "conformance-client",
        scopes: ["read"],
        familyId: uuid(),
        audience: "https://api.test",
        expiresAt: instant(60 * 60 * 1000),
        createdAt: instant(),
      };
      yield* store.create(token);
      yield* store.deleteByUserId("");
      const found = yield* store.get(token.tokenHash);
      yield* expectEqual("a client's own token", found, token);
      yield* expectEqual(
        "its user",
        Option.exists(found, (stored) => stored.userId !== undefined),
        false,
      );
    }),
});

/** Concurrent redemptions of one authorization code write one record between them. */
const oidcTokenReplaceCase = <E, R>() => ({
  name: "create replaces the record with its tokenHash",
  run: (newUser: () => Effect.Effect<string, E, R>) =>
    Effect.gen(function* () {
      const store = yield* OidcTokenStore;
      const userId = yield* newUser();
      const first: OidcToken = { ...makeOidcToken(userId), familyId: uuid() };
      const again: OidcToken = { ...first, clientId: "another-client", scopes: ["email"] };
      yield* store.create(first);
      yield* store.create(again);
      yield* expectEqual("the record", yield* store.get(first.tokenHash), again);
    }),
});

/**
 * A group delete of `OidcTokenStore` (`deleteByFamily`, `deleteByClientId`):
 * every kind of record in the group goes, a record outside it stays, and an
 * unknown group is a no-op.
 */
const oidcTokenGroupDeleteCase = <E, R>(
  method: string,
  field: "familyId" | "clientId",
  purge: (
    store: typeof OidcTokenStore.Service,
    group: string,
  ) => Effect.Effect<void, Errors.AuthError>,
) => ({
  name: `${method} removes that ${field === "familyId" ? "family" : "client"}'s tokens only, and is a no-op for one with none`,
  run: (newUser: () => Effect.Effect<string, E, R>) =>
    Effect.gen(function* () {
      const store = yield* OidcTokenStore;
      const userId = yield* newUser();
      const group = uuid();
      const inGroup = (kind: OidcToken["kind"]): OidcToken => ({
        ...makeOidcToken(userId),
        kind,
        familyId: uuid(),
        [field]: group,
      });
      const mine = [inGroup("access"), inGroup("refresh"), inGroup("rotated")];
      const other: OidcToken = { ...makeOidcToken(userId), familyId: uuid() };
      yield* Effect.forEach([...mine, other], (token) => store.create(token), {
        concurrency: 1,
        discard: true,
      });
      yield* purge(store, group);
      yield* purge(store, uuid());
      yield* Effect.forEach(
        mine,
        (token) =>
          Effect.flatMap(store.get(token.tokenHash), (found) =>
            expectEqual(`a ${token.kind} token of the deleted group`, found, null),
          ),
        { concurrency: 1, discard: true },
      );
      yield* expectEqual("a token outside the group", yield* store.get(other.tokenHash), other);
    }),
});

/**
 * The `OidcTokenStore` per-user delete: `deleteByUserId` removes
 * every access and refresh token issued to that user, and only theirs. Its
 * group deletes, `deleteByFamily` and `deleteByClientId`, likewise. And
 * its single-use `consume`, which refresh rotation spends a token
 * with: handed out once, to exactly one of concurrent callers. A client's own
 * token, which names no user, is kept as it is.
 *
 * @since 0.5.0
 * @category suites
 */
export const oidcTokenStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OidcTokenStore> =>
  suite<E, R, OidcTokenStore>("OidcTokenStore", options, [
    perUserDeleteCase<OidcTokenStore, typeof OidcTokenStore.Service, OidcToken, E, R>(
      OidcTokenStore,
      {
        records: "tokens",
        make: makeOidcToken,
        write: (store, token) => store.create(token),
        read: (store, token) => store.get(token.tokenHash),
        purge: (store, userId) => store.deleteByUserId(userId),
      },
    ),
    oidcTokenGroupDeleteCase<E, R>("deleteByFamily", "familyId", (store, familyId) =>
      store.deleteByFamily(familyId),
    ),
    oidcTokenGroupDeleteCase<E, R>("deleteByClientId", "clientId", (store, clientId) =>
      store.deleteByClientId(clientId),
    ),
    oidcClientTokenCase<E, R>(),
    oidcTokenReplaceCase<E, R>(),
    ...consumeCases<OidcTokenStore, typeof OidcTokenStore.Service, OidcToken, E, R>(
      OidcTokenStore,
      {
        record: "refresh token",
        make: makeOidcToken,
        write: (store, token) => store.create(token),
        read: (store, token) => store.get(token.tokenHash),
        key: (token) => token.tokenHash,
        consume: (store, tokenHash) => store.consume(tokenHash),
      },
    ),
  ]);

/** What a consent grants, without its dates. */
const grantOf = ({ claims, clientId, scopes }: OidcConsent) => ({ claims, clientId, scopes });

const makeOidcConsent = (userId: string): OidcConsent => ({
  userId,
  clientId: uuid(),
  scopes: ["openid", "email"],
  claims: ["name"],
  createdAt: instant(),
  updatedAt: instant(),
});

/**
 * The `OidcConsentStore` contract: a consent reads back with the claims and
 * resources it covers, or without a field it doesn't name, and an upsert
 * replaces it whole; `deleteByUserId` removes the consents that user granted,
 * for every client, and only theirs, and `listByUserId`, where the store has
 * it, lists them.
 *
 * @since 0.5.0
 * @category suites
 */
export const oidcConsentStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OidcConsentStore> =>
  suite<E, R, OidcConsentStore>("OidcConsentStore", options, [
    {
      name: "a consent keeps what it covers at each resource, and an upsert replaces it whole",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OidcConsentStore;
          const bare = makeOidcConsent(yield* newUser());
          const full: OidcConsent = {
            ...bare,
            scopes: ["openid", "email", "read"],
            resources: [
              { resource: "https://api.example/mcp", scopes: ["openid", "read"] },
              { resource: "https://other.example/", scopes: [] },
            ],
            updatedAt: instant(1000),
          };
          const read = store.get(bare.userId, bare.clientId);
          yield* store.upsert(bare);
          yield* expectEqual("get without resources", yield* read, bare);
          yield* store.upsert(full);
          yield* expectEqual("get with resources", yield* read, full);
          yield* store.upsert(bare);
          yield* expectEqual("get after they were dropped", yield* read, bare);
        }),
    },
    perUserDeleteCase<OidcConsentStore, typeof OidcConsentStore.Service, OidcConsent, E, R>(
      OidcConsentStore,
      {
        records: "consents",
        make: makeOidcConsent,
        write: (store, consent) => store.upsert(consent),
        read: (store, consent) => store.get(consent.userId, consent.clientId),
        purge: (store, userId) => store.deleteByUserId(userId),
      },
    ),
    {
      name: "keeps a consent's scopes and claims, and lists the user's own",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OidcConsentStore;
          const mine = makeOidcConsent(yield* newUser());
          yield* store.upsert(mine);
          yield* store.upsert(makeOidcConsent(yield* newUser()));
          const stored = yield* store.get(mine.userId, mine.clientId);
          yield* expectEqual(
            "the stored consent",
            Option.map(stored, grantOf),
            Option.some(grantOf(mine)),
          );
          const listed = yield* store.listByUserId?.(mine.userId) ?? Effect.succeed([mine]);
          yield* expectEqual("the user's consents", listed.map(grantOf), [grantOf(mine)]);
        }),
    },
  ]);

const makeSessionClient = (userId: string, sessionId = digest()): OidcSessionClient => ({
  sid: digest(),
  sessionId,
  clientId: uuid(),
  userId,
  createdAt: instant(),
  expiresAt: instant(60 * 60 * 1000),
});

/** The `sid`s of `clients`, in an order two reads can be compared by. */
const sidsOf = (clients: ReadonlyArray<OidcSessionClient>) =>
  Array.sort(
    clients.map(({ sid }) => sid),
    Order.String,
  );

/** Two records of one of a new user's sessions, and one of another. */
const recordedSessions = <E, R>(newUser: () => Effect.Effect<string, E, R>) =>
  Effect.gen(function* () {
    const store = yield* OidcSessionClientStore;
    const userId = yield* newUser();
    const first = makeSessionClient(userId);
    const second = makeSessionClient(userId, first.sessionId);
    const other = makeSessionClient(userId);
    yield* Effect.forEach([first, second, other], store.record, { concurrency: 1 });

    return { first, other, second, store };
  });

/**
 * The `OidcSessionClientStore` takes: a session's or a user's records come
 * back whole and once, to exactly one of concurrent callers, and no other
 * session's go with them. A client's second grant in a session replaces its
 * record.
 *
 * @since 0.20.0
 * @category suites
 */
export const oidcSessionClientStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OidcSessionClientStore> =>
  suite<E, R, OidcSessionClientStore>("OidcSessionClientStore", options, [
    {
      name: "listBySessionId returns the session's records and leaves them to be taken",
      run: (newUser) =>
        Effect.gen(function* () {
          const { first, second, store } = yield* recordedSessions(newUser);

          const listed = yield* store.listBySessionId(first.sessionId);
          yield* expectEqual("the session's records", sidsOf(listed), sidsOf([first, second]));
          const taken = yield* store.takeBySessionId(first.sessionId);
          yield* expectEqual("the records after the list", sidsOf(taken), sidsOf(listed));
          yield* expectEqual("a taken session", yield* store.listBySessionId(first.sessionId), []);
        }),
    },
    {
      name: "takeBySessionId returns the session's records whole, once, and leaves the others",
      run: (newUser) =>
        Effect.gen(function* () {
          const { first, other, second, store } = yield* recordedSessions(newUser);

          const taken = yield* store.takeBySessionId(first.sessionId);
          yield* expectEqual("the session's records", sidsOf(taken), sidsOf([first, second]));
          yield* expectEqual(
            "a record, as written",
            taken.filter(({ sid }) => sid === first.sid),
            [first],
          );
          yield* expectEqual("a second take", yield* store.takeBySessionId(first.sessionId), []);
          yield* expectEqual(
            "the other session's records",
            yield* store.takeBySessionId(other.sessionId),
            [other],
          );
        }),
    },
    {
      name: "takeByUserId returns every session's records of that user only",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OidcSessionClientStore;
          const userId = yield* newUser();
          const mine = [makeSessionClient(userId), makeSessionClient(userId)];
          const theirs = makeSessionClient(yield* newUser());
          yield* Effect.forEach([...mine, theirs], store.record, { concurrency: 1 });

          yield* expectEqual(
            "the user's records",
            sidsOf(yield* store.takeByUserId(userId)),
            sidsOf(mine),
          );
          yield* expectEqual("a second take", yield* store.takeByUserId(userId), []);
          yield* expectEqual(
            "another user's records",
            yield* store.takeBySessionId(theirs.sessionId),
            [theirs],
          );
        }),
    },
    {
      name: "record replaces the record with its sid",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OidcSessionClientStore;
          const client = makeSessionClient(yield* newUser());
          const again = { ...client, expiresAt: instant(2 * 60 * 60 * 1000) };
          yield* store.record(client);
          yield* store.record(again);
          yield* expectEqual("the records", yield* store.takeBySessionId(client.sessionId), [
            again,
          ]);
        }),
    },
    {
      name: "of concurrent takes, one gets the record",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* OidcSessionClientStore;
          const client = makeSessionClient(yield* newUser());
          yield* store.record(client);
          const taken = yield* Effect.all(
            [
              store.takeBySessionId(client.sessionId),
              store.takeByUserId(client.userId),
              store.takeBySessionId(client.sessionId),
            ],
            { concurrency: "unbounded" },
          );
          yield* expectEqual("the records handed out", taken.flat(), [client]);
        }),
    },
  ]);

/** A pending token of the email-verification / password-reset shape. */
const makeUserToken = (userId: string) => ({
  token: digest(),
  userId,
  email: `${uuid()}@example.com`,
  createdAt: instant(),
  expiresAt: instant(60 * 60 * 1000),
});

/**
 * The `EmailVerificationStore` per-user delete: `deleteByUserId`
 * removes that user's pending verifications, and only theirs. And its
 * single-use `consume`: a token is handed out once, to exactly one of
 * concurrent callers.
 *
 * @since 0.5.0
 * @category suites
 */
export const emailVerificationStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | EmailVerificationStore> =>
  suite<E, R, EmailVerificationStore>("EmailVerificationStore", options, [
    perUserDeleteCase<
      EmailVerificationStore,
      typeof EmailVerificationStore.Service,
      EmailVerification,
      E,
      R
    >(EmailVerificationStore, {
      records: "verifications",
      make: (userId): EmailVerification => makeUserToken(userId),
      write: (store, verification) => store.create(verification),
      read: (store, verification) => store.get(verification.token),
      purge: (store, userId) => store.deleteByUserId(userId),
    }),
    ...consumeCases<
      EmailVerificationStore,
      typeof EmailVerificationStore.Service,
      EmailVerification,
      E,
      R
    >(EmailVerificationStore, {
      record: "verification token",
      make: (userId): EmailVerification => makeUserToken(userId),
      write: (store, verification) => store.create(verification),
      read: (store, verification) => store.get(verification.token),
      key: (verification) => verification.token,
      consume: (store, token) => store.consume(token),
    }),
  ]);

/**
 * The `PasswordResetStore` per-user delete: `deleteByUserId` removes
 * that user's pending resets, and only theirs. And its single-use `consume`:
 * a token is handed out once, to exactly one of concurrent callers.
 *
 * @since 0.5.0
 * @category suites
 */
export const passwordResetStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | PasswordResetStore> =>
  suite<E, R, PasswordResetStore>("PasswordResetStore", options, [
    perUserDeleteCase<
      PasswordResetStore,
      typeof PasswordResetStore.Service,
      PasswordResetToken,
      E,
      R
    >(PasswordResetStore, {
      records: "resets",
      make: (userId): PasswordResetToken => makeUserToken(userId),
      write: (store, reset) => store.create(reset),
      read: (store, reset) => store.get(reset.token),
      purge: (store, userId) => store.deleteByUserId(userId),
    }),
    ...consumeCases<
      PasswordResetStore,
      typeof PasswordResetStore.Service,
      PasswordResetToken,
      E,
      R
    >(PasswordResetStore, {
      record: "reset token",
      make: (userId): PasswordResetToken => makeUserToken(userId),
      write: (store, reset) => store.create(reset),
      read: (store, reset) => store.get(reset.token),
      key: (reset) => reset.token,
      consume: (store, token) => store.consume(token),
    }),
  ]);

/**
 * The `AccountManagementStore` per-user delete: `deleteByUserId`
 * removes that user's pending email-change and deletion tokens, and only
 * theirs.
 *
 * @since 0.5.0
 * @category suites
 */
export const accountManagementStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | AccountManagementStore> =>
  perUserDeleteSuite("AccountManagementStore", options, AccountManagementStore, {
    records: "account tokens",
    make: (userId): AccountToken => ({
      token: digest(),
      userId,
      purpose: "delete-account",
      createdAt: instant(),
      expiresAt: instant(60 * 60 * 1000),
    }),
    write: (store, token) => store.create(token),
    read: (store, token) => store.get(token.token),
    purge: (store, userId) => store.deleteByUserId(userId),
  });

// ---------------------------------------------------------------------------
// Single-use token stores without a per-user delete
// ---------------------------------------------------------------------------

/**
 * The `MagicLinkStore` single-use `consume`: a link's token is handed
 * out once and removed, a spent or unknown token is `None`, and of concurrent
 * callers passing one token exactly one receives it.
 *
 * @since 0.6.0
 * @category suites
 */
export const magicLinkStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | MagicLinkStore> =>
  suite<E, R, MagicLinkStore>(
    "MagicLinkStore",
    options,
    consumeCases<MagicLinkStore, typeof MagicLinkStore.Service, MagicLinkToken, E, R>(
      MagicLinkStore,
      {
        record: "magic-link token",
        make: (): MagicLinkToken => ({
          token: digest(),
          email: `${uuid()}@example.com`,
          createdAt: instant(),
          expiresAt: instant(15 * 60 * 1000),
        }),
        write: (store, token) => store.create(token),
        read: (store, token) => store.get(token.token),
        key: (token) => token.token,
        consume: (store, token) => store.consume(token),
      },
    ),
  );

const makeOneTimeToken = (userId: string): OneTimeTokenRecord => ({
  token: digest(),
  subject: userId,
  metadata: { purpose: "conformance" },
  createdAt: instant(),
  expiresAt: instant(15 * 60 * 1000),
});

/**
 * The `OneTimeTokenStore` single-use `consume`: a token is handed out
 * once and removed, a spent or unknown token is `None`, and of concurrent
 * callers passing one token exactly one receives it. And its per-user delete:
 * `deleteByUserId` removes the tokens whose subject is that user, and only
 * theirs.
 *
 * @since 0.6.0
 * @category suites
 */
export const oneTimeTokenStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OneTimeTokenStore> =>
  suite<E, R, OneTimeTokenStore>("OneTimeTokenStore", options, [
    perUserDeleteCase<
      OneTimeTokenStore,
      typeof OneTimeTokenStore.Service,
      OneTimeTokenRecord,
      E,
      R
    >(OneTimeTokenStore, {
      records: "one-time tokens",
      make: makeOneTimeToken,
      write: (store, record) => store.create(record),
      read: (store, record) => store.get(record.token),
      purge: (store, userId) => store.deleteByUserId(userId),
    }),
    ...consumeCases<OneTimeTokenStore, typeof OneTimeTokenStore.Service, OneTimeTokenRecord, E, R>(
      OneTimeTokenStore,
      {
        record: "one-time token",
        make: makeOneTimeToken,
        write: (store, record) => store.create(record),
        read: (store, record) => store.get(record.token),
        key: (record) => record.token,
        consume: (store, token) => store.consume(token),
      },
    ),
  ]);

const makeOidcCode = (userId: string): OidcAuthorizationCode => ({
  codeHash: digest(),
  kind: "authorization_code",
  clientId: "conformance-client",
  userId,
  scopes: ["openid"],
  redirectUri: "https://client.example.com/callback",
  codeChallenge: digest(),
  codeChallengeMethod: "S256",
  authentication: { authTime: instant(), amr: ["pwd"], acr: "1" },
  claims: { idToken: ["email"], userinfo: ["name"] },
  session: { id: digest(), sid: digest() },
  dpopJkt: digest(),
  requestUriHash: digest(),
  responseType: "code id_token",
  responseMode: "form_post",
  expiresAt: instant(60 * 1000),
  createdAt: instant(),
});

const makePushedRequest = (): OidcPushedRequest => ({
  requestUriHash: digest(),
  clientId: "conformance-client",
  parameters: {
    responseType: "code",
    responseMode: "form_post",
    redirectUri: "https://client.example.com/callback",
    scope: "openid",
    codeChallenge: digest(),
    codeChallengeMethod: "S256",
    maxAge: 300,
    dpopJkt: digest(),
  },
  presentBy: instant(60 * 1000),
  expiresAt: instant(61 * 60 * 1000),
  createdAt: instant(),
});

/**
 * The `OidcPushedRequestStore` contract: a pushed request reads back whole
 * without being spent, `consume` hands it out once and removes it, an unknown
 * one is `None`, and of concurrent callers exactly one receives it.
 *
 * @since 0.20.0
 * @category suites
 */
export const oidcPushedRequestStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OidcPushedRequestStore> =>
  suite<E, R, OidcPushedRequestStore>(
    "OidcPushedRequestStore",
    options,
    consumeCases<
      OidcPushedRequestStore,
      typeof OidcPushedRequestStore.Service,
      OidcPushedRequest,
      E,
      R
    >(OidcPushedRequestStore, {
      record: "pushed request",
      make: makePushedRequest,
      write: (store, request) => store.create(request),
      read: (store, request) => store.get(request.requestUriHash),
      key: (request) => request.requestUriHash,
      consume: (store, requestUriHash) => store.consume(requestUriHash),
    }),
  );

/**
 * The `OidcCodeStore` single-use `consume`: an authorization code (or
 * a pending consent request) is handed out once and removed, a spent or
 * unknown code is `None`, and of concurrent redemptions of one code exactly
 * one receives it (RFC 6749 §4.1.2). And its per-user delete:
 * `deleteByUserId` removes the codes issued to that user, and only theirs.
 *
 * @since 0.6.0
 * @category suites
 */
export const oidcCodeStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | OidcCodeStore> =>
  suite<E, R, OidcCodeStore>("OidcCodeStore", options, [
    perUserDeleteCase<OidcCodeStore, typeof OidcCodeStore.Service, OidcAuthorizationCode, E, R>(
      OidcCodeStore,
      {
        records: "authorization codes",
        make: makeOidcCode,
        write: (store, code) => store.create(code),
        read: (store, code) => store.get(code.codeHash),
        purge: (store, userId) => store.deleteByUserId(userId),
      },
    ),
    ...consumeCases<OidcCodeStore, typeof OidcCodeStore.Service, OidcAuthorizationCode, E, R>(
      OidcCodeStore,
      {
        record: "authorization code",
        make: makeOidcCode,
        write: (store, code) => store.create(code),
        read: (store, code) => store.get(code.codeHash),
        key: (code) => code.codeHash,
        consume: (store, codeHash) => store.consume(codeHash),
      },
    ),
  ]);

// ---------------------------------------------------------------------------
// DeviceAuthorizationStore
// ---------------------------------------------------------------------------

/** How long a conformance device request lives. */
const deviceLifetime = 10 * 60 * 1000;

const makeDeviceRequest = (): DeviceAuthorizationRecord => ({
  deviceCode: digest(),
  userCode: digest(),
  clientId: uuid(),
  scopes: ["read", "write"],
  status: "pending",
  createdAt: instant(),
  expiresAt: instant(deviceLifetime),
  lastPolledAt: instant(),
  interval: 5000,
});

/** A pending request, written. */
const writtenDeviceRequest = Effect.fn(function* () {
  const store = yield* DeviceAuthorizationStore;
  return yield* store.create(makeDeviceRequest());
});

const settled = (
  record: DeviceAuthorizationRecord,
  decision: DeviceDecision,
): DeviceAuthorizationRecord => ({ ...record, ...decision });

/** How many callers race one `settle` or `claimApproval`. */
const deviceRacers = 8;

/**
 * The `DeviceAuthorizationStore` contract `DeviceAuthorizationService` relies
 * on: a request reads back by either code digest; `settle` records one
 * decision on a pending, unexpired request and never overwrites it, so of
 * concurrent decisions exactly one lands; `touch` writes only its poll field
 * and reads back the current status; `claimApproval` hands an approved
 * request to exactly one caller and leaves any other alone; `delete` of a
 * missing request is a no-op; `deleteByUserId` removes the requests that
 * user decided, and only theirs.
 *
 * @since 0.12.0
 * @category suites
 */
export const deviceAuthorizationStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | DeviceAuthorizationStore> =>
  suite<E, R, DeviceAuthorizationStore>("DeviceAuthorizationStore", options, [
    perUserDeleteCase<
      DeviceAuthorizationStore,
      typeof DeviceAuthorizationStore.Service,
      DeviceAuthorizationRecord,
      E,
      R
    >(DeviceAuthorizationStore, {
      records: "decided requests",
      make: (userId) => ({ ...makeDeviceRequest(), status: "approved", userId }),
      write: (store, record) => store.create(record),
      read: (store, record) => store.getByDeviceCode(record.deviceCode),
      purge: (store, userId) => store.deleteByUserId(userId),
    }),
    {
      name: "a request reads back by its device code and its user code, and an unknown code is null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = makeDeviceRequest();
          yield* expectEqual("create", yield* store.create(record), record);
          yield* expectEqual(
            "getByDeviceCode",
            yield* store.getByDeviceCode(record.deviceCode),
            record,
          );
          yield* expectEqual("getByUserCode", yield* store.getByUserCode(record.userCode), record);
          yield* expectEqual(
            "getByDeviceCode of an unknown code",
            yield* store.getByDeviceCode(digest()),
            null,
          );
          yield* expectEqual(
            "getByUserCode of an unknown code",
            yield* store.getByUserCode(digest()),
            null,
          );
        }),
    },
    {
      name: "settle records one decision on a pending request and never overwrites it",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = yield* writtenDeviceRequest();
          const approval: DeviceDecision = { status: "approved", userId: yield* newUser() };
          const expected = settled(record, approval);
          yield* expectEqual(
            "settle",
            yield* store.settle(record.userCode, approval, instant()),
            expected,
          );
          yield* expectEqual(
            "the settled request",
            yield* store.getByDeviceCode(record.deviceCode),
            expected,
          );
          yield* expectEqual(
            "a second settle",
            yield* store.settle(
              record.userCode,
              { status: "denied", userId: yield* newUser() },
              instant(),
            ),
            null,
          );
          yield* expectEqual(
            "the request after a second settle",
            yield* store.getByDeviceCode(record.deviceCode),
            expected,
          );
          yield* expectEqual(
            "settle of an unknown user code",
            yield* store.settle(digest(), approval, instant()),
            null,
          );
        }),
    },
    {
      name: "settle refuses an expired request and leaves it pending",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = yield* writtenDeviceRequest();
          const approval: DeviceDecision = { status: "approved", userId: yield* newUser() };
          yield* expectEqual(
            "settle after expiry",
            yield* store.settle(record.userCode, approval, instant(deviceLifetime + 1)),
            null,
          );
          yield* expectEqual(
            "the expired request",
            yield* store.getByDeviceCode(record.deviceCode),
            record,
          );
          yield* expectEqual(
            "settle at the instant of expiry",
            yield* store.settle(record.userCode, approval, instant(deviceLifetime)),
            settled(record, approval),
          );
        }),
    },
    {
      name: "of concurrent settles of one request exactly one lands",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = yield* writtenDeviceRequest();
          const userId = yield* newUser();
          const results = yield* Effect.all(
            Array.makeBy(deviceRacers, (index) =>
              store.settle(
                record.userCode,
                { status: index % 2 === 0 ? "approved" : "denied", userId },
                instant(),
              ),
            ),
            { concurrency: "unbounded" },
          );
          const winners = Array.getSomes(results);
          yield* expectEqual("settles that landed", winners.length, 1);
          yield* expectEqual(
            "the stored request",
            yield* store.getByDeviceCode(record.deviceCode),
            winners[0],
          );
        }),
    },
    {
      name: "touch writes only its poll field and reads back the current status",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = yield* writtenDeviceRequest();
          const polled = { ...record, lastPolledAt: instant(7000) };
          yield* expectEqual(
            "touch of lastPolledAt",
            yield* store.touch(record.deviceCode, { lastPolledAt: polled.lastPolledAt }),
            polled,
          );
          const slowed = { ...polled, interval: 10_000 };
          yield* expectEqual(
            "touch of interval",
            yield* store.touch(record.deviceCode, { interval: slowed.interval }),
            slowed,
          );
          const approval: DeviceDecision = { status: "approved", userId: yield* newUser() };
          yield* store.settle(record.userCode, approval, instant());
          const later = { ...settled(slowed, approval), lastPolledAt: instant(20_000) };
          yield* expectEqual(
            "touch after a decision",
            yield* store.touch(record.deviceCode, { lastPolledAt: later.lastPolledAt }),
            later,
          );
          yield* expectEqual(
            "touch of an unknown device code",
            yield* store.touch(digest(), { interval: 10_000 }),
            null,
          );
        }),
    },
    {
      name: "claimApproval hands over an approved request once, and leaves a pending or denied one",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const pending = yield* writtenDeviceRequest();
          yield* expectEqual(
            "claimApproval of a pending request",
            yield* store.claimApproval(pending.deviceCode),
            null,
          );
          yield* expectEqual(
            "the unclaimed pending request",
            yield* store.getByDeviceCode(pending.deviceCode),
            pending,
          );
          const denial: DeviceDecision = { status: "denied", userId: yield* newUser() };
          yield* store.settle(pending.userCode, denial, instant());
          yield* expectEqual(
            "claimApproval of a denied request",
            yield* store.claimApproval(pending.deviceCode),
            null,
          );
          yield* expectEqual(
            "the unclaimed denied request",
            yield* store.getByDeviceCode(pending.deviceCode),
            settled(pending, denial),
          );
          const approved = yield* writtenDeviceRequest();
          const approval: DeviceDecision = { status: "approved", userId: yield* newUser() };
          yield* store.settle(approved.userCode, approval, instant());
          yield* expectEqual(
            "claimApproval",
            yield* store.claimApproval(approved.deviceCode),
            settled(approved, approval),
          );
          yield* expectEqual(
            "the claimed request",
            yield* store.getByDeviceCode(approved.deviceCode),
            null,
          );
          yield* expectEqual(
            "a second claimApproval",
            yield* store.claimApproval(approved.deviceCode),
            null,
          );
          yield* expectEqual(
            "claimApproval of an unknown device code",
            yield* store.claimApproval(digest()),
            null,
          );
        }),
    },
    {
      name: "concurrent claims of one approved request hand it to exactly one caller",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = yield* writtenDeviceRequest();
          const approval: DeviceDecision = { status: "approved", userId: yield* newUser() };
          yield* store.settle(record.userCode, approval, instant());
          const results = yield* Effect.all(
            Array.makeBy(deviceRacers, () => store.claimApproval(record.deviceCode)),
            { concurrency: "unbounded" },
          );
          const winners = Array.getSomes(results);
          yield* expectEqual("callers that received the request", winners.length, 1);
          yield* expectEqual(
            "the request the winner received",
            winners[0],
            settled(record, approval),
          );
        }),
    },
    {
      name: "delete removes the request, and is a no-op for an unknown one",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DeviceAuthorizationStore;
          const record = yield* writtenDeviceRequest();
          yield* store.delete(record.deviceCode);
          yield* store.delete(digest());
          yield* expectEqual(
            "the deleted request",
            yield* store.getByDeviceCode(record.deviceCode),
            null,
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// RateLimitStore token buckets
// ---------------------------------------------------------------------------

const bucket: TokenBucketConfig = { capacity: 3, refillInterval: "1 minute" };

/** Take one token from `key` at `offset` ms past the base instant, answering whether it was granted. */
const takeAt = Effect.fn(function* (key: string, offset: number) {
  const store = yield* RateLimitStore;
  const take = yield* store.takeToken(key, bucket, DateTime.toEpochMillis(instant(offset)));

  return take.granted;
});

/**
 * The `RateLimitStore.takeToken` contract `RateLimiter.takeToken` relies on
 * (`RateLimit.takeFromBucket`): a new bucket grants `capacity` takes and then
 * refuses; one token comes back per whole interval and a refusal costs
 * nothing; a bucket is apart from other keys and from the fixed-window entry
 * of its own key; and of concurrent takes on one bucket exactly `capacity`
 * are granted.
 *
 * @since 0.13.0
 * @category suites
 */
export const tokenBucketStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | RateLimitStore> =>
  suite<E, R, RateLimitStore>("RateLimitStore token buckets", options, [
    {
      name: "a bucket grants its capacity, refills one token an interval and refusals cost nothing",
      run: () =>
        Effect.gen(function* () {
          const key = uuid();
          const minute = 60 * 1000;
          const burst = yield* Effect.forEach([0, 1, 2, 3, 4], (index) => takeAt(key, index), {
            concurrency: 1,
          });
          yield* expectEqual("a burst on a new bucket", burst, [true, true, true, false, false]);
          // Two refusals did not push the next token back.
          yield* expectEqual("one interval after the first take", yield* takeAt(key, minute), true);
          yield* expectEqual("no second token yet", yield* takeAt(key, minute + 1), false);
          yield* expectEqual(
            "a full bucket again, long after",
            yield* Effect.forEach([0, 1, 2, 3], (index) => takeAt(key, 10 * minute + index), {
              concurrency: 1,
            }),
            [true, true, true, false],
          );
        }),
    },
    {
      name: "a bucket is apart from other buckets and from its key's fixed-window entry",
      run: () =>
        Effect.gen(function* () {
          const store = yield* RateLimitStore;
          const key = uuid();
          const other = uuid();
          yield* Effect.forEach([0, 1, 2], (index) => takeAt(key, index), { concurrency: 1 });
          yield* expectEqual("another bucket", yield* takeAt(other, 3), true);
          yield* expectEqual("the key's window entry", yield* store.get(key), null);
          yield* store.increment(key, 60);
          yield* expectEqual("the bucket, after a window count", yield* takeAt(key, 4), false);
        }),
    },
    {
      name: "of concurrent takes on one bucket, exactly its capacity are granted",
      run: () =>
        Effect.gen(function* () {
          const key = uuid();
          const granted = yield* Effect.all(
            Array.makeBy(bucket.capacity + 5, () => takeAt(key, 0)),
            { concurrency: "unbounded" },
          );
          yield* expectEqual(
            "takes granted",
            Array.filter(granted, (flag) => flag).length,
            bucket.capacity,
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// AuditStore
// ---------------------------------------------------------------------------

/** How many callers race one audit sequence. */
const auditRacers = 8;

/** The chain's next sequence as the store sees it now. */
const nextAuditSequence = Effect.map(
  AuditStore.use((store) => store.head),
  Option.match({ onNone: () => 1, onSome: (record) => record.sequence + 1 }),
);

const makeAuditRecord = (sequence: number, previousDigest: string): AuditRecord => ({
  sequence,
  occurredAt: DateTime.toEpochMillis(instant(sequence)),
  event: "authn_login_success",
  level: "info",
  fields: { userId: uuid(), secondFactorPending: false },
  previousDigest,
  digest: digest(),
});

const makeAuditCheckpoint = (sequence: number): AuditCheckpoint => ({
  sequence,
  digest: digest(),
  signedAt: DateTime.toEpochMillis(instant()),
  keyId: "conformance",
  signature: digest(),
});

/**
 * The `AuditStore` contract `AuditLog` relies on: records read back whole
 * and in sequence order, paged by `after` and `limit`; `head` is the highest
 * sequence; an append of a taken sequence writes nothing and answers `false`,
 * so of concurrent appends of one sequence exactly one lands; a second
 * checkpoint for a sequence is a no-op. Cases append after the current head,
 * so they share one database in any order but not concurrently.
 *
 * @since 0.13.0
 * @category suites
 */
export const auditStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | AuditStore> =>
  suite<E, R, AuditStore>("AuditStore", options, [
    {
      name: "records read back whole, in order and paged, and head is the last",
      run: () =>
        Effect.gen(function* () {
          const store = yield* AuditStore;
          const base = (yield* nextAuditSequence) - 1;
          const first = makeAuditRecord(base + 1, digest());
          const second = makeAuditRecord(base + 2, first.digest);
          yield* expectEqual("append", yield* store.append(first), true);
          yield* expectEqual("append the next", yield* store.append(second), true);
          yield* expectEqual("head", yield* store.head, second);
          yield* expectEqual("records after the base", yield* store.records(base, 10), [
            first,
            second,
          ]);
          yield* expectEqual("one page", yield* store.records(base, 1), [first]);
          yield* expectEqual("the next page", yield* store.records(base + 1, 1), [second]);
          yield* expectEqual("past the head", yield* store.records(base + 2, 10), []);
        }),
    },
    {
      name: "an append of a taken sequence writes nothing",
      run: () =>
        Effect.gen(function* () {
          const store = yield* AuditStore;
          const sequence = yield* nextAuditSequence;
          const record = makeAuditRecord(sequence, digest());
          yield* expectEqual("append", yield* store.append(record), true);
          yield* expectEqual(
            "append over it",
            yield* store.append(makeAuditRecord(sequence, digest())),
            false,
          );
          yield* expectEqual("the record", yield* store.records(sequence - 1, 1), [record]);
        }),
    },
    {
      name: "of concurrent appends of one sequence exactly one lands",
      run: () =>
        Effect.gen(function* () {
          const store = yield* AuditStore;
          const sequence = yield* nextAuditSequence;
          const racers = Array.makeBy(auditRacers, () => makeAuditRecord(sequence, digest()));
          const landed = yield* Effect.forEach(racers, (record) => store.append(record), {
            concurrency: "unbounded",
          });
          yield* expectEqual(
            "appends that landed",
            Array.filter(landed, (wrote) => wrote).length,
            1,
          );
          const winner = racers[landed.indexOf(true)];
          yield* expectEqual("the stored record", yield* store.records(sequence - 1, 10), [winner]);
        }),
    },
    {
      name: "checkpoints read back in order, one per sequence",
      run: () =>
        Effect.gen(function* () {
          const store = yield* AuditStore;
          const sequence = yield* nextAuditSequence;
          yield* store.append(makeAuditRecord(sequence, digest()));
          yield* store.append(makeAuditRecord(sequence + 1, digest()));
          const first = makeAuditCheckpoint(sequence);
          const second = makeAuditCheckpoint(sequence + 1);
          yield* store.appendCheckpoint(second);
          yield* store.appendCheckpoint(first);
          yield* store.appendCheckpoint(makeAuditCheckpoint(sequence));
          yield* expectEqual("checkpoints", yield* store.checkpoints(sequence - 1, 10), [
            first,
            second,
          ]);
          yield* expectEqual("one page", yield* store.checkpoints(sequence - 1, 1), [first]);
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// DualAuthorizationStore
// ---------------------------------------------------------------------------

const dualLifetime = 60 * 60 * 1000;

const makeHeldRequest = (): DualAuthorizationRequest => ({
  id: uuid(),
  action: { type: "Action", id: "wire-transfer" },
  resource: { type: "Account", id: uuid() },
  context: { amount: 1_000_000, currency: "AUD", tags: ["urgent"], memo: { note: "q4" } },
  requester: { type: "User", id: uuid() },
  createdAt: instant(),
  expiresAt: instant(dualLifetime),
  status: "pending",
  approvals: [],
});

const writtenHeldRequest = Effect.fn(function* (
  request: DualAuthorizationRequest = makeHeldRequest(),
) {
  const store = yield* DualAuthorizationStore;
  return yield* store.create(request);
});

const approvalBy = (offset = 1000, authenticatedAt?: DateTime.Utc): Approval => ({
  approver: { type: "User", id: uuid() },
  approvedAt: instant(offset),
  authenticationMethods: ["passkey"],
  ...(authenticatedAt !== undefined && { authenticatedAt }),
});

/** How many callers race one `addApproval` or `settle`. */
const dualRacers = 8;

/**
 * The `DualAuthorizationStore` contract `DualAuthorizationService` relies on:
 * a request reads back whole (context and approvals included); `addApproval`
 * adds one approval per approver to a pending, unexpired request, so of
 * concurrent approvals by one approver exactly one lands and every distinct
 * approver's does; `settle` moves a pending, unexpired request to its final
 * status once, so of concurrent settlements exactly one lands and nothing is
 * approved after; `listPending` lists only pending, unexpired requests,
 * oldest first.
 *
 * @since 0.13.0
 * @category suites
 */
export const dualAuthorizationStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | DualAuthorizationStore> =>
  suite<E, R, DualAuthorizationStore>("DualAuthorizationStore", options, [
    {
      name: "a request reads back whole, and an unknown id is null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const request = makeHeldRequest();
          yield* expectEqual("create", yield* store.create(request), request);
          yield* expectEqual("get", yield* store.get(request.id), request);
          yield* expectEqual("get of an unknown id", yield* store.get(uuid()), null);
        }),
    },
    {
      name: "addApproval adds one approval per approver to a pending request, in order",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const request = yield* writtenHeldRequest();
          const first = approvalBy(1000, instant(500));
          const second = approvalBy(2000);
          const once = { ...request, approvals: [first] };
          yield* expectEqual(
            "the first approval",
            yield* store.addApproval(request.id, first, instant(1000)),
            once,
          );
          yield* expectEqual(
            "the same approver again",
            yield* store.addApproval(
              request.id,
              { ...first, approvedAt: instant(1500) },
              instant(1500),
            ),
            null,
          );
          const twice = { ...request, approvals: [first, second] };
          yield* expectEqual(
            "a second approver",
            yield* store.addApproval(request.id, second, instant(2000)),
            twice,
          );
          yield* expectEqual("the stored request", yield* store.get(request.id), twice);
          yield* expectEqual(
            "addApproval of an unknown id",
            yield* store.addApproval(uuid(), approvalBy(), instant()),
            null,
          );
        }),
    },
    {
      name: "addApproval and settle refuse an expired request and change nothing",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const request = yield* writtenHeldRequest();
          const late = instant(dualLifetime + 1);
          yield* expectEqual(
            "addApproval after expiry",
            yield* store.addApproval(request.id, approvalBy(), late),
            null,
          );
          yield* expectEqual(
            "settle after expiry",
            yield* store.settle(
              request.id,
              { status: "executed", decidedBy: request.requester, decidedAt: late },
              late,
            ),
            null,
          );
          yield* expectEqual("the expired request", yield* store.get(request.id), request);
          const edge = instant(dualLifetime);
          const approval = approvalBy(dualLifetime);
          yield* expectEqual(
            "addApproval at the instant of expiry",
            yield* store.addApproval(request.id, approval, edge),
            { ...request, approvals: [approval] },
          );
        }),
    },
    {
      name: "settle moves a pending request to its final status once, and nothing is approved after",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const request = yield* writtenHeldRequest();
          const decider = { type: "User", id: uuid() };
          const rejected = {
            ...request,
            status: "rejected" as const,
            decidedBy: decider,
            decidedAt: instant(3000),
            reason: "not this quarter",
          };
          yield* expectEqual(
            "settle",
            yield* store.settle(
              request.id,
              {
                status: "rejected",
                decidedBy: decider,
                decidedAt: instant(3000),
                reason: "not this quarter",
              },
              instant(3000),
            ),
            rejected,
          );
          yield* expectEqual(
            "a second settle",
            yield* store.settle(
              request.id,
              { status: "executed", decidedBy: request.requester, decidedAt: instant(4000) },
              instant(4000),
            ),
            null,
          );
          yield* expectEqual(
            "addApproval after settling",
            yield* store.addApproval(request.id, approvalBy(), instant(4000)),
            null,
          );
          yield* expectEqual("the settled request", yield* store.get(request.id), rejected);
        }),
    },
    {
      name: "of concurrent settles of one request exactly one lands",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const request = yield* writtenHeldRequest();
          const results = yield* Effect.all(
            Array.makeBy(dualRacers, (index) =>
              store.settle(
                request.id,
                {
                  status: index % 2 === 0 ? "executed" : "rejected",
                  decidedBy: { type: "User", id: `racer-${index}` },
                  decidedAt: instant(1000),
                },
                instant(1000),
              ),
            ),
            { concurrency: "unbounded" },
          );
          const winners = Array.getSomes(results);
          yield* expectEqual("settles that landed", winners.length, 1);
          yield* expectEqual("the stored request", yield* store.get(request.id), winners[0]);
        }),
    },
    {
      name: "of concurrent approvals by one approver one lands, and every distinct approver's does",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const request = yield* writtenHeldRequest();
          const same = approvalBy();
          const repeated = yield* Effect.all(
            Array.makeBy(dualRacers, () => store.addApproval(request.id, same, instant(1000))),
            { concurrency: "unbounded" },
          );
          yield* expectEqual("repeated approvals that landed", Array.getSomes(repeated).length, 1);
          const distinct = Array.makeBy(dualRacers, (index) => approvalBy(2000 + index));
          yield* Effect.all(
            Array.map(distinct, (approval) =>
              store.addApproval(request.id, approval, instant(3000)),
            ),
            { concurrency: "unbounded" },
          );
          const stored = yield* store.get(request.id);
          yield* expectEqual(
            "approvals stored",
            Option.map(stored, (found) => found.approvals.length),
            dualRacers + 1,
          );
        }),
    },
    {
      name: "listPending lists only pending, unexpired requests, oldest first",
      run: () =>
        Effect.gen(function* () {
          const store = yield* DualAuthorizationStore;
          const offset = 10 * dualLifetime;
          const base = instant(offset);
          const older = yield* writtenHeldRequest({
            ...makeHeldRequest(),
            createdAt: base,
            expiresAt: instant(offset + dualLifetime),
          });
          const newer = yield* writtenHeldRequest({
            ...makeHeldRequest(),
            createdAt: instant(offset + 1),
            expiresAt: instant(offset + dualLifetime),
          });
          const settledOne = yield* writtenHeldRequest({
            ...makeHeldRequest(),
            createdAt: base,
            expiresAt: instant(offset + dualLifetime),
          });
          yield* store.settle(
            settledOne.id,
            { status: "cancelled", decidedBy: settledOne.requester, decidedAt: base },
            base,
          );
          yield* writtenHeldRequest({
            ...makeHeldRequest(),
            createdAt: instant(offset - dualLifetime),
            expiresAt: base,
          });
          const ids = Array.map(
            yield* store.listPending(instant(offset + 1)),
            (request) => request.id,
          );
          yield* expectEqual(
            "listed",
            Array.filter(ids, (id) => id === older.id || id === newer.id || id === settledOne.id),
            [older.id, newer.id],
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// SsoSessionStore
// ---------------------------------------------------------------------------

/** A record live for an hour (or, with a negative `lifetimeMs`, expired) by the clock the store reads. */
const makeSsoSession = (
  userId: string,
  overrides: Partial<SsoSession> = {},
  lifetimeMs = 3600_000,
) =>
  Effect.map(DateTime.now, (now): SsoSession => ({
    id: digest(),
    providerId: uuid(),
    userId,
    subject: uuid(),
    sid: uuid(),
    nameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    nameQualifier: "https://idp.example",
    spNameQualifier: "https://app.example",
    createdAt: now,
    expiresAt: DateTime.add(now, { milliseconds: lifetimeMs }),
    ...overrides,
  }));

/**
 * The `SsoSessionStore` contract: `find` matches every field of the query
 * exactly, within one connection, and never an expired record or for an empty
 * query; `record` replaces by id; `take` returns a record whole and once;
 * `deleteByUserId` removes one user's records only.
 *
 * @since 0.20.0
 * @category suites
 */
export const ssoSessionStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | SsoSessionStore> =>
  suite<E, R, SsoSessionStore>("SsoSessionStore", options, [
    {
      name: "find matches every field given, exactly, within the connection",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsoSessionStore;
          const userId = yield* newUser();
          const link = yield* makeSsoSession(userId);
          const { providerId, sid = "", subject } = link;
          const sibling = yield* makeSsoSession(userId, { providerId, subject });
          const elsewhere = yield* makeSsoSession(userId, { subject, sid });
          yield* Effect.forEach([link, sibling, elsewhere], store.record, { concurrency: 1 });

          yield* expectEqual("by sid", yield* store.find(providerId, { sid }), [link]);
          yield* expectEqual("by both", yield* store.find(providerId, { subject, sid }), [link]);
          yield* expectEqual(
            "by subject",
            Array.sort(
              (yield* store.find(providerId, { subject })).map(({ id }) => id),
              Order.String,
            ),
            Array.sort([link.id, sibling.id], Order.String),
          );
          yield* expectEqual(
            "a subject with another session's sid",
            yield* store.find(providerId, { subject: uuid(), sid }),
            [],
          );
          yield* expectEqual(
            "another letter case",
            yield* store.find(providerId, { subject: subject.toUpperCase() }),
            [],
          );
          yield* expectEqual("an empty query", yield* store.find(providerId, {}), []);
        }),
    },
    {
      name: "record replaces the record with its id",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsoSessionStore;
          const link = yield* makeSsoSession(yield* newUser());
          const ended = { ...link, endedAt: link.createdAt };
          yield* store.record(link);
          yield* store.record(ended);
          yield* expectEqual(
            "the records",
            yield* store.find(link.providerId, { subject: link.subject }),
            [ended],
          );
        }),
    },
    {
      name: "take returns the record whole, to one of concurrent callers",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsoSessionStore;
          const link = yield* makeSsoSession(yield* newUser());
          yield* store.record(link);
          const taken = yield* Effect.all([store.take(link.id), store.take(link.id)], {
            concurrency: "unbounded",
          });
          yield* expectEqual("the takes", Array.getSomes(taken), [link]);
          yield* expectEqual("a later take", yield* store.take(link.id), null);
        }),
    },
    {
      name: "an expired record is neither found nor taken",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsoSessionStore;
          const link = yield* makeSsoSession(yield* newUser(), {}, -3600_000);
          yield* store.record(link);
          yield* expectEqual(
            "find",
            yield* store.find(link.providerId, { subject: link.subject }),
            [],
          );
          yield* expectEqual("take", yield* store.take(link.id), null);
        }),
    },
    {
      name: "deleteByUserId removes that user's records only",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsoSessionStore;
          const gone = yield* makeSsoSession(yield* newUser());
          const kept = yield* makeSsoSession(yield* newUser());
          yield* store.record(gone);
          yield* store.record(kept);
          yield* store.deleteByUserId(gone.userId);
          yield* store.deleteByUserId(uuid());
          yield* expectEqual("deleted", yield* store.take(gone.id), null);
          yield* expectEqual("kept", yield* store.take(kept.id), kept);
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// AccountActivityStore
// ---------------------------------------------------------------------------

/**
 * Options for {@link accountActivityStoreConformance}: `listIdle` reads every
 * user the user store holds, so the suite writes its users through
 * `seedUser`.
 *
 * @since 0.13.0
 * @category models
 */
export interface AccountActivityStoreConformanceOptions<E = never, R = never> {
  /** Write `user` where the store's `listIdle` reads users from. */
  readonly seedUser: (user: Types.User) => Effect.Effect<void, E, R>;
}

/** Every idle account under `before`, paged `limit` at a time through `after`. */
const allIdle = (
  store: typeof AccountActivityStore.Service,
  before: DateTime.Utc,
  limit: number,
  after?: string,
): Effect.Effect<ReadonlyArray<ReadonlyArray<IdleAccount>>, Errors.AuthError> =>
  Effect.flatMap(
    store.listIdle(after === undefined ? { before, limit } : { before, limit, after }),
    (page) =>
      Option.match(Array.last(page), {
        onNone: () => Effect.succeed([page]),
        onSome: (last) =>
          page.length < limit
            ? Effect.succeed([page])
            : Effect.map(allIdle(store, before, limit, last.userId), (rest) => [page, ...rest]),
      }),
  );

/**
 * The `AccountActivityStore` contract: `recordSignIn` keeps the later
 * instant, `lastSignIn` reads it back (`None` before any), `deleteByUserId`
 * forgets one user only, and `listIdle` finds the users whose last sign-in,
 * or creation when they never signed in, is before the cut-off, in ascending
 * id order, paged by `after` and `limit`.
 *
 * @since 0.13.0
 * @category suites
 */
export const accountActivityStoreConformance = <E = never, R = never>(
  options: AccountActivityStoreConformanceOptions<E, R>,
): ConformanceSuite<E, R | AccountActivityStore> =>
  suite<E, R, AccountActivityStore>("AccountActivityStore", options, [
    {
      name: "recordSignIn keeps the later instant, and lastSignIn reads it back",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* AccountActivityStore;
          const userId = yield* newUser();
          yield* expectEqual("before any sign-in", yield* store.lastSignIn(userId), null);
          yield* store.recordSignIn(userId, instant(2000));
          yield* expectEqual("first", yield* store.lastSignIn(userId), instant(2000));
          yield* store.recordSignIn(userId, instant(1000));
          yield* expectEqual("an earlier one", yield* store.lastSignIn(userId), instant(2000));
          yield* store.recordSignIn(userId, instant(3000));
          yield* expectEqual("a later one", yield* store.lastSignIn(userId), instant(3000));
        }),
    },
    {
      name: "concurrent recordSignIn calls keep the latest instant",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* AccountActivityStore;
          const userId = yield* newUser();
          yield* Effect.all(
            Array.makeBy(8, (index) =>
              store.recordSignIn(userId, instant(1000 * ((index * 5) % 8))),
            ),
            { concurrency: "unbounded", discard: true },
          );
          yield* expectEqual("kept", yield* store.lastSignIn(userId), instant(7000));
        }),
    },
    {
      name: "deleteByUserId forgets one user's activity, and is a no-op for an unknown user",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* AccountActivityStore;
          const gone = yield* newUser();
          const kept = yield* newUser();
          yield* store.recordSignIn(gone, instant(1000));
          yield* store.recordSignIn(kept, instant(1000));
          yield* store.deleteByUserId(gone);
          yield* store.deleteByUserId(uuid());
          yield* expectEqual("deleted", yield* store.lastSignIn(gone), null);
          yield* expectEqual("kept", yield* store.lastSignIn(kept), instant(1000));
        }),
    },
    {
      name: "listIdle finds users idle since their last sign-in or their creation, by id, page by page",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* AccountActivityStore;
          // Users are created at `instant()`.
          const neverSignedIn = yield* newUser();
          const signedInEarly = yield* newUser();
          const signedInLate = yield* newUser();
          yield* store.recordSignIn(signedInEarly, instant(1000));
          yield* store.recordSignIn(signedInLate, instant(9000));
          const mine = Array.make(neverSignedIn, signedInEarly, signedInLate);
          const pages = yield* allIdle(store, instant(5000), 2);
          const listed = Array.flatten(pages);
          const ids = listed.map((idle) => idle.userId);
          yield* expectThat(
            "every page holds at most `limit` accounts",
            pages.every((page) => page.length <= 2),
          );
          yield* expectEqual(
            "ascending ids, each once",
            ids,
            Array.dedupe(Array.sort(ids, Order.String)),
          );
          yield* expectEqual(
            "the suite's idle users",
            listed.filter((idle) => mine.includes(idle.userId)),
            Array.sort(
              [
                { userId: neverSignedIn, lastSignInAt: Option.none() },
                { userId: signedInEarly, lastSignInAt: Option.some(instant(1000)) },
              ],
              Order.mapInput(Order.String, (idle: IdleAccount) => idle.userId),
            ),
          );
          const afterMine = yield* store.listIdle({
            before: instant(5000),
            after: Array.lastNonEmpty(Array.sort(mine, Order.String)),
            limit: 10,
          });
          yield* expectEqual(
            "after the highest id",
            afterMine.filter((idle) => mine.includes(idle.userId)),
            [],
          );
          yield* expectEqual(
            "none before the users were created",
            (yield* store.listIdle({ before: instant(), limit: 1000 })).filter((idle) =>
              mine.includes(idle.userId),
            ),
            [],
          );
        }),
    },
  ]);

// ---------------------------------------------------------------------------
// Shared Signals
// ---------------------------------------------------------------------------

const makeStream = (offset = 0): SsfStream => ({
  id: uuid(),
  receiverId: uuid(),
  audience: "https://receiver.example",
  status: "enabled",
  statusReason: "resumed by the operator",
  eventsRequested: ["https://schemas.example/a", "https://schemas.example/b"],
  endpointUrl: "https://receiver.example/events",
  authorizationHeader: "v2.sealed",
  description: "Conformance stream",
  createdAt: instant(offset),
  updatedAt: instant(offset),
});

/** Store `stream`, whose receiver has room for it. */
const storeStream = (store: typeof SsfStreamStore.Service, stream: SsfStream) =>
  Effect.as(store.create(stream, 10), stream);

const makePendingSet = (streamId: string, offset = 0): SsfPendingSet => {
  const id = uuid();
  return {
    id,
    streamId,
    claims: { jti: id, iat: 1, events: { "https://schemas.example/a": { nested: [1, null] } } },
    attempts: 0,
    nextAttemptAt: instant(offset),
    createdAt: instant(offset),
  };
};

/**
 * The `SsfStreamStore` contract: streams round-trip and are replaced whole, a
 * verification is recorded once per interval, a claim leases each due SET of
 * an enabled stream to one worker, and deletes keep to what they name.
 *
 * @since 0.20.0
 * @category suites
 */
export const ssfStreamStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | SsfStreamStore> =>
  suite<E, R, SsfStreamStore>("SsfStreamStore", options, [
    {
      name: "a stream reads back whole, bare or full, and an unknown id is null",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const full = makeStream();
          const bare = Struct.omit(makeStream(), [
            "statusReason",
            "eventsRequested",
            "authorizationHeader",
            "description",
          ]);
          const none = { ...makeStream(), eventsRequested: [] };
          yield* expectEqual("create", yield* store.create(full, 10), full);
          yield* store.create(bare, 10);
          yield* store.create(none, 10);
          yield* expectEqual("get", yield* store.get(full.id), full);
          yield* expectEqual("get of a bare stream", yield* store.get(bare.id), bare);
          yield* expectEqual("an empty eventsRequested", yield* store.get(none.id), none);
          yield* expectEqual("get of an unknown id", yield* store.get(uuid()), null);
        }),
    },
    {
      name: "create holds the limit per receiver, a burst of concurrent creates included",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const { receiverId } = makeStream();
          const create = (max: number) => store.create({ ...makeStream(), receiverId }, max);
          const burst = yield* Effect.forEach([1, 2, 3, 4], () => create(2), {
            concurrency: "unbounded",
          });
          yield* expectEqual("two of a burst", Array.getSomes(burst).length, 2);
          const held = Array.map(yield* store.listByReceiver(receiverId), (stream) => stream.id);
          yield* expectEqual(
            "the streams kept",
            Array.sort(held, Order.String),
            Array.sort(
              Array.map(Array.getSomes(burst), (stream) => stream.id),
              Order.String,
            ),
          );
          yield* expectEqual("create at the limit", yield* create(2), null);
          const [first] = held;
          if (first !== undefined) yield* store.delete(first);
          yield* expectEqual("room after a delete", Option.isSome(yield* create(2)), true);
          yield* expectEqual(
            "another receiver's room",
            Option.isSome(yield* store.create(makeStream(), 1)),
            true,
          );
        }),
    },
    {
      name: "update replaces the stream whole and never creates one",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const stream = yield* storeStream(store, makeStream());
          const paused: SsfStream = {
            ...Struct.omit(stream, ["statusReason", "eventsRequested", "description"]),
            status: "paused",
            endpointUrl: "https://receiver.example/moved",
            updatedAt: instant(1000),
          };
          yield* expectEqual("update", yield* store.update(paused), paused);
          yield* expectEqual("get", yield* store.get(stream.id), paused);
          const unknown = makeStream();
          yield* expectEqual("update of an unknown id", yield* store.update(unknown), null);
          yield* expectEqual("the unknown id", yield* store.get(unknown.id), null);
        }),
    },
    {
      name: "listByReceiver is that receiver's, oldest first; listActive leaves out disabled",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const newer = makeStream(2000);
          const older = { ...makeStream(1000), receiverId: newer.receiverId };
          const disabled: SsfStream = { ...makeStream(), status: "disabled" };
          const paused: SsfStream = { ...makeStream(), status: "paused" };
          yield* Effect.forEach(
            [newer, older, disabled, paused],
            (stream) => storeStream(store, stream),
            { concurrency: 1 },
          );
          yield* expectEqual("listByReceiver", yield* store.listByReceiver(newer.receiverId), [
            older,
            newer,
          ]);
          const mine = HashSet.make(newer.id, older.id, disabled.id, paused.id);
          const active = Array.map(yield* store.listActive, (stream) => stream.id);
          yield* expectEqual(
            "listActive",
            Array.sort(
              Array.filter(active, (id) => HashSet.has(mine, id)),
              Order.String,
            ),
            Array.sort([newer.id, older.id, paused.id], Order.String),
          );
        }),
    },
    {
      name: "recordVerification records once per interval, and an update leaves it alone",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const stream = yield* storeStream(store, makeStream());
          const record = (at: number) =>
            store.recordVerification({
              streamId: stream.id,
              at: instant(at),
              notAfter: instant(at - 1000),
            });
          const burst = yield* Effect.forEach([0, 0, 0], record, { concurrency: "unbounded" });
          yield* expectEqual("one of a burst", burst.filter((won) => won).length, 1);
          yield* store.update({ ...stream, updatedAt: instant(500) });
          yield* expectEqual("inside the interval", yield* record(999), false);
          yield* expectEqual("at the interval", yield* record(1000), true);
          yield* expectEqual(
            "an unknown stream",
            yield* store.recordVerification({
              streamId: uuid(),
              at: instant(),
              notAfter: instant(),
            }),
            false,
          );
        }),
    },
    {
      name: "putSubject replaces the user's row, and deleteByUserId forgets only that user",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const stream = yield* storeStream(store, makeStream());
          const userId = yield* newUser();
          const otherId = yield* newUser();
          const row = {
            streamId: stream.id,
            userId,
            subject: { format: "email" as const, email: "ada@example.com" },
            included: true,
          };
          yield* store.putSubject(row);
          yield* expectEqual("getSubject", yield* store.getSubject(stream.id, userId), row);
          const removed = {
            ...row,
            subject: { format: "iss_sub" as const, iss: "https://idp.example", sub: "ada" },
            included: false,
          };
          yield* store.putSubject(removed);
          yield* store.putSubject({ ...row, userId: otherId });
          yield* expectEqual("replaced", yield* store.getSubject(stream.id, userId), removed);
          yield* expectEqual("another stream", yield* store.getSubject(uuid(), userId), null);
          yield* store.deleteByUserId(userId);
          yield* store.deleteByUserId(yield* newUser());
          yield* expectEqual("the deleted user", yield* store.getSubject(stream.id, userId), null);
          yield* expectEqual("the other user", yield* store.getSubject(stream.id, otherId), {
            ...row,
            userId: otherId,
          });
        }),
    },
    {
      name: "claimDue leases the due SETs of enabled streams, oldest first, up to the limit",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const stream = yield* storeStream(store, makeStream());
          const paused = yield* storeStream(store, { ...makeStream(), status: "paused" });
          // Older than any other case's, so a limit takes these first.
          const base = -10_000_000;
          const second = makePendingSet(stream.id, base + 2);
          const first = makePendingSet(stream.id, base + 1);
          const third = makePendingSet(stream.id, base + 3);
          const later = { ...makePendingSet(stream.id, base), nextAttemptAt: instant(base + 100) };
          const held = makePendingSet(paused.id, base);
          yield* Effect.forEach([second, first, third, later, held], store.enqueue, {
            concurrency: 1,
          });
          const leaseUntil = instant(base + 50);
          const claim = (now: number, limit: number) =>
            store.claimDue({ now: instant(base + now), leaseUntil, limit });
          yield* expectEqual("the first claim", yield* claim(10, 2), [
            { ...first, nextAttemptAt: leaseUntil },
            { ...second, nextAttemptAt: leaseUntil },
          ]);
          yield* expectEqual("the rest", yield* claim(10, 10), [
            { ...third, nextAttemptAt: leaseUntil },
          ]);
          yield* expectEqual("everything leased", yield* claim(10, 10), []);
          yield* expectEqual("an expired lease", (yield* claim(50, 1)).length, 1);
          yield* store.update({ ...paused, status: "enabled" });
          yield* expectEqual("a resumed stream's", yield* claim(10, 10), [
            { ...held, nextAttemptAt: leaseUntil },
          ]);
          yield* Effect.forEach([stream.id, paused.id], store.delete, { concurrency: 1 });
        }),
    },
    {
      name: "of concurrent claims, one takes each SET",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const stream = yield* storeStream(store, makeStream());
          const base = -20_000_000;
          yield* Effect.forEach(
            Array.range(1, 6),
            (count) => store.enqueue(makePendingSet(stream.id, base + count)),
            { concurrency: 1, discard: true },
          );
          const claims = yield* Effect.forEach(
            Array.range(1, 4),
            () =>
              store.claimDue({ now: instant(base + 10), leaseUntil: instant(base + 99), limit: 6 }),
            { concurrency: "unbounded" },
          );
          const taken = Array.map(Array.flatten(claims), (set) => set.id);
          yield* expectEqual("SETs claimed", taken.length, 6);
          yield* expectEqual("distinct SETs", Array.dedupe(taken).length, 6);
          yield* store.delete(stream.id);
        }),
    },
    {
      name: "reschedule moves a pending SET, and never recreates a completed one",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const stream = yield* storeStream(store, makeStream());
          const base = -30_000_000;
          const set = makePendingSet(stream.id, base);
          yield* store.enqueue(set);
          const reschedule = store.reschedule({
            id: set.id,
            attempts: 3,
            nextAttemptAt: instant(base + 100),
          });
          const claim = (now: number) =>
            store.claimDue({
              now: instant(base + now),
              leaseUntil: instant(base + 1000),
              limit: 10,
            });
          yield* expectEqual("reschedule", yield* reschedule, true);
          yield* expectEqual("before it is due", yield* claim(99), []);
          yield* expectEqual("once due", yield* claim(100), [
            { ...set, attempts: 3, nextAttemptAt: instant(base + 1000) },
          ]);
          yield* store.complete(set.id);
          yield* store.complete(set.id);
          yield* expectEqual("reschedule of a completed SET", yield* reschedule, false);
          yield* expectEqual("after completing", yield* claim(5000), []);
        }),
    },
    {
      name: "delete, dropPending and purgePending take what they name and nothing else",
      run: (newUser) =>
        Effect.gen(function* () {
          const store = yield* SsfStreamStore;
          const gone = yield* storeStream(store, makeStream());
          const kept = yield* storeStream(store, makeStream());
          const userId = yield* newUser();
          const subject = { format: "opaque" as const, id: "s-1" };
          const base = -40_000_000;
          const pendingOf = (streamId: string) => makePendingSet(streamId, base);
          yield* Effect.forEach(
            [gone.id, kept.id],
            (streamId) =>
              Effect.andThen(
                store.putSubject({ streamId, userId, subject, included: true }),
                store.enqueue(pendingOf(streamId)),
              ),
            { concurrency: 1, discard: true },
          );
          const isPending = (streamId: string) =>
            Effect.map(
              store.claimDue({ now: instant(base), leaseUntil: instant(base), limit: 100 }),
              Array.some((set) => set.streamId === streamId),
            );
          yield* store.delete(gone.id);
          yield* store.delete(uuid());
          yield* expectEqual("the deleted stream", yield* store.get(gone.id), null);
          yield* expectEqual("its subject", yield* store.getSubject(gone.id, userId), null);
          yield* expectEqual("the other stream", yield* store.get(kept.id), kept);
          yield* expectEqual("the other's SET", yield* isPending(kept.id), true);
          yield* store.create(gone, 10);
          yield* expectEqual("the deleted stream's SET", yield* isPending(gone.id), false);
          yield* store.enqueue(pendingOf(gone.id));
          yield* store.dropPending(gone.id);
          yield* expectEqual("a dropped SET", yield* isPending(gone.id), false);
          yield* expectEqual("the SET not dropped", yield* isPending(kept.id), true);
          yield* expectEqual("none that old", yield* store.purgePending(instant(base)), 0);
          yield* expectEqual("one purged", yield* store.purgePending(instant(base + 1)), 1);
          yield* expectEqual("the purged SET", yield* isPending(kept.id), false);
        }),
    },
  ]);

/**
 * The `SsfReplayStore` contract: a record is kept by `(issuer, jti)`, the
 * first one stands, and a purge deletes only what has expired.
 *
 * @since 0.20.0
 * @category suites
 */
export const ssfReplayStoreConformance = <E = never, R = never>(
  options?: ConformanceOptions<E, R>,
): ConformanceSuite<E, R | SsfReplayStore> =>
  suite<E, R, SsfReplayStore>("SsfReplayStore", options, [
    {
      name: "the first record of an issuer's jti stands, and other issuers' are apart",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfReplayStore;
          const issuer = `https://${uuid()}.example`;
          const jti = uuid();
          const first = digest();
          // Far ahead, so a store that prunes by the clock keeps it.
          const expiresAt = DateTime.makeUnsafe("9999-01-01T00:00:00.000Z");
          yield* expectEqual("before", yield* store.get(issuer, jti), null);
          yield* store.record({ issuer, jti, digest: first, expiresAt });
          yield* store.record({ issuer, jti, digest: digest(), expiresAt });
          yield* expectEqual("get", yield* store.get(issuer, jti), first);
          yield* expectEqual("another issuer", yield* store.get(`${issuer}/2`, jti), null);
        }),
    },
    {
      name: "purgeExpired deletes the records expired before the instant, and counts them",
      run: () =>
        Effect.gen(function* () {
          const store = yield* SsfReplayStore;
          const issuer = `https://${uuid()}.example`;
          const base = DateTime.makeUnsafe({ year: 9000 });
          const at = (offset: number) => DateTime.add(base, { milliseconds: offset });
          yield* store.purgeExpired(at(0));
          yield* Effect.forEach(
            [0, 1],
            (offset) =>
              store.record({
                issuer,
                jti: `j${offset}`,
                digest: digest(),
                expiresAt: at(offset),
              }),
            { concurrency: 1, discard: true },
          );
          yield* expectEqual("purged", yield* store.purgeExpired(at(1)), 1);
          yield* expectEqual("the expired one", yield* store.get(issuer, "j0"), null);
          yield* expectThat("the live one stays", Option.isSome(yield* store.get(issuer, "j1")));
        }),
    },
  ]);
