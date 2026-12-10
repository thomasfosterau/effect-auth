/**
 * Administration: list users, change roles, ban and unban, delete, revoke
 * sessions and impersonate. A user is an admin by `attributes.role` ({@link
 * AdminConfig.adminRoles}) or by id ({@link AdminConfig.adminUserIds}). A ban
 * (`attributes.banned`, optional `banExpires`) refuses sessions in core and
 * revokes the user's credentials.
 *
 * @module admin
 */

import * as CryptoProfile from "./CryptoProfile.ts";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import { Digest, SecureRandom } from "effect/crypto";
import * as Errors from "./Errors.ts";
import * as Hooks from "./Hooks.ts";
import { constantTimeHashEqual, tokenHasher } from "./TokenHash.ts";
import { IdentifierStore, type IdentifierType, refusalAuthError } from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { SessionService } from "./SessionService.ts";
import * as Types from "./Types.ts";
import { BAN_ATTRIBUTES, UserServiceStore, userOrNotFound } from "./User.ts";
import { revokeStandingAccess } from "./Eviction.ts";
import { PHISHING_RESISTANT_ONLY_ATTRIBUTE, ROLE_REVALIDATE_BY_ATTRIBUTE } from "./UserStanding.ts";
import { MultiFactorStore } from "./multifactor/MultiFactor.ts";
import { purgeUser, userPurgeStores } from "./UserPurge.ts";
import { isBanned } from "./UserStanding.ts";
import { normalizeEmail, normalizePhoneNumber, normalizeUsername } from "./Normalize.ts";
import {
  createUserWithIdentifier,
  type CreateUserResult,
  type NewUserIdentifier,
} from "./UserStore.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { checkOptionalLifetime } from "./Lifetime.ts";

/**
 * Admin error
 */
export class AdminError extends Schema.TaggedError<AdminError, { readonly brand: unique symbol }>()(
  "AdminError",
  {
    message: Schema.String,
    /**
     * `SECOND_FACTOR_REQUIRED` when the actor is an administrator by role or
     * id but {@link AdminConfig.requireSecondFactor} holds and they have no
     * verified second factor: the app can answer it with an enrolment prompt.
     * `ROLE_REVALIDATION_REQUIRED` when the actor's role has passed its
     * `roleRevalidateBy` ({@link AdminConfig.privilegedRevalidationPeriod}).
     * Absent for every other refusal.
     */
    code: Schema.optionalKey(
      Schema.Literals([
        Errors.ErrorCode.SECOND_FACTOR_REQUIRED,
        Errors.ErrorCode.ROLE_REVALIDATION_REQUIRED,
      ]),
    ),
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

/**
 * Query for listing users
 */
export interface ListUsersQuery {
  /**
   * Maximum number of users to return. `AdminService.listUsers` caps it at
   * {@link AdminConfig.maxListLimit} and passes it always; a store called
   * directly without one returns every match.
   */
  readonly limit?: number;
  /** Number of users to skip (for pagination) */
  readonly offset?: number;
  /**
   * Case-insensitive substring filter on the users' email identifiers.
   * Stores implement this against their identifier records.
   */
  readonly searchEmail?: string;
}

/**
 * A page of users plus the total (pre-pagination) count
 */
export interface ListUsersResult {
  readonly users: ReadonlyArray<Types.User>;
  readonly total: number;
}

/**
 * Storage interface for admin-only user queries. The regular
 * `UserServiceStore` (get, the targeted updates, delete) is reused for everything else;
 * this store adds listing and admin-initiated creation / credential management.
 */

/**
 * Input for admin-initiated user creation.
 */
export interface AdminCreateUserInput {
  /** Primary email address — normalised (`normalizeEmail`) and recorded as an email `Identifier`. */
  readonly email: string;
  /** Whether the primary email identifier is created verified. Default false. */
  readonly emailVerified?: boolean;
  readonly name?: string;
  readonly image?: string;
  /** Plain-text password; hashed via `PasswordHasher` before storage. */
  readonly password?: string;
  /** Written to `attributes.role`. */
  readonly role?: string;
  readonly attributes?: Types.Attributes;
  /**
   * Additional identifier records created via `IdentifierStore` (email,
   * username, or phone), beyond the primary email. Each value is normalised
   * for its type before it is stored, as the flows that look it up expect:
   * an email through `normalizeEmail`, a username trimmed and lower-cased, a phone number through
   * {@link AdminConfig.normalizePhoneNumber}.
   */
  readonly identifiers?: ReadonlyArray<{
    readonly type: IdentifierType;
    readonly value: string;
    readonly verified?: boolean;
  }>;
}

/**
 * The user-store contract {@link AdminService} lists, creates, updates and deletes users through.
 */
export class AdminUserStore extends Context.Service<
  AdminUserStore,
  {
    readonly listUsers: (query: ListUsersQuery) => Effect.Effect<ListUsersResult, Errors.AuthError>;

    /**
     * Create a new user record. The store is responsible for assigning `id` and
     * timestamps. `created` in the result is `true` only when this call
     * inserted the user; a user that already existed (as a find-or-create on
     * the address returns) reports `false`, and `createUser` then fails without
     * writing to it. The store must leave that row as it was: never an upsert
     * that updates it (see {@link CreateUserResult}).
     */
    readonly createUser: (input: {
      readonly name?: string;
      readonly image?: string;
      readonly attributes?: Types.Attributes;
      /**
       * The login handle the user is created with: a store that keeps it on
       * the user row writes it there on insert, and any other store ignores it
       * (see {@link NewUserIdentifier}).
       */
      readonly identifier?: NewUserIdentifier;
    }) => Effect.Effect<CreateUserResult, Errors.AuthError>;

    /** Persist a hashed password for an existing user (admin reset; no current-password check). */
    readonly setPasswordHash: (
      userId: string,
      hash: string,
    ) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/AdminUserStore") {}

/**
 * Admin service configuration
 */
export interface AdminConfig {
  /** `attributes.role` values that grant admin status (default: ["admin"]) */
  readonly adminRoles?: ReadonlyArray<string>;
  /**
   * The role values `setRole` and `createUser` accept — typically the app's
   * `Ladder` (`Ladder.make([...])` satisfies this). Unset, any string is
   * accepted, as before. Set, a role off the ladder is refused with
   * `AdminError` and nothing is written, so a typo cannot create a principal
   * that fails every gate.
   */
  readonly roles?: { readonly isRung: (role: unknown) => boolean };
  /** User ids that are always admins, regardless of role (default: []) */
  readonly adminUserIds?: ReadonlyArray<string>;
  /** Ban reason used when none is provided (default: "No reason") */
  readonly defaultBanReason?: string;
  /**
   * The most users one `listUsers` call returns (default: 100). A larger
   * `limit` is lowered to it, and a call without one gets it.
   */
  readonly maxListLimit?: number;
  /** Default ban duration in milliseconds; undefined = permanent */
  readonly defaultBanExpiresIn?: number;
  /**
   * The longest an impersonation session lives, in milliseconds (default:
   * 1 hour). Recorded on the session as `attributes.impersonationExpiresAt`,
   * which `SessionService` enforces: the session's `expiresAt` never passes
   * it. A value that is not finite and positive fails the layer at build.
   */
  readonly impersonationSessionDuration?: number;
  /**
   * Whether an administrator may impersonate another administrator (by role
   * or by `adminUserIds`). Default `false`: an admin target is refused with
   * `AdminError`.
   */
  readonly allowImpersonatingAdmins?: boolean;
  /**
   * Normalises a phone number in `AdminCreateUserInput.identifiers`. Pass the
   * same function as `PhoneOtpConfig.normalizePhoneNumber`, so phone OTP
   * finds the stored number. Default: `Normalize.normalizePhoneNumber`, as
   * phone OTP's default, refusing a number not in E.164 form with
   * `AdminError`. A failure fails `createUser` before anything is written.
   */
  readonly normalizePhoneNumber?: (raw: string) => Effect.Effect<string, Errors.AuthError>;
  /**
   * Treat an administrator with no verified second factor as a non-admin
   * (default `false`). Every method then refuses them with an `AdminError`
   * whose `code` is `SECOND_FACTOR_REQUIRED`, and so does every platform-admin
   * HTTP gate. What counts as a factor is {@link hasSecondFactor}.
   */
  readonly requireSecondFactor?: boolean;
  /**
   * Whether `user` holds a verified second factor, for
   * {@link requireSecondFactor}. Default: a verified TOTP enrolment in the
   * `MultiFactorStore`, which the service then requires (the layer dies with
   * `AdminError` without one). Pass this to count another factor, such as a
   * passkey or the OTP second factor.
   */
  readonly hasSecondFactor?: (user: Types.User) => Effect.Effect<boolean, Errors.AuthError>;
  /**
   * How long an administrator role stays valid before another administrator
   * must revalidate it, in milliseconds (ISM-1647 asks for at most 12
   * months). When set, `setRole` stamps `roleRevalidateBy` on a user it makes
   * an administrator, `revalidateRole` moves it on, and past it `requireAdmin`
   * refuses the user with `AdminError` `code: "ROLE_REVALIDATION_REQUIRED"`.
   * Unset (the default), roles never lapse, though a `roleRevalidateBy`
   * already stamped is still enforced. A value that is not finite and positive
   * fails the layer at build.
   */
  readonly privilegedRevalidationPeriod?: number;
}

const DEFAULT_MAX_LIST_LIMIT = 100;

/**
 * Whether a user is an administrator under the given config: either their id
 * is in `adminUserIds` or their `attributes.role` is one of `adminRoles`.
 */
export const isAdmin = (user: Types.User, config: AdminConfig = {}): boolean => {
  const adminRoles = config?.adminRoles ?? ["admin"];
  const adminUserIds = config?.adminUserIds ?? [];
  if (adminUserIds.includes(user.id)) {
    return true;
  }
  const role = user.attributes["role"];
  return P.isString(role) && adminRoles.includes(role);
};

// Lives in `UserStanding.ts`, which `ApiKey.ts` reads without a cycle.
export { isBanned };

/**
 * Options for banning a user
 */
export interface BanUserOptions {
  /** Reason recorded on the user (default: `defaultBanReason`) */
  readonly reason?: string;
  /** Ban duration in milliseconds from now (default: `defaultBanExpiresIn`;
   * undefined = permanent) */
  readonly expiresIn?: number;
}

/**
 * Admin service. Every method takes the acting (already authenticated) user
 * as its first argument and fails with `AdminError` unless
 * {@link isAdmin | `isAdmin(actor, config)`} holds.
 */
export class AdminService extends Context.Service<
  AdminService,
  {
    /**
     * Whether `user` is an administrator under this service's
     * {@link AdminConfig}: {@link isAdmin | `isAdmin(user, config)`}, the rule
     * every other method gates on. The HTTP tier's platform-admin endpoints
     * outside this service (SSO providers, OAuth clients, domain attestation
     * and release) ask it too, so a custom `adminRoles` or `adminUserIds`
     * governs them alike.
     */
    readonly isAdmin: (user: Types.User) => boolean;

    /**
     * Succeed when `user` may act as an administrator: {@link isAdmin}, and,
     * under {@link AdminConfig.requireSecondFactor}, a verified second factor
     * (else `AdminError` with `code: "SECOND_FACTOR_REQUIRED"`). Every other
     * method gates on it, and so do the HTTP tier's platform-admin endpoints.
     */
    readonly requireAdmin: (user: Types.User) => Effect.Effect<void, AdminError | Errors.AuthError>;

    /**
     * List users with pagination and optional email search.
     */
    readonly listUsers: (
      actor: Types.User,
      query?: ListUsersQuery,
    ) => Effect.Effect<ListUsersResult, AdminError | Errors.AuthError>;

    /**
     * Set a user's role (written to `attributes.role`). A role change that
     * takes away the user's administrator standing revokes their sessions,
     * which ends every impersonation they started, and clears
     * `roleRevalidateBy`. One that makes a user an administrator stamps
     * `roleRevalidateBy` under {@link AdminConfig.privilegedRevalidationPeriod}.
     */
    readonly setRole: (
      actor: Types.User,
      userId: string,
      role: string,
    ) => Effect.Effect<Types.User, AdminError | Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Revalidate another administrator's role: move its `roleRevalidateBy` to
     * now plus {@link AdminConfig.privilegedRevalidationPeriod}. Fails with
     * `AdminError` when no period is configured, when the actor names
     * themselves (a role is revalidated by someone else) or when the user is
     * not an administrator by role.
     */
    readonly revalidateRole: (
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<Types.User, AdminError | Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Turn on or off the user's `phishingResistantOnly` mark (ISM-2011). While
     * it is on, the user signs in and steps up only with a passkey:
     * `SessionService.createSession` and `ReauthenticationService` refuse any
     * other proof with `PhishingResistantRequiredError`. Turning it on
     * revokes the user's sessions, which other methods may have issued.
     */
    readonly setPhishingResistantOnly: (
      actor: Types.User,
      userId: string,
      enabled: boolean,
    ) => Effect.Effect<Types.User, AdminError | Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Ban a user: sets `attributes.banned`/`banReason`/`banExpires` and revokes
     * all of the user's sessions. Admins cannot ban themselves or other admins.
     */
    readonly banUser: (
      actor: Types.User,
      userId: string,
      options?: BanUserOptions,
    ) => Effect.Effect<Types.User, AdminError | Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Lift a user's ban (clears the ban attributes).
     */
    readonly unbanUser: (
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<Types.User, AdminError | Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Delete a user and everything the account holds: every credential
     * and token in the user-keyed stores present where this layer is built
     * (OAuth links, passkeys, API keys, the multi-factor enrolment, trusted
     * devices, OIDC provider tokens and consents, password-reset,
     * email-verification and account-management tokens), then the sessions,
     * then the organization memberships, then the identifiers (so the user's
     * addresses and handles are free again), and the user row last. The last
     * active owner of an organization that has other members is refused with
     * `LastOrganizationOwnerError`, with nothing deleted. A failure part-way leaves the user row,
     * and calling it again finishes the removal. Admins cannot remove
     * themselves.
     */
    readonly removeUser: (
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<void, AdminError | Errors.AuthError | Errors.LastOrganizationOwnerError>;

    /**
     * Revoke all sessions of a user.
     */
    readonly revokeUserSessions: (
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<void, AdminError | Errors.AuthError>;

    /**
     * Create a session for the target user marked with
     * `attributes.impersonatedBy = actor.id`,
     * `attributes.impersonationExpiresAt = now + impersonationSessionDuration`
     * and `attributes.impersonatorSessionId = actorSession.id`, then fire
     * `afterImpersonationStart`. The session expires at that deadline at the
     * latest, and ends sooner with the actor's own session: when they sign
     * out, are banned, are demoted through `setRole` or are removed.
     *
     * `actorSession` is the session the actor is signed in with. Fails with
     * `AdminError` when it is not the actor's, when it is itself an
     * impersonation (no nesting), or when the target is an administrator and
     * `allowImpersonatingAdmins` is off. While impersonating, the session
     * may not change the account's credentials or identity (see
     * `Impersonation.assertNotImpersonating`).
     *
     * Answers the issued session and its raw token, as
     * `SessionService.createSession` does.
     */
    readonly impersonateUser: (
      actor: Types.User,
      userId: string,
      actorSession: Types.Session,
    ) => Effect.Effect<
      Types.IssuedSession,
      AdminError | Errors.AuthError | Errors.UserNotFoundError | Hooks.HookError
    >;

    /**
     * End an impersonation: revoke `session`, presented as `token` (the raw
     * token `impersonateUser` issued), running the sign-out hooks, then fire
     * `afterImpersonationStop`. Fails with `AdminError` when the session is
     * not an impersonation or `token` does not name it. Needs no admin actor:
     * the impersonation session itself is signed in as the target user.
     */
    readonly stopImpersonating: (
      session: Types.Session,
      token: string,
    ) => Effect.Effect<void, AdminError | Errors.AuthError | Hooks.HookError>;

    /**
     * Create a new user with a primary email identifier, optionally with
     * additional identifier records (email, username, or phone), a hashed
     * initial password, and a role.
     */
    readonly createUser: (
      actor: Types.User,
      input: AdminCreateUserInput,
    ) => Effect.Effect<Types.User, AdminError | Errors.AuthError | Errors.HashingError>;

    /**
     * Set (reset) a user's password without requiring their current password.
     * Optionally revokes all of the user's existing sessions after the reset.
     */
    readonly setUserPassword: (
      actor: Types.User,
      userId: string,
      newPassword: string,
      options?: { readonly revokeOtherSessions?: boolean },
    ) => Effect.Effect<
      void,
      AdminError | Errors.AuthError | Errors.HashingError | Errors.UserNotFoundError
    >;

    /**
     * List a user's non-expired sessions (the same view used by
     * `SessionService.listSessions`). Useful for an admin "see where this user
     * is signed in" view before deciding whether to call `revokeUserSessions`.
     */
    readonly listUserSessions: (
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Types.Session>, AdminError | Errors.AuthError>;
  }
>()("@effect-auth/AdminService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: AdminConfig = {}) =>
    Layer.effect(AdminService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Create an admin service
 */
/**
 * The second-factor check {@link AdminConfig.requireSecondFactor} asks for, or
 * `None` when it is off. Without `hasSecondFactor` it reads a verified TOTP
 * enrolment from the `MultiFactorStore`, and dies without one: a requirement
 * nothing can satisfy would lock every administrator out.
 */
const secondFactorCheck = (config: AdminConfig) =>
  Effect.gen(function* () {
    if (config.requireSecondFactor !== true) return Option.none();
    if (config.hasSecondFactor !== undefined) return Option.some(config.hasSecondFactor);
    const store = yield* Effect.serviceOption(MultiFactorStore);
    if (Option.isNone(store)) {
      return yield* Effect.die(
        new AdminError({
          message:
            "AdminConfig.requireSecondFactor needs a MultiFactorStore or AdminConfig.hasSecondFactor",
        }),
      );
    }
    const multiFactor = store.value;
    return Option.some((user: Types.User) =>
      Effect.map(
        multiFactor.get(user.id),
        Option.exists((record) => record.verified),
      ),
    );
  });

export const make = (
  config: AdminConfig = {},
): Effect.Effect<
  typeof AdminService.Service,
  never,
  | AdminUserStore
  | UserServiceStore
  | SessionService
  | IdentifierStore
  | PasswordHasher
  | SecureRandom.SecureRandom
  | Digest.Digest
  | Hooks.Hooks
> =>
  Effect.gen(function* () {
    const hashToken = yield* tokenHasher;
    const defaultBanReason = config.defaultBanReason ?? "No reason";
    yield* checkOptionalLifetime("AdminConfig.defaultBanExpiresIn", config.defaultBanExpiresIn);
    const impersonationSessionDuration = config.impersonationSessionDuration ?? 60 * 60 * 1000; // 1 hour
    if (!(Number.isFinite(impersonationSessionDuration) && impersonationSessionDuration > 0)) {
      return yield* Effect.die(
        new AdminError({
          message: `impersonationSessionDuration must be a finite, positive number of milliseconds (got ${String(impersonationSessionDuration)})`,
        }),
      );
    }

    const revalidationPeriod = config.privilegedRevalidationPeriod;
    if (
      revalidationPeriod !== undefined &&
      !(Number.isFinite(revalidationPeriod) && revalidationPeriod > 0)
    ) {
      return yield* Effect.die(
        new AdminError({
          message: `privilegedRevalidationPeriod must be a finite, positive number of milliseconds (got ${String(revalidationPeriod)})`,
        }),
      );
    }

    const hasSecondFactor = yield* secondFactorCheck(config);

    /** Fail with AdminError unless the actor may act as an administrator. */
    const requireAdmin = Effect.fn("AdminService.requireAdmin")(function* (actor: Types.User) {
      if (!isAdmin(actor, config)) {
        return yield* new AdminError({ message: "Forbidden: administrator privileges required" });
      }
      const revalidateBy = actor.attributes[ROLE_REVALIDATE_BY_ATTRIBUTE];
      if (P.isNumber(revalidateBy) && revalidateBy <= (yield* Clock.currentTimeMillis)) {
        return yield* new AdminError({
          message: "Your administrator role is due for revalidation by another administrator",
          code: Errors.ErrorCode.ROLE_REVALIDATION_REQUIRED,
        });
      }
      const enrolled = Option.isNone(hasSecondFactor) || (yield* hasSecondFactor.value(actor));
      return enrolled
        ? undefined
        : yield* new AdminError({
            message: "Enrol a second factor to use administrator privileges",
            code: Errors.ErrorCode.SECOND_FACTOR_REQUIRED,
          });
    });

    const requireRole = (role: string): Effect.Effect<void, AdminError> =>
      config?.roles === undefined || config.roles.isRung(role)
        ? Effect.void
        : Effect.fail(
            new AdminError({ message: `"${role}" is not a role this deployment defines` }),
          );

    /** Normalise an identifier value as the flows that look it up do. */
    const normalizeIdentifier = (
      type: IdentifierType,
      value: string,
    ): Effect.Effect<string, AdminError | Errors.AuthError> =>
      Match.value(type).pipe(
        Match.when("email", () => Effect.succeed(normalizeEmail(value))),
        Match.when("username", () => Effect.succeed(normalizeUsername(value))),
        Match.when("phone", () =>
          config.normalizePhoneNumber !== undefined
            ? config.normalizePhoneNumber(value)
            : Option.match(normalizePhoneNumber(value), {
                onSome: Effect.succeed,
                onNone: () =>
                  Effect.fail(
                    new AdminError({
                      message: "A phone identifier must be in E.164 form, such as +15550100",
                    }),
                  ),
              }),
        ),
        Match.exhaustive,
      );

    const adminStore = yield* AdminUserStore;
    const userStore = yield* UserServiceStore;
    const sessionManager = yield* SessionService;
    const identifierStore = yield* IdentifierStore;
    const hasher = yield* PasswordHasher;
    yield* CryptoProfile.requirePasswordHasher(hasher);
    const crypto = yield* SecureRandom.SecureRandom;
    const hooks = yield* Hooks.Hooks;
    const purgeServices = definedKeys({
      ...(yield* userPurgeStores),
      identifiers: Option.some(identifierStore),
      revokeSessions: sessionManager.invalidateUserSessions,
      deleteUser: userStore.delete,
    });

    const randomId = (): Effect.Effect<string> => crypto.uuidV4();

    return {
      isAdmin: (user) => isAdmin(user, config),

      requireAdmin,

      listUsers: Effect.fn("AdminService.listUsers")(function* (
        actor: Types.User,
        query: ListUsersQuery = {},
      ) {
        yield* requireAdmin(actor);
        const maxListLimit = config.maxListLimit ?? DEFAULT_MAX_LIST_LIMIT;
        return yield* adminStore.listUsers({
          ...query,
          limit: Math.max(0, Math.min(query.limit ?? maxListLimit, maxListLimit)),
        });
      }),

      setRole: Effect.fn("AdminService.setRole")(function* (
        actor: Types.User,
        userId: string,
        role: string,
      ) {
        yield* requireAdmin(actor);
        yield* requireRole(role);

        const foundUser = yield* userStore.get(userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const wasAdmin = isAdmin(foundUser.value, config);
        const willBeAdmin = isAdmin(
          { ...foundUser.value, attributes: { ...foundUser.value.attributes, role } },
          config,
        );
        const now = yield* Clock.currentTimeMillis;
        const updated = yield* userOrNotFound(userId)(
          userStore.updateAttributes(userId, {
            set: {
              role,
              // A new administrator's grant lapses unless revalidated.
              ...(willBeAdmin &&
                !wasAdmin &&
                revalidationPeriod !== undefined && {
                  [ROLE_REVALIDATE_BY_ATTRIBUTE]: now + revalidationPeriod,
                }),
            },
            ...(!willBeAdmin && { remove: [ROLE_REVALIDATE_BY_ATTRIBUTE] }),
            updatedAt: yield* DateTime.nowAsDate,
          }),
        );
        // A demoted administrator is signed out, which ends every
        // impersonation they started.
        if (wasAdmin && !isAdmin(updated, config)) {
          yield* sessionManager.invalidateUserSessions(userId);
        }
        return updated;
      }),

      revalidateRole: Effect.fn("AdminService.revalidateRole")(function* (
        actor: Types.User,
        userId: string,
      ) {
        yield* requireAdmin(actor);
        if (revalidationPeriod === undefined) {
          return yield* new AdminError({
            message: "AdminConfig.privilegedRevalidationPeriod is not set",
          });
        }
        if (userId === actor.id) {
          return yield* new AdminError({
            message: "Another administrator must revalidate your role",
          });
        }
        const foundUser = yield* userStore.get(userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const role = foundUser.value.attributes["role"];
        if (!(P.isString(role) && (config.adminRoles ?? ["admin"]).includes(role))) {
          return yield* new AdminError({ message: "Only an administrator role is revalidated" });
        }
        return yield* userOrNotFound(userId)(
          userStore.updateAttributes(userId, {
            set: {
              [ROLE_REVALIDATE_BY_ATTRIBUTE]: (yield* Clock.currentTimeMillis) + revalidationPeriod,
            },
            updatedAt: yield* DateTime.nowAsDate,
          }),
        );
      }),

      setPhishingResistantOnly: Effect.fn("AdminService.setPhishingResistantOnly")(function* (
        actor: Types.User,
        userId: string,
        enabled: boolean,
      ) {
        yield* requireAdmin(actor);
        const updated = yield* userOrNotFound(userId)(
          userStore.updateAttributes(userId, {
            ...(enabled
              ? { set: { [PHISHING_RESISTANT_ONLY_ATTRIBUTE]: true } }
              : { remove: [PHISHING_RESISTANT_ONLY_ATTRIBUTE] }),
            updatedAt: yield* DateTime.nowAsDate,
          }),
        );
        // A session another method issued would outlive the mark.
        if (enabled) yield* sessionManager.invalidateUserSessions(userId);
        return updated;
      }),

      banUser: Effect.fn("AdminService.banUser")(function* (
        actor: Types.User,
        userId: string,
        options: BanUserOptions = {},
      ) {
        yield* requireAdmin(actor);

        if (userId === actor.id) {
          return yield* new AdminError({ message: "You cannot ban yourself" });
        }

        const foundUser = yield* userStore.get(userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const user = foundUser.value;

        if (isAdmin(user, config)) {
          return yield* new AdminError({ message: "Administrators cannot be banned" });
        }

        const expiresIn = options.expiresIn ?? config.defaultBanExpiresIn;

        // Rebuild ban attributes from scratch so a stale `banExpires` from a
        // previous (temporary) ban cannot leak into a new permanent ban.
        const banned = yield* userOrNotFound(userId)(
          userStore.updateAttributes(userId, {
            remove: BAN_ATTRIBUTES,
            set: {
              banned: true,
              banReason: options.reason ?? defaultBanReason,
              ...definedKeys({
                banExpires:
                  expiresIn !== undefined
                    ? (yield* Clock.currentTimeMillis) + expiresIn
                    : undefined,
              }),
            },
            updatedAt: yield* DateTime.nowAsDate,
          }),
        );

        yield* sessionManager.invalidateUserSessions(userId);
        yield* revokeStandingAccess(purgeServices, userId);

        return banned;
      }),

      unbanUser: Effect.fn("AdminService.unbanUser")(function* (actor: Types.User, userId: string) {
        yield* requireAdmin(actor);

        return yield* userOrNotFound(userId)(
          userStore.updateAttributes(userId, {
            remove: BAN_ATTRIBUTES,
            set: { banned: false },
            updatedAt: yield* DateTime.nowAsDate,
          }),
        );
      }),

      removeUser: Effect.fn("AdminService.removeUser")(function* (
        actor: Types.User,
        userId: string,
      ) {
        yield* requireAdmin(actor);

        if (userId === actor.id) {
          return yield* new AdminError({ message: "You cannot remove yourself" });
        }

        return yield* purgeUser(purgeServices, userId);
      }),

      revokeUserSessions: Effect.fn("AdminService.revokeUserSessions")(function* (
        actor: Types.User,
        userId: string,
      ) {
        yield* requireAdmin(actor);
        yield* sessionManager.invalidateUserSessions(userId);
      }),

      impersonateUser: Effect.fn("AdminService.impersonateUser")(function* (
        actor: Types.User,
        userId: string,
        actorSession: Types.Session,
      ) {
        yield* requireAdmin(actor);

        if (actorSession.userId !== actor.id) {
          return yield* new AdminError({ message: "The session is not the actor's" });
        }
        // Nesting would let an impersonated admin impersonate again, and the
        // new session would name them, not the real actor.
        if (Types.isImpersonationSession(actorSession)) {
          return yield* new AdminError({ message: "You cannot impersonate while impersonating" });
        }

        const foundTarget = yield* userStore.get(userId);
        if (Option.isNone(foundTarget)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const target = foundTarget.value;

        if (isAdmin(target, config) && config.allowImpersonatingAdmins !== true) {
          return yield* new AdminError({ message: "Administrators cannot be impersonated" });
        }

        const issued = yield* sessionManager.createSession(target.id, {
          [Types.IMPERSONATED_BY_ATTRIBUTE]: actor.id,
          [Types.IMPERSONATION_EXPIRES_AT_ATTRIBUTE]:
            (yield* Clock.currentTimeMillis) + impersonationSessionDuration,
          // The impersonation ends with the actor's own session.
          [Types.IMPERSONATOR_SESSION_ATTRIBUTE]: actorSession.id,
        });
        yield* hooks.afterImpersonationStart({
          impersonatorId: actor.id,
          userId: issued.session.userId,
          sessionId: issued.session.id,
          expiresAt: issued.session.expiresAt,
        });
        return issued;
      }),

      stopImpersonating: Effect.fn("AdminService.stopImpersonating")(function* (
        session: Types.Session,
        token: string,
      ) {
        const impersonatorId = session.attributes["impersonatedBy"];
        if (!P.isString(impersonatorId)) {
          return yield* new AdminError({ message: "This session is not an impersonation" });
        }
        if (!constantTimeHashEqual(yield* hashToken(token), session.id)) {
          return yield* new AdminError({ message: "The token does not name this session" });
        }
        yield* sessionManager.invalidateSession(token);
        return yield* hooks
          .afterImpersonationStop({
            impersonatorId,
            userId: session.userId,
            sessionId: session.id,
            expiresAt: session.expiresAt,
          })
          .pipe(Effect.asVoid);
      }),

      createUser: Effect.fn("AdminService.createUser")(function* (
        actor: Types.User,
        input: AdminCreateUserInput,
      ) {
        yield* requireAdmin(actor);

        const attributes: Types.Attributes =
          input.role !== undefined
            ? { ...input.attributes, role: input.role }
            : { ...input.attributes };
        // Whichever door the role came in by — `input.role` or a raw
        // `attributes.role` — it is checked against the configured roles.
        const role = attributes["role"];
        if (role !== undefined) {
          if (!P.isString(role)) {
            return yield* new AdminError({ message: "role must be a string" });
          }
          yield* requireRole(role);
        }

        // Normalise the extra identifiers before anything is written, so a
        // failing phone normaliser leaves no user behind, and each value
        // matches the normalised lookups the other flows make.
        const extraIdentifiers = yield* Effect.forEach(
          input.identifiers ?? [],
          (ident) =>
            normalizeIdentifier(ident.type, ident.value).pipe(
              Effect.map((value) => ({ ...ident, value })),
            ),
          { concurrency: 1 },
        );

        // Create the user with its primary email identifier.
        const emailVerified = input.emailVerified ?? false;
        const { user } = yield* createUserWithIdentifier(
          identifierStore,
          {
            type: "email",
            value: normalizeEmail(input.email),
            verified: emailVerified,
            ...definedKeys({ verifiedAt: emailVerified ? yield* DateTime.nowAsDate : undefined }),
          },
          (identifier) =>
            adminStore.createUser({
              attributes,
              ...(input.name !== undefined && { name: input.name }),
              ...(input.image !== undefined && { image: input.image }),
              identifier,
            }),
        ).pipe(
          Effect.catchTag("IdentifierTakenError", () =>
            Effect.fail(new AdminError({ message: "This email is already in use" })),
          ),
        );

        const now = yield* DateTime.nowAsDate;
        yield* Effect.forEach(
          extraIdentifiers,
          (ident) =>
            Effect.flatMap(randomId(), (id) =>
              identifierStore
                .create({
                  id,
                  userId: user.id,
                  type: ident.type,
                  value: ident.value,
                  verified: ident.verified ?? false,
                  verifiedAt: ident.verified ? now : undefined,
                  createdAt: now,
                })
                .pipe(
                  Effect.catchTag("IdentifierRefusedError", (error) =>
                    Effect.fail(refusalAuthError(error)),
                  ),
                ),
            ),
          { concurrency: 1, discard: true },
        );

        if (input.password !== undefined) {
          const hashed = yield* hasher.hash(input.password);
          yield* adminStore.setPasswordHash(user.id, hashed.hash);
        }

        return user;
      }),

      setUserPassword: Effect.fn("AdminService.setUserPassword")(function* (
        actor: Types.User,
        userId: string,
        newPassword: string,
        options: { readonly revokeOtherSessions?: boolean } = {},
      ) {
        yield* requireAdmin(actor);

        if (Option.isNone(yield* userStore.get(userId))) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }

        const hashed = yield* hasher.hash(newPassword);

        yield* adminStore.setPasswordHash(userId, hashed.hash);

        if (options.revokeOtherSessions) {
          yield* sessionManager.invalidateUserSessions(userId);
        }
        return yield* Effect.void;
      }),

      listUserSessions: Effect.fn("AdminService.listUserSessions")(function* (
        actor: Types.User,
        userId: string,
      ) {
        yield* requireAdmin(actor);
        return yield* sessionManager.listSessions(userId);
      }),
    };
  });

/**
 * A no-op, kept so existing hook stacks still compose: `SessionService`
 * refuses a banned user's sessions itself.
 *
 * @deprecated Drop it from your hook stack; the ban is enforced without it.
 */
export const BannedUserPlugin: Layer.Layer<Hooks.Hooks, never, Hooks.Hooks> = Hooks.makePlugin({});
