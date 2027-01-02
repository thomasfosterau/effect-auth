import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as HashSet from "effect/HashSet";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import { AccountDeletion } from "./AccountDeletion.ts";
import * as Errors from "./Errors.ts";
import type * as Types from "./Types.ts";
import { PHISHING_RESISTANT_ONLY_ATTRIBUTE, ROLE_REVALIDATE_BY_ATTRIBUTE } from "./UserStanding.ts";

/**
 * A write of a user's first-class profile fields: each field given replaces
 * the stored one, an omitted field is left alone, and `updatedAt` is always
 * written. The attribute bag is never touched.
 *
 * @since 0.13.0
 * @category models
 */
export interface UserProfileUpdate {
  readonly name?: string;
  readonly image?: string;
  readonly updatedAt: DateTime.Utc;
}

/**
 * A per-key write to a user's attribute bag: the keys `remove` names are
 * dropped, then the keys of `set` are written over what is stored; every
 * other key keeps its stored value, whatever a caller read earlier.
 *
 * @since 0.13.0
 * @category models
 */
export interface UserAttributesUpdate {
  readonly set?: Types.Attributes;
  readonly remove?: ReadonlyArray<string>;
  readonly updatedAt: DateTime.Utc;
}

/**
 * {@link UserServiceStore}'s `updateProfile` as a pure function over the
 * stored user: what a store answers after the write.
 *
 * @since 0.13.0
 * @category utils
 */
export const applyProfileUpdate = (user: Types.User, update: UserProfileUpdate): Types.User => ({
  ...user,
  ...(update.name !== undefined && { name: update.name }),
  ...(update.image !== undefined && { image: update.image }),
  updatedAt: update.updatedAt,
});

/**
 * {@link UserServiceStore}'s `updateAttributes` as a pure function over the
 * stored user: what a store answers after the write.
 *
 * @since 0.13.0
 * @category utils
 */
export const applyAttributesUpdate = (
  user: Types.User,
  update: UserAttributesUpdate,
): Types.User => {
  const remove = update.remove ?? [];
  return {
    ...user,
    attributes: {
      ...Record.filter(user.attributes, (_, key) => !remove.includes(key)),
      ...update.set,
    },
    updatedAt: update.updatedAt,
  };
};

/**
 * The user-store contract {@link UserService}, `AdminService`, `ScimService`
 * and `AccountManagementService` read, update and delete users through.
 *
 * The services write through `updateProfile` and `updateAttributes`, never
 * `update`: each writes only what it names, against the row as it is when the
 * write lands, so a profile edit that read the user before an admin's ban
 * cannot write the old attribute bag back over it.
 */
export class UserServiceStore extends Context.Service<
  UserServiceStore,
  {
    /** Get a user by ID, or `None` when no such user exists. */
    readonly get: (userId: string) => Effect.Effect<Option.Option<Types.User>, Errors.AuthError>;

    /**
     * Write the user whole, attribute bag included. For seeding and imports:
     * a service never writes a user it read back through this, since a write
     * landing between the read and this one would be undone.
     */
    readonly update: (user: Types.User) => Effect.Effect<Types.User, Errors.AuthError>;

    /**
     * Write only the profile fields {@link UserProfileUpdate} names, and
     * `updatedAt`. Answers the user as stored after the write, or `None` when
     * no such user exists. `applyProfileUpdate` is the contract as a pure
     * function.
     */
    readonly updateProfile: (
      userId: string,
      update: UserProfileUpdate,
    ) => Effect.Effect<Option.Option<Types.User>, Errors.AuthError>;

    /**
     * Write only the attribute keys {@link UserAttributesUpdate} names, and
     * `updatedAt`, merged into the bag as it is when the write lands: a key
     * another writer changed meanwhile keeps that writer's value. A store
     * that keeps the bag in one column re-reads and retries when the row
     * changed under it (a compare-and-set), never writes a bag it read
     * before. Answers the user as stored after the write, or `None` when no
     * such user exists. `applyAttributesUpdate` is the contract as a pure
     * function.
     */
    readonly updateAttributes: (
      userId: string,
      update: UserAttributesUpdate,
    ) => Effect.Effect<Option.Option<Types.User>, Errors.AuthError>;

    readonly delete: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/UserServiceStore") {}

/**
 * `UserService` configuration.
 *
 * @since 0.1.0
 * @category models
 */
/**
 * The default {@link UserServiceConfig.serverOnlyAttributes}: `role`, the rung
 * the guards read.
 *
 * @since 0.1.0
 * @category constants
 */
export const DEFAULT_SERVER_ONLY_ATTRIBUTES: ReadonlyArray<string> = ["role"];

/**
 * The ban-state attribute keys: `banned`, `banReason` and `banExpires`, which
 * `AdminService.banUser` / `unbanUser` write and `isBanned` reads, and
 * `banEventAt`, the epoch milliseconds of the Shared Signals event behind a
 * ban a transmitter asked for.
 *
 * @since 0.1.0
 * @category constants
 */
export const BAN_ATTRIBUTES: ReadonlyArray<string> = [
  "banned",
  "banReason",
  "banExpires",
  "banEventAt",
];

/**
 * The user attribute `HaveIBeenPwnedPlugin`'s `checkOnSignIn: "mark"` sets
 * when a password that just signed in appears in Pwned Passwords, and clears
 * once the password is changed or reset. Server-side state: a sign-up never
 * takes it from its input and the HTTP tier hides it from clients.
 *
 * @since 0.13.0
 * @category constants
 */
export const PASSWORD_COMPROMISED_ATTRIBUTE = "passwordCompromised";

/**
 * The user attribute holding the identity verification a user last started:
 * the vendor, its id and its status. `IdentityVerificationService` alone
 * writes it, and the HTTP tier hides it from clients.
 *
 * @since 0.22.0
 * @category constants
 */
export const IDENTITY_VERIFICATION_ATTRIBUTE = "identityVerification";

/**
 * The user attribute holding the approval that `IdentityVerification.requireVerified`
 * reads. `IdentityVerificationService` alone writes it.
 *
 * @since 0.22.0
 * @category constants
 */
export const IDENTITY_VERIFIED_ATTRIBUTE = "identityVerified";

/**
 * Attribute keys a sign-up never takes from its input, on top of
 * {@link UserServiceConfig.serverOnlyAttributes}, whatever an HTTP
 * `signUpAttributes` allow-list names: the ban state
 * ({@link BAN_ATTRIBUTES}), the SCIM provisioning keys (`scimUserName`,
 * `scimDeactivated`, `scimExternalId`, which `ScimService` alone writes), the
 * managed-user stamp (`provisionedBy`, which SSO and SCIM write when they
 * create a user), the breached-password mark
 * ({@link PASSWORD_COMPROMISED_ATTRIBUTE}), the identity-verification state
 * ({@link IDENTITY_VERIFICATION_ATTRIBUTE}, {@link IDENTITY_VERIFIED_ATTRIBUTE}), the anonymous-user marker (`isAnonymous`, which `AnonymousService` alone
 * writes) and the two marks `AdminService` writes, `phishingResistantOnly` and
 * `roleRevalidateBy`. Each is state another, privileged flow owns, so a caller who could
 * preset it at sign-up could forge it.
 *
 * @since 0.1.0
 * @category constants
 */
export const SIGN_UP_PROTECTED_ATTRIBUTES: ReadonlyArray<string> = [
  ...BAN_ATTRIBUTES,
  PASSWORD_COMPROMISED_ATTRIBUTE,
  IDENTITY_VERIFICATION_ATTRIBUTE,
  IDENTITY_VERIFIED_ATTRIBUTE,
  "scimUserName",
  "scimDeactivated",
  "scimExternalId",
  "provisionedBy",
  "isAnonymous",
  PHISHING_RESISTANT_ONLY_ATTRIBUTE,
  ROLE_REVALIDATE_BY_ATTRIBUTE,
];

/**
 * A copy of `attributes` without the keys a sign-up never takes from its
 * input: `serverOnly` (the configured
 * {@link UserServiceConfig.serverOnlyAttributes}) and
 * {@link SIGN_UP_PROTECTED_ATTRIBUTES}. `EmailPasswordService.signUp` and
 * `AuthLifecycleService.signUp` apply it to every new user.
 *
 * @since 0.1.0
 * @category utils
 */
export const withoutSignUpProtectedAttributes = (
  attributes: Types.Attributes,
  serverOnly: ReadonlyArray<string>,
): Types.Attributes =>
  Record.filter(
    attributes,
    (_, key) => !serverOnly.includes(key) && !SIGN_UP_PROTECTED_ATTRIBUTES.includes(key),
  );

/**
 * The entries of `attributes` whose key `keys` names, or `None` when
 * none is: how `POST /users` applies its `signUpAttributes` allow-list.
 *
 * @since 0.1.0
 * @category utils
 */
export const onlyAttributes = (
  attributes: Types.Attributes,
  keys: ReadonlyArray<string>,
): Option.Option<Types.Attributes> => {
  const kept = Record.filter(attributes, (_, key) => keys.includes(key));
  return Record.isEmptyRecord(kept) ? Option.none() : Option.some(kept);
};

/**
 * A copy of `attributes` without the keys `keys` names: how the HTTP tier
 * leaves its client-hidden attributes out of a user it answers with.
 *
 * @since 0.9.0
 * @category utils
 */
export const withoutAttributes = (
  attributes: Types.Attributes,
  keys: ReadonlyArray<string>,
): Types.Attributes => Record.filter(attributes, (_, key) => !keys.includes(key));

export interface UserServiceConfig {
  /**
   * Attribute keys `updateUserAttributes` refuses to write, whoever calls it
   * (default `["role"]`). These are the attributes that carry authority — the
   * rung the guards read above all — so a profile-update path built on
   * `updateUserAttributes` cannot let a user set their own role. Change them
   * through their privileged door instead (`AdminService.setRole` for `role`).
   * Pass `[]` to opt out; {@link SIGN_UP_PROTECTED_ATTRIBUTES} stay refused.
   */
  readonly serverOnlyAttributes?: ReadonlyArray<string>;
}

/** Partial update of a user's first-class profile fields. */
export interface UpdateUserInput {
  readonly name?: string;
  readonly image?: string;
}

/**
 * Reads and updates users: profile fields and the attribute bag, refusing writes to {@link UserServiceConfig.serverOnlyAttributes} and {@link SIGN_UP_PROTECTED_ATTRIBUTES}.
 *
 * Requires `UserServiceStore`; `deleteUser` also needs `AccountDeletion` (`accountDeletionLayer`) where the layer is built, and fails without it.
 */
export class UserService extends Context.Service<
  UserService,
  {
    readonly getUser: (
      userId: string,
    ) => Effect.Effect<Types.User, Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Merge `attributes` into the user's attribute bag. Fails with
     * `InvalidInputError` — writing nothing — when any key is one of
     * {@link UserServiceConfig.serverOnlyAttributes} or of
     * {@link SIGN_UP_PROTECTED_ATTRIBUTES} (the ban, SCIM and anonymous-user
     * keys, which their own services write and no config opts out of).
     */
    readonly updateUserAttributes: (
      userId: string,
      attributes: Types.Attributes,
    ) => Effect.Effect<
      Types.User,
      Errors.AuthError | Errors.UserNotFoundError | Errors.InvalidInputError
    >;

    readonly updateUser: (
      userId: string,
      updates: UpdateUserInput,
    ) => Effect.Effect<Types.User, Errors.AuthError | Errors.UserNotFoundError>;

    /**
     * Delete the user and everything the account holds, through the
     * `AccountDeletion` service in the context (`accountDeletionLayer`): the
     * user's credentials and tokens, the unspent magic links and one-time
     * codes sent to its addresses, its sessions, its organization
     * memberships, its identifiers, and the user row last. A user who is the last active owner of an organization that has
     * other members fails with `LastOrganizationOwnerError` and nothing is
     * deleted.
     *
     * Without an `AccountDeletion` where this layer is built it fails with
     * `AuthError` and deletes nothing: it never deletes the user row alone,
     * which would leave every credential naming a user who no longer exists.
     */
    readonly deleteUser: (
      userId: string,
    ) => Effect.Effect<void, Errors.AuthError | Errors.LastOrganizationOwnerError>;

    /**
     * The attributes {@link UserServiceConfig.serverOnlyAttributes} declares
     * server-only: the authorization-bearing ones. The session cookie cache
     * never snapshots a user who holds one (see `SessionCookieCache`). An
     * implementation that leaves it unset is read as
     * {@link DEFAULT_SERVER_ONLY_ATTRIBUTES}.
     */
    readonly serverOnlyAttributes?: ReadonlyArray<string>;
  }
>()("@effect-auth/UserService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config?: UserServiceConfig) => Layer.effect(UserService, make(config));
}

/**
 * Turn a user-store answer's `None` into `UserNotFoundError`: how a service
 * reads `get`, `updateProfile` and `updateAttributes`.
 *
 * @internal
 */
export const userOrNotFound =
  (userId: string) =>
  <E>(
    answer: Effect.Effect<Option.Option<Types.User>, E>,
  ): Effect.Effect<Types.User, E | Errors.UserNotFoundError> =>
    Effect.flatMap(
      answer,
      Option.match({
        onNone: () =>
          Effect.fail(new Errors.UserNotFoundError({ message: "User not found", userId })),
        onSome: Effect.succeed,
      }),
    );

/** Fetch a user from the store, failing with `UserNotFoundError` on a miss. */
const getUserOrFail = (
  store: typeof UserServiceStore.Service,
  userId: string,
): Effect.Effect<Types.User, Errors.AuthError | Errors.UserNotFoundError> =>
  userOrNotFound(userId)(store.get(userId));

export const make = (
  config?: UserServiceConfig,
): Effect.Effect<typeof UserService.Service, never, UserServiceStore> =>
  Effect.gen(function* () {
    const store = yield* UserServiceStore;
    const accountDeletion = yield* Effect.serviceOption(AccountDeletion);
    const serverOnlyAttributes = config?.serverOnlyAttributes ?? DEFAULT_SERVER_ONLY_ATTRIBUTES;
    // The ban, SCIM and anonymous-user keys are refused whatever the config
    // says, as at sign-up: `AdminService`, `ScimService` and `AnonymousService`
    // write them through the store, never through this method.
    const refusedKeys = HashSet.fromIterable([
      ...serverOnlyAttributes,
      ...SIGN_UP_PROTECTED_ATTRIBUTES,
    ]);

    return {
      serverOnlyAttributes,
      getUser: Effect.fn("UserService.getUser")((userId: string) => getUserOrFail(store, userId)),

      updateUserAttributes: Effect.fn("UserService.updateUserAttributes")(function* (
        userId: string,
        attributes: Types.Attributes,
      ) {
        const refused = Option.getOrUndefined(
          Array.findFirst(Record.keys<string, Types.Json>(attributes), (key) =>
            HashSet.has(refusedKeys, key),
          ),
        );
        if (refused !== undefined) {
          return yield* new Errors.InvalidInputError({
            message: `"${refused}" is a server-only attribute and cannot be set here`,
            field: refused,
          });
        }
        return yield* userOrNotFound(userId)(
          store.updateAttributes(userId, {
            set: attributes,
            updatedAt: yield* DateTime.now,
          }),
        );
      }),

      updateUser: Effect.fn("UserService.updateUser")(function* (
        userId: string,
        updates: UpdateUserInput,
      ) {
        return yield* userOrNotFound(userId)(
          store.updateProfile(userId, {
            ...updates,
            updatedAt: yield* DateTime.now,
          }),
        );
      }),

      deleteUser: Effect.fn("UserService.deleteUser")((userId: string) =>
        Option.match(accountDeletion, {
          onNone: () =>
            Effect.fail(
              new Errors.AuthError({
                message:
                  "UserService.deleteUser deletes an account through AccountDeletion: provide accountDeletionLayer where UserService is built",
              }),
            ),
          onSome: (deletion) => deletion.deleteUser(userId),
        }),
      ),
    };
  });
