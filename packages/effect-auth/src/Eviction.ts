/**
 * The sweeps every flow that changes a credential or the address of record
 * runs, so the old holder keeps nothing. Imports no flow: the flows import it.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { AccountManagementStore } from "./AccountManagementStore.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { DeviceAuthorizationStore } from "./DeviceAuthorization.ts";
import type * as Errors from "./Errors.ts";
import { OidcCodeStore, OidcConsentStore, OidcTokenStore } from "./OidcProvider.ts";
import { OneTimeTokenStore } from "./OneTimeTokenStore.ts";
import { PasswordResetStore } from "./password/PasswordResetStore.ts";
import { TrustedDeviceStore } from "./TrustedDeviceStore.ts";

/** A store's per-user delete. */
export interface PerUser {
  readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
}

/** The stores {@link revokePendingGrants} and {@link revokeStandingAccess} sweep, each `undefined` when absent. */
export interface EvictionStores {
  readonly apiKeys?: PerUser;
  /** The access and refresh tokens the core's OIDC provider issued. */
  readonly oidcTokens?: PerUser;
  /** The consents the user granted the OIDC provider's clients. */
  readonly oidcConsents?: PerUser;
  /** The OIDC provider's unexchanged authorization codes and pending consents. */
  readonly oidcCodes?: PerUser;
  /** The device-grant requests the user decided, an approved one not yet polled included. */
  readonly deviceGrants?: PerUser;
  /** The one-time tokens whose subject is the user. */
  readonly oneTimeTokens?: PerUser;
  readonly passwordResets?: PerUser;
  /** `AccountManagementStore`'s pending email-change and deletion tokens. */
  readonly accountTokens?: PerUser;
  readonly trustedDevices?: PerUser;
}

/**
 * The {@link EvictionStores} present in the context. A service resolves it at
 * layer construction; every sweep resolves it again on the call, so a store
 * merged beside or after the service is swept too. Of a store both find, the
 * one from construction is used.
 */
export const evictionStores: Effect.Effect<EvictionStores> = Effect.map(
  Effect.all(
    {
      apiKeys: Effect.serviceOption(ApiKeyStore),
      oidcTokens: Effect.serviceOption(OidcTokenStore),
      oidcConsents: Effect.serviceOption(OidcConsentStore),
      oidcCodes: Effect.serviceOption(OidcCodeStore),
      deviceGrants: Effect.serviceOption(DeviceAuthorizationStore),
      oneTimeTokens: Effect.serviceOption(OneTimeTokenStore),
      passwordResets: Effect.serviceOption(PasswordResetStore),
      accountTokens: Effect.serviceOption(AccountManagementStore),
      trustedDevices: Effect.serviceOption(TrustedDeviceStore),
    },
    { concurrency: 1 },
  ),
  (found) =>
    definedKeys({
      apiKeys: Option.getOrUndefined(found.apiKeys),
      oidcTokens: Option.getOrUndefined(found.oidcTokens),
      oidcConsents: Option.getOrUndefined(found.oidcConsents),
      oidcCodes: Option.getOrUndefined(found.oidcCodes),
      deviceGrants: Option.getOrUndefined(found.deviceGrants),
      oneTimeTokens: Option.getOrUndefined(found.oneTimeTokens),
      passwordResets: Option.getOrUndefined(found.passwordResets),
      accountTokens: Option.getOrUndefined(found.accountTokens),
      trustedDevices: Option.getOrUndefined(found.trustedDevices),
    }),
);

/** `store`'s per-user delete, or nothing when the app provides no such store. */
export const perUser = (userId: string, store?: PerUser): Effect.Effect<void, Errors.AuthError> =>
  store === undefined ? Effect.void : store.deleteByUserId(userId);

const sweep = (
  stores: EvictionStores,
  kinds: ReadonlyArray<keyof EvictionStores>,
  userId: string,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.flatMap(evictionStores, (current) => {
    const all: EvictionStores = { ...current, ...stores };
    return Effect.forEach(kinds, (kind) => perUser(userId, all[kind]), {
      concurrency: 1,
      discard: true,
    });
  });

/** Forget every device `userId` trusted, so each must pass the second factor again. */
export const revokeTrustedDevices = (
  stores: EvictionStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError> => sweep(stores, ["trustedDevices"], userId);

const builtWith = new WeakMap<WeakKey, EvictionStores>();

/**
 * Note the stores `service` resolved at construction, for
 * {@link storesBuiltWith}: a store given to its layer alone (`Layer.provide`)
 * is in no context a startup check can read.
 */
export const recordStores = <S extends object>(service: S, stores: EvictionStores): S => {
  builtWith.set(service, stores);
  return service;
};

/** What {@link recordStores} noted for `service`; `None` for another implementation. */
export const storesBuiltWith = (service: WeakKey): Option.Option<EvictionStores> =>
  Option.fromUndefinedOr(builtWith.get(service));

/**
 * Delete the grants that would let whoever holds one into `userId`'s account
 * later: unexchanged OIDC codes, the device-grant requests the user decided,
 * their one-time tokens, password-reset links and email-change and deletion
 * tokens. Every flow that changes a credential or the address of record runs
 * it, so a link or code minted before the change dies with it.
 */
export const revokePendingGrants = (
  stores: EvictionStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError> =>
  sweep(
    stores,
    ["oidcCodes", "deviceGrants", "oneTimeTokens", "passwordResets", "accountTokens"],
    userId,
  );

/**
 * Revoke the bearer access `userId` holds outside a session (their API keys,
 * the OIDC provider's access and refresh tokens and consents) and every
 * pending grant ({@link revokePendingGrants}). A ban, a SCIM deactivation, a
 * password change and a password reset run it, so nothing the user held
 * before keeps working. JWTs already issued cannot be revoked and are left to
 * expire.
 */
export const revokeStandingAccess = (
  stores: EvictionStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.andThen(
    sweep(stores, ["apiKeys", "oidcTokens", "oidcConsents"], userId),
    revokePendingGrants(stores, userId),
  );
