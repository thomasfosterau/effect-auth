/**
 * The user-keyed credential and token stores and their per-user deletes:
 * `UserPurge.ts` clears all of them, `FirstProof.ts` a subset. The stores are
 * optional; {@link userCredentialStores} resolves them once.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { AccountActivityStore } from "./AccountActivityStore.ts";
import { AccountManagementStore } from "./AccountManagementStore.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import { ClientCertificateStore } from "./ClientCertificateStore.ts";
import { definedKeys } from "./DefinedKeys.ts";
import type * as Errors from "./Errors.ts";
import { EmailVerificationStore } from "./email/EmailVerification.ts";
import { DeviceAuthorizationStore } from "./DeviceAuthorization.ts";
import { MultiFactorStore } from "./multifactor/MultiFactor.ts";
import { CredentialStore } from "./multifactor/WebAuthn.ts";
import { OAuthAccountStore } from "./oauth/OAuthAccount.ts";
import { OidcCodeStore, OidcConsentStore, OidcTokenStore } from "./OidcProvider.ts";
import { OneTimeTokenStore } from "./OneTimeTokenStore.ts";
import { PasswordResetStore } from "./password/PasswordResetStore.ts";
import { SsoSessionStore } from "./SsoSession.ts";
import { SsfStreamStore } from "./sharedsignals/StreamStore.ts";
import { TrustedDeviceStore } from "./TrustedDeviceStore.ts";
import { perUser, type PerUser } from "./Eviction.ts";

/**
 * The user-keyed credential and token stores, each `undefined` when the app
 * provides none. `multiFactor` is keyed by user id, so its `delete` is the
 * per-user delete.
 */
export interface UserCredentialStores {
  /** When the user last signed in, for the idle-account sweep. */
  readonly accountActivity?: PerUser;
  readonly oauthAccounts?: PerUser;
  readonly passkeys?: PerUser;
  /** The smartcard certificates bound to the user. */
  readonly clientCertificates?: PerUser;
  readonly apiKeys?: PerUser;
  readonly multiFactor?: Pick<typeof MultiFactorStore.Service, "delete">;
  readonly trustedDevices?: PerUser;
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
  readonly emailVerifications?: PerUser;
  /** `AccountManagementStore`'s pending email-change and deletion tokens. */
  readonly accountTokens?: PerUser;
  /** Which sessions an SSO connection signed in, under the identity provider's name for the user. */
  readonly ssoSessions?: PerUser;
  /** The user's place in the Shared Signals receivers' streams. */
  readonly ssfSubjects?: PerUser;
}

/**
 * The {@link UserCredentialStores} present in the context. A service resolves
 * it at layer construction; {@link deleteCredentials} resolves it again on the
 * call, so a store merged beside or after the service is swept too.
 */
export const userCredentialStores: Effect.Effect<UserCredentialStores> = Effect.map(
  Effect.all(
    {
      accountActivity: Effect.serviceOption(AccountActivityStore),
      oauthAccounts: Effect.serviceOption(OAuthAccountStore),
      passkeys: Effect.serviceOption(CredentialStore),
      clientCertificates: Effect.serviceOption(ClientCertificateStore),
      apiKeys: Effect.serviceOption(ApiKeyStore),
      multiFactor: Effect.serviceOption(MultiFactorStore),
      trustedDevices: Effect.serviceOption(TrustedDeviceStore),
      oidcTokens: Effect.serviceOption(OidcTokenStore),
      oidcConsents: Effect.serviceOption(OidcConsentStore),
      oidcCodes: Effect.serviceOption(OidcCodeStore),
      deviceGrants: Effect.serviceOption(DeviceAuthorizationStore),
      oneTimeTokens: Effect.serviceOption(OneTimeTokenStore),
      passwordResets: Effect.serviceOption(PasswordResetStore),
      emailVerifications: Effect.serviceOption(EmailVerificationStore),
      accountTokens: Effect.serviceOption(AccountManagementStore),
      ssoSessions: Effect.serviceOption(SsoSessionStore),
      ssfSubjects: Effect.serviceOption(SsfStreamStore),
    },
    { concurrency: 1 },
  ),
  (found) =>
    definedKeys({
      accountActivity: Option.getOrUndefined(found.accountActivity),
      oauthAccounts: Option.getOrUndefined(found.oauthAccounts),
      passkeys: Option.getOrUndefined(found.passkeys),
      clientCertificates: Option.getOrUndefined(found.clientCertificates),
      apiKeys: Option.getOrUndefined(found.apiKeys),
      multiFactor: Option.getOrUndefined(found.multiFactor),
      trustedDevices: Option.getOrUndefined(found.trustedDevices),
      oidcTokens: Option.getOrUndefined(found.oidcTokens),
      oidcConsents: Option.getOrUndefined(found.oidcConsents),
      oidcCodes: Option.getOrUndefined(found.oidcCodes),
      deviceGrants: Option.getOrUndefined(found.deviceGrants),
      oneTimeTokens: Option.getOrUndefined(found.oneTimeTokens),
      passwordResets: Option.getOrUndefined(found.passwordResets),
      emailVerifications: Option.getOrUndefined(found.emailVerifications),
      accountTokens: Option.getOrUndefined(found.accountTokens),
      ssoSessions: Option.getOrUndefined(found.ssoSessions),
      ssfSubjects: Option.getOrUndefined(found.ssfSubjects),
    }),
);

/**
 * Delete everything `userId` holds in `stores` and in the stores the calling
 * context adds to them, one store after another. Each per-user delete is
 * idempotent, so a run that fails part-way can be retried.
 */
export const deleteCredentials = (
  built: UserCredentialStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.flatMap(userCredentialStores, (current) => deleteFrom({ ...current, ...built }, userId));

const deleteFrom = (
  stores: UserCredentialStores,
  userId: string,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.all(
    [
      perUser(userId, stores.accountActivity),
      perUser(userId, stores.oauthAccounts),
      perUser(userId, stores.passkeys),
      perUser(userId, stores.clientCertificates),
      perUser(userId, stores.apiKeys),
      stores.multiFactor === undefined ? Effect.void : stores.multiFactor.delete(userId),
      perUser(userId, stores.trustedDevices),
      perUser(userId, stores.oidcTokens),
      perUser(userId, stores.oidcConsents),
      perUser(userId, stores.oidcCodes),
      perUser(userId, stores.deviceGrants),
      perUser(userId, stores.oneTimeTokens),
      perUser(userId, stores.passwordResets),
      perUser(userId, stores.emailVerifications),
      perUser(userId, stores.accountTokens),
      perUser(userId, stores.ssoSessions),
      perUser(userId, stores.ssfSubjects),
    ],
    { concurrency: 1, discard: true },
  );
