/**
 * `@thomasfosterau/effect-auth/testing`: server-side test helpers for
 * applications built on effect-auth. Not reachable from the package root, and
 * free of the HTTP tier.
 *
 * @since 0.1.0
 */
export {
  type AuthenticatedServices,
  type RunAsOptions,
  type ViewerFixture,
  type ViewerOptions,
  layerAs,
  runAs,
  runAsViewer,
  sessionFor,
  viewerLayerAs,
} from "./RunAs.ts";
export { inlineDeliveryScheduler } from "./Delivery.ts";
export { TestingInProductionError, testRootSecret, testRootSecretLayer } from "./RootSecret.ts";
export {
  type FixtureUserOptions,
  type FixtureUsers,
  type FixtureUsersOptions,
  fixtureEpoch,
  fixtureUser,
  fixtureUserIds,
  fixtureUsers,
} from "./Users.ts";
export {
  type Access,
  type GuardedOptions,
  GuardExpectationError,
  type GuardMismatch,
  type RefusalOptions,
  type RungOptions,
  expectAllowsOwner,
  expectGuarded,
  expectRefusesAnonymous,
  expectRefusesBelow,
} from "./GuardExpectations.ts";
export {
  ConformanceError,
  type ConformanceCase,
  type ConformanceOptions,
  type ConformanceSuite,
  type UserStoreConformanceOptions,
  accountManagementStoreConformance,
  apiKeyStoreConformance,
  challengeStoreConformance,
  credentialStoreConformance,
  deviceAuthorizationStoreConformance,
  emailOtpStoreConformance,
  emailVerificationStoreConformance,
  googleOneTapNonceStoreConformance,
  identifierStoreConformance,
  magicLinkStoreConformance,
  multiFactorStoreConformance,
  oauthAccountStoreConformance,
  oidcCodeStoreConformance,
  oidcConsentStoreConformance,
  oidcTokenStoreConformance,
  oneTimeTokenStoreConformance,
  organizationDomainStoreConformance,
  organizationStoreConformance,
  otpSecondFactorStoreConformance,
  passwordResetStoreConformance,
  pendingMultiFactorStoreConformance,
  phoneOtpStoreConformance,
  sessionStoreConformance,
  trustedDeviceStoreConformance,
  userServiceStoreConformance,
  userStoreConformance,
} from "./StoreConformance.ts";
export {
  type MemoryStores,
  type MemoryUserTable,
  layer as memoryStores,
  memoryAccountManagementStore,
  memoryApiKeyStore,
  memoryCredentialStore,
  memoryDeviceAuthorizationStore,
  memoryEmailPasswordStore,
  memoryJwtKeyStore,
  memoryMultiFactorStore,
  memoryOAuthAccountStore,
  memoryOAuthUserStore,
  memoryOidcClientStore,
  memoryOidcCodeStore,
  memoryOidcConsentStore,
  memoryOidcTokenStore,
  memoryOtpFailures,
  memoryOtpSecondFactorStore,
  memoryPhoneOtpStore,
  memoryRateLimitStore,
  memorySessionStore,
  memoryTrustedDeviceStore,
  memoryUserServiceStore,
  memoryUserStore,
  memoryUserUpdates,
  memoryUserTable,
} from "./MemoryStores.ts";
export {
  type ApiKeyServiceLayerOptions,
  type SessionServiceLayerOptions,
  apiKeyServiceLayer,
  defaultSessionConfig,
  sessionServiceLayer,
} from "./ServiceLayers.ts";
