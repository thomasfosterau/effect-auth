/**
 * Enterprise SSO: an OIDC and SAML 2.0 relying party with per-organization
 * connections and domain routing. Both protocols share one provisioning tail:
 * refuse an unmanaged address, find or create by verified email, add
 * memberships (just-in-time ones fail open), then mint a session. The SAML
 * services are optional.
 *
 * @module sso
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import { Aead, Digest, Kdf, Mac, SecureRandom } from "effect/crypto";
import type { HttpClient } from "effect/http";
import { idpUrlPolicy } from "./IdpUrlPolicy.ts";
import { assessPinnedCertificates, type SamlCertificateWarning } from "./IdpCertificate.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import { AuthError, ErrorCode } from "./Errors.ts";
import { constantTimeHashEqual } from "./TokenHash.ts";
import { IdentifierStore, findIdentifierOwner } from "./Identifier.ts";
import {
  EmailPasswordStore,
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "./email/EmailPassword.ts";
import { firstProofServices, proveAddress } from "./FirstProof.ts";
import { createUserWithIdentifier, UserStore } from "./UserStore.ts";
import type { HookError } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as RootSecret from "./RootSecret.ts";
import type { SecretSealer } from "./Cipher.ts";
import { tokenDigests, tokenHasher } from "./TokenHash.ts";
import { SessionService } from "./SessionService.ts";
import {
  OrganizationDomainStore,
  OrganizationService,
  OrganizationStore,
  isActiveMember,
  type Member,
} from "./Organization.ts";
import {
  emailDomain,
  isOnDomains,
  provisionedBy,
  provisionedByAttributes,
  verifiedDomains,
} from "./ManagedUser.ts";
import {
  defaultClockSkewMs,
  SamlReplayStore,
  samlReplayKey,
  SamlVerifier,
  type SamlAssertion,
  type SamlLogoutMessage,
  type SamlSignatureAlgorithm,
  type SamlSpSigning,
} from "./Saml.ts";
import { OAuthAccountStore } from "./oauth/OAuthAccount.ts";
import {
  discoverOAuthEndpoints,
  OAuthStateStore,
  OAuthUserStore,
  type OAuthProviderConfig,
} from "./oauth/OAuth.ts";
import * as OAuth from "./oauth/OAuth.ts";
import type * as Types from "./Types.ts";
import { isEmailAddress, normalizeDomain, normalizeEmail } from "./Normalize.ts";
import { lifetime } from "./Lifetime.ts";
import { SsoError } from "./SsoError.ts";
import {
  idTokenSessionId,
  ssoLogout,
  type SamlLogoutResult,
  type SsoSessionIdentity,
} from "./SsoLogout.ts";

export { SsoError } from "./SsoError.ts";
export type { SamlLogoutResult } from "./SsoLogout.ts";

/**
 * The identity provider could not be reached or answered with a failure
 * (discovery, the code exchange, the profile fetch): an upstream fault, not
 * the caller's. The HTTP tier logs it and answers a generic `500`.
 */
export class SsoUpstreamError extends Schema.TaggedError<
  SsoUpstreamError,
  { readonly brand: unique symbol }
>()("SsoUpstreamError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {
  get code(): typeof ErrorCode.SSO_UPSTREAM_FAILED {
    return ErrorCode.SSO_UPSTREAM_FAILED;
  }
}

export {
  CERTIFICATE_EXPIRY_WARNING_MS,
  MIN_RSA_MODULUS_BITS,
  type SamlCertificateWarning,
} from "./IdpCertificate.ts";

/**
 * What an operator should know about a SAML connection's pinned certificates
 * at `now` (epoch milliseconds): each one expired, expiring within
 * {@link CERTIFICATE_EXPIRY_WARNING_MS}, or whose `keyUsage` leaves out
 * `digitalSignature`. Registration and rotation refuse the rest (a key under
 * RSA 2048, a CA certificate, an entry that does not parse) and log these.
 * Verification ignores them: a pinned key is trusted as pinned.
 */
export const samlCertificateWarnings = (
  provider: SamlSsoProvider,
  now: number,
): ReadonlyArray<SamlCertificateWarning> =>
  assessPinnedCertificates(provider.idpCertificates, now).warnings;

export {
  type OidcSsoProvider,
  type SamlSsoProvider,
  type SsoProvider,
  SsoProviderStore,
} from "./SsoProviderStore.ts";
import {
  type OidcSsoProvider,
  type SamlSsoProvider,
  type SsoProvider,
  SsoProviderStore,
} from "./SsoProviderStore.ts";

/** Input to {@link SsoService.updateProvider}: what to replace. */
export interface UpdateProviderInput {
  /** A new OIDC client secret. */
  readonly clientSecret?: string;
  /** A SAML connection's whole new set of pinned certificates; never empty. */
  readonly idpCertificates?: ReadonlyArray<string>;
  /** A SAML connection's IdP logout endpoint, given with {@link spSloUrl}. */
  readonly sloUrl?: string;
  /** This SP's logout endpoint for a SAML connection, given with {@link sloUrl}. */
  readonly spSloUrl?: string;
}

/** Input to {@link SsoService.registerProvider} (OIDC connections). */
export interface RegisterProviderInput {
  /** Present for symmetry with {@link RegisterSamlProviderInput}; OIDC is the default. */
  readonly protocol?: "oidc";
  readonly issuer: string;
  readonly domain: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly redirectUri: string;
  /** Discover `authorization`/`token`/`userinfo`/`jwks` endpoints from the issuer. */
  readonly discover?: boolean;
  readonly authorizationEndpoint?: string;
  readonly tokenEndpoint?: string;
  readonly userInfoEndpoint?: string;
  readonly jwksEndpoint?: string;
  readonly scopes?: readonly string[];
  readonly usePKCE?: boolean;
  /** See {@link OidcSsoProvider.requireEmailVerified}. Default `true`. */
  readonly requireEmailVerified?: boolean;
  readonly organizationId?: string;
}

/** Input to {@link SsoService.registerSamlProvider}. */
export interface RegisterSamlProviderInput {
  readonly protocol: "saml";
  readonly domain: string;
  /** The IdP's entity id (its `Issuer`). */
  readonly entityId: string;
  /** The IdP's HTTP-Redirect binding SSO endpoint. */
  readonly ssoUrl: string;
  /** Pinned IdP signing certificates, PEM-encoded. Must not be empty. */
  readonly idpCertificates: ReadonlyArray<string>;
  /** This SP's entity id. */
  readonly spEntityId: string;
  /** This SP's assertion consumer service URL. */
  readonly acsUrl: string;
  /**
   * The IdP's HTTP-Redirect binding single logout endpoint. Turns single
   * logout on, with {@link spSloUrl}; needs {@link SsoConfig.samlSigning}.
   */
  readonly sloUrl?: string;
  /** This SP's single logout endpoint (over HTTP, `/sso/saml/slo/<connection id>`). */
  readonly spSloUrl?: string;
  readonly signatureAlgorithms?: ReadonlyArray<SamlSignatureAlgorithm>;
  readonly wantAssertionsSigned?: boolean;
  readonly wantAuthnResponseSigned?: boolean;
  readonly forceAuthn?: boolean;
  readonly organizationId?: string;
}

/** Result of a completed SSO sign-in. */
export type SsoSignInResult = {
  readonly user: Types.User;
  readonly isNewUser: boolean;
  readonly provider: SsoProvider;
} & SessionOrChallenge;

/** Where to start an SSO sign-in from. */
export interface SsoSignInSelector {
  readonly email?: string;
  readonly providerId?: string;
  readonly domain?: string;
}

/**
 * Enterprise single sign-on as a relying party: registers per-organization OIDC and SAML connections, routes an email to its connection by domain, and completes the callback.
 *
 * Requires `SsoProviderStore`. The callback methods resolve the rest from
 * their context, as their types list, `EmailPasswordStore` among them.
 *
 * Promoting an address held unverified to verified first clears the
 * account's password and revokes its sessions, through `EmailPasswordStore`:
 * the account was created by a sign-up that proved nothing about the
 * address, so its password may be someone else's.
 */
export class SsoService extends Context.Service<
  SsoService,
  {
    /**
     * Register (or discover + register) an SSO connection. The registrar
     * (`registrarUserId`) is recorded on the connection; gate this behind an
     * admin check at the HTTP layer.
     */
    readonly registerProvider: (
      registrarUserId: string,
      input: RegisterProviderInput,
    ) => Effect.Effect<OidcSsoProvider, SsoError | AuthError>;

    /**
     * Register a SAML 2.0 connection. Kept separate from
     * {@link registerProvider} so each protocol keeps a precise input *and*
     * result type instead of forcing every caller to narrow a union.
     *
     * The registrar (`registrarUserId`) is recorded on the connection; gate
     * this behind an admin check at the HTTP layer.
     */
    readonly registerSamlProvider: (
      registrarUserId: string,
      input: RegisterSamlProviderInput,
    ) => Effect.Effect<SamlSsoProvider, SsoError | AuthError>;

    /**
     * Rotate a connection's credentials: an OIDC `clientSecret`, or a SAML
     * connection's pinned `idpCertificates` (add the new certificate, wait out
     * the overlap, then drop the old one), or set its logout endpoints. A
     * field for the other protocol is
     * refused. Gate this behind an admin check, as registration is.
     */
    readonly updateProvider: (
      providerId: string,
      input: UpdateProviderInput,
    ) => Effect.Effect<SsoProvider, SsoError | AuthError>;

    /**
     * Remove a connection, so it signs nobody in again. Users it created keep
     * their accounts and their `provisionedBy` stamp. Gate this behind an
     * admin check, as registration is.
     */
    readonly deleteProvider: (providerId: string) => Effect.Effect<void, SsoError | AuthError>;

    /**
     * Resolve the connection an email address routes to, by domain. Returns
     * `None` when no connection matches.
     */
    readonly resolveProviderForEmail: (
      email: string,
    ) => Effect.Effect<Option.Option<SsoProvider>, AuthError>;

    /**
     * Begin an SSO sign-in: resolve the connection (by `providerId`, `domain`,
     * or the domain of `email`) and return the URL to redirect the user to.
     *
     * For an OIDC connection that is the IdP's authorization URL and `state` is
     * the OAuth CSRF state. For a SAML connection it is the IdP's SSO endpoint
     * carrying a deflated `SAMLRequest`, and `state` is the `RelayState` the
     * IdP will echo back to the ACS endpoint — the same round-trip token in
     * both protocols, so callers need not branch.
     */
    readonly signIn: (
      selector: SsoSignInSelector,
    ) => Effect.Effect<{ readonly url: string; readonly state: string }, SsoError | AuthError>;

    /**
     * Complete the OIDC SSO callback: exchange the code, verify the profile,
     * find-or-create the user by verified email, optionally add them to the
     * connection's organization, and issue a session.
     *
     * `state` is single-use: it is spent with
     * {@link OAuthStateStore}'s atomic `consume` before the code is
     * exchanged, so a replayed callback (sequential or concurrent, after a
     * success or after a failure) fails with {@link SsoError}.
     *
     * Pass the connection whose redirect URI the callback arrived on, and the
     * callback's `iss` parameter when there is one ({@link SsoCallbackBinding}):
     * a state started at another connection, or an `iss` that is not the
     * connection's issuer, is refused before the code is exchanged.
     */
    readonly handleCallback: (
      state: string,
      code: string,
      binding?: SsoCallbackBinding,
    ) => Effect.Effect<SsoSignInResult, SsoError | SsoUpstreamError | AuthError | HookError>;

    /**
     * Complete the SAML assertion consumer service (ACS) POST: verify the
     * response against the connection's pinned certificates, spend the
     * `AuthnRequest` and the assertion id one time each, then run the same
     * provisioning tail as {@link handleCallback}.
     *
     * `samlResponse` is the `SAMLResponse` form field exactly as posted
     * (base64); `relayState` is the `RelayState` field when the IdP echoed one.
     * The `RelayState` is single-use with the request it was minted with: it
     * lives only on that `AuthnRequest` record, which {@link SamlReplayStore}'s
     * atomic `consume` spends, so a replayed response fails with
     * {@link SsoError}.
     *
     * `options.browserState` binds the response to the browser that started
     * the sign-in. When `options` is given, a response that answers a request
     * is accepted only if `browserState` equals that request's `RelayState`,
     * which the HTTP tier keeps in a pre-login cookie it sets when the
     * sign-in starts. An attacker who completes the IdP leg as themselves then
     * cannot have a victim's browser finish it (login CSRF). An IdP-initiated
     * response answers no request and is not checked; see
     * {@link SsoConfig.allowIdpInitiated}.
     */
    readonly handleSamlCallback: (
      providerId: string,
      samlResponse: string,
      relayState?: string,
      options?: SamlCallbackOptions,
    ) => Effect.Effect<SsoSignInResult, SsoError | AuthError | HookError>;

    /**
     * Render the SP `EntityDescriptor` XML for a SAML connection, ready to hand
     * to the IdP's administrator (or serve from a metadata endpoint).
     */
    readonly samlMetadata: (providerId: string) => Effect.Effect<string, SsoError | AuthError>;

    /**
     * Answer a SAML IdP's `LogoutRequest`: verify it (an unsigned one is
     * refused), spend its id, and end the sessions it names here, each
     * `SessionIndex` it lists or every session of the user from this
     * connection. A sign-in still waiting for its second factor ends too.
     * Send the browser to `redirectTo`. A request that names no live session
     * succeeds, ending nothing.
     *
     * Needs an `SsoSessionStore`, {@link SsoConfig.samlSigning} and the
     * connection's `sloUrl` and `spSloUrl`; fails with `SSO_NOT_SUPPORTED`
     * without them.
     *
     * @since 0.20.0
     */
    readonly samlLogoutRequest: (
      providerId: string,
      message: SamlLogoutMessage,
    ) => Effect.Effect<SamlLogoutResult, SsoError | AuthError>;

    /**
     * Sign `session` out here and, when a SAML connection with a `sloUrl`
     * signed it in, answer the URL that asks the IdP to end its session too.
     * `None` when there is nowhere to send the browser. Check that the caller
     * holds `session` first.
     *
     * @since 0.20.0
     */
    readonly samlLogout: (
      session: Pick<Types.Session, "id" | "userId">,
    ) => Effect.Effect<Option.Option<string>, AuthError>;

    /**
     * Receive an OpenID Connect Back-Channel Logout 1.0 Logout Token: verify
     * it against the connection's JWKS, spend its `jti`, and end the session
     * its `sid` names, or every session of its `sub` from this connection when
     * it carries no `sid`. Answers the ended sessions' stored ids.
     *
     * Needs an `SsoSessionStore`, an `OidcJwtReplayStore` and the connection's
     * `jwksEndpoint`; fails with `SSO_NOT_SUPPORTED` without them.
     *
     * @since 0.20.0
     */
    readonly oidcBackchannelLogout: (
      providerId: string,
      logoutToken: string,
    ) => Effect.Effect<ReadonlyArray<string>, SsoError | AuthError>;
  }
>()("@effect-auth/SsoService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: SsoConfig = {}) =>
    Layer.effect(SsoService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/** Configuration for {@link make}. */
export interface SsoConfig {
  /** Default scopes when a connection doesn't specify any. */
  readonly defaultScopes?: readonly string[];
  /**
   * Role granted when auto-adding a user to a connection's organization.
   * Unset, the organization's own `defaultRole` decides (itself defaulting to
   * `"member"`), so a tenant that changed its default gets what it asked for.
   */
  readonly defaultRole?: string;
  /**
   * How long a minted SAML `AuthnRequest` id stays spendable. Default `"10
   * minutes"` — long enough for a password prompt and an MFA challenge, short
   * enough that abandoned requests do not accumulate.
   */
  readonly samlRequestTtl?: Duration.Input;
  /**
   * Clock drift tolerated between the IdP and this SP when checking assertion
   * validity windows. Default {@link defaultClockSkewMs} (3 minutes); `0`
   * tolerates none.
   */
  readonly samlClockSkew?: Duration.Input;
  /**
   * Fallback replay window for an assertion that carries no `NotOnOrAfter`.
   * Default `"10 minutes"`. When the assertion does declare an expiry, the id
   * is remembered until that expiry plus `samlClockSkew`, as long as the
   * verifier would still accept it.
   */
  readonly samlAssertionReplayTtl?: Duration.Input;
  /**
   * This SP's signing key, shared by its SAML connections. With one, every
   * `AuthnRequest` is signed and the metadata says so; single logout needs it.
   *
   * @since 0.20.0
   */
  readonly samlSigning?: SamlSpSigning;
  /**
   * How long the `SsoSessionStore` keeps which IdP session a local one belongs
   * to. Default `"30 days"`. Past it the IdP can no longer end the session, so
   * give it at least the longest a session lives, sliding refreshes included.
   *
   * @since 0.20.0
   */
  readonly ssoSessionLifetime?: Duration.Input;
  /**
   * Accept assertions with no `InResponseTo` (IdP-initiated sign-on). Off by
   * default. An unsolicited response answers no request this SP made, so the
   * browser that posts it never started a sign-in here and carries no
   * pre-login cookie to check: nothing ties the assertion to that browser,
   * and an attacker can sign a victim in as the attacker (login CSRF).
   * `InResponseTo` alone does not prevent that either; the protection for an
   * SP-initiated flow is the browser binding (`handleSamlCallback`'s
   * `browserState`, the pre-login cookie over HTTP). Turn this on only for an
   * IdP whose users start from its portal and accept that risk.
   */
  readonly allowIdpInitiated?: boolean;
  /**
   * Let OIDC connections name an IdP on a private network. Off by default:
   * the discovery, token, userinfo and JWKS URLs must be `https` and must not
   * name a private, loopback, link-local or internal host, checked when a
   * connection is registered and again before every request. Hosts are
   * checked as written, not resolved, so a public name pointing at a
   * private address is the egress network's to stop. On, any `http` or
   * `https` URL without credentials is accepted.
   */
  readonly allowPrivateIdpUrls?: boolean;
}

/** Options for {@link SsoService}'s `handleSamlCallback`. */
export interface SamlCallbackOptions {
  /**
   * The `RelayState` the browser posting the response holds from the start of
   * its sign-in (the HTTP tier's pre-login cookie), or `None` when it
   * holds none. A response that answers a request is refused unless this
   * equals that request's `RelayState`.
   */
  readonly browserState: Option.Option<string>;
}

/** Whether the browser's state names exactly the request's, compared in constant time. */
const browserHolds = (
  digest: (token: string) => Effect.Effect<string>,
  browserState: Option.Option<string>,
  requestState?: string,
): Effect.Effect<boolean> =>
  Option.isNone(browserState) || requestState === undefined
    ? Effect.succeed(false)
    : Effect.zipWith(digest(browserState.value), digest(requestState), constantTimeHashEqual);

/** `provider` with its OIDC client secret passed through `f`; a SAML connection as it is. */
const mapClientSecret = (
  provider: SsoProvider,
  f: (secret: string, row: string) => Effect.Effect<string, AuthError>,
): Effect.Effect<SsoProvider, AuthError> =>
  provider.protocol === "oidc"
    ? Effect.map(f(provider.clientSecret, provider.id), (clientSecret) => ({
        ...provider,
        clientSecret,
      }))
    : Effect.succeed(provider);

/**
 * `store` with every OIDC client secret sealed on the way in and opened on
 * the way out, the connection id as associated data.
 */
const sealedProviderStore = (
  store: typeof SsoProviderStore.Service,
  sealer: SecretSealer,
): Effect.Effect<typeof SsoProviderStore.Service> => {
  const open = (provider: SsoProvider) => mapClientSecret(provider, sealer.open);
  const openFound = (found: Option.Option<SsoProvider>) =>
    Option.match(found, {
      onNone: () => Effect.succeed(Option.none<SsoProvider>()),
      onSome: (provider) => Effect.asSome(open(provider)),
    });
  return Effect.succeed({
    create: (provider) =>
      Effect.flatMap(mapClientSecret(provider, sealer.seal), store.create).pipe(
        Effect.flatMap(open),
      ),
    getById: (id) => Effect.flatMap(store.getById(id), openFound),
    getByDomain: (domain) => Effect.flatMap(store.getByDomain(domain), openFound),
    list: Effect.flatMap(store.list, (providers) =>
      Effect.forEach(providers, open, { concurrency: 1 }),
    ),
    update: (provider) =>
      Effect.flatMap(mapClientSecret(provider, sealer.seal), store.update).pipe(
        Effect.flatMap(openFound),
      ),
    delete: store.delete,
  });
};

/** The `sso:`-prefixed provider name stored in OAuth state, encoding the id. */
const stateProviderName = (id: string): string => `sso:${id}`;
const idFromStateProvider = (name: string): Option.Option<string> =>
  name.startsWith("sso:") ? Option.some(name.slice(4)) : Option.none();

/**
 * Refuse `user` when the connection already links them to a subject: a new
 * subject asserting their address means the IdP gave the address to
 * someone else.
 */
const refuseRelinked = (
  links: typeof OAuthAccountStore.Service,
  provider: SsoProvider,
  user: Types.User,
) =>
  Effect.flatMap(links.getByUserId(user.id), (held) =>
    held.some((link) => link.provider === stateProviderName(provider.id))
      ? Effect.fail(
          new SsoError({
            code: ErrorCode.SSO_ACCOUNT_CONFLICT,
            message: "This account is linked to another identity at this SSO connection",
          }),
        )
      : Effect.void,
  );

/**
 * What the application knows about an OIDC callback request itself, checked
 * against the connection its `state` was started at before the code is
 * exchanged. Without either, a hostile IdP on one connection can steer a
 * browser that is signing in to another connection's IdP, and have that IdP's
 * code sent to its own token endpoint (an IdP mix-up).
 *
 * @since 0.20.0
 */
export interface SsoCallbackBinding {
  /**
   * The connection whose `redirectUri` the callback arrived on. It protects
   * only when each connection has a redirect URI of its own.
   */
  readonly providerId?: string;
  /** The callback's `iss` parameter (RFC 9207), when the IdP sent one. */
  readonly iss?: string;
}

/** Refuse a callback that did not come from the connection its state was started at. */
const requireCallbackBinding = (
  provider: OidcSsoProvider,
  { iss, providerId }: SsoCallbackBinding = {},
): Effect.Effect<void, SsoError> =>
  (providerId === undefined || providerId === provider.id) &&
  (iss === undefined || iss === provider.issuer)
    ? Effect.void
    : Effect.fail(
        new SsoError({
          code: ErrorCode.SSO_STATE_INVALID,
          message: "The callback did not come from the SSO connection the sign-in was started at",
        }),
      );

/** Build the OAuth provider config for an SSO connection. */
const toOAuthConfig = (provider: OidcSsoProvider): OAuthProviderConfig => ({
  clientId: provider.clientId,
  clientSecret: Redacted.make(provider.clientSecret),
  redirectUri: provider.redirectUri,
  authorizationEndpoint: provider.authorizationEndpoint,
  tokenEndpoint: provider.tokenEndpoint,
  scopes: provider.scopes,
  ...(provider.userInfoEndpoint !== undefined
    ? {
        userInfoEndpoint: provider.userInfoEndpoint,
        // With a key set, an id_token the IdP returns beside userinfo is
        // verified (nonce included) and must name the same subject.
        ...(provider.jwksEndpoint !== undefined && {
          verifyReturnedIdToken: true,
          jwksEndpoint: provider.jwksEndpoint,
          issuer: provider.issuer,
        }),
      }
    : {
        // No userinfo endpoint: resolve the profile from the verified id_token.
        getUserInfoFromIdToken: true,
        ...(provider.jwksEndpoint !== undefined && { jwksEndpoint: provider.jwksEndpoint }),
        issuer: provider.issuer,
      }),
});

/**
 * Refuses a pinned set that is empty or holds an entry the SAML cheat sheet
 * rules out: one that does not parse, a key under RSA 2048, a CA certificate.
 */
const checkPinnedCertificates = Effect.fn("SsoService.checkPinnedCertificates")(function* (
  idpCertificates: ReadonlyArray<string>,
) {
  if (Arr.isReadonlyArrayEmpty(idpCertificates)) {
    return yield* new SsoError({
      code: ErrorCode.SSO_CONFIGURATION_INVALID,
      message:
        "idpCertificates must not be empty: the IdP's signing certificate is the only trust anchor for a SAML connection",
    });
  }
  const { refusals } = assessPinnedCertificates(idpCertificates, yield* Clock.currentTimeMillis);
  return Arr.isReadonlyArrayNonEmpty(refusals)
    ? yield* new SsoError({
        code: ErrorCode.SSO_CONFIGURATION_INVALID,
        message: refusals.join("; "),
      })
    : undefined;
});

/** Logs what a SAML connection's pinned certificates warn of; nothing for OIDC. */
const logCertificateWarnings = Effect.fn("SsoService.logCertificateWarnings")(function* (
  provider: SsoProvider,
) {
  if (provider.protocol !== "saml") return;
  const warnings = samlCertificateWarnings(provider, yield* Clock.currentTimeMillis);
  yield* Effect.forEach(
    warnings,
    (warning) =>
      Effect.logWarning(`SAML connection certificate: ${warning.message}`).pipe(
        Effect.annotateLogs({ ssoProviderId: provider.id, code: warning.code }),
      ),
    { concurrency: 1, discard: true },
  );
});

/**
 * The address to sign the user in as. Prefer an explicit email attribute;
 * fall back to the `NameID` only when the IdP labelled it as an email
 * address (or left the format unspecified and sent something that plainly
 * is one). Both sources sit inside the signature, so either is IdP-attested.
 */
const emailFromAssertion = (assertion: SamlAssertion): Option.Option<string> => {
  if (assertion.email !== undefined && isEmailAddress(assertion.email)) {
    return Option.some(assertion.email);
  }
  const format = assertion.nameIdFormat;
  const looksLikeEmail = isEmailAddress(assertion.nameId);
  const emailFormat =
    format === undefined ||
    format.endsWith(":emailAddress") ||
    format.endsWith(":nameid-format:unspecified");
  return looksLikeEmail && emailFormat ? Option.some(assertion.nameId) : Option.none();
};

/** How a verified assertion names its user and session, for a later logout. */
const assertionIdentity = (assertion: SamlAssertion): SsoSessionIdentity => ({
  subject: assertion.nameId,
  ...(assertion.sessionIndex !== undefined && { sid: assertion.sessionIndex }),
  ...(assertion.nameIdFormat !== undefined && { nameIdFormat: assertion.nameIdFormat }),
  ...(assertion.nameQualifier !== undefined && { nameQualifier: assertion.nameQualifier }),
  ...(assertion.spNameQualifier !== undefined && { spNameQualifier: assertion.spNameQualifier }),
});

/**
 * How an OIDC sign-in names its user and session. The `sid` counts only from
 * an ID token `getProfile` has verified, which it does given a JWKS endpoint.
 */
const oidcIdentity = (
  provider: OidcSsoProvider,
  subject: string,
  idToken?: string,
): SsoSessionIdentity => {
  const sid =
    provider.jwksEndpoint === undefined || idToken === undefined
      ? Option.none()
      : idTokenSessionId(idToken);
  return { subject, ...(Option.isSome(sid) && { sid: sid.value }) };
};

/**
 * Refuses logout endpoints that could not work: one without the other, no
 * signing key, or a URL the browser must not be sent to.
 */
const checkLogoutEndpoints = Effect.fn("SsoService.checkLogoutEndpoints")(function* (
  input: { readonly sloUrl?: string; readonly spSloUrl?: string },
  urlPolicy: OutboundHttp.UrlPolicy,
  signing?: SamlSpSigning,
) {
  const { sloUrl, spSloUrl } = input;
  if (sloUrl === undefined && spSloUrl === undefined) return undefined;
  const problem =
    sloUrl === undefined || spSloUrl === undefined
      ? Option.some("sloUrl and spSloUrl must be given together")
      : signing === undefined
        ? Option.some("Single logout needs SsoConfig.samlSigning")
        : !URL.canParse(sloUrl) || !URL.canParse(spSloUrl)
          ? Option.some("sloUrl and spSloUrl must be absolute URLs")
          : urlPolicy(sloUrl);
  if (Option.isSome(problem)) {
    return yield* new SsoError({
      code: ErrorCode.SSO_CONFIGURATION_INVALID,
      message: problem.value,
    });
  }
  return undefined;
});

/** `provider` with the credentials and endpoints `input` replaces, refusing the other protocol's. */
const applyProviderUpdate = Effect.fn("SsoService.applyProviderUpdate")(function* (
  provider: SsoProvider,
  input: UpdateProviderInput,
  urlPolicy: OutboundHttp.UrlPolicy,
  signing?: SamlSpSigning,
) {
  if (provider.protocol === "oidc") {
    const refused = Arr.findFirst(
      ["idpCertificates", "sloUrl", "spSloUrl"] as const,
      (field) => input[field] !== undefined,
    );
    if (Option.isSome(refused)) {
      return yield* new SsoError({
        code: ErrorCode.SSO_PROTOCOL_MISMATCH,
        message: `${refused.value} applies only to a SAML connection`,
      });
    }
    return input.clientSecret === undefined
      ? provider
      : { ...provider, clientSecret: input.clientSecret };
  }
  if (input.clientSecret !== undefined) {
    return yield* new SsoError({
      code: ErrorCode.SSO_PROTOCOL_MISMATCH,
      message: "clientSecret applies only to an OIDC connection",
    });
  }
  if (input.idpCertificates !== undefined) yield* checkPinnedCertificates(input.idpCertificates);
  yield* checkLogoutEndpoints(input, urlPolicy, signing);
  return {
    ...provider,
    ...(input.idpCertificates !== undefined && { idpCertificates: input.idpCertificates }),
    ...(input.sloUrl !== undefined && { sloUrl: input.sloUrl }),
    ...(input.spSloUrl !== undefined && { spSloUrl: input.spSloUrl }),
  };
});

export const make = (
  config: SsoConfig = {},
): Effect.Effect<
  typeof SsoService.Service,
  never,
  | SsoProviderStore
  | OAuthStateStore
  | OAuthUserStore
  | IdentifierStore
  | UserStore
  | SessionService
  | EmailPasswordStore
  | SecureRandom.SecureRandom
  | Digest.Digest
  | Mac.Mac
  | Aead.Aead
  | Kdf.Kdf
  | RootSecret.RootSecret
  | HttpClient.HttpClient
> =>
  Effect.gen(function* () {
    const urlPolicy = idpUrlPolicy(config.allowPrivateIdpUrls ?? false);
    const outbound = yield* OutboundHttp.resolve(urlPolicy);
    const defaultScopes = config.defaultScopes ?? ["openid", "email", "profile"];
    const samlRequestTtl = yield* lifetime(
      "SsoConfig.samlRequestTtl",
      "10 minutes",
      config.samlRequestTtl,
    );
    const samlClockSkewMs = yield* lifetime(
      "SsoConfig.samlClockSkew",
      defaultClockSkewMs,
      config.samlClockSkew,
      { allowZero: true },
    );
    const samlAssertionReplayTtl = yield* lifetime(
      "SsoConfig.samlAssertionReplayTtl",
      "10 minutes",
      config.samlAssertionReplayTtl,
    );
    const allowIdpInitiated = config.allowIdpInitiated ?? false;
    const { samlSigning } = config;
    const logout = yield* ssoLogout({
      urlPolicy,
      outbound,
      clockSkewMs: samlClockSkewMs,
      linkLifetimeMs: yield* lifetime(
        "SsoConfig.ssoSessionLifetime",
        "30 days",
        config.ssoSessionLifetime,
      ),
      ...(samlSigning !== undefined && { signing: samlSigning }),
    });

    // The caller's store sees an OIDC client secret only sealed.
    const store = yield* sealedProviderStore(
      yield* SsoProviderStore,
      yield* RootSecret.sealerFor("sso-client-secret"),
    );
    const digestToken = yield* tokenHasher;
    const deriveVerifier = yield* RootSecret.pkceVerifier;
    const mac = yield* Mac.Mac;
    const rootSecret = yield* RootSecret.RootSecret;
    /** The caller's state store, keyed by each state's digest. */
    const hashedStates = OAuth.hashedStateStore(
      yield* OAuthStateStore,
      digestToken,
      yield* tokenDigests,
    );
    const userStore = yield* OAuthUserStore;
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const sessionManager = yield* SessionService;
    const checkSecondFactor = yield* resolveSecondFactorCheck;
    // Where links are stored, an OIDC subject names its user at each connection.
    const accounts = yield* Effect.serviceOption(OAuthAccountStore);
    const passwords = yield* EmailPasswordStore;
    const firstProof = yield* firstProofServices({
      identifiers,
      passwords,
      sessions: sessionManager,
    });
    const crypto = yield* SecureRandom.SecureRandom;
    const digest = yield* Digest.Digest;

    const randomId = (): Effect.Effect<string> => crypto.uuidV4();

    /**
     * SAML message ids are XML `NCName`s, which may not start with a digit —
     * hence the leading underscore. Dashes are dropped only for looks.
     */
    const randomMessageId = (): Effect.Effect<string, AuthError> =>
      Effect.map(randomId(), (id) => `_${id.replaceAll("-", "")}`);

    /**
     * The SAML pieces are resolved from ambient context rather than required by
     * this layer, so apps with no SAML connections never install an XML stack.
     * The cost is that "not installed" is a runtime error — but only on a code
     * path that a SAML connection had to be registered to reach.
     */
    const requireSaml = Effect.fn("SsoService.requireSaml")(function* () {
      const verifier = yield* Effect.serviceOption(SamlVerifier);
      if (Option.isNone(verifier)) {
        return yield* new SsoError({
          code: ErrorCode.SSO_NOT_SUPPORTED,
          message:
            "SAML support is not installed: provide the SamlVerifier layer from @thomasfosterau/effect-auth/saml",
        });
      }
      const replay = yield* Effect.serviceOption(SamlReplayStore);
      if (Option.isNone(replay)) {
        return yield* new SsoError({
          code: ErrorCode.SSO_NOT_SUPPORTED,
          message: "SAML support is not installed: provide a SamlReplayStore layer",
        });
      }
      return { verifier: verifier.value, replay: replay.value };
    });

    /**
     * Spend the `AuthnRequest` a verified response answers, and check that it
     * was this connection's, that the posted `RelayState` is its own and, when
     * `options` is given, that the posting browser holds that `RelayState`.
     */
    const spendAuthnRequest = (
      replay: typeof SamlReplayStore.Service,
      providerId: string,
      inResponseTo: string,
      relayState?: string,
      options?: SamlCallbackOptions,
    ) =>
      Effect.gen(function* () {
        // Keyed by kind and connection, so a response naming another
        // connection's request (or a spent assertion's id) deletes nothing.
        const foundPending = yield* replay.consume(
          samlReplayKey("authn-request", providerId, inResponseTo),
        );
        if (Option.isNone(foundPending) || foundPending.value.kind !== "authn-request") {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "SAML response answers an unknown, expired, or already-used request",
          });
        }
        const pending = foundPending.value;
        if (pending.providerId !== providerId) {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "SAML response answers a request issued for a different connection",
          });
        }
        if (pending.relayState !== undefined && pending.relayState !== relayState) {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "SAML RelayState does not match the request",
          });
        }
        if (
          options !== undefined &&
          !(yield* browserHolds(digestToken, options.browserState, pending.relayState))
        ) {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "SAML response answers a sign-in this browser did not start",
          });
        }
        return pending;
      });

    /** Resolve a connection by id, insisting it speaks SAML. */
    const requireSamlProvider = (providerId: string) =>
      Effect.gen(function* () {
        const foundProvider = yield* store.getById(providerId);
        if (Option.isNone(foundProvider)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: "SSO provider not found",
          });
        }
        const provider = foundProvider.value;
        if (provider.protocol !== "saml") {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROTOCOL_MISMATCH,
            message: `SSO provider "${providerId}" is an OIDC connection, not a SAML one`,
          });
        }
        return provider;
      });

    /**
     * Just-in-time organization membership from the addresses this user has
     * proved: the one the IdP just attested, plus any other *verified* email
     * identifier on the account. {@link OrganizationService} decides whether
     * each domain leads anywhere (verified claim, JIT enabled, not a member
     * yet); it is resolved optionally, so apps without the organization module
     * skip this entirely.
     */
    const provisionJitMemberships = Effect.fn("SsoService.provisionJitMemberships")(function* (
      userId: string,
      signInEmail: string,
    ) {
      const organizations = yield* Effect.serviceOption(OrganizationService);
      if (Option.isNone(organizations)) return;

      const owned = yield* identifiers.listByUser(userId);
      // The sign-in address is IdP-attested; the rest must carry their own
      // proof, or a self-asserted alias would be a free ticket into a tenant.
      const proven = Arr.dedupe([
        signInEmail,
        ...Arr.map(
          Arr.filter(owned, (identifier) => identifier.type === "email" && identifier.verified),
          (identifier) => identifier.value,
        ),
      ]);

      yield* Effect.forEach(
        proven,
        (address) => organizations.value.provisionJitMembership(userId, address),
        { concurrency: 1, discard: true },
      );
    });

    /** Add a user the connection just created to the connection's organization, if it has one. */
    const joinConnectionOrganization = Effect.fn("SsoService.joinConnectionOrganization")(
      function* (provider: SsoProvider, userId: string) {
        if (provider.organizationId === undefined) return;
        const orgStore = yield* Effect.serviceOption(OrganizationStore);
        if (Option.isNone(orgStore)) return;
        const existing = yield* orgStore.value.getMember(provider.organizationId, userId);
        if (Option.isSome(existing)) return;
        const organization =
          config.defaultRole !== undefined
            ? Option.none()
            : yield* orgStore.value.getOrganizationById(provider.organizationId);
        const member: Member = {
          id: yield* randomId(),
          organizationId: provider.organizationId,
          userId,
          role:
            config.defaultRole ??
            Option.getOrElse(
              Option.flatMap(organization, (o) => Option.fromUndefinedOr(o.defaultRole)),
              () => "member",
            ),
          status: "active",
          createdAt: yield* DateTime.now,
        };
        yield* orgStore.value.createMember(member);
      },
    );

    /** Whether `userId` is an active member of `organizationId`; `false` without an `OrganizationStore`. */
    const holdsActiveMembership = Effect.fn("SsoService.holdsActiveMembership")(function* (
      organizationId: string,
      userId: string,
    ) {
      const orgStore = yield* Effect.serviceOption(OrganizationStore);
      if (Option.isNone(orgStore)) return false;
      const member = yield* orgStore.value.getMember(organizationId, userId);
      return Option.exists(member, isActiveMember);
    });

    /**
     * Whether the connection may sign in as `email`: the address is on the
     * tenant's domains (the organization's verified claims, else the
     * connection's own `domain`), or its holder was created by the tenant.
     */
    const managesAddress = Effect.fn("SsoService.managesAddress")(function* (
      provider: SsoProvider,
      email: string,
      owner: Option.Option<Types.User>,
    ) {
      const stamp = Option.flatMap(owner, provisionedBy);
      if (provider.organizationId === undefined) {
        if (Option.exists(stamp, (by) => by.kind === "sso" && by.connectionId === provider.id)) {
          return true;
        }
        return isOnDomains(email, [provider.domain]);
      }
      const organizationId = provider.organizationId;
      // The stamp names who created the account; it carries authority only
      // while the account still holds an active membership there, so a user
      // who left (or an organization that was deleted) is the tenant's no more.
      if (
        Option.isSome(owner) &&
        Option.exists(stamp, (by) => by.organizationId === organizationId) &&
        (yield* holdsActiveMembership(organizationId, owner.value.id))
      ) {
        return true;
      }
      const domainStore = yield* Effect.serviceOption(OrganizationDomainStore);
      const domains = yield* verifiedDomains(domainStore, provider.organizationId);
      return isOnDomains(email, domains);
    });

    /**
     * The tail both protocols share: find-or-create the user by an
     * IdP-verified email, promote the identifier to verified, provision org
     * membership on first login, then mint the session.
     *
     * Callers must have established that `profile.email` is verified *by the
     * IdP* — an OIDC `email_verified` claim, or an attribute inside a
     * signature-covered SAML assertion. Everything downstream treats it as
     * proof of control over the address.
     */
    /**
     * Record that `subject` at `provider` is `user`. The link keeps no
     * provider token. A concurrent first sign-in that linked the subject to
     * the same user is a success; to anyone else, a refusal.
     */
    const linkSubject = (
      links: typeof OAuthAccountStore.Service,
      provider: SsoProvider,
      subject: string,
      user: Types.User,
      email: string,
    ) =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;
        const linkProvider = stateProviderName(provider.id);
        yield* links
          .create({
            id: yield* randomId(),
            userId: user.id,
            provider: linkProvider,
            providerId: subject,
            email,
            accessToken: "",
            createdAt: now,
            updatedAt: now,
          })
          .pipe(
            Effect.catchTag("AuthError", (error) =>
              Effect.flatMap(links.get(linkProvider, subject), (raced) =>
                Option.exists(raced, (link) => link.userId === user.id)
                  ? Effect.void
                  : Effect.fail(error),
              ),
            ),
          );
      });

    /**
     * The user `subject` is linked to at `provider`, refused like any other
     * sign-in when the connection no longer manages them. `None` when the
     * subject is not linked or links are not stored.
     */
    const subjectUser = (
      provider: SsoProvider,
      subjectLinks: Option.Option<{
        readonly store: typeof OAuthAccountStore.Service;
        readonly subject: string;
      }>,
      email: string,
    ) =>
      Effect.gen(function* () {
        if (Option.isNone(subjectLinks)) return Option.none<Types.User>();
        const { store: links, subject } = subjectLinks.value;
        const linked = yield* links.get(stateProviderName(provider.id), subject);
        if (Option.isNone(linked)) return Option.none<Types.User>();
        const found = yield* users.get(linked.value.userId);
        if (Option.isNone(found)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_ACCOUNT_UNAVAILABLE,
            message: "Account is unavailable",
          });
        }
        if (!(yield* managesAddress(provider, email, found))) {
          return yield* new SsoError({
            code: ErrorCode.SSO_EMAIL_NOT_MANAGED,
            message: "This SSO connection does not manage that email address",
          });
        }
        return found;
      });

    /** Just-in-time memberships, then the session or second-factor challenge. */
    const finishSignIn = (
      provider: SsoProvider,
      user: Types.User,
      email: string,
      isNewUser: boolean,
      identity: SsoSessionIdentity,
    ) =>
      Effect.gen(function* () {
        // Just-in-time membership from a verified email domain. Opt-in per
        // organization, and deliberately fail-open: a domain lookup that
        // errors must not turn a successful authentication into a failed
        // sign-in, so the whole step is logged and swallowed.
        yield* provisionJitMemberships(user.id, email).pipe(
          Effect.catchCause((cause) =>
            Effect.logWarning("SSO JIT provisioning failed; continuing sign-in", cause),
          ),
        );
        const issued = yield* sessionOrChallenge(sessionManager, checkSecondFactor, user, "sso");
        yield* logout.remember(provider, user.id, identity, issued);
        return { user, ...issued, isNewUser, provider } satisfies SsoSignInResult;
      });

    const provisionAndSignIn = Effect.fn("SsoService.provisionAndSignIn")(function* (
      provider: SsoProvider,
      profile: {
        readonly email: string;
        readonly name?: string;
        readonly image?: string;
        /** The OIDC `sub`, which identifies the user at this connection. */
        readonly subject?: string;
      },
      identity: SsoSessionIdentity,
    ) {
      // One plain addr-spec only: an address with a second `@` reads as two
      // different domains to two parsers, so it is refused before anything
      // is looked up, created or proved.
      if (!isEmailAddress(profile.email)) {
        return yield* new SsoError({
          code: ErrorCode.SSO_EMAIL_INVALID,
          message: "The identity provider asserted an invalid email",
        });
      }
      const email = normalizeEmail(profile.email);
      const subjectLinks = Option.flatMap(accounts, (linkStore) =>
        Option.map(Option.fromUndefinedOr(profile.subject), (subject) => ({
          store: linkStore,
          subject,
        })),
      );

      // A subject already linked signs in its own user, whatever address the
      // IdP now asserts for it.
      const linkedUser = yield* subjectUser(provider, subjectLinks, email);
      if (Option.isSome(linkedUser)) {
        return yield* finishSignIn(provider, linkedUser.value, email, false, identity);
      }

      const owned = yield* findIdentifierOwner(
        identifiers,
        users.get,
        "email",
        email,
        () =>
          new SsoError({
            code: ErrorCode.SSO_ACCOUNT_UNAVAILABLE,
            message: "Account is unavailable",
          }),
      );
      if (
        !(yield* managesAddress(
          provider,
          email,
          Option.map(owned, (o) => o.user),
        ))
      ) {
        return yield* new SsoError({
          code: ErrorCode.SSO_EMAIL_NOT_MANAGED,
          message: "This SSO connection does not manage that email address",
        });
      }

      if (Option.isSome(subjectLinks) && Option.isSome(owned)) {
        yield* refuseRelinked(subjectLinks.value.store, provider, owned.value.user);
      }

      let user: Types.User;
      const isNewUser = Option.isNone(owned);
      if (Option.isNone(owned)) {
        // The IdP attested the address as verified.
        const created = yield* createUserWithIdentifier(
          identifiers,
          { type: "email", value: email, verified: true, verifiedAt: yield* DateTime.now },
          (claimed) =>
            userStore.createUser({
              ...(profile.name !== undefined && { name: profile.name }),
              ...(profile.image !== undefined && { image: profile.image }),
              attributes: provisionedByAttributes({
                kind: "sso",
                connectionId: provider.id,
                ...(provider.organizationId !== undefined && {
                  organizationId: provider.organizationId,
                }),
              }),
              identifier: claimed,
            }),
        ).pipe(
          Effect.catchTag("IdentifierTakenError", () =>
            Effect.fail(
              new SsoError({
                code: ErrorCode.SSO_EMAIL_IN_USE,
                message: "This email is already in use",
              }),
            ),
          ),
        );
        user = created.user;
      } else {
        user = owned.value.user;
        if (!owned.value.identifier.verified) {
          // The IdP verified the address: clear what an earlier, unproven
          // sign-up left on the account before promoting it.
          yield* proveAddress(firstProof, owned.value.identifier);
        }
      }

      if (Option.isSome(subjectLinks)) {
        yield* linkSubject(
          subjectLinks.value.store,
          provider,
          subjectLinks.value.subject,
          user,
          email,
        );
      }

      // Provision organization membership on first login when configured.
      if (isNewUser) yield* joinConnectionOrganization(provider, user.id);

      return yield* finishSignIn(provider, user, email, isNewUser, identity);
    });

    const resolveProvider = (selector: SsoSignInSelector) =>
      Effect.gen(function* () {
        if (selector.providerId !== undefined) {
          const foundP = yield* store.getById(selector.providerId);
          if (Option.isNone(foundP)) {
            return yield* new SsoError({
              code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
              message: "SSO provider not found",
            });
          }
          const p = foundP.value;
          return p;
        }
        const domain =
          selector.domain !== undefined
            ? normalizeDomain(selector.domain)
            : selector.email !== undefined
              ? emailDomain(selector.email)
              : "";
        if (domain === "") {
          return yield* new SsoError({
            code: ErrorCode.SSO_SELECTOR_REQUIRED,
            message: "An email, domain, or providerId is required",
          });
        }
        const foundP = yield* store.getByDomain(domain);
        if (Option.isNone(foundP)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: `No SSO provider for domain "${domain}"`,
          });
        }
        const p = foundP.value;
        return p;
      });

    /** The issuer's discovery document; `discoverOAuthEndpoints` refuses one naming another issuer. */
    const discover = (issuer: string) =>
      discoverOAuthEndpoints(issuer).pipe(
        OutboundHttp.provide(outbound),
        Effect.mapError(
          (e) =>
            new SsoError({ code: ErrorCode.SSO_DISCOVERY_FAILED, message: e.message, cause: e }),
        ),
      );

    return {
      registerProvider: Effect.fn("SsoService.registerProvider")(function* (
        registrarUserId: string,
        input: RegisterProviderInput,
      ) {
        const discovered = input.discover ? yield* discover(input.issuer) : undefined;

        const authorizationEndpoint =
          input.authorizationEndpoint ?? discovered?.authorizationEndpoint;
        const tokenEndpoint = input.tokenEndpoint ?? discovered?.tokenEndpoint;
        if (authorizationEndpoint === undefined || tokenEndpoint === undefined) {
          return yield* new SsoError({
            code: ErrorCode.SSO_CONFIGURATION_INVALID,
            message:
              "authorizationEndpoint and tokenEndpoint are required (set `discover: true` or pass them explicitly)",
          });
        }
        const userInfoEndpoint = input.userInfoEndpoint ?? discovered?.userInfoEndpoint;
        const jwksEndpoint = input.jwksEndpoint ?? discovered?.jwksEndpoint;
        // The endpoints this service fetches from, and the one it sends the
        // browser to; each fetch and each sign-in checks its URL again, so a
        // record written another way is held to it too.
        const refusal = Arr.findFirst(
          [authorizationEndpoint, tokenEndpoint, userInfoEndpoint, jwksEndpoint].filter(
            P.isNotUndefined,
          ),
          urlPolicy,
        );
        if (Option.isSome(refusal)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_CONFIGURATION_INVALID,
            message: refusal.value,
          });
        }

        const provider: OidcSsoProvider = {
          id: yield* randomId(),
          issuer: input.issuer,
          domain: normalizeDomain(input.domain),
          protocol: "oidc",
          clientId: input.clientId,
          clientSecret: input.clientSecret,
          redirectUri: input.redirectUri,
          authorizationEndpoint,
          tokenEndpoint,
          ...(userInfoEndpoint !== undefined && { userInfoEndpoint }),
          ...(jwksEndpoint !== undefined && { jwksEndpoint }),
          scopes: input.scopes ?? defaultScopes,
          usePKCE: input.usePKCE ?? true,
          ...(input.requireEmailVerified === false && { requireEmailVerified: false }),
          ...(input.organizationId !== undefined && { organizationId: input.organizationId }),
          userId: registrarUserId,
          createdAt: yield* DateTime.now,
        };
        // The store speaks the `SsoProvider` union; narrow the record it
        // hands back to the arm we asked it to persist.
        const created = yield* store.create(provider);
        if (created.protocol !== "oidc") {
          return yield* new AuthError({
            message: "SSO provider store returned a record for the wrong protocol",
          });
        }
        return created;
      }),

      registerSamlProvider: Effect.fn("SsoService.registerSamlProvider")(function* (
        registrarUserId: string,
        input: RegisterSamlProviderInput,
      ) {
        yield* checkPinnedCertificates(input.idpCertificates);
        const invalidUrl = Arr.findFirst(
          [
            ["ssoUrl", input.ssoUrl],
            ["acsUrl", input.acsUrl],
          ] as const,
          ([, value]) => !URL.canParse(value),
        );
        if (Option.isSome(invalidUrl)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_CONFIGURATION_INVALID,
            message: `${invalidUrl.value[0]} must be an absolute URL`,
          });
        }
        // The browser is sent to the IdP's SSO endpoint, so it is held to the
        // same policy as the endpoints this service fetches.
        const ssoUrlRefusal = urlPolicy(input.ssoUrl);
        if (Option.isSome(ssoUrlRefusal)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_CONFIGURATION_INVALID,
            message: ssoUrlRefusal.value,
          });
        }
        yield* checkLogoutEndpoints(input, urlPolicy, samlSigning);
        if (input.entityId.trim() === "" || input.spEntityId.trim() === "") {
          return yield* new SsoError({
            code: ErrorCode.SSO_CONFIGURATION_INVALID,
            message: "entityId and spEntityId are required",
          });
        }

        const provider: SamlSsoProvider = {
          id: yield* randomId(),
          domain: normalizeDomain(input.domain),
          protocol: "saml",
          entityId: input.entityId,
          ssoUrl: input.ssoUrl,
          idpCertificates: input.idpCertificates,
          spEntityId: input.spEntityId,
          acsUrl: input.acsUrl,
          ...(input.sloUrl !== undefined && { sloUrl: input.sloUrl }),
          ...(input.spSloUrl !== undefined && { spSloUrl: input.spSloUrl }),
          ...(input.signatureAlgorithms !== undefined && {
            signatureAlgorithms: input.signatureAlgorithms,
          }),
          ...(input.wantAssertionsSigned !== undefined && {
            wantAssertionsSigned: input.wantAssertionsSigned,
          }),
          ...(input.wantAuthnResponseSigned !== undefined && {
            wantAuthnResponseSigned: input.wantAuthnResponseSigned,
          }),
          ...(input.forceAuthn !== undefined && { forceAuthn: input.forceAuthn }),
          ...(input.organizationId !== undefined && { organizationId: input.organizationId }),
          userId: registrarUserId,
          createdAt: yield* DateTime.now,
        };
        const created = yield* store.create(provider);
        if (created.protocol !== "saml") {
          return yield* new AuthError({
            message: "SSO provider store returned a record for the wrong protocol",
          });
        }
        yield* logCertificateWarnings(created);
        return created;
      }),

      updateProvider: Effect.fn("SsoService.updateProvider")(function* (
        providerId: string,
        input: UpdateProviderInput,
      ) {
        const found = yield* store.getById(providerId);
        if (Option.isNone(found))
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: "SSO provider not found",
          });
        const updated = yield* applyProviderUpdate(found.value, input, urlPolicy, samlSigning);
        const written = yield* store.update(updated);
        if (Option.isNone(written)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: "SSO provider not found",
          });
        }
        yield* logCertificateWarnings(written.value);
        return written.value;
      }),

      deleteProvider: Effect.fn("SsoService.deleteProvider")(function* (providerId: string) {
        const found = yield* store.getById(providerId);
        if (Option.isNone(found))
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: "SSO provider not found",
          });
        return yield* store.delete(providerId);
      }),

      resolveProviderForEmail: Effect.fn("SsoService.resolveProviderForEmail")(function* (
        email: string,
      ) {
        return yield* store.getByDomain(emailDomain(email));
      }),

      signIn: Effect.fn("SsoService.signIn")(function* (selector: SsoSignInSelector) {
        const provider = yield* resolveProvider(selector);
        // The URL the browser is sent to, checked again here so a record
        // written around registration is held to the policy too.
        const redirectRefusal = urlPolicy(
          provider.protocol === "saml" ? provider.ssoUrl : provider.authorizationEndpoint,
        );
        if (Option.isSome(redirectRefusal)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_CONFIGURATION_INVALID,
            message: redirectRefusal.value,
          });
        }

        if (provider.protocol === "saml") {
          const { verifier, replay } = yield* requireSaml();
          const relayState = yield* randomId();
          const requestId = yield* randomMessageId();
          const request = yield* verifier
            .buildAuthnRequest({
              ssoUrl: provider.ssoUrl,
              spEntityId: provider.spEntityId,
              acsUrl: provider.acsUrl,
              requestId,
              relayState,
              ...(provider.forceAuthn !== undefined && { forceAuthn: provider.forceAuthn }),
              ...(samlSigning !== undefined && { signing: samlSigning }),
            })
            .pipe(
              Effect.mapError(
                (e) =>
                  new SsoError({
                    code: ErrorCode.SSO_CONFIGURATION_INVALID,
                    message: e.message,
                    cause: e,
                  }),
              ),
            );

          // Record the request id *before* redirecting: the response can only
          // be accepted if it answers a request we know we made, and spending
          // that record is what makes the round trip one-time-use.
          const now = yield* DateTime.now;
          const created = yield* replay.create({
            id: samlReplayKey("authn-request", provider.id, request.requestId),
            kind: "authn-request",
            providerId: provider.id,
            relayState,
            createdAt: now,
            expiresAt: DateTime.add(now, { milliseconds: samlRequestTtl }),
          });
          if (Option.isNone(created)) {
            return yield* new AuthError({ message: "Failed to record the SAML request id" });
          }
          return { url: request.url, state: relayState };
        }

        const oauth = OAuth.provider(
          stateProviderName(provider.id),
          toOAuthConfig(provider),
          provider.usePKCE,
        );
        const result = yield* oauth.generateAuthorizationUrl().pipe(
          Effect.provideService(OAuthStateStore, hashedStates),
          Effect.provideService(SecureRandom.SecureRandom, crypto),
          Effect.provideService(Digest.Digest, digest),
          Effect.provideService(Mac.Mac, mac),
          Effect.provideService(RootSecret.RootSecret, rootSecret),
          Effect.mapError(
            (e) =>
              new SsoError({
                code: ErrorCode.SSO_CONFIGURATION_INVALID,
                message: e.message,
                cause: e,
              }),
          ),
        );
        return { url: result.url, state: result.state };
      }),

      handleCallback: Effect.fn("SsoService.handleCallback")(function* (
        state: string,
        code: string,
        binding?: SsoCallbackBinding,
      ) {
        const stateStore = hashedStates;

        // Spend the state before anything else: `consume` is an atomic
        // get-and-delete, so a replayed or concurrent callback carrying the
        // same state is refused, and a failed exchange leaves nothing to retry.
        const foundStateEntry = yield* stateStore.consume(state).pipe(
          Effect.mapError(
            (cause) =>
              new AuthError({
                message: "SSO state store failed while spending a callback state",
                cause,
              }),
          ),
        );
        if (Option.isNone(foundStateEntry)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "SSO state not found, expired or already used",
          });
        }
        const stateEntry = foundStateEntry.value;
        if (DateTime.isGreaterThan(yield* DateTime.now, stateEntry.expiresAt)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "SSO state expired",
          });
        }

        const stateProviderId = idFromStateProvider(stateEntry.provider);
        if (Option.isNone(stateProviderId)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_STATE_INVALID,
            message: "State does not belong to an SSO sign-in",
          });
        }
        const providerId = stateProviderId.value;
        const foundProvider = yield* store.getById(providerId);
        if (Option.isNone(foundProvider)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: "SSO provider no longer exists",
          });
        }
        const provider = foundProvider.value;
        if (provider.protocol !== "oidc") {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROTOCOL_MISMATCH,
            message: "SSO state belongs to a SAML connection; use handleSamlCallback",
          });
        }
        yield* requireCallbackBinding(provider, binding);

        const oauth = OAuth.provider(
          stateProviderName(provider.id),
          toOAuthConfig(provider),
          provider.usePKCE,
        );
        // A state stored by an earlier release carries its verifier; a new
        // one is derived from the state.
        const codeVerifier =
          stateEntry.codeVerifier ?? (provider.usePKCE ? yield* deriveVerifier(state) : undefined);
        const tokens = yield* oauth.exchangeCode(code, codeVerifier).pipe(
          OutboundHttp.provide(outbound),
          Effect.mapError((e) => new SsoUpstreamError({ message: e.message, cause: e })),
        );
        const profile = yield* oauth
          .getProfile(tokens, {
            ...(stateEntry.nonce !== undefined && { expectedNonce: stateEntry.nonce }),
          })
          .pipe(
            OutboundHttp.provide(outbound),
            Effect.mapError((e) => new SsoUpstreamError({ message: e.message, cause: e })),
          );

        // A missing claim is not a verified address, unless the connection
        // opted out for an IdP that never sends it.
        const verified =
          profile.email_verified === true ||
          (provider.requireEmailVerified === false && profile.email_verified !== false);
        if (profile.email === undefined || !verified) {
          return yield* new SsoError({
            code: ErrorCode.SSO_EMAIL_INVALID,
            message: "SSO provider did not return a verified email address",
          });
        }

        return yield* provisionAndSignIn(
          provider,
          {
            email: profile.email,
            subject: profile.id,
            ...(profile.name !== undefined && { name: profile.name }),
            ...(profile.picture !== undefined && { image: profile.picture }),
          },
          oidcIdentity(provider, profile.id, tokens.id_token),
        );
      }),

      handleSamlCallback: Effect.fn("SsoService.handleSamlCallback")(function* (
        providerId: string,
        samlResponse: string,
        relayState?: string,
        options?: SamlCallbackOptions,
      ) {
        const provider = yield* requireSamlProvider(providerId);
        const { verifier, replay } = yield* requireSaml();

        // The verifier owns the XML/crypto checklist (signature over pinned
        // certificates, single assertion, audience, Destination/Recipient,
        // validity window, algorithm allow-list). Everything below is the
        // flow-level half that only this service can enforce.
        const assertion = yield* verifier
          .verify({
            samlResponse,
            ...(relayState !== undefined && { relayState }),
            idpCertificates: provider.idpCertificates,
            idpEntityId: provider.entityId,
            spEntityId: provider.spEntityId,
            acsUrl: provider.acsUrl,
            clockSkew: samlClockSkewMs,
            ...(provider.signatureAlgorithms !== undefined && {
              allowedSignatureAlgorithms: provider.signatureAlgorithms,
            }),
            ...(provider.wantAssertionsSigned !== undefined && {
              wantAssertionsSigned: provider.wantAssertionsSigned,
            }),
            ...(provider.wantAuthnResponseSigned !== undefined && {
              wantAuthnResponseSigned: provider.wantAuthnResponseSigned,
            }),
          })
          .pipe(
            Effect.mapError(
              (e) =>
                new SsoError({
                  code: ErrorCode.SSO_ASSERTION_INVALID,
                  message: e.message,
                  cause: e,
                }),
            ),
          );

        // Defence in depth: the verifier already pins the issuer, but this
        // service is the one that knows which connection was addressed.
        if (assertion.issuer !== provider.entityId) {
          return yield* new SsoError({
            code: ErrorCode.SSO_ASSERTION_INVALID,
            message: `SAML assertion issuer "${assertion.issuer}" does not match this connection`,
          });
        }

        // Spend the AuthnRequest. Verification runs first because the request
        // id is inside the response we have yet to trust; consuming it here —
        // after the signature holds — is what makes the round trip one-shot.
        if (assertion.inResponseTo === undefined) {
          if (!allowIdpInitiated) {
            return yield* new SsoError({
              code: ErrorCode.SSO_ASSERTION_INVALID,
              message: "SAML response has no InResponseTo (IdP-initiated sign-on is not enabled)",
            });
          }
        } else {
          yield* spendAuthnRequest(
            replay,
            provider.id,
            assertion.inResponseTo,
            relayState,
            options,
          );
        }

        // Spend the assertion id itself, so a captured response cannot be
        // replayed inside its own validity window (or at all, for an
        // IdP-initiated one, where there is no request to spend). The verifier
        // accepts an assertion until `NotOnOrAfter` plus the clock skew, so
        // the record outlives it by the skew too.
        const now = yield* DateTime.now;
        // Scoped by the verified issuer, not the connection: an IdP's
        // assertion is spent once whichever of its connections it reaches.
        const seen = yield* replay.create({
          id: samlReplayKey("assertion", assertion.issuer, assertion.id),
          kind: "assertion",
          providerId: provider.id,
          createdAt: now,
          expiresAt:
            assertion.notOnOrAfter === undefined
              ? DateTime.add(now, { milliseconds: samlAssertionReplayTtl })
              : DateTime.makeUnsafe(assertion.notOnOrAfter + samlClockSkewMs),
        });
        if (Option.isNone(seen)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_ASSERTION_REPLAYED,
            message: "SAML assertion has already been used",
          });
        }

        const assertedEmail = emailFromAssertion(assertion);
        if (Option.isNone(assertedEmail)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_EMAIL_INVALID,
            message: "SAML assertion did not carry an email address",
          });
        }
        const email = assertedEmail.value;

        return yield* provisionAndSignIn(
          provider,
          {
            email,
            ...(assertion.displayName !== undefined && { name: assertion.displayName }),
          },
          assertionIdentity(assertion),
        );
      }),

      samlMetadata: Effect.fn("SsoService.samlMetadata")(function* (providerId: string) {
        const provider = yield* requireSamlProvider(providerId);
        const { verifier } = yield* requireSaml();
        return yield* verifier
          .spMetadataXml({
            spEntityId: provider.spEntityId,
            acsUrl: provider.acsUrl,
            wantAssertionsSigned: provider.wantAssertionsSigned ?? true,
            ...(samlSigning !== undefined && { signing: samlSigning }),
            ...(provider.spSloUrl !== undefined && { sloUrl: provider.spSloUrl }),
          })
          .pipe(
            Effect.mapError(
              (e) =>
                new SsoError({
                  code: ErrorCode.SSO_CONFIGURATION_INVALID,
                  message: e.message,
                  cause: e,
                }),
            ),
          );
      }),

      samlLogoutRequest: Effect.fn("SsoService.samlLogoutRequest")(function* (
        providerId: string,
        message: SamlLogoutMessage,
      ) {
        const provider = yield* requireSamlProvider(providerId);
        return yield* logout.samlLogoutRequest(provider, yield* requireSaml(), message);
      }),

      samlLogout: (session: Pick<Types.Session, "id" | "userId">) =>
        logout.samlLogout(session, store.getById, requireSaml()),

      oidcBackchannelLogout: Effect.fn("SsoService.oidcBackchannelLogout")(function* (
        providerId: string,
        logoutToken: string,
      ) {
        const found = yield* store.getById(providerId);
        if (Option.isNone(found)) {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROVIDER_NOT_FOUND,
            message: "SSO provider not found",
          });
        }
        const provider = found.value;
        if (provider.protocol !== "oidc") {
          return yield* new SsoError({
            code: ErrorCode.SSO_PROTOCOL_MISMATCH,
            message: `SSO provider "${providerId}" is a SAML connection, not an OIDC one`,
          });
        }
        return yield* logout.oidcBackchannelLogout(provider, logoutToken);
      }),
    } satisfies typeof SsoService.Service;
  });
