/**
 * The SSO connection record and store, apart from `Sso.ts` so
 * `OrganizationService.deleteOrganization` can remove an organization's
 * connections without importing the SSO service.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type { AuthError } from "./Errors.ts";
import type { SamlSignatureAlgorithm } from "./Saml.ts";

/**
 * A registered **OIDC** SSO connection. Endpoints may be supplied directly or
 * populated from the issuer's discovery document at registration time.
 *
 * This is one arm of the {@link SsoProvider} union discriminated on
 * `protocol`; {@link SamlSsoProvider} is the other. Narrow before reaching for
 * protocol-specific fields.
 */
export interface OidcSsoProvider {
  readonly id: string;
  /** OIDC issuer identifier (`iss`). */
  readonly issuer: string;
  /** Email domain that routes to this provider (lower-cased, punycoded under UTS 46). */
  readonly domain: string;
  readonly protocol: "oidc";
  readonly clientId: string;
  /**
   * The client secret. The service hands {@link SsoProviderStore} only its
   * sealed form (`RootSecret.sealerFor("sso-client-secret")`, the
   * connection id as associated data) and opens it on read; a stored value
   * without the sealed prefix is read as plaintext and sealed by the next
   * write.
   */
  readonly clientSecret: string;
  /** Where the IdP redirects after authorization (this app's callback URL). */
  readonly redirectUri: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly userInfoEndpoint?: string;
  readonly jwksEndpoint?: string;
  readonly scopes: readonly string[];
  readonly usePKCE: boolean;
  /**
   * Refuse a profile whose `email_verified` is not `true`. Absent means
   * `true`; set `false` only for an IdP that never sends the claim and
   * verifies every address it holds.
   */
  readonly requireEmailVerified?: boolean;
  /** Organization to add the user to on first login (with {@link defaultRole}). */
  readonly organizationId?: string;
  /** User id of the admin who registered the connection. */
  readonly userId: string;
  readonly createdAt: DateTime.Utc;
}

/**
 * A registered **SAML 2.0** SSO connection: this SP's identity, the IdP's, and
 * the trust anchor between them.
 *
 * {@link idpCertificates} is the whole of that trust anchor — certificates
 * embedded in a response's `KeyInfo` are never consulted. Keeping it a list is
 * what makes IdP certificate rotation a no-downtime operation: add the new
 * certificate, wait out the overlap, drop the old one.
 */
export interface SamlSsoProvider {
  readonly id: string;
  /** Email domain that routes to this provider (lower-cased, punycoded under UTS 46). */
  readonly domain: string;
  readonly protocol: "saml";
  /** The IdP's entity id — the `Issuer` every assertion must carry. */
  readonly entityId: string;
  /** The IdP's HTTP-Redirect binding single sign-on endpoint. */
  readonly ssoUrl: string;
  /** The IdP's HTTP-Redirect binding single logout endpoint. Set with {@link spSloUrl}. */
  readonly sloUrl?: string;
  /** This SP's single logout endpoint, checked against a `LogoutRequest`'s `Destination`. */
  readonly spSloUrl?: string;
  /** Pinned IdP signing certificates, PEM-encoded. At least one; more allow rotation. */
  readonly idpCertificates: ReadonlyArray<string>;
  /** This SP's entity id, asserted in `AudienceRestriction`. */
  readonly spEntityId: string;
  /** This SP's assertion consumer service URL, checked against `Destination`/`Recipient`. */
  readonly acsUrl: string;
  /** Minimum signature/digest strength to accept. Default: SHA-256 and stronger. */
  readonly signatureAlgorithms?: ReadonlyArray<SamlSignatureAlgorithm>;
  /** Require the `Assertion` itself to be signed. Default `true`. */
  readonly wantAssertionsSigned?: boolean;
  /** Require the whole `Response` to be signed. Default `false`. */
  readonly wantAuthnResponseSigned?: boolean;
  /** Ask the IdP to re-authenticate on every sign-in. */
  readonly forceAuthn?: boolean;
  /** Organization to add the user to on first login (with the configured default role). */
  readonly organizationId?: string;
  /** User id of the admin who registered the connection. */
  readonly userId: string;
  readonly createdAt: DateTime.Utc;
}

/**
 * A registered SSO connection of **either** protocol — a discriminated union on
 * `protocol`.
 *
 * This is the type the store and the service speak in, and the one to reach for
 * when a value's protocol is not known statically; narrow on `protocol` to get
 * at {@link OidcSsoProvider}- or {@link SamlSsoProvider}-specific fields.
 */
export type SsoProvider = OidcSsoProvider | SamlSsoProvider;

/**
 * Persistent registry of SSO connections.
 *
 * The contract is protocol-agnostic: it stores whatever {@link SsoProvider}
 * arm it is handed, so adding SAML needed no new methods. Adapters that
 * serialize to columns should key off `protocol` when reading a row back.
 */
export class SsoProviderStore extends Context.Service<
  SsoProviderStore,
  {
    readonly create: (provider: SsoProvider) => Effect.Effect<SsoProvider, AuthError>;
    readonly getById: (id: string) => Effect.Effect<Option.Option<SsoProvider>, AuthError>;
    readonly getByDomain: (domain: string) => Effect.Effect<Option.Option<SsoProvider>, AuthError>;
    readonly list: Effect.Effect<ReadonlyArray<SsoProvider>, AuthError>;
    /** Replace the connection with `provider.id`; `None` when there is none. */
    readonly update: (
      provider: SsoProvider,
    ) => Effect.Effect<Option.Option<SsoProvider>, AuthError>;
    /** Remove the connection `id`; nothing when there is none. */
    readonly delete: (id: string) => Effect.Effect<void, AuthError>;
  }
>()("@effect-auth/SsoProviderStore") {}
