/**
 * OIDC provider: registers clients, runs the authorization-code flow with PKCE
 * and consent, and issues opaque access and refresh tokens and `id_token`s
 * signed with `JwtService`'s keys. Secrets, codes and tokens are stored as
 * digests. An `id_token` is `typ: "JWT"`, which `JwtService.verify` refuses as
 * a bearer.
 *
 * @module oidc-provider
 */
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as Duration from "effect/Duration";
import * as Cache from "effect/Cache";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as String from "effect/String";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import { HttpClient } from "effect/http";
import { Digest, Mac, SecureRandom } from "effect/crypto";
import { Base64Url, Hex } from "effect/encoding";
import { AuthError, ErrorCode, type ImpersonationForbiddenError } from "./Errors.ts";
import { guardCurrentSession } from "./Impersonation.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { type AlgorithmClaims, JwtService } from "./Jwt.ts";
import * as Obs from "./Observability.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import type { RateLimitConfig } from "./RateLimit.ts";
import { UserStore } from "./UserStore.ts";
import { anyEmail, IdentifierStore } from "./Identifier.ts";
import {
  constantTimeHashEqual,
  findByDigest,
  hashToken,
  locateByToken,
  lookupByToken,
  sha256TokenHasher,
  tokenDigests,
  tokenHasher,
  tokenMatcher,
} from "./TokenHash.ts";
import { isInGoodStanding } from "./UserStanding.ts";
import * as Types from "./Types.ts";
import { lifetime } from "./Lifetime.ts";
import { amortizedPrune } from "./AmortizedPrune.ts";
import { idpUrlPolicy } from "./IdpUrlPolicy.ts";
import * as ClientAssertion from "./OidcClientAssertion.ts";
import * as Dpop from "./OidcDpop.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import * as MetadataDocument from "./OidcClientMetadataDocument.ts";
import { definedKeys } from "./DefinedKeys.ts";
import * as SignIn from "./OidcSignIn.ts";
import * as Claims from "./OidcClaims.ts";
import { hmacKey } from "./Cipher.ts";
import type { SessionsEndedEvent } from "./Hooks.ts";
import {
  type OidcCurrentSession,
  type OidcEndSessionRequest,
  type OidcEndSessionResult,
  type OidcLogoutConfig,
  OidcLogoutSender,
  OidcSessionClientStore,
} from "./OidcLogout.ts";
import * as FedCm from "./OidcFedCm.ts";
import type { OidcFedCm, OidcFedCmConfig } from "./OidcFedCm.ts";
import * as LogoutFlow from "./OidcLogoutFlow.ts";
import * as SessionState from "./OidcSessionState.ts";
import { buildRedirect } from "./OidcUrls.ts";
import * as Exchange from "./OidcTokenExchange.ts";
import type { OidcActClaim, OidcActor, OidcGrantType } from "./OidcTokenExchange.ts";
import * as Pushed from "./OidcPushedRequest.ts";
import type { OidcAuthorizationParameters } from "./OidcPushedRequest.ts";
import * as Responses from "./OidcResponseTypes.ts";
import type { OidcFormPost, OidcResponseMode, OidcResponseType } from "./OidcResponseTypes.ts";
import type * as Entity from "./Entity.ts";
import type * as Policy from "./Policy.ts";

export {
  OIDC_CLIENT_ENTITY,
  OIDC_GRANT_TYPES,
  OIDC_RESOURCE_ENTITY,
  OIDC_TOKEN_EXCHANGE_ACTION,
} from "./OidcTokenExchange.ts";
export { OidcFedCmError } from "./OidcFedCm.ts";
export type {
  OidcFedCm,
  OidcFedCmAssertionRequest,
  OidcFedCmClient,
  OidcFedCmClientMetadata,
  OidcFedCmConfig,
  OidcFedCmDisconnectRequest,
} from "./OidcFedCm.ts";
export type { OidcActClaim, OidcActor, OidcGrantType } from "./OidcTokenExchange.ts";
export { memoryOidcPushedRequestStore, OidcPushedRequestStore } from "./OidcPushedRequest.ts";
export type { OidcAuthorizationParameters, OidcPushedRequest } from "./OidcPushedRequest.ts";
export { OIDC_RESPONSE_MODES, OIDC_RESPONSE_TYPES } from "./OidcResponseTypes.ts";
export type { OidcFormPost, OidcResponseMode, OidcResponseType } from "./OidcResponseTypes.ts";

/** Failure to register a client or process an authorization request. */
export class OidcProviderError extends Schema.TaggedError<
  OidcProviderError,
  { readonly brand: unique symbol }
>()("OidcProviderError", {
  code: Schema.Literals([
    ErrorCode.OIDC_CLIENT_NOT_FOUND,
    ErrorCode.OIDC_CLIENT_STATIC,
    ErrorCode.OIDC_REDIRECT_URI_INVALID,
    ErrorCode.OIDC_RESOURCE_UNKNOWN,
    ErrorCode.OIDC_ACCESS_TOKEN_INVALID,
    ErrorCode.OIDC_CONSENT_INVALID,
    ErrorCode.OIDC_REQUEST_URI_INVALID,
  ]),
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/**
 * Token endpoint failure carrying an RFC 6749 error code
 * (`invalid_request`, `invalid_client`, `invalid_grant`,
 * `unsupported_grant_type`, `invalid_scope`, `server_error`), RFC 8707's
 * `invalid_target` or RFC 9449's `invalid_dpop_proof`.
 */
export class OidcTokenError extends Schema.TaggedError<
  OidcTokenError,
  { readonly brand: unique symbol }
>()("OidcTokenError", {
  error: Schema.String,
  description: Schema.optionalKey(Schema.String),
}) {}

/**
 * An {@link OidcProviderConfig} the provider cannot run with, such as a
 * `resources` entry that is not an absolute URI. The layer build dies with it.
 */
export class OidcProviderConfigError extends Schema.TaggedError<
  OidcProviderConfigError,
  { readonly brand: unique symbol }
>()("OidcProviderConfigError", {
  message: Schema.String,
}) {}

/**
 * Dynamic client registration failure carrying an RFC 7591 §3.2.2 error code
 * (`invalid_redirect_uri`, `invalid_client_metadata`), plus the two codes the
 * guarded endpoints need: `invalid_token` (bad initial-access or registration
 * access token → 401) and `access_denied` (refused outright → 403).
 */
export class OidcRegistrationError extends Schema.TaggedError<
  OidcRegistrationError,
  { readonly brand: unique symbol }
>()("OidcRegistrationError", {
  error: Schema.String,
  description: Schema.optionalKey(Schema.String),
}) {}

// -----------------------------------------------------------------------------
// Records + stores
// -----------------------------------------------------------------------------

/** A registered OAuth2/OIDC client application. */
export interface OidcClient {
  readonly clientId: string;
  /** sha256 hex digest of the client secret — absent for public (native) clients. */
  readonly clientSecretHash?: string;
  readonly name: string;
  /** Exact-match redirect URIs (no wildcards). */
  readonly redirectUris: readonly string[];
  /** `web` = confidential (has a secret); `native` = public (PKCE required). */
  readonly type: "web" | "native";
  /** Skip the consent screen for this client (first-party apps). */
  readonly skipConsent: boolean;
  readonly disabled: boolean;
  readonly metadata: Types.JsonObject;
  /** User id of the admin who registered the client. */
  readonly userId?: string;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
  /**
   * sha256 hex digest of the RFC 7592 registration access token. Present only
   * for clients created through dynamic registration; it authenticates the
   * `GET`/`PUT`/`DELETE {issuer}/register/:clientId` management calls.
   */
  readonly registrationAccessTokenHash?: string;
  /** RFC 7591 `token_endpoint_auth_method`. `none` marks a public client. */
  readonly tokenEndpointAuthMethod?: OidcTokenEndpointAuthMethod;
  /**
   * RFC 7591 `jwks`: the public keys a `private_key_jwt` client signs its
   * assertions with. At most one of `jwks` and `jwksUri` is set.
   */
  readonly jwks?: Types.JsonObject;
  /** RFC 7591 `jwks_uri`: where a `private_key_jwt` client publishes its keys. */
  readonly jwksUri?: string;
  /**
   * RFC 9449 §5.2 `dpop_bound_access_tokens`: the token endpoint refuses a
   * request from this client that carries no DPoP proof, so every access
   * token it holds is bound to a key.
   */
  readonly dpopBoundAccessTokens?: boolean;
  /**
   * OIDC Dynamic Client Registration §2 `application_type`, when the client
   * declared one: its redirect URIs follow {@link OIDC_APPLICATION_TYPES}' rules.
   */
  readonly applicationType?: OidcApplicationType;
  /**
   * OIDC Dynamic Client Registration §2 `sector_identifier_uri`: its host is
   * the sector the client's pairwise subjects belong to. Checked against the
   * redirect URIs when the client registers.
   */
  readonly sectorIdentifierUri?: string;
  /** Exact-match URIs the user may be sent to after a logout the client asked for. */
  readonly postLogoutRedirectUris?: readonly string[];
  /** Where the client is told, with a signed Logout Token, that a session ended. */
  readonly backchannelLogoutUri?: string;
  /**
   * Whether the client asked for `sid` in every Logout Token. It is always
   * there; this only answers the client's registration back to it.
   */
  readonly backchannelLogoutSessionRequired?: boolean;
  /** What the user's browser loads in an iframe as its session ends (Front-Channel Logout). */
  readonly frontchannelLogoutUri?: string;
  /** Whether that request carries `iss` and `sid`. */
  readonly frontchannelLogoutSessionRequired?: boolean;
  /**
   * RFC 7591 `grant_types` the client registered for. The token endpoint
   * refuses any other grant with `unauthorized_client`; when absent, the client
   * may use `authorization_code` and `refresh_token`. `client_credentials` and
   * token exchange are only for a client that names them.
   */
  readonly grantTypes?: readonly string[];
  /**
   * RFC 7591 `response_types` the client registered for. The authorization
   * endpoint refuses any other with `unsupported_response_type`; when absent,
   * the client may use `code` alone.
   */
  readonly responseTypes?: readonly string[];
  /**
   * Space-separated scopes the client registered for. When present the
   * authorization endpoint, `client_credentials` and token exchange refuse
   * anything outside this set.
   */
  readonly scope?: string;
  /** `true` when the client was created via RFC 7591 dynamic registration. */
  readonly dynamicallyRegistered?: boolean;
  /**
   * `true` for a client known only from its Client ID Metadata Document:
   * the `clientId` is the document's URL, and the record is never stored.
   */
  readonly metadataDocument?: boolean;
}

/** Persistent registry of OIDC clients. */
export class OidcClientStore extends Context.Service<
  OidcClientStore,
  {
    readonly create: (client: OidcClient) => Effect.Effect<OidcClient, AuthError>;
    readonly getByClientId: (
      clientId: string,
    ) => Effect.Effect<Option.Option<OidcClient>, AuthError>;
    /** Write a client that exists; one deleted meanwhile is never created again. */
    readonly update: (client: OidcClient) => Effect.Effect<OidcClient, AuthError>;
    readonly delete: (clientId: string) => Effect.Effect<void, AuthError>;
    readonly list: Effect.Effect<ReadonlyArray<OidcClient>, AuthError>;
  }
>()("@effect-auth/OidcClientStore") {}

/**
 * How the user signed in, as the ID token reports it. A code and its refresh
 * tokens carry it, so a refreshed ID token names the original sign-in (OIDC
 * Core §12.2).
 */
export interface OidcAuthentication {
  /** `auth_time`: when the user last proved who they are. */
  readonly authTime: DateTime.Utc;
  /** `amr` (RFC 8176). */
  readonly amr?: ReadonlyArray<string>;
  /** `acr`. */
  readonly acr?: string;
}

/**
 * Claims about the user a grant releases beyond its scopes, from the `claims`
 * request parameter (OIDC Core §5.5).
 */
export interface OidcGrantedClaims {
  readonly userinfo: ReadonlyArray<string>;
  readonly idToken: ReadonlyArray<string>;
}

/**
 * A short-lived authorization artifact, keyed by the sha256 hex digest of the
 * user-visible value: an issued authorization code (`authorization_code`), a
 * pending consent request (`pending_consent`), or a request that sent the
 * user to sign in and has not come back (`sign_in`).
 */
export interface OidcAuthorizationCode {
  /** sha256 hex digest of the code — never the plaintext. */
  readonly codeHash: string;
  readonly kind: "authorization_code" | "pending_consent" | "sign_in";
  readonly clientId: string;
  /**
   * The user it was issued to. A `sign_in` record names nobody, since the user
   * is not known yet: it holds `oidc-sign-in:<codeHash>`.
   */
  readonly userId: string;
  readonly scopes: readonly string[];
  readonly redirectUri: string;
  readonly state?: string;
  readonly codeChallenge?: string;
  readonly codeChallengeMethod?: "S256";
  readonly nonce?: string;
  /** The RFC 8707 `resource` the authorization request named. */
  readonly resource?: string;
  /** How the user signed in. Absent on a code issued before it was recorded. */
  readonly authentication?: OidcAuthentication;
  /** Set only when the request's `claims` parameter asked for some. */
  readonly claims?: OidcGrantedClaims;
  /** Set only under `config.logout`: the session it was granted in. */
  readonly session?: LogoutFlow.OidcSession;
  /** The DPoP key the code is bound to (RFC 9449 §10): dropping it would unbind the code. */
  readonly dpopJkt?: string;
  /** On a `pending_consent`: the pushed request its answer spends. */
  readonly requestUriHash?: string;
  /** On a `pending_consent`: what its answer hands the client. Absent, a code. */
  readonly responseType?: OidcResponseType;
  /** On a `pending_consent`: how its answer reaches the client. Absent, the query. */
  readonly responseMode?: OidcResponseMode;
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
}

/** Ephemeral store for authorization codes and pending consent requests. */
export class OidcCodeStore extends Context.Service<
  OidcCodeStore,
  {
    readonly create: (
      code: OidcAuthorizationCode,
    ) => Effect.Effect<OidcAuthorizationCode, AuthError>;
    readonly get: (
      codeHash: string,
    ) => Effect.Effect<Option.Option<OidcAuthorizationCode>, AuthError>;
    /**
     * Atomically take the record for `codeHash`: delete it and return it, or
     * return `None` when there is none. Of two concurrent callers
     * passing the same code, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (
      codeHash: string,
    ) => Effect.Effect<Option.Option<OidcAuthorizationCode>, AuthError>;
    readonly delete: (codeHash: string) => Effect.Effect<void, AuthError>;
    /**
     * Delete every authorization code and pending consent request issued to
     * `userId`, so a code not yet exchanged mints no tokens once the user's
     * old holder is evicted.
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, AuthError>;
  }
>()("@effect-auth/OidcCodeStore") {}

/**
 * An issued opaque token, keyed by the sha256 hex digest of its value.
 *
 * `kind: "rotated"` is the record a refresh token leaves behind when it is
 * rotated, under a key derived from the token's digest: it grants nothing,
 * and presenting its token again is a replay that revokes the whole family
 * (RFC 6819 §5.2.2.3). It expires with the family. A family revoked because
 * two refreshes raced also leaves one, with no `familyId` of its own, so the
 * winner of the race finds it after issuing and gives its tokens up.
 */
export interface OidcToken {
  /** sha256 hex digest of the token — never the plaintext. */
  readonly tokenHash: string;
  readonly kind: "access" | "refresh" | "rotated";
  readonly clientId: string;
  /**
   * The user the token acts for. Absent on a client's own token
   * (`client_credentials`, and one exchanged from it): a store must keep the
   * absence, never an empty string.
   */
  readonly userId?: string;
  readonly scopes: readonly string[];
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
  /**
   * The grant family: every access and refresh token issued from one
   * authorization code and its refreshes. Revoking the family revokes all of
   * them. Optional only for records written before families covered access
   * tokens.
   */
  readonly familyId?: string;
  /** Absolute (non-sliding) expiry for the whole refresh family. */
  readonly absoluteExpiresAt?: DateTime.Utc;
  /**
   * RFC 9449 §6: the SHA-256 thumbprint of the key a DPoP-bound token is
   * bound to. A token carrying one is accepted only with a proof signed by
   * that key.
   */
  readonly jkt?: string;
  /**
   * RFC 8707: the one protected resource the token is for. A token carrying
   * one is accepted only by that resource ({@link OidcProviderService}'s
   * `verifyAccessToken`), never at userinfo.
   */
  readonly audience?: string;
  /** On a refresh token: how the user signed in, for the next ID token. */
  readonly authentication?: OidcAuthentication;
  /** Claims the grant releases beyond its scopes. */
  readonly claims?: OidcGrantedClaims;
  /** On a refresh token, under `config.logout`: the `sid` of its ID tokens. */
  readonly sid?: string;
  /**
   * The `tokenHash` of the token this one was exchanged for (RFC 8693). It is
   * accepted only while that token is, so a store that dropped this would let
   * an exchanged token outlive its subject token's revocation.
   */
  readonly exchangedFrom?: string;
  /** Who acts for the token's subject: set by an exchange with an `actor_token`. */
  readonly actor?: OidcActor;
}

/** Store for issued access and refresh tokens. */
export class OidcTokenStore extends Context.Service<
  OidcTokenStore,
  {
    /**
     * Write the record, replacing the one with its `tokenHash`: concurrent
     * redemptions of one code, and repeated replays, write one record.
     */
    readonly create: (token: OidcToken) => Effect.Effect<OidcToken, AuthError>;
    readonly get: (tokenHash: string) => Effect.Effect<Option.Option<OidcToken>, AuthError>;
    /**
     * Atomically take the record for `tokenHash`: delete it and return it, or
     * return `None` when there is none. Refresh rotation spends the presented token with it, so two
     * concurrent refreshes cannot both rotate one token. Of two concurrent callers
     * passing the same refresh token, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (tokenHash: string) => Effect.Effect<Option.Option<OidcToken>, AuthError>;
    readonly delete: (tokenHash: string) => Effect.Effect<void, AuthError>;
    /**
     * Delete every access and refresh token issued to `userId`, for every
     * client. The first proof of the user's email address calls it, so
     * an earlier, unproven holder of the address keeps no OIDC-provider access.
     * No-ops silently when the user holds none.
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, AuthError>;
    /**
     * Delete every record of the grant family `familyId`: its access and
     * refresh tokens and the records rotated refresh tokens left. A replayed
     * refresh token calls it. No-ops silently when there are none.
     */
    readonly deleteByFamily: (familyId: string) => Effect.Effect<void, AuthError>;
    /**
     * Delete every record issued to `clientId`, for every user. Deleting the
     * client calls it. No-ops silently when there are none.
     */
    readonly deleteByClientId: (clientId: string) => Effect.Effect<void, AuthError>;
  }
>()("@effect-auth/OidcTokenStore") {}

/**
 * The scopes a user granted a client at one protected resource (RFC 8707).
 *
 * @since 0.21.0
 */
export interface OidcResourceConsent {
  readonly resource: string;
  readonly scopes: readonly string[];
}

/** A user's recorded consent for a client. */
export interface OidcConsent {
  readonly userId: string;
  readonly clientId: string;
  /** Every scope granted. Alone, it covers only a request that names no `resource`. */
  readonly scopes: readonly string[];
  /**
   * Claims the user agreed to share one by one, beyond what `scopes` cover: the
   * fields a FedCM prompt named.
   */
  readonly claims?: readonly string[];
  /**
   * What was granted at each protected resource a request named, one entry per
   * resource. A request naming a resource without an entry asks the user
   * again, as does every record from before this field.
   *
   * @since 0.21.0
   */
  readonly resources?: ReadonlyArray<OidcResourceConsent>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

/** Store for recorded user consents. */
export class OidcConsentStore extends Context.Service<
  OidcConsentStore,
  {
    readonly get: (
      userId: string,
      clientId: string,
    ) => Effect.Effect<Option.Option<OidcConsent>, AuthError>;
    readonly upsert: (consent: OidcConsent) => Effect.Effect<OidcConsent, AuthError>;
    /** Every consent `userId` granted. Only `OidcProviderConfig.fedCm` needs it. */
    readonly listByUserId?: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<OidcConsent>, AuthError>;
    readonly delete: (userId: string, clientId: string) => Effect.Effect<void, AuthError>;
    /**
     * Delete every consent `userId` granted, for every client; a no-op when
     * they granted none. Deleting a user calls it before the user row goes.
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, AuthError>;
  }
>()("@effect-auth/OidcConsentStore") {}

// -----------------------------------------------------------------------------
// Service types
// -----------------------------------------------------------------------------

/** Input to {@link OidcProviderService.registerClient}. */
export interface RegisterOidcClientInput {
  readonly name: string;
  readonly redirectUris: readonly string[];
  /** Where the user may be sent after a logout; held to the redirect URIs' rule. */
  readonly postLogoutRedirectUris?: readonly string[];
  /** An https URL told when a session ends (Back-Channel Logout). */
  readonly backchannelLogoutUri?: string;
  /**
   * What the user's browser loads in an iframe as its session ends
   * (Front-Channel Logout), on the origin of one of the redirect URIs.
   */
  readonly frontchannelLogoutUri?: string;
  /** Have that request carry `iss` and `sid`. Default `false`. */
  readonly frontchannelLogoutSessionRequired?: boolean;
  /** Default `"web"` (confidential — a secret is generated). */
  readonly type?: "web" | "native";
  /** Default `false`. */
  readonly skipConsent?: boolean;
  readonly metadata?: Types.JsonObject;
  /**
   * The grants the client may use (default `authorization_code` and
   * `refresh_token`). One without `authorization_code` needs no redirect URI.
   */
  readonly grantTypes?: ReadonlyArray<OidcGrantType>;
  /** Space-separated scopes the client is held to; default any it may be granted. */
  readonly scope?: string;
  /**
   * The response types the client may use (default `code`): one of the others
   * needs `OidcProviderConfig.legacyResponseTypes` too.
   */
  readonly responseTypes?: ReadonlyArray<OidcResponseType>;
}

/** Result of registering a client: the plaintext secret is shown exactly once. */
export interface RegisteredOidcClient {
  readonly client: OidcClient;
  /** Only present for `web` (confidential) clients. */
  readonly clientSecret?: string;
}

/** Fields updatable via {@link OidcProviderService.updateClient}. */
export interface UpdateOidcClientInput {
  readonly name?: string;
  readonly redirectUris?: readonly string[];
  /** Replaces the whole list; empty removes it. */
  readonly postLogoutRedirectUris?: readonly string[];
  /** `None` removes it. */
  readonly backchannelLogoutUri?: Option.Option<string>;
  /** `None` removes it. */
  readonly frontchannelLogoutUri?: Option.Option<string>;
  readonly frontchannelLogoutSessionRequired?: boolean;
  readonly skipConsent?: boolean;
  readonly disabled?: boolean;
  readonly metadata?: Types.JsonObject;
  readonly grantTypes?: ReadonlyArray<OidcGrantType>;
  readonly scope?: string;
  /**
   * The response types the client may use (default `code`): one of the others
   * needs `OidcProviderConfig.legacyResponseTypes` too.
   */
  readonly responseTypes?: ReadonlyArray<OidcResponseType>;
}

// -----------------------------------------------------------------------------
// RFC 7591 dynamic client registration
// -----------------------------------------------------------------------------

/** Client authentication methods the token endpoint implements. */
export const OIDC_TOKEN_ENDPOINT_AUTH_METHODS = [
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
  "none",
] as const;
/** How a client authenticates at the token endpoint: one of `OIDC_TOKEN_ENDPOINT_AUTH_METHODS`. */
export type OidcTokenEndpointAuthMethod = (typeof OIDC_TOKEN_ENDPOINT_AUTH_METHODS)[number];

/**
 * Grant types a dynamically registered client may ask for, and, under
 * `OidcProviderConfig.legacyResponseTypes`, `implicit`.
 */
export const OIDC_DYNAMIC_GRANT_TYPES = ["authorization_code", "refresh_token"] as const;

/**
 * OIDC Dynamic Client Registration §2 `application_type` values. A `web`
 * client's redirect URIs are https on a host other than a loopback one; a
 * `native` client's are loopback http on any port, https (a claimed URL), or
 * a private-use scheme named after a domain the client controls
 * (`com.example.app:/callback`, RFC 8252 §7.1), or one of
 * `allowedRedirectUriSchemes`.
 */
export const OIDC_APPLICATION_TYPES = ["web", "native"] as const;
/** One of {@link OIDC_APPLICATION_TYPES}. */
export type OidcApplicationType = (typeof OIDC_APPLICATION_TYPES)[number];

/**
 * Response types a dynamically registered client may ask for: any but `code`
 * only under `OidcProviderConfig.legacyResponseTypes`.
 */
export const OIDC_DYNAMIC_RESPONSE_TYPES = Responses.OIDC_RESPONSE_TYPES;

/**
 * RFC 7591 §2 client metadata, camelCase (the HTTP layer decodes the
 * snake_case wire form). Members the provider does not implement
 * (`software_statement`, ...) are ignored rather than rejected.
 */
export interface OidcClientMetadata {
  /** Required. Exact-match redirect URIs; https or loopback http by default. */
  readonly redirectUris: readonly string[];
  /**
   * Default `client_secret_basic` per RFC 7591 §2; `none` = public client;
   * `private_key_jwt` (RFC 7523) needs an {@link OidcJwtReplayStore}
   * and exactly one of `jwks` and `jwksUri`.
   */
  readonly tokenEndpointAuthMethod?: string;
  /** Default `["authorization_code"]`. */
  readonly grantTypes?: readonly string[];
  /** Default `["code"]`. */
  readonly responseTypes?: readonly string[];
  readonly clientName?: string;
  /** Space-separated scope list. */
  readonly scope?: string;
  /** A JWK Set of public signing keys, for `private_key_jwt`. */
  readonly jwks?: Types.JsonObject;
  /** An https URL serving the client's JWK Set, for `private_key_jwt`. */
  readonly jwksUri?: string;
  /**
   * RFC 9449 §5.2: require a DPoP proof on every token request. Needs an
   * {@link OidcJwtReplayStore}.
   */
  readonly dpopBoundAccessTokens?: boolean;
  /**
   * OIDC Dynamic Client Registration §2: `web` (https redirects, never a
   * loopback host) or `native` (loopback http, claimed https, or a
   * reverse-domain private-use scheme, RFC 8252 §7). Omitted, the provider's
   * default rule applies.
   */
  readonly applicationType?: string;
  /**
   * `sector_identifier_uri`, under `subjectType: "pairwise"`: an https URL
   * serving a JSON array that lists every redirect URI. Ignored otherwise.
   */
  readonly sectorIdentifierUri?: string;
  /** `post_logout_redirect_uris`, held to the redirect URIs' rules. */
  readonly postLogoutRedirectUris?: readonly string[];
  /** `backchannel_logout_uri`: https. Ignored where Back-Channel Logout is off. */
  readonly backchannelLogoutUri?: string;
  /** `backchannel_logout_session_required`. Every Logout Token carries `sid`. */
  readonly backchannelLogoutSessionRequired?: boolean;
  /** `frontchannel_logout_uri`, on a redirect URI's origin. Ignored where Front-Channel Logout is off. */
  readonly frontchannelLogoutUri?: string;
  /** `frontchannel_logout_session_required`. */
  readonly frontchannelLogoutSessionRequired?: boolean;
}

/** {@link OidcClientMetadata} after validation, with every RFC default applied. */
export interface NormalizedOidcClientMetadata {
  readonly redirectUris: readonly string[];
  readonly tokenEndpointAuthMethod: OidcTokenEndpointAuthMethod;
  readonly grantTypes: readonly string[];
  readonly responseTypes: readonly string[];
  readonly clientName: string;
  readonly scope: string;
  /** Kept only for `private_key_jwt`. */
  readonly jwks?: Types.JsonObject;
  /** Kept only for `private_key_jwt`. */
  readonly jwksUri?: string;
  /** Set only when the client asked for DPoP-bound access tokens. */
  readonly dpopBoundAccessTokens?: true;
  /** Set only when the client declared one. */
  readonly applicationType?: OidcApplicationType;
  /** Kept only under `subjectType: "pairwise"`. */
  readonly sectorIdentifierUri?: string;
  /** Kept only under `config.logout`. */
  readonly postLogoutRedirectUris?: readonly string[];
  /** Kept only where Back-Channel Logout is on. */
  readonly backchannelLogoutUri?: string;
  /** Set only when the client asked for it, beside a `backchannelLogoutUri`. */
  readonly backchannelLogoutSessionRequired?: true;
  /** Kept only where Front-Channel Logout is on. */
  readonly frontchannelLogoutUri?: string;
  /** Set only when the client asked for it, beside a `frontchannelLogoutUri`. */
  readonly frontchannelLogoutSessionRequired?: true;
}

/**
 * A registration policy's verdict. `allow: false` is answered with
 * `invalid_client_metadata` (400) per RFC 7591 §3.2.2 unless `error` names a
 * different code — use `access_denied` for a 403-shaped refusal that is not
 * about the metadata itself.
 */
export interface OidcRegistrationDisposition {
  readonly allow: boolean;
  /** RFC 7591 §3.2.2 error code when denying. Default `invalid_client_metadata`. */
  readonly error?: string;
  readonly errorDescription?: string;
  /** Accepting: skip the consent screen for this client (default from config). */
  readonly skipConsent?: boolean;
}

/**
 * Gate for `POST {issuer}/register`, evaluated after the metadata is validated
 * and normalized. Return `true`/`false`, or an {@link OidcRegistrationDisposition}
 * to choose the error code or opt the client out of the consent screen.
 */
export type OidcRegistrationPolicy = (
  metadata: NormalizedOidcClientMetadata,
) => Effect.Effect<boolean | OidcRegistrationDisposition, AuthError>;

/**
 * Verifier for the optional initial access token (RFC 7591 §3.1) presented as
 * `Authorization: Bearer` on `POST {issuer}/register`.
 */
export type OidcInitialAccessTokenVerifier = (token: string) => Effect.Effect<boolean, AuthError>;

/** Rate limit applied to `POST {issuer}/register` per client IP. */
export const DEFAULT_OIDC_REGISTRATION_RATE_LIMIT: RateLimitConfig = {
  maxRequests: 10,
  window: "1 hour",
  blockDuration: "1 hour",
};

/**
 * Enables RFC 7591 dynamic client registration. Registration is **off** until
 * this is set: `POST {issuer}/register` answers 404 without it.
 */
export interface OidcDynamicRegistrationConfig {
  /**
   * Deny/allow hook run against the normalized metadata. Without it every
   * well-formed registration is accepted (open registration) — pair it with
   * {@link initialAccessToken} for anything internet-facing.
   */
  readonly policy?: OidcRegistrationPolicy;
  /**
   * Require `Authorization: Bearer <initial access token>` on `POST /register`.
   * Either a shared secret (compared in constant time) or a verifier hook.
   */
  readonly initialAccessToken?: Redacted.Redacted | OidcInitialAccessTokenVerifier;
  /**
   * Scope granted when the request omits `scope`. Defaults to the provider's
   * `allowedScopes`.
   */
  readonly defaultScope?: string;
  /** Skip the consent screen for dynamically registered clients (default `false`). */
  readonly skipConsent?: boolean;
  /**
   * Additional redirect-URI schemes accepted on top of https and loopback http
   * — e.g. `["myapp"]` to allow the RFC 8252 §7.1 private-use scheme
   * `myapp://callback`. Compared case-insensitively without the trailing `:`.
   */
  readonly allowedRedirectUriSchemes?: readonly string[];
  /**
   * Serve the RFC 7592 management endpoints
   * (`GET`/`PUT`/`DELETE {issuer}/register/:clientId`). Default `true`.
   */
  readonly management?: boolean;
  /**
   * Per-IP rate limit for `POST /register`, applied by the HTTP layer. Defaults
   * to {@link DEFAULT_OIDC_REGISTRATION_RATE_LIMIT}. The limit needs a
   * `RateLimiter` in the handler's `services`: without one, `Http.make` throws
   * `RateLimiterConfigError`, and `Http.makeAsync` rejects with it. The group
   * layers composed outside `Http.make` and `Http.makeAsync` refuse every
   * registration with `429`.
   *
   * The limit keys on the client address in the `ClientIP` service, which
   * `Http.make` and `Http.makeAsync` resolve from their own `trustedProxy`.
   * They fail at startup with `ClientAddressConfigError` when registration is
   * enabled with no `trustedProxy`.
   * A registration with no address is refused with `429`, and is never counted
   * under a shared bucket.
   */
  readonly rateLimit?: RateLimitConfig;
}

/**
 * Result of a dynamic registration. The plaintext `clientSecret` (confidential
 * clients only) and `registrationAccessToken` are returned exactly once — both
 * are stored as sha256 digests.
 */
export interface DynamicallyRegisteredOidcClient {
  readonly client: OidcClient;
  /** Absent for public clients (`token_endpoint_auth_method: "none"`). */
  readonly clientSecret?: string;
  /** RFC 7592 registration access token for the management endpoints. */
  readonly registrationAccessToken: string;
}

/** What the HTTP layer needs to know about the registration configuration. */
export interface OidcDynamicRegistrationInfo {
  /** `POST /register` is served (404 otherwise). */
  readonly enabled: boolean;
  /** The RFC 7592 management endpoints are served. */
  readonly management: boolean;
  /** Per-IP rate limit for `POST /register`. */
  readonly rateLimit: RateLimitConfig;
}

/** What the provider reads of an authorization request beside its parameters. */
interface AuthorizeRequestContext {
  /** A request object (OIDC Core §6.1), refused with `request_not_supported`. */
  readonly request?: string;
  /** A request object by reference (§6.2), refused with `request_uri_not_supported`. */
  readonly requestUri?: string;
  /**
   * The URL that resumes this request after sign-in. Default: the
   * authorization endpoint with this request's parameters.
   */
  readonly resumeUrl?: string;
  /** The `interaction` parameter of a resumed request, from its `resumeUrl`. */
  readonly interaction?: string;
  /**
   * The session's last proof of identity (`Reauthentication.authenticationOf`).
   * Without it `prompt=login` and `max_age` always send the user to sign in,
   * and the ID token has no `auth_time`.
   */
  readonly authentication?: Types.SessionAuthentication;
  /**
   * The user's session, by its stored id. Under `config.logout` the grant is
   * tied to it: its ID tokens carry a `sid`, and the client is told when it ends.
   */
  readonly sessionId?: string;
  /**
   * Under `config.sessionManagement`, the value of the browser's state cookie,
   * which the response's `session_state` binds. Without it there is none.
   */
  readonly browserState?: string;
}

/** A parsed `/oauth2/authorize` request (snake_case per RFC 6749). */
export interface OidcAuthorizeRequest extends OidcAuthorizationParameters, AuthorizeRequestContext {
  readonly clientId: string;
}

/**
 * An `/oauth2/authorize` request by the `request_uri` of a pushed one (RFC
 * 9126 §4). Any parameter beside it must repeat what was pushed.
 */
export interface OidcPushedAuthorizeRequest
  extends Partial<OidcAuthorizationParameters>, AuthorizeRequestContext {
  readonly clientId: string;
  readonly requestUri: string;
}

/** A parsed `POST /oauth2/par` request (RFC 9126 §2.1), its client authenticated as at the token endpoint. */
export interface OidcPushRequest {
  readonly parameters: Partial<OidcAuthorizationParameters>;
  /** Refused: a request object, or another request by reference. */
  readonly request?: string;
  readonly requestUri?: string;
  /** Client credentials from the request body or the Basic Authorization header. */
  readonly clientId?: string;
  readonly clientSecret?: string;
  /** RFC 7523 §2.2 `client_assertion_type`, for `private_key_jwt`. */
  readonly clientAssertionType?: string;
  /** RFC 7523 §2.2 `client_assertion`: a JWT signed with one of the client's keys. */
  readonly clientAssertion?: string;
  /** The `DPoP` header: a proof whose key the code is bound to (RFC 9449 §10.1). */
  readonly dpopProof?: string;
}

/** The answer to a pushed request (RFC 9126 §2.2). */
export interface OidcPushResult {
  readonly requestUri: string;
  /** Seconds the client has to send the browser with it. */
  readonly expiresIn: number;
}

/**
 * Outcome of an authorization request. All variants carry a `redirectTo` URL
 * the HTTP layer answers with a `302`, unless there is a `formPost`, which it
 * answers with a page that posts the form (OAuth 2.0 Form Post Response Mode):
 *
 * - `code`: success — `redirect_uri?code=...&state=...`, or the tokens the
 *   response type names
 * - `consent`: user consent required — the configured consent page, with a
 *   `consent_code` to post back to the consent endpoint
 * - `sign_in`: the user must sign in, choose an account or register first
 *   (`prompt`): the login page, with the URL that resumes the request
 * - `error`: a spec-level error redirected to the client per RFC 6749 —
 *   `redirect_uri?error=...&state=...`
 */
export type OidcAuthorizeResult =
  | { readonly type: "code"; readonly redirectTo: string; readonly formPost?: OidcFormPost }
  | { readonly type: "consent"; readonly redirectTo: string; readonly consentCode: string }
  | {
      readonly type: "sign_in";
      readonly redirectTo: string;
      readonly prompt: "login" | "select_account" | "create";
    }
  | {
      readonly type: "error";
      readonly redirectTo: string;
      readonly error: string;
      readonly formPost?: OidcFormPost;
    };

/** A parsed `POST /oauth2/token` request (snake_case per RFC 6749). */
export interface OidcTokenRequest {
  readonly grantType: string;
  readonly code?: string;
  readonly redirectUri?: string;
  readonly codeVerifier?: string;
  readonly refreshToken?: string;
  /** Client credentials from the request body or the Basic Authorization header. */
  readonly clientId?: string;
  readonly clientSecret?: string;
  /** RFC 7523 §2.2 `client_assertion_type`, for `private_key_jwt`. */
  readonly clientAssertionType?: string;
  /** RFC 7523 §2.2 `client_assertion`: a JWT signed with one of the client's keys. */
  readonly clientAssertion?: string;
  /** Optional down-scoped scope list for the refresh_token grant (RFC 6749 §6). */
  readonly scope?: string;
  /** The request's RFC 9449 `DPoP` header: a proof binding the tokens to its key. */
  readonly dpopProof?: string;
  /** RFC 8707: the protected resource the access token is for. */
  readonly resource?: string;
  /** RFC 8693: the access token to exchange, and its type. */
  readonly subjectToken?: string;
  readonly subjectTokenType?: string;
  /** RFC 8693: an access token of the calling client's, naming who will act for the subject. */
  readonly actorToken?: string;
  readonly actorTokenType?: string;
  readonly requestedTokenType?: string;
  /** RFC 8693: another name for `resource`; given both, they must agree. */
  readonly audience?: string;
}

/**
 * An RFC 7009 revocation request. `tokenTypeHint` is accepted and ignored: the
 * token is looked up by its digest whatever its kind.
 */
export interface OidcRevocationRequest {
  readonly token: string;
  readonly tokenTypeHint?: string;
  /** Client credentials from the request body or the Basic Authorization header. */
  readonly clientId?: string;
  readonly clientSecret?: string;
  /** RFC 7523 §2.2 `client_assertion_type`, for `private_key_jwt`. */
  readonly clientAssertionType?: string;
  /** RFC 7523 §2.2 `client_assertion`. */
  readonly clientAssertion?: string;
}

/**
 * RFC 7662 §2.1 introspection request, with the same client authentication as
 * the token endpoint. `resourceRequest` is an extension for a protected
 * resource in another process: the token is then judged as
 * `verifyAccessToken` judges it there, its DPoP proof included.
 */
export interface OidcIntrospectionRequest extends OidcRevocationRequest {
  readonly resourceRequest?: OidcResourceRequest;
}

/** What an active access token is, as introspection reports it (RFC 7662 §2.2). */
export interface OidcIntrospection {
  /** The user the token acts for; `None` for a client's own token. */
  readonly userId: Option.Option<string>;
  /**
   * The `sub` the token's client sees: `userId` or its pairwise subject, and
   * for a client's own token its `clientId`.
   */
  readonly subject: string;
  readonly clientId: string;
  readonly scopes: readonly string[];
  /** The resource the token is for (RFC 8707); `None` for a userinfo token. */
  readonly audience: Option.Option<string>;
  readonly expiresAt: DateTime.Utc;
  readonly issuedAt: DateTime.Utc;
  readonly tokenType: "Bearer" | "DPoP";
  /** The thumbprint of the key a DPoP-bound token is bound to (RFC 9449 §6.2). */
  readonly jkt: Option.Option<string>;
  /** Who acts for the subject, each `sub` as the token's client sees it. */
  readonly act: Option.Option<OidcActClaim>;
}

/** Who may call the introspection endpoint (RFC 7662 §2.1). */
export interface OidcIntrospectionConfig {
  /**
   * The client ids allowed to introspect: confidential clients only, such as
   * the protected resources' own. Any other caller is `invalid_client`.
   */
  readonly clients: readonly string[];
}

/** A successful token response (camelCase; the HTTP layer encodes snake_case). */
export interface OidcTokenResult {
  readonly accessToken: string;
  /** `DPoP` when the access token is bound to the request's proof key (RFC 9449 §5.1). */
  readonly tokenType: "Bearer" | "DPoP";
  /** Seconds until the access token expires. */
  readonly expiresIn: number;
  readonly refreshToken?: string;
  readonly idToken?: string;
  readonly scope: string;
  /** RFC 8693 §2.2.1: the type of `accessToken`, in answer to an exchange. */
  readonly issuedTokenType?: string;
}

/** A statically configured, implicitly trusted client (consent skipped). */
export interface TrustedOidcClient {
  readonly clientId: string;
  /** Plaintext secret (hashed at service creation); omit for public clients. */
  readonly clientSecret?: Redacted.Redacted;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly type?: "web" | "native";
  readonly skipConsent?: boolean;
  /**
   * A JWK Set of public signing keys: the client authenticates with
   * `private_key_jwt` (RFC 7523) instead of a secret. Needs an
   * {@link OidcJwtReplayStore}; give no `clientSecret` beside it.
   */
  readonly jwks?: Types.JsonObject;
  /** The sector of the client's pairwise subjects, by this URL's host; trusted, not fetched. */
  readonly sectorIdentifierUri?: string;
  /** Exact-match URIs the user may be sent to after a logout the client asked for. */
  readonly postLogoutRedirectUris?: readonly string[];
  /** An https URL told when a session ends; trusted, but posted to under the sender's policy. */
  readonly backchannelLogoutUri?: string;
  /** What the user's browser loads in an iframe as its session ends (Front-Channel Logout). */
  readonly frontchannelLogoutUri?: string;
  /** Have that request carry `iss` and `sid`. */
  readonly frontchannelLogoutSessionRequired?: boolean;
  /**
   * Require a DPoP proof on this client's token requests (RFC 9449 §5.2).
   * Needs an {@link OidcJwtReplayStore}.
   */
  readonly dpopBoundAccessTokens?: boolean;
  /**
   * The grants the client may use (default `authorization_code` and
   * `refresh_token`): name `client_credentials` or token exchange to allow it.
   */
  readonly grantTypes?: ReadonlyArray<OidcGrantType>;
  /** Space-separated scopes the client is held to; default any it may be granted. */
  readonly scope?: string;
  /**
   * The response types the client may use (default `code`). Any other needs
   * `OidcProviderConfig.legacyResponseTypes`, or the build dies.
   */
  readonly responseTypes?: ReadonlyArray<OidcResponseType>;
}

/**
 * How an access token reached a protected resource: its `Authorization`
 * scheme and, under `DPoP`, the request's proof (RFC 9449 §7).
 */
export interface OidcTokenPresentation {
  readonly scheme: "Bearer" | "DPoP";
  /** The request's `DPoP` header. */
  readonly dpopProof?: string;
}

/** What a protected resource learns of an access token it accepted. */
export interface OidcAccessTokenInfo {
  /**
   * The user the token acts for; `None` for a client's own token
   * (`client_credentials`). {@link accessTokenPrincipal} answers either.
   */
  readonly userId: Option.Option<string>;
  readonly clientId: string;
  readonly scopes: readonly string[];
  /** The resource the token is for (RFC 8707). */
  readonly audience: string;
  readonly expiresAt: DateTime.Utc;
  /** Who acts for the token's subject (RFC 8693 §4.1), after an exchange that named an actor. */
  readonly act: Option.Option<OidcActClaim>;
}

/**
 * Who an accepted access token acts for: `User::"<user id>"`, or for a client's
 * own token `OidcClient::"<client id>"`. Its credential class is `"machine"`
 * either way.
 */
export const accessTokenPrincipal = (
  info: Pick<OidcAccessTokenInfo, "userId" | "clientId">,
): Entity.EntityRef =>
  Exchange.principalOf({
    clientId: info.clientId,
    ...definedKeys({ userId: Option.getOrUndefined(info.userId) }),
  });

/** The request a protected resource is answering, for {@link OidcProviderService}'s `verifyAccessToken`. */
export interface OidcResourceRequest {
  /** The resource the request is for: one of `config.resources`. */
  readonly resource: string;
  /** The request's method and URL, which a DPoP proof must name (RFC 9449 §4.3). */
  readonly method: string;
  readonly url: string;
  readonly presentation?: OidcTokenPresentation;
}

/**
 * The `jti`s of single-use JWTs the provider has accepted (the `private_key_jwt`
 * client assertions of RFC 7523 §3 and the DPoP proofs of RFC 9449 §11.1),
 * each kept until its JWT expires, under a digest key. Providing it turns
 * `private_key_jwt` and DPoP on.
 *
 * `claim` is insert-if-absent: `true` when the key was not yet recorded,
 * `false` for a replay. Implement it as one `INSERT ... ON CONFLICT DO
 * NOTHING` (or a conditional put), never a read followed by a write; a
 * record past its `expiresAt` counts as absent.
 */
export class OidcJwtReplayStore extends Context.Service<
  OidcJwtReplayStore,
  {
    readonly claim: (record: {
      readonly key: string;
      readonly expiresAt: DateTime.Utc;
    }) => Effect.Effect<boolean, AuthError>;
  }
>()("@effect-auth/OidcJwtReplayStore") {}

/**
 * In-memory {@link OidcJwtReplayStore}. Single-process only: behind a
 * load balancer a replay could land on another instance.
 */
export const memoryOidcJwtReplayStore = (): typeof OidcJwtReplayStore.Service => {
  const records = MutableHashMap.empty<string, DateTime.Utc>();
  const prune = amortizedPrune(records);
  return {
    claim: ({ key, expiresAt }) =>
      Effect.flatMap(DateTime.now, (now) =>
        Effect.sync(() => {
          prune((stored) => DateTime.isGreaterThan(now, stored));
          if (
            Option.exists(MutableHashMap.get(records, key), (stored) =>
              DateTime.isLessThanOrEqualTo(now, stored),
            )
          ) {
            return false;
          }
          MutableHashMap.set(records, key, expiresAt);
          return true;
        }),
      ),
  };
};

/** Configuration for {@link make}. */
export interface OidcProviderConfig {
  /**
   * Issuer identifier: the external base URL where the auth handler is
   * mounted (e.g. `https://app.example.com/api/auth`). Used as the `iss`
   * claim and to derive the discovery document endpoints.
   */
  readonly issuer: string;
  /**
   * Where to redirect a request whose user must sign in. It gets the URL to
   * return to as `redirect_to`, and, when the client sent them, `login_hint`,
   * `acr_values` and `ui_locales`. A `prompt` parameter says what the client
   * asked for: `login` (ask for credentials even with a session),
   * `select_account` or `create` (show registration). The page must answer
   * `login` with a new sign-in or a re-authentication: returning on the old
   * session sends the user back.
   */
  readonly loginPage: string;
  /**
   * The ID token's `amr` (RFC 8176) and `acr` for a session signed in with
   * `methods` (`Reauthentication.ProofMethod`). The default maps passwords to
   * `pwd`, passkeys to `pop`, client certificates to `sc`, codes to `otp` and
   * a second factor to `mfa` as well, and sets no `acr`.
   */
  readonly assurance?: (methods: ReadonlyArray<string>) => {
    readonly amr: ReadonlyArray<string>;
    readonly acr?: string;
  };
  /**
   * The user's `profile` claims beyond `name` and `picture`, which default to
   * the user's `name` and `image` and which it may replace. The client gets
   * them from userinfo with the `profile` scope, or one by one through the
   * `claims` parameter. Leave out what the user has no value for.
   */
  readonly profileClaims?: (user: Types.User) => OidcProfileClaims;
  /**
   * Put the claims of the `profile` and `email` scopes in every ID token.
   * Default `false`: as OIDC Core §5.4 has it, a client that also gets an
   * access token reads them from userinfo, or asks for them in the ID token
   * with the `claims` parameter. `response_type=id_token` always carries them.
   */
  readonly idTokenScopeClaims?: boolean;
  /**
   * Consent page URL. Authorization requests that need consent redirect here
   * with `consent_code`, `client_id`, `client_name`, `redirect_uri`, `scope`,
   * `state` when given, and `dynamic_client=true` for a dynamically
   * registered client; the page posts the user's decision to the consent
   * endpoint. `resource`, when the request names one (RFC 8707), is the
   * server the token will be for: show it beside the scopes. `client_name` is
   * the client's own choice, so the page must show `redirect_host` (the host
   * of `redirect_uri`, where the code will go), say so when `localhost_redirect=true` (a loopback address, this device),
   * and should flag a dynamic client. A client known by its metadata document
   * adds `metadata_document=true` and `client_host`. The page must refuse to
   * be framed (`Content-Security-Policy: frame-ancestors 'none'`). When
   * unset, requests requiring consent are answered with an
   * `error=consent_required` redirect.
   */
  readonly consentPage?: string;
  /**
   * Give each client its own `sub` for a user (OIDC Core §8.1), so clients
   * can't match users between them: in ID tokens, userinfo and introspection.
   * Clients on one https redirect host, or one `sector_identifier_uri` host,
   * share it. Omitted, `sub` is the user id. `verifyAccessToken` answers the
   * user id either way.
   *
   * Turning this on, off, or changing `secret` changes every `sub`, which
   * clients see as new users. So the secret (at least 32 bytes) is its own,
   * not the root secret, which is meant to be rotated.
   */
  readonly pairwiseSubjects?: { readonly secret: Redacted.Redacted };
  /**
   * Decides each RFC 8693 token exchange; without it every one is refused. The
   * principal is the calling client (`OidcClient::"<client id>"`), the action
   * `oauth:token-exchange` and the resource the audience asked for
   * (`OidcResource::"<uri>"`). The context holds `scopes`, `subject` (the user
   * or client the token acts for), `subjectClient` (whom it was issued to),
   * `subjectBound` (whether the subject token is DPoP-bound), `subjectKeyProved`
   * (whether this request's DPoP proof is by that key) and, when there is one,
   * `subjectAudience` and `actor`. Combine several rules with `Policy.all`.
   */
  readonly tokenExchangePolicy?: Policy.Policy;
  /** Authorization code lifetime (a number is milliseconds; default `"10 minutes"`). */
  readonly codeExpiresIn?: Duration.Input;
  /** Access token lifetime (a number is milliseconds; default `"1 hour"`). */
  readonly accessTokenExpiresIn?: Duration.Input;
  /** Refresh token lifetime (a number is milliseconds; default `"30 days"`). */
  readonly refreshTokenExpiresIn?: Duration.Input;
  /** Scopes clients may request (default: `openid profile email offline_access`). */
  readonly allowedScopes?: readonly string[];
  /**
   * Require PKCE from confidential clients too (default: `true`). Public
   * clients always need it. Set `false` only for a confidential client that
   * cannot send a `code_challenge`.
   */
  readonly requirePKCE?: boolean;
  /** Statically configured first-party clients (consent skipped by default). */
  readonly trustedClients?: readonly TrustedOidcClient[];
  /**
   * Enable RFC 7591 dynamic client registration (and, unless disabled, the
   * RFC 7592 management endpoints). Omit to keep `POST /register` unmounted.
   */
  readonly dynamicRegistration?: OidcDynamicRegistrationConfig;
  /**
   * The protected resources (RFC 8707) a client may ask an access token for
   * with `resource`, each an absolute URI without a fragment, such as an MCP
   * server's URL. A token asked for one is audience-restricted to it: the
   * resource checks it with `verifyAccessToken`, and userinfo refuses it. A
   * `resource` not listed is refused with `invalid_target`. Omitted, the
   * parameter is ignored and every token is for userinfo alone.
   *
   * An entry given as an {@link OidcProtectedResource} also lists the scopes
   * that resource defines (for example `site:read`). Such a scope is accepted
   * only in a request that names that resource, and needs no `openid`.
   */
  readonly resources?: ReadonlyArray<string | OidcProtectedResource>;
  /**
   * Turn on token introspection (RFC 7662, `POST /oauth2/introspect`) for the
   * listed clients, so a protected resource in another process verifies an
   * access token without the token store. The answer is read from the store
   * on every call, so a revoked token is inactive at once. Omitted, the
   * endpoint refuses every caller.
   */
  readonly introspection?: OidcIntrospectionConfig;
  /**
   * Accept Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document,
   * MCP 2026-07-28's preferred registration): a `client_id` that is an https
   * URL with a path is fetched, checked and cached, with no registration.
   * Off unless set; needs an `HttpClient` in context.
   */
  readonly clientIdMetadataDocuments?: OidcClientIdMetadataDocumentConfig;
  /**
   * Turn on logout: the end-session endpoint (`/oauth2/end-session`,
   * RP-Initiated Logout) and, with an `OidcSessionClientStore` and an
   * `HttpClient` or `OidcLogoutSender` in context, Back-Channel Logout, which
   * also needs `Plugins.OidcLogoutPlugin` among the app's hooks to hear of
   * sessions ending. Omitted, the endpoint is a `404`.
   */
  readonly logout?: OidcLogoutConfig;
  /**
   * Turn on OpenID Connect Session Management: authorization responses carry
   * a `session_state`, and a client polls `/oauth2/check-session` in a hidden
   * iframe to hear that the user signed out or changed. Off by default, and
   * unreliable: the iframe reads the provider's cookie as a third party, which
   * Safari and Firefox block and Chrome may. Prefer Back-Channel Logout.
   * Needs an `https` issuer, since browsers send such a cookie only over TLS.
   */
  readonly sessionManagement?: boolean;
  /**
   * Turn on pushed authorization requests (RFC 9126): a client posts its
   * request to `POST /oauth2/par` and sends the browser with a `request_uri`
   * alone. Needs an `OidcPushedRequestStore`. Omitted, the endpoint is a `404`.
   */
  readonly par?: OidcParConfig;
  /**
   * Turn on the implicit and hybrid response types (`id_token`,
   * `id_token token`, `code id_token`, `code token`, `code id_token token`),
   * answered in the URL's fragment, for the clients whose `responseTypes` name
   * them. Off by default, and best left off: OAuth 2.1 drops them and RFC 9700
   * advises against them, since a token in a front-channel response can leak
   * or be injected. Use `code` with PKCE unless a client can't.
   */
  readonly legacyResponseTypes?: boolean;
  /**
   * Accept `response_mode=form_post`, for any response type: the browser posts
   * the response to the redirect URI, so it stays out of URLs, histories and
   * logs. After a consent page, that page posts it (`formPost` in the answer to
   * the consent). Off by default.
   */
  readonly formPostResponseMode?: boolean;
  /**
   * Let browsers sign users in to clients through their own account chooser
   * (FedCM), with an ID token the client's page gets from
   * `navigator.credentials.get()`. The prompt records the user's consent, for
   * the fields it named. Needs an https issuer, a `loginPage` on its origin and
   * an `OidcConsentStore` with `listByUserId`. Off unless set. The browser
   * reads `/.well-known/web-identity` at the root of the registrable domain,
   * so route that URL to the auth handler.
   */
  readonly fedCm?: OidcFedCmConfig;
  /**
   * `"fapi2"` holds every client to the authorization-server rules of the FAPI
   * 2.0 Security Profile: pushed requests only (`par` is on whether set or
   * not), `private_key_jwt` with the issuer as `aud`, DPoP-bound tokens, ES256
   * and EdDSA proofs and assertions, codes for at most 60 seconds (their
   * default then) and refresh tokens that are not rotated. A configuration
   * that contradicts it dies at build.
   */
  readonly profile?: "default" | "fapi2";
}

/** How the provider takes pushed authorization requests. */
export interface OidcParConfig {
  /** Refuse an authorization request that was not pushed (default `false`; `true` under `"fapi2"`). */
  readonly required?: boolean;
  /**
   * How long the client has to send the browser with a `request_uri` (default
   * `"60 seconds"`, under 10 minutes). A user it sends to sign in has an hour more.
   */
  readonly requestUriLifetime?: Duration.Input;
}

/** How the provider trusts and caches Client ID Metadata Documents. */
export interface OidcClientIdMetadataDocumentConfig {
  /**
   * Hosts whose documents are accepted (`URL.host`, port included). Omitted,
   * any https host the outbound URL policy allows is accepted, and each
   * first fetch from a host is logged as a warning.
   */
  readonly allowedHosts?: ReadonlyArray<string>;
  /** Largest document read, in bytes (default 5120). */
  readonly maxBytes?: number;
  /** Cache lifetime for a document with no `Cache-Control: max-age` (default `"5 minutes"`). */
  readonly defaultMaxAge?: Duration.Input;
  /** Longest a document is cached, whatever it says (default `"1 day"`). */
  readonly maxAge?: Duration.Input;
  /** How long a refused document is remembered (default `"1 minute"`). */
  readonly refusalMaxAge?: Duration.Input;
  /** Most documents cached at once (default 1000). */
  readonly capacity?: number;
}

/**
 * A protected resource (RFC 8707) with the scopes it defines, such as an MCP
 * server. A client asks for its scopes together with `resource={uri}`.
 */
export interface OidcProtectedResource {
  /** The resource's absolute URI, without a fragment. */
  readonly uri: string;
  /**
   * The scopes this resource defines. Each is accepted only in a request
   * naming this resource, and must not also be one of `allowedScopes`.
   */
  readonly scopes: readonly string[];
}

/**
 * Acts as an OpenID Connect identity provider: client registration (including RFC 7591 dynamic registration), the authorization-code flow with PKCE and consent, the token and userinfo endpoints, and discovery metadata.
 *
 * Under `logout`, an `OidcSessionClientStore` turns on Back-Channel Logout.
 *
 * Requires `OidcClientStore`, `OidcCodeStore`, `OidcConsentStore`, `OidcTokenStore`, `JwtService`, `UserStore` and `IdentifierStore`. An `OidcJwtReplayStore` turns on `private_key_jwt` client authentication, and an `HttpClient` lets such a client register a `jwks_uri`.
 */
export class OidcProviderService extends Context.Service<
  OidcProviderService,
  {
    /**
     * Register a client application. Generates the `client_id` and — for `web`
     * (confidential) clients — a secret returned in plaintext exactly once.
     * Gate this behind an admin check at the HTTP layer.
     */
    readonly registerClient: (
      input: RegisterOidcClientInput,
      registrarUserId?: string,
    ) => Effect.Effect<RegisteredOidcClient, OidcProviderError | AuthError>;

    /**
     * RFC 7591 dynamic client registration. Validates the metadata, runs the
     * configured policy, and issues a `client_id` (plus a secret for
     * confidential clients) and an RFC 7592 registration access token.
     *
     * Unlike {@link registerClient} this is reachable by anonymous callers, so
     * it is only served when `dynamicRegistration` is configured and is gated
     * by the optional initial access token, the policy hook, and the HTTP
     * layer's per-IP rate limit.
     */
    readonly registerDynamicClient: (
      metadata: OidcClientMetadata,
      options?: { readonly initialAccessToken?: string },
    ) => Effect.Effect<DynamicallyRegisteredOidcClient, OidcRegistrationError | AuthError>;

    /** RFC 7592 read: the client behind a registration access token. */
    readonly readDynamicClient: (
      clientId: string,
      registrationAccessToken: string,
    ) => Effect.Effect<OidcClient, OidcRegistrationError | AuthError>;

    /**
     * RFC 7592 update: replace a dynamically registered client's metadata.
     * The metadata is validated and policy-checked exactly as at registration;
     * the client secret and registration access token are left untouched.
     */
    readonly updateDynamicClient: (
      clientId: string,
      registrationAccessToken: string,
      metadata: OidcClientMetadata,
    ) => Effect.Effect<OidcClient, OidcRegistrationError | AuthError>;

    /** RFC 7592 delete: deregister a dynamically registered client. */
    readonly deleteDynamicClient: (
      clientId: string,
      registrationAccessToken: string,
    ) => Effect.Effect<void, OidcRegistrationError | AuthError>;

    /** Whether (and how) dynamic registration is served. */
    readonly dynamicRegistration: OidcDynamicRegistrationInfo;

    /** Look up a client (trusted config clients first, then the store). */
    readonly getClient: (clientId: string) => Effect.Effect<Option.Option<OidcClient>, AuthError>;

    /** List registered clients (store-backed only). */
    readonly listClients: Effect.Effect<ReadonlyArray<OidcClient>, AuthError>;

    /** Update a registered client. Trusted config clients cannot be updated. */
    readonly updateClient: (
      clientId: string,
      input: UpdateOidcClientInput,
    ) => Effect.Effect<OidcClient, OidcProviderError | AuthError>;

    /** Delete a registered client. */
    readonly deleteClient: (clientId: string) => Effect.Effect<void, OidcProviderError | AuthError>;

    /**
     * Process an authorization request for an authenticated user. Fails with
     * {@link OidcProviderError} only for errors that must NOT redirect back to
     * the client (unknown client, unregistered `redirect_uri`); every other
     * outcome is a redirect (code, consent page, login page, or spec error).
     *
     * `prompt`, `max_age` and `id_token_hint` are judged against
     * `request.authentication`. A request that needs a new sign-in goes to the
     * login page once: the resumed request carries a single-use `interaction`,
     * and a proof made since it was issued satisfies the request.
     *
     * An impersonation session in context (`Impersonation.guardCurrentSession`)
     * is refused with `ImpersonationForbiddenError`: a code would hand a client
     * tokens and a consent that outlive the impersonation.
     */
    readonly authorize: (
      user: Types.User,
      request: OidcAuthorizeRequest | OidcPushedAuthorizeRequest,
    ) => Effect.Effect<
      OidcAuthorizeResult,
      OidcProviderError | AuthError | ImpersonationForbiddenError
    >;

    /**
     * Answer an authorization request with nobody signed in: the login page,
     * or, under `prompt=none`, `login_required` for a registered client.
     */
    readonly authorizeAnonymous: (
      request: OidcAuthorizeRequest | OidcPushedAuthorizeRequest,
    ) => Effect.Effect<OidcAuthorizeResult, OidcProviderError | AuthError>;

    /** Whether `config.par` (or `profile: "fapi2"`) turned pushed requests on. */
    readonly parEnabled: boolean;

    /**
     * Take an authorization request from the client itself (RFC 9126), checked
     * as {@link authorize} would. The `request_uri` answered is spent when the
     * user's grant (or refusal of consent) is made, not when a page loads.
     */
    readonly pushAuthorizationRequest: (
      request: OidcPushRequest,
    ) => Effect.Effect<OidcPushResult, OidcTokenError | AuthError>;

    /**
     * Resolve a pending consent request. Accepting records the consent and
     * issues what the request's response type names; denying answers
     * `error=access_denied`. A `formPost` is for the consent page to post. The
     * `userId` must match the pending request. An impersonation session in
     * context is refused, as in {@link authorize}. `browserState` is as in an
     * authorization request.
     */
    readonly consent: (
      userId: string,
      consentCode: string,
      accept: boolean,
      browserState?: string,
    ) => Effect.Effect<
      { readonly redirectTo: string; readonly formPost?: OidcFormPost },
      OidcProviderError | AuthError | ImpersonationForbiddenError
    >;

    /**
     * Token endpoint: `authorization_code` (with PKCE verification) and
     * `refresh_token` (rotating) grants. Client authentication accepts a
     * secret for confidential clients; public clients must present a PKCE
     * verifier instead.
     *
     * A confidential client registered for it also gets `client_credentials`
     * (a token of its own) and token exchange (RFC 8693): a narrower token for
     * one of `config.resources`, traded for an access token of this provider
     * where `config.tokenExchangePolicy` allows. An exchanged token expires no
     * later than the one it came from and is refused once that one is revoked.
     */
    readonly token: (
      request: OidcTokenRequest,
    ) => Effect.Effect<OidcTokenResult, OidcTokenError | AuthError>;

    /**
     * Revocation endpoint (RFC 7009): end an access or refresh token the
     * authenticated client holds, and every token of its grant family with it.
     * A token the server does not know, or one issued to another client,
     * succeeds and revokes nothing, so the answer reveals nothing about it.
     */
    readonly revoke: (
      request: OidcRevocationRequest,
    ) => Effect.Effect<void, OidcTokenError | AuthError>;

    /**
     * Introspection endpoint (RFC 7662): whether an access token is active,
     * for a confidential client `config.introspection` lists. `None` is
     * `{ "active": false }`: unknown, expired, revoked, a refresh token, a
     * token whose client or user is no longer active, or, with
     * `resourceRequest`, any refusal `verifyAccessToken` would give.
     */
    readonly introspect: (
      request: OidcIntrospectionRequest,
    ) => Effect.Effect<Option.Option<OidcIntrospection>, OidcTokenError | AuthError>;

    /**
     * Resolve the standard claims for an access token
     * (`sub` always; `email`/`email_verified` with the `email` scope;
     * `name`/`picture` with the `profile` scope). A DPoP-bound token is
     * accepted only under the `DPoP` scheme with a fresh proof by its key,
     * and an unbound one only as a bearer token (RFC 9449 §7.1); the
     * presentation defaults to `Bearer`. A DPoP proof names `method`, the
     * request's (default `GET`).
     */
    readonly userinfo: (
      accessToken: string,
      presentation?: OidcTokenPresentation,
      method?: "GET" | "POST",
    ) => Effect.Effect<Types.JsonObject, OidcProviderError | AuthError>;

    /**
     * Check an access token at the protected resource it was issued for (RFC
     * 8707): it must be unexpired, restricted to `request.resource`, presented
     * as it is bound (RFC 9449, a proof naming `request.method` and
     * `request.url`), and its client and user still active. A token for
     * another resource, or for none, is refused.
     */
    readonly verifyAccessToken: (
      accessToken: string,
      request: OidcResourceRequest,
    ) => Effect.Effect<OidcAccessTokenInfo, OidcProviderError | AuthError>;

    /** Whether `config.logout` turned the end-session endpoint on. */
    readonly logoutEnabled: boolean;

    /** Whether `config.sessionManagement` turned session management on. */
    readonly sessionManagementEnabled: boolean;

    /**
     * Judge a request to the end-session endpoint (RP-Initiated Logout §2) by
     * the browser's current session. Only an ID token issued for that very
     * session ends it unasked, and only with an ID token of its own does a
     * client get the user back, at a URI it registered. Any other request goes
     * to the logout page. The caller ends the session when told to, then
     * redirects.
     */
    readonly endSession: (
      request: OidcEndSessionRequest,
      current: Option.Option<OidcCurrentSession>,
    ) => Effect.Effect<OidcEndSessionResult, AuthError>;

    /**
     * The `frontchannel_logout_uri` of each client holding a grant from the
     * session, for the browser to load as it ends (Front-Channel Logout §3):
     * empty unless `config.logout.frontchannel`. Read it before ending the
     * session. A failure is logged and answers none.
     */
    readonly frontchannelLogouts: (
      current: OidcCurrentSession,
    ) => Effect.Effect<ReadonlyArray<string>>;

    /**
     * Tell the clients holding a grant from the ended sessions (Back-Channel
     * Logout §2.5), each once. Answers as soon as their records are taken; the
     * Logout Tokens go out through the `DeliveryScheduler`, and a client that
     * is slow or fails is logged. `Plugins.OidcLogoutPlugin` calls it.
     */
    readonly sessionsEnded: (event: SessionsEndedEvent) => Effect.Effect<void, AuthError>;

    /** The FedCM endpoints; `None` unless `config.fedCm` turned them on. */
    readonly fedCm: Option.Option<OidcFedCm>;

    /**
     * The issuer identifier, sent as `iss` on every authorization response
     * (RFC 9207) so a client with several authorization servers can tell
     * which one answered.
     */
    readonly issuer: string;

    /** The OpenID Provider Metadata document (OIDC Discovery). */
    readonly getMetadata: () => Types.JsonObject;

    /**
     * The OAuth 2.0 Authorization Server Metadata document (RFC 8414), served
     * at `/.well-known/oauth-authorization-server`. This is what MCP clients
     * fetch to discover the registration, authorization, and token endpoints.
     */
    readonly getAuthorizationServerMetadata: () => Types.JsonObject;

    /**
     * The login page URL for an unauthenticated authorization request, with the
     * original authorize URL attached as `redirect_to` so the app can resume
     * the flow after sign-in.
     */
    readonly loginRedirect: (returnTo: string) => string;
  }
>()("@effect-auth/OidcProviderService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: OidcProviderConfig) =>
    Layer.effect(OidcProviderService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

/** SHA-256 hex digest used for every OIDC secret at rest (tokens, codes, secrets). */
export const hashOidcSecret = hashToken;

/** Where an authorization response goes, how, and the client's `state` to hand back. */
interface ResponseTarget {
  readonly mode: OidcResponseMode;
  readonly redirectUri: string;
  readonly state?: string;
}

/**
 * An authorization response to the client's redirect URI, success or error,
 * carrying the issuer as `iss` (RFC 9207 §2) against mix-up attacks.
 */
const authorizationResponse = (
  issuer: string,
  { mode, redirectUri, state }: ResponseTarget,
  params: Readonly<Record<string, string>>,
) => Responses.deliver(mode, redirectUri, { ...params, ...definedKeys({ state }), iss: issuer });

/** RFC 8707 §2: a resource indicator is an absolute URI without a fragment. */
const isResourceUri = (uri: string): boolean =>
  URL.canParse(uri) && !uri.includes("#") && new URL(uri).protocol !== "";

const invalidRequest = (description: string) =>
  new OidcTokenError({ error: "invalid_request", description });

const invalidGrant = (description: string) =>
  new OidcTokenError({ error: "invalid_grant", description });

const invalidTarget = (description: string) =>
  new OidcTokenError({ error: "invalid_target", description });

const invalidToken = () =>
  new OidcProviderError({
    code: ErrorCode.OIDC_ACCESS_TOKEN_INVALID,
    message: "Invalid or expired access token",
  });

const isUnexpiredAccess = (record: OidcToken, now: DateTime.Utc): boolean =>
  record.kind === "access" && DateTime.isLessThanOrEqualTo(now, record.expiresAt);

/** An active token as introspection reports it. */
const introspection = (
  record: OidcToken,
  subject: string,
  act: Option.Option<OidcActClaim>,
): OidcIntrospection => ({
  userId: Option.fromUndefinedOr(record.userId),
  subject,
  clientId: record.clientId,
  scopes: record.scopes,
  audience: Option.fromUndefinedOr(record.audience),
  expiresAt: record.expiresAt,
  issuedAt: record.createdAt,
  tokenType: record.jkt === undefined ? "Bearer" : "DPoP",
  jkt: Option.fromUndefinedOr(record.jkt),
  act,
});

const exchangeError = (refusal: Exchange.Refusal) => new OidcTokenError(refusal);

/** Whether `client` may use `grantType`: one it registered for, else a code or a refresh. */
const mayUseGrant = (client: OidcClient, grantType: string): boolean =>
  client.grantTypes?.includes(grantType) ?? !Exchange.isMachineGrant(grantType);

const parseScopes = (scope = ""): readonly string[] => scope.split(" ").filter(String.isNonEmpty);

/** Scopes clients may request when `allowedScopes` isn't configured. */
export const DEFAULT_OIDC_SCOPES = ["openid", "profile", "email", "offline_access"] as const;

/** Whether a scope is about a user or their grant, which a client's own token has none of. */
const isUserScope = (scope: string): boolean =>
  DEFAULT_OIDC_SCOPES.some((userScope) => userScope === scope);

/** The shortest pairwise secret, in bytes. */
const MIN_PAIRWISE_SECRET_BYTES = 32;

/** The key of the configured pairwise subjects; a short secret dies at build. */
/** The `par` in force, and what it needs: on under the FAPI 2.0 profile whether set or not. */
const pushedRequestsOf = (config: OidcProviderConfig) =>
  Effect.gen(function* () {
    const fapi2 = config.profile === "fapi2";
    if (config.par === undefined && !fapi2) return Option.none();
    const lifetimeMs = yield* lifetime(
      "OidcProviderConfig.par.requestUriLifetime",
      "60 seconds",
      config.par?.requestUriLifetime,
    );
    if (lifetimeMs >= MAX_REQUEST_URI_LIFETIME_MS) {
      return yield* new OidcProviderConfigError({
        message: "OidcProviderConfig.par.requestUriLifetime must be under 10 minutes",
      });
    }
    const store = yield* Effect.serviceOption(Pushed.OidcPushedRequestStore);
    if (Option.isNone(store)) {
      return yield* new OidcProviderConfigError({
        message: "Pushed authorization requests need an OidcPushedRequestStore",
      });
    }

    return Option.some({
      store: store.value,
      lifetimeMs,
      required: config.par?.required ?? fapi2,
    });
  }).pipe(Effect.orDie);

/** What the profile sets: how clients may sign assertions and DPoP proofs, and a code's default lifetime. */
const profileRules = (fapi2: boolean) =>
  fapi2
    ? {
        assertionAlgorithms: Pushed.FAPI2_ALGORITHMS,
        proofAlgorithms: Pushed.FAPI2_ALGORITHMS,
        defaultCodeLifetime: Pushed.FAPI2_CODE_LIFETIME_MS,
      }
    : {
        assertionAlgorithms: ClientAssertion.CLIENT_ASSERTION_ALGORITHMS,
        proofAlgorithms: Dpop.DPOP_ALGORITHMS,
        defaultCodeLifetime: "10 minutes" as const,
      };

/** Die unless `config` can hold to the profile it names. */
const checkProfile = (
  config: OidcProviderConfig,
  facts: Omit<
    Pushed.Fapi2Facts,
    "requirePKCE" | "legacyResponseTypes" | "clientsWithoutKeys" | "plainHttpRedirect"
  >,
) => {
  const clients = config.trustedClients ?? [];
  const problems =
    config.profile === "fapi2"
      ? Pushed.fapi2Problems({
          ...facts,
          requirePKCE: config.requirePKCE ?? true,
          legacyResponseTypes: config.legacyResponseTypes ?? false,
          clientsWithoutKeys: Array.filter(clients, (client) => client.jwks === undefined).map(
            (client) => client.clientId,
          ),
          plainHttpRedirect: Array.some(clients, (client) =>
            Array.some(
              client.redirectUris,
              (uri) => /^http:/i.test(uri) && !isAllowedRedirectUri(uri),
            ),
          ),
        })
      : [];
  return Array.isReadonlyArrayEmpty(problems)
    ? Effect.void
    : Effect.die(
        new OidcProviderConfigError({
          message: `OidcProviderConfig.profile "fapi2" does not allow: ${problems.join("; ")}`,
        }),
      );
};

/** What `config` lets the authorization endpoint answer; dies for a client that names more. */
const responseSupport = (config: OidcProviderConfig) => {
  const support: Responses.Support = {
    legacy: config.legacyResponseTypes ?? false,
    formPost: config.formPostResponseMode ?? false,
  };
  const beyond = Array.findFirst(
    config.trustedClients ?? [],
    (client) => !support.legacy && Array.some(client.responseTypes ?? [], Responses.isLegacy),
  );
  return Option.match(beyond, {
    onNone: () => Effect.succeed(support),
    onSome: (client) =>
      Effect.die(
        new OidcProviderConfigError({
          message: `The responseTypes of client ${client.clientId} need OidcProviderConfig.legacyResponseTypes`,
        }),
      ),
  });
};

const pairwiseKeyOf = (pairwise: OidcProviderConfig["pairwiseSubjects"]) =>
  Effect.gen(function* () {
    if (pairwise === undefined) return Option.none<Mac.Key>();
    const secret = new TextEncoder().encode(Redacted.value(pairwise.secret));
    if (secret.length < MIN_PAIRWISE_SECRET_BYTES) {
      return yield* new OidcProviderConfigError({
        message: `pairwiseSubjects.secret must be at least ${MIN_PAIRWISE_SECRET_BYTES} bytes`,
      });
    }

    return Option.some(yield* hmacKey("sha384", secret));
  }).pipe(Effect.orDie);

/** How long a user sent to sign in has to come back before they are asked again. */
const SIGN_IN_LIFETIME_MS = 60 * 60 * 1000;

/** RFC 9126 §2.2 and FAPI 2.0 §5.3.2.2: a `request_uri` lives less than this. */
const MAX_REQUEST_URI_LIFETIME_MS = 10 * 60 * 1000;

/** The parameters of `request`, as the authorization endpoint takes them. */
const authorizeParameters = (request: OidcAuthorizeRequest): Record<string, string> =>
  definedKeys({
    response_type: request.responseType,
    response_mode: request.responseMode,
    client_id: request.clientId,
    redirect_uri: request.redirectUri,
    scope: request.scope,
    state: request.state,
    code_challenge: request.codeChallenge,
    code_challenge_method: request.codeChallengeMethod,
    nonce: request.nonce,
    prompt: request.prompt,
    claims: request.claims,
    max_age: request.maxAge?.toString(),
    id_token_hint: request.idTokenHint,
    login_hint: request.loginHint,
    acr_values: request.acrValues,
    ui_locales: request.uiLocales,
    resource: request.resource,
    dpop_jkt: request.dpopJkt,
  });

/** The scopes a grant needs consent for: its own, and those covering the claims it asked for. */
const consentScopesOf = (grant: Pick<OidcAuthorizationCode, "scopes" | "claims">) =>
  Array.dedupe([
    ...grant.scopes,
    ...Claims.scopesOfClaims([...(grant.claims?.idToken ?? []), ...(grant.claims?.userinfo ?? [])]),
  ]);

/** What a code is issued with; the provider adds the rest. */
type CodeFields = Omit<OidcAuthorizationCode, "codeHash" | "kind" | "expiresAt" | "createdAt">;

/** The sign-in's ID token claims. */
const authenticationClaims = ({ acr, amr, authTime }: OidcAuthentication) => ({
  auth_time: Math.floor(DateTime.toEpochMillis(authTime) / 1000),
  ...(amr !== undefined && { amr }),
  ...(acr !== undefined && { acr }),
});

/** `url`, absolute or an absolute path, with `interaction` set. */
const withInteraction = (url: string, base: string, interaction: string): string => {
  const resumed = new URL(url, base);
  resumed.searchParams.set("interaction", interaction);
  return URL.canParse(url) ? resumed.toString() : `${resumed.pathname}${resumed.search}`;
};

/**
 * What `request` asks to be handed, or the error for a kind of request the
 * provider, or this client's registration, doesn't cover.
 */
const readResponseType = (
  support: Responses.Support,
  client: OidcClient,
  request: OidcAuthorizeRequest,
): Result.Result<OidcResponseType, string> => {
  // Ignoring a request object would drop what it asks for (§6).
  if (request.request !== undefined) return Result.fail("request_not_supported");
  // One of the provider's own never gets here: it is read first.
  if (request.requestUri !== undefined) return Result.fail("request_uri_not_supported");
  return Result.flatMap(
    Result.fromOption(
      Option.filter(
        Responses.allowedType(support, client.responseTypes ?? ["code"], request),
        // The authorization endpoint sees no proof to bind a token to.
        (type) => !(client.dpopBoundAccessTokens === true && Responses.issuedBy(type).accessToken),
      ),
      () => "unsupported_response_type",
    ),
    (type) =>
      Responses.refusesMode(support, request) ||
      // OIDC Core §3.2.2.1 and §3.3.2.11: what stops an ID token being injected.
      (Responses.issuedBy(type).idToken && (request.nonce ?? "") === "")
        ? Result.fail("invalid_request")
        : Result.succeed(type),
  );
};

/** The `profile` scope's claims {@link OidcProviderConfig.profileClaims} may answer (OIDC Core §5.1). */
export type OidcProfileClaims = Claims.ProfileClaims;

/** A claim value released by the userinfo endpoint and the id_token profile claims. */
type OidcClaimValue = string | number | boolean;

const isTokenEndpointAuthMethod = (method: string): method is OidcTokenEndpointAuthMethod =>
  OIDC_TOKEN_ENDPOINT_AUTH_METHODS.some((supported) => supported === method);

const allowRegistration: OidcRegistrationDisposition = { allow: true };

const invalidDpopProof = (description: string) =>
  new OidcTokenError({ error: "invalid_dpop_proof", description });

const invalidClient = (description: string) =>
  new OidcTokenError({ error: "invalid_client", description });

/** Largest Client ID Metadata Document read by default, as the draft suggests. */
const DEFAULT_METADATA_DOCUMENT_BYTES = 5120;

/**
 * What a consent page must show about where the code goes: the redirect
 * URI's host, and whether it is this device (a loopback address).
 */
const redirectDisplay = (redirectUri: string): Record<string, string> =>
  Option.match(parseUrl(redirectUri), {
    onNone: () => ({}),
    onSome: (url) => ({
      redirect_host: url.host,
      ...(isLoopbackHost(url.hostname) && { localhost_redirect: "true" }),
    }),
  });
const isLoopbackHost = (hostname: string): boolean =>
  hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";

/** The scopes `consent` holds at `resource`. */
const grantedAt = (consent: OidcConsent, resource: string): readonly string[] =>
  Option.match(
    Array.findFirst(consent.resources ?? [], (granted) => granted.resource === resource),
    { onNone: () => [], onSome: (granted) => granted.scopes },
  );

/** The scopes `consent` covers in a request naming `resource`, or none. */
const coveredScopes = (consent: OidcConsent, resource: Option.Option<string>) =>
  Option.match(resource, {
    onNone: () => consent.scopes,
    onSome: (uri) => grantedAt(consent, uri),
  });

/**
 * `existing` with `scopes` granted at `resource`, so consent is asked once per
 * scope and resource.
 */
const withGrant = (
  existing: Option.Option<OidcConsent>,
  scopes: readonly string[],
  resource: Option.Option<string>,
): Pick<OidcConsent, "scopes" | "resources"> => {
  const held = Option.match(existing, {
    onNone: () => [],
    onSome: (oidcConsent) => oidcConsent.scopes,
  });
  const elsewhere = Option.match(existing, {
    onNone: () => [],
    onSome: (oidcConsent) => oidcConsent.resources ?? [],
  });
  const resources = Option.match(resource, {
    onNone: () => elsewhere,
    onSome: (uri) => [
      ...Array.filter(elsewhere, (granted) => granted.resource !== uri),
      {
        resource: uri,
        scopes: Array.dedupe([
          ...Option.match(existing, {
            onNone: () => [],
            onSome: (oidcConsent) => grantedAt(oidcConsent, uri),
          }),
          ...scopes,
        ]),
      },
    ],
  });
  return {
    scopes: Array.dedupe([...held, ...scopes]),
    ...(Array.isReadonlyArrayNonEmpty(resources) && { resources }),
  };
};

/** What the consent page shows about the client and where its code goes. */
const clientDisplay = (client: OidcClient, redirectUri: string) => ({
  ...redirectDisplay(redirectUri),
  ...(client.dynamicallyRegistered === true && { dynamic_client: "true" }),
  ...(client.metadataDocument === true && {
    metadata_document: "true",
    client_host: new URL(client.clientId).host,
  }),
});

/** The record of a client known by its metadata document; never stored. */
const metadataDocumentRecord = (
  document: MetadataDocument.FetchedDocument,
  normalized: NormalizedOidcClientMetadata,
  now: DateTime.Utc,
): OidcClient => ({
  clientId: document.clientId,
  name: normalized.clientName,
  redirectUris: normalized.redirectUris,
  type: normalized.tokenEndpointAuthMethod === "none" ? "native" : "web",
  skipConsent: false,
  disabled: false,
  metadata: document.display,
  createdAt: now,
  updatedAt: now,
  tokenEndpointAuthMethod: normalized.tokenEndpointAuthMethod,
  grantTypes: normalized.grantTypes,
  responseTypes: normalized.responseTypes,
  // Without a `scope`, the client may ask for any grantable scope.
  ...(document.scope !== undefined && { scope: normalized.scope }),
  ...definedKeys({
    jwks: normalized.jwks,
    jwksUri: normalized.jwksUri,
    applicationType: normalized.applicationType,
    postLogoutRedirectUris: normalized.postLogoutRedirectUris,
    backchannelLogoutUri: normalized.backchannelLogoutUri,
    frontchannelLogoutUri: normalized.frontchannelLogoutUri,
    frontchannelLogoutSessionRequired: normalized.frontchannelLogoutSessionRequired,
  }),
  metadataDocument: true,
});

/** Refuse a code bound to a DPoP key (RFC 9449 §10) without a proof by it. */
const requireCodeKey = (record: OidcAuthorizationCode, jkt: Option.Option<string>) =>
  record.dpopJkt === undefined || Option.contains(jkt, record.dpopJkt)
    ? Effect.void
    : Effect.fail(invalidDpopProof("The code is bound to another DPoP key"));

/**
 * Whether a grant comes with a refresh token: OIDC asks for one with
 * `offline_access`; a plain OAuth grant (no `openid`) gets one whenever the
 * client may refresh.
 */
const refreshTokenDue = (grant: {
  readonly scopes: ReadonlyArray<string>;
  readonly refreshGrantAllowed: boolean;
}): boolean =>
  grant.scopes.includes("offline_access") ||
  (!grant.scopes.includes("openid") && grant.refreshGrantAllowed);

/** The most keys a client may register inline. */
const MAX_CLIENT_KEYS = 10;

/** A client that authenticates itself: by a secret or by `private_key_jwt`. */
const isConfidential = (client: OidcClient): boolean =>
  client.clientSecretHash !== undefined || client.tokenEndpointAuthMethod === "private_key_jwt";

/** `new URL(uri)`, or `None` when the URL constructor throws. */
const parseUrl: (uri: string) => Option.Option<URL> = Option.liftThrowable(
  (uri: string) => new URL(uri),
);

/**
 * Validates that a redirect URI is either https or loopback http, without a
 * fragment. Blocks javascript:, data:, and non-loopback http URIs (RFC 8252
 * §7.3).
 */
const isAllowedRedirectUri = (uri: string): boolean => {
  const result = parseUrl(uri);
  if (Option.isNone(result)) return false;
  const parsed = result.value;
  // RFC 6749 §3.1.2: a redirection endpoint has no fragment.
  if (parsed.hash !== "" || uri.includes("#")) return false;
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol === "http:") {
    const hostname = parsed.hostname;
    return hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "localhost";
  }
  return false;
};

/**
 * A client's redirect URIs: each passing {@link isAllowedRedirectUri}, and at
 * least one unless its `grantTypes` leave the authorization code out.
 */
const checkRedirectUris = (
  uris: readonly string[],
  grantTypes: ReadonlyArray<string> = ["authorization_code"],
): Effect.Effect<void, OidcProviderError> => {
  if (Array.isReadonlyArrayEmpty(uris) && grantTypes.includes("authorization_code")) {
    return Effect.fail(
      new OidcProviderError({
        code: ErrorCode.OIDC_REDIRECT_URI_INVALID,
        message: "At least one redirect URI is required",
      }),
    );
  }
  const badUri = Array.findFirst(uris, (uri) => !isAllowedRedirectUri(uri));
  return Option.isSome(badUri)
    ? Effect.fail(
        new OidcProviderError({
          code: ErrorCode.OIDC_REDIRECT_URI_INVALID,
          message: `Redirect URI must be https or loopback http, without a fragment: ${badUri.value}`,
        }),
      )
    : Effect.void;
};

/**
 * Redirect-URI rule for dynamically registered clients: the {@link
 * isAllowedRedirectUri} https/loopback rule, optionally widened with
 * private-use URI schemes (RFC 8252 §7.1), and always rejecting a fragment
 * component (RFC 6749 §3.1.2).
 */
const isAllowedDynamicRedirectUri = (uri: string, extraSchemes: readonly string[]): boolean => {
  const result = parseUrl(uri);
  if (Option.isNone(result)) return false;
  const parsed = result.value;
  if (parsed.hash !== "") return false;
  const scheme = parsed.protocol.slice(0, -1).toLowerCase();
  if (extraSchemes.some((extraScheme) => extraScheme.toLowerCase() === scheme)) return true;
  return isAllowedRedirectUri(uri);
};

/** The loopback hosts RFC 8252 §7.3 allows over http. */
const isLoopbackRedirectHost = (hostname: string): boolean =>
  hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "localhost";

/**
 * A private-use scheme named after a domain (RFC 8252 §7.1): at least two
 * labels separated by `.`, so `javascript`, `data` and `file` never qualify.
 */
const isReverseDomainScheme = (scheme: string): boolean => {
  const [first = "", ...rest] = scheme.split(".");
  return (
    Array.isReadonlyArrayNonEmpty(rest) &&
    /^[a-z][a-z0-9-]*$/.test(first) &&
    // A domain label may start with a digit (`com.1example.app`).
    rest.every((label) => /^[a-z0-9][a-z0-9-]*$/.test(label))
  );
};

/**
 * The redirect-URI rule for a client that declared its `application_type`
 * (OIDC Dynamic Client Registration §2, RFC 8252 §7). Never a fragment.
 */
const isAllowedTypedRedirectUri = (
  uri: string,
  applicationType: OidcApplicationType,
  extraSchemes: readonly string[],
): boolean => {
  const result = parseUrl(uri);
  if (Option.isNone(result) || result.value.hash !== "" || uri.includes("#")) return false;
  const parsed = result.value;
  const scheme = parsed.protocol.slice(0, -1).toLowerCase();
  if (applicationType === "web") {
    return scheme === "https" && !isLoopbackRedirectHost(parsed.hostname);
  }
  if (scheme === "https") return true;
  if (scheme === "http") return isLoopbackRedirectHost(parsed.hostname);
  return (
    isReverseDomainScheme(scheme) ||
    extraSchemes.some((extraScheme) => extraScheme.toLowerCase() === scheme)
  );
};

const isApplicationType = (value: string): value is OidcApplicationType =>
  OIDC_APPLICATION_TYPES.some((type) => type === value);

/** What a refused redirect URI should have been, for the error description. */
const redirectRuleText = (applicationType: Option.Option<OidcApplicationType>): string =>
  Option.match(applicationType, {
    onNone: () => "redirect_uri must be https, loopback http, or a registered private-use scheme",
    onSome: (type) => REDIRECT_RULES[type],
  });

const REDIRECT_RULES: Record<OidcApplicationType, string> = {
  web: "a web client's redirect_uri must be https on a host other than a loopback one",
  native:
    "a native client's redirect_uri must be loopback http, https, or a reverse-domain private-use scheme",
};

/**
 * The redirect URIs a registration names, held to the rules of the
 * `application_type` it declares (OIDC Dynamic Client Registration §2), or to
 * the dynamic-registration rule when it declares none; answers the type.
 */
const checkRegisteredRedirectUris = (
  metadata: OidcClientMetadata,
  extraSchemes: ReadonlyArray<string>,
): Effect.Effect<Option.Option<OidcApplicationType>, OidcRegistrationError> =>
  Effect.gen(function* () {
    if (Array.isReadonlyArrayEmpty(metadata.redirectUris)) {
      return yield* new OidcRegistrationError({
        error: "invalid_redirect_uri",
        description: "At least one redirect_uri is required",
      });
    }
    const declared = metadata.applicationType;
    if (declared !== undefined && !isApplicationType(declared)) {
      return yield* invalidMetadata(`Unsupported application_type: ${declared}`);
    }
    const applicationType = Option.fromUndefinedOr(declared);
    const refused = (uri: string) =>
      Option.match(applicationType, {
        onNone: () => !isAllowedDynamicRedirectUri(uri, extraSchemes),
        onSome: (type) => !isAllowedTypedRedirectUri(uri, type, extraSchemes),
      });
    const badUri = Array.findFirst(metadata.redirectUris, refused);
    if (Option.isSome(badUri)) {
      return yield* new OidcRegistrationError({
        error: "invalid_redirect_uri",
        description: `${redirectRuleText(applicationType)}, without a fragment: ${badUri.value}`,
      });
    }
    const badLogoutUri = Array.findFirst(metadata.postLogoutRedirectUris ?? [], refused);
    if (Option.isSome(badLogoutUri)) {
      return yield* invalidMetadata(`Unacceptable post_logout_redirect_uri: ${badLogoutUri.value}`);
    }

    return applicationType;
  });

/**
 * The OIDC provider configuration an MCP server needs: PKCE enforced for every
 * client, dynamic client registration on, and the RFC 7592 management
 * endpoints available so a client can maintain its own registration.
 *
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Redacted } from "effect"
 * import { JwtService } from "@thomasfosterau/effect-auth/Jwt"
 * import { mcpProviderPreset, OidcProviderService } from "@thomasfosterau/effect-auth/OidcProvider"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * const config = mcpProviderPreset({
 *   issuer: "https://mcp.example.com/api/auth",
 *   loginPage: "https://mcp.example.com/login",
 *   consentPage: "https://mcp.example.com/consent",
 *   dynamicRegistration: {
 *     initialAccessToken: Redacted.make("example-initial-access-token"),
 *   },
 * })
 *
 * // The preset turns on PKCE and dynamic client management.
 * assert.equal(config.requirePKCE, true)
 * assert.equal(config.dynamicRegistration?.management, true)
 *
 * // The provider layer. It needs the app's OIDC client, code, token and consent
 * // stores and its user and identifier stores (here the in-memory reference
 * // stores), plus a JWT service for ID tokens.
 * export const oidcLayer = OidcProviderService.layer(config).pipe(
 *   Layer.provideMerge(JwtService.layer({ issuer: config.issuer })),
 *   Layer.provideMerge(Testing.memoryStores),
 * )
 *
 * // A client registers, and the provider stores it.
 * const program = Effect.gen(function* () {
 *   const provider = yield* OidcProviderService
 *   const { client, clientSecret } = yield* provider.registerClient({
 *     name: "Claude",
 *     redirectUris: ["https://claude.ai/api/mcp/auth_callback"],
 *   })
 *   assert.equal(client.name, "Claude")
 *   assert.ok(clientSecret !== undefined)
 * })
 *
 * await Effect.runPromise(program.pipe(Effect.provide(oidcLayer)))
 * ```
 *
 * Everything is overridable: the spread order keeps whatever the caller passes,
 * and `dynamicRegistration` is merged field-by-field so adding a `policy` or an
 * `initialAccessToken` does not drop the preset's defaults.
 */
export const mcpProviderPreset = (config: OidcProviderConfig): OidcProviderConfig => ({
  // MCP clients are public + PKCE; requiring it of confidential clients too
  // costs nothing and closes code-injection on any first-party client.
  requirePKCE: true,
  ...config,
  dynamicRegistration: {
    skipConsent: false,
    management: true,
    ...config.dynamicRegistration,
  },
});

/** The logout members of a client's registration. */
type LogoutMembers = Pick<
  NormalizedOidcClientMetadata,
  | "postLogoutRedirectUris"
  | "backchannelLogoutUri"
  | "backchannelLogoutSessionRequired"
  | "frontchannelLogoutUri"
  | "frontchannelLogoutSessionRequired"
>;

/** The logout members among `from`'s. */
const logoutMembers = (from: LogoutMembers): LogoutMembers =>
  definedKeys({
    postLogoutRedirectUris: from.postLogoutRedirectUris,
    backchannelLogoutUri: from.backchannelLogoutUri,
    backchannelLogoutSessionRequired: from.backchannelLogoutSessionRequired,
    frontchannelLogoutUri: from.frontchannelLogoutUri,
    frontchannelLogoutSessionRequired: from.frontchannelLogoutSessionRequired,
  });

/** Browsers send the state cookie to a client's iframe only over TLS. */
const checkSessionManagement = ({ issuer, sessionManagement }: OidcProviderConfig) =>
  sessionManagement === true && !issuer.startsWith("https://")
    ? Effect.die(
        new OidcProviderConfigError({
          message: "OidcProviderConfig.sessionManagement needs an https issuer",
        }),
      )
    : Effect.void;

/** The clients' records, without which Front-Channel Logout has nobody to tell. */
const logoutStore = (config: OidcLogoutConfig) =>
  Effect.serviceOption(OidcSessionClientStore).pipe(
    Effect.tap((store) =>
      config.frontchannel === true && Option.isNone(store)
        ? Effect.die(
            new OidcProviderConfigError({
              message: "OidcProviderConfig.logout.frontchannel needs an OidcSessionClientStore",
            }),
          )
        : Effect.void,
    ),
  );

/** The consent store FedCM lists a user's consents from; dies for a configuration it can't serve. */
const fedCmConsents = (config: OidcProviderConfig, store: typeof OidcConsentStore.Service) => {
  const { listByUserId } = store;
  const problem = FedCm.configProblem({
    issuer: config.issuer,
    loginPage: config.loginPage,
    fapi2: config.profile === "fapi2",
    listsConsents: listByUserId !== undefined,
  });
  return Option.isSome(problem) || listByUserId === undefined
    ? Effect.die(
        new OidcProviderConfigError({
          message: `OidcProviderConfig.fedCm ${Option.getOrElse(problem, () => "is misconfigured")}`,
        }),
      )
    : Effect.succeed({ ...store, listByUserId });
};

const invalidMetadata = (description: string) =>
  new OidcRegistrationError({ error: "invalid_client_metadata", description });

// -----------------------------------------------------------------------------
// Service implementation
// -----------------------------------------------------------------------------

export const make = (
  config: OidcProviderConfig,
): Effect.Effect<
  typeof OidcProviderService.Service,
  never,
  | OidcClientStore
  | OidcCodeStore
  | OidcConsentStore
  | OidcTokenStore
  | UserStore
  | IdentifierStore
  | JwtService
  | SecureRandom.SecureRandom
  | Digest.Digest
  | Mac.Mac
> =>
  Effect.gen(function* () {
    const hashSecret = yield* tokenHasher;
    const secretDigests = yield* tokenDigests;
    const matchesSecret = yield* tokenMatcher;
    const sha256Secret = yield* sha256TokenHasher;
    /** Constant-time equality of two strings, through their SHA-256 digests. */
    const secretEquals = (left: string, right: string): Effect.Effect<boolean> =>
      Effect.zipWith(sha256Secret(left), sha256Secret(right), constantTimeHashEqual);
    /** Every digest of each `prefix:<hash>` a record may have been keyed under. */
    const keyedDigests = (prefix: string, hashes: ReadonlyArray<string>) =>
      Effect.map(
        Effect.forEach(hashes, (hash) => secretDigests(`${prefix}:${hash}`), {
          concurrency: "unbounded",
        }),
        Array.flatten,
      );
    /**
     * The key of the record a rotated refresh token leaves: a digest of its own
     * digest, so it never collides with a live token and `consume` never takes it.
     */
    const rotationRecordKey = (tokenHash: string) => hashSecret(`rotated:${tokenHash}`);
    /** The stand-in a redeemed authorization code leaves for its replay check. */
    const spentCodeKey = (codeHash: string) => hashSecret(`spent-code:${codeHash}`);
    /** The family of every token an authorization code is redeemed for. */
    const codeFamily = (codeHash: string) => hashSecret(`code-family:${codeHash}`);
    const protectedResources = Array.map(config.resources ?? [], (entry): OidcProtectedResource =>
      Predicate.isString(entry) ? { uri: entry, scopes: [] } : entry,
    );
    const resources = Array.map(protectedResources, (protectedResource) => protectedResource.uri);
    const badResource = Array.findFirst(resources, (uri) => !isResourceUri(uri));
    if (Option.isSome(badResource)) {
      return yield* Effect.die(
        new OidcProviderConfigError({
          message: `OidcProviderConfig.resources must hold absolute URIs without a fragment: ${badResource.value}`,
        }),
      );
    }
    /** Every scope a configured resource defines. */
    const resourceScopes = Array.dedupe(
      Array.flatMap(protectedResources, (protectedResource) => protectedResource.scopes),
    );
    /** Whether `resource` names a configured protected resource. */
    const knownResource = (resource: string) => resources.includes(resource);
    const fapi2 = config.profile === "fapi2";
    const { assertionAlgorithms, defaultCodeLifetime, proofAlgorithms } = profileRules(fapi2);
    const codeExpiresIn = yield* lifetime(
      "OidcProviderConfig.codeExpiresIn",
      defaultCodeLifetime,
      config.codeExpiresIn,
    );
    const accessTokenExpiresIn = yield* lifetime(
      "OidcProviderConfig.accessTokenExpiresIn",
      "1 hour",
      config.accessTokenExpiresIn,
    );
    const refreshTokenExpiresIn = yield* lifetime(
      "OidcProviderConfig.refreshTokenExpiresIn",
      "30 days",
      config.refreshTokenExpiresIn,
    );
    const allowedScopes = config.allowedScopes ?? DEFAULT_OIDC_SCOPES;
    const clashingScope = Array.findFirst(resourceScopes, (resourceScope) =>
      allowedScopes.includes(resourceScope),
    );
    if (Option.isSome(clashingScope)) {
      return yield* Effect.die(
        new OidcProviderConfigError({
          message: `A resource scope must not also be in OidcProviderConfig.allowedScopes: ${clashingScope.value}`,
        }),
      );
    }
    /** Every scope a client can ever be granted: the provider's and the resources'. */
    const supportedScopes = [...allowedScopes, ...resourceScopes];
    /**
     * Whether a request may be granted `scopes` (non-empty): each is one of
     * `allowedScopes`, or is defined by the resource the request names.
     */
    const grantableScopes = (scopes: readonly string[], resource: Option.Option<string>) =>
      Array.isReadonlyArrayNonEmpty(scopes) &&
      scopes.every(
        (scope) =>
          allowedScopes.includes(scope) ||
          Array.some(
            protectedResources,
            (protectedResource) =>
              Option.contains(resource, protectedResource.uri) &&
              protectedResource.scopes.includes(scope),
          ),
      );
    const dcr = config.dynamicRegistration;
    const dynamicRegistration: OidcDynamicRegistrationInfo = {
      enabled: dcr !== undefined,
      management: dcr !== undefined && (dcr.management ?? true),
      rateLimit: dcr?.rateLimit ?? DEFAULT_OIDC_REGISTRATION_RATE_LIMIT,
    };

    /** Trusted config clients, normalized to the stored shape (secret hashed). */
    const trustedClients = HashMap.fromIterable<string, OidcClient>(
      yield* Effect.forEach(
        config.trustedClients ?? [],
        (trustedOidcClient) =>
          Effect.gen(function* () {
            const clientSecretHash =
              trustedOidcClient.clientSecret === undefined
                ? undefined
                : yield* hashSecret(Redacted.value(trustedOidcClient.clientSecret));

            return [
              trustedOidcClient.clientId,
              {
                clientId: trustedOidcClient.clientId,
                ...(clientSecretHash !== undefined && { clientSecretHash }),
                name: trustedOidcClient.name,
                redirectUris: trustedOidcClient.redirectUris,
                type: trustedOidcClient.type ?? "web",
                skipConsent: trustedOidcClient.skipConsent ?? true,
                disabled: false,
                metadata: {},
                createdAt: DateTime.makeUnsafe(0),
                updatedAt: DateTime.makeUnsafe(0),
                ...(trustedOidcClient.jwks !== undefined && {
                  jwks: trustedOidcClient.jwks,
                  tokenEndpointAuthMethod: "private_key_jwt" as const,
                }),
                ...(trustedOidcClient.dpopBoundAccessTokens === true && {
                  dpopBoundAccessTokens: true,
                }),
                ...(trustedOidcClient.sectorIdentifierUri !== undefined && {
                  sectorIdentifierUri: trustedOidcClient.sectorIdentifierUri,
                }),
                ...definedKeys({
                  postLogoutRedirectUris: trustedOidcClient.postLogoutRedirectUris,
                  backchannelLogoutUri: trustedOidcClient.backchannelLogoutUri,
                  frontchannelLogoutUri: trustedOidcClient.frontchannelLogoutUri,
                  frontchannelLogoutSessionRequired:
                    trustedOidcClient.frontchannelLogoutSessionRequired,
                  grantTypes: trustedOidcClient.grantTypes,
                  scope: trustedOidcClient.scope,
                  responseTypes: trustedOidcClient.responseTypes,
                }),
              } satisfies OidcClient,
            ] as const;
          }),
        { concurrency: "unbounded" },
      ),
    );

    const clientStore = yield* OidcClientStore;
    const codeStore = yield* OidcCodeStore;
    const consentStore = yield* OidcConsentStore;
    const tokenStore = yield* OidcTokenStore;
    const userStore = yield* UserStore;
    const identifierStore = yield* IdentifierStore;
    const jwt = yield* JwtService;
    const crypto = yield* SecureRandom.SecureRandom;
    const digest = yield* Digest.Digest;
    const mac = yield* Mac.Mac;
    const pairwiseKey = yield* pairwiseKeyOf(config.pairwiseSubjects);
    const replayStore = yield* Effect.serviceOption(OidcJwtReplayStore);
    // `jwks_uri` needs a client to fetch it; without one only inline `jwks` registers.
    const outbound = yield* Effect.serviceOption(HttpClient.HttpClient).pipe(
      Effect.flatMap(
        Option.match({
          onNone: () => Effect.succeedNone,
          onSome: (client) =>
            OutboundHttp.resolve(idpUrlPolicy(false)).pipe(
              Effect.provideService(HttpClient.HttpClient, client),
              Effect.asSome,
            ),
        }),
      ),
    );
    const pushedRequests = yield* pushedRequestsOf(config);
    const responses = yield* responseSupport(config);
    yield* checkProfile(config, {
      codeExpiresIn,
      parRequired: Option.exists(pushedRequests, ({ required }) => required),
      replayStore: Option.isSome(replayStore),
      idTokenAlgorithms: jwt.signingAlgorithms,
    });
    const authMethodsSupported = OIDC_TOKEN_ENDPOINT_AUTH_METHODS.filter((method) =>
      method === "private_key_jwt" ? Option.isSome(replayStore) : !fapi2,
    );
    const authorizationEndpoint = `${config.issuer}/oauth2/authorize`;
    const parEndpoint = `${config.issuer}/oauth2/par`;
    const tokenEndpoint = `${config.issuer}/oauth2/token`;
    const revocationEndpoint = `${config.issuer}/oauth2/revoke`;
    const introspectionEndpoint = `${config.issuer}/oauth2/introspect`;
    const introspectionClients = config.introspection?.clients ?? [];
    const userinfoEndpoint = `${config.issuer}/oauth2/userinfo`;

    const randomToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    const randomClientId = (): Effect.Effect<string> =>
      crypto.randomBytes(16).pipe(Effect.map(Hex.encode));

    /** SHA-256 digest of the PKCE code verifier, base64url-encoded. */
    const hashCodeVerifier = (verifier: string): Effect.Effect<string> =>
      digest
        .digest(Digest.sha256, new TextEncoder().encode(verifier))
        .pipe(Effect.map(Base64Url.encode));

    const getClient = (clientId: string) =>
      Effect.gen(function* () {
        const trusted = HashMap.get(trustedClients, clientId);
        if (Option.isSome(trusted)) return trusted;
        const stored = yield* clientStore.getByClientId(clientId);
        if (
          Option.isSome(stored) ||
          Option.isNone(metadataDocuments) ||
          !MetadataDocument.isMetadataDocumentUrl(clientId)
        ) {
          return stored;
        }
        const fetched = yield* Cache.get(metadataDocuments.value, clientId);

        return Option.map(fetched, ([client]) => client);
      });

    /** Create + persist an authorization-code (or pending-consent) record. */
    const issueCode = (kind: OidcAuthorizationCode["kind"], base: CodeFields) =>
      Effect.gen(function* () {
        const value = yield* randomToken();
        const now = yield* DateTime.now;
        yield* codeStore.create({
          ...base,
          codeHash: yield* hashSecret(value),
          kind,
          expiresAt: DateTime.add(now, { milliseconds: codeExpiresIn }),
          createdAt: now,
        });

        return value;
      });

    /**
     * The user a token is for, or `None` when they are gone or no longer in
     * good standing (banned, SCIM-deactivated). A user refused for their
     * standing has every OIDC token revoked, so a lapsed ban restores none.
     */
    const activeUser = (userId: string) =>
      Effect.gen(function* () {
        const user = yield* userStore.get(userId);
        if (Option.isNone(user)) return user;
        if (yield* isInGoodStanding(user.value)) return user;
        yield* tokenStore.deleteByUserId(userId);

        return Option.none();
      });

    /**
     * A rotated refresh token presented again is a replay: one of its holders
     * stole it, so the whole family goes (RFC 6819 §5.2.2.3), every access
     * token with it. The record lives in the store, so this holds across
     * restarts and instances.
     */
    const revokedFamilyKey = (familyId: string) => hashSecret(`revoked-family:${familyId}`);

    /**
     * Revoke a family whose refresh token was reused. The marker goes first:
     * a rotation still in flight reads it after writing its tokens, so either
     * that rotation finds the marker or this delete finds its tokens.
     */
    const revokeFamily = (familyId: string, from: OidcToken) =>
      Effect.gen(function* () {
        yield* tokenStore.create({
          tokenHash: yield* revokedFamilyKey(familyId),
          kind: "rotated",
          clientId: from.clientId,
          ...definedKeys({ userId: from.userId }),
          scopes: [],
          expiresAt: from.absoluteExpiresAt ?? from.expiresAt,
          createdAt: yield* DateTime.now,
        });
        yield* tokenStore.deleteByFamily(familyId);
      });

    const revokeIfRotated = (presentedHashes: ReadonlyArray<string>) =>
      Effect.gen(function* () {
        const rotated = Option.map(
          yield* findByDigest(yield* keyedDigests("rotated", presentedHashes), tokenStore.get),
          ({ value }) => value,
        );
        if (
          Option.isSome(rotated) &&
          rotated.value.kind === "rotated" &&
          rotated.value.familyId !== undefined
        ) {
          yield* revokeFamily(rotated.value.familyId, rotated.value);
        }
      });

    /** The client `clientId` names, if it may still use its tokens. */
    const activeClient = (clientId: string) =>
      Effect.map(
        getClient(clientId),
        Option.filter((client) => !client.disabled),
      );

    /** The `sign_in` record of a request coming back: when it first asked, spent here. */
    const spendInteraction = (request: OidcAuthorizeRequest) =>
      Effect.gen(function* () {
        if (request.interaction === undefined) return Option.none<number>();
        const found = yield* lookupByToken(secretDigests, codeStore.get)(request.interaction);
        // Another kind's value is left alone: a code is spent at the token endpoint only.
        if (Option.isNone(found) || found.value.kind !== "sign_in") return Option.none<number>();
        const spent = yield* codeStore.consume(found.value.codeHash);
        const now = yield* DateTime.now;

        return Option.filter(
          spent,
          (record) =>
            record.clientId === request.clientId &&
            record.redirectUri === request.redirectUri &&
            DateTime.isLessThanOrEqualTo(now, record.expiresAt),
        ).pipe(Option.map((record) => DateTime.toEpochMillis(record.createdAt)));
      });

    /** The login page for `request`, returning to it with `interaction` when given. */
    const loginPageFor = (request: OidcAuthorizeRequest, extra: Record<string, string>) =>
      buildRedirect(config.loginPage, {
        ...definedKeys({
          login_hint: request.loginHint,
          acr_values: request.acrValues,
          ui_locales: request.uiLocales,
        }),
        ...extra,
      });

    const resumeUrlOf = (request: OidcAuthorizeRequest) =>
      request.resumeUrl ?? buildRedirect(authorizationEndpoint, authorizeParameters(request));

    /** Send the user to the login page, recording when, so that coming back is recognised once. */
    const sendToSignIn = (request: OidcAuthorizeRequest, prompt: SignIn.SignInPrompt) =>
      Effect.gen(function* () {
        const interaction = yield* randomToken();
        const now = yield* DateTime.now;
        const codeHash = yield* hashSecret(interaction);
        yield* codeStore.create({
          codeHash,
          kind: "sign_in",
          clientId: request.clientId,
          userId: `oidc-sign-in:${codeHash}`,
          scopes: [],
          redirectUri: request.redirectUri,
          expiresAt: DateTime.add(now, { milliseconds: SIGN_IN_LIFETIME_MS }),
          createdAt: now,
        });

        return {
          type: "sign_in",
          prompt,
          redirectTo: loginPageFor(request, {
            prompt,
            redirect_to: withInteraction(resumeUrlOf(request), config.issuer, interaction),
          }),
        } satisfies OidcAuthorizeResult;
      });

    /** The `sub` `client` sees for a user. */
    const subjectFor = (client: OidcClient, userId: string): Effect.Effect<string, AuthError> =>
      Option.match(pairwiseKey, {
        onNone: () => Effect.succeed(userId),
        onSome: (key) =>
          Claims.pairwiseSubject(key, Claims.sectorOf(client), userId).pipe(
            Effect.provideService(Mac.Mac, mac),
          ),
      });

    yield* checkSessionManagement(config);
    const logout = yield* Option.match(Option.fromUndefinedOr(config.logout), {
      onNone: () => Effect.succeedNone,
      onSome: (logoutConfig) =>
        Effect.gen(function* () {
          const flow = LogoutFlow.make<OidcClient>({
            config: logoutConfig,
            recordLifetimeMs: yield* lifetime(
              "OidcProviderConfig.logout.sessionLifetime",
              "30 days",
              logoutConfig.sessionLifetime,
            ),
            issuer: config.issuer,
            jwt,
            store: yield* logoutStore(logoutConfig),
            outbound,
            customSender: yield* Effect.serviceOption(OidcLogoutSender),
            getClient,
            subjectFor,
            hash: hashSecret,
            digests: secretDigests,
            randomToken,
          });

          return Option.some(flow);
        }),
    });

    /** The session a grant is made in, as `client` will know it. */
    const grantSession = (client: OidcClient, sessionId: Option.Option<string>) =>
      Option.match(Option.all({ logout, id: sessionId }), {
        onNone: () => Effect.succeedNone,
        onSome: ({ id, logout: flow }) =>
          Effect.asSome(Effect.map(flow.sidFor(client.clientId, id), (sid) => ({ id, sid }))),
      });

    /**
     * `answer`, an authorization response to the client, with the
     * `session_state` of the browser it goes through (Session Management §2).
     */
    const withSessionState = <A extends Responses.Delivery>(
      answer: A,
      clientId: string,
      browserState: Option.Option<string>,
    ) =>
      Option.match(
        Option.all({
          state: Option.filter(browserState, () => config.sessionManagement === true),
          origin: SessionState.originOf(answer.redirectTo),
        }),
        {
          onNone: () => Effect.succeed(answer),
          onSome: ({ origin, state }) =>
            Effect.gen(function* () {
              const value = yield* SessionState.sessionState(digest, {
                clientId,
                origin,
                browserState: state,
                salt: yield* randomToken(),
              });

              return { ...answer, ...Responses.withParameter(answer, "session_state", value) };
            }),
        },
      );

    /** As {@link withSessionState}, for a result that may instead be a page of the app's. */
    const answerWithSessionState = (
      sent: OidcAuthorizeRequest | OidcPushedAuthorizeRequest,
      result: OidcAuthorizeResult,
    ): Effect.Effect<OidcAuthorizeResult> =>
      result.type === "code" || result.type === "error"
        ? withSessionState(result, sent.clientId, Option.fromUndefinedOr(sent.browserState))
        : Effect.succeed(result);

    /** How the answer to `request` reaches its client. */
    const targetOf = (request: OidcAuthorizeRequest): ResponseTarget => ({
      mode: Responses.modeOf(responses, Responses.withObjectMode(request)),
      redirectUri: request.redirectUri,
      ...definedKeys({ state: request.state }),
    });

    /** An authorization error sent back to the client. */
    const refuseTo = (target: ResponseTarget, error: string) =>
      ({
        type: "error",
        error,
        ...authorizationResponse(config.issuer, target, { error }),
      }) satisfies OidcAuthorizeResult;

    /**
     * Whether `id_token_hint` names `subject`. `None` for a hint this provider
     * cannot vouch for: not signed by a key it still holds, or issued to
     * another client.
     */
    const hintMatches = (hint: string, clientId: string, subject: string) =>
      jwt.verifyIdTokenHint(hint).pipe(
        Effect.map((claims) =>
          claims["aud"] === clientId ? Option.some(claims["sub"] === subject) : Option.none(),
        ),
        Effect.catchTag("JwtError", () => Effect.succeed(Option.none<boolean>())),
      );

    /** Whether `user` is the one the client named by `id_token_hint` or a `sub` claim. */
    const isExpectedUser = (
      client: OidcClient,
      user: Types.User,
      request: OidcAuthorizeRequest,
      claims: Claims.RequestedClaims,
      silent: boolean,
    ) =>
      Effect.gen(function* () {
        const subject = yield* subjectFor(client, user.id);
        if (Option.exists(claims.subject, (expected) => expected !== subject)) return false;
        if (request.idTokenHint === undefined) return true;
        // Only `prompt=none` promises the client this very user, so only it
        // refuses a hint that proves nothing.
        const matches = yield* hintMatches(request.idTokenHint, client.clientId, subject);

        return Option.getOrElse(matches, () => !silent);
      });

    /**
     * What keeps `user`'s session from answering `request` (OIDC Core
     * §3.1.2.1): the login page, an error for the client, or `None`.
     */
    const signInFor = (
      client: OidcClient,
      user: Types.User,
      request: OidcAuthorizeRequest,
      claims: Claims.RequestedClaims,
    ) =>
      Effect.gen(function* () {
        const prompts = SignIn.parsePrompts(request.prompt);
        const refuse = (error: string) =>
          Option.some<OidcAuthorizeResult>(refuseTo(targetOf(request), error));
        if (!SignIn.validSignInParameters(prompts, Option.fromUndefinedOr(request.maxAge))) {
          return refuse("invalid_request");
        }
        const silent = prompts.includes("none");
        const startedAt = yield* spendInteraction(request);
        const page = SignIn.requiredSignIn({
          prompts,
          maxAge: Option.fromUndefinedOr(request.maxAge),
          authentication: Option.fromUndefinedOr(request.authentication),
          startedAt,
          now: yield* Clock.currentTimeMillis,
        });
        if (Option.isSome(page)) {
          return silent
            ? refuse("login_required")
            : Option.some(yield* sendToSignIn(request, page.value));
        }
        // Back from signing in and still not what was asked: the client decides.
        const final = silent || Option.isSome(startedAt);
        if (!(yield* isExpectedUser(client, user, request, claims, silent))) {
          return final
            ? refuse("login_required")
            : Option.some(yield* sendToSignIn(request, "login"));
        }

        const { essentialAcr } = claims;
        const acr = Option.fromUndefinedOr(request.authentication).pipe(
          Option.flatMapNullishOr((proof) => assurance(proof.methods).acr),
        );
        if (
          Array.isReadonlyArrayEmpty(essentialAcr) ||
          Option.exists(acr, (reached) => essentialAcr.includes(reached))
        ) {
          return Option.none<OidcAuthorizeResult>();
        }
        return final
          ? refuse("unmet_authentication_requirements")
          : Option.some(
              yield* sendToSignIn({ ...request, acrValues: essentialAcr.join(" ") }, "login"),
            );
      });

    const assurance: NonNullable<OidcProviderConfig["assurance"]> =
      config.assurance ?? SignIn.defaultAssurance;

    /** The ID token's view of the session's last proof. */
    const reportedAuthentication = (proof: Types.SessionAuthentication): OidcAuthentication => {
      const { acr, amr } = assurance(proof.methods);
      return {
        authTime: DateTime.makeUnsafe(proof.at),
        ...(!Array.isReadonlyArrayEmpty(amr) && { amr }),
        ...(acr !== undefined && { acr }),
      };
    };

    /**
     * Build the standard claims for a user, filtered by granted scopes. Email
     * claims resolve the user's email identifier; omitted when none exists.
     */
    const claimsFor = (
      client: OidcClient,
      user: Types.User,
      scopes: readonly string[],
      requested: ReadonlyArray<string> = [],
    ): Effect.Effect<Record<string, OidcClaimValue>, AuthError> =>
      Effect.gen(function* () {
        const releases = Claims.releasedBy(scopes, requested);
        const email =
          releases("email", "email") || releases("email_verified", "email")
            ? anyEmail(yield* identifierStore.listByUser(user.id))
            : Option.none();

        return {
          sub: yield* subjectFor(client, user.id),
          ...Claims.profileClaimsOf(user, config.profileClaims?.(user) ?? {}, releases),
          ...(Option.isSome(email) && {
            ...(releases("email", "email") && { email: email.value.value }),
            ...(releases("email_verified", "email") && { email_verified: email.value.verified }),
          }),
        };
      });

    /** Whether a client may use the `refresh_token` grant (RFC 7591 `grant_types`). */
    const refreshGrantAllowed = (client: OidcClient) =>
      client.grantTypes === undefined || client.grantTypes.includes("refresh_token");

    /** Sign the id_token for a grant to `user`. */
    const mintIdToken = (
      user: Types.User,
      grant: {
        readonly client: OidcClient;
        readonly scopes: readonly string[];
        readonly nonce?: string;
        readonly authentication: Option.Option<OidcAuthentication>;
        readonly claims: Option.Option<OidcGrantedClaims>;
        readonly sid: Option.Option<string>;
        /** No access token is issued to read the scopes' claims with (OIDC Core §5.4). */
        readonly alone?: boolean;
      },
      algorithmClaims?: AlgorithmClaims,
    ) =>
      Effect.gen(function* () {
        const carriesScopes = config.idTokenScopeClaims === true || grant.alone === true;
        const idTokenClaims = {
          sub: yield* subjectFor(grant.client, user.id),
          ...(yield* claimsFor(
            grant.client,
            user,
            carriesScopes ? grant.scopes : [],
            Option.match(grant.claims, {
              onNone: () => [],
              onSome: (oidcGrantedClaims) => oidcGrantedClaims.idToken,
            }),
          )),
          iss: config.issuer,
          aud: grant.client.clientId,
          ...(grant.nonce !== undefined && { nonce: grant.nonce }),
          ...Option.match(grant.authentication, {
            onNone: () => ({}),
            onSome: authenticationClaims,
          }),
          ...(Option.isSome(grant.sid) && { sid: grant.sid.value }),
        };

        return (yield* jwt.signIdToken(idTokenClaims, algorithmClaims)).token;
      }).pipe(
        Effect.catchTag("JwtError", (error) =>
          Effect.fail(new OidcTokenError({ error: "server_error", description: error.message })),
        ),
      );

    /** Whether `client`'s registration and the provider let it ask for `scope`. */
    const mayAskFor = (client: OidcClient, scope: string) =>
      allowedScopes.includes(scope) &&
      (client.scope === undefined || parseScopes(client.scope).includes(scope));

    const fedCm = yield* Option.match(Option.fromUndefinedOr(config.fedCm), {
      onNone: () => Effect.succeedNone,
      onSome: (fedCmConfig) =>
        Effect.map(fedCmConsents(config, consentStore), (consents) =>
          Option.some(
            FedCm.make<OidcClient>({
              config: fedCmConfig,
              issuer: config.issuer,
              loginPage: config.loginPage,
              activeClient,
              activeUser,
              identifiersOf: identifierStore.listByUser,
              profileOf: (user) =>
                Claims.profileClaimsOf(
                  user,
                  config.profileClaims?.(user) ?? {},
                  Claims.releasedBy(["profile"], []),
                ),
              subjectFor,
              mayAsk: mayAskFor,
              consents,
              issue: ({ claims, client, nonce, session, user }) =>
                Effect.gen(function* () {
                  const granted = yield* grantSession(client, Option.some(session.id));
                  if (Option.isSome(granted) && Option.isSome(logout)) {
                    yield* logout.value.remember(client, {
                      userId: user.id,
                      session: granted.value,
                    });
                  }
                  return yield* mintIdToken(user, {
                    client,
                    scopes: [],
                    nonce,
                    authentication: Option.some(
                      reportedAuthentication(Types.sessionAuthentication(session)),
                    ),
                    claims: Option.some({ idToken: claims, userinfo: [] }),
                    sid: Option.map(granted, ({ sid }) => sid),
                  });
                }).pipe(
                  Effect.catchTag("OidcTokenError", ({ description = "", error }) =>
                    Effect.fail(
                      new FedCm.OidcFedCmError({
                        error: "server_error",
                        message: `${error} ${description}`,
                      }),
                    ),
                  ),
                ),
            }),
          ),
        ),
    });

    /** Mint access (+ refresh) tokens and the id_token for a grant. */
    const issueTokens = (grant: {
      readonly client: OidcClient;
      readonly userId: string;
      readonly scopes: readonly string[];
      readonly nonce?: string;
      /** Rotation family ID carried through from the original grant. */
      readonly familyId?: string;
      /** Absolute (non-sliding) expiry for the whole refresh family. */
      readonly absoluteExpiresAt?: DateTime.Utc;
      /** The DPoP key the access token is bound to (RFC 9449 §6). */
      readonly jkt: Option.Option<string>;
      /** Bind the refresh token to `jkt` too: a public client's (RFC 9449 §5). */
      readonly bindRefreshToken: boolean;
      /** The protected resource the tokens are for (RFC 8707). */
      readonly audience: Option.Option<string>;
      /** The client may use the `refresh_token` grant. */
      readonly refreshGrantAllowed: boolean;
      /** Issue no refresh token: the one presented stays in use. */
      readonly keepRefreshToken?: boolean;
      /** How the user signed in for the original grant. */
      readonly authentication: Option.Option<OidcAuthentication>;
      /** Claims the grant releases beyond its scopes. */
      readonly claims: Option.Option<OidcGrantedClaims>;
      /** The session the grant was made in, as the client knows it. */
      readonly sid: Option.Option<string>;
    }) =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;

        // Every grant loads the user, whatever its scopes: a user deleted,
        // banned or SCIM-deactivated since the code or refresh token was
        // issued gets no tokens, and a refused user's tokens are revoked.
        const foundUser = yield* activeUser(grant.userId).pipe(
          Effect.mapError(
            (error) => new OidcTokenError({ error: "invalid_grant", description: error.message }),
          ),
        );
        if (Option.isNone(foundUser)) {
          return yield* new OidcTokenError({
            error: "invalid_grant",
            description: "Unknown user",
          });
        }
        const user = foundUser.value;
        const familyId = grant.familyId ?? (yield* randomToken());

        // Mint the id_token FIRST — a signing failure here must not leave
        // orphaned access/refresh tokens that can never be revoked.
        const idToken = grant.scopes.includes("openid")
          ? Option.some(yield* mintIdToken(user, grant))
          : Option.none<string>();

        // What the access and refresh token records share.
        const granted = {
          clientId: grant.client.clientId,
          userId: grant.userId,
          scopes: grant.scopes,
          createdAt: now,
          familyId,
          ...(Option.isSome(grant.audience) && { audience: grant.audience.value }),
          ...(Option.isSome(grant.claims) && { claims: grant.claims.value }),
        };
        const accessToken = yield* randomToken();
        yield* tokenStore.create({
          ...granted,
          tokenHash: yield* hashSecret(accessToken),
          kind: "access",
          expiresAt: DateTime.add(now, { milliseconds: accessTokenExpiresIn }),
          ...(Option.isSome(grant.jkt) && { jkt: grant.jkt.value }),
        });

        let refreshToken = Option.none<string>();
        if (grant.keepRefreshToken !== true && refreshTokenDue(grant)) {
          const minted = yield* randomToken();
          refreshToken = Option.some(minted);
          const slidingExpiresAt = DateTime.add(now, { milliseconds: refreshTokenExpiresIn });
          const absoluteExpiresAt = grant.absoluteExpiresAt ?? slidingExpiresAt;
          yield* tokenStore.create({
            ...granted,
            tokenHash: yield* hashSecret(minted),
            kind: "refresh",
            // Sliding window capped at the absolute lifetime.
            expiresAt: DateTime.min(slidingExpiresAt, absoluteExpiresAt),
            absoluteExpiresAt,
            ...(grant.bindRefreshToken && Option.isSome(grant.jkt) && { jkt: grant.jkt.value }),
            ...(Option.isSome(grant.authentication) && {
              authentication: grant.authentication.value,
            }),
            ...definedKeys({ sid: Option.getOrUndefined(grant.sid) }),
          });
        }

        return {
          accessToken,
          tokenType: Option.isSome(grant.jkt) ? "DPoP" : "Bearer",
          expiresIn: Math.floor(accessTokenExpiresIn / 1000),
          ...(Option.isSome(refreshToken) && { refreshToken: refreshToken.value }),
          ...(Option.isSome(idToken) && { idToken: idToken.value }),
          scope: grant.scopes.join(" "),
        } satisfies OidcTokenResult;
      });

    /**
     * Check a DPoP proof and spend its `jti` (RFC 9449 §11.1), answering the
     * key it binds to or the reason it is refused.
     */
    const spendProof = (
      store: typeof OidcJwtReplayStore.Service,
      proof: string,
      expected: Omit<Dpop.ProofExpectations, "now" | "algorithms">,
    ) =>
      Effect.gen(function* () {
        const checked = yield* Dpop.checkProof(proof, {
          ...expected,
          algorithms: proofAlgorithms,
          now: yield* Clock.currentTimeMillis,
        });
        if ("failure" in checked) return checked;
        const fresh = yield* store.claim({
          key: yield* hashSecret(`dpop:${checked.jkt}:${checked.jti}`),
          expiresAt: DateTime.makeUnsafe(checked.expiresAt),
        });

        return fresh ? { jkt: checked.jkt } : { failure: "DPoP proof was already used" };
      });

    /**
     * The key a DPoP proof sent to `url` binds the tokens to (RFC 9449 §5),
     * or `None` for a request without one. Without DPoP support a proof is
     * ignored and the tokens are bearer tokens, as §5.1 allows; a client
     * registered for bound tokens then gets none.
     */
    const tokenRequestKey = (client: OidcClient, proof?: string, url = tokenEndpoint) =>
      Effect.gen(function* () {
        if (proof === undefined || Option.isNone(replayStore)) {
          if (url === tokenEndpoint && (fapi2 || client.dpopBoundAccessTokens === true)) {
            return yield* invalidDpopProof("This client must present a DPoP proof");
          }
          return Option.none<string>();
        }
        const spent = yield* spendProof(replayStore.value, proof, {
          method: "POST",
          url,
        });
        if ("failure" in spent) return yield* invalidDpopProof(spent.failure);

        return Option.some(spent.jkt);
      });

    /** The DPoP key a pushed request binds its code to: its proof's, which a `dpop_jkt` must name. */
    const pushedKey = (client: OidcClient, request: OidcPushRequest) =>
      Effect.gen(function* () {
        const proved = yield* tokenRequestKey(client, request.dpopProof, parEndpoint);

        const { dpopJkt } = request.parameters;
        if (Option.isNone(proved)) return Option.fromUndefinedOr(dpopJkt);
        return dpopJkt === undefined || dpopJkt === proved.value
          ? proved
          : yield* invalidDpopProof("dpop_jkt does not name the DPoP proof's key");
      });

    /**
     * Why an access token's presentation is refused (RFC 9449 §7.1), if it
     * is: a bound token needs the `DPoP` scheme and a proof by its key, and
     * an unbound one the `Bearer` scheme.
     */
    const presentationFailure = (
      record: OidcToken,
      accessToken: string,
      presentation: OidcTokenPresentation,
      request: { readonly method: string; readonly url: string },
    ): Effect.Effect<Option.Option<string>, AuthError> =>
      Effect.gen(function* () {
        if (presentation.scheme === "Bearer") {
          return record.jkt === undefined
            ? Option.none()
            : Option.some("A DPoP-bound access token must be presented with a DPoP proof");
        }
        if (record.jkt === undefined) {
          return Option.some("The access token is not DPoP-bound");
        }
        if (presentation.dpopProof === undefined || Option.isNone(replayStore)) {
          return Option.some("Missing DPoP proof");
        }
        const spent = yield* spendProof(replayStore.value, presentation.dpopProof, {
          method: request.method,
          url: request.url,
          accessToken,
        });

        if ("failure" in spent) return Option.some(spent.failure);
        return spent.jkt === record.jkt
          ? Option.none()
          : Option.some("DPoP proof is signed by another key than the token is bound to");
      });

    /** The record of an access token that has not expired. */
    const unexpiredAccessToken = (accessToken: string) =>
      Effect.zipWith(
        lookupByToken(secretDigests, tokenStore.get)(accessToken),
        DateTime.now,
        (found, now) => Option.filter(found, (record) => isUnexpiredAccess(record, now)),
      );

    /**
     * The tokens an exchanged token descends from, nearest first, or `None`
     * once one is gone (revoked with its family, its user or its client) or
     * its client is disabled. A token never exchanged has none.
     */
    const exchangeLineage = (
      record: OidcToken,
    ): Effect.Effect<Option.Option<ReadonlyArray<OidcToken>>, AuthError> =>
      Effect.gen(function* () {
        if (record.exchangedFrom === undefined) return Option.some([]);
        const parent = yield* tokenStore.get(record.exchangedFrom);
        if (Option.isNone(parent) || !isUnexpiredAccess(parent.value, yield* DateTime.now)) {
          return Option.none();
        }
        if (Option.isNone(yield* activeClient(parent.value.clientId))) return Option.none();

        return Option.map(yield* exchangeLineage(parent.value), (rest) => [parent.value, ...rest]);
      });

    /**
     * Whom a token acts for while it may still be used: its client, active, and
     * its user, in good standing, or no user for a client's own token.
     */
    const activeHolder = (record: OidcToken) =>
      Effect.gen(function* () {
        const client = yield* activeClient(record.clientId);
        if (Option.isNone(client)) return Option.none();
        const lineage = yield* exchangeLineage(record);
        if (Option.isNone(lineage)) return Option.none();
        const holder = { client: client.value, exchanges: lineage.value.length };
        if (record.userId === undefined) {
          return Option.some({ ...holder, user: Option.none<Types.User>() });
        }
        const user = yield* activeUser(record.userId);

        return Option.map(user, (found) => ({ ...holder, user: Option.some(found) }));
      });

    /** The `sub` `client` sees for a token's principal: a client is its own id. */
    const principalSubject = (client: OidcClient) => (principal: Entity.EntityRef) =>
      principal.type === Exchange.OIDC_CLIENT_ENTITY
        ? Effect.succeed(principal.id)
        : subjectFor(client, principal.id);

    const introspected = (client: OidcClient, record: OidcToken) =>
      Effect.gen(function* () {
        const subjectOf = principalSubject(client);
        const act = yield* Option.match(Option.fromUndefinedOr(record.actor), {
          onNone: () => Effect.succeedNone,
          onSome: (actor) => Effect.asSome(Exchange.actClaim(actor, subjectOf)),
        });

        return introspection(record, yield* subjectOf(Exchange.principalOf(record)), act);
      });

    /**
     * The record and user of an access token presented for `audience` (`None`:
     * userinfo, which takes only tokens restricted to no resource), or why it
     * is refused. A disabled or deleted client's tokens, and a user's who is
     * gone, banned or deactivated, answer as an invalid token.
     */
    const acceptAccessToken = (
      accessToken: string,
      audience: Option.Option<string>,
      presentation: OidcTokenPresentation,
      request: { readonly method: string; readonly url: string },
    ) =>
      Effect.gen(function* () {
        const found = yield* unexpiredAccessToken(accessToken);
        if (Option.isNone(found)) return yield* invalidToken();
        const record = found.value;
        if (record.audience !== Option.getOrUndefined(audience)) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_ACCESS_TOKEN_INVALID,
            message: "The access token is for another resource",
          });
        }
        const refusal = yield* presentationFailure(record, accessToken, presentation, request);
        if (Option.isSome(refusal)) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_ACCESS_TOKEN_INVALID,
            message: refusal.value,
          });
        }
        const holder = yield* activeHolder(record);
        if (Option.isNone(holder)) return yield* invalidToken();

        return { record, ...holder.value };
      });

    /** RFC 7662 without a resource: the token's own state, its binding reported, not checked. */
    const introspectToken = (accessToken: string) =>
      Effect.gen(function* () {
        const found = yield* unexpiredAccessToken(accessToken);
        if (Option.isNone(found)) return Option.none<OidcIntrospection>();
        const holder = yield* activeHolder(found.value);

        if (Option.isNone(holder)) return Option.none<OidcIntrospection>();
        return Option.some(yield* introspected(holder.value.client, found.value));
      });

    /** The resource's own check, over the wire: any refusal is an inactive token. */
    const introspectAtResource = (accessToken: string, request: OidcResourceRequest) =>
      (knownResource(request.resource)
        ? acceptAccessToken(
            accessToken,
            Option.some(request.resource),
            request.presentation ?? { scheme: "Bearer" },
            request,
          )
        : Effect.fail(
            new OidcProviderError({
              code: ErrorCode.OIDC_RESOURCE_UNKNOWN,
              message: "Unknown resource",
            }),
          )
      ).pipe(
        Effect.flatMap(({ client, record }) => Effect.asSome(introspected(client, record))),
        Effect.catchTag("OidcProviderError", () => Effect.succeedNone),
      );

    /**
     * The audience a token request's tokens get (RFC 8707 §2.2): the
     * `resource` it names, which must be configured and, where the grant
     * already named one, the same; else the grant's own. Without configured
     * resources the parameter is ignored.
     */
    const grantAudience = (
      requested: Option.Option<string>,
      granted: Option.Option<string>,
    ): Effect.Effect<Option.Option<string>, OidcTokenError> => {
      if (Array.isReadonlyArrayEmpty(resources)) return Effect.succeedNone;
      if (Option.isNone(requested)) return Effect.succeed(granted);
      if (!knownResource(requested.value)) return Effect.fail(invalidTarget("Unknown resource"));
      if (Option.isSome(granted) && granted.value !== requested.value) {
        return Effect.fail(invalidTarget("The grant is for another resource"));
      }
      return Effect.succeed(requested);
    };

    /**
     * A refresh that leaves the refresh token in use, since FAPI 2.0 §5.3.2.1
     * forbids rotation: its client is always confidential, so a stolen one
     * is of no use, and a retried request never costs the grant.
     */
    const refreshInPlace = (
      record: OidcToken,
      grant: Omit<Parameters<typeof issueTokens>[0], "bindRefreshToken" | "refreshGrantAllowed">,
    ) =>
      Effect.gen(function* () {
        if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
          return yield* invalidGrant("Refresh token expired");
        }
        const issued = yield* issueTokens({
          ...grant,
          bindRefreshToken: false,
          refreshGrantAllowed: true,
          keepRefreshToken: true,
        });
        // Revoked meanwhile: these tokens belong to the family that ended.
        if (Option.isNone(yield* tokenStore.get(record.tokenHash))) {
          yield* tokenStore.deleteByFamily(record.familyId ?? record.tokenHash);
          return yield* invalidGrant("Refresh token revoked");
        }

        return issued;
      });

    /** Whether `client`'s registration and the resource let a machine grant hold `scope`. */
    const machineScopeAllowed = (client: OidcClient, resource: Option.Option<string>) => {
      const registered = Option.map(Option.fromUndefinedOr(client.scope), parseScopes);
      return (scope: string) =>
        grantableScopes([scope], resource) &&
        Option.getOrElse(
          Option.map(registered, (scopes) => scopes.includes(scope)),
          () => true,
        );
    };

    /** Store an access token with no refresh or ID token beside it, and answer it. */
    const issueAccessToken = (
      jkt: Option.Option<string>,
      token: Omit<OidcToken, "tokenHash" | "kind" | "createdAt" | "jkt">,
    ) =>
      Effect.gen(function* () {
        const accessToken = yield* randomToken();
        const now = yield* DateTime.now;
        yield* tokenStore.create({
          ...token,
          tokenHash: yield* hashSecret(accessToken),
          kind: "access",
          createdAt: now,
          ...definedKeys({ jkt: Option.getOrUndefined(jkt) }),
        });

        return {
          accessToken,
          tokenType: Option.isSome(jkt) ? "DPoP" : "Bearer",
          expiresIn: Math.floor(Duration.toSeconds(DateTime.distance(now, token.expiresAt))),
          scope: token.scopes.join(" "),
        } satisfies OidcTokenResult;
      });

    /** The access token `type` hands over in the authorization response, if any. */
    const frontChannelToken = (type: OidcResponseType, fields: CodeFields) =>
      Effect.gen(function* () {
        if (!Responses.issuedBy(type).accessToken) return Option.none<OidcTokenResult>();
        const { claims, clientId, resource, scopes, userId } = fields;
        return Option.some<OidcTokenResult>(
          yield* issueAccessToken(Option.none(), {
            clientId,
            userId,
            scopes,
            familyId: yield* randomToken(),
            expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: accessTokenExpiresIn }),
            ...definedKeys({ audience: resource, claims }),
          }),
        );
      });

    /**
     * Answer a granted request with all that `type` names. `client` is
     * remembered for the end of the session the grant is made in.
     */
    const answerGrant = (
      client: OidcClient,
      type: OidcResponseType,
      fields: CodeFields,
      target: ResponseTarget,
    ) =>
      Effect.gen(function* () {
        const { session, userId } = fields;
        const issues = Responses.issuedBy(type);
        // The token endpoint reads the user again for a code; tokens handed over here can't wait.
        const user = Responses.isLegacy(type) ? yield* activeUser(userId) : Option.none();
        if (Responses.isLegacy(type) && Option.isNone(user)) {
          return refuseTo(target, "access_denied");
        }
        if (session !== undefined && Option.isSome(logout)) {
          yield* logout.value.remember(client, { userId, session });
        }
        const code = issues.code
          ? Option.some(yield* issueCode("authorization_code", fields))
          : Option.none<string>();
        const token = yield* frontChannelToken(type, fields);
        const accessToken = Option.map(token, (issued) => issued.accessToken);
        const idToken = yield* Effect.transposeOption(
          Option.map(
            Option.filter(user, () => issues.idToken),
            (holder) =>
              mintIdToken(
                holder,
                {
                  client,
                  scopes: fields.scopes,
                  ...definedKeys({ nonce: fields.nonce }),
                  authentication: Option.fromUndefinedOr(fields.authentication),
                  claims: Option.fromUndefinedOr(fields.claims),
                  sid: Option.map(Option.fromUndefinedOr(session), ({ sid }) => sid),
                  alone: !issues.code && !issues.accessToken,
                },
                Responses.bindingClaims(digest, { code, accessToken }),
              ),
          ),
        );

        return {
          type: "code",
          ...authorizationResponse(config.issuer, target, {
            ...Record.getSomes({ code, access_token: accessToken, id_token: idToken }),
            ...Option.match(token, {
              onNone: () => ({}),
              onSome: ({ expiresIn, scope, tokenType }) => ({
                token_type: tokenType,
                expires_in: `${expiresIn}`,
                scope,
              }),
            }),
          }),
        } satisfies OidcAuthorizeResult;
      }).pipe(
        Effect.catchTag("OidcTokenError", ({ error }) => Effect.succeed(refuseTo(target, error))),
      );

    /**
     * The `client_credentials` grant (OAuth 2.1 §4.2): a token that acts for
     * the client itself. Scopes about a user mean nothing on it, so they are
     * refused when asked for and left out of the client's default.
     */
    const clientCredentials = (
      client: OidcClient,
      request: OidcTokenRequest,
      jkt: Option.Option<string>,
    ) =>
      Effect.gen(function* () {
        const audience = yield* grantAudience(
          Option.fromUndefinedOr(request.resource),
          Option.none(),
        );
        if (Option.isNone(audience) && Array.isReadonlyArrayNonEmpty(resources)) {
          return yield* invalidTarget("Missing resource");
        }
        const allowed = machineScopeAllowed(client, audience);
        const grantable = (scope: string) => !isUserScope(scope) && allowed(scope);
        const scopes =
          request.scope === undefined
            ? Array.filter(parseScopes(client.scope), grantable)
            : parseScopes(request.scope);
        if (!Array.every(scopes, grantable)) {
          return yield* new OidcTokenError({
            error: "invalid_scope",
            description: "The client may not be granted a requested scope",
          });
        }
        return yield* issueAccessToken(jkt, {
          clientId: client.clientId,
          scopes,
          familyId: yield* randomToken(),
          expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: accessTokenExpiresIn }),
          ...definedKeys({ audience: Option.getOrUndefined(audience) }),
        });
      });

    /** A token presented to be exchanged, or as the actor: one of ours and still active. */
    const exchangeable = (token: string, role: "subject" | "actor") =>
      Effect.gen(function* () {
        const record = yield* unexpiredAccessToken(token);
        const holder = yield* Option.match(record, {
          onNone: () => Effect.succeedNone,
          onSome: activeHolder,
        });
        const active = Option.all({ record, holder });
        if (Option.isNone(active)) {
          return yield* invalidGrant(`The ${role} token is invalid or expired`);
        }

        return active.value;
      });

    /**
     * Who the exchanged token says is acting. The actor token must have been
     * issued to the caller, so no client names an actor on the strength of a
     * token somebody presented to it.
     */
    const exchangeActor = (client: OidcClient, request: OidcTokenRequest) =>
      Effect.gen(function* () {
        if (request.actorToken === undefined) return Option.none<Entity.EntityRef>();
        const { record } = yield* exchangeable(request.actorToken, "actor");

        return record.clientId === client.clientId
          ? Option.some(Exchange.principalOf(record))
          : yield* invalidGrant("The actor token was issued to another client");
      });

    /**
     * The scopes an exchange grants: those asked for, which the subject token
     * must hold, else every one of its scopes the target and the caller allow.
     */
    const exchangeScopes = (
      client: OidcClient,
      request: OidcTokenRequest,
      held: ReadonlyArray<string>,
      target: string,
    ) =>
      Effect.gen(function* () {
        const allowed = machineScopeAllowed(client, Option.some(target));
        if (request.scope === undefined) return Array.filter(held, allowed);
        const requested = parseScopes(request.scope);
        if (!Array.every(requested, (scope) => held.includes(scope))) {
          return yield* invalidGrant("The subject token does not hold a requested scope");
        }

        return Array.every(requested, allowed)
          ? requested
          : yield* new OidcTokenError({
              error: "invalid_scope",
              description: "A requested scope is not one of the audience's",
            });
      });

    /** Token exchange (RFC 8693): a narrower token for one resource, for an access token held. */
    const exchangeToken = (
      client: OidcClient,
      request: OidcTokenRequest,
      jkt: Option.Option<string>,
    ) =>
      Effect.gen(function* () {
        const { subjectToken, target } = yield* Effect.fromResult(
          Exchange.readExchange(request),
        ).pipe(Effect.mapError(exchangeError));
        if (!knownResource(target)) return yield* invalidTarget("Unknown resource");
        const { holder, record } = yield* exchangeable(subjectToken, "subject");
        if (holder.exchanges >= Exchange.MAX_EXCHANGE_DEPTH) {
          return yield* invalidGrant("The subject token was exchanged too many times");
        }
        const actor = yield* exchangeActor(client, request);
        const scopes = yield* exchangeScopes(client, request, record.scopes, target);
        const allowed = yield* Exchange.mayExchange(
          Option.fromUndefinedOr(config.tokenExchangePolicy),
          { clientId: client.clientId, target, scopes, subject: record, provedKey: jkt, actor },
        );
        if (!allowed) {
          yield* Effect.logWarning("Token exchange refused by policy").pipe(
            Effect.annotateLogs({ clientId: client.clientId, target }),
          );
          return yield* invalidTarget("The client may not exchange this token for the audience");
        }
        const now = yield* DateTime.now;
        const issued = yield* issueAccessToken(jkt, {
          clientId: client.clientId,
          scopes,
          audience: target,
          exchangedFrom: record.tokenHash,
          // Never past the subject token, or exchanging would extend a grant.
          expiresAt: DateTime.min(
            record.expiresAt,
            DateTime.add(now, { milliseconds: accessTokenExpiresIn }),
          ),
          ...definedKeys({
            userId: record.userId,
            familyId: record.familyId,
            actor: Option.match(actor, {
              onNone: () => record.actor,
              onSome: (principal) => ({ principal, ...definedKeys({ actor: record.actor }) }),
            }),
          }),
        });

        return { ...issued, issuedTokenType: Exchange.ACCESS_TOKEN_TYPE };
      });

    /** The grants only a confidential client registered for them may use. */
    const machineGrant = (
      client: OidcClient,
      request: OidcTokenRequest,
      jkt: Option.Option<string>,
    ): Effect.Effect<OidcTokenResult, OidcTokenError | AuthError> => {
      if (!Exchange.isMachineGrant(request.grantType)) {
        return Effect.fail(new OidcTokenError({ error: "unsupported_grant_type" }));
      }
      if (!isConfidential(client)) {
        return Effect.fail(
          new OidcTokenError({
            error: "unauthorized_client",
            description: "Only a confidential client may use this grant",
          }),
        );
      }
      return request.grantType === "client_credentials"
        ? clientCredentials(client, request, jkt)
        : exchangeToken(client, request, jkt);
    };

    /** The client's key for an assertion's header, from its `jwks` or its `jwks_uri`. */
    const assertionKey = (client: OidcClient, header: Types.JsonObject) => {
      const pick = ClientAssertion.pickKey(header);
      if (client.jwks !== undefined) {
        return Effect.succeed(Option.flatMap(ClientAssertion.publicJwkSetKeys(client.jwks), pick));
      }
      const jwksUri = client.jwksUri;
      if (jwksUri === undefined || Option.isNone(outbound)) return Effect.succeedNone;
      const remote = outbound.value;
      return remote.keySets.forUrl(jwksUri, ClientAssertion.fetchClientJwks(remote, jwksUri)).pipe(
        Effect.flatMap((set) => set.key(pick)),
        Effect.mapError(() => invalidClient("Could not read the client's JWK Set")),
      );
    };

    /**
     * RFC 7523 §3 `private_key_jwt`: the assertion's signature under one of the
     * client's keys, its claims, and then its `jti`, spent once.
     */
    const authenticateAssertion = (
      request: Pick<OidcTokenRequest, "clientId" | "clientAssertionType" | "clientAssertion">,
    ) =>
      Effect.gen(function* () {
        if (Option.isNone(replayStore)) {
          return yield* invalidClient("private_key_jwt is not supported");
        }
        if (
          request.clientAssertionType !== ClientAssertion.CLIENT_ASSERTION_TYPE ||
          request.clientAssertion === undefined
        ) {
          return yield* new OidcTokenError({
            error: "invalid_request",
            description: `client_assertion_type must be ${ClientAssertion.CLIENT_ASSERTION_TYPE}, with a client_assertion`,
          });
        }
        const assertion = request.clientAssertion;
        const read = ClientAssertion.readAssertion(assertion);
        if (Option.isNone(read)) return yield* invalidClient("Malformed client_assertion");
        const { header, claims } = read.value;
        const subject = claims["sub"];
        const clientId = request.clientId ?? (Predicate.isString(subject) ? subject : undefined);
        if (clientId === undefined) return yield* invalidClient("Missing client_id");
        const found = yield* getClient(clientId);
        if (
          Option.isNone(found) ||
          found.value.disabled ||
          found.value.tokenEndpointAuthMethod !== "private_key_jwt"
        ) {
          return yield* invalidClient("Invalid client credentials");
        }
        const client = found.value;
        if (!assertionAlgorithms.some((alg) => alg === header["alg"])) {
          return yield* invalidClient("client_assertion is signed with an algorithm not allowed");
        }
        const key = yield* assertionKey(client, header);
        if (
          Option.isNone(key) ||
          !(yield* ClientAssertion.signatureVerifies(assertion, header, key.value))
        ) {
          return yield* invalidClient("Invalid client credentials");
        }
        const checked = ClientAssertion.checkClaims(claims, {
          clientId,
          audiences: fapi2
            ? [config.issuer]
            : [config.issuer, tokenEndpoint, revocationEndpoint, parEndpoint],
          onlyAudience: fapi2,
          now: yield* Clock.currentTimeMillis,
        });
        if ("failure" in checked) return yield* invalidClient(checked.failure);
        const fresh = yield* replayStore.value.claim({
          key: yield* hashSecret(`client-assertion:${clientId}:${checked.jti}`),
          expiresAt: DateTime.makeUnsafe(checked.expiresAt),
        });
        if (!fresh) return yield* invalidClient("client_assertion was already used");

        return client;
      });

    /**
     * Authenticate the client for a token or revocation request: a
     * `private_key_jwt` client by its assertion, any other confidential client
     * by its secret; public clients authenticate via PKCE (checked by the
     * grant handling).
     */
    const authenticateClient = (
      request: Pick<
        OidcTokenRequest,
        "clientId" | "clientSecret" | "clientAssertionType" | "clientAssertion"
      >,
    ) =>
      Effect.gen(function* () {
        if (request.clientAssertion !== undefined || request.clientAssertionType !== undefined) {
          if (request.clientSecret !== undefined) {
            return yield* new OidcTokenError({
              error: "invalid_request",
              description: "Use one client authentication method",
            });
          }
          return yield* authenticateAssertion(request);
        }
        if (request.clientId === undefined) return yield* invalidClient("Missing client_id");
        const foundClient = yield* getClient(request.clientId);
        if (Option.isNone(foundClient) || foundClient.value.disabled) {
          return yield* invalidClient("Unknown client");
        }
        const client = foundClient.value;
        // A key-holding client never passes as public for want of a secret,
        // and under FAPI 2.0 every client is one.
        if (fapi2 || client.tokenEndpointAuthMethod === "private_key_jwt") {
          return yield* invalidClient("Invalid client credentials");
        }
        if (client.clientSecretHash !== undefined) {
          if (
            request.clientSecret === undefined ||
            !(yield* matchesSecret(request.clientSecret, client.clientSecretHash))
          ) {
            return yield* invalidClient("Invalid client credentials");
          }
        }

        return client;
      });

    // --- Authorization requests -----------------------------------------------

    /** The key a request binds its code to; the parameter means nothing without DPoP. */
    const codeKey = (request: OidcAuthorizationParameters) =>
      Option.isSome(replayStore) ? request.dpopJkt : undefined;

    /** Whether `client` may be granted `scopes` for the request's resource. */
    const scopesAllowed = (
      client: OidcClient,
      scopes: ReadonlyArray<string>,
      resource: Option.Option<string>,
    ) => {
      // OIDC applies only with `openid`; a plain OAuth request (an MCP
      // client asking for a resource's scopes) needs none.
      if (!grantableScopes(scopes, resource)) return false;
      if (client.scope === undefined) return true;
      // Likewise for the scopes it registered for (RFC 7591 §2 `scope`).
      const registered = parseScopes(client.scope);
      return Array.every(scopes, (scope) => registered.includes(scope));
    };

    /** Whether the request's PKCE and DPoP bindings are well formed and all there. */
    const bindingsValid = (
      client: OidcClient,
      request: OidcAuthorizationParameters,
      type: OidcResponseType,
    ) => {
      const { codeChallenge, codeChallengeMethod, dpopJkt } = request;
      if (dpopJkt !== undefined && !Pushed.isThumbprint(dpopJkt)) return false;
      if (!Responses.issuedBy(type).code) return true;
      // PKCE: mandatory for public clients, and for everyone unless
      // `requirePKCE` is turned off.
      if (codeChallenge === undefined) {
        return client.type !== "native" && !(config.requirePKCE ?? true);
      }
      // Only S256 is supported; `plain` defeats the point of PKCE. An
      // absent method means `plain` (RFC 7636 §4.3), so it is refused
      // here rather than failing later at the token endpoint.
      return codeChallengeMethod === "S256";
    };

    /** The scopes and claims a request asks for, or the error it is refused with. */
    const readGrantRequest = (
      client: OidcClient,
      request: OidcAuthorizeRequest,
    ): Result.Result<
      {
        readonly type: OidcResponseType;
        readonly scopes: ReadonlyArray<string>;
        readonly claims: Claims.RequestedClaims;
      },
      string
    > => {
      const read = readResponseType(responses, client, request);
      if (Result.isFailure(read)) return Result.fail(read.failure);
      const type = read.success;
      const issues = Responses.issuedBy(type);
      const resource = Option.fromUndefinedOr(request.resource);
      // RFC 8707 §2: a resource the server does not know is refused.
      if (
        !Array.isReadonlyArrayEmpty(resources) &&
        Option.exists(resource, (uri) => !knownResource(uri))
      ) {
        return Result.fail("invalid_target");
      }
      const asked = parseScopes(request.scope);
      if (
        !scopesAllowed(client, asked, resource) ||
        (issues.idToken && !asked.includes("openid"))
      ) {
        return Result.fail("invalid_scope");
      }
      // OIDC Core §11: without a code there is no refresh token to ask for.
      const scopes = issues.code ? asked : Array.filter(asked, (text) => text !== "offline_access");
      if (!bindingsValid(client, request, type)) return Result.fail("invalid_request");
      const mayAsk = (scope: string) => mayAskFor(client, scope);
      const claims =
        request.claims !== undefined && scopes.includes("openid")
          ? Claims.parseClaims(request.claims, mayAsk)
          : Option.some(Claims.noClaims);
      return Option.match(claims, {
        onNone: () => Result.fail("invalid_request"),
        onSome: (requested) => Result.succeed({ type, scopes, claims: requested }),
      });
    };

    /** Whether the browser is back from signing in for a request it presented in time. */
    const backFromSignIn = (sent: OidcPushedAuthorizeRequest, now: DateTime.Utc) =>
      sent.interaction === undefined
        ? Effect.succeed(false)
        : Effect.map(
            lookupByToken(secretDigests, codeStore.get)(sent.interaction),
            Option.exists(
              (record) =>
                record.kind === "sign_in" &&
                record.clientId === sent.clientId &&
                DateTime.isLessThanOrEqualTo(now, record.expiresAt),
            ),
          );

    /** The pushed request `sent` names, unspent and presented in time by its own client. */
    const pushedRequest = (
      store: typeof Pushed.OidcPushedRequestStore.Service,
      sent: OidcPushedAuthorizeRequest,
    ) =>
      Effect.gen(function* () {
        const now = yield* DateTime.now;
        const found = Option.filter(
          yield* lookupByToken(secretDigests, store.get)(sent.requestUri),
          (record) =>
            record.clientId === sent.clientId &&
            DateTime.isLessThanOrEqualTo(now, record.expiresAt),
        );
        if (
          Option.isSome(found) &&
          (DateTime.isLessThanOrEqualTo(now, found.value.presentBy) ||
            (yield* backFromSignIn(sent, now)))
        ) {
          return found.value;
        }
        // Never a redirect: nothing trustworthy says where to.
        return yield* new OidcProviderError({
          code: ErrorCode.OIDC_REQUEST_URI_INVALID,
          message: "invalid_request_uri: unknown, already used or expired",
        });
      });

    /**
     * The request `sent` makes, read from the pushed one it names (whose
     * record `pushed` identifies), and what it is refused with whatever it asks.
     */
    const openRequest = (sent: OidcAuthorizeRequest | OidcPushedAuthorizeRequest) =>
      Effect.gen(function* () {
        const { clientId, redirectUri, requestUri } = sent;
        if (
          Option.isSome(pushedRequests) &&
          requestUri !== undefined &&
          requestUri.startsWith(Pushed.REQUEST_URI_PREFIX)
        ) {
          const record = yield* pushedRequest(pushedRequests.value.store, { ...sent, requestUri });
          const request: OidcAuthorizeRequest = {
            ...record.parameters,
            clientId,
            resumeUrl:
              sent.resumeUrl ??
              buildRedirect(authorizationEndpoint, {
                client_id: clientId,
                request_uri: requestUri,
              }),
            ...definedKeys({
              interaction: sent.interaction,
              authentication: sent.authentication,
              sessionId: sent.sessionId,
            }),
          };
          return {
            request,
            pushed: Option.some(record.requestUriHash),
            problem: Option.liftPredicate("invalid_request", () =>
              Pushed.conflicts(sent, record.parameters),
            ),
          };
        }
        if (redirectUri === undefined) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_REDIRECT_URI_INVALID,
            message: "redirect_uri is required",
          });
        }

        const request: OidcAuthorizeRequest = {
          ...sent,
          redirectUri,
          responseType: sent.responseType ?? "",
        };
        return {
          request,
          pushed: Option.none<string>(),
          problem: Option.liftPredicate("invalid_request", () =>
            Option.exists(pushedRequests, ({ required }) => required),
          ),
        };
      });

    /** Spend the pushed request an answer is for; `false` when another answer already did. */
    const spendPushed = (requestUriHash: Option.Option<string>) =>
      Option.match(Option.all({ requestUriHash, par: pushedRequests }), {
        onNone: () => Effect.succeed(Option.isNone(requestUriHash)),
        onSome: ({ par, requestUriHash: hash }) =>
          Effect.map(par.store.consume(hash), Option.isSome),
      });

    /** RFC 9126 §2.1: the client's request, checked as the authorization endpoint would. */
    const pushRequest = (push: OidcPushRequest) =>
      Effect.gen(function* () {
        if (Option.isNone(pushedRequests)) {
          return yield* invalidRequest("Pushed authorization requests are not enabled");
        }
        const client = yield* authenticateClient(push);
        if (push.requestUri !== undefined) {
          return yield* invalidRequest("A pushed request may not carry a request_uri");
        }
        const { redirectUri } = push.parameters;
        if (redirectUri === undefined || !client.redirectUris.includes(redirectUri)) {
          return yield* invalidRequest("Missing or unregistered redirect_uri");
        }
        const parameters: OidcAuthorizationParameters = {
          ...push.parameters,
          redirectUri,
          responseType: push.parameters.responseType ?? "",
        };
        const checked = readGrantRequest(client, {
          ...parameters,
          clientId: client.clientId,
          ...definedKeys({ request: push.request }),
        });
        if (Result.isFailure(checked)) return yield* new OidcTokenError({ error: checked.failure });
        const prompts = SignIn.parsePrompts(parameters.prompt);
        if (!SignIn.validSignInParameters(prompts, Option.fromUndefinedOr(parameters.maxAge))) {
          return yield* invalidRequest("Malformed prompt or max_age");
        }
        const jkt = yield* pushedKey(client, push);
        const { lifetimeMs, store } = pushedRequests.value;
        const requestUri = `${Pushed.REQUEST_URI_PREFIX}${yield* randomToken()}`;
        const now = yield* DateTime.now;
        yield* store.create({
          requestUriHash: yield* hashSecret(requestUri),
          clientId: client.clientId,
          parameters: { ...parameters, ...definedKeys({ dpopJkt: Option.getOrUndefined(jkt) }) },
          presentBy: DateTime.add(now, { milliseconds: lifetimeMs }),
          expiresAt: DateTime.add(now, { milliseconds: lifetimeMs + SIGN_IN_LIFETIME_MS }),
          createdAt: now,
        });

        return { requestUri, expiresIn: Math.floor(lifetimeMs / 1000) } satisfies OidcPushResult;
      });

    // --- RFC 7591 / 7592 -----------------------------------------------------

    /** The registration config, or an `access_denied` failure when DCR is off. */
    const requireDynamicRegistration = Effect.suspend(() =>
      dcr === undefined
        ? Effect.fail(
            new OidcRegistrationError({
              error: "access_denied",
              description: "Dynamic client registration is not enabled",
            }),
          )
        : Effect.succeed(dcr),
    );

    /** RFC 7591 §3.1 initial access token, when the deployment requires one. */
    const verifyInitialAccessToken = (token?: string) =>
      Effect.gen(function* () {
        const required = dcr?.initialAccessToken;
        if (required === undefined) return yield* Effect.void;
        const invalid = new OidcRegistrationError({
          error: "invalid_token",
          description: "A valid initial access token is required to register a client",
        });
        if (token === undefined) return yield* invalid;
        const ok = Predicate.isFunction(required)
          ? yield* required(token)
          : yield* secretEquals(token, Redacted.value(required));
        if (!ok) return yield* invalid;
        return yield* Effect.void;
      });

    /**
     * A `private_key_jwt` client's keys: exactly one of an inline JWK Set of
     * public signing keys and a `jwks_uri` the outbound URL policy accepts.
     */
    const clientKeySource = (
      metadata: OidcClientMetadata,
    ): Effect.Effect<Pick<OidcClient, "jwks" | "jwksUri">, OidcRegistrationError> => {
      const { jwks, jwksUri } = metadata;
      if ((jwks === undefined) === (jwksUri === undefined)) {
        return Effect.fail(
          invalidMetadata("private_key_jwt needs exactly one of jwks and jwks_uri"),
        );
      }
      if (jwks !== undefined) {
        return Option.match(ClientAssertion.publicJwkSetKeys(jwks), {
          onNone: () => Effect.fail(invalidMetadata("jwks must be a JWK Set of public keys")),
          onSome: (keys) =>
            keys.length <= MAX_CLIENT_KEYS && Array.every(keys, ClientAssertion.isSigningKey)
              ? Effect.succeed({ jwks })
              : Effect.fail(
                  invalidMetadata(
                    `jwks must hold at most ${MAX_CLIENT_KEYS} RS256, ES256 or EdDSA public keys`,
                  ),
                ),
        });
      }
      if (jwksUri === undefined || Option.isNone(outbound)) {
        return Effect.fail(invalidMetadata("jwks_uri is not supported; register jwks instead"));
      }
      const refusal = outbound.value.urlPolicy(jwksUri);
      return Option.match(refusal, {
        onNone: () => Effect.succeed({ jwksUri }),
        onSome: (reason) => Effect.fail(invalidMetadata(`Unacceptable jwks_uri: ${reason}`)),
      });
    };

    /**
     * The `sector_identifier_uri` a client may use: one whose document lists
     * every redirect URI it registers (OIDC Core §8.1), so that no client joins
     * another's sector on its own word.
     */
    const checkedSector = (
      metadata: OidcClientMetadata,
    ): Effect.Effect<Pick<OidcClient, "sectorIdentifierUri">, OidcRegistrationError> =>
      Effect.gen(function* () {
        const { redirectUris, sectorIdentifierUri } = metadata;
        if (sectorIdentifierUri === undefined || Option.isNone(pairwiseKey)) return {};
        if (Option.isNone(outbound)) {
          return yield* invalidMetadata("sector_identifier_uri is not supported");
        }
        const refusal = outbound.value.urlPolicy(sectorIdentifierUri);
        if (Option.isSome(refusal)) {
          return yield* invalidMetadata(`Unacceptable sector_identifier_uri: ${refusal.value}`);
        }
        const listed = yield* Claims.fetchSectorRedirectUris(outbound.value, sectorIdentifierUri);
        if (!Option.exists(listed, (uris) => redirectUris.every((uri) => uris.includes(uri)))) {
          return yield* invalidMetadata("sector_identifier_uri must list every redirect URI");
        }

        return { sectorIdentifierUri };
      });

    /** Why `uri` cannot be a `backchannel_logout_uri` here. */
    const refusedLogoutUri = (uri: string) =>
      Option.flatMap(logout, (flow) => flow.refusedLogoutUri(uri));

    /** The `backchannel_` members a client registers, unless they are off here. */
    const checkedBackchannel = (
      metadata: OidcClientMetadata,
    ): Effect.Effect<LogoutMembers, OidcRegistrationError> => {
      const { backchannelLogoutUri } = metadata;
      if (
        backchannelLogoutUri === undefined ||
        !Option.exists(logout, (left) => left.backchannel)
      ) {
        return Effect.succeed({});
      }
      return Option.match(refusedLogoutUri(backchannelLogoutUri), {
        onNone: () =>
          Effect.succeed({
            backchannelLogoutUri,
            ...(metadata.backchannelLogoutSessionRequired === true && {
              backchannelLogoutSessionRequired: true,
            }),
          }),
        onSome: (reason) =>
          Effect.fail(invalidMetadata(`Unacceptable backchannel_logout_uri: ${reason}`)),
      });
    };

    /** The `frontchannel_` members a client registers, unless they are off here. */
    const checkedFrontchannel = (
      metadata: OidcClientMetadata,
    ): Effect.Effect<LogoutMembers, OidcRegistrationError> => {
      const { frontchannelLogoutUri } = metadata;
      if (
        frontchannelLogoutUri === undefined ||
        !Option.exists(logout, (left) => left.frontchannel)
      ) {
        return Effect.succeed({});
      }
      return Option.match(
        LogoutFlow.refusedFrontchannelUri(frontchannelLogoutUri, metadata.redirectUris),
        {
          onNone: () =>
            Effect.succeed({
              frontchannelLogoutUri,
              ...(metadata.frontchannelLogoutSessionRequired === true && {
                frontchannelLogoutSessionRequired: true,
              }),
            }),
          onSome: (reason) =>
            Effect.fail(invalidMetadata(`Unacceptable frontchannel_logout_uri: ${reason}`)),
        },
      );
    };

    /** The logout members a client registers; those the provider has turned off are ignored. */
    const checkedLogout = (metadata: OidcClientMetadata) =>
      Option.isNone(logout)
        ? Effect.succeed({})
        : Effect.zipWith(
            checkedBackchannel(metadata),
            checkedFrontchannel(metadata),
            (backchannel, frontchannel) => ({
              ...definedKeys({ postLogoutRedirectUris: metadata.postLogoutRedirectUris }),
              ...backchannel,
              ...frontchannel,
            }),
          );

    /** {@link checkedLogout} for an administrator's input. */
    const checkLogoutInput = (
      postLogoutRedirectUris: ReadonlyArray<string>,
      backchannelLogoutUri: Option.Option<string>,
      frontchannel: {
        readonly uri: Option.Option<string>;
        readonly redirectUris: ReadonlyArray<string>;
      },
    ) =>
      Effect.gen(function* () {
        if (!Array.isReadonlyArrayEmpty(postLogoutRedirectUris)) {
          yield* checkRedirectUris(postLogoutRedirectUris);
        }
        const refusal = Option.orElse(
          Option.map(
            Option.flatMap(backchannelLogoutUri, refusedLogoutUri),
            (reason) => `Unacceptable backchannel logout URI: ${reason}`,
          ),
          () =>
            Option.map(
              Option.flatMap(frontchannel.uri, (uri) =>
                LogoutFlow.refusedFrontchannelUri(uri, frontchannel.redirectUris),
              ),
              (reason) => `Unacceptable frontchannel logout URI: ${reason}`,
            ),
        );
        if (Option.isSome(refusal)) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_REDIRECT_URI_INVALID,
            message: refusal.value,
          });
        }
        return yield* Effect.void;
      });

    /** RFC 7591 §2: a client's grant and response types, which must agree. */
    const checkedResponseTypes = Effect.fnUntraced(function* (metadata: OidcClientMetadata) {
      const grantTypes = metadata.grantTypes ?? ["authorization_code"];
      const grantable = [...OIDC_DYNAMIC_GRANT_TYPES, ...(responses.legacy ? ["implicit"] : [])];
      const badGrant = Array.findFirst(grantTypes, (grant) => !Array.contains(grantable, grant));
      if (Option.isSome(badGrant)) {
        return yield* invalidMetadata(`Unsupported grant_type: ${badGrant.value}`);
      }
      const supported = Responses.supportedTypes(responses);
      const responseTypes = yield* Effect.forEach(
        metadata.responseTypes ?? ["code"],
        (value) =>
          Option.filter(Responses.parseResponseType(value), (type) =>
            Array.contains(supported, type),
          ).pipe(
            Effect.fromOption,
            Effect.mapError(() => invalidMetadata(`Unsupported response_type: ${value}`)),
          ),
        { concurrency: 1 },
      );
      const issued = Array.map(responseTypes, Responses.issuedBy);
      const usesCode = Array.some(issued, ({ code }) => code);
      if (usesCode !== grantTypes.includes("authorization_code")) {
        return yield* invalidMetadata(
          usesCode
            ? "grant_types must include authorization_code"
            : "response_types must include code",
        );
      }
      if (Array.some(responseTypes, Responses.isLegacy) && !grantTypes.includes("implicit")) {
        return yield* invalidMetadata("grant_types must include implicit");
      }
      if (Array.isReadonlyArrayEmpty(responseTypes)) {
        return yield* invalidMetadata("response_types must not be empty");
      }
      if (
        metadata.dpopBoundAccessTokens === true &&
        Array.some(issued, ({ accessToken }) => accessToken)
      ) {
        return yield* invalidMetadata("dpop_bound_access_tokens excludes the token response types");
      }

      return { grantTypes, responseTypes };
    });

    /**
     * Validate RFC 7591 metadata and fill in the spec defaults. Anything the
     * provider cannot honour is rejected rather than silently narrowed, so a
     * client never believes it registered for a grant it will not receive.
     */
    const normalizeMetadata = (
      metadata: OidcClientMetadata,
    ): Effect.Effect<NormalizedOidcClientMetadata, OidcRegistrationError> =>
      Effect.gen(function* () {
        const { grantTypes, responseTypes } = yield* checkedResponseTypes(metadata);
        const applicationType = yield* checkRegisteredRedirectUris(
          // OIDC Registration §2: a client is `web` by default, and a web client
          // sent tokens in the front channel takes them at https URLs alone.
          Array.some(responseTypes, Responses.isLegacy)
            ? { applicationType: "web", ...metadata }
            : metadata,
          dcr?.allowedRedirectUriSchemes ?? [],
        );

        // RFC 7591 §2: omitted `token_endpoint_auth_method` means client_secret_basic.
        const authMethod = metadata.tokenEndpointAuthMethod ?? "client_secret_basic";
        if (!isTokenEndpointAuthMethod(authMethod) || !authMethodsSupported.includes(authMethod)) {
          return yield* invalidMetadata(`Unsupported token_endpoint_auth_method: ${authMethod}`);
        }
        const keys = authMethod === "private_key_jwt" ? yield* clientKeySource(metadata) : {};
        if (metadata.dpopBoundAccessTokens === true && Option.isNone(replayStore)) {
          return yield* invalidMetadata("dpop_bound_access_tokens is not supported");
        }
        const sector = yield* checkedSector(metadata);
        const logoutUris = yield* checkedLogout(metadata);

        const scope = metadata.scope ?? dcr?.defaultScope ?? allowedScopes.join(" ");
        const scopes = parseScopes(scope);
        const badScope = Array.findFirst(scopes, (text) => !supportedScopes.includes(text));
        if (Option.isSome(badScope))
          return yield* invalidMetadata(`Unsupported scope: ${badScope.value}`);
        if (Array.isReadonlyArrayEmpty(scopes)) {
          return yield* invalidMetadata("scope must not be empty");
        }
        // An OpenID client reaches the refresh_token grant only with
        // offline_access; a plain OAuth client needs none.
        if (
          grantTypes.includes("refresh_token") &&
          scopes.includes("openid") &&
          !scopes.includes("offline_access")
        ) {
          return yield* invalidMetadata(
            "the refresh_token grant requires the offline_access scope with openid",
          );
        }

        return {
          redirectUris: metadata.redirectUris,
          tokenEndpointAuthMethod: authMethod,
          grantTypes,
          responseTypes,
          clientName: metadata.clientName ?? "Dynamic Client",
          scope: scopes.join(" "),
          ...keys,
          ...sector,
          ...logoutUris,
          ...(metadata.dpopBoundAccessTokens === true && { dpopBoundAccessTokens: true }),
          ...(Option.isSome(applicationType) && { applicationType: applicationType.value }),
        } satisfies NormalizedOidcClientMetadata;
      });

    /**
     * A client from its Client ID Metadata Document, with how long to cache
     * it: fetched only from an allowed host, checked like a registration, and
     * never stored. A refusal is logged and reads as an unknown client.
     */
    const metadataDocumentClient = (
      remote: OutboundHttp.Outbound,
      settings: OidcClientIdMetadataDocumentConfig,
      clientId: string,
    ): Effect.Effect<Option.Option<readonly [OidcClient, Duration.Duration]>> =>
      Effect.gen(function* () {
        yield* admitHost(settings, new URL(clientId).host);
        const document = yield* MetadataDocument.fetchDocument(remote, clientId, {
          maxBytes: settings.maxBytes ?? DEFAULT_METADATA_DOCUMENT_BYTES,
          defaultMaxAge: Duration.fromInputUnsafe(settings.defaultMaxAge ?? "5 minutes"),
          maxAge: Duration.fromInputUnsafe(settings.maxAge ?? "1 day"),
        });
        const normalized = yield* normalizeMetadata({
          redirectUris: document.redirectUris,
          tokenEndpointAuthMethod: document.tokenEndpointAuthMethod,
          clientName: document.clientName,
          ...definedKeys({
            grantTypes: document.grantTypes,
            responseTypes: document.responseTypes,
            scope: document.scope,
            jwks: document.jwks,
            jwksUri: document.jwksUri,
            applicationType: document.applicationType,
            postLogoutRedirectUris: document.postLogoutRedirectUris,
            backchannelLogoutUri: document.backchannelLogoutUri,
            frontchannelLogoutUri: document.frontchannelLogoutUri,
            frontchannelLogoutSessionRequired: document.frontchannelLogoutSessionRequired,
          }),
        });
        const client = metadataDocumentRecord(document, normalized, yield* DateTime.now);

        return Option.some([client, document.maxAge] as const);
      }).pipe(
        Effect.catch((error) =>
          Effect.logWarning("Refused a client metadata document").pipe(
            Effect.annotateLogs({
              host: new URL(clientId).host,
              reason: Predicate.isTagged(error, "MetadataDocumentError")
                ? error.message
                : error.description,
            }),
            Effect.as(Option.none()),
          ),
        ),
      );
    const warnedHosts = MutableHashSet.empty<string>();
    /** Refuse a host outside `allowedHosts`; with none, log each new host once. */
    const warnOnce = (host: string) =>
      Effect.suspend(() => {
        if (MutableHashSet.has(warnedHosts, host)) return Effect.void;
        MutableHashSet.add(warnedHosts, host);
        return Effect.logWarning("Accepting a client metadata document from a new host").pipe(
          Effect.annotateLogs({ host }),
        );
      });
    const admitHost = (settings: OidcClientIdMetadataDocumentConfig, host: string) => {
      if (settings.allowedHosts === undefined) return warnOnce(host);
      return settings.allowedHosts.includes(host)
        ? Effect.void
        : Effect.fail(
            new MetadataDocument.MetadataDocumentError({ message: "Host is not in allowedHosts" }),
          );
    };
    const metadataDocumentSettings = config.clientIdMetadataDocuments;
    if (metadataDocumentSettings !== undefined && Option.isNone(outbound)) {
      return yield* Effect.die(
        new OidcProviderConfigError({
          message: "clientIdMetadataDocuments needs an HttpClient in context",
        }),
      );
    }
    const metadataDocuments =
      metadataDocumentSettings === undefined || Option.isNone(outbound)
        ? Option.none()
        : Option.some(
            yield* Cache.makeWith(
              (clientId: string) =>
                metadataDocumentClient(outbound.value, metadataDocumentSettings, clientId),
              {
                capacity: metadataDocumentSettings.capacity ?? 1000,
                timeToLive: (exit) =>
                  Exit.isSuccess(exit) && Option.isSome(exit.value)
                    ? exit.value.value[1]
                    : (metadataDocumentSettings.refusalMaxAge ?? "1 minute"),
              },
            ),
          );

    /** Run the registration policy and turn its verdict into a disposition. */
    const applyRegistrationPolicy = (metadata: NormalizedOidcClientMetadata) =>
      Effect.gen(function* () {
        if (dcr?.policy === undefined) return allowRegistration;
        const verdict = yield* dcr.policy(metadata);
        const disposition: OidcRegistrationDisposition = Predicate.isBoolean(verdict)
          ? { allow: verdict }
          : verdict;
        if (!disposition.allow) {
          return yield* new OidcRegistrationError({
            // RFC 7591 §3.2.2 has no generic refusal code: a policy that
            // dislikes the metadata reports invalid_client_metadata, and one
            // refusing the caller outright can ask for access_denied (403).
            error: disposition.error ?? "invalid_client_metadata",
            ...(disposition.errorDescription !== undefined && {
              description: disposition.errorDescription,
            }),
          });
        }

        return disposition;
      });

    /**
     * RFC 7592 §2: authenticate a management call with its registration access
     * token. An unknown client is answered exactly like a bad token so the
     * endpoint cannot be used to enumerate client ids.
     */
    const authenticateRegistrationAccess = (clientId: string, token: string) =>
      Effect.gen(function* () {
        const foundClient = yield* clientStore.getByClientId(clientId);
        if (
          Option.isNone(foundClient) ||
          foundClient.value.registrationAccessTokenHash === undefined ||
          !(yield* matchesSecret(token, foundClient.value.registrationAccessTokenHash))
        ) {
          return yield* new OidcRegistrationError({
            error: "invalid_token",
            description: "Invalid registration access token",
          });
        }

        const client = foundClient.value;
        return client;
      });

    /**
     * The RFC 8414 core: the fields an OAuth 2.0 client (an MCP client, say)
     * needs, shared verbatim by the OIDC discovery document.
     *
     * `registration_endpoint` (optional in RFC 8414) is advertised only once
     * dynamic registration is enabled, pointing at the RFC 7591 endpoint.
     * Without it there is no endpoint an OAuth client can register at: client
     * administration (`/oauth-clients`) is admin-gated JSON:API, not RFC 7591.
     */
    const authorizationServerMetadata = (): Types.JsonObject => ({
      issuer: config.issuer,
      authorization_endpoint: authorizationEndpoint,
      token_endpoint: tokenEndpoint,
      jwks_uri: `${config.issuer}/.well-known/jwks.json`,
      ...(dynamicRegistration.enabled && {
        registration_endpoint: `${config.issuer}/register`,
      }),
      scopes_supported: [...supportedScopes],
      response_types_supported: [...Responses.supportedTypes(responses)],
      response_modes_supported: [...Responses.supportedModes(responses)],
      grant_types_supported: [
        ...Exchange.OIDC_GRANT_TYPES,
        ...(responses.legacy ? ["implicit"] : []),
      ],
      token_endpoint_auth_methods_supported: [...authMethodsSupported],
      revocation_endpoint: revocationEndpoint,
      revocation_endpoint_auth_methods_supported: [...authMethodsSupported],
      ...(Array.isReadonlyArrayNonEmpty(introspectionClients) && {
        introspection_endpoint: introspectionEndpoint,
        introspection_endpoint_auth_methods_supported: authMethodsSupported.filter(
          (method) => method !== "none",
        ),
      }),
      ...(Option.isSome(replayStore) && {
        token_endpoint_auth_signing_alg_values_supported: [...assertionAlgorithms],
        revocation_endpoint_auth_signing_alg_values_supported: [...assertionAlgorithms],
        dpop_signing_alg_values_supported: [...proofAlgorithms],
      }),
      ...(Option.isSome(pushedRequests) && {
        pushed_authorization_request_endpoint: parEndpoint,
        require_pushed_authorization_requests: pushedRequests.value.required,
      }),
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true,
      ...(Option.isSome(metadataDocuments) && { client_id_metadata_document_supported: true }),
    });

    return {
      dynamicRegistration,

      registerDynamicClient: Effect.fn("OidcProviderService.registerDynamicClient")(
        (metadata: OidcClientMetadata, options?: { readonly initialAccessToken?: string }) =>
          Effect.gen(function* () {
            yield* requireDynamicRegistration;
            yield* verifyInitialAccessToken(options?.initialAccessToken);
            const normalized = yield* normalizeMetadata(metadata);
            const disposition = yield* applyRegistrationPolicy(normalized);

            const isPublic = normalized.tokenEndpointAuthMethod === "none";
            const usesSecret =
              !isPublic && normalized.tokenEndpointAuthMethod !== "private_key_jwt";
            const clientSecret = usesSecret ? yield* randomToken() : undefined;
            const registrationAccessToken = yield* randomToken();
            const clientId = yield* randomClientId();
            const now = yield* DateTime.now;
            const client = yield* clientStore.create({
              clientId,
              ...(clientSecret !== undefined && {
                clientSecretHash: yield* hashSecret(clientSecret),
              }),
              name: normalized.clientName,
              redirectUris: normalized.redirectUris,
              // Public clients are `native`: the authorize endpoint then
              // requires PKCE and the token endpoint refuses a code without it.
              type: isPublic ? "native" : "web",
              skipConsent: disposition.skipConsent ?? dcr?.skipConsent ?? false,
              disabled: false,
              metadata: {},
              createdAt: now,
              updatedAt: now,
              registrationAccessTokenHash: yield* hashSecret(registrationAccessToken),
              tokenEndpointAuthMethod: normalized.tokenEndpointAuthMethod,
              grantTypes: normalized.grantTypes,
              responseTypes: normalized.responseTypes,
              scope: normalized.scope,
              ...(normalized.jwks !== undefined && { jwks: normalized.jwks }),
              ...(normalized.jwksUri !== undefined && { jwksUri: normalized.jwksUri }),
              ...(normalized.sectorIdentifierUri !== undefined && {
                sectorIdentifierUri: normalized.sectorIdentifierUri,
              }),
              ...(normalized.dpopBoundAccessTokens === true && { dpopBoundAccessTokens: true }),
              ...(normalized.applicationType !== undefined && {
                applicationType: normalized.applicationType,
              }),
              ...logoutMembers(normalized),
              dynamicallyRegistered: true,
            });

            return {
              client,
              ...(clientSecret !== undefined && { clientSecret }),
              registrationAccessToken,
            } satisfies DynamicallyRegisteredOidcClient;
          }).pipe(Effect.withSpan(Obs.spanNames.oidcRegisterDynamicClient)),
      ),

      readDynamicClient: Effect.fn("OidcProviderService.readDynamicClient")(function* (
        clientId: string,
        registrationAccessToken: string,
      ) {
        yield* requireDynamicRegistration;
        return yield* authenticateRegistrationAccess(clientId, registrationAccessToken);
      }),

      updateDynamicClient: Effect.fn("OidcProviderService.updateDynamicClient")(function* (
        clientId: string,
        registrationAccessToken: string,
        metadata: OidcClientMetadata,
      ) {
        yield* requireDynamicRegistration;
        yield* authenticateRegistrationAccess(clientId, registrationAccessToken);
        const normalized = yield* normalizeMetadata(metadata);
        const disposition = yield* applyRegistrationPolicy(normalized);
        // Read again: the checks above may wait on the client's own server, and
        // an operator may have disabled or deleted the client meanwhile.
        const existing = yield* authenticateRegistrationAccess(clientId, registrationAccessToken);
        // RFC 7592 §2.2: the client cannot change its own authentication
        // method (that would let a public client mint itself a secret, or a
        // confidential one drop to `none`), so the registered method stands.
        if (
          existing.tokenEndpointAuthMethod !== undefined &&
          normalized.tokenEndpointAuthMethod !== existing.tokenEndpointAuthMethod
        ) {
          return yield* new OidcRegistrationError({
            error: "invalid_client_metadata",
            description: "token_endpoint_auth_method cannot be changed after registration",
          });
        }
        const {
          jwks: _jwks,
          jwksUri: _jwksUri,
          dpopBoundAccessTokens: _dpopBoundAccessTokens,
          applicationType: _applicationType,
          sectorIdentifierUri: _sectorIdentifierUri,
          postLogoutRedirectUris: _postLogoutRedirectUris,
          backchannelLogoutUri: _backchannelLogoutUri,
          backchannelLogoutSessionRequired: _backchannelLogoutSessionRequired,
          frontchannelLogoutUri: _frontchannelLogoutUri,
          frontchannelLogoutSessionRequired: _frontchannelLogoutSessionRequired,
          ...kept
        } = existing;
        return yield* clientStore.update({
          ...kept,
          ...logoutMembers(normalized),
          ...(normalized.applicationType !== undefined && {
            applicationType: normalized.applicationType,
          }),
          ...(normalized.jwks !== undefined && { jwks: normalized.jwks }),
          ...(normalized.jwksUri !== undefined && { jwksUri: normalized.jwksUri }),
          ...(normalized.sectorIdentifierUri !== undefined && {
            sectorIdentifierUri: normalized.sectorIdentifierUri,
          }),
          ...(normalized.dpopBoundAccessTokens === true && { dpopBoundAccessTokens: true }),
          name: normalized.clientName,
          redirectUris: normalized.redirectUris,
          grantTypes: normalized.grantTypes,
          responseTypes: normalized.responseTypes,
          scope: normalized.scope,
          ...(disposition.skipConsent !== undefined && { skipConsent: disposition.skipConsent }),
          updatedAt: yield* DateTime.now,
        });
      }),

      deleteDynamicClient: Effect.fn("OidcProviderService.deleteDynamicClient")(function* (
        clientId: string,
        registrationAccessToken: string,
      ) {
        yield* requireDynamicRegistration;
        const client = yield* authenticateRegistrationAccess(clientId, registrationAccessToken);
        yield* clientStore.delete(client.clientId);
      }),

      registerClient: Effect.fn("OidcProviderService.registerClient")(function* (
        input: RegisterOidcClientInput,
        registrarUserId?: string,
      ) {
        if (fapi2) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_CLIENT_STATIC,
            message: "A FAPI 2.0 client needs a key: configure it in trustedClients with jwks",
          });
        }
        yield* checkRedirectUris(input.redirectUris, input.grantTypes);
        yield* checkLogoutInput(
          input.postLogoutRedirectUris ?? [],
          Option.fromUndefinedOr(input.backchannelLogoutUri),
          {
            uri: Option.fromUndefinedOr(input.frontchannelLogoutUri),
            redirectUris: input.redirectUris,
          },
        );
        const type = input.type ?? "web";
        const clientSecret = type === "web" ? yield* randomToken() : undefined;
        const clientId = yield* randomClientId();
        const now = yield* DateTime.now;
        const client = yield* clientStore.create({
          clientId,
          ...(clientSecret !== undefined && { clientSecretHash: yield* hashSecret(clientSecret) }),
          name: input.name,
          redirectUris: input.redirectUris,
          type,
          skipConsent: input.skipConsent ?? false,
          disabled: false,
          metadata: input.metadata ?? {},
          ...(registrarUserId !== undefined && { userId: registrarUserId }),
          ...definedKeys({
            postLogoutRedirectUris: input.postLogoutRedirectUris,
            backchannelLogoutUri: input.backchannelLogoutUri,
            frontchannelLogoutUri: input.frontchannelLogoutUri,
            frontchannelLogoutSessionRequired: input.frontchannelLogoutSessionRequired,
            grantTypes: input.grantTypes,
            scope: input.scope,
            responseTypes: input.responseTypes,
          }),
          createdAt: now,
          updatedAt: now,
        });

        return {
          client,
          ...(clientSecret !== undefined && { clientSecret }),
        } satisfies RegisteredOidcClient;
      }),

      getClient: Effect.fn("OidcProviderService.getClient")(getClient),

      listClients: clientStore.list.pipe(Effect.withSpan("OidcProviderService.listClients")),

      updateClient: Effect.fn("OidcProviderService.updateClient")(function* (
        clientId: string,
        input: UpdateOidcClientInput,
      ) {
        if (HashMap.has(trustedClients, clientId)) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_CLIENT_STATIC,
            message: "Trusted clients are configured statically and cannot be updated",
          });
        }
        const foundExisting = yield* clientStore.getByClientId(clientId);
        if (Option.isNone(foundExisting)) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_CLIENT_NOT_FOUND,
            message: "Client not found",
          });
        }
        const existing = foundExisting.value;
        if (input.redirectUris !== undefined) {
          yield* checkRedirectUris(input.redirectUris, input.grantTypes ?? existing.grantTypes);
        }
        const { backchannelLogoutUri, frontchannelLogoutUri, ...kept } = existing;
        const logoutUri =
          input.backchannelLogoutUri ?? Option.fromUndefinedOr(backchannelLogoutUri);
        const iframeUri =
          input.frontchannelLogoutUri ?? Option.fromUndefinedOr(frontchannelLogoutUri);
        yield* checkLogoutInput(
          input.postLogoutRedirectUris ?? [],
          input.backchannelLogoutUri ?? Option.none(),
          // Judged by the redirect URIs it will stand beside, whichever of the two changes.
          { uri: iframeUri, redirectUris: input.redirectUris ?? existing.redirectUris },
        );
        return yield* clientStore.update({
          ...kept,
          ...definedKeys({
            backchannelLogoutUri: Option.getOrUndefined(logoutUri),
            frontchannelLogoutUri: Option.getOrUndefined(iframeUri),
            frontchannelLogoutSessionRequired: input.frontchannelLogoutSessionRequired,
            postLogoutRedirectUris: input.postLogoutRedirectUris,
            name: input.name,
            redirectUris: input.redirectUris,
            skipConsent: input.skipConsent,
            disabled: input.disabled,
            metadata: input.metadata,
            grantTypes: input.grantTypes,
            scope: input.scope,
            responseTypes: input.responseTypes,
          }),
          updatedAt: yield* DateTime.now,
        });
      }),

      deleteClient: Effect.fn("OidcProviderService.deleteClient")(function* (clientId: string) {
        if (Option.isNone(yield* clientStore.getByClientId(clientId))) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_CLIENT_NOT_FOUND,
            message: "Client not found",
          });
        }
        yield* clientStore.delete(clientId);
        // A deleted client's tokens grant nothing; delete them with it.
        return yield* tokenStore.deleteByClientId(clientId);
      }),

      authorize: Effect.fn("OidcProviderService.authorize")(
        (user: Types.User, sent: OidcAuthorizeRequest | OidcPushedAuthorizeRequest) =>
          Effect.gen(function* () {
            yield* guardCurrentSession;
            const { problem, pushed, request } = yield* openRequest(sent);
            // Unknown client / unregistered redirect_uri: NEVER redirect (RFC 6749 §4.1.2.1).
            const foundClient = yield* getClient(request.clientId);
            if (Option.isNone(foundClient) || foundClient.value.disabled) {
              return yield* new OidcProviderError({
                code: ErrorCode.OIDC_CLIENT_NOT_FOUND,
                message: "Unknown client",
              });
            }
            const client = foundClient.value;
            if (!client.redirectUris.includes(request.redirectUri)) {
              return yield* new OidcProviderError({
                code: ErrorCode.OIDC_REDIRECT_URI_INVALID,
                message: "Unregistered redirect_uri",
              });
            }

            const target = targetOf(request);
            const errorRedirect = (error: string) => refuseTo(target, error);

            if (Option.isSome(problem)) return errorRedirect(problem.value);
            const checked = readGrantRequest(client, request);
            if (Result.isFailure(checked)) return errorRedirect(checked.failure);
            const { claims, scopes, type } = checked.success;
            const signIn = yield* signInFor(client, user, request, claims);
            if (Option.isSome(signIn)) return signIn.value;

            const prompts = SignIn.parsePrompts(request.prompt);
            const session = yield* grantSession(client, Option.fromUndefinedOr(request.sessionId));
            const codeFields = {
              clientId: client.clientId,
              userId: user.id,
              scopes,
              redirectUri: request.redirectUri,
              ...(request.state !== undefined && { state: request.state }),
              ...(request.codeChallenge !== undefined && {
                codeChallenge: request.codeChallenge,
                codeChallengeMethod: "S256" as const,
              }),
              ...(request.nonce !== undefined && { nonce: request.nonce }),
              ...(!Array.isReadonlyArrayEmpty(resources) &&
                request.resource !== undefined && { resource: request.resource }),
              ...(request.authentication !== undefined && {
                authentication: reportedAuthentication(request.authentication),
              }),
              ...Claims.grantedClaims(claims),
              ...(Option.isSome(session) && { session: session.value }),
              ...definedKeys({ dpopJkt: codeKey(request) }),
            };

            // Consent: skipped for trusted/first-party clients, or when a prior
            // consent already covers every requested scope at the resource the
            // request names (unless prompt=consent).
            const consentScopes = consentScopesOf(codeFields);
            let consentNeeded = !client.skipConsent;
            if (consentNeeded && !prompts.includes("consent")) {
              const existing = yield* consentStore.get(user.id, client.clientId);
              const covered = Option.map(existing, (consent) =>
                coveredScopes(consent, Option.fromUndefinedOr(codeFields.resource)),
              );
              if (
                Option.exists(covered, (held) =>
                  consentScopes.every((consentScope) => held.includes(consentScope)),
                )
              ) {
                consentNeeded = false;
              }
            }

            // prompt=none: no UI may be shown — return immediately with an error
            // if interaction is needed (RFC 6749 / OIDC Core §3.1.2.1).
            if (prompts.includes("none") && consentNeeded) {
              return errorRedirect("interaction_required");
            }

            if (consentNeeded) {
              if (config.consentPage === undefined) {
                return errorRedirect("consent_required");
              }
              const consentCode = yield* issueCode("pending_consent", {
                ...codeFields,
                responseType: type,
                responseMode: target.mode,
                ...definedKeys({ requestUriHash: Option.getOrUndefined(pushed) }),
              });
              return {
                type: "consent",
                consentCode,
                redirectTo: buildRedirect(config.consentPage, {
                  consent_code: consentCode,
                  client_id: client.clientId,
                  client_name: client.name,
                  redirect_uri: request.redirectUri,
                  ...clientDisplay(client, request.redirectUri),
                  scope: consentScopes.join(" "),
                  ...definedKeys({ resource: codeFields.resource, state: request.state }),
                }),
              } satisfies OidcAuthorizeResult;
            }

            if (!(yield* spendPushed(pushed))) return errorRedirect("invalid_request_uri");
            return yield* answerGrant(client, type, codeFields, target);
          }).pipe(
            Effect.flatMap((result) => answerWithSessionState(sent, result)),
            Effect.withSpan(Obs.spanNames.oidcAuthorize),
          ),
      ),

      authorizeAnonymous: Effect.fn("OidcProviderService.authorizeAnonymous")(function* (
        sent: OidcAuthorizeRequest | OidcPushedAuthorizeRequest,
      ) {
        const { problem, pushed, request } = yield* openRequest(sent);
        const prompts = SignIn.parsePrompts(request.prompt);
        const refusal = Option.orElse(problem, () =>
          prompts.includes("none") ? Option.some("login_required") : Option.none(),
        );
        if (Option.isSome(refusal)) {
          // No UI may be shown, but only a registered redirect URI is answered.
          const client = yield* getClient(request.clientId).pipe(
            Effect.catchTag("AuthError", () => Effect.succeedNone),
          );
          if (
            Option.exists(client, (oidcClient) =>
              oidcClient.redirectUris.includes(request.redirectUri),
            )
          ) {
            return yield* answerWithSessionState(sent, refuseTo(targetOf(request), refusal.value));
          }
        }
        const page = SignIn.requiredSignIn({
          prompts,
          maxAge: Option.fromUndefinedOr(request.maxAge),
          authentication: Option.none(),
          startedAt: Option.none(),
          now: yield* Clock.currentTimeMillis,
        });

        // An ordinary request needs no record: any sign-in answers it. A pushed
        // one does, to be read again after its `request_uri` has expired.
        const recorded = Option.orElse(page, () => Option.as(pushed, "login" as const));
        return Option.isSome(recorded)
          ? yield* sendToSignIn(request, recorded.value)
          : ({
              type: "sign_in",
              prompt: "login",
              redirectTo: loginPageFor(request, { redirect_to: resumeUrlOf(request) }),
            } satisfies OidcAuthorizeResult);
      }),

      consent: Effect.fn("OidcProviderService.consent")(
        (userId: string, consentCode: string, accept: boolean, browserState?: string) =>
          Effect.gen(function* () {
            yield* guardCurrentSession;
            const foundPending = yield* lookupByToken(secretDigests, codeStore.get)(consentCode);
            if (
              Option.isNone(foundPending) ||
              foundPending.value.kind !== "pending_consent" ||
              foundPending.value.userId !== userId ||
              DateTime.isGreaterThan(yield* DateTime.now, foundPending.value.expiresAt)
            ) {
              return yield* new OidcProviderError({
                code: ErrorCode.OIDC_CONSENT_INVALID,
                message: "Consent request not found or expired",
              });
            }
            const pending = foundPending.value;
            // Spend the consent request atomically: of concurrent
            // answers to one request, only one proceeds.
            if (Option.isNone(yield* codeStore.consume(pending.codeHash))) {
              return yield* new OidcProviderError({
                code: ErrorCode.OIDC_CONSENT_INVALID,
                message: "Consent request not found or expired",
              });
            }

            if (!(yield* spendPushed(Option.fromUndefinedOr(pending.requestUriHash)))) {
              return yield* new OidcProviderError({
                code: ErrorCode.OIDC_CONSENT_INVALID,
                message: "Consent request already answered",
              });
            }

            const target: ResponseTarget = {
              mode: pending.responseMode ?? "query",
              redirectUri: pending.redirectUri,
              ...definedKeys({ state: pending.state }),
            };
            const answer = <A extends Responses.Delivery>(response: A) =>
              withSessionState(response, pending.clientId, Option.fromUndefinedOr(browserState));
            if (!accept) return yield* answer(refuseTo(target, "access_denied"));

            const now = yield* DateTime.now;
            const existing = yield* consentStore.get(userId, pending.clientId);
            yield* consentStore.upsert({
              userId,
              clientId: pending.clientId,
              ...withGrant(
                existing,
                consentScopesOf(pending),
                Option.fromUndefinedOr(pending.resource),
              ),
              createdAt: Option.match(existing, {
                onNone: () => now,
                onSome: (oidcConsent) => oidcConsent.createdAt,
              }),
              ...Option.match(existing, {
                onNone: () => ({}),
                onSome: ({ claims }) => definedKeys({ claims }),
              }),
              updatedAt: now,
            });

            const {
              codeHash: _hash,
              kind: _kind,
              expiresAt: _e,
              createdAt: _c,
              requestUriHash: _pushed,
              responseType = "code",
              responseMode: _mode,
              ...fields
            } = pending;
            const client = Option.filter(
              yield* getClient(pending.clientId),
              ({ disabled }) => !disabled,
            );
            const response = yield* Option.match(client, {
              onNone: () => Effect.succeed(refuseTo(target, "unauthorized_client")),
              onSome: (found) => answerGrant(found, responseType, fields, target),
            });
            return yield* answer(response);
          }).pipe(Effect.withSpan(Obs.spanNames.oidcConsent)),
      ),

      token: Effect.fn("OidcProviderService.token")((request: OidcTokenRequest) =>
        Effect.gen(function* () {
          const client = yield* authenticateClient(request);

          // RFC 6749 §5.2: a client may only use the grants it registered for.
          if (!mayUseGrant(client, request.grantType)) {
            return yield* new OidcTokenError({
              error: "unauthorized_client",
              description: `The client is not registered for the ${request.grantType} grant`,
            });
          }
          // Checked before a code or refresh token is spent, so a bad proof
          // leaves the grant for a retry.
          const jkt = yield* tokenRequestKey(client, request.dpopProof);
          const bindRefreshToken = !isConfidential(client);

          if (request.grantType === "authorization_code") {
            if (request.code === undefined) {
              return yield* new OidcTokenError({
                error: "invalid_request",
                description: "Missing code",
              });
            }
            const codeDigests = yield* secretDigests(request.code);
            const [codeHash, foundRecord] = yield* locateByToken(
              () => Effect.succeed(codeDigests),
              codeStore.get,
            )(request.code);
            const spentCodeKeys = keyedDigests("spent-code", codeDigests);
            if (Option.isNone(foundRecord)) {
              // A code already redeemed: revoke what it was exchanged for
              // (RFC 6749 §4.1.2, RFC 9700 §2.1.1).
              yield* revokeIfRotated(yield* spentCodeKeys);
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            if (
              foundRecord.value.kind !== "authorization_code" ||
              foundRecord.value.clientId !== client.clientId
            ) {
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            const record = foundRecord.value;
            yield* requireCodeKey(record, jkt);
            // Checked before the spend, so a wrong resource leaves the code.
            const audience = yield* grantAudience(
              Option.fromUndefinedOr(request.resource),
              Option.fromUndefinedOr(record.resource),
            );
            // The family this code's tokens join, recorded before the spend so
            // that a replay which finds the code gone always finds it. Derived
            // from the code: concurrent redemptions write one record, and a
            // family of its own in each would hide the winner's tokens.
            const familyId = yield* codeFamily(codeHash);
            const now = yield* DateTime.now;
            yield* tokenStore.create({
              tokenHash: yield* rotationRecordKey(yield* spentCodeKey(codeHash)),
              kind: "rotated",
              clientId: record.clientId,
              userId: record.userId,
              scopes: [],
              expiresAt: DateTime.add(now, {
                milliseconds: Math.max(accessTokenExpiresIn, refreshTokenExpiresIn),
              }),
              createdAt: now,
              familyId,
            });
            // Single use: burn the code before any further checks so a replay
            // (even with corrected parameters) always fails. `consume` is
            // atomic, so of concurrent redemptions of one code only one
            // gets past here (RFC 6749 §4.1.2); the loser revokes the winner's.
            if (Option.isNone(yield* codeStore.consume(record.codeHash))) {
              yield* revokeIfRotated(yield* spentCodeKeys);
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
              return yield* new OidcTokenError({
                error: "invalid_grant",
                description: "Code expired",
              });
            }
            if (request.redirectUri !== record.redirectUri) {
              return yield* new OidcTokenError({
                error: "invalid_grant",
                description: "redirect_uri mismatch",
              });
            }
            if (record.codeChallenge !== undefined) {
              const computedChallenge =
                request.codeVerifier !== undefined
                  ? yield* hashCodeVerifier(request.codeVerifier)
                  : undefined;
              if (
                computedChallenge === undefined ||
                !(yield* secretEquals(computedChallenge, record.codeChallenge))
              ) {
                return yield* new OidcTokenError({
                  error: "invalid_grant",
                  description: "PKCE verification failed",
                });
              }
            } else if (request.codeVerifier !== undefined) {
              // RFC 9700 §4.8.2: a verifier for a request that carried no
              // challenge is a downgrade (the challenge was stripped), so
              // the code was not issued to this client's own flow.
              return yield* new OidcTokenError({
                error: "invalid_grant",
                description: "PKCE verification failed",
              });
            } else if (!isConfidential(client)) {
              // Public client without PKCE: never issue tokens.
              return yield* new OidcTokenError({
                error: "invalid_grant",
                description: "PKCE required",
              });
            }
            const issued = yield* issueTokens({
              client,
              userId: record.userId,
              scopes: record.scopes,
              familyId,
              ...(record.nonce !== undefined && { nonce: record.nonce }),
              jkt,
              bindRefreshToken,
              audience,
              refreshGrantAllowed: refreshGrantAllowed(client),
              authentication: Option.fromUndefinedOr(record.authentication),
              claims: Option.fromUndefinedOr(record.claims),
              sid: Option.fromUndefinedOr(record.session?.sid),
            });
            // A replay of this code arrived meanwhile and revoked the family;
            // these tokens belong to it too.
            if (Option.isSome(yield* tokenStore.get(yield* revokedFamilyKey(familyId)))) {
              yield* tokenStore.deleteByFamily(familyId);
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            return issued;
          }

          if (request.grantType === "refresh_token") {
            if (request.refreshToken === undefined) {
              return yield* new OidcTokenError({
                error: "invalid_request",
                description: "Missing refresh_token",
              });
            }

            const presentedHashes = yield* secretDigests(request.refreshToken);
            const [, foundRecord] = yield* locateByToken(
              () => Effect.succeed(presentedHashes),
              tokenStore.get,
            )(request.refreshToken);

            if (Option.isNone(foundRecord)) {
              yield* revokeIfRotated(presentedHashes);
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            const record = foundRecord.value;
            const { userId } = record;
            if (
              record.kind !== "refresh" ||
              record.clientId !== client.clientId ||
              userId === undefined
            ) {
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            // RFC 9449 §5: a bound refresh token is used only with its key.
            // Refused before the rotation, so whoever holds the token without
            // the key cannot revoke its family.
            if (record.jkt !== undefined && !Option.contains(jkt, record.jkt)) {
              return yield* invalidDpopProof("The refresh token is bound to another DPoP key");
            }
            const audience = yield* grantAudience(
              Option.fromUndefinedOr(request.resource),
              Option.fromUndefinedOr(record.audience),
            );

            // RFC 6749 §6: client may request a strict subset of original scopes.
            // Checked before the rotation: an error response rejects the
            // request, it does not spend the refresh token (RFC 6749 §5.2).
            let effectiveScopes = record.scopes;
            if (request.scope !== undefined) {
              const requested = parseScopes(request.scope);
              if (requested.some((text) => !record.scopes.includes(text))) {
                return yield* new OidcTokenError({
                  error: "invalid_scope",
                  description: "Requested scopes exceed those of the original grant",
                });
              }
              effectiveScopes = requested;
            }

            const grant = {
              client,
              userId,
              scopes: effectiveScopes,
              jkt,
              audience,
              authentication: Option.fromUndefinedOr(record.authentication),
              claims: Option.fromUndefinedOr(record.claims),
              sid: Option.fromUndefinedOr(record.sid),
            };
            if (fapi2) {
              return yield* refreshInPlace(record, {
                ...grant,
                familyId: record.familyId ?? record.tokenHash,
              });
            }

            // Carry the family lineage and absolute lifetime through all rotations.
            const familyId = record.familyId ?? (yield* randomToken());
            const absoluteExpiresAt = record.absoluteExpiresAt ?? record.expiresAt;

            // Leave a record of the rotation for reuse detection. It grants
            // nothing and expires with the family. It is written before the
            // spend, so a presentation that finds the token gone always finds
            // this record.
            yield* tokenStore.create({
              tokenHash: yield* rotationRecordKey(record.tokenHash),
              kind: "rotated",
              clientId: record.clientId,
              userId,
              scopes: [],
              expiresAt: absoluteExpiresAt,
              createdAt: yield* DateTime.now,
              familyId,
              absoluteExpiresAt,
            });

            // Rotation: burn the presented token, atomically. A `None` means a
            // concurrent refresh spent it first. That is reuse as surely as a
            // later replay (timing must not decide whether a stolen token's
            // family survives), so the family goes. A client that
            // double-submits a refresh (a retry, two tabs) is signed out by
            // this, by design. The winner's own tokens go too (`revokeFamily`),
            // though the winner may already have answered with them.
            if (Option.isNone(yield* tokenStore.consume(record.tokenHash))) {
              yield* revokeFamily(familyId, record);
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }

            // Absolute (non-sliding) lifetime check.
            if (DateTime.isGreaterThan(yield* DateTime.now, absoluteExpiresAt)) {
              return yield* new OidcTokenError({
                error: "invalid_grant",
                description: "Refresh token expired",
              });
            }

            const issued = yield* issueTokens({
              ...grant,
              familyId,
              absoluteExpiresAt,
              bindRefreshToken,
              refreshGrantAllowed: true,
            });
            // A concurrent refresh with the same token lost the race and
            // revoked the family; these tokens belong to it too.
            if (Option.isSome(yield* tokenStore.get(yield* revokedFamilyKey(familyId)))) {
              yield* tokenStore.deleteByFamily(familyId);
              return yield* new OidcTokenError({ error: "invalid_grant" });
            }
            return issued;
          }

          return yield* machineGrant(client, request, jkt);
        }).pipe(
          Effect.withSpan(Obs.spanNames.oidcToken, { attributes: { grant: request.grantType } }),
          Effect.tap(() => Obs.recordOidcTokenRequest(request.grantType, "success")),
          Effect.tapError(() => Obs.recordOidcTokenRequest(request.grantType, "failure")),
        ),
      ),

      revoke: Effect.fn("OidcProviderService.revoke")(function* (request: OidcRevocationRequest) {
        const client = yield* authenticateClient(request);
        const [tokenHash, found] = yield* locateByToken(
          secretDigests,
          tokenStore.get,
        )(request.token);
        // RFC 7009 §2.2: an invalid token is answered as revoked. A token of
        // another client is too, rather than confirming that it exists.
        if (
          Option.isNone(found) ||
          found.value.kind === "rotated" ||
          found.value.clientId !== client.clientId
        ) {
          return;
        }
        const record = found.value;
        // The marker `revokeFamily` writes also refuses a rotation in flight.
        // An exchanged token shares the user's family, which is not its
        // holder's to end: it goes alone, and what was exchanged from it with it.
        yield* record.familyId === undefined || record.exchangedFrom !== undefined
          ? tokenStore.delete(tokenHash)
          : revokeFamily(record.familyId, record);
      }),

      introspect: Effect.fn("OidcProviderService.introspect")(function* (
        request: OidcIntrospectionRequest,
      ) {
        const client = yield* authenticateClient(request);
        if (!isConfidential(client) || !introspectionClients.includes(client.clientId)) {
          return yield* invalidClient("The client may not introspect tokens");
        }
        return yield* request.resourceRequest === undefined
          ? introspectToken(request.token)
          : introspectAtResource(request.token, request.resourceRequest);
      }),

      userinfo: Effect.fn("OidcProviderService.userinfo")(
        (
          accessToken: string,
          presentation: OidcTokenPresentation = { scheme: "Bearer" },
          method: "GET" | "POST" = "GET",
        ) =>
          Effect.gen(function* () {
            const { client, record, user } = yield* acceptAccessToken(
              accessToken,
              Option.none(),
              presentation,
              { method, url: userinfoEndpoint },
            );
            // OIDC Core §5.3: userinfo answers only a token granted `openid`.
            if (!record.scopes.includes("openid") || Option.isNone(user)) {
              return yield* invalidToken();
            }
            return yield* claimsFor(client, user.value, record.scopes, record.claims?.userinfo);
          }).pipe(Effect.withSpan(Obs.spanNames.oidcUserinfo)),
      ),

      verifyAccessToken: Effect.fn("OidcProviderService.verifyAccessToken")(function* (
        accessToken: string,
        request: OidcResourceRequest,
      ) {
        if (!knownResource(request.resource)) {
          return yield* new OidcProviderError({
            code: ErrorCode.OIDC_RESOURCE_UNKNOWN,
            message: "Unknown resource",
          });
        }
        const { record } = yield* acceptAccessToken(
          accessToken,
          Option.some(request.resource),
          request.presentation ?? { scheme: "Bearer" },
          request,
        );

        return {
          userId: Option.fromUndefinedOr(record.userId),
          clientId: record.clientId,
          scopes: record.scopes,
          audience: request.resource,
          expiresAt: record.expiresAt,
          act:
            record.actor === undefined
              ? Option.none()
              : Option.some(
                  yield* Exchange.actClaim(record.actor, (part) => Effect.succeed(part.id)),
                ),
        } satisfies OidcAccessTokenInfo;
      }),

      parEnabled: Option.isSome(pushedRequests),

      pushAuthorizationRequest: Effect.fn("OidcProviderService.pushAuthorizationRequest")(
        pushRequest,
      ),

      logoutEnabled: Option.isSome(logout),

      endSession: Effect.fn("OidcProviderService.endSession")(
        (request: OidcEndSessionRequest, current: Option.Option<OidcCurrentSession>) =>
          Option.match(logout, {
            onNone: () => Effect.die(new OidcProviderConfigError({ message: "logout is off" })),
            onSome: (flow) => flow.endSession(request, current),
          }),
      ),

      sessionManagementEnabled: config.sessionManagement === true,

      frontchannelLogouts: Effect.fn("OidcProviderService.frontchannelLogouts")(
        ({ sessionId }: OidcCurrentSession) =>
          Option.match(logout, {
            onNone: () => Effect.succeed([]),
            onSome: (flow) => flow.frontchannelLogouts(sessionId),
          }),
      ),

      sessionsEnded: Effect.fn("OidcProviderService.sessionsEnded")((event: SessionsEndedEvent) =>
        Option.match(logout, {
          onNone: () => Effect.void,
          onSome: (flow) => flow.sessionsEnded(event),
        }),
      ),

      fedCm,

      getMetadata: () => ({
        ...authorizationServerMetadata(),
        ...(Option.isSome(logout) && {
          end_session_endpoint: `${config.issuer}/oauth2/end-session`,
          ...(logout.value.backchannel && {
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
          }),
          ...(logout.value.frontchannel && {
            frontchannel_logout_supported: true,
            frontchannel_logout_session_supported: true,
          }),
        }),
        ...(config.sessionManagement === true && {
          check_session_iframe: `${config.issuer}/oauth2/check-session`,
        }),
        userinfo_endpoint: userinfoEndpoint,
        subject_types_supported: [Option.isSome(pairwiseKey) ? "pairwise" : "public"],
        claims_parameter_supported: true,
        id_token_signing_alg_values_supported: [...jwt.signingAlgorithms],
        // Spelled out: an omitted `request_uri_parameter_supported` means true.
        request_parameter_supported: false,
        request_uri_parameter_supported: false,
        claims_supported: [
          "sub",
          "email",
          "email_verified",
          "name",
          "picture",
          "updated_at",
          ...(config.profileClaims === undefined ? [] : Claims.MAPPED_PROFILE_CLAIMS),
          "auth_time",
          "amr",
          "acr",
        ],
        prompt_values_supported: SignIn.OIDC_PROMPTS,
      }),

      issuer: config.issuer,

      getAuthorizationServerMetadata: authorizationServerMetadata,

      loginRedirect: (returnTo: string) =>
        buildRedirect(config.loginPage, { redirect_to: returnTo }),
    };
  });
