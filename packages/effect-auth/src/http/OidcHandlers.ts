/**
 * The OIDC provider endpoints' request parsing, client authentication and answers.
 *
 * @internal
 */
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import { Base64 } from "effect/encoding";
import type { AuthError } from "../Errors.ts";
import * as UrlParams from "effect/http/UrlParams";
import { HttpEffect, HttpServerRequest, HttpServerResponse } from "effect/http";
import { ClientIP, rateLimitAddressKey } from "../ClientIP.ts";
import { RateLimiter, type RateLimitConfig } from "../RateLimit.ts";
import { noStore } from "./CacheControl.ts";
import * as S from "./HttpApiSchema.ts";
import { SessionService } from "../SessionService.ts";
import {
  OidcProviderService,
  type OidcClient,
  type OidcClientMetadata,
  type OidcIntrospection,
  type OidcTokenError,
  type OidcAuthorizeRequest,
  type OidcAuthorizeResult,
  type OidcPushedAuthorizeRequest,
  type OidcTokenPresentation,
  type OidcRegistrationError,
} from "../OidcProvider.ts";
import { formPostResponse } from "./FormPost.ts";
import { frontchannelLogoutResponse } from "./FrontchannelLogout.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { NO_CLIENT_ADDRESS } from "./EndpointRateLimit.ts";
import { hookFailures, internalServerError } from "./Failures.ts";
import { bearerToken } from "./Bearer.ts";
import {
  resolveOidcProvider,
  refuseWithoutRateLimiter,
  consumeRateLimitToken,
} from "./OptionalServices.ts";
import { PublicRequestUrl } from "./RequestProof.ts";
import { type ResolvedCookieConfig, browserStateCookieName } from "./CookieConfig.ts";
import {
  renewBrowserState,
  clearSiteDataOnSignOut,
  clearSessionCookies,
} from "./SessionResponse.ts";
import { resolveSession } from "./RequestSession.ts";

/** `decodeURIComponent`, with a malformed percent-escape as `None` rather than a throw. */
const decodeUriComponent: (encoded: string) => Option.Option<string> =
  Option.liftThrowable(decodeURIComponent);

/**
 * The client credentials of a token request. A Basic Authorization header
 * takes precedence over body credentials (RFC 6749 §2.3.1); a header that is
 * not base64 carries none, so the body's (if any) apply. Both parts are
 * form-encoded, and a malformed escape is a bad credential, not a server fault.
 */
const tokenClientCredentials = (
  body: Pick<S.OidcTokenPayload, "client_id" | "client_secret">,
  authorization?: string,
): Effect.Effect<
  { readonly clientId?: string; readonly clientSecret?: string },
  S.OAuthError | S.OAuthInvalidClient,
  HttpServerRequest.HttpServerRequest
> => {
  const fromBody = {
    ...(body.client_id !== undefined && { clientId: body.client_id }),
    ...(body.client_secret !== undefined && { clientSecret: body.client_secret }),
  };
  if (authorization === undefined || !authorization.startsWith("Basic ")) {
    return Effect.succeed(fromBody);
  }
  const decoded = Result.getOrElse(Base64.decodeString(authorization.slice(6)), () => "");
  const sep = decoded.indexOf(":");
  if (sep < 0) return Effect.succeed(fromBody);
  const id = decodeUriComponent(decoded.slice(0, sep));
  const secret = decodeUriComponent(decoded.slice(sep + 1));
  return Option.isSome(id) && Option.isSome(secret)
    ? Effect.succeed({ clientId: id.value, clientSecret: secret.value })
    : tokenError("invalid_client", "Malformed client credentials");
};

/**
 * The client authentication of a token or revocation request: its
 * credentials ({@link tokenClientCredentials}) and any RFC 7523 §2.2
 * assertion, keyed as the OIDC service takes them.
 */
export const oidcClientAuthentication = (
  body: Pick<
    S.OidcTokenPayload,
    "client_id" | "client_secret" | "client_assertion_type" | "client_assertion"
  >,
  authorization?: string,
) =>
  Effect.map(tokenClientCredentials(body, authorization), (credentials) => ({
    ...credentials,
    ...(body.client_assertion_type !== undefined && {
      clientAssertionType: body.client_assertion_type,
    }),
    ...(body.client_assertion !== undefined && { clientAssertion: body.client_assertion }),
  }));

/**
 * A token request's RFC 9449 `DPoP` header. Several headers (joined with a
 * comma, which no compact JWS holds) are refused, as §4.3 requires.
 */
export const dpopProofHeader = (request: HttpServerRequest.HttpServerRequest) => {
  const proof = request.headers["dpop"];
  if (proof === undefined) return Effect.succeed({});
  return proof.includes(",")
    ? tokenError("invalid_dpop_proof", "Exactly one DPoP header is allowed")
    : Effect.succeed({ dpopProof: proof });
};

/**
 * The access token a resource request presents and how (RFC 6750 `Bearer`,
 * RFC 9449 `DPoP` with its proof), or `None` without one. The scheme is
 * matched without regard to case (RFC 9110 §11.1).
 */
export const presentedAccessToken = (
  request: HttpServerRequest.HttpServerRequest,
): Option.Option<{ readonly token: string; readonly presentation: OidcTokenPresentation }> => {
  const auth = request.headers["authorization"];
  const space = auth?.indexOf(" ") ?? -1;
  if (auth === undefined || space < 0) return Option.none();
  const scheme = auth.slice(0, space).toLowerCase();
  const token = auth.slice(space + 1);
  if (token === "") return Option.none();
  if (scheme === "bearer") return Option.some({ token, presentation: { scheme: "Bearer" } });
  if (scheme !== "dpop") return Option.none();
  const proof = request.headers["dpop"];
  return Option.some({
    token,
    presentation: {
      scheme: "DPoP",
      ...(proof !== undefined && !proof.includes(",") && { dpopProof: proof }),
    },
  });
};

const FORM_MEDIA_TYPE = "application/x-www-form-urlencoded";

/**
 * The access token of a userinfo `POST`: the `Authorization` header's, else the
 * form's `access_token` (RFC 6750 §2.2). A header, even one that carries no
 * token, wins: a request uses one method only.
 */
export const postedAccessToken = (request: HttpServerRequest.HttpServerRequest) => {
  const isForm =
    request.headers["content-type"]?.toLowerCase().startsWith(FORM_MEDIA_TYPE) === true;
  if (request.headers["authorization"] !== undefined || !isForm) {
    return Effect.succeed(presentedAccessToken(request));
  }
  return request.urlParamsBody.pipe(
    Effect.map((form) =>
      UrlParams.getFirst(form, "access_token").pipe(
        Option.filter(String.isNonEmpty),
        Option.map((token) => ({ token, presentation: { scheme: "Bearer" as const } })),
      ),
    ),
    // A body that can't be read names no token.
    Effect.catch(() => Effect.succeedNone),
  );
};

/** Answer userinfo for the presented access token, or the `401` it gets without one. */
export const answerUserinfo = (
  presented: ReturnType<typeof presentedAccessToken>,
  method: "GET" | "POST",
) =>
  Effect.gen(function* () {
    const oidc = yield* resolveOidcProvider;
    yield* noStore;
    if (Option.isNone(presented)) {
      return yield* new S.Unauthorized({ message: "Missing access token" });
    }
    const { token, presentation } = presented.value;
    return yield* oidc.service.userinfo(token, presentation, method).pipe(
      Effect.catchTags({
        OidcProviderError: (error) =>
          Effect.fail(new S.Unauthorized({ message: error.message, code: error.code })),
        AuthError: (error) => internalServerError(error),
      }),
    );
  });

/** A token or revocation endpoint's failures, as the RFC tier answers them. */
export const answerTokenErrors = <A, R>(effect: Effect.Effect<A, OidcTokenError | AuthError, R>) =>
  effect.pipe(
    Effect.catchTags({
      OidcTokenError: (error) => tokenError(error.error, error.description),
      AuthError: (error) => internalServerError(error),
    }),
  );

/**
 * The resource request an introspection names with its extension parameters,
 * or `None` without `resource`; `resource` without its method and URL is
 * `invalid_request`.
 */
export const introspectionResourceRequest = (payload: S.OidcIntrospectionPayload) => {
  const { resource, resource_method: method, resource_url: url } = payload;
  if (resource === undefined) return Effect.succeedNone;
  if (method === undefined || url === undefined) {
    return tokenError("invalid_request", "resource needs resource_method and resource_url");
  }
  return Effect.succeedSome({
    resource,
    method,
    url,
    presentation: {
      scheme: payload.presentation_scheme ?? "Bearer",
      ...(payload.dpop_proof !== undefined && { dpopProof: payload.dpop_proof }),
    },
  });
};

const epochSeconds = (instant: DateTime.Utc) => Math.floor(DateTime.toEpochMillis(instant) / 1000);

/** The RFC 8693 parameters of a token request, as the service takes them. */
export const tokenExchangeParameters = (payload: S.OidcTokenPayload) =>
  definedKeys({
    subjectToken: payload.subject_token,
    subjectTokenType: payload.subject_token_type,
    actorToken: payload.actor_token,
    actorTokenType: payload.actor_token_type,
    requestedTokenType: payload.requested_token_type,
    audience: payload.audience,
  });

export const introspectionView = (
  issuer: string,
  token: OidcIntrospection,
): S.OidcIntrospectionView => ({
  active: true,
  sub: token.subject,
  client_id: token.clientId,
  scope: token.scopes.join(" "),
  iss: issuer,
  exp: epochSeconds(token.expiresAt),
  iat: epochSeconds(token.issuedAt),
  token_type: token.tokenType,
  ...(Option.isSome(token.audience) && { aud: token.audience.value }),
  ...(Option.isSome(token.jkt) && { cnf: { jkt: token.jkt.value } }),
  ...(Option.isSome(token.act) && { act: token.act.value }),
  ...(Option.isNone(token.userId) && { principal_type: "client" }),
});

/** The OIDC provider, or `404` when it is off or takes no pushed requests. */
export const resolveOidcPar = resolveOidcProvider.pipe(
  Effect.map(({ service }) => service),
  Effect.filterOrFail(
    (service) => service.parEnabled,
    () => new S.NotFound({ message: "Pushed authorization requests are not enabled" }),
  ),
);

/** The OIDC provider, or `404` when it is off or serves no logout. */
export const resolveOidcLogout = resolveOidcProvider.pipe(
  Effect.map(({ service }) => service),
  Effect.filterOrFail(
    (service) => service.logoutEnabled,
    () => new S.NotFound({ message: "OIDC logout is not enabled" }),
  ),
);

/**
 * A form posted to an endpoint that reads the session: `303` to the same
 * request as a `GET`. A cross-site `POST` carries no `SameSite=Lax` session
 * cookie; the navigation this answers with does.
 */
export const redirectToOwnGet = (
  request: HttpServerRequest.HttpServerRequest,
  payload: UrlParams.CoercibleRecord,
) =>
  Effect.map(ownPath(request), (path) => {
    const query = UrlParams.toString(UrlParams.fromInput(payload));
    return HttpServerResponse.redirect(`${path}?${query}`, { status: 303 });
  });

/**
 * The path the browser sent `request` to, the mount prefix included. It
 * starts with one slash: two would send a redirect to it to another host.
 */
export const ownPath = (request: HttpServerRequest.HttpServerRequest): Effect.Effect<string> =>
  Effect.map(PublicRequestUrl, (url) => {
    const [stripped = ""] = request.url.split("?");
    return Option.match(url, { onNone: () => stripped, onSome: (href) => new URL(href).pathname });
  }).pipe(Effect.map(String.replace(/^\/+/, "/")));

/**
 * Encode a client as an RFC 7591 §3.2.1 client information response. The
 * one-time `client_secret` / `registration_access_token` are added by the
 * registration handler; everything here is readable from the stored client.
 */
export const encodeOidcRegistration = (
  oidcClient: OidcClient,
  registrationEndpoint: string,
): S.OidcRegistrationView => ({
  client_id: oidcClient.clientId,
  client_id_issued_at: Math.floor(DateTime.toEpochMillis(oidcClient.createdAt) / 1000),
  client_name: oidcClient.name,
  redirect_uris: oidcClient.redirectUris,
  grant_types: oidcClient.grantTypes ?? ["authorization_code"],
  response_types: oidcClient.responseTypes ?? ["code"],
  token_endpoint_auth_method:
    oidcClient.tokenEndpointAuthMethod ??
    (oidcClient.clientSecretHash === undefined ? "none" : "client_secret_basic"),
  scope: oidcClient.scope ?? "",
  ...(oidcClient.jwks !== undefined && { jwks: oidcClient.jwks }),
  ...(oidcClient.jwksUri !== undefined && { jwks_uri: oidcClient.jwksUri }),
  ...(oidcClient.dpopBoundAccessTokens === true && { dpop_bound_access_tokens: true }),
  ...(oidcClient.applicationType !== undefined && { application_type: oidcClient.applicationType }),
  ...(oidcClient.sectorIdentifierUri !== undefined && {
    sector_identifier_uri: oidcClient.sectorIdentifierUri,
  }),
  ...definedKeys({
    post_logout_redirect_uris: oidcClient.postLogoutRedirectUris,
    backchannel_logout_uri: oidcClient.backchannelLogoutUri,
    backchannel_logout_session_required: oidcClient.backchannelLogoutSessionRequired,
    frontchannel_logout_uri: oidcClient.frontchannelLogoutUri,
    frontchannel_logout_session_required: oidcClient.frontchannelLogoutSessionRequired,
  }),
  registration_client_uri: `${registrationEndpoint}/${oidcClient.clientId}`,
});

/**
 * Map an `OidcRegistrationError` onto the HTTP contract: RFC 7591 §3.2.2 keeps
 * metadata failures at 400 with an `{ error, error_description }` body, while
 * `invalid_token` (RFC 7592 §2) is a 401 and `access_denied` a 403 — both in
 * this API's usual error shape, with the OAuth code carried in `code`.
 */
const registrationError = (
  error: OidcRegistrationError,
): Effect.Effect<never, S.OAuthError | S.Unauthorized | S.Forbidden> => {
  const message = error.description ?? error.error;
  if (error.error === "invalid_token") {
    return Effect.fail(new S.Unauthorized({ message, code: error.error }));
  }
  if (error.error === "access_denied") {
    return Effect.fail(new S.Forbidden({ message, code: error.error }));
  }
  return Effect.fail(
    new S.OAuthError({
      error: error.error,
      ...(error.description !== undefined && { error_description: error.description }),
    }),
  );
};

/**
 * An RFC 6749 §5.2 token-endpoint refusal: `{ error, error_description? }`,
 * `401` with `WWW-Authenticate` for `invalid_client`, `400` for the rest.
 */
const tokenError = (
  error: string,
  description?: string,
): Effect.Effect<
  never,
  S.OAuthError | S.OAuthInvalidClient,
  HttpServerRequest.HttpServerRequest
> => {
  const body = { ...(description !== undefined && { error_description: description }) };
  return error === "invalid_client"
    ? HttpEffect.appendPreResponseHandler((_request, response) =>
        Effect.succeed(
          HttpServerResponse.setHeader(response, "WWW-Authenticate", 'Basic realm="oauth"'),
        ),
      ).pipe(Effect.andThen(Effect.fail(new S.OAuthInvalidClient({ error, ...body }))))
    : Effect.fail(new S.OAuthError({ error, ...body }));
};

/**
 * The RFC 7591 registration endpoint the provider advertises (always a string
 * in its RFC 8414 metadata), for the `registration_client_uri` it echoes.
 */
export const registrationEndpointOf = (service: typeof OidcProviderService.Service): string => {
  const endpoint = service.getAuthorizationServerMetadata()["registration_endpoint"];
  return Predicate.isString(endpoint) ? endpoint : "";
};

/**
 * Guard the RFC 7592 management endpoints: 404 when management is switched
 * off, 401 when the caller presents no registration access token at all (the
 * token itself is verified by the service, in constant time).
 */
export const requireRegistrationAccessToken = (
  service: typeof OidcProviderService.Service,
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<string, S.NotFound | S.Unauthorized, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    if (!service.dynamicRegistration.management) {
      return yield* new S.NotFound({
        message: "Dynamic client registration management is not enabled",
      });
    }
    // The registration view is one client's, read with its own token.
    yield* noStore;
    const presented = bearerToken(request);
    if (Option.isNone(presented)) {
      return yield* new S.Unauthorized({
        message: "Missing registration access token",
        code: "invalid_token",
      });
    }

    const token = presented.value;
    return token;
  });

/** Decode an RFC 7591 registration body into the service's camelCase input. */
export const registrationMetadata = (payload: S.OidcRegistrationPayload): OidcClientMetadata => ({
  redirectUris: payload.redirect_uris,
  ...(payload.token_endpoint_auth_method !== undefined && {
    tokenEndpointAuthMethod: payload.token_endpoint_auth_method,
  }),
  ...(payload.grant_types !== undefined && { grantTypes: payload.grant_types }),
  ...(payload.response_types !== undefined && { responseTypes: payload.response_types }),
  ...(payload.client_name !== undefined && { clientName: payload.client_name }),
  ...(payload.scope !== undefined && { scope: payload.scope }),
  ...(payload.jwks !== undefined && { jwks: payload.jwks }),
  ...(payload.jwks_uri !== undefined && { jwksUri: payload.jwks_uri }),
  ...(payload.dpop_bound_access_tokens !== undefined && {
    dpopBoundAccessTokens: payload.dpop_bound_access_tokens,
  }),
  ...(payload.application_type !== undefined && { applicationType: payload.application_type }),
  ...(payload.sector_identifier_uri !== undefined && {
    sectorIdentifierUri: payload.sector_identifier_uri,
  }),
  ...definedKeys({
    postLogoutRedirectUris: payload.post_logout_redirect_uris,
    backchannelLogoutUri: payload.backchannel_logout_uri,
    backchannelLogoutSessionRequired: payload.backchannel_logout_session_required,
    frontchannelLogoutUri: payload.frontchannel_logout_uri,
    frontchannelLogoutSessionRequired: payload.frontchannel_logout_session_required,
  }),
});

/**
 * Answer an RFC 7591 / 7592 registration call: a registration refusal is the
 * RFC's error response (see `registrationError`), a store failure a generic
 * `500`.
 */
export const asRegistration = <A, R>(
  self: Effect.Effect<A, OidcRegistrationError | AuthError, R>,
): Effect.Effect<A, S.OAuthError | S.Unauthorized | S.Forbidden | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    OidcRegistrationError: registrationError,
    AuthError: (error) => internalServerError(error),
  });

/**
 * Per-IP rate limit for anonymous dynamic client registration, through the
 * `RateLimiter` in scope. The window comes from the provider's own
 * configuration. `make` refuses to build a handler whose `services` enable
 * registration with no `RateLimiter`; outside `make`, a registration
 * with no `RateLimiter` in scope is refused with `429`.
 *
 * A caller with no resolvable client address (or no `ClientIP` service in
 * scope) is refused, never keyed under a shared bucket and never let through
 * uncounted. An IPv6 caller is keyed on its /64.
 */
export const applyRegistrationRateLimit = (
  limit: RateLimitConfig,
): Effect.Effect<void, S.TooManyRequests | S.InternalServerError> =>
  Effect.gen(function* () {
    const rateLimiterOpt = yield* Effect.serviceOption(RateLimiter);
    if (Option.isNone(rateLimiterOpt)) {
      return yield* refuseWithoutRateLimiter("the dynamic client registration limit");
    }
    const clientIp = yield* Effect.serviceOption(ClientIP);
    const ip = Option.flatMap(clientIp, (resolved) => resolved.ip);
    if (Option.isNone(ip)) return yield* new S.TooManyRequests({ message: NO_CLIENT_ADDRESS });
    return yield* consumeRateLimitToken(
      rateLimiterOpt.value,
      `oidc-register:${rateLimitAddressKey(ip.value)}`,
      limit,
    );
  });

/** The browser's state at the OIDC provider, given it now if it has none. */
export const browserState = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Option.match(
    Option.filter(
      Option.fromUndefinedOr(request.cookies[browserStateCookieName(cfg)]),
      String.isNonEmpty,
    ),
    { onNone: () => renewBrowserState(cfg), onSome: Effect.succeedSome },
  ).pipe(Effect.map((state) => definedKeys({ browserState: Option.getOrUndefined(state) })));

/** The browser's session, or `None` for a caller with none, or with a machine's. */
export const optionalSession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  resolveSession(request, cfg).pipe(
    Effect.asSome,
    Effect.catchTags({
      Unauthorized: () => Effect.succeedNone,
      Forbidden: () => Effect.succeedNone,
    }),
  );

/**
 * End the browser's session, when there is one, for an OIDC logout, and answer
 * what the browser must load to tell the clients of it (Front-Channel Logout).
 */
export const endProviderSession = (
  provider: OidcProviderService["Service"],
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  session: Effect.Success<ReturnType<typeof optionalSession>>,
) =>
  Effect.gen(function* () {
    if (Option.isNone(session)) return [];
    const { resolved, token } = session.value;
    // Read first: ending the session takes the records.
    const uris = yield* provider.frontchannelLogouts({
      userId: resolved.user.id,
      sessionId: resolved.session.id,
    });
    // Unlike the app's own sign-out, a failure is reported: the client must
    // not be told of a logout that did not happen.
    yield* (yield* SessionService)
      .invalidateSession(token)
      .pipe(Effect.catchTags({ AuthError: internalServerError, ...hookFailures }));
    yield* clearSiteDataOnSignOut(cfg);
    yield* clearSessionCookies(request, cfg, token);

    return uris;
  });

/** Where an OIDC logout goes on: through the page that loads `uris`, when there are any. */
export const afterProviderSession = (
  uris: ReadonlyArray<string>,
  redirectTo: string,
  status: 302 | 303,
) =>
  Array.isReadonlyArrayNonEmpty(uris)
    ? frontchannelLogoutResponse(uris, redirectTo)
    : HttpServerResponse.redirect(redirectTo, { status });

/** A `max_age` parameter as seconds; anything but digits is `NaN`, which the provider refuses. */
const maxAgeSeconds = (value: string): number => (/^\d+$/.test(value) ? Number(value) : Number.NaN);

type OidcAuthorizeQuery = Schema.Struct.Type<typeof S.OidcAuthorizeParameters>;

/** The authorization parameters of a query or a pushed form, `redirect_uri` and `response_type` apart. */
export const authorizationParameters = (query: OidcAuthorizeQuery) =>
  definedKeys({
    responseMode: query.response_mode,
    scope: query.scope,
    state: query.state,
    codeChallenge: query.code_challenge,
    codeChallengeMethod: query.code_challenge_method,
    nonce: query.nonce,
    prompt: query.prompt,
    maxAge: query.max_age === undefined ? undefined : maxAgeSeconds(query.max_age),
    idTokenHint: query.id_token_hint,
    claims: query.claims,
    loginHint: query.login_hint,
    acrValues: query.acr_values,
    uiLocales: query.ui_locales,
    resource: query.resource,
    dpopJkt: query.dpop_jkt,
  });

/** Send the browser on with an authorization response, or have it post one. */
export const authorizationAnswer = (result: OidcAuthorizeResult) =>
  "formPost" in result && result.formPost !== undefined
    ? formPostResponse(result.formPost)
    : HttpServerResponse.redirect(result.redirectTo, { status: 302 });

/** The authorization request of a query, answered `400` when it could never be answered with a redirect. */
export const readAuthorizeRequest = (
  query: OidcAuthorizeQuery,
  resumeUrl: string,
): Effect.Effect<OidcAuthorizeRequest | OidcPushedAuthorizeRequest, S.BadRequest> => {
  const { client_id: clientId, redirect_uri: redirectUri, request_uri: requestUri } = query;
  const responseType = query.response_type;
  if (clientId !== undefined) {
    const sent = {
      ...authorizationParameters(query),
      clientId,
      resumeUrl,
      ...definedKeys({ interaction: query.interaction, request: query.request }),
    };
    // RFC 9126 §4: a pushed request carries its own redirect_uri.
    if (requestUri !== undefined) {
      return Effect.succeed({
        ...sent,
        requestUri,
        ...definedKeys({ redirectUri, responseType }),
      });
    }
    if (redirectUri !== undefined) {
      return Effect.succeed({ ...sent, redirectUri, responseType: responseType ?? "" });
    }
  }
  return Effect.fail(new S.BadRequest({ message: "client_id and redirect_uri are required" }));
};

/**
 * The refusals of {@link hookFailures} other than a rate limit, all answered
 * with `refuse`: for the RFC-tier and redirect answers, which have one shape
 * for every refusal.
 */
export const hookRefusals = <A, E, R>(
  refuse: (error: Cause.YieldableError) => Effect.Effect<A, E, R>,
) => ({
  AccountLockedError: refuse,
  UserBannedError: refuse,
  SessionLimitError: refuse,
  PhishingResistantRequiredError: refuse,
  CaptchaError: refuse,
  PwnedPasswordError: refuse,
  ConfusableEmailError: refuse,
  SessionLocationChangedError: refuse,
});
