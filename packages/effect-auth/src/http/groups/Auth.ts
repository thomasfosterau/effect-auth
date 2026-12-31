/**
 * The `auth` group: the endpoints whose wire format a specification fixes (OAuth 2.0, OIDC, RFC 8628, DBSC and the SSO bindings).
 *
 * @internal
 */
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as String from "effect/String";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest, HttpServerResponse } from "effect/http";
import { AuthApi } from "../HttpApi.ts";
import { noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import type { SecondFactorChallenge, SessionOrChallenge } from "../../email/EmailPassword.ts";
import { IdentifierStore } from "../../Identifier.ts";
import { checkSessionResponse } from "../CheckSession.ts";
import type { SamlLogoutMessage } from "../../Saml.ts";
import { ErrorCode } from "../../Errors.ts";
import * as Types from "../../Types.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import {
  oidcProviderFailures,
  detailedBadRequestFor,
  oidcCallerFailures,
  hookFailures,
  internalServerError,
} from "../Failures.ts";
import { bearerToken } from "../Bearer.ts";
import {
  ownPath,
  hookRefusals,
  readAuthorizeRequest,
  browserState,
  authorizationAnswer,
  redirectToOwnGet,
  resolveOidcPar,
  oidcClientAuthentication,
  dpopProofHeader,
  authorizationParameters,
  answerTokenErrors,
  resolveOidcLogout,
  optionalSession,
  endProviderSession,
  afterProviderSession,
  tokenExchangeParameters,
  introspectionResourceRequest,
  introspectionView,
  answerUserinfo,
  presentedAccessToken,
  postedAccessToken,
  applyRegistrationRateLimit,
  registrationMetadata,
  asRegistration,
  registrationEndpointOf,
  encodeOidcRegistration,
  requireRegistrationAccessToken,
} from "../OidcHandlers.ts";
import {
  resolveJwt,
  resolveSso,
  resolveDevice,
  resolveOidcProvider,
  resolveWebAuthn,
} from "../OptionalServices.ts";
import {
  HttpCookieConfig,
  setResponseHeader,
  sessionIdFromRequest,
  browserStateCookieName,
  type ResolvedCookieConfig,
} from "../CookieConfig.ts";
import { SsoRedirect, PublicDocumentCacheControl } from "../ServerSettings.ts";
import {
  sessionIds,
  resolveSession,
  refuseWhileImpersonating,
  actingAs,
  requireSession,
} from "../RequestSession.ts";
import {
  clearSiteDataOnSignOut,
  clearSessionCookies,
  decorateSessionResponse,
} from "../SessionResponse.ts";
import { ssoStateMatches, readSsoStateCookie, clearSsoStateCookie } from "../SsoStateCookie.ts";
import {
  registerDeviceBoundSession,
  refreshDeviceBoundSession,
} from "../DeviceBoundSessionHandlers.ts";
import { clientUser, userIdentifiers } from "../UserResources.ts";

/** The path and query the browser sent `request` to: {@link ownPath} with the query. */
const ownTarget = (request: HttpServerRequest.HttpServerRequest): Effect.Effect<string> =>
  Effect.map(ownPath(request), (path) => {
    const at = request.url.indexOf("?");
    return at === -1 ? path : `${path}${request.url.slice(at)}`;
  });

/** How long `/.well-known/webauthn` may be cached: static configuration, not keys. */
const RELATED_ORIGINS_CACHE_CONTROL = "public, max-age=3600";

/** The JWT service's public keys as a JWK Set (`/jwks` and the OIDC provider's). */
const jwksDocument = Effect.fn("HttpServer.jwksDocument")(function* () {
  const jwt = yield* resolveJwt;
  const jwks = yield* jwt.service.getJwks.pipe(
    Effect.catchTags({ AuthError: (error) => internalServerError(error) }),
  );

  return { keys: [...jwks.keys] };
});

/** RFC 8628 §3.4's `grant_type`. */
const DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

/** An RFC 6749 §5.2 error response, status 400. */
const oauthError = (error: string, description?: string): Effect.Effect<never, S.OAuthError> =>
  Effect.fail(
    new S.OAuthError({
      error,
      ...(description !== undefined && { error_description: description }),
    }),
  );

/** RFC 6749 §3.3's space-delimited `scope`, as a list. */
const scopeList = (scope?: string): ReadonlyArray<string> =>
  scope === undefined ? [] : Array.filter(String.split(scope, " "), String.isNonEmpty);

/** `target` with a second-factor challenge in its fragment, replacing any fragment it had. */
const withSecondFactorFragment = (target: string, challenge: SecondFactorChallenge): string =>
  `${target.split("#")[0]}#${new URLSearchParams({
    second_factor: challenge.token,
    expires_at: globalThis.String(DateTime.toEpochMillis(challenge.expiresAt)),
  }).toString()}`;

/** A request URL's query string exactly as received, without the `?`. */
const rawQuery = (url: string): string => {
  const start = url.indexOf("?");
  return start === -1 ? "" : (url.slice(start + 1).split("#")[0] ?? "");
};

/** `target` with `error` set in its query; a root-relative target stays root-relative. */
const withErrorParam = (target: string, error: string): string => {
  if (URL.canParse(target)) {
    const url = new URL(target);
    url.searchParams.set("error", error);
    return url.toString();
  }
  const url = new URL(target, "http://relative.invalid");
  url.searchParams.set("error", error);
  return `${url.pathname}${url.search}${url.hash}`;
};

/** Layer implementing the `auth` group handlers. */
export const authGroupLayer = HttpApiBuilder.group(AuthApi, "auth", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;
    const ssoRedirect = yield* SsoRedirect;
    const ssoRedirectTo = ssoRedirect.redirectTo ?? "/";
    const ssoErrorRedirectTo = ssoRedirect.errorRedirectTo ?? ssoRedirectTo;
    const ssoSecondFactorRedirectTo = ssoRedirect.secondFactorRedirectTo ?? ssoRedirectTo;
    const publicCacheControl = Option.match(yield* PublicDocumentCacheControl, {
      onNone: () => Effect.void,
      onSome: (value) => setResponseHeader("cache-control", value),
    });

    const ssoLogoutRedirectTo = ssoRedirect.logoutRedirectTo ?? ssoRedirectTo;

    const ssoErrorRedirect = (error: string) =>
      HttpServerResponse.redirect(withErrorParam(ssoErrorRedirectTo, error), { status: 303 });

    const refused = (error: string) => (cause: Cause.YieldableError) =>
      Effect.logWarning("[effect-auth] SAML message refused", cause).pipe(
        Effect.as(ssoErrorRedirect(error)),
      );

    /** Answer an IdP's `LogoutRequest`, clearing the cookies of a browser whose own session it ended. */
    const answerSamlLogout = (
      request: HttpServerRequest.HttpServerRequest,
      providerId: string,
      message: SamlLogoutMessage,
    ) =>
      Effect.gen(function* () {
        const sso = yield* resolveSso;
        const { endedSessions, redirectTo } = yield* sso.service.samlLogoutRequest(
          providerId,
          message,
        );
        const token = sessionIdFromRequest(request, cfg);
        if (
          Option.isSome(token) &&
          Array.isReadonlyArrayNonEmpty(
            Array.intersection(yield* sessionIds(token.value), endedSessions),
          )
        ) {
          yield* clearSiteDataOnSignOut(cfg);
          yield* clearSessionCookies(request, cfg, token.value);
        }

        return HttpServerResponse.redirect(redirectTo, { status: 303 });
      }).pipe(
        Effect.catchTags({
          SsoError: refused("access_denied"),
          AuthError: (error) =>
            Effect.logError("[effect-auth] internal error", error).pipe(
              Effect.as(ssoErrorRedirect("server_error")),
            ),
        }),
        Effect.tap(() => noStore),
      );

    /** The IdP's answer to a logout started here, or neither message: the browser only moves on. */
    const afterSamlLogout = (samlResponse?: string) =>
      Effect.as(
        resolveSso,
        samlResponse === undefined
          ? ssoErrorRedirect("access_denied")
          : HttpServerResponse.redirect(ssoLogoutRedirectTo, { status: 303 }),
      );

    return (
      handlers
        .handle("deviceCode", ({ payload }) =>
          Effect.gen(function* () {
            const device = yield* resolveDevice;
            // RFC 8628 §3.2: the answer carries the device code, the secret
            // the device polls with.
            yield* noStore;
            if (payload.client_id === undefined || payload.client_id === "") {
              return yield* oauthError("invalid_request", "client_id is required");
            }
            const scopes = scopeList(payload.scope);
            const begun = yield* device.service
              .begin({
                clientId: payload.client_id,
                ...(Array.isReadonlyArrayNonEmpty(scopes) && { scopes }),
              })
              .pipe(
                Effect.catchTags({
                  DeviceClientError: (error) => oauthError(error.error, error.message),
                  AuthError: (error) => internalServerError(error),
                }),
              );

            return {
              device_code: begun.deviceCode,
              user_code: begun.userCode,
              verification_uri: begun.verificationUri,
              verification_uri_complete: begun.verificationUriComplete,
              expires_in: begun.expiresIn,
              interval: begun.interval,
            };
          }),
        )
        .handle("deviceToken", ({ payload }) =>
          Effect.gen(function* () {
            const device = yield* resolveDevice;
            // A token response (RFC 8628 §3.5, RFC 6749 §5.1): never cached.
            yield* noStore;
            if (payload.grant_type !== DEVICE_CODE_GRANT_TYPE) {
              return yield* payload.grant_type === undefined
                ? oauthError("invalid_request", "grant_type is required")
                : oauthError(
                    "unsupported_grant_type",
                    `grant_type must be ${DEVICE_CODE_GRANT_TYPE}`,
                  );
            }
            if (payload.device_code === undefined || payload.device_code === "") {
              return yield* oauthError("invalid_request", "device_code is required");
            }
            if (payload.client_id === undefined || payload.client_id === "") {
              return yield* oauthError("invalid_request", "client_id is required");
            }
            const result = yield* device.service.poll(payload.device_code, payload.client_id).pipe(
              Effect.catchTags({
                DevicePollError: (error) => oauthError(error.error, error.message),
                SessionNotFoundError: (error) => internalServerError(error),
                SessionExpiredError: (error) => internalServerError(error),
                UserNotFoundError: (error) => internalServerError(error),
                AuthError: (error) => internalServerError(error),
                // A session hook refused the grant: the device stops polling.
                // A rate limit asks it to poll more slowly instead.
                RateLimitError: (error) => oauthError("slow_down", error.message),
                ...hookRefusals((error) => oauthError("access_denied", error.message)),
              }),
            );
            const now = yield* Clock.currentTimeMillis;

            return {
              access_token: result.token,
              token_type: Predicate.hasProperty(result.session.attributes, Types.DPOP_JKT_ATTRIBUTE)
                ? ("DPoP" as const)
                : ("Bearer" as const),
              expires_in: Math.max(
                0,
                Math.floor((DateTime.toEpochMillis(result.session.expiresAt) - now) / 1000),
              ),
              scope: Array.join(result.grant.scopes, " "),
            };
          }),
        )
        .handle("ssoCallback", ({ payload, request }) =>
          Effect.gen(function* () {
            const sso = yield* resolveSso;
            // Login CSRF: the state must be the one this browser was handed when
            // it started the sign-in, not one an attacker started for themselves.
            if (!(yield* ssoStateMatches(readSsoStateCookie(request, cfg), payload.state))) {
              return yield* new S.BadRequest({
                message: "SSO sign-in was not started in this browser",
                code: ErrorCode.SSO_STATE_INVALID,
              });
            }
            const { code, iss, providerId, state } = payload;
            const binding = definedKeys({ iss, providerId });
            const result = yield* sso.service.handleCallback(state, code, binding).pipe(
              Effect.catchTags({
                SsoError: detailedBadRequestFor,
                // The IdP failed, not the caller: logged, and answered generically.
                SsoUpstreamError: (error) => internalServerError(error),
                AuthError: (error) => internalServerError(error),
                ...hookFailures,
              }),
            );
            return yield* clearSsoStateCookie(yield* answerIdpSignIn(result, cfg, "sso"), cfg);
          }),
        )
        // SAML assertion consumer service. The IdP form-POSTs here through the
        // user's browser as a top-level navigation, so it answers with a
        // redirect: to `redirectTo` with the session cookie (and the
        // last-login-method hint and bearer header) set, or to
        // `errorRedirectTo` with an `error` code. The reason a response was
        // refused goes to the log, never into the URL.
        .handle("samlAcs", ({ params, payload, request }) =>
          Effect.gen(function* () {
            const sso = yield* resolveSso;
            return yield* sso.service
              .handleSamlCallback(params.providerId, payload.SAMLResponse, payload.RelayState, {
                browserState: readSsoStateCookie(request, cfg),
              })
              .pipe(
                Effect.flatMap((result) =>
                  (result.session === undefined
                    ? Effect.as(
                        noStore,
                        HttpServerResponse.redirect(
                          withSecondFactorFragment(ssoSecondFactorRedirectTo, result.secondFactor),
                          { status: 303 },
                        ),
                      )
                    : decorateSessionResponse(
                        HttpServerResponse.redirect(ssoRedirectTo, { status: 303 }),
                        result,
                        cfg,
                        "sso",
                      )
                  ).pipe(Effect.flatMap((response) => clearSsoStateCookie(response, cfg))),
                ),
                Effect.catchTags({
                  SsoError: refused("access_denied"),
                  ...hookRefusals(refused("access_denied")),
                  RateLimitError: refused("temporarily_unavailable"),
                  AuthError: (error) =>
                    Effect.logError("[effect-auth] internal error", error).pipe(
                      Effect.as(ssoErrorRedirect("server_error")),
                    ),
                }),
              );
          }),
        )
        .handle("samlSlo", ({ params, query, request }) =>
          query.SAMLRequest === undefined
            ? afterSamlLogout(query.SAMLResponse)
            : answerSamlLogout(request, params.providerId, {
                binding: "redirect",
                query: rawQuery(request.url),
              }),
        )
        .handle("samlSloPost", ({ params, payload, request }) =>
          payload.SAMLRequest === undefined
            ? afterSamlLogout(payload.SAMLResponse)
            : answerSamlLogout(request, params.providerId, {
                binding: "post",
                samlRequest: payload.SAMLRequest,
                ...(payload.RelayState !== undefined && { relayState: payload.RelayState }),
              }),
        )
        // Section 2.8 of Back-Channel Logout fixes the answers: 200, or 400 for
        // a refused token and a failed logout alike.
        .handle("oidcBackchannelLogout", ({ params, payload }) =>
          Effect.gen(function* () {
            const sso = yield* resolveSso;
            yield* noStore;
            yield* sso.service.oidcBackchannelLogout(params.providerId, payload.logout_token).pipe(
              Effect.catchTags({
                SsoError: (error) =>
                  Effect.logWarning("[effect-auth] Logout Token refused", error).pipe(
                    Effect.andThen(oauthError("invalid_request", "The logout token was refused")),
                  ),
                AuthError: (error) =>
                  Effect.logError("[effect-auth] internal error", error).pipe(
                    Effect.andThen(oauthError("server_error")),
                  ),
              }),
            );
          }),
        )
        .handle("deviceBoundSessionRegistration", ({ request }) =>
          registerDeviceBoundSession(request, cfg),
        )
        .handle("deviceBoundSessionRefresh", ({ request }) =>
          refreshDeviceBoundSession(request, cfg),
        )
        .handle("samlMetadata", ({ params }) =>
          Effect.gen(function* () {
            const sso = yield* resolveSso;
            return yield* sso.service.samlMetadata(params.providerId).pipe(
              Effect.catchTags({
                SsoError: detailedBadRequestFor,
                AuthError: (error) => internalServerError(error),
              }),
            );
          }),
        )
        .handle("jwtJwks", () => Effect.andThen(publicCacheControl, jwksDocument()))
        // --- OIDC provider ------------------------------------------------------
        .handle("oidcAuthorize", ({ query, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            // Unauthenticated: redirect to the login page carrying the original
            // authorize URL so the app can resume the flow after sign-in.
            // A store fault is a 500, never a redirect to sign in again.
            // A machine session is no sign-in here either: the user signs in.
            const session = yield* resolveSession(request, cfg).pipe(
              Effect.catchTags({
                Unauthorized: () => Effect.succeed(null),
                Forbidden: () => Effect.succeed(null),
              }),
            );
            const authorizeRequest = {
              ...(yield* readAuthorizeRequest(query, yield* ownTarget(request))),
              ...(yield* browserState(request, cfg)),
            };
            if (session === null) {
              const anonymous = yield* oidc.service
                .authorizeAnonymous(authorizeRequest)
                .pipe(oidcProviderFailures);
              return authorizationAnswer(anonymous);
            }
            // A code would hand a client tokens and a consent that outlive the
            // impersonation.
            yield* refuseWhileImpersonating(session.resolved.session);
            const result = yield* oidc.service
              .authorize(session.resolved.user, {
                ...authorizeRequest,
                authentication: Types.sessionAuthentication(session.resolved.session),
                sessionId: session.resolved.session.id,
              })
              .pipe(actingAs(session.resolved.session), oidcCallerFailures);

            return authorizationAnswer(result);
          }),
        )
        .handle("oidcAuthorizePost", ({ payload, request }) =>
          Effect.gen(function* () {
            yield* resolveOidcProvider;
            return yield* redirectToOwnGet(request, payload);
          }),
        )
        .handle("oidcPushAuthorization", ({ payload, request }) =>
          Effect.gen(function* () {
            const service = yield* resolveOidcPar;
            yield* noStore;
            const client = yield* oidcClientAuthentication(
              payload,
              request.headers["authorization"],
            );
            const dpop = yield* dpopProofHeader(request);
            const pushed = yield* service
              .pushAuthorizationRequest({
                parameters: {
                  ...authorizationParameters(payload),
                  ...definedKeys({
                    redirectUri: payload.redirect_uri,
                    responseType: payload.response_type,
                  }),
                },
                ...definedKeys({ request: payload.request, requestUri: payload.request_uri }),
                ...client,
                ...dpop,
              })
              .pipe(answerTokenErrors);

            return { request_uri: pushed.requestUri, expires_in: pushed.expiresIn };
          }),
        )
        .handle("oidcEndSession", ({ query, request }) =>
          Effect.gen(function* () {
            const service = yield* resolveOidcLogout;
            const session = yield* optionalSession(request, cfg);
            const { endSession: ends, redirectTo } = yield* service
              .endSession(
                definedKeys({
                  idTokenHint: query.id_token_hint,
                  logoutHint: query.logout_hint,
                  clientId: query.client_id,
                  postLogoutRedirectUri: query.post_logout_redirect_uri,
                  state: query.state,
                  uiLocales: query.ui_locales,
                }),
                Option.map(session, ({ resolved }) => ({
                  userId: resolved.user.id,
                  sessionId: resolved.session.id,
                })),
              )
              .pipe(Effect.catchTag("AuthError", internalServerError));
            const uris = yield* endProviderSession(
              service,
              request,
              cfg,
              Option.filter(session, () => ends),
            );

            return afterProviderSession(uris, redirectTo, 302);
          }),
        )
        .handle("oidcEndSessionPost", ({ payload, request }) =>
          Effect.gen(function* () {
            yield* resolveOidcLogout;
            return yield* redirectToOwnGet(request, payload);
          }),
        )
        .handle("oidcEndSessionConfirm", ({ request }) =>
          Effect.gen(function* () {
            const service = yield* resolveOidcLogout;
            const session = yield* optionalSession(request, cfg);
            const { redirectTo } = yield* service
              .endSession({}, Option.none())
              .pipe(Effect.catchTag("AuthError", internalServerError));
            const uris = yield* endProviderSession(service, request, cfg, session);

            return afterProviderSession(uris, redirectTo, 303);
          }),
        )
        .handle("oidcCheckSession", () =>
          resolveOidcProvider.pipe(
            Effect.filterOrFail(
              ({ service }) => service.sessionManagementEnabled,
              () => new S.NotFound({ message: "OIDC session management is not enabled" }),
            ),
            Effect.as(checkSessionResponse(browserStateCookieName(cfg))),
          ),
        )
        .handle("oidcConsent", ({ payload, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            // The redirect carries the authorization code.
            yield* noStore;
            const resolved = yield* requireSession(request, cfg);
            // A consent and the tokens behind it would outlive the impersonation.
            yield* refuseWhileImpersonating(resolved.session);
            const state = yield* browserState(request, cfg);
            const result = yield* oidc.service
              .consent(resolved.user.id, payload.consentCode, payload.accept, state.browserState)
              .pipe(actingAs(resolved.session), oidcCallerFailures);

            return { redirectTo: result.redirectTo, ...definedKeys({ formPost: result.formPost }) };
          }),
        )
        .handle("oidcToken", ({ payload, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            // RFC 6749 §5.1: a token response is `no-store`.
            yield* noStore;
            const client = yield* oidcClientAuthentication(
              payload,
              request.headers["authorization"],
            );
            const dpop = yield* dpopProofHeader(request);
            const result = yield* oidc.service
              .token({
                grantType: payload.grant_type,
                ...(payload.code !== undefined && { code: payload.code }),
                ...(payload.redirect_uri !== undefined && {
                  redirectUri: payload.redirect_uri,
                }),
                ...(payload.code_verifier !== undefined && {
                  codeVerifier: payload.code_verifier,
                }),
                ...(payload.refresh_token !== undefined && {
                  refreshToken: payload.refresh_token,
                }),
                ...(payload.scope !== undefined && { scope: payload.scope }),
                ...(payload.resource !== undefined && { resource: payload.resource }),
                ...tokenExchangeParameters(payload),
                ...client,
                ...dpop,
              })
              .pipe(answerTokenErrors);

            return {
              access_token: result.accessToken,
              token_type: result.tokenType,
              expires_in: result.expiresIn,
              ...(result.refreshToken !== undefined && { refresh_token: result.refreshToken }),
              ...(result.idToken !== undefined && { id_token: result.idToken }),
              scope: result.scope,
              ...definedKeys({ issued_token_type: result.issuedTokenType }),
            };
          }),
        )
        .handle("oidcRevoke", ({ payload, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            yield* noStore;
            const client = yield* oidcClientAuthentication(
              payload,
              request.headers["authorization"],
            );
            yield* oidc.service
              .revoke({
                token: payload.token,
                ...(payload.token_type_hint !== undefined && {
                  tokenTypeHint: payload.token_type_hint,
                }),
                ...client,
              })
              .pipe(answerTokenErrors);
          }),
        )
        .handle("oidcIntrospect", ({ payload, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            yield* noStore;
            const client = yield* oidcClientAuthentication(
              payload,
              request.headers["authorization"],
            );
            const resourceRequest = yield* introspectionResourceRequest(payload);
            const result = yield* oidc.service
              .introspect({
                token: payload.token,
                ...(payload.token_type_hint !== undefined && {
                  tokenTypeHint: payload.token_type_hint,
                }),
                ...client,
                ...(Option.isSome(resourceRequest) && { resourceRequest: resourceRequest.value }),
              })
              .pipe(answerTokenErrors);

            return Option.match(result, {
              onNone: () => ({ active: false }),
              onSome: (token) => introspectionView(oidc.service.issuer, token),
            });
          }),
        )
        .handle("oidcUserInfo", ({ request }) =>
          answerUserinfo(presentedAccessToken(request), "GET"),
        )
        .handle("oidcUserInfoPost", ({ request }) =>
          Effect.flatMap(postedAccessToken(request), (presented) =>
            answerUserinfo(presented, "POST"),
          ),
        )
        // --- RFC 7591 dynamic client registration -------------------------------
        .handle("oidcDynamicRegister", ({ payload, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            const dcr = oidc.service.dynamicRegistration;
            if (!dcr.enabled) {
              return yield* new S.NotFound({
                message: "Dynamic client registration is not enabled",
              });
            }
            yield* applyRegistrationRateLimit(dcr.rateLimit);
            // RFC 7591 §3.2.1: the answer carries the client secret.
            yield* noStore;
            const initialAccessToken = bearerToken(request);
            const result = yield* oidc.service
              .registerDynamicClient(registrationMetadata(payload), {
                ...(Option.isSome(initialAccessToken) && {
                  initialAccessToken: initialAccessToken.value,
                }),
              })
              .pipe(asRegistration);

            const registrationEndpoint = registrationEndpointOf(oidc.service);
            return {
              ...encodeOidcRegistration(result.client, registrationEndpoint),
              ...(result.clientSecret !== undefined && {
                client_secret: result.clientSecret,
                // RFC 7591 §3.2.1: 0 means the secret never expires.
                client_secret_expires_at: 0,
              }),
              registration_access_token: result.registrationAccessToken,
            };
          }),
        )
        .handle("oidcReadRegistration", ({ params, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            const token = yield* requireRegistrationAccessToken(oidc.service, request);
            const client = yield* oidc.service
              .readDynamicClient(params.clientId, token)
              .pipe(asRegistration);

            return encodeOidcRegistration(client, registrationEndpointOf(oidc.service));
          }),
        )
        .handle("oidcUpdateRegistration", ({ params, payload, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            const token = yield* requireRegistrationAccessToken(oidc.service, request);
            const client = yield* oidc.service
              .updateDynamicClient(params.clientId, token, registrationMetadata(payload))
              .pipe(asRegistration);

            return encodeOidcRegistration(client, registrationEndpointOf(oidc.service));
          }),
        )
        .handle("oidcDeleteRegistration", ({ params, request }) =>
          Effect.gen(function* () {
            const oidc = yield* resolveOidcProvider;
            const token = yield* requireRegistrationAccessToken(oidc.service, request);
            yield* oidc.service.deleteDynamicClient(params.clientId, token).pipe(asRegistration);
          }),
        )
        .handle("oidcDiscovery", () =>
          Effect.gen(function* () {
            yield* publicCacheControl;
            const oidc = yield* resolveOidcProvider;

            return oidc.service.getMetadata();
          }),
        )
        .handle("oauthAuthorizationServerMetadata", () =>
          Effect.gen(function* () {
            yield* publicCacheControl;
            const oidc = yield* resolveOidcProvider;

            return oidc.service.getAuthorizationServerMetadata();
          }),
        )
        .handle("oidcJwks", () =>
          // 404 when the OIDC provider is disabled.
          Effect.andThen(Effect.andThen(resolveOidcProvider, publicCacheControl), jwksDocument()),
        )
        .handle("webAuthnRelatedOrigins", () =>
          Effect.gen(function* () {
            const { service } = yield* resolveWebAuthn;
            const { relatedOrigins } = service.relyingParty;
            if (Array.isReadonlyArrayEmpty(relatedOrigins)) {
              return yield* new S.NotFound({ message: "No related origins are configured" });
            }
            yield* setResponseHeader("cache-control", RELATED_ORIGINS_CACHE_CONTROL);

            return { origins: relatedOrigins };
          }),
        )
    );
  }),
).pipe(
  // The token endpoints and `/device/code` answer a request they cannot
  // decode as RFC 6749 §5.2 does.
  Layer.provide(S.OAuthTokenSchemaErrors.layer),
);

/**
 * Encode a user for the wire with the derived `email`/`emailVerified`
 * convenience fields resolved from the identifier store. Enrichment is
 * fail-soft: when the identifier lookup errors the fields are simply omitted
 * (with a warning) rather than failing a flow that already succeeded.
 */
const encodeUserView = (user: Types.User): Effect.Effect<S.UserView, never, IdentifierStore> =>
  Effect.flatMap(clientUser(user), (visible) =>
    Effect.map(userIdentifiers(visible), (list) => S.encodeUser(visible, list)),
  );

/**
 * Attach a new session to a JSON `AuthSuccess` response (whose body names no
 * session at all). When the last-login-method hint is enabled and `method` is
 * given, also (re)writes the non-httpOnly `${name}_last_method` cookie.
 *
 * When `rememberMe` is `false`, a browser-session cookie is emitted (no
 * `Max-Age`/`Expires`) so the cookie is cleared when the browser closes.
 * The server-side session lifetime is unchanged; orphaned sessions expire via
 * the normal idle/absolute-lifetime checks.
 */
/**
 * Answer an identity-provider callback: the session cookie, or, when the
 * second-factor gate stopped the sign-in, the challenge in `secondFactor`
 * (`no-store`, like every answer that hands one over) and no cookie.
 */
const answerIdpSignIn = (
  result: { readonly user: Types.User } & SessionOrChallenge,
  cfg: ResolvedCookieConfig,
  method: string,
) =>
  Effect.gen(function* () {
    const body: S.AuthSuccess = {
      user: yield* encodeUserView(result.user),
      needsEmailVerification: false,
      ...(result.secondFactor !== undefined && {
        secondFactor: {
          token: result.secondFactor.token,
          expiresAt: DateTime.toEpochMillis(result.secondFactor.expiresAt),
        },
      }),
    };
    if (result.session !== undefined) return yield* withSessionCookie(body, result, cfg, method);
    yield* noStore;
    return yield* HttpServerResponse.json(body).pipe(Effect.orDie);
  });

const withSessionCookie = (
  body: S.AuthSuccess,
  issued: Types.IssuedSession,
  cfg: ResolvedCookieConfig,
  method?: string,
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const json = yield* HttpServerResponse.json(body);
    return yield* decorateSessionResponse(json, issued, cfg, method, rememberMe);
  }).pipe(Effect.orDie);
