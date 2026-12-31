/**
 * OAuth clients, JWTs and device approval.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import type {
  AuthError,
  ImpersonationForbiddenError,
  InteractiveSessionRequiredError,
} from "../../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import { RateLimiter, type RateLimitConfig } from "../../RateLimit.ts";
import { noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import {
  type DeviceAuthorizationRequest,
  type DeviceCodeError,
  DeviceAuthorizationService,
} from "../../DeviceAuthorization.ts";
import type {
  OidcClient,
  RegisterOidcClientInput,
  UpdateOidcClientInput,
} from "../../OidcProvider.ts";
import { parseResponseType } from "../../OidcResponseTypes.ts";
import { isGrantType } from "../../OidcTokenExchange.ts";
import * as Types from "../../Types.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import {
  oidcProviderFailures,
  forbiddenFor,
  storeFailure,
  internalServerError,
} from "../Failures.ts";
import {
  refuseWithoutRateLimiter,
  consumeRateLimitToken,
  resolveOidcProvider,
  resolveJwt,
  resolveDevice,
} from "../OptionalServices.ts";
import { HttpCookieConfig, type ResolvedCookieConfig } from "../CookieConfig.ts";
import { requireAdminCaller } from "../AdminCaller.ts";
import {
  requireSession,
  refuseWhileImpersonating,
  actingAs,
  digestToken,
} from "../RequestSession.ts";

/**
 * The `oauth-clients` resource of a registered client: never the secret's
 * hash, the registration metadata or the registrar. JSON:API reserves `type`,
 * so the client's own type travels as `clientType`.
 */
const oauthClientResource = (oidcClient: OidcClient): R.OAuthClient =>
  R.OAuthClient.make({
    id: oidcClient.clientId,
    attributes: {
      name: oidcClient.name,
      redirectUris: oidcClient.redirectUris,
      ...definedKeys({
        postLogoutRedirectUris: oidcClient.postLogoutRedirectUris,
        backchannelLogoutUri: oidcClient.backchannelLogoutUri,
        frontchannelLogoutUri: oidcClient.frontchannelLogoutUri,
        frontchannelLogoutSessionRequired: oidcClient.frontchannelLogoutSessionRequired,
        grantTypes: oidcClient.grantTypes?.filter(isGrantType),
        responseTypes:
          oidcClient.responseTypes === undefined
            ? undefined
            : Array.getSomes(Array.map(oidcClient.responseTypes, parseResponseType)),
        scope: oidcClient.scope,
      }),
      clientType: oidcClient.type,
      skipConsent: oidcClient.skipConsent,
      disabled: oidcClient.disabled,
      metadata: oidcClient.metadata,
      createdAt: DateTime.toEpochMillis(oidcClient.createdAt),
      updatedAt: DateTime.toEpochMillis(oidcClient.updatedAt),
    },
  });

/**
 * Per-caller limit on device-authorization lookups and decisions (RFC 8628
 * §5.2), through the `RateLimiter` in scope: one bucket per signed-in user,
 * so guessing different codes spends the same bucket. `make` refuses to build
 * a handler whose `services` hold the device service and no `RateLimiter`.
 * Outside `make` (the exported group layers composed by hand), a request with
 * no `RateLimiter` in scope is refused with `429`, unless the device service
 * was built with `allowMissingRateLimiter: true`. The per-address endpoint
 * rules count the same requests by client address.
 */
const USER_CODE_RATE_LIMIT: RateLimitConfig = {
  maxRequests: 10,
  window: "15 minutes",
  blockDuration: "30 minutes",
};

const applyUserCodeRateLimit = (
  callerId: string,
  device: typeof DeviceAuthorizationService.Service,
): Effect.Effect<void, S.TooManyRequests | S.InternalServerError> =>
  Effect.gen(function* () {
    const rateLimiterOpt = yield* Effect.serviceOption(RateLimiter);
    if (Option.isNone(rateLimiterOpt)) {
      // The app opted out of the limit explicitly; nothing else skips it.
      if (device.allowMissingRateLimiter === true) return yield* Effect.void;
      return yield* refuseWithoutRateLimiter("the device user-code limit");
    }
    const key = `device-user-code:user:${callerId}`;
    return yield* consumeRateLimitToken(rateLimiterOpt.value, key, USER_CODE_RATE_LIMIT);
  });

/** The attributes of `POST /oauth-clients`, as the provider's registration input. */
const oauthClientInput = (
  value: (typeof R.OAuthClient.createPayload.Type)["data"]["attributes"],
): RegisterOidcClientInput => ({
  name: value.name,
  redirectUris: value.redirectUris,
  ...definedKeys({
    postLogoutRedirectUris: value.postLogoutRedirectUris,
    backchannelLogoutUri: value.backchannelLogoutUri ?? undefined,
    frontchannelLogoutUri: value.frontchannelLogoutUri ?? undefined,
    frontchannelLogoutSessionRequired: value.frontchannelLogoutSessionRequired,
    grantTypes: value.grantTypes,
    responseTypes: value.responseTypes,
    scope: value.scope,
  }),
  ...(value.clientType !== undefined && { type: value.clientType }),
  ...(value.skipConsent !== undefined && { skipConsent: value.skipConsent }),
  ...(value.metadata !== undefined && { metadata: value.metadata }),
});

/** The attributes of `PATCH /oauth-clients/:id`, as the provider's client update. */
const oauthClientUpdate = (value: S.OidcClientUpdatePayload): UpdateOidcClientInput => ({
  ...(value.name !== undefined && { name: value.name }),
  ...(value.redirectUris !== undefined && { redirectUris: value.redirectUris }),
  ...(value.postLogoutRedirectUris !== undefined && {
    postLogoutRedirectUris: value.postLogoutRedirectUris,
  }),
  ...(value.backchannelLogoutUri !== undefined && {
    backchannelLogoutUri: Option.fromNullOr(value.backchannelLogoutUri),
  }),
  ...(value.frontchannelLogoutUri !== undefined && {
    frontchannelLogoutUri: Option.fromNullOr(value.frontchannelLogoutUri),
  }),
  ...definedKeys({
    frontchannelLogoutSessionRequired: value.frontchannelLogoutSessionRequired,
    grantTypes: value.grantTypes,
    responseTypes: value.responseTypes,
    scope: value.scope,
  }),
  ...(value.skipConsent !== undefined && { skipConsent: value.skipConsent }),
  ...(value.disabled !== undefined && { disabled: value.disabled }),
  ...(value.metadata !== undefined && { metadata: value.metadata }),
});

/**
 * Layer implementing the `oauth-clients` group: the OIDC provider's client
 * registry, for administrators (see `oauthClientsGroup` in `HttpApi.ts`).
 */
export const oauthClientsGroupLayer = HttpApiBuilder.group(AuthApi, "oauth-clients", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    /** The administrator's id and the provider: `401`, `403`, or `404` when it is off. */
    const administrator = (request: HttpServerRequest.HttpServerRequest) =>
      Effect.gen(function* () {
        const user = yield* requireAdminCaller(request, cfg);
        const oidc = yield* resolveOidcProvider;

        return { oidc: oidc.service, userId: user.id };
      });

    return handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { oidc } = yield* administrator(request);
          const clients = yield* storeFailure(oidc.listClients);

          return Handlers.collection(clients.map(oauthClientResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { oidc, userId } = yield* administrator(request);
          // The answer may carry the client secret, shown this once.
          yield* noStore;
          const result = yield* oidcProviderFailures(
            oidc.registerClient(oauthClientInput(definedKeys(payload.data.attributes)), userId),
          );

          // A confidential client's secret is shown this once, in `meta`.
          return Handlers.data(oauthClientResource(result.client), {
            meta: result.clientSecret === undefined ? {} : { clientSecret: result.clientSecret },
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { oidc } = yield* administrator(request);
          const updated = yield* oidcProviderFailures(
            oidc.updateClient(params.id, oauthClientUpdate(payload.data.attributes ?? {})),
          );

          return Handlers.data(oauthClientResource(updated));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { oidc } = yield* administrator(request);
          yield* oidcProviderFailures(oidc.deleteClient(params.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);

/**
 * Layer implementing the `tokens` group: sign a JWT for the signed-in user
 * (see `tokensGroup` in `HttpApi.ts`).
 */
export const tokensGroupLayer = HttpApiBuilder.group(AuthApi, "tokens", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers.handle("create", ({ request }) =>
      Effect.gen(function* () {
        const resolved = yield* requireSession(request, cfg);
        // A JWT cannot be revoked, so it would outlive the impersonation.
        yield* refuseWhileImpersonating(resolved.session);
        const jwt = yield* resolveJwt;
        yield* noStore;
        const { token, expiresAt } = yield* storeFailure(
          jwt.service
            .sign(resolved.user)
            .pipe(
              actingAs(resolved.session),
              Effect.catchTag("ImpersonationForbiddenError", forbiddenFor),
            ),
        );

        // A token is not stored: its id is its digest, never the token itself.
        return Handlers.data(
          R.Token.make({
            id: yield* digestToken(token),
            attributes: { token, expiresAt: DateTime.toEpochMillis(expiresAt) },
          }),
        );
      }).pipe(JsonApiErrors.mapHttpErrors),
    );
  }),
);

/** A device authorization request as its `device-authorizations` resource. */
const deviceAuthorizationResource = (request: DeviceAuthorizationRequest): R.DeviceAuthorization =>
  R.DeviceAuthorization.make({
    id: request.id,
    attributes: {
      clientId: request.clientId,
      clientName: request.clientName,
      scopes: [...request.scopes],
      status: request.status,
      expiresAt: DateTime.toEpochMillis(request.expiresAt),
    },
  });

/**
 * Run a lookup or decision on a device's user code for the signed-in caller:
 * the caller's per-user limit first, then the step, answering the request as
 * its resource; an unknown, expired or decided code is `400`, a store failure
 * `500`.
 */
const deviceStep = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  step: (
    device: typeof DeviceAuthorizationService.Service,
    caller: Types.Session,
  ) => Effect.Effect<
    DeviceAuthorizationRequest,
    DeviceCodeError | ImpersonationForbiddenError | InteractiveSessionRequiredError | AuthError
  >,
) =>
  Effect.gen(function* () {
    // The verification page is signed in: approving grants the device a
    // session for the caller, and denying or looking up a code without one
    // would let anyone grief or probe pending requests.
    // A machine session is refused before anything is read: approving from
    // one would let a device grant widen itself.
    const caller = (yield* requireSession(request, cfg)).session;
    const device = yield* resolveDevice;
    yield* applyUserCodeRateLimit(caller.userId, device.service);
    const answered = yield* step(device.service, caller).pipe(
      Effect.catchTags({
        DeviceCodeError: (error) => Effect.fail(new S.BadRequest({ message: error.message })),
        ImpersonationForbiddenError: forbiddenFor,
        InteractiveSessionRequiredError: forbiddenFor,
        AuthError: (error) => internalServerError(error),
      }),
    );

    return Handlers.data(deviceAuthorizationResource(answered));
  }).pipe(JsonApiErrors.mapHttpErrors);

/**
 * Layer implementing the `device-authorizations` group: the verification
 * page's lookup, approval or denial of a device's user code (see
 * `deviceAuthorizationsGroup` in `HttpApi.ts`).
 */
export const deviceAuthorizationsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "device-authorizations",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers
        .handle("lookup", ({ payload, request }) =>
          deviceStep(request, cfg, (device) => device.lookup(payload.data.attributes.userCode)),
        )
        .handle("decide", ({ payload, request }) => {
          const { userCode, decision } = payload.data.attributes;
          return deviceStep(request, cfg, (device, caller) =>
            decision === "approved"
              ? device.approve(userCode, caller)
              : device.deny(userCode, caller.userId),
          );
        });
    }),
);
