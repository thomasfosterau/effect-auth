/**
 * API keys: their owner's management and the machine caller's resolution.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import type {
  AuthError,
  ImpersonationForbiddenError,
  UnverifiedAccountError,
} from "../../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import { noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { mayCreateApiKey } from "../../DeviceAuthorization.ts";
import { UserService } from "../../User.ts";
import {
  ApiKeyService,
  type ApiKey,
  type ApiKeyCreateOptions,
  type ApiKeyError,
  type ApiKeyUpdate,
} from "../../ApiKey.ts";
import { extractApiKey, fromHeaders } from "../../SessionResolution.ts";
import * as Errors from "../../Errors.ts";
import { forbiddenFor, storeFailure, internalServerError } from "../Failures.ts";
import { resolveOptional } from "../OptionalServices.ts";
import { ApiKeyClientAttributes, API_KEY_AUTHORITY_ATTRIBUTES } from "../ServerSettings.ts";
import { setResponseHeader, type ResolvedCookieConfig, HttpCookieConfig } from "../CookieConfig.ts";
import { loadUserResource } from "../UserResources.ts";
import {
  requireSession,
  resolveAnySession,
  requireInteractiveCredential,
  requireRecentSignIn,
  refuseWhileImpersonating,
  actingAs,
} from "../RequestSession.ts";

/** Resolve the API-key service, or fail with 404. */
const resolveApiKey = resolveOptional(ApiKeyService, "API keys are not enabled");

/**
 * The `api-keys` resource of a stored key, its owner as `user`: never the
 * key's hash or its refill bookkeeping.
 */
const apiKeyResource = (apiKey: ApiKey): R.ApiKey =>
  R.ApiKey.make({
    id: apiKey.id,
    attributes: {
      ...(apiKey.name !== undefined && { name: apiKey.name }),
      ...(apiKey.prefix !== undefined && { prefix: apiKey.prefix }),
      start: apiKey.start,
      enabled: apiKey.enabled,
      ...(apiKey.expiresAt !== undefined && {
        expiresAt: DateTime.toEpochMillis(apiKey.expiresAt),
      }),
      ...(apiKey.lastUsedAt !== undefined && {
        lastUsedAt: DateTime.toEpochMillis(apiKey.lastUsedAt),
      }),
      ...(apiKey.permissions !== undefined && { permissions: apiKey.permissions }),
      metadata: apiKey.metadata,
      ...(apiKey.remaining !== undefined && { remaining: apiKey.remaining }),
      ...(apiKey.rateLimit !== undefined && { rateLimit: apiKey.rateLimit }),
      createdAt: DateTime.toEpochMillis(apiKey.createdAt),
      updatedAt: DateTime.toEpochMillis(apiKey.updatedAt),
    },
    relationships: { user: { data: R.User.ref(apiKey.userId) } },
  });

/**
 * Fail with `403` when a key's owner sets an authority attribute the server
 * keeps for the operator, naming it: a key is never quietly broader or longer
 * lived than its owner asked for.
 */
const refuseOperatorAttributes = (attributes: {
  readonly permissions?: unknown;
  readonly remaining?: unknown;
  readonly rateLimit?: unknown;
}) =>
  Effect.gen(function* () {
    const allowed = yield* ApiKeyClientAttributes;

    const refused = Array.filter(
      API_KEY_AUTHORITY_ATTRIBUTES,
      (key) => attributes[key] !== undefined && !Array.contains(allowed, key),
    );
    return Array.isReadonlyArrayNonEmpty(refused)
      ? yield* new S.Forbidden({
          message: `An API key's ${refused.join(", ")} can be set only by the server`,
        })
      : undefined;
  });

/** The settings an API key's create and update share: its name, grants and limits. */
const apiKeySettings = (value: S.ApiKeyUpdatePayload) => ({
  ...(value.name !== undefined && { name: value.name }),
  ...(value.permissions !== undefined && { permissions: value.permissions }),
  ...(value.metadata !== undefined && { metadata: value.metadata }),
  ...(value.remaining !== undefined && { remaining: value.remaining }),
  ...(value.rateLimit !== undefined && { rateLimit: value.rateLimit }),
});

/** The settings of `POST /api-keys`, as the API-key service's create options. */
const apiKeyCreateOptions = (value: S.ApiKeyCreatePayload): ApiKeyCreateOptions => ({
  ...apiKeySettings(value),
  ...(value.prefix !== undefined && { prefix: value.prefix }),
  ...(value.expiresIn !== undefined && { expiresIn: value.expiresIn }),
});

/** The attributes of `PATCH /api-keys/:id`, as the API-key service's update. */
const apiKeyUpdate = (value: S.ApiKeyUpdatePayload): ApiKeyUpdate => ({
  ...apiKeySettings(value),
  ...(value.enabled !== undefined && { enabled: value.enabled }),
  ...(value.expiresAt !== undefined && { expiresAt: DateTime.makeUnsafe(value.expiresAt) }),
});

/**
 * An API-key call's failures: a refusal (or a key the caller does not own) is
 * `400`, a change from an impersonation session or a creation on an account
 * with no verified identifier `403`.
 */
const asApiKeyOwner = <A, R>(
  self: Effect.Effect<
    A,
    | ApiKeyError
    | AuthError
    | ImpersonationForbiddenError
    | Errors.ReauthenticationRequiredError
    | UnverifiedAccountError,
    R
  >,
): Effect.Effect<A, S.BadRequest | S.Forbidden | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    ApiKeyError: (error) => Effect.fail(new S.BadRequest({ message: error.message })),
    AuthError: (error) => internalServerError(error),
    ImpersonationForbiddenError: forbiddenFor,
    ReauthenticationRequiredError: forbiddenFor,
    UnverifiedAccountError: forbiddenFor,
  });

/**
 * The one message every API key that does not resolve is answered with:
 * unknown, disabled, expired, exhausted, missing or ownerless alike,
 * so the answer never tells them apart. The reason goes to the server log.
 */
const API_KEY_REFUSED = "Invalid API key";

/**
 * Refuse a key resolution with the identical `401`, logging only why (never
 * the key, which no log line or error ever carries).
 */
const refuseApiKey = (reason: string): Effect.Effect<never, S.Unauthorized> =>
  Effect.logInfo("[effect-auth] API key refused").pipe(
    Effect.annotateLogs({ reason }),
    Effect.andThen(Effect.fail(new S.Unauthorized({ message: API_KEY_REFUSED }))),
  );

/**
 * The `429` of a real key over its own `rateLimit`, with `Retry-After` in
 * whole seconds (rounded up) when the limiter said how long.
 */
const apiKeyRateLimited = (
  retryAfter?: Duration.Duration,
): Effect.Effect<never, S.TooManyRequests, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    if (retryAfter !== undefined) {
      yield* setResponseHeader("retry-after", String(Math.ceil(Duration.toSeconds(retryAfter))));
    }
    return yield* new S.TooManyRequests({ message: "Too many requests" });
  });

/**
 * `GET /api-keys/current`: the key the request carries in an API-key
 * header, verified with `verifyWithRateLimit` (no required permissions, so
 * the app checks those through the policy kernel), and the user it acts as.
 * The session cookie and bearer token are never read here, so a key always
 * wins over them. `404` before anything is read when API keys are off.
 */
const resolveCurrentApiKey = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    yield* setResponseHeader("cache-control", "no-store");
    const apiKey = yield* resolveApiKey; // 404 when API keys are not enabled
    const presented = extractApiKey(fromHeaders(request.headers), {
      ...(cfg.apiKeyHeaders !== undefined && { apiKeyHeaders: cfg.apiKeyHeaders }),
    });
    if (Option.isNone(presented)) return yield* refuseApiKey("no API key header");
    const result = yield* storeFailure(apiKey.service.verifyWithRateLimit(presented.value));
    if (result.reason === "rate-limited") return yield* apiKeyRateLimited(result.retryAfter);
    if (!result.valid || result.apiKey === undefined) {
      return yield* refuseApiKey(result.error ?? "API key refused");
    }
    const key = result.apiKey;
    const userService = yield* UserService;
    const user = yield* userService.getUser(key.userId).pipe(
      Effect.catchTags({
        // Owner existence, ban and SCIM deactivation are decided in `verify`, before
        // the limit and the spend; this covers a delete racing the read.
        UserNotFoundError: () => refuseApiKey("API key owner not found"),
        AuthError: (error) => internalServerError(error),
      }),
    );

    return Handlers.data(apiKeyResource(key), { included: [yield* loadUserResource(user)] });
  });

/**
 * Layer implementing the `api-keys` group: the signed-in user's API keys, and
 * `GET /api-keys/current`, the resolution of a presented key (see
 * `apiKeysGroup` in `HttpApi.ts`).
 */
export const apiKeysGroupLayer = HttpApiBuilder.group(AuthApi, "api-keys", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    /** The caller's id and the API-key service: `401` without a session, `404` when off. */
    const owner = (request: HttpServerRequest.HttpServerRequest) =>
      Effect.gen(function* () {
        const resolved = yield* requireSession(request, cfg);
        const apiKey = yield* resolveApiKey;

        return { apiKey: apiKey.service, userId: resolved.user.id, session: resolved.session };
      });

    return handlers
      .handle("current", ({ request }) =>
        resolveCurrentApiKey(request, cfg).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { apiKey, userId } = yield* owner(request);
          const keys = yield* storeFailure(apiKey.list(userId));

          return Handlers.collection(keys.map(apiKeyResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { resolved } = yield* resolveAnySession(request, cfg);
          // A machine-issued session mints a key only when its device grant
          // carries the API-key scope the user approved; a browser session
          // only within minutes of its sign-in, so a stolen or long-lived
          // session cannot turn itself into a key that never expires.
          if (!mayCreateApiKey(resolved.session)) {
            yield* requireInteractiveCredential(resolved.session);
            yield* requireRecentSignIn(resolved.session, "Sign in again to create an API key");
          }
          yield* refuseWhileImpersonating(resolved.session);
          yield* refuseOperatorAttributes(payload.data.attributes);
          const apiKey = yield* resolveApiKey;
          // The answer carries the raw key, shown this once.
          yield* noStore;
          const result = yield* asApiKeyOwner(
            apiKey.service
              .create(resolved.user.id, apiKeyCreateOptions(payload.data.attributes))
              .pipe(actingAs(resolved.session)),
          );

          // The plaintext key is shown this once, in `meta`.
          return Handlers.data(apiKeyResource(result.apiKey), { meta: { key: result.key } });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          // Widening a key's permissions, expiry or uses is minting more of
          // it, so it takes an interactive session (`owner` refuses any
          // other), whatever the grant's scopes.
          const { apiKey, userId, session } = yield* owner(request);
          yield* refuseWhileImpersonating(session);
          yield* refuseOperatorAttributes(payload.data.attributes ?? {});
          const updated = yield* asApiKeyOwner(
            apiKey
              .update(userId, params.id, apiKeyUpdate(payload.data.attributes ?? {}))
              .pipe(actingAs(session)),
          );

          return Handlers.data(apiKeyResource(updated));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { apiKey, userId, session } = yield* owner(request);
          yield* refuseWhileImpersonating(session);
          yield* asApiKeyOwner(apiKey.delete(userId, params.id).pipe(actingAs(session)));
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);
