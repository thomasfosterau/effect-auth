/**
 * How the HTTP tier answers the core's errors: the shared tables each
 * handler spreads into its `Effect.catchTags`, and the refusals they build.
 * A handler maps a domain error differently only where its endpoint must
 * (the RFC tier's error objects, a refusal that must not tell an unknown id
 * from a forbidden one).
 *
 * @internal
 */
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import { resolveMessage } from "../Messages.ts";
import type { AuthError, ImpersonationForbiddenError, UserNotFoundError } from "../Errors.ts";
import * as S from "./HttpApiSchema.ts";
import type * as Errors from "../Errors.ts";
import { type AccountTokenError } from "../AccountManagement.ts";
import { type AdminError } from "../Admin.ts";
import { type OidcProviderError } from "../OidcProvider.ts";
import { type ScimError } from "../Scim.ts";

/**
 * Log the real error server-side and return a generic 500 body so internal
 * implementation details are never exposed to clients.
 *
 * @internal
 */
export const internalServerError = (
  error: Cause.YieldableError,
): Effect.Effect<never, S.InternalServerError> =>
  Effect.logError("[effect-auth] internal error", error).pipe(
    Effect.flatMap(() =>
      Effect.fail(new S.InternalServerError({ message: "Internal server error" })),
    ),
  );

/**
 * An OIDC provider call's failures as the client sees them: a refusal is a
 * `400` carrying its message, an infrastructure failure a generic `500`.
 */
export const oidcProviderFailures = <A, R>(
  effect: Effect.Effect<A, OidcProviderError | AuthError, R>,
): Effect.Effect<A, S.BadRequest | S.InternalServerError, R> =>
  effect.pipe(
    Effect.catchTags({
      OidcProviderError: (error) => detailedBadRequestFor(error),
      AuthError: (error) => internalServerError(error),
    }),
  );

/**
 * {@link oidcProviderFailures} for a call made as the signed-in caller, where
 * an impersonation is refused: `403`.
 */
export const oidcCallerFailures = <A, R>(
  effect: Effect.Effect<A, OidcProviderError | AuthError | ImpersonationForbiddenError, R>,
): Effect.Effect<A, S.BadRequest | S.Forbidden | S.InternalServerError, R> =>
  effect.pipe(
    Effect.catchTags({
      ImpersonationForbiddenError: (error) => forbiddenFor(error),
      OidcProviderError: (error) => detailedBadRequestFor(error),
      AuthError: (error) => internalServerError(error),
    }),
  );

/** Fail with `403`, the message resolved through the message catalogue. */
export const forbiddenFor = (entry: { readonly code: string; readonly message: string }) =>
  resolveMessage(entry.code, entry.message).pipe(
    Effect.flatMap((message) => Effect.fail(new S.Forbidden({ message, code: entry.code }))),
  );

/** Fail with `400`, the message resolved through the message catalogue. */
export const badRequestFor = (entry: { readonly code: string; readonly message: string }) =>
  resolveMessage(entry.code, entry.message).pipe(
    Effect.flatMap((message) => Effect.fail(new S.BadRequest({ message, code: entry.code }))),
  );

/**
 * {@link badRequestFor} for an error whose own message may name what was wrong
 * (a refused redirect URI, an endpoint): the catalogue gets it as `detail`.
 */
export const detailedBadRequestFor = (entry: { readonly code: string; readonly message: string }) =>
  resolveMessage(entry.code, entry.message, { detail: entry.message }).pipe(
    Effect.flatMap((message) => Effect.fail(new S.BadRequest({ message, code: entry.code }))),
  );

/** A password the policy refuses: `400`, the message resolved with its parameters. */
export const passwordPolicyFailure = (entry: {
  readonly code: string;
  readonly message: string;
  readonly params?: Readonly<Record<string, string | number>>;
}) =>
  resolveMessage(entry.code, entry.message, entry.params).pipe(
    Effect.flatMap((message) => Effect.fail(new S.BadRequest({ message, code: entry.code }))),
  );

/**
 * The failures every hook-guarded flow can meet, as `catchTags` cases: a rate
 * limit, a locked or banned account, the captcha, pwned-password and
 * confusables plugins' refusals, and the geo-binding plugin's (which only
 * session validation meets, answered there as `401`).
 */
export const hookFailures = {
  RateLimitError: (entry: { readonly code: string; readonly message: string }) =>
    Effect.fail(new S.TooManyRequests({ message: entry.message, code: entry.code })),
  AccountLockedError: forbiddenFor,
  UserBannedError: forbiddenFor,
  SessionLimitError: forbiddenFor,
  PhishingResistantRequiredError: forbiddenFor,
  CaptchaError: badRequestFor,
  PwnedPasswordError: badRequestFor,
  ConfusableEmailError: badRequestFor,
  SessionLocationChangedError: forbiddenFor,
};

/** A code or link that does not verify: `400`, uniformly (anti-enumeration). */
export const invalidCode = (entry: { readonly message: string }) =>
  Effect.fail(new S.BadRequest({ message: entry.message }));

// A failed second factor is a failed authentication attempt: `401`.
export const secondFactorRejected = (entry: { readonly message: string }) =>
  Effect.fail(new S.Unauthorized({ message: entry.message }));

export const resendTooSoon = (entry: { readonly code: string; readonly message: string }) =>
  Effect.fail(new S.TooManyRequests({ message: entry.message, code: entry.code }));

/** How a redeemed account token's refusals answer: `400`, or `500` for a fault. */
export const accountTokenRefusals = {
  AccountTokenError: (error: AccountTokenError) =>
    Effect.fail(new S.BadRequest({ message: error.message })),
  UserNotFoundError: (error: UserNotFoundError) =>
    Effect.fail(new S.BadRequest({ message: error.message })),
  AuthError: (error: AuthError) => internalServerError(error),
};

/**
 * A multi-factor change the caller's password guards: a wrong password is a
 * `400`, a hashing or store fault a `500`, and a refusal from the
 * `beforeAuthenticate` plugins (lockout, rate limit, captcha) answers as it
 * does at sign-in.
 */
export const passwordGuardFailures = {
  ...hookFailures,
  InvalidCredentialsError: (entry: { readonly message: string }) =>
    Effect.fail(new S.BadRequest({ message: entry.message })),
  HashingError: internalServerError,
  AuthError: internalServerError,
};

/** A store (or hook) failure, answered `500`. */
export const storeFailure = <A, E extends Cause.YieldableError, R>(
  self: Effect.Effect<A, E, R>,
): Effect.Effect<A, S.InternalServerError, R> => Effect.catch(self, internalServerError);

/** The `catchTags` cases of {@link asAdmin}. */
export const adminFailures = {
  AdminError: (error: AdminError) =>
    Effect.fail(
      new S.Forbidden({
        message: error.message,
        ...(error.code !== undefined && { code: error.code }),
      }),
    ),
  UserNotFoundError: accountTokenRefusals.UserNotFoundError,
  AuthError: accountTokenRefusals.AuthError,
};

/**
 * Build a SCIM error body (RFC 7644 §3.12). `status` is a *string* there, and
 * `scimType` is the machine-readable half an IdP branches on.
 */
export const scimBadRequest = (detail: string, scimType?: string): S.ScimBadRequest =>
  new S.ScimBadRequest({
    schemas: [S.SCIM_ERROR_SCHEMA],
    status: "400",
    ...(scimType !== undefined && { scimType }),
    detail,
  });

export const scimUnauthorized = (detail: string): S.ScimUnauthorized =>
  new S.ScimUnauthorized({ schemas: [S.SCIM_ERROR_SCHEMA], status: "401", detail });

export const scimNotFound = (detail: string): S.ScimNotFound =>
  new S.ScimNotFound({ schemas: [S.SCIM_ERROR_SCHEMA], status: "404", detail });

const scimConflict = (detail: string): S.ScimConflict =>
  new S.ScimConflict({
    schemas: [S.SCIM_ERROR_SCHEMA],
    status: "409",
    scimType: "uniqueness",
    detail,
  });

/**
 * Log the real error and answer with a generic SCIM 500, so internals never
 * reach the IdP. The SCIM mirror of {@link internalServerError}.
 */
export const scimInternalError = (
  error: ScimError | Errors.AuthError,
): Effect.Effect<never, S.ScimInternalError> =>
  Effect.logError("[effect-auth] internal error", error).pipe(
    Effect.flatMap(() =>
      Effect.fail(
        new S.ScimInternalError({
          schemas: [S.SCIM_ERROR_SCHEMA],
          status: "500",
          detail: "Internal server error",
        }),
      ),
    ),
  );

/** Translate a core {@link ScimError} into the wire body its status calls for. */
export const scimFailure = (
  error: ScimError,
): Effect.Effect<
  never,
  S.ScimBadRequest | S.ScimUnauthorized | S.ScimNotFound | S.ScimConflict | S.ScimInternalError
> =>
  Match.value(error.status).pipe(
    Match.when(400, () => Effect.fail(scimBadRequest(error.message, error.scimType))),
    Match.when(401, () => Effect.fail(scimUnauthorized(error.message))),
    Match.when(404, () => Effect.fail(scimNotFound(error.message))),
    Match.when(409, () => Effect.fail(scimConflict(error.message))),
    Match.orElse(() => scimInternalError(error)),
  );
