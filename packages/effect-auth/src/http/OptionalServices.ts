/**
 * The optional features more than one group module resolves: each answers `404` when its service is not mounted.
 *
 * @internal
 */
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { RateLimiter, type RateLimitConfig } from "../RateLimit.ts";
import * as S from "./HttpApiSchema.ts";
import { MagicLinkService } from "../MagicLink.ts";
import { PhoneOtpService } from "../PhoneOtp.ts";
import { DeviceAuthorizationService } from "../DeviceAuthorization.ts";
import { EmailOtpService } from "../email/EmailOtp.ts";
import { MultiFactorService } from "../multifactor/MultiFactor.ts";
import { PasskeySignInService } from "../multifactor/PasskeySignIn.ts";
import { WebAuthnService } from "../multifactor/WebAuthn.ts";
import { AdminService } from "../Admin.ts";
import { JwtService } from "../Jwt.ts";
import { OidcProviderService } from "../OidcProvider.ts";
import { SsoService } from "../Sso.ts";
import { GoogleOneTapService } from "../GoogleOneTap.ts";
import { NO_RATE_LIMITER } from "./EndpointRateLimit.ts";
import { internalServerError } from "./Failures.ts";

/**
 * Resolve an optional service, or fail with 404. Every orchestration service
 * resolves its own stores at Layer-construction time (R = never), so
 * presence of the top-level service tag is the only thing to check here —
 * there is nothing left to provide per-call.
 */
export const resolveOptional = <I, S>(tag: Context.Key<I, S>, notEnabledMessage: string) =>
  Effect.gen(function* () {
    const service = yield* Effect.serviceOption(tag);
    if (Option.isNone(service)) {
      return yield* new S.NotFound({ message: notEnabledMessage });
    }

    return { service: service.value };
  });

/** Resolve the magic link service, or fail with 404. */
export const resolveMagicLink = resolveOptional(MagicLinkService, "Magic link is not enabled");

/** Resolve the WebAuthn service, or fail with 404. */
export const resolveWebAuthn = resolveOptional(WebAuthnService, "Passkeys are not enabled");

/** Resolve the passkey sign-in service, or fail with 404. */
export const resolvePasskeySignIn = resolveOptional(
  PasskeySignInService,
  "Passkey sign-in is not enabled",
);

/** Resolve the email OTP service, or fail with 404. */
export const resolveEmailOtp = resolveOptional(EmailOtpService, "Email OTP is not enabled");

/** Resolve the multi-factor service, or fail with 404. */
export const resolveMultiFactor = resolveOptional(
  MultiFactorService,
  "Two-factor authentication is not enabled",
);

/** Resolve the device-authorization service, or fail with 404. */
export const resolveDevice = resolveOptional(
  DeviceAuthorizationService,
  "Device authorization is not enabled",
);

/** Resolve the phone OTP service, or fail with 404. */
export const resolvePhoneOtp = resolveOptional(PhoneOtpService, "Phone OTP is not enabled");

/** Resolve the admin service, or fail with 404. */
export const resolveAdmin = resolveOptional(AdminService, "Admin is not enabled");

/** Resolve the JWT service, or fail with 404. */
export const resolveJwt = resolveOptional(JwtService, "JWT is not enabled");

/** Resolve the SSO service, or fail with 404. */
export const resolveSso = resolveOptional(SsoService, "SSO is not enabled");

/** Resolve the Google One Tap service, or fail with 404. */
export const resolveGoogleOneTap = resolveOptional(
  GoogleOneTapService,
  "Google One Tap is not enabled",
);

/** Resolve the OIDC provider service, or fail with 404. */
export const resolveOidcProvider = resolveOptional(
  OidcProviderService,
  "OIDC provider is not enabled",
);

/**
 * Consume one token from `key`'s bucket, answering `429` when the bucket is
 * spent and `500` when the limiter's store fails.
 */
export const consumeRateLimitToken = (
  rateLimiter: typeof RateLimiter.Service,
  key: string,
  limit: RateLimitConfig,
): Effect.Effect<void, S.TooManyRequests | S.InternalServerError> =>
  rateLimiter.consumeToken(key, limit).pipe(
    Effect.catchTags({
      RateLimitError: (error) => Effect.fail(new S.TooManyRequests({ message: error.message })),
      AuthError: (error) => internalServerError(error),
    }),
  );

/**
 * Refuse a request whose limit has no `RateLimiter` to run on. The
 * refusal is the same `429` as a request with no client address: the request
 * cannot be rate limited, so it is not served. The misconfiguration is logged.
 */
export const refuseWithoutRateLimiter = (limit: string): Effect.Effect<never, S.TooManyRequests> =>
  Effect.logError(
    `[effect-auth] ${limit} is configured with no RateLimiter in services; the request is refused`,
  ).pipe(Effect.andThen(Effect.fail(new S.TooManyRequests({ message: NO_RATE_LIMITER }))));
