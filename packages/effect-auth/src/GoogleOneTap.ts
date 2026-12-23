/**
 * Google One Tap sign-in: verifies the prompt's `id_token` against Google's
 * keys and finds or creates the user. A server nonce blocks replay: mint it
 * with `createNonce`, pass it as `data-nonce`, and hand the unhashed nonce to
 * `signIn`, which consumes it. Provide a {@link GoogleOneTapNonceStore}.
 * `FedCm` signs in with any FedCM identity provider, Google included.
 *
 * @module google-one-tap
 */
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { ErrorCode, type AuthError } from "./Errors.ts";
import * as FedCmSignIn from "./FedCmSignIn.ts";
import type { HookError } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";

export {
  type FedCmNonceEntry as GoogleOneTapNonceEntry,
  FedCmNonceStore as GoogleOneTapNonceStore,
} from "./FedCmSignIn.ts";

/**
 * Failure to verify a One Tap credential or complete the sign-in.
 *
 * `code` names the refusal: `ONE_TAP_TOKEN_INVALID` (signature, audience,
 * issuer or expiry check failed), `ONE_TAP_NONCE_UNKNOWN` (unknown or
 * already-used nonce), `ONE_TAP_NONCE_EXPIRED`, `ONE_TAP_ACCOUNT_UNAVAILABLE`
 * (banned or deactivated), or `ONE_TAP_EMAIL_IN_USE`.
 */
export class GoogleOneTapError extends Schema.TaggedError<
  GoogleOneTapError,
  { readonly brand: unique symbol }
>()("GoogleOneTapError", {
  code: Schema.Literals([
    ErrorCode.ONE_TAP_TOKEN_INVALID,
    ErrorCode.ONE_TAP_NONCE_UNKNOWN,
    ErrorCode.ONE_TAP_NONCE_EXPIRED,
    ErrorCode.ONE_TAP_ACCOUNT_UNAVAILABLE,
    ErrorCode.ONE_TAP_EMAIL_IN_USE,
  ]),
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/** Google's JWKS document location. */
export const GOOGLE_JWKS_ENDPOINT = "https://www.googleapis.com/oauth2/v3/certs";

/** The two issuer values Google mints `id_token`s under. */
export const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"] as const;

// ---------------------------------------------------------------------------
// Config & result types
// ---------------------------------------------------------------------------

/** Configuration for {@link make}. */
export interface GoogleOneTapConfig {
  /** Your Google OAuth client id — the credential's required `aud`. */
  readonly clientId: string;
  /** Override the JWKS endpoint (tests). Default {@link GOOGLE_JWKS_ENDPOINT}. */
  readonly jwksEndpoint?: string;
  /** Override the accepted issuers (tests). Default {@link GOOGLE_ISSUERS}. */
  readonly issuers?: readonly string[];
  /**
   * How long a generated nonce is valid (a number is milliseconds). Default
   * `"10 minutes"` — long enough for a slow user, short enough to limit the
   * replay window.
   */
  readonly nonceTtl?: Duration.Input;
}

/** Result of a completed One Tap sign-in. */
export type GoogleOneTapSignInResult = FedCmSignIn.SignInResult;

/**
 * Google One Tap sign-in: issues a nonce, verifies the One Tap credential against Google's JWKS, and signs in by the verified email.
 *
 * Requires `GoogleOneTapNonceStore`, `OAuthUserStore`, `UserStore`, `IdentifierStore`, `SessionService` and `EmailPasswordStore`.
 *
 * Promoting an address held unverified to verified first clears the
 * account's password and revokes its sessions, through `EmailPasswordStore`:
 * the account was created by a sign-up that proved nothing about the
 * address, so its password may be someone else's.
 */
export class GoogleOneTapService extends Context.Service<
  GoogleOneTapService,
  {
    /**
     * Generate a server-side nonce, persist it, and return the raw value.
     *
     * Pass the returned nonce to Google's One Tap library (`data-nonce`).
     * Google hashes it (SHA-256 hex) before embedding it in the id_token, but
     * you always work with the **unhashed** value.
     */
    readonly createNonce: Effect.Effect<string, GoogleOneTapError | AuthError>;

    /**
     * Verify a One Tap `credential` (id_token) and sign the user in:
     * find-or-create by the token's verified email, then issue a session.
     *
     * `nonce` must be the **unhashed** value returned by {@link createNonce}.
     * The call consumes the nonce — a second call with the same credential /
     * nonce pair is rejected even if the id_token has not yet expired.
     */
    readonly signIn: (
      credential: string,
      nonce: string,
    ) => Effect.Effect<GoogleOneTapSignInResult, GoogleOneTapError | AuthError | HookError>;
  }
>()("@effect-auth/GoogleOneTapService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: GoogleOneTapConfig) =>
    Layer.effect(GoogleOneTapService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

/** The code each refusal of the shared FedCM sign-in has here. */
const CODES = {
  "token-invalid": ErrorCode.ONE_TAP_TOKEN_INVALID,
  "email-unverified": ErrorCode.ONE_TAP_TOKEN_INVALID,
  "nonce-unknown": ErrorCode.ONE_TAP_NONCE_UNKNOWN,
  "nonce-expired": ErrorCode.ONE_TAP_NONCE_EXPIRED,
  "account-unavailable": ErrorCode.ONE_TAP_ACCOUNT_UNAVAILABLE,
  "email-in-use": ErrorCode.ONE_TAP_EMAIL_IN_USE,
} as const satisfies Record<FedCmSignIn.Refusal, GoogleOneTapError["code"]>;

export const make = (
  config: GoogleOneTapConfig,
): Effect.Effect<typeof GoogleOneTapService.Service, never, FedCmSignIn.Services> =>
  Effect.gen(function* () {
    const google: FedCmSignIn.TokenIssuer = {
      id: "google-one-tap",
      clientId: config.clientId,
      issuer: config.issuers ?? GOOGLE_ISSUERS,
      jwksEndpoint: config.jwksEndpoint ?? GOOGLE_JWKS_ENDPOINT,
    };
    const { createNonce, signIn } = yield* FedCmSignIn.make({
      method: "google-one-tap",
      nonceTtlOption: "GoogleOneTapConfig.nonceTtl",
      ...(config.nonceTtl !== undefined && { nonceTtl: config.nonceTtl }),
      // Google's library puts the nonce's SHA-256 in the token, never the nonce itself.
      nonceClaims: (_nonce, hex) => [hex],
      autoLink: true,
      refuse: (refusal, message, cause) =>
        new GoogleOneTapError({
          code: CODES[refusal],
          message:
            refusal === "email-unverified"
              ? "Google did not attest a verified email address"
              : message,
          ...(cause !== undefined && { cause }),
        }),
    });

    return {
      createNonce: Effect.withSpan(createNonce, "GoogleOneTapService.createNonce"),
      signIn: Effect.fn("GoogleOneTapService.signIn")((credential: string, nonce: string) =>
        signIn(google, credential, nonce),
      ),
    };
  });
