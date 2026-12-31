/**
 * Sign-in with FedCM, the browser's own prompt for an identity provider's
 * account: verifies the ID token `navigator.credentials.get({ identity })`
 * returned and finds or creates the user. `OidcProvider`'s `fedCm` is the
 * identity provider's side.
 *
 * @module fed-cm
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { ErrorCode, type AuthError } from "./Errors.ts";
import * as FedCmSignIn from "./FedCmSignIn.ts";
import { GOOGLE_ISSUERS, GOOGLE_JWKS_ENDPOINT } from "./GoogleOneTap.ts";
import type { HookError } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import type * as Types from "./Types.ts";
import { OAuthAccountStore } from "./oauth/OAuth.ts";

export { type FedCmNonceEntry, FedCmNonceStore } from "./FedCmSignIn.ts";

/**
 * A refused FedCM sign-in. `code` names the refusal: `FEDCM_PROVIDER_UNKNOWN`,
 * `FEDCM_TOKEN_INVALID` (signature, audience, issuer, expiry or nonce),
 * `FEDCM_NONCE_UNKNOWN` (unknown or already used), `FEDCM_NONCE_EXPIRED`,
 * `FEDCM_EMAIL_UNVERIFIED` (a first sign-in needs an email the provider
 * verified), `FEDCM_ACCOUNT_UNAVAILABLE` or `FEDCM_EMAIL_IN_USE`.
 *
 * @since 0.21.0
 */
export class FedCmError extends Schema.TaggedError<FedCmError, { readonly brand: unique symbol }>()(
  "FedCmError",
  {
    code: Schema.Literals([
      ErrorCode.FEDCM_PROVIDER_UNKNOWN,
      ErrorCode.FEDCM_TOKEN_INVALID,
      ErrorCode.FEDCM_NONCE_UNKNOWN,
      ErrorCode.FEDCM_NONCE_EXPIRED,
      ErrorCode.FEDCM_EMAIL_UNVERIFIED,
      ErrorCode.FEDCM_ACCOUNT_UNAVAILABLE,
      ErrorCode.FEDCM_EMAIL_IN_USE,
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

/**
 * A provider list {@link FedCmService} can't be built from: two providers
 * share an `id` or a `configUrl`, or a `configUrl` is not `https`.
 *
 * @since 0.21.0
 */
export class FedCmConfigError extends Schema.TaggedError<
  FedCmConfigError,
  { readonly brand: unique symbol }
>()("FedCmConfigError", { message: Schema.String }) {}

/**
 * An identity provider the browser may offer.
 *
 * @since 0.21.0
 */
export interface FedCmProvider {
  /**
   * Names the provider in requests and in the user's account link. Give it the
   * id the provider has in `OAuthService`, so a user who signed in by redirect
   * is the same user here.
   */
  readonly id: string;
  /** The provider's FedCM config file. */
  readonly configUrl: string;
  /** The application's client id at the provider: the token's required `aud`. */
  readonly clientId: string;
  /** The accepted `iss`, or several. */
  readonly issuer: string | ReadonlyArray<string>;
  /** Where the provider publishes the keys that sign its ID tokens. */
  readonly jwksEndpoint: string;
  /** What the prompt says is shared; the browser's default is `name`, `email` and `picture`. */
  readonly fields?: ReadonlyArray<string>;
  /** More parameters for the provider's assertion endpoint, sent beside the nonce. */
  readonly params?: Types.JsonObject;
  /** Where to send a browser without FedCM: the start of the provider's redirect sign-in. */
  readonly redirectUrl?: string;
}

/**
 * Configuration for {@link FedCmService}.
 *
 * @since 0.21.0
 */
export interface FedCmConfig {
  readonly providers: ReadonlyArray<FedCmProvider>;
  /** How long a nonce is valid (a number is milliseconds). Default `"10 minutes"`. */
  readonly nonceTtl?: Duration.Input;
  /**
   * Whether a first sign-in joins the existing user who holds the email the
   * provider verified. Default `true`; `false` refuses it with
   * `FEDCM_EMAIL_IN_USE`.
   */
  readonly autoLinkByVerifiedEmail?: boolean;
}

/**
 * Google as a {@link FedCmProvider}. Its FedCM prompt needs no Google script.
 *
 * @since 0.21.0
 */
export const google = (
  options: Pick<FedCmProvider, "clientId"> & Partial<FedCmProvider>,
): FedCmProvider => ({
  id: "google",
  configUrl: "https://accounts.google.com/gsi/fedcm.json",
  issuer: GOOGLE_ISSUERS,
  jwksEndpoint: GOOGLE_JWKS_ENDPOINT,
  ...options,
});

/**
 * Result of a completed FedCM sign-in.
 *
 * @since 0.21.0
 */
export type FedCmSignInResult = FedCmSignIn.SignInResult;

/**
 * FedCM sign-in as the relying party. Requires `FedCmNonceStore`,
 * `OAuthAccountStore`, `OAuthUserStore`, `UserStore`, `IdentifierStore`,
 * `SessionService` and `EmailPasswordStore`.
 *
 * A user is linked to the provider's `sub`, as `OAuthService` links them. A
 * first sign-in needs an email the provider verified; where it matches an
 * address held unverified, the account's password and sessions are cleared
 * first, since whoever signed up with it proved nothing.
 *
 * @since 0.21.0
 */
export class FedCmService extends Context.Service<
  FedCmService,
  {
    /** The configured providers, in the order to offer them. */
    readonly providers: ReadonlyArray<FedCmProvider>;
    /** A single-use nonce for one prompt. The provider puts it in the token. */
    readonly createNonce: Effect.Effect<string, AuthError>;
    /**
     * Verify the `token` that provider `provider` issued and sign its user in.
     * The nonce is spent whether or not the token verifies.
     */
    readonly signIn: (input: {
      readonly provider: string;
      readonly token: string;
      readonly nonce: string;
    }) => Effect.Effect<FedCmSignInResult, FedCmError | AuthError | HookError>;
  }
>()("@effect-auth/FedCmService") {
  /** Dies with {@link FedCmConfigError} on a provider list it can't tell apart. */
  static readonly layer = (config: FedCmConfig) =>
    Layer.effect(FedCmService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/** The code each refusal of the shared sign-in has here. */
const CODES = {
  "token-invalid": ErrorCode.FEDCM_TOKEN_INVALID,
  "nonce-unknown": ErrorCode.FEDCM_NONCE_UNKNOWN,
  "nonce-expired": ErrorCode.FEDCM_NONCE_EXPIRED,
  "email-unverified": ErrorCode.FEDCM_EMAIL_UNVERIFIED,
  "account-unavailable": ErrorCode.FEDCM_ACCOUNT_UNAVAILABLE,
  "email-in-use": ErrorCode.FEDCM_EMAIL_IN_USE,
} as const satisfies Record<FedCmSignIn.Refusal, FedCmError["code"]>;

/** What makes the providers ambiguous or unusable, if anything. */
const configProblem = (providers: ReadonlyArray<FedCmProvider>): Option.Option<string> => {
  const distinct = (key: "id" | "configUrl") =>
    Array.dedupe(providers.map((provider) => provider[key])).length === providers.length;
  if (!distinct("id")) return Option.some("Two FedCM providers have the same id");
  if (!distinct("configUrl")) return Option.some("Two FedCM providers have the same configUrl");
  return Option.map(
    Array.findFirst(providers, ({ configUrl }) => !configUrl.startsWith("https://")),
    ({ id }) => `The configUrl of FedCM provider "${id}" must be https`,
  );
};

/**
 * Build a {@link FedCmService}.
 *
 * @since 0.21.0
 */
export const make = (
  config: FedCmConfig,
): Effect.Effect<typeof FedCmService.Service, never, FedCmSignIn.Services | OAuthAccountStore> =>
  Effect.gen(function* () {
    const { providers } = config;
    const problem = configProblem(providers);
    if (Option.isSome(problem)) {
      return yield* Effect.die(new FedCmConfigError({ message: problem.value }));
    }
    const { createNonce, signIn } = yield* FedCmSignIn.make({
      method: "fedcm",
      nonceTtlOption: "FedCmConfig.nonceTtl",
      ...(config.nonceTtl !== undefined && { nonceTtl: config.nonceTtl }),
      // Providers copy the nonce, or, as Google's library does, its SHA-256.
      nonceClaims: (nonce, hex) => [nonce, hex],
      links: yield* OAuthAccountStore,
      autoLink: config.autoLinkByVerifiedEmail ?? true,
      refuse: (refusal, message, cause) =>
        new FedCmError({
          code: CODES[refusal],
          message,
          ...(cause !== undefined && { cause }),
        }),
    });

    return {
      providers,
      createNonce: Effect.withSpan(createNonce, "FedCmService.createNonce"),
      signIn: Effect.fn("FedCmService.signIn")(function* ({ nonce, provider, token }) {
        const issuer = Array.findFirst(providers, ({ id }) => id === provider);
        if (Option.isNone(issuer)) {
          return yield* new FedCmError({
            code: ErrorCode.FEDCM_PROVIDER_UNKNOWN,
            message: "Unknown FedCM provider",
          });
        }
        return yield* signIn(issuer.value, token, nonce);
      }),
    };
  });
