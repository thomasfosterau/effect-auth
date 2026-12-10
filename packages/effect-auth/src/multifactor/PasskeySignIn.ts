/**
 * Passkey sign-in: a usernameless WebAuthn challenge, then the assertion
 * turned into a session through the second-factor gate. A user-verified
 * passkey is itself two factors (the device and its PIN or biometric), so by
 * default it skips an enrolled second factor; one without user verification
 * is gated like any other first factor.
 *
 * @since 0.13.0
 * @module PasskeySignIn
 */
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import {
  resolveSecondFactorCheck,
  type SecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "../email/EmailPassword.ts";
import * as Errors from "../Errors.ts";
import type { HookError } from "../Hooks.ts";
import { SessionService } from "../SessionService.ts";
import type * as Types from "../Types.ts";
import { UserStore } from "../UserStore.ts";
import {
  type AuthenticationChallenge,
  type AuthenticationResponse,
  WebAuthnService,
} from "./WebAuthn.ts";

/**
 * Options for {@link PasskeySignInService.layer}.
 *
 * @since 0.13.0
 */
export interface PasskeySignInConfig {
  /**
   * Whether a passkey sign-in whose authenticator verified the user (UV)
   * skips an enrolled second factor. Default `true`. `false` gates it like
   * any first factor, unless `"passkey"` is in `SecondFactorExemptMethods`.
   * A sign-in without UV is always gated.
   */
  readonly userVerifiedSkipsSecondFactor?: boolean;
}

/**
 * What a passkey sign-in answers: the user, and the session or the
 * second-factor challenge.
 *
 * @since 0.13.0
 */
export type PasskeySignInResult = { readonly user: Types.User } & SessionOrChallenge;

/** No second factor: the check a user-verified passkey sign-in runs. */
const satisfied: SecondFactorCheck = () => Effect.succeed(undefined);

/**
 * Passkey sign-in over `WebAuthnService`. Requires `WebAuthnService`,
 * `SessionService` and `UserStore`; the `SecondFactorGate` is read where the
 * layer is built and on each call, as every sign-in does.
 *
 * @since 0.13.0
 */
export class PasskeySignInService extends Context.Service<
  PasskeySignInService,
  {
    /** A usernameless challenge, which any of the user's discoverable passkeys can answer. */
    readonly begin: () => Effect.Effect<AuthenticationChallenge, Errors.AuthError>;
    /**
     * Verify the assertion (`WebAuthnService.verifyAuthentication`, which
     * fires `beforeAuthenticate` and spends the challenge) and sign its
     * credential's user in.
     */
    readonly signIn: (
      challenge: Uint8Array,
      response: AuthenticationResponse,
      attributes?: Types.Attributes,
    ) => Effect.Effect<
      PasskeySignInResult,
      | Errors.WebAuthnVerificationError
      | Errors.CredentialNotFoundError
      | Errors.ChallengeNotFoundError
      | Errors.ChallengeExpiredError
      | Errors.AuthError
      | HookError
    >;
  }
>()("@effect-auth/PasskeySignInService") {
  static readonly layer = (
    config: PasskeySignInConfig = {},
  ): Layer.Layer<PasskeySignInService, never, WebAuthnService | SessionService | UserStore> =>
    Layer.effect(PasskeySignInService, make(config));
}

/**
 * Build the {@link PasskeySignInService}.
 *
 * @since 0.13.0
 */
const make = (
  config: PasskeySignInConfig = {},
): Effect.Effect<
  typeof PasskeySignInService.Service,
  never,
  WebAuthnService | SessionService | UserStore
> =>
  Effect.gen(function* () {
    const webAuthn = yield* WebAuthnService;
    const sessions = yield* SessionService;
    const users = yield* UserStore;
    const checkSecondFactor = yield* resolveSecondFactorCheck;
    const userVerifiedSkips = config.userVerifiedSkipsSecondFactor ?? true;

    return {
      begin: () => webAuthn.generateAuthenticationChallenge(),
      signIn: Effect.fn("PasskeySignInService.signIn")(function* (
        challenge: Uint8Array,
        response: AuthenticationResponse,
        attributes?: Types.Attributes,
      ) {
        const verified = yield* webAuthn.verifyAuthentication(challenge, response);
        const found = yield* users.get(verified.credential.userId);
        // A credential whose user is gone signs no one in.
        if (Option.isNone(found)) {
          return yield* new Errors.CredentialNotFoundError({
            message: "Credential not found",
            credentialId: verified.credential.id,
          });
        }
        const user = found.value;
        const check = verified.userVerified && userVerifiedSkips ? satisfied : checkSecondFactor;
        const outcome = yield* sessionOrChallenge(sessions, check, user, "passkey", attributes);
        return { user, ...outcome };
      }),
    };
  });
