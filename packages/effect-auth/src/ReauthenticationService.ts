/**
 * Re-authentication: a signed-in user proves who they are again, and the
 * session records when and how (`Reauthentication`), so the guarded changes
 * accept it for a few minutes (ADR-0027).
 *
 * @since 0.13.0
 * @module reauthentication-service
 */
import * as CryptoProfile from "./CryptoProfile.ts";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import type { DigitalCredentialResponse } from "./digitalcredentials/DigitalCredentialVerifier.ts";
import { WalletSignInService } from "./digitalcredentials/WalletSignIn.ts";
import { EmailOtpService } from "./email/EmailOtp.ts";
import { EmailPasswordStore } from "./email/EmailPassword.ts";
import * as Errors from "./Errors.ts";
import { type HookError, Hooks, reportAuthenticationFailure } from "./Hooks.ts";
import * as Identifier from "./Identifier.ts";
import { MultiFactorService } from "./multifactor/MultiFactor.ts";
import { type AuthenticationResponse, WebAuthnService } from "./multifactor/WebAuthn.ts";
import { storedPasswordVerifier } from "./password/DecoyVerify.ts";
import { PasswordHasher } from "./password/Password.ts";
import { type ProofMethod, stampAuthentication } from "./Reauthentication.ts";
import { SessionStore } from "./SessionStore.ts";
import type * as Types from "./Types.ts";
import { isImpersonationSession, sessionCredentialClass } from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import { requirePermittedMethods } from "./UserStanding.ts";

/**
 * A fresh proof of identity. Each kind needs its service in context: a
 * password needs `EmailPasswordStore` and `PasswordHasher`, a TOTP code
 * `MultiFactorService`, an email code `EmailOtpService` and an
 * `IdentifierStore` (the code is one `send(email, "sign-in")` mailed to the
 * account's verified address), a passkey `WebAuthnService` (an assertion over
 * a challenge from `generateAuthenticationChallenge(userId)`), a wallet
 * credential `WalletSignInService`.
 *
 * @since 0.13.0
 * @category models
 */
export type ReauthenticationProof =
  | { readonly method: "password"; readonly password: string }
  | { readonly method: "totp"; readonly code: string }
  | {
      readonly method: "email-otp";
      readonly code: string;
      /** The attempt id `EmailOtpService.send` answered, for a bound code. */
      readonly attemptId?: string;
    }
  | {
      readonly method: "passkey";
      readonly challenge: Uint8Array;
      readonly response: AuthenticationResponse;
    }
  | {
      readonly method: "digital-credential";
      /** The state `WalletSignInService.begin` answered for `"reauthenticate"`. */
      readonly state: string;
      readonly response: DigitalCredentialResponse;
    };

/**
 * Every way {@link ReauthenticationService.reauthenticate} can refuse.
 *
 * @since 0.13.0
 * @category models
 */
export type ReauthenticationFailure =
  | Errors.InvalidCredentialsError
  | Errors.SessionNotFoundError
  | Errors.ImpersonationForbiddenError
  | Errors.InteractiveSessionRequiredError
  | Errors.HashingError
  | Errors.AuthError
  | HookError;

const invalidProof = () => new Errors.InvalidCredentialsError({ message: "Invalid credentials" });

/**
 * Re-authenticates a signed-in user.
 *
 * @since 0.13.0
 * @category services
 */
export class ReauthenticationService extends Context.Service<
  ReauthenticationService,
  {
    /**
     * Check `proof` for `session`'s user and record it on the session
     * (`authenticatedAt` now, `authenticationMethods` the proof's), answering
     * the updated session. Every proof fires `beforeAuthenticate` before it
     * is compared, so the lockout, captcha and rate-limit plugins count it.
     * A wrong proof, or one the account or the deployment cannot check (no
     * password, no enrolment, another user's passkey), fails alike with
     * `InvalidCredentialsError`. An impersonation and a machine session
     * (a device grant's) are refused before anything is checked: neither
     * is the account holder at this device.
     */
    readonly reauthenticate: (
      session: Types.Session,
      proof: ReauthenticationProof,
    ) => Effect.Effect<Types.Session, ReauthenticationFailure>;
  }
>()("@effect-auth/ReauthenticationService") {
  /**
   * The service over the `SessionStore`, with each proof's service read
   * from context where the layer is built.
   */
  static readonly layer: Layer.Layer<ReauthenticationService, never, SessionStore> = Layer.effect(
    ReauthenticationService,
    Effect.suspend(() => make()),
  );
}

const make = (): Effect.Effect<typeof ReauthenticationService.Service, never, SessionStore> =>
  Effect.gen(function* () {
    const sessions = yield* SessionStore;
    const hooks = yield* Effect.serviceOption(Hooks);
    const passwords = yield* Effect.serviceOption(EmailPasswordStore);
    const hasher = yield* Effect.serviceOption(PasswordHasher);
    if (Option.isSome(hasher)) yield* CryptoProfile.requirePasswordHasher(hasher.value);
    const verifyPassword = Option.isSome(hasher)
      ? Option.some(yield* storedPasswordVerifier(hasher.value))
      : Option.none();
    const multiFactor = yield* Effect.serviceOption(MultiFactorService);
    const emailOtp = yield* Effect.serviceOption(EmailOtpService);
    const identifiers = yield* Effect.serviceOption(Identifier.IdentifierStore);
    const webAuthn = yield* Effect.serviceOption(WebAuthnService);
    const wallets = yield* Effect.serviceOption(WalletSignInService);
    const users = yield* Effect.serviceOption(UserStore);

    // Tells `afterAuthenticationFailure` of a wrong password, as a sign-in does.
    const reportFailure = <A, E, R>(flow: Effect.Effect<A, E, R>) =>
      Option.isSome(hooks) ? reportAuthenticationFailure(hooks.value)(flow) : flow;

    const checkPassword = Effect.fn("ReauthenticationService.checkPassword")(function* (
      userId: string,
      password: string,
    ) {
      if (Option.isNone(passwords) || Option.isNone(verifyPassword)) {
        return yield* invalidProof();
      }
      const stored = yield* passwords.value.getPasswordHash(userId);
      // A guess at the password like any sign-in.
      if (Option.isSome(hooks)) {
        yield* hooks.value.beforeAuthenticate({
          method: "email-password",
          identifier: { type: "user", value: userId },
          userId,
        });
      }
      if (Option.isNone(stored) || !(yield* verifyPassword.value(password, stored.value))) {
        return yield* invalidProof();
      }

      return "password" as const;
    }, reportFailure);

    const checkTotp = (userId: string, code: string) =>
      Option.isNone(multiFactor)
        ? Effect.fail(invalidProof())
        : multiFactor.value.verifyTotpCode(userId, code).pipe(
            Effect.catchTag("MultiFactorError", () => Effect.fail(invalidProof())),
            Effect.as("totp" as const),
          );

    const checkEmailOtp = Effect.fn("ReauthenticationService.checkEmailOtp")(function* (
      userId: string,
      code: string,
      options: { readonly attemptId?: string },
    ) {
      if (Option.isNone(emailOtp) || Option.isNone(identifiers)) return yield* invalidProof();
      const email = Identifier.primaryEmailValue(yield* identifiers.value.listByUser(userId));
      if (Option.isNone(email)) return yield* invalidProof();
      yield* emailOtp.value.check(email.value, code, "sign-in", options).pipe(
        Effect.catchTags({
          EmailOtpError: () => Effect.fail(invalidProof()),
          // The address is the stored one; one the policy now refuses can't prove anything.
          InvalidInputError: () => Effect.fail(invalidProof()),
        }),
      );

      return "email-otp" as const;
    });

    const checkPasskey = Effect.fn("ReauthenticationService.checkPasskey")(function* (
      userId: string,
      challenge: Uint8Array,
      response: AuthenticationResponse,
    ) {
      if (Option.isNone(webAuthn)) return yield* invalidProof();
      const result = yield* webAuthn.value.verifyAuthentication(challenge, response).pipe(
        Effect.catchTags({
          WebAuthnVerificationError: () => Effect.fail(invalidProof()),
          CredentialNotFoundError: () => Effect.fail(invalidProof()),
          ChallengeNotFoundError: () => Effect.fail(invalidProof()),
          ChallengeExpiredError: () => Effect.fail(invalidProof()),
        }),
      );
      if (result.credential.userId !== userId) return yield* invalidProof();

      return "passkey" as const;
    });

    const checkWallet = (userId: string, state: string, response: DigitalCredentialResponse) =>
      Option.isNone(wallets)
        ? Effect.fail(invalidProof())
        : wallets.value.check(userId, state, response).pipe(
            Effect.catchTag("DigitalCredentialError", () => Effect.fail(invalidProof())),
            Effect.as("digital-credential" as const),
          );

    const check = (
      userId: string,
      proof: ReauthenticationProof,
    ): Effect.Effect<ProofMethod, ReauthenticationFailure> =>
      Match.value(proof).pipe(
        Match.discriminatorsExhaustive("method")({
          password: (part) => checkPassword(userId, part.password),
          totp: (part) => checkTotp(userId, part.code),
          "email-otp": (part) => checkEmailOtp(userId, part.code, part),
          passkey: (part) => checkPasskey(userId, part.challenge, part.response),
          "digital-credential": (part) => checkWallet(userId, part.state, part.response),
        }),
      );

    return {
      reauthenticate: Effect.fn("ReauthenticationService.reauthenticate")(function* (
        session: Types.Session,
        proof: ReauthenticationProof,
      ) {
        if (isImpersonationSession(session)) {
          return yield* new Errors.ImpersonationForbiddenError({
            message: "This change is not allowed while impersonating a user",
          });
        }
        if (sessionCredentialClass(session) !== "interactive") {
          return yield* new Errors.InteractiveSessionRequiredError({
            message: "Re-authentication needs a session you signed in to",
          });
        }
        // A phishing-resistant-only account steps up only with a passkey,
        // refused before the proof is compared, so no other proof is tried.
        if (Option.isSome(users)) {
          const user = yield* users.value.get(session.userId);
          if (Option.isSome(user)) yield* requirePermittedMethods(user.value, [proof.method]);
        }
        const method = yield* check(session.userId, proof);
        // Re-read after the proof, so a session revoked meanwhile stays gone
        // and attributes written meanwhile are kept.
        const current = yield* sessions.get(session.id);
        if (Option.isNone(current) || current.value.userId !== session.userId) {
          return yield* new Errors.SessionNotFoundError({
            message: "Session not found",
            sessionId: session.id,
          });
        }
        const now = yield* Clock.currentTimeMillis;
        return yield* sessions.update({
          ...current.value,
          attributes: stampAuthentication(current.value.attributes, [method], now),
        });
      }),
    };
  });
