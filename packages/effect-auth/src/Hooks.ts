/**
 * Hooks: a typed plugin system over fixed points in the auth lifecycle. A
 * transform may rewrite a value or short-circuit by failing; a tap observes.
 * {@link makePlugin} builds a decorator layer over the inner `Hooks`, and
 * {@link composePlugins} stacks them.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { composePlugins, Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { AuditPlugin, NormalizeEmailPlugin } from "@thomasfosterau/effect-auth/Plugins"
 * import * as DateTime from "effect/DateTime"
 *
 * const layer = composePlugins([
 *   NormalizeEmailPlugin, // beforeSignUp/beforeSignIn: normalises email
 *   AuditPlugin, // afterSignIn/afterSignUp/afterSignOut: logs
 * ]).pipe(Layer.provide(Hooks.Default))
 *
 * const program = Effect.gen(function* () {
 *   const hooks = yield* Hooks
 *   const input = yield* hooks.beforeSignIn({ email: "  Ada@Example.com ", password: "correct horse" })
 *   assert.equal(input.email, "ada@example.com")
 *   yield* hooks.afterSignIn({ user: { id: "u-1", createdAt: DateTime.nowUnsafe(), updatedAt: DateTime.nowUnsafe(), attributes: {} } })
 * }).pipe(Effect.provide(layer))
 *
 * await Effect.runPromise(program)
 * ```
 *
 * @module hooks
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Ref from "effect/Ref";
import * as Array from "effect/Array";
import * as Duration from "effect/Duration";
import { definedKeys } from "./DefinedKeys.ts";
import { RateLimitError } from "./Errors.ts";
import {
  RATE_LIMIT_EXCEEDED_MESSAGE,
  RateLimiter,
  refillIntervalMillis,
  takeFromBucket,
  type TokenBucketConfig,
  type TokenBucketState,
} from "./RateLimit.ts";
import type * as Errors from "./Errors.ts";
import type { AuthResult, SignInInput, SignUpInput } from "./email/EmailPassword.ts";
import type { EntityRef } from "./Entity.ts";
import type { EmailVerificationResult } from "./email/EmailVerification.ts";
import type { IdentifierType } from "./Identifier.ts";
import type { PasswordResetResult } from "./password/PasswordReset.ts";
import type * as Types from "./Types.ts";

/**
 * The error channel permitted for every hook. Hooks participate in the existing
 * auth error channel; a transform that fails with one of these short-circuits
 * the operation.
 *
 * Flow-outcome errors are included so plugins can raise specific tags (e.g.
 * `AccountLockedError`, `CaptchaError`) and the HTTP layer can map them to the
 * correct status codes. `AuthError` covers any remaining infrastructure/
 * unexpected failures.
 */
export type HookError =
  | Errors.AuthError
  | Errors.RateLimitError
  | Errors.AccountLockedError
  | Errors.UserBannedError
  | Errors.SessionLimitError
  | Errors.PhishingResistantRequiredError
  | Errors.CaptchaError
  | Errors.PwnedPasswordError
  | Errors.ConfusableEmailError
  | Errors.SessionLocationChangedError;

/**
 * A reference to a session, used by the sign-out and validation hooks
 * (`beforeValidateSession`, `beforeSignOut`, `afterSignOut`). `sessionId` is
 * always the session's stored id, the SHA-256 digest of the token
 * (`hashToken`), never the token the client presented, so no hook can read
 * or log a credential.
 *
 * `beforeValidateSession` and `beforeSignOut` are observe-or-deny: a plugin
 * inspects the stored id and fails to refuse the operation, and the services
 * read nothing back, so a hook cannot redirect a lookup or a sign-out to
 * another session.
 */
export interface SessionRef {
  readonly sessionId: string;
}

/** Named arguments for the `beforeCreateSession` hook. */
export interface CreateSessionArgs {
  readonly userId: string;
  readonly attributes?: Types.Attributes;
}

/** Named arguments for the `beforeResetPassword` hook. */
export interface ResetPasswordArgs {
  readonly token: string;
  readonly newPassword: string;
}

/**
 * Named arguments for the `beforeChangePassword` hook, fired once the current
 * password has checked out. A transform may rewrite `newPassword`; failing
 * refuses the change.
 */
export interface ChangePasswordArgs {
  readonly userId: string;
  readonly newPassword: string;
}

/**
 * Named arguments for the `beforeSetPassword` hook, fired when an account
 * without a password sets one. A transform may rewrite `newPassword`; failing
 * refuses it.
 */
export interface SetPasswordArgs {
  readonly userId: string;
  readonly newPassword: string;
}

/** Named arguments for the email-verification creation hooks. */
export interface CreateVerificationArgs {
  readonly userId: string;
  readonly email: string;
}

/**
 * The flows that fire the `beforeClaimEmail` hook: a sign-up that creates a
 * user with the address (`"sign-up"`) and `requestEmailChange`
 * (`"email-change"`).
 *
 * @since 0.9.0
 */
export type ClaimEmailFlow = "sign-up" | "email-change";

/**
 * Named arguments for the `beforeClaimEmail` hook: an address a user chose,
 * about to become their identifier. `email` is normalized (`normalizeEmail`:
 * the domain in punycode). `userId` is the account changing its address, and
 * absent on a sign-up.
 *
 * The hook is observe-or-deny: a plugin refuses the address by failing
 * (`ConfusablesPlugin` with `ConfusableEmailError`), and the flows read
 * nothing back.
 *
 * @since 0.9.0
 */
export interface ClaimEmailArgs {
  readonly email: string;
  readonly flow: ClaimEmailFlow;
  readonly userId?: string;
}

/** Named arguments for the `beforeVerifyEmail` hook. */
export interface VerifyEmailArgs {
  readonly token: string;
}

/**
 * The credential-verifying flows that fire the `beforeAuthenticate` hook:
 * password sign-in by email (`"email-password"`) or by username
 * (`"username"`), one-time-code verification by email (`"email-otp"`:
 * sign-in, and `EmailOtpService.check` for every purpose) or SMS
 * (`"phone-otp"`), magic-link sign-in (`"magic-link"`), passkey sign-in
 * (`"passkey"`: `WebAuthnService.verifyAuthentication`), smartcard sign-in
 * (`"client-certificate"`: `ClientCertificateSignInService.signIn`), a wallet
 * credential (`"digital-credential"`: `WalletSignInService`), and the redemption
 * of a second-factor challenge (`"second-factor"`: TOTP, a backup code, or
 * the OTP second factor).
 */
export type AuthenticationMethod =
  | "email-password"
  | "username"
  | "email-otp"
  | "phone-otp"
  | "magic-link"
  | "passkey"
  | "client-certificate"
  | "digital-credential"
  | "second-factor";

/**
 * The methods that prove possession of an address with a secret sent to it:
 * a one-time code by email or SMS, and a magic link. Their sends fire
 * `beforeSendCode`, and `AccountLockoutPlugin` exempts them from its account
 * lock: their guesses stay bounded by the per-code attempt limit, the
 * per-address token bucket and the rate limits, and a lock that
 * refused them would let anyone who knows a handle block the owner's
 * recovery.
 */
export type PossessionMethod = "email-otp" | "phone-otp" | "magic-link";

/**
 * Whether `method` is a {@link PossessionMethod}.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { isPossessionMethod } from "@thomasfosterau/effect-auth/Hooks"
 *
 * assert.equal(isPossessionMethod("magic-link"), true)
 * assert.equal(isPossessionMethod("email-password"), false)
 * ```
 */
export const isPossessionMethod = (method: AuthenticationMethod): method is PossessionMethod =>
  method === "email-otp" || method === "phone-otp" || method === "magic-link";

/**
 * The handle an authentication attempt names: a login identifier (`email`,
 * `username`, `phone`, normalized as the identifier store keys it), or, for a
 * second-factor redemption or a passkey, which name no handle, the user the
 * challenge or the credential belongs to (`type: "user"`, `value` the user
 * id).
 */
export interface AuthenticationIdentifier {
  readonly type: IdentifierType | "user";
  readonly value: string;
}

/**
 * Named arguments for the `beforeAuthenticate` hook: one attempt to verify a
 * credential, fired by every credential-verifying flow (see
 * {@link AuthenticationMethod}) before the credential is checked and before
 * anything is consumed or created. A plugin denies the attempt by failing
 * (`AccountLockedError`, `RateLimitError`, `CaptchaError`, ...).
 *
 * An attempt that names no account is **unkeyed**: an unknown or
 * expired second-factor challenge, magic-link token or passkey challenge, or
 * an unknown passkey credential, fails before the flow can tell whose it is,
 * so the flow fires the hook with neither `identifier` nor `userId`, then
 * fails. A per-account plugin lets an unkeyed attempt through
 * ({@link authenticationSubject} answers `undefined`); `IPRateLimitPlugin`
 * counts it like any other.
 *
 * The flows read nothing back from it: it is a gate, not a rewrite. Input
 * rewriting stays on `beforeSignIn`, for email and password.
 */
export interface AuthenticateAttempt {
  readonly method: AuthenticationMethod;
  /**
   * The handle the attempt names, normalized. Absent for an unkeyed attempt,
   * which names no account.
   */
  readonly identifier?: AuthenticationIdentifier;
  /**
   * The user the handle resolves to, when one does. Absent for a handle no
   * account holds, so a plugin that keys on it falls back to `identifier`
   * (see {@link authenticationSubject}) and treats a known and an unknown
   * handle alike.
   */
  readonly userId?: string;
  /**
   * The captcha token the caller sent, for the password methods
   * (`"email-password"`, `"username"`); the other flows carry none.
   */
  readonly captchaToken?: string;
}

/**
 * The key a per-account plugin counts an {@link AuthenticateAttempt} under:
 * `user:<id>` when the handle resolved to a user, so every handle of one
 * account (email, username, phone) shares one count, else `<type>:<value>`
 * for the handle itself, so a handle no account holds is counted the way a
 * known one is. `None` for an unkeyed attempt, which names no account:
 * a per-account plugin lets it through.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Option } from "effect"
 * import { authenticationSubject } from "@thomasfosterau/effect-auth/Hooks"
 *
 * const known = authenticationSubject({
 *   method: "username",
 *   identifier: { type: "username", value: "ada" },
 *   userId: "u-1",
 * })
 * assert.deepEqual(known, Option.some("user:u-1"))
 *
 * const unknown = authenticationSubject({
 *   method: "email-password",
 *   identifier: { type: "email", value: "nobody@example.com" },
 * })
 * assert.deepEqual(unknown, Option.some("email:nobody@example.com"))
 *
 * // An unknown second-factor challenge names no account.
 * assert.deepEqual(authenticationSubject({ method: "second-factor" }), Option.none())
 * ```
 */
export const authenticationSubject = (attempt: AuthenticateAttempt): Option.Option<string> =>
  attempt.userId !== undefined ? Option.some(`user:${attempt.userId}`) : handleSubject(attempt);

/** The attempt's handle as a key, `<type>:<value>`. */
const handleSubject = (attempt: AuthenticateAttempt): Option.Option<string> =>
  Option.map(
    Option.fromUndefinedOr(attempt.identifier),
    (identifier) => `${identifier.type}:${identifier.value}`,
  );

/**
 * Why an authentication attempt failed, as `afterAuthenticationFailure`
 * reports it: a stable code, never the error's message.
 *
 * - `"invalid-credentials"`: a wrong or unknown password, code, link or
 *   passkey, or any other refusal of a first factor.
 * - `"second-factor-failed"`: a second-factor redemption that did not pass
 *   (a wrong, expired, reused or unknown code or challenge).
 * - `"locked"`: an account lock refused the attempt (`AccountLockedError`).
 * - `"rate-limited"`: a token bucket or rate limit refused it.
 * - `"captcha-failed"`: the captcha refused it.
 * - `"banned"`: the account is banned or deactivated.
 * - `"unverified"`: the credential was right, but the address must be
 *   verified first.
 *
 * @since 0.13.0
 */
export type AuthenticationFailureReason =
  | "invalid-credentials"
  | "second-factor-failed"
  | "locked"
  | "rate-limited"
  | "captcha-failed"
  | "banned"
  | "unverified";

/**
 * Named arguments for the `afterAuthenticationFailure` hook: an attempt that
 * fired `beforeAuthenticate` and then failed, whether a plugin denied it or
 * the credential did not check out. It carries the attempt's method, handle
 * and user as `beforeAuthenticate` saw them, never the credential or the
 * captcha token. An infrastructure fault (`AuthError`) is not an
 * authentication failure and fires nothing.
 *
 * @since 0.13.0
 */
export interface AuthenticationFailure {
  readonly method: AuthenticationMethod;
  /** The handle the attempt named, normalized; absent for an unkeyed attempt. */
  readonly identifier?: AuthenticationIdentifier;
  /** The user the handle resolved to, when one did. */
  readonly userId?: string;
  readonly reason: AuthenticationFailureReason;
}

/**
 * The stable reason for an error, named by its `_tag`, that failed an
 * authentication attempt, or `Option.none()` for an infrastructure fault
 * (`AuthError`), which is not one.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Duration, Option } from "effect"
 * import { AccountLockedError, AuthError, InvalidCredentialsError } from "@thomasfosterau/effect-auth/Errors"
 * import { authenticationFailureReason } from "@thomasfosterau/effect-auth/Hooks"
 *
 * const locked = new AccountLockedError({ message: "locked", retryAfter: Duration.minutes(15) })
 * assert.deepEqual(authenticationFailureReason("email-password", locked._tag), Option.some("locked"))
 * assert.deepEqual(
 *   authenticationFailureReason("second-factor", new InvalidCredentialsError({ message: "no" })._tag),
 *   Option.some("second-factor-failed"),
 * )
 * const fault = new AuthError({ message: "down" })
 * assert.ok(Option.isNone(authenticationFailureReason("email-password", fault._tag)))
 * ```
 *
 * @since 0.13.0
 */
export const authenticationFailureReason = (
  method: AuthenticationMethod,
  errorTag: string,
): Option.Option<AuthenticationFailureReason> =>
  Match.value(errorTag).pipe(
    Match.when("AuthError", () => Option.none()),
    Match.when("AccountLockedError", () => Option.some("locked" as const)),
    Match.when("RateLimitError", () => Option.some("rate-limited" as const)),
    Match.when("CaptchaError", () => Option.some("captcha-failed" as const)),
    Match.when("UserBannedError", () => Option.some("banned" as const)),
    Match.when("EmailNotVerifiedError", () => Option.some("unverified" as const)),
    Match.orElse(() =>
      Option.some(
        method === "second-factor"
          ? ("second-factor-failed" as const)
          : ("invalid-credentials" as const),
      ),
    ),
  );

/**
 * The attempt the current flow last handed to `beforeAuthenticate`, for
 * {@link reportAuthenticationFailure}; `Option.none()` outside one.
 */
const CurrentAuthenticationAttempt: Context.Reference<
  Option.Option<Ref.Ref<Option.Option<AuthenticateAttempt>>>
> = Context.Reference<Option.Option<Ref.Ref<Option.Option<AuthenticateAttempt>>>>(
  "@effect-auth/Hooks/CurrentAuthenticationAttempt",
  { defaultValue: Option.none },
);

/** Remember `attempt` for the enclosing {@link reportAuthenticationFailure}, if any. */
const recordAttempt = (attempt: AuthenticateAttempt): Effect.Effect<void> =>
  Effect.flatMap(CurrentAuthenticationAttempt, (current) =>
    Option.match(current, {
      onNone: () => Effect.void,
      onSome: (ref) => Ref.set(ref, Option.some(attempt)),
    }),
  );

/**
 * Wrap one credential-verifying flow so that, when it fails after firing
 * `beforeAuthenticate`, `hooks.afterAuthenticationFailure` hears of it,
 * with the attempt the flow named and the reason
 * ({@link authenticationFailureReason}). A failure before the gate (a
 * malformed input) fires nothing, nor does an infrastructure fault. The
 * hook's own failure is logged and never replaces the flow's error. Every
 * flow that fires `beforeAuthenticate` runs inside it; a flow nested in
 * another reports once, from the inner one.
 *
 * @since 0.13.0
 */
export const reportAuthenticationFailure =
  (hooks: typeof Hooks.Service) =>
  <A, E, R>(flow: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
    Effect.flatMap(Ref.make(Option.none<AuthenticateAttempt>()), (attempted) =>
      flow.pipe(
        Effect.provideService(CurrentAuthenticationAttempt, Option.some(attempted)),
        Effect.tapError((error) =>
          Effect.flatMap(Ref.get(attempted), (attempt) => {
            if (Option.isNone(attempt)) return Effect.void;
            const reason =
              Predicate.hasProperty(error, "_tag") && Predicate.isString(error._tag)
                ? authenticationFailureReason(attempt.value.method, error._tag)
                : Option.none();
            if (Option.isNone(reason)) return Effect.void;
            const { method, identifier, userId } = attempt.value;
            return hooks
              .afterAuthenticationFailure(
                definedKeys({ method, identifier, userId, reason: reason.value }),
              )
              .pipe(Effect.asVoid, Effect.ignore({ log: "Error" }));
          }),
        ),
      ),
    );

/**
 * What a `beforeSendCode` send delivers: a one-time code or a magic link
 * (a {@link PossessionMethod}), or a password-reset link.
 *
 * @since 0.9.0
 */
export type SendCodeMethod = PossessionMethod | "password-reset";

/**
 * Named arguments for the `beforeSendCode` hook: one request to send a
 * one-time code, a magic link or a password-reset link, fired by
 * `EmailOtpService.send`, `PhoneOtpService.send`, `MagicLinkService.send` and
 * `PasswordResetService.requestPasswordReset` before the address is looked up
 * and before anything is stored or sent. A plugin refuses the send
 * by failing (`CaptchaPlugin` with `CaptchaError`); the flows read nothing
 * back from it.
 *
 * It names no user: a send answers alike for an address with and without an
 * account, so the hook runs before the flow looks the address up.
 */
export interface SendCodeAttempt {
  readonly method: SendCodeMethod;
  /**
   * The code's purpose (`"sign-in"`, `"forget-password"`, ...); a magic
   * link's is `"sign-in"`, a password reset's `"password-reset"`.
   */
  readonly purpose: string;
  /** Where the code goes, normalized: an email address or an E.164 phone number. */
  readonly address: string;
  /** The captcha token the caller sent, if any. */
  readonly captchaToken?: string;
}

/**
 * Options the send flows (`EmailOtpService.send`, `PhoneOtpService.send`,
 * `MagicLinkService.send`, `PasswordResetService.requestPasswordReset`) take.
 */
export interface SendCodeOptions {
  /** A captcha token, handed to the `beforeSendCode` hook (`CaptchaPlugin` verifies it). */
  readonly captchaToken?: string;
}

/** A reference to an email address, used by password-reset hooks. */
export interface EmailRef {
  readonly email: string;
}

/**
 * Named arguments for the `afterWrite` hook: a write the application made, and
 * the principal that made it. The application fires it with
 * {@link recordWrite} after the write commits, so an audit plugin records
 * unattended writes as well as a person's: a background job never signs in,
 * so the sign-in, sign-up and sign-out events never name it.
 */
export interface WriteEvent {
  /**
   * The acting principal: the viewer's entity (`User::"<id>"`, as
   * `Guard.Guards.principal` builds it) or a system principal
   * (`System::"<name>"`, as `Guard.requireSystem` yields it).
   */
  readonly principal: EntityRef;
  /** The action performed, as the `Action::"<action>"` id the gate decided. */
  readonly action: string;
  /** The resource written. */
  readonly resource: EntityRef;
}

/**
 * Named arguments for the `afterDeliveryFailure` hook: a send run off the
 * response path failed (see `Delivery.makeDetachedSend`). It never reaches the
 * caller, so this hook and the delivery metric are where it is seen. The
 * message's parameters (its token or code) are not included.
 */
export interface DeliveryFailure {
  /** The message's purpose tag (`Delivery.DeliveryPurpose`). */
  readonly purpose: string;
  /** What the send failed with: the sender's error, as it reported it. */
  readonly cause: unknown;
}

/**
 * Named arguments for the `afterSessionEvicted` hook: `SessionService`
 * signed a session out to keep its user under
 * `SessionConfig.maxSessionsPerUser`. The session is named by its stored id.
 *
 * @since 0.13.0
 */
export interface SessionEvictionEvent {
  readonly userId: string;
  /** The evicted session's stored id (the token's digest). */
  readonly sessionId: string;
  /** The stored id of the session whose creation evicted it. */
  readonly replacedBy: string;
  readonly reason: "session-limit";
}

/**
 * Named arguments for the `afterSessionsEnded` hook: the sessions
 * `SessionService` ended, by their stored ids, or every session of a user.
 *
 * @since 0.20.0
 */
export type SessionsEndedEvent =
  | {
      readonly scope: "sessions";
      readonly sessionIds: ReadonlyArray<string>;
      /**
       * Whose sessions they were. Absent when a sign-out's token named no
       * stored session, or the session could not be read.
       */
      readonly userId?: string;
    }
  | { readonly scope: "user"; readonly userId: string };

/**
 * Named arguments for the `afterSsoLogout` hook: a single logout ended a
 * user's sessions from one SSO connection.
 *
 * @since 0.20.0
 */
export interface SsoLogoutEvent {
  /** The SSO connection. */
  readonly providerId: string;
  readonly protocol: "oidc" | "saml";
  readonly userId: string;
  /** The ended sessions' stored ids; empty when only a sign-in awaiting its second factor ended. */
  readonly sessionIds: ReadonlyArray<string>;
  /** Who asked for the logout. */
  readonly initiator: "identity-provider" | "application";
}

/**
 * Named arguments for the `afterImpersonationStart` and
 * `afterImpersonationStop` hooks: an administrator began or ended acting as
 * a user (`AdminService.impersonateUser` / `stopImpersonating`). The session
 * is named by its stored id, never its token.
 */
export interface ImpersonationEvent {
  /** The administrator's user id. */
  readonly impersonatorId: string;
  /** The impersonated user's id. */
  readonly userId: string;
  /** The impersonation session's stored id (the token's digest). */
  readonly sessionId: string;
  /** When the impersonation session expires at the latest. */
  readonly expiresAt: DateTime.Utc;
}

/**
 * Named arguments for the `afterChangePassword` hook: a signed-in user
 * changed their password (`EmailPasswordService.changePassword`), or set a
 * first one on an account that had none (`setPassword`, or `changePassword`
 * without a current password: `firstPassword: true`). Fired after the new
 * hash is stored and the old holder evicted. A reset is
 * `afterResetPassword`'s.
 *
 * @since 0.13.0
 */
export interface PasswordChangeEvent {
  readonly userId: string;
  readonly firstPassword: boolean;
}

/**
 * The second factors a user enrols: a TOTP authenticator, a passkey, and the
 * backup codes that come with TOTP.
 *
 * @since 0.13.0
 */
export type MultiFactorKind = "totp" | "passkey" | "backup-codes";

/**
 * Named arguments for the `afterMultiFactorChange` hook: a factor was added
 * (TOTP confirmed, or enabled with `skipVerificationOnEnable`; a passkey
 * registered), removed (multi-factor disabled; a passkey deleted), or
 * regenerated (backup codes). Fired after the change is stored.
 *
 * @since 0.13.0
 */
export interface MultiFactorChangeEvent {
  readonly userId: string;
  readonly kind: MultiFactorKind;
  readonly change: "added" | "removed" | "regenerated";
}

/**
 * Named arguments for the `afterSecondFactorFailure` hook: a second-factor
 * challenge, which only a correct first factor earns, saw a wrong or reused
 * code, or was redeemed after it expired. So whoever answered it knows the
 * account's password (or holds its mailbox or IdP account). A challenge that
 * simply expires unanswered fires nothing: nothing runs then.
 *
 * @since 0.13.0
 */
export interface SecondFactorFailureEvent {
  readonly userId: string;
  readonly method: "totp" | "backup-code" | "otp";
}

/**
 * Fire an observe-only `after*` hook for a change already committed: its
 * failure is logged and never fails the operation, which has happened.
 *
 * @since 0.13.0
 */
export const notifyAfter = <V>(tap: Tap<V>, value: NoInfer<V>): Effect.Effect<void> =>
  tap(value).pipe(Effect.asVoid, Effect.ignore({ log: "Error" }));

/**
 * Named arguments for the `afterPasswordVerified` hook: a password sign-in
 * (`EmailPasswordService.signIn`, `UsernameService.signIn`) whose password
 * just checked out, before the second-factor gate and before any session is
 * issued. It carries the plaintext so a plugin can judge the password itself
 * (`HaveIBeenPwnedPlugin`'s `checkOnSignIn`) without a second guess; no other
 * `after*` hook does, so never log it.
 *
 * The hook is observe-or-deny: failing refuses the sign-in, and the flow reads
 * nothing back. It fires once per correct password, never per attempt.
 *
 * @since 0.13.0
 */
export interface PasswordVerifiedArgs {
  readonly userId: string;
  readonly method: "email-password" | "username";
  readonly password: string;
}

/**
 * A **transform** hook: maps a value to a new value of the same type.
 *
 * Returning a modified value mutates what flows downstream; failing in the
 * error channel short-circuits the operation (this is how a "deny" - e.g. a
 * rate-limit rejection - is expressed).
 */
export type Transform<V> = (value: V) => Effect.Effect<V, HookError>;

/**
 * A **tap** hook: observes a value (side-effect only).
 *
 * Structurally identical to {@link Transform} - in the canonical runtime every
 * hook threads its value through unchanged - but the name documents intent.
 * Author tap implementations with {@link Hooks.tap}, which lets you write a
 * `void`-returning Effect and adapts it to thread the value automatically.
 */
export type Tap<V> = (value: V) => Effect.Effect<V, HookError>;

/** Identity hook - passes the value through unchanged (the no-op default). */
const identity = <V>(value: V): Effect.Effect<V, HookError> => Effect.succeed(value);

/**
 * The per-account token buckets the default {@link Hooks} base draws every
 * guessable `beforeAuthenticate` attempt from, before any plugin runs: one
 * bucket per account (`authenticationSubject`) for the password methods and
 * one for second-factor codes, and one per address for email and phone
 * codes. A magic link (256-bit) and a passkey (a signature) are not
 * guessable, and an unkeyed attempt names no account; neither is drawn.
 * `false` turns a bucket off. Every bucket defaults to
 * {@link defaultAuthenticationBucket}.
 *
 * @since 0.13.0
 */
export interface AuthenticationThrottleConfig {
  /** `email-password` and `username`, per account. */
  readonly password?: TokenBucketConfig | false;
  /** `second-factor` (TOTP, backup and OTP second-factor codes), per account. */
  readonly secondFactor?: TokenBucketConfig | false;
  /** `email-otp` and `phone-otp`, per address. */
  readonly oneTimeCode?: TokenBucketConfig | false;
}

/**
 * Five attempts, then one a minute: a person who mistypes a few times never
 * waits, a guesser gets about 1,440 a day, and nobody is ever locked out.
 *
 * @since 0.13.0
 */
export const defaultAuthenticationBucket: TokenBucketConfig = {
  capacity: 5,
  refillInterval: "1 minute",
};

interface AuthenticationBucket {
  readonly key: string;
  readonly bucket: TokenBucketConfig;
}

/** The bucket key and config `attempt` draws from, or `None` when it draws none. */
const authenticationBucket = (
  attempt: AuthenticateAttempt,
  config: AuthenticationThrottleConfig,
): Option.Option<AuthenticationBucket> => {
  const pick = (
    name: keyof AuthenticationThrottleConfig,
    subject: Option.Option<string>,
  ): Option.Option<AuthenticationBucket> => {
    const bucket = config[name] ?? defaultAuthenticationBucket;
    return bucket === false
      ? Option.none()
      : Option.map(subject, (key) => ({ key: `authenticate:${name}:${key}`, bucket }));
  };
  return Match.value(attempt.method).pipe(
    Match.when(Match.is("email-password", "username"), () =>
      pick("password", authenticationSubject(attempt)),
    ),
    Match.when("second-factor", () => pick("secondFactor", authenticationSubject(attempt))),
    Match.when(Match.is("email-otp", "phone-otp"), () =>
      pick("oneTimeCode", handleSubject(attempt)),
    ),
    Match.when(Match.is("magic-link", "passkey", "client-certificate", "digital-credential"), () =>
      Option.none<AuthenticationBucket>(),
    ),
    Match.exhaustive,
  );
};

/**
 * Take one token from bucket `key`, or fail with `RateLimitError`:
 * `RateLimiter`'s `takeToken`, or the in-process default.
 *
 * @since 0.13.0
 */
export type TakeToken = (
  key: string,
  bucket: TokenBucketConfig,
) => Effect.Effect<void, Errors.RateLimitError | Errors.AuthError>;

/** `hooks` with every guessable `beforeAuthenticate` attempt drawn from its bucket first. */
const throttled = (
  hooks: typeof Hooks.Service,
  config: AuthenticationThrottleConfig,
  take: TakeToken,
): typeof Hooks.Service => ({
  ...hooks,
  beforeAuthenticate: (attempt) => {
    const drawn = authenticationBucket(attempt, config);
    return Effect.andThen(
      recordAttempt(attempt),
      Option.match(drawn, {
        onNone: () => hooks.beforeAuthenticate(attempt),
        onSome: ({ key, bucket }) =>
          Effect.andThen(take(key, bucket), hooks.beforeAuthenticate(attempt)),
      }),
    );
  },
});

/**
 * Where the in-process bases ({@link Hooks.Default}, {@link Hooks.layer}) keep
 * their buckets for the call it is provided to: `Option.none()` (the default)
 * keeps them in the process, `Option.some(take)` hands every take to `take`.
 * `Http.make` provides its `RateLimiter`'s `takeToken` here for every request,
 * so its services share their buckets across processes without wiring.
 *
 * @since 0.13.0
 */
export const AuthenticationBucketStore: Context.Reference<Option.Option<TakeToken>> =
  Context.Reference<Option.Option<TakeToken>>("@effect-auth/Hooks/AuthenticationBucketStore", {
    defaultValue: Option.none,
  });

/**
 * Token buckets in this process's memory, for one {@link Hooks.layer} build,
 * unless the call's {@link AuthenticationBucketStore} names a store.
 */
const memoryTakeToken = (): TakeToken => {
  const buckets = MutableHashMap.empty<string, TokenBucketState>();
  const inMemory: TakeToken = (key, bucket) =>
    Effect.flatMap(Clock.currentTimeMillis, (now) => {
      const take = takeFromBucket(MutableHashMap.get(buckets, key), bucket, now);
      MutableHashMap.set(buckets, key, take.state);
      return take.granted
        ? Effect.void
        : Effect.fail(
            new RateLimitError({
              message: RATE_LIMIT_EXCEEDED_MESSAGE,
              key,
              retryAfter: Duration.millis(
                Math.max(0, take.state.refilledAt + refillIntervalMillis(bucket) - now),
              ),
            }),
          );
    });
  return (key, bucket) =>
    Effect.flatMap(AuthenticationBucketStore, (store) =>
      Option.getOrElse(store, () => inMemory)(key, bucket),
    );
};

/** Build the no-op default implementation: identity for every hook point. */
const makeNoopHooks = (): typeof Hooks.Service => ({
  beforeSignUp: identity,
  afterSignUp: identity,
  beforeSignIn: identity,
  afterSignIn: identity,
  beforeAuthenticate: (attempt) => Effect.as(recordAttempt(attempt), attempt),
  afterAuthenticationFailure: identity,
  afterPasswordVerified: identity,
  beforeSendCode: identity,
  beforeSignOut: identity,
  afterSignOut: identity,
  beforeCreateSession: identity,
  afterCreateSession: identity,
  beforeValidateSession: identity,
  afterValidateSession: identity,
  beforeRequestPasswordReset: identity,
  afterRequestPasswordReset: identity,
  beforeResetPassword: identity,
  afterResetPassword: identity,
  beforeChangePassword: identity,
  afterChangePassword: identity,
  beforeSetPassword: identity,
  beforeCreateVerification: identity,
  afterCreateVerification: identity,
  beforeVerifyEmail: identity,
  afterVerifyEmail: identity,
  beforeClaimEmail: identity,
  afterWrite: identity,
  afterDeliveryFailure: identity,
  afterImpersonationStart: identity,
  afterImpersonationStop: identity,
  afterSessionEvicted: identity,
  afterSessionsEnded: identity,
  afterSsoLogout: identity,
  afterMultiFactorChange: identity,
  afterSecondFactorFailure: identity,
});

/**
 * The full set of hook points and their (canonical) signatures.
 *
 * `before*` hooks are transforms (pre-process, validate, or short-circuit the
 * input); `after*` hooks are taps (observe the result). A plugin supplies a
 * `Partial<typeof Hooks.Service>` - only the hooks it cares about - via
 * {@link makePlugin}; everything else falls through to the no-op default.
 *
 * The `Hooks` service. Every auth operation that fires hooks reads the current
 * `Hooks` from context, so the active plugin stack can be swapped per request.
 *
 * `Hooks.Default` provides the no-op base (identity for every hook).
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import type { AuthResult } from "@thomasfosterau/effect-auth/Email"
 * import * as DateTime from "effect/DateTime"
 *
 * // `Hooks.tap` adapts a void-returning observer into an after* tap.
 * const seen: Array<string> = []
 * const afterSignIn = Hooks.tap((result: AuthResult) =>
 *   Effect.sync(() => {
 *     seen.push(result.user.id)
 *   }),
 * )
 *
 * const result: AuthResult = {
 *   user: { id: "u-1", createdAt: DateTime.nowUnsafe(), updatedAt: DateTime.nowUnsafe(), attributes: {} },
 * }
 * // A tap observes the value and hands it on unchanged.
 * const passedThrough = await Effect.runPromise(afterSignIn(result))
 * assert.equal(passedThrough, result)
 * assert.deepEqual(seen, ["u-1"])
 * ```
 */
export class Hooks extends Context.Service<
  Hooks,
  {
    readonly beforeSignUp: Transform<SignUpInput>;
    readonly afterSignUp: Tap<AuthResult>;
    /**
     * Rewrites an email-and-password sign-in's input (`NormalizeEmailPlugin`)
     * before anything else runs. Only `EmailPasswordService.signIn` fires it;
     * a plugin that guards sign-in belongs on `beforeAuthenticate`, which
     * every credential-verifying flow fires.
     */
    readonly beforeSignIn: Transform<SignInInput>;
    readonly afterSignIn: Tap<AuthResult>;
    /**
     * Fired by every credential-verifying flow once it has resolved the
     * handle to a user (where one exists) and before it checks the
     * credential; see {@link AuthenticateAttempt}. Failing denies the
     * attempt. `AccountLockoutPlugin`, `CaptchaPlugin`, `RateLimitPlugin` and
     * `IPRateLimitPlugin` guard it. An attempt that names no account fires
     * it unkeyed, with no `identifier`.
     */
    readonly beforeAuthenticate: Transform<AuthenticateAttempt>;
    /**
     * An attempt that fired `beforeAuthenticate` failed: a plugin denied it
     * or the credential did not check out; see {@link AuthenticationFailure}.
     * Fired after the failure, through {@link reportAuthenticationFailure};
     * its own failure is logged and never changes the flow's error.
     * `AuditPlugin` logs it.
     *
     * @since 0.13.0
     */
    readonly afterAuthenticationFailure: Tap<AuthenticationFailure>;
    /**
     * A password sign-in's password checked out, before the second-factor
     * gate and the session; see {@link PasswordVerifiedArgs}. Failing refuses
     * the sign-in. `HaveIBeenPwnedPlugin` guards it when `checkOnSignIn` is
     * set.
     *
     * @since 0.13.0
     */
    readonly afterPasswordVerified: Transform<PasswordVerifiedArgs>;
    /**
     * Fired by every one-time-code, magic-link and password-reset send
     * before it looks the address up; see {@link SendCodeAttempt}. Failing refuses the send.
     * `CaptchaPlugin` guards it.
     */
    readonly beforeSendCode: Transform<SendCodeAttempt>;
    readonly beforeSignOut: Transform<SessionRef>;
    readonly afterSignOut: Tap<SessionRef>;
    readonly beforeCreateSession: Transform<CreateSessionArgs>;
    readonly afterCreateSession: Tap<Types.Session>;
    /**
     * Fired by `SessionService.validateSession` before the lookup, with the
     * stored id (the token's digest), never the token; see
     * {@link SessionRef}. Failing refuses the validation; the return value
     * is not read back.
     */
    readonly beforeValidateSession: Transform<SessionRef>;
    readonly afterValidateSession: Tap<Types.SessionWithUser>;
    readonly beforeRequestPasswordReset: Transform<EmailRef>;
    readonly afterRequestPasswordReset: Tap<EmailRef>;
    readonly beforeResetPassword: Transform<ResetPasswordArgs>;
    readonly afterResetPassword: Tap<PasswordResetResult>;
    /**
     * Fired by `EmailPasswordService.changePassword` after the current
     * password verifies and before the new one is checked and hashed; see
     * {@link ChangePasswordArgs}. `HaveIBeenPwnedPlugin` guards it.
     */
    readonly beforeChangePassword: Transform<ChangePasswordArgs>;
    /**
     * A password was changed or a first one set; see
     * {@link PasswordChangeEvent}. `SecurityNoticePlugin` tells the user.
     *
     * @since 0.13.0
     */
    readonly afterChangePassword: Tap<PasswordChangeEvent>;
    /**
     * Fired by `EmailPasswordService.setPassword` before the new password is
     * checked and hashed; see {@link SetPasswordArgs}. `HaveIBeenPwnedPlugin`
     * guards it.
     */
    readonly beforeSetPassword: Transform<SetPasswordArgs>;
    readonly beforeCreateVerification: Transform<CreateVerificationArgs>;
    readonly afterCreateVerification: Tap<CreateVerificationArgs>;
    readonly beforeVerifyEmail: Transform<VerifyEmailArgs>;
    readonly afterVerifyEmail: Tap<EmailVerificationResult>;
    /**
     * Fired when a user chooses a new email address, before it is looked up
     * or claimed: by `EmailPasswordService.signUp`, by the magic-link and
     * email OTP sign-ins that create a user, and by
     * `AccountManagementService.requestEmailChange` (after the current
     * address is told); see {@link ClaimEmailArgs}. Failing refuses the
     * address. Addresses an identity provider, SCIM or an admin supplies do
     * not fire it. `ConfusablesPlugin` guards it.
     */
    readonly beforeClaimEmail: Transform<ClaimEmailArgs>;
    /** A write the application made, fired by {@link recordWrite}. */
    readonly afterWrite: Tap<WriteEvent>;
    /** A send run off the response path failed; see {@link DeliveryFailure}. */
    readonly afterDeliveryFailure: Tap<DeliveryFailure>;
    /**
     * An administrator began impersonating a user, after the session was
     * created; see {@link ImpersonationEvent}. `AuditPlugin` logs it.
     */
    readonly afterImpersonationStart: Tap<ImpersonationEvent>;
    /**
     * An administrator ended an impersonation through
     * `AdminService.stopImpersonating`, after the session was revoked. An
     * impersonation that simply expires, or is revoked another way, does not
     * fire it.
     */
    readonly afterImpersonationStop: Tap<ImpersonationEvent>;
    /**
     * `SessionService` signed a session out to keep its user under
     * `maxSessionsPerUser`; see {@link SessionEvictionEvent}. Fired after the
     * delete, through {@link notifyAfter}, so its failure is logged and never
     * fails the sign-in. `AuditPlugin` logs it.
     *
     * @since 0.13.0
     */
    readonly afterSessionEvicted: Tap<SessionEvictionEvent>;
    /**
     * `SessionService` ended sessions before they expired: a sign-out, a
     * revocation (one, the others or all of a user's) or an eviction. Fired
     * after the delete, through {@link notifyAfter}, so its failure is logged
     * and never fails the operation, and beside `afterSignOut` and
     * `afterSessionEvicted` where those fire too. A session that expires, or
     * is found expired, does not fire it.
     *
     * @since 0.20.0
     */
    readonly afterSessionsEnded: Tap<SessionsEndedEvent>;
    /**
     * A single logout ended a user's sessions from an SSO connection; see
     * {@link SsoLogoutEvent}. Fired through {@link notifyAfter} beside
     * `afterSessionsEnded`, so its failure is logged and never fails the
     * logout. `AuditPlugin` logs it.
     *
     * @since 0.20.0
     */
    readonly afterSsoLogout: Tap<SsoLogoutEvent>;
    /**
     * A second factor was added, removed or regenerated; see
     * {@link MultiFactorChangeEvent}. `SecurityNoticePlugin` tells the user.
     *
     * @since 0.13.0
     */
    readonly afterMultiFactorChange: Tap<MultiFactorChangeEvent>;
    /**
     * A second-factor challenge saw a wrong or reused code or was redeemed
     * late; see {@link SecondFactorFailureEvent}. `SecurityNoticePlugin`
     * tells the user.
     *
     * @since 0.13.0
     */
    readonly afterSecondFactorFailure: Tap<SecondFactorFailureEvent>;
  }
>()("@effect-auth/Hooks") {
  /**
   * The base layer: identity for every hook point, except that every
   * guessable `beforeAuthenticate` attempt is first drawn from a per-account
   * token bucket in this process's memory ({@link AuthenticationThrottleConfig},
   * five attempts and then one a minute). Each build of the layer has its own
   * buckets. Behind more than one process, use {@link Hooks.layerRateLimited}
   * so every process draws from one store; under `Http.make` with a
   * `RateLimiter` that happens without it ({@link AuthenticationBucketStore}).
   */
  static readonly Default: Layer.Layer<Hooks> = Layer.sync(Hooks, () =>
    throttled(makeNoopHooks(), {}, memoryTakeToken()),
  );

  /**
   * The base with nothing throttled: identity for every hook point. For a
   * test, or an application that bounds attempts some other way.
   *
   * @since 0.13.0
   */
  static readonly Unthrottled: Layer.Layer<Hooks> = Layer.succeed(Hooks, makeNoopHooks());

  /**
   * {@link Hooks.Default} with its buckets configured.
   *
   * @since 0.13.0
   */
  static readonly layer = (throttle: AuthenticationThrottleConfig = {}): Layer.Layer<Hooks> =>
    Layer.sync(Hooks, () => throttled(makeNoopHooks(), throttle, memoryTakeToken()));

  /**
   * The base with its buckets kept by the {@link RateLimiter} (`takeToken`),
   * so every process behind a load balancer draws from the same ones.
   *
   * @since 0.13.0
   */
  static readonly layerRateLimited = (
    throttle: AuthenticationThrottleConfig = {},
  ): Layer.Layer<Hooks, never, RateLimiter> =>
    Layer.effect(
      Hooks,
      RateLimiter.useSync((limiter) => throttled(makeNoopHooks(), throttle, limiter.takeToken)),
    );

  /**
   * Adapt a `void`-returning observer into a canonical {@link Tap} that threads
   * the observed value through unchanged. Use this for `after*` hook points.
   * The example is on the {@link Hooks} class.
   */
  static readonly tap =
    <V>(fn: (value: V) => Effect.Effect<void, HookError>): Tap<V> =>
    (value: V): Effect.Effect<V, HookError> =>
      fn(value).pipe(Effect.as(value));

  /**
   * Identity helper for authoring {@link Transform} hooks. Purely for symmetry
   * with {@link Hooks.tap}; a bare `(value) => Effect<value>` works just as well.
   */
  static readonly transform = <V>(fn: Transform<V>): Transform<V> => fn;
}

/** A plugin's hook implementations - any subset of the hook points. */
export type PluginImpls = Partial<typeof Hooks.Service>;

/** Options controlling how a plugin's hooks behave. */
export interface MakePluginOptions {
  /**
   * When `true`, failures from this plugin's **`after*` tap hooks** are caught,
   * logged via `Effect.logError`, and swallowed (the value flows on unchanged).
   * Intended for best-effort, tap-only plugins (e.g. audit logging) where a
   * logging failure must never break the auth operation.
   *
   * Defaults to `false`: after-hook failures propagate through the error
   * channel.
   *
   * **`before*` transforms are never isolated regardless of this flag.**
   * Transform failures are the short-circuit / deny mechanism (captcha,
   * geo-block, lockout, etc.); silencing them would silently allow operations
   * that should be denied.
   */
  readonly isolateTaps?: boolean;
}

/**
 * Wrap one hook point: when the plugin provides `pluginFn`, call `innerFn`
 * first and pipe its output into the plugin's function; otherwise keep
 * `innerFn` as is. When `isolate` is set, the plugin's failures are logged and
 * swallowed and the inner output flows on unchanged.
 */
const wrapHook = <V>(
  key: keyof typeof Hooks.Service,
  innerFn: Transform<V>,
  isolate: boolean,
  pluginFn?: Transform<V>,
): Transform<V> => {
  if (pluginFn === undefined) {
    return innerFn;
  }
  return (value) =>
    innerFn(value).pipe(
      Effect.flatMap((innerOut) => {
        const ran = pluginFn(innerOut);
        // before* transforms: failures are the deny mechanism — never swallow
        // them, even when isolateTaps is set.
        if (!isolate) {
          return ran;
        }
        // after* taps with isolateTaps: true — log and swallow errors so a
        // tap failure doesn't abort the auth operation.
        return ran.pipe(
          Effect.catch((error) =>
            Effect.logError(`[effect-auth/hooks] '${key}' failed (isolated)`, error).pipe(
              Effect.as(innerOut),
            ),
          ),
        );
      }),
    );
};

/**
 * Wrap an inner implementation with a plugin's hooks. For each hook the plugin
 * provides, the result calls `inner` first and pipes its output into the
 * plugin's function.
 *
 * Isolation is per-hook-kind, not per-plugin:
 * - `before*` transforms: **never** isolated — failures propagate (this is the
 *   deny / short-circuit mechanism). `isolateTaps: true` has no effect here.
 * - `after*` taps: isolated only when `options.isolateTaps === true`.
 */
const wrapHooks = (
  inner: typeof Hooks.Service,
  impls: PluginImpls,
  options: MakePluginOptions,
): typeof Hooks.Service => {
  const isolateTaps = Boolean(options.isolateTaps);
  // The spread keeps `inner`'s symbol-keyed records (`HooksClientAddress.ts`).
  return {
    ...inner,
    beforeSignUp: wrapHook("beforeSignUp", inner.beforeSignUp, false, impls.beforeSignUp),
    afterSignUp: wrapHook("afterSignUp", inner.afterSignUp, isolateTaps, impls.afterSignUp),
    beforeSignIn: wrapHook("beforeSignIn", inner.beforeSignIn, false, impls.beforeSignIn),
    afterSignIn: wrapHook("afterSignIn", inner.afterSignIn, isolateTaps, impls.afterSignIn),
    beforeAuthenticate: wrapHook(
      "beforeAuthenticate",
      inner.beforeAuthenticate,
      false,
      impls.beforeAuthenticate,
    ),
    afterAuthenticationFailure: wrapHook(
      "afterAuthenticationFailure",
      inner.afterAuthenticationFailure,
      isolateTaps,
      impls.afterAuthenticationFailure,
    ),
    // A deny point like the before* transforms: never isolated.
    afterPasswordVerified: wrapHook(
      "afterPasswordVerified",
      inner.afterPasswordVerified,
      false,
      impls.afterPasswordVerified,
    ),
    beforeSendCode: wrapHook("beforeSendCode", inner.beforeSendCode, false, impls.beforeSendCode),
    beforeSignOut: wrapHook("beforeSignOut", inner.beforeSignOut, false, impls.beforeSignOut),
    afterSignOut: wrapHook("afterSignOut", inner.afterSignOut, isolateTaps, impls.afterSignOut),
    beforeCreateSession: wrapHook(
      "beforeCreateSession",
      inner.beforeCreateSession,
      false,
      impls.beforeCreateSession,
    ),
    afterCreateSession: wrapHook(
      "afterCreateSession",
      inner.afterCreateSession,
      isolateTaps,
      impls.afterCreateSession,
    ),
    beforeValidateSession: wrapHook(
      "beforeValidateSession",
      inner.beforeValidateSession,
      false,
      impls.beforeValidateSession,
    ),
    afterValidateSession: wrapHook(
      "afterValidateSession",
      inner.afterValidateSession,
      isolateTaps,
      impls.afterValidateSession,
    ),
    beforeRequestPasswordReset: wrapHook(
      "beforeRequestPasswordReset",
      inner.beforeRequestPasswordReset,
      false,
      impls.beforeRequestPasswordReset,
    ),
    afterRequestPasswordReset: wrapHook(
      "afterRequestPasswordReset",
      inner.afterRequestPasswordReset,
      isolateTaps,
      impls.afterRequestPasswordReset,
    ),
    beforeResetPassword: wrapHook(
      "beforeResetPassword",
      inner.beforeResetPassword,
      false,
      impls.beforeResetPassword,
    ),
    afterResetPassword: wrapHook(
      "afterResetPassword",
      inner.afterResetPassword,
      isolateTaps,
      impls.afterResetPassword,
    ),
    beforeChangePassword: wrapHook(
      "beforeChangePassword",
      inner.beforeChangePassword,
      false,
      impls.beforeChangePassword,
    ),
    afterChangePassword: wrapHook(
      "afterChangePassword",
      inner.afterChangePassword,
      isolateTaps,
      impls.afterChangePassword,
    ),
    beforeSetPassword: wrapHook(
      "beforeSetPassword",
      inner.beforeSetPassword,
      false,
      impls.beforeSetPassword,
    ),
    beforeCreateVerification: wrapHook(
      "beforeCreateVerification",
      inner.beforeCreateVerification,
      false,
      impls.beforeCreateVerification,
    ),
    afterCreateVerification: wrapHook(
      "afterCreateVerification",
      inner.afterCreateVerification,
      isolateTaps,
      impls.afterCreateVerification,
    ),
    beforeVerifyEmail: wrapHook(
      "beforeVerifyEmail",
      inner.beforeVerifyEmail,
      false,
      impls.beforeVerifyEmail,
    ),
    afterVerifyEmail: wrapHook(
      "afterVerifyEmail",
      inner.afterVerifyEmail,
      isolateTaps,
      impls.afterVerifyEmail,
    ),
    beforeClaimEmail: wrapHook(
      "beforeClaimEmail",
      inner.beforeClaimEmail,
      false,
      impls.beforeClaimEmail,
    ),
    afterWrite: wrapHook("afterWrite", inner.afterWrite, isolateTaps, impls.afterWrite),
    afterDeliveryFailure: wrapHook(
      "afterDeliveryFailure",
      inner.afterDeliveryFailure,
      isolateTaps,
      impls.afterDeliveryFailure,
    ),
    afterImpersonationStart: wrapHook(
      "afterImpersonationStart",
      inner.afterImpersonationStart,
      isolateTaps,
      impls.afterImpersonationStart,
    ),
    afterImpersonationStop: wrapHook(
      "afterImpersonationStop",
      inner.afterImpersonationStop,
      isolateTaps,
      impls.afterImpersonationStop,
    ),
    afterSessionEvicted: wrapHook(
      "afterSessionEvicted",
      inner.afterSessionEvicted,
      isolateTaps,
      impls.afterSessionEvicted,
    ),
    afterSessionsEnded: wrapHook(
      "afterSessionsEnded",
      inner.afterSessionsEnded,
      isolateTaps,
      impls.afterSessionsEnded,
    ),
    afterSsoLogout: wrapHook(
      "afterSsoLogout",
      inner.afterSsoLogout,
      isolateTaps,
      impls.afterSsoLogout,
    ),
    afterMultiFactorChange: wrapHook(
      "afterMultiFactorChange",
      inner.afterMultiFactorChange,
      isolateTaps,
      impls.afterMultiFactorChange,
    ),
    afterSecondFactorFailure: wrapHook(
      "afterSecondFactorFailure",
      inner.afterSecondFactorFailure,
      isolateTaps,
      impls.afterSecondFactorFailure,
    ),
  };
};

/**
 * Build a plugin as a wrapping Layer.
 *
 * A plugin only specifies the hooks it cares about. The returned Layer
 * *requires* `Hooks` (the previous implementation in the stack) and *provides*
 * `Hooks` (the wrapped one), so plugins compose by `Layer.provide` stacking.
 *
 * Two forms:
 *
 * - **Static** - pass the implementations directly. The plugin's hook functions
 *   must be self-contained (`R = never`), so this form is for zero-dependency
 *   plugins. Returns `Layer<Hooks, never, Hooks>`.
 * - **Effectful** - pass an `Effect` that acquires the plugin's own service
 *   dependencies (`yield* SomeService`) and returns the implementations. Those
 *   dependencies surface in the Layer's requirements:
 *   `Layer<Hooks, never, Hooks | SomeService>`.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import {
 *   composePlugins,
 *   Hooks,
 *   makePlugin,
 *   type PluginImpls,
 * } from "@thomasfosterau/effect-auth/Hooks"
 * import type { SignInInput } from "@thomasfosterau/effect-auth/Email"
 *
 * // Zero-dependency: pass the hook implementations directly.
 * const NormalizeEmail = makePlugin({
 *   beforeSignUp: (input) => Effect.succeed({ ...input, email: input.email.toLowerCase() }),
 * })
 *
 * // Effectful: acquire the plugin's own services first (they surface in the
 * // Layer's requirements).
 * const Logged = makePlugin(
 *   Effect.gen(function* () {
 *     yield* Effect.logInfo("plugin initialized")
 *     return {
 *       beforeSignIn: (input: SignInInput) => Effect.succeed(input),
 *     } satisfies PluginImpls
 *   }),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const hooks = yield* Hooks
 *   const input = yield* hooks.beforeSignUp({ email: "Ada@Example.com", password: "correct horse" })
 *   assert.equal(input.email, "ada@example.com")
 * }).pipe(Effect.provide(composePlugins([NormalizeEmail, Logged]).pipe(Layer.provide(Hooks.Default))))
 *
 * await Effect.runPromise(program)
 * ```
 */
export function makePlugin<R>(
  build: Effect.Effect<PluginImpls, never, R>,
  options?: MakePluginOptions,
): Layer.Layer<Hooks, never, Hooks | R>;
export function makePlugin(
  impls: PluginImpls,
  options?: MakePluginOptions,
): Layer.Layer<Hooks, never, Hooks>;
export function makePlugin<R>(
  source: PluginImpls | Effect.Effect<PluginImpls, never, R>,
  options: MakePluginOptions = {},
): Layer.Layer<Hooks, never, Hooks | R> {
  return Layer.effect(
    Hooks,
    Effect.gen(function* () {
      const inner = yield* Hooks;
      const impls = Effect.isEffect(source) ? yield* source : source;

      return wrapHooks(inner, impls, options);
    }),
  );
}

/**
 * Compose an ordered array of plugin Layers into a single Layer, folding them
 * with `Layer.provide`.
 *
 * **Ordering:** array order is execution order for transforms - `plugins[0]`
 * runs first (closest to the base `Hooks.Default`), `plugins[length - 1]` last;
 * the caller observes the last plugin's output. Taps fire in the same order.
 *
 * The result still *requires* the base `Hooks` (provide `Hooks.Default`) plus
 * the union of every plugin's own dependencies.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { composePlugins, Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { AuditPlugin, NormalizeEmailPlugin } from "@thomasfosterau/effect-auth/Plugins"
 *
 * const layer = composePlugins([NormalizeEmailPlugin, AuditPlugin]).pipe(
 *   Layer.provide(Hooks.Default),
 * )
 *
 * // Transforms run in array order: the caller observes the last plugin's output.
 * const program = Effect.gen(function* () {
 *   const hooks = yield* Hooks
 *   const input = yield* hooks.beforeSignUp({ email: " Ada@Example.com ", password: "correct horse" })
 *   assert.equal(input.email, "ada@example.com")
 * }).pipe(Effect.provide(layer))
 *
 * await Effect.runPromise(program)
 * ```
 */
export const composePlugins = <RIn = never>(
  plugins: ReadonlyArray<Layer.Layer<Hooks, never, RIn | Hooks>>,
): Layer.Layer<Hooks, never, RIn | Hooks> =>
  Array.match(plugins, {
    // Identity passthrough: requires Hooks, provides Hooks unchanged.
    onEmpty: () => Layer.effect(Hooks, Hooks),
    onNonEmpty: (nonEmpty) =>
      Array.reduce(
        Array.tailNonEmpty(nonEmpty),
        Array.headNonEmpty(nonEmpty),
        (acc, plugin): Layer.Layer<Hooks, never, RIn | Hooks> => plugin.pipe(Layer.provide(acc)),
      ),
  });

/**
 * Fire the `afterWrite` hook for a write the application made: call it after
 * the write commits, naming the principal that made it. Effect-auth makes no
 * application writes itself, so this is the one place the event comes from.
 * `AuditPlugin` logs it as `auth.write`.
 *
 * @example
 * ```ts
 * import { Effect, Layer } from "effect"
 * import * as Auth from "@thomasfosterau/effect-auth"
 * import { AuditPlugin } from "@thomasfosterau/effect-auth/Plugins"
 *
 * const chargeInvoice = (id: string) =>
 *   Effect.gen(function* () {
 *     // ...the write itself...
 *     yield* Auth.Hooks.recordWrite({
 *       principal: Auth.System.ref("billing-cron"),
 *       action: "invoice:charge",
 *       resource: Auth.Entity.ref("Invoice", id),
 *     })
 *   })
 *
 * await Effect.runPromise(
 *   chargeInvoice("inv-1").pipe(Effect.provide(AuditPlugin.pipe(Layer.provide(Auth.Hooks.Hooks.Default)))),
 * )
 * ```
 */
export const recordWrite = (event: WriteEvent): Effect.Effect<void, HookError, Hooks> =>
  Effect.gen(function* () {
    const hooks = yield* Hooks;
    yield* hooks.afterWrite(event);
  });
