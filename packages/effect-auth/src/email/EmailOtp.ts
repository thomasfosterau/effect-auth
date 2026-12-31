/**
 * Email OTP sign-in and verification for effect-auth.
 *
 * Implements one-time codes delivered by email (better-auth
 * "email OTP" parity) for three purposes: sign-in, email verification, and
 * password reset. Only a peppered hash of the code is stored; codes are
 * single-use, expire, and are attempt-limited. Comparison is constant-time.
 *
 * @module email-otp
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest, Mac, SecureRandom } from "effect/crypto";
import * as Errors from "../Errors.ts";
import { IdentifierStore, findIdentifierOwner, lookupIdentifier } from "../Identifier.ts";
import { type CreateUserResult, type NewUserIdentifier, UserStore } from "../UserStore.ts";
import * as DeliveryScheduler from "../DeliveryScheduler.ts";
import { deliverCode } from "../CodeDelivery.ts";
import {
  Hooks,
  reportAuthenticationFailure,
  type HookError,
  type SendCodeOptions,
} from "../Hooks.ts";
import * as OtpCode from "../OtpCode.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import * as RootSecret from "../RootSecret.ts";
import type { RateLimitStore } from "../RateLimit.ts";
import { buildRecipientSendGate } from "../RecipientSendLimit.ts";
import { SessionService } from "../SessionService.ts";
import {
  EmailPasswordStore,
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "./EmailPassword.ts";
import { firstProofServices, userForProvenEmail } from "../FirstProof.ts";
import type * as Types from "../Types.ts";
import { EmailPolicy, parseEmail } from "../Normalize.ts";
import { definedKeys } from "../DefinedKeys.ts";

/**
 * Email OTP error
 */
export class EmailOtpError extends Schema.TaggedError<
  EmailOtpError,
  { readonly brand: unique symbol }
>()("EmailOtpError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/**
 * The purposes an email OTP can be issued for
 */
export type EmailOtpPurpose = "sign-in" | "email-verification" | "forget-password";

/**
 * Stored email OTP record. Only the peppered hash of the code (HMAC-SHA256 under the root secret) is persisted.
 */
export interface EmailOtpRecord {
  readonly email: string;
  readonly otpHash: string;
  readonly purpose: EmailOtpPurpose;
  readonly attempts: number;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Input for creating a user during email OTP sign-in
 */
/**
 * Fields for a user created during OTP sign-in. The email itself is recorded as
 * a verified `Identifier` by the service, and `identifier` carries it to the
 * store as well.
 */
export interface EmailOtpCreateUserInput {
  readonly name?: string;
  /**
   * The login handle the user is created with: a store that keeps it on the
   * user row writes it there on insert, and any other store ignores it (see
   * {@link NewUserIdentifier}).
   */
  readonly identifier?: NewUserIdentifier;
}

/**
 * Storage interface for email OTPs. There is at most one active OTP per
 * email + purpose pair; `upsert` replaces any existing record for the pair.
 * Each pair also has a failure budget (`getFailures`, `recordFailure`,
 * `clearFailures`) that outlives its OTP records, so a resend never resets the
 * wrong codes counted against the address.
 */
export class EmailOtpStore extends Context.Service<
  EmailOtpStore,
  {
    readonly upsert: (record: EmailOtpRecord) => Effect.Effect<EmailOtpRecord, Errors.AuthError>;
    readonly get: (
      email: string,
      purpose: EmailOtpPurpose,
    ) => Effect.Effect<Option.Option<EmailOtpRecord>, Errors.AuthError>;
    readonly delete: (
      email: string,
      purpose: EmailOtpPurpose,
    ) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Spend the pair's code: delete it and return it, as one atomic step, or
     * `None` when there is none. Of concurrent calls with one pair, at
     * most one receives it (`DELETE … RETURNING` on SQL).
     */
    readonly consume: (
      email: string,
      purpose: EmailOtpPurpose,
    ) => Effect.Effect<Option.Option<EmailOtpRecord>, Errors.AuthError>;
    /**
     * Count one attempt against the pair's code, atomically, and return the
     * new count, or `None` when the pair has no code. The service
     * counts before it compares, so of concurrent guesses each gets its own
     * count and at most `maxAttempts` are ever compared: two calls must never
     * return the same number. On SQL this is one `UPDATE … RETURNING`.
     */
    readonly incrementAttempts: (
      email: string,
      purpose: EmailOtpPurpose,
    ) => Effect.Effect<Option.Option<number>, Errors.AuthError>;
    /**
     * The pair's failure budget, or `None` when it has none. It is
     * kept apart from the OTP record: `upsert` and `delete` leave it as it
     * was.
     */
    readonly getFailures: (
      email: string,
      purpose: EmailOtpPurpose,
    ) => Effect.Effect<Option.Option<Types.OtpFailures>, Errors.AuthError>;
    /**
     * Count one wrong code against the pair, at `at` (epoch ms), and return
     * the budget after it: `count` from 1, `lastFailureAt` set to `at`. One
     * atomic step where the backend allows (an `ON CONFLICT … DO UPDATE …
     * RETURNING`), so concurrent wrong codes are all counted.
     */
    readonly recordFailure: (
      email: string,
      purpose: EmailOtpPurpose,
      at: DateTime.Utc,
    ) => Effect.Effect<Types.OtpFailures, Errors.AuthError>;
    /** Forget the pair's failure budget (after a successful verification); a no-op when it has none. */
    readonly clearFailures: (
      email: string,
      purpose: EmailOtpPurpose,
    ) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/EmailOtpStore") {}

/**
 * User store interface for email OTP sign-in
 */
export class EmailOtpUserStore extends Context.Service<
  EmailOtpUserStore,
  {
    /**
     * Create a user. `created` in the result is `true` only when this call
     * inserted the user; a user that already existed (as a find-or-create on
     * the address returns) reports `false`, and sign-up then fails without
     * writing to it. The store must leave that row as it was: never an upsert
     * that updates it (see {@link CreateUserResult}).
     */
    readonly createUser: (
      input: EmailOtpCreateUserInput,
    ) => Effect.Effect<CreateUserResult, Errors.AuthError>;
  }
>()("@effect-auth/EmailOtpUserStore") {}

/**
 * Email OTP service configuration
 */
export interface EmailOtpConfig {
  /**
   * Characters in a code. Default 8: from the base32 alphabet that is 40
   * bits, the floor for a code that signs someone in or resets a password;
   * 8 digits are about 27.
   */
  readonly otpLength?: number;
  /**
   * What codes are drawn from, for every purpose. Unset, `"sign-in"` and
   * `"forget-password"` codes are `"base32"` (`A`-`Z` and `2`-`9` without
   * `I`, `O`, `0` and `1`) and `"email-verification"` codes `"digits"`.
   * Verification ignores case, spaces and hyphens.
   */
  readonly alphabet?: OtpCode.CodeAlphabet;
  /**
   * Bind each `"sign-in"` and `"forget-password"` code to the request that
   * asked for it. Off by default. When on, `send` answers an `attemptId`
   * (the HTTP tier keeps it in an `HttpOnly` cookie) and the code redeems
   * only beside it (`signIn`'s and `check`'s `attemptId`), so an address
   * and a code that leaked from the mailbox alone sign no one in. A code
   * checked without its attempt id counts as a wrong code.
   */
  readonly requesterBinding?: boolean;
  readonly expiresIn?: Duration.Input; // Default: 5 minutes
  /**
   * Wrong codes one OTP accepts before it is deleted. Default 3. A resend
   * issues a new OTP with its own attempts; what bounds the guesses at an
   * address across resends is the `Hooks` base's per-address token bucket
   * (five, then one a minute) and {@link EmailOtpConfig.recipientSendLimit}.
   */
  readonly maxAttempts?: number;
  /**
   * @deprecated Ignored. Sends are no longer delayed after wrong codes:
   * someone who knew an address could push its owner's codes out for most of a
   * day. Wrong codes now draw from the per-address token bucket of the
   * `Hooks` base (`AuthenticationThrottleConfig.oneTimeCode`), which costs the
   * guesser time and leaves sends alone.
   */
  readonly backoff?: Types.OtpBackoffConfig;
  /**
   * Refuse to create a user at `"sign-in"`. Off by default. When set,
   * `"sign-in"` hides whether an email has an account, as `"forget-password"`
   * always does: see {@link EmailOtpService} `send` and `signIn`.
   */
  readonly disableSignUp?: boolean;
  /**
   * Minimum interval (ms) between successive send requests for the same email
   * + purpose pair. When an outstanding OTP created within this window already
   * exists, `send` fails with {@link Errors.ResendTooSoonError}. Default
   * 60 000 (60 s); `0` turns it off. Complements the global RateLimit and
   * {@link EmailOtpConfig.recipientSendLimit}. It applies to every email
   * alike, whether or not it has an account, so the error reveals nothing
   * about which emails are registered. Where `send` hides whether an account
   * exists (`"sign-in"` with sign-up disabled, and `"forget-password"`), a
   * request for an email with no account stores an undelivered marker
   * record, so if that email gains an account within the window, its first
   * send for that purpose is delayed by up to the cooldown.
   */
  readonly resendCooldown?: Duration.Input;
  /**
   * The per-recipient send cap: at most `max` sends to one email for
   * one purpose within `window`, counted through the `RateLimitStore`.
   * Default 5 an hour; `false` turns it off. A send past it fails with
   * {@link Errors.RateLimitError}. It counts every send the resend cooldown
   * lets through, for an email with and without an account
   * alike, so the refusal reveals nothing about which emails are registered.
   */
  readonly recipientSendLimit?: Types.RecipientSendLimit | false;
  readonly sendVerificationOtp: (
    email: string,
    otp: string,
    purpose: EmailOtpPurpose,
  ) => Effect.Effect<void, Errors.AuthError>;
}

/**
 * Options for email OTP sign-in
 */
export interface EmailOtpSignInOptions {
  readonly sessionAttributes?: Types.Attributes;
  /** The attempt id `send` answered, for a code bound to its requester. */
  readonly attemptId?: string;
}

/** Options for {@link EmailOtpService} `check`. */
export interface EmailOtpCheckOptions {
  /** The attempt id `send` answered, for a code bound to its requester. */
  readonly attemptId?: string;
}

/**
 * What a successful `send` answers: the attempt id the code is bound to, under
 * {@link EmailOtpConfig.requesterBinding} for `"sign-in"` and
 * `"forget-password"`, else `None`. It is answered alike whether or not the
 * address has an account. Hand it back to `signIn` or `check`; never show it
 * beside the code.
 */
export interface EmailOtpSent {
  readonly attemptId: Option.Option<string>;
}

/**
 * Result of a successful email OTP sign-in
 */
export type EmailOtpAuthResult = { readonly user: Types.User } & SessionOrChallenge;

/**
 * Result of a successful generic OTP check
 */
export interface EmailOtpCheckResult {
  readonly email: string;
  readonly verified: true;
}

/**
 * Email OTP service.
 *
 * Requires `EmailOtpStore`, `EmailOtpUserStore`, `IdentifierStore`, `UserStore`, `SessionService`, `EmailPasswordStore`, `Hooks`, `RateLimitStore` (the per-recipient send cap) and `SecureRandom`.
 *
 * Promoting an address held unverified to verified first clears the
 * account's password and revokes its sessions, through `EmailPasswordStore`:
 * the account was created by a sign-up that proved nothing about the
 * address, so its password may be someone else's.
 */
export class EmailOtpService extends Context.Service<
  EmailOtpService,
  {
    /**
     * Generate an OTP for the given email + purpose (replacing any outstanding
     * one) and send it. Only a peppered hash of the code is stored.
     *
     * Anti-enumeration: for `"sign-in"` with sign-up disabled and no matching
     * user, and for `"forget-password"` with no matching user, this succeeds
     * without sending anything. It stores an undelivered marker record in
     * place of the code: the record holds the hash of a random 32-byte secret
     * that is never sent, so no code redeems it, and it expires and counts
     * attempts exactly as a code's record does. `signIn` and `check` then
     * see the same record states for an email with and without an account.
     *
     * When an outstanding OTP for the email + purpose was created within the
     * `resendCooldown` window, fails with {@link Errors.ResendTooSoonError} containing
     * the remaining wait time.
     * The marker record makes the cooldown apply to an email with no account
     * as well, so a repeat within the window fails the same way for a known
     * and an unknown email.
     *
     * Past the `recipientSendLimit` cap (default 5 sends per email and
     * purpose an hour), fails with {@link Errors.RateLimitError}, for a
     * known and an unknown email alike.
     *
     * The `beforeSendCode` hook runs first, before the address is looked up,
     * with `options.captchaToken` (`CaptchaPlugin` guards it).
     */
    readonly send: (
      email: string,
      purpose: EmailOtpPurpose,
      options?: SendCodeOptions,
    ) => Effect.Effect<
      EmailOtpSent,
      | Errors.AuthError
      | EmailOtpError
      | Errors.ResendTooSoonError
      | Errors.InvalidInputError
      | HookError
    >;

    /**
     * Verify a `"sign-in"` OTP and create a session. Users created here are
     * marked `emailVerified: true` (the OTP proves ownership of the email).
     *
     * A code that fails verification fails with {@link EmailOtpError}. With
     * sign-up disabled, each such failure answers `"Invalid or expired OTP"`,
     * whether the code was wrong, had expired or reached `maxAttempts`, so the
     * answer is the same for an email with and without an outstanding code.
     * With sign-up enabled, an expired code answers `"OTP has expired"` and
     * the attempt limit answers `"Too many attempts"`. Every attempt first
     * draws from the email's token bucket in the `Hooks` base
     * (`beforeAuthenticate`).
     */
    readonly signIn: (
      email: string,
      otp: string,
      options?: EmailOtpSignInOptions,
    ) => Effect.Effect<
      EmailOtpAuthResult,
      EmailOtpError | Errors.InvalidInputError | Errors.AuthError | HookError
    >;

    /**
     * Verify an OTP for any purpose (single use) without creating a session.
     * Intended for `"email-verification"` and `"forget-password"` flows to
     * consume before performing their own follow-up work.
     *
     * A code that fails verification fails with {@link EmailOtpError}. Where
     * `send` hides whether the email has an account (`"forget-password"`, and
     * `"sign-in"` with sign-up disabled), each such failure answers
     * `"Invalid or expired OTP"`, as `signIn` does. Otherwise an expired code
     * answers `"OTP has expired"` and the attempt limit answers
     * `"Too many attempts"`.
     *
     * Like `signIn`, it fires `beforeAuthenticate` (method `"email-otp"`,
     * keyed on the email and the user holding it, if any) before the code is
     * checked, for every purpose.
     */
    readonly check: (
      email: string,
      otp: string,
      purpose: EmailOtpPurpose,
      options?: EmailOtpCheckOptions,
    ) => Effect.Effect<
      EmailOtpCheckResult,
      EmailOtpError | Errors.InvalidInputError | Errors.AuthError | HookError
    >;
  }
>()("@effect-auth/EmailOtpService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: EmailOtpConfig) =>
    Layer.effect(EmailOtpService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Generate a code with crypto-secure randomness: one unbiased `intBetween`
 * draw per character from `alphabet` (default `"digits"`), so no modulo bias.
 */
export const generateOtp: (
  crypto: typeof SecureRandom.SecureRandom.Service,
  length: number,
  alphabet?: OtpCode.CodeAlphabet,
) => Effect.Effect<string> = OtpCode.generateOtp;

/** Whether a code for `purpose` signs someone in or resets a password. */
const grantsAccess = (purpose: EmailOtpPurpose): boolean =>
  purpose === "sign-in" || purpose === "forget-password";

/**
 * Create an email OTP service
 */
export const make = (
  config: EmailOtpConfig,
): Effect.Effect<
  typeof EmailOtpService.Service,
  never,
  | EmailOtpStore
  | EmailOtpUserStore
  | IdentifierStore
  | UserStore
  | SessionService
  | EmailPasswordStore
  | Hooks
  | RateLimitStore
  | SecureRandom.SecureRandom
  | Digest.Digest
  | Mac.Mac
  | RootSecret.RootSecret
> =>
  Effect.gen(function* () {
    const codes = OtpCode.resolveCodeConfig(config);
    const { disableSignUp } = codes;

    const store = yield* EmailOtpStore;
    const userStore = yield* EmailOtpUserStore;
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const sessionManager = yield* SessionService;
    const checkSecondFactor = yield* resolveSecondFactorCheck;
    const passwords = yield* EmailPasswordStore;
    const firstProof = yield* firstProofServices({
      identifiers,
      passwords,
      sessions: sessionManager,
    });
    const hooks = yield* Hooks;
    const reportFailure = reportAuthenticationFailure(hooks);
    const emailPolicy = yield* EmailPolicy;
    const crypto = yield* SecureRandom.SecureRandom;
    const hashCode = yield* RootSecret.pepperHasher;
    const codeMatches = yield* RootSecret.pepperMatcher;
    const detached = yield* DeliveryScheduler.makeDetachedSend;
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);

    /**
     * Whether `send` hides, for this purpose, whether the email has an
     * account. It then answers alike for both, and verification must too.
     */
    const hidesAccount = (purpose: EmailOtpPurpose): boolean =>
      (purpose === "sign-in" && disableSignUp) || purpose === "forget-password";

    const rejectOtp = OtpCode.makeReject(hidesAccount, (message) => new EmailOtpError({ message }));

    /** Whether a code for `purpose` is bound to its requester. */
    const bound = (purpose: EmailOtpPurpose): boolean =>
      codes.requesterBinding && grantsAccess(purpose);

    const alphabetFor = (purpose: EmailOtpPurpose): OtpCode.CodeAlphabet =>
      config.alphabet ?? (grantsAccess(purpose) ? "base32" : "digits");

    /**
     * Core verification: expiry, attempt limiting, constant-time hash
     * comparison, one-time-use consumption on success, and the failure
     * budget.
     */
    const verifyOtp = (
      email: string,
      otp: string,
      purpose: EmailOtpPurpose,
      attemptId?: string,
    ): Effect.Effect<void, EmailOtpError | Errors.AuthError> =>
      OtpCode.verifyCode(store, {
        address: email,
        code: otp,
        purpose,
        bound: bound(purpose),
        ...(attemptId !== undefined && { attemptId }),
        maxAttempts: codes.maxAttempts,
        reject: rejectOtp,
        matches: codeMatches,
      });

    return {
      send: Effect.fn("EmailOtpService.send")(function* (
        rawEmail: string,
        purpose: EmailOtpPurpose,
        options?: SendCodeOptions,
      ) {
        const email = yield* parseEmail(rawEmail, emailPolicy);

        // The send gate (captcha) runs before the address is looked
        // up, so it answers alike for every address.
        yield* hooks.beforeSendCode(
          definedKeys({
            method: "email-otp",
            purpose,
            address: email,
            captchaToken: options?.captchaToken,
          }),
        );

        // Do not reveal whether the user exists to reduce email enumeration
        // risk: succeed without sending for sign-in when sign-up is disabled
        // and no user exists, and for forget-password when no user exists.
        // Sign-in with sign-up enabled always sends (the user is created at
        // verification time).
        const deliver = hidesAccount(purpose)
          ? Option.isSome(yield* lookupIdentifier(identifiers, "email", email))
          : true;

        // Resend cooldown. It runs for an address with no account too, whose
        // earlier request stored an undelivered marker record below, so a
        // known and an unknown address get the same answer.
        yield* OtpCode.gateSend(store, email, purpose, codes);

        // The per-recipient cap, counted whatever the lookup found.
        yield* recipientSendGate(`email-otp:${purpose}`, email);

        // An address with no account gets a marker record that no code
        // redeems (see `issueCode`).
        const {
          code: otp,
          record: fields,
          attemptId,
        } = yield* OtpCode.issueCode(crypto, hashCode, codes, {
          deliver,
          alphabet: alphabetFor(purpose),
          bound: bound(purpose),
        });
        const record: EmailOtpRecord = { email, purpose, ...fields };

        // One active OTP per email + purpose: replaces any outstanding one.
        yield* store.upsert(record);

        // Where only a known address gets a code (sign-in with sign-up
        // disabled, forget-password), the send goes off the response path.
        // Elsewhere a failed send is the caller's to see.
        yield* deliverCode(detached, {
          deliver,
          hidesAccount: hidesAccount(purpose),
          purpose: `email-otp:${purpose}`,
          code: otp,
          send: (code) => config.sendVerificationOtp(email, code, purpose),
          onFailure: (error) =>
            new EmailOtpError({ message: `Failed to send OTP to ${email}`, cause: error }),
        });

        return { attemptId } satisfies EmailOtpSent;
      }),

      signIn: Effect.fn("EmailOtpService.signIn")(function* (
        rawEmail: string,
        otp: string,
        options?: EmailOtpSignInOptions,
      ) {
        const email = yield* parseEmail(rawEmail, emailPolicy);

        const found = yield* findIdentifierOwner(
          identifiers,
          users.get,
          "email",
          email,
          () => new EmailOtpError({ message: "Account is unavailable" }),
        );
        yield* hooks.beforeAuthenticate(
          definedKeys({
            method: "email-otp",
            identifier: { type: "email", value: email },
            userId: Option.getOrUndefined(Option.map(found, (owner) => owner.user.id)),
          }),
        );

        yield* verifyOtp(email, otp, "sign-in", options?.attemptId);

        if (Option.isNone(found) && disableSignUp) {
          return yield* new EmailOtpError({ message: "Sign-up is disabled" });
        }
        if (Option.isNone(found)) {
          yield* hooks.beforeClaimEmail({ email, flow: "sign-up" });
        }
        // A verified OTP proves ownership of the email.
        const user = yield* userForProvenEmail(
          firstProof,
          found,
          email,
          (identifier) => userStore.createUser({ identifier }),
          () => new EmailOtpError({ message: "This email is already in use" }),
        );

        const issued = yield* sessionOrChallenge(
          sessionManager,
          checkSecondFactor,
          user,
          "email-otp",
          options?.sessionAttributes,
        );

        return { user, ...issued } satisfies EmailOtpAuthResult;
      }, reportFailure),

      check: Effect.fn("EmailOtpService.check")(function* (
        rawEmail: string,
        otp: string,
        purpose: EmailOtpPurpose,
        options?: EmailOtpCheckOptions,
      ) {
        const email = yield* parseEmail(rawEmail, emailPolicy);

        // The same gate `signIn` runs. One identifier lookup for an
        // email with and without an account alike.
        const identifier = yield* lookupIdentifier(identifiers, "email", email);
        yield* hooks.beforeAuthenticate(
          definedKeys({
            method: "email-otp",
            identifier: { type: "email", value: email },
            userId: Option.getOrUndefined(Option.map(identifier, (found) => found.userId)),
          }),
        );

        yield* verifyOtp(email, otp, purpose, options?.attemptId);

        return {
          email,
          verified: true,
        } satisfies EmailOtpCheckResult;
      }, reportFailure),
    };
  });
