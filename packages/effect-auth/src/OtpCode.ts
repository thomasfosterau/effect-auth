/**
 * The steps `EmailOtp` and `PhoneOtp` share: defaults, the send gate (the
 * resend cooldown) and verification. Guesses across codes are bounded by the
 * `Hooks` base's per-address token bucket, which the flows draw from through
 * `beforeAuthenticate`, never by delaying sends. Internal.
 */
import * as DateTime from "effect/DateTime";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type { SecureRandom } from "effect/crypto";
import * as Errors from "./Errors.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { constantTimeHashEqual } from "./TokenHash.ts";
import type { OtpBackoffConfig, OtpFailureBudget } from "./Types.ts";
import { lifetimeOrThrow } from "./Lifetime.ts";

/** The fields of a stored code the shared steps read. */
export interface CodeRecord {
  readonly otpHash: string;
  readonly attempts: number;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * The part of a code store the shared steps use; `EmailOtpStore` and
 * `PhoneOtpStore` both fit, with `A` their record.
 */
export interface CodeStore<P, A extends CodeRecord = CodeRecord> extends OtpFailureBudget<P> {
  readonly get: (address: string, purpose: P) => Effect.Effect<Option.Option<A>, Errors.AuthError>;
  readonly delete: (address: string, purpose: P) => Effect.Effect<void, Errors.AuthError>;
  readonly consume: (
    address: string,
    purpose: P,
  ) => Effect.Effect<Option.Option<A>, Errors.AuthError>;
  readonly incrementAttempts: (
    address: string,
    purpose: P,
  ) => Effect.Effect<Option.Option<number>, Errors.AuthError>;
}

/**
 * The characters a code is drawn from: `"digits"` (0-9), or `"base32"`, the 32
 * symbols `A`-`Z` and `2`-`9` without `I`, `O`, `0` and `1`, so 8 characters
 * carry 40 bits and none is mistaken for another.
 */
export type CodeAlphabet = "digits" | "base32";

const ALPHABETS: Record<CodeAlphabet, string> = {
  digits: "0123456789",
  base32: "ABCDEFGHJKLMNPQRSTUVWXYZ23456789",
};

/**
 * What a typed code is compared as: upper case, with spaces and hyphens taken
 * out, so `abcd-efgh` redeems `ABCDEFGH`. Neither alphabet has a lower-case
 * letter, a space or a hyphen, so no two codes read the same.
 */
const normalizeCode = (code: string): string => code.replace(/[\s-]/g, "").toUpperCase();

/**
 * The text a code's digest is computed over: the code alone, or, bound to
 * its requester, the code and the attempt id `send` answered, so the code
 * redeems only beside that id. The separator is in neither alphabet nor in a
 * base64url attempt id.
 */
const codeSecret = (code: string, attemptId: Option.Option<string>): string =>
  Option.match(attemptId, { onNone: () => code, onSome: (id) => `${code}:${id}` });

/** The configuration both flows take for their codes. */
export interface CodeConfig {
  readonly otpLength?: number;
  readonly requesterBinding?: boolean;
  readonly expiresIn?: Duration.Input;
  readonly maxAttempts?: number;
  readonly disableSignUp?: boolean;
  readonly resendCooldown?: Duration.Input;
  /** @deprecated Ignored; see `EmailOtpConfig.backoff`. */
  readonly backoff?: OtpBackoffConfig;
}

/** {@link CodeConfig} with its defaults applied. */
export interface ResolvedCodeConfig {
  readonly otpLength: number;
  readonly requesterBinding: boolean;
  readonly expiresIn: number;
  readonly maxAttempts: number;
  readonly disableSignUp: boolean;
  readonly resendCooldown: number;
}

/**
 * Apply the defaults: 8 characters, 5 minutes, 3 attempts, a 60 s cooldown,
 * no requester binding.
 */
export const resolveCodeConfig = (config: CodeConfig): ResolvedCodeConfig => ({
  otpLength: config.otpLength ?? 8,
  requesterBinding: config.requesterBinding ?? false,
  expiresIn: lifetimeOrThrow("expiresIn", "5 minutes", config.expiresIn),
  maxAttempts: config.maxAttempts ?? 3,
  disableSignUp: config.disableSignUp ?? false,
  resendCooldown: lifetimeOrThrow("resendCooldown", "1 minute", config.resendCooldown, {
    allowZero: true,
  }),
});

/**
 * How long a send must still wait, in ms (`0`: it may go now): what is left
 * of the resend cooldown on the outstanding record.
 */
const sendWait = (options: {
  readonly now: number;
  readonly config: ResolvedCodeConfig;
  readonly existing: Option.Option<CodeRecord>;
}): number =>
  Option.match(options.existing, {
    onNone: () => 0,
    onSome: (existing) =>
      Math.max(
        0,
        DateTime.toEpochMillis(existing.createdAt) + options.config.resendCooldown - options.now,
      ),
  });

/**
 * Refuse a send with {@link Errors.ResendTooSoonError} while {@link sendWait}
 * says to wait. It reads the same two things for every address, whether or
 * not it has an account: an unknown address holds a marker record and counts
 * wrong codes as a known one does, so the answer reveals nothing.
 */
export const gateSend = <P>(
  store: CodeStore<P>,
  address: string,
  purpose: P,
  config: ResolvedCodeConfig,
): Effect.Effect<void, Errors.AuthError | Errors.ResendTooSoonError> =>
  Effect.gen(function* () {
    const existing = yield* store.get(address, purpose);
    const wait = sendWait({ now: yield* Clock.currentTimeMillis, config, existing });
    if (wait > 0) {
      return yield* new Errors.ResendTooSoonError({
        message: "Please wait before requesting another OTP",
        retryAfter: Duration.millis(wait),
      });
    }
    return yield* Effect.void;
  });

/** Why an OTP verification failed: no record, a wrong code, expiry or the attempt limit. */
export type VerifyFailure = "missing" | "mismatch" | "expired" | "attempts";

/** The generic answer to a failed verification. */
const invalidOtpMessage = "Invalid or expired OTP";

/** The message each verification failure answers where existence isn't hidden. */
const failureMessages: Record<VerifyFailure, string> = {
  missing: invalidOtpMessage,
  mismatch: invalidOtpMessage,
  expired: "OTP has expired",
  attempts: "Too many attempts",
};

/**
 * Build a flow's verification failure. Where `send` hides whether the
 * address has an account, every reason answers the generic message: the
 * marker record already gives a known and an unknown address the same record
 * states, and the generic message also makes one that holds a record answer
 * as one that holds none, so expiry and the attempt limit can't show whether
 * a code was requested for it. The reason stays on the span for operators.
 */
export const makeReject =
  <P, E>(hidesAccount: (purpose: P) => boolean, makeError: (message: string) => E) =>
  (purpose: P, reason: VerifyFailure): Effect.Effect<never, E> =>
    Effect.annotateCurrentSpan("auth.otp.failure", reason).pipe(
      Effect.andThen(
        Effect.fail(makeError(hidesAccount(purpose) ? invalidOtpMessage : failureMessages[reason])),
      ),
    );

/**
 * Verify `code` against the stored record for (address, purpose): expiry,
 * the per-code attempt limit, a constant-time hash comparison, and one-time
 * use on success through the store's atomic `consume`. Every attempt is counted against the code before the
 * comparison, and one past `maxAttempts` is refused uncompared; a
 * wrong code is also counted against the pair's failure budget, and a
 * correct one clears the budget.
 */
export const verifyCode = <P, E>(
  store: CodeStore<P>,
  options: {
    readonly address: string;
    readonly code: string;
    readonly purpose: P;
    readonly maxAttempts: number;
    readonly reject: (purpose: P, reason: VerifyFailure) => Effect.Effect<never, E>;
    /**
     * The attempt id `send` answered, when the code is bound to its requester
     * (`bound`); a bound code compared without it, or with another, is a
     * wrong code.
     */
    readonly attemptId?: string;
    /** Whether the stored digest covers the attempt id (see {@link codeSecret}). Default `false`. */
    readonly bound?: boolean;
    /** Whether `code` is what the stored digest was computed from. */
    readonly matches: (code: string, digest: string) => Effect.Effect<boolean>;
  },
): Effect.Effect<void, E | Errors.AuthError> =>
  Effect.gen(function* () {
    const { address, purpose, maxAttempts, reject, matches } = options;
    const code = normalizeCode(options.code);
    if (!address || !code) {
      return yield* reject(purpose, "missing");
    }

    const found = yield* store.get(address, purpose);
    if (Option.isNone(found)) {
      return yield* reject(purpose, "missing");
    }
    const record = found.value;

    if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
      yield* store.delete(address, purpose);
      return yield* reject(purpose, "expired");
    }

    // Count the attempt before comparing: each concurrent guess gets
    // its own count from the store, so at most `maxAttempts` guesses are
    // ever compared, however many arrive at once. `None` is a code another
    // request consumed or exhausted since the read.
    const counted = yield* store.incrementAttempts(address, purpose);
    if (Option.isNone(counted)) {
      return yield* reject(purpose, "missing");
    }
    const attempts = counted.value;
    if (attempts > maxAttempts) {
      yield* store.delete(address, purpose);
      return yield* reject(purpose, "attempts");
    }

    const secret = codeSecret(
      code,
      options.bound === true ? Option.some(options.attemptId ?? "") : Option.none(),
    );
    if (!(yield* matches(secret, record.otpHash))) {
      if (attempts >= maxAttempts) {
        yield* store.delete(address, purpose);
        return yield* reject(purpose, "attempts");
      }
      return yield* reject(purpose, "mismatch");
    }

    // Spend the code atomically: of concurrent requests that all matched,
    // only the one that takes the record passes. A record that is not the
    // one compared (a resend replaced it meanwhile) is refused too.
    const spent = yield* store.consume(address, purpose);
    if (Option.isNone(spent) || !constantTimeHashEqual(spent.value.otpHash, record.otpHash)) {
      return yield* reject(purpose, "missing");
    }
    return yield* Effect.void;
  });

/**
 * Generate a code with crypto-secure randomness: one unbiased `intBetween`
 * draw per character from `alphabet` (default `"digits"`), so no modulo bias.
 */
export const generateOtp = (
  crypto: typeof SecureRandom.SecureRandom.Service,
  length: number,
  alphabet: CodeAlphabet = "digits",
): Effect.Effect<string> => {
  const symbols = ALPHABETS[alphabet];
  return Effect.replicateEffect(
    Effect.map(crypto.intBetween(0, symbols.length, { halfOpen: true }), (index) =>
      symbols.charAt(index),
    ),
    Math.max(0, Math.ceil(length)),
    { concurrency: 1 },
  ).pipe(Effect.map((chars) => chars.join("")));
};

/** A fresh code, its record, and the attempt id it is bound to when `bound`. */
export interface IssuedCode {
  readonly code: string;
  readonly record: CodeRecord;
  readonly attemptId: Option.Option<string>;
}

/**
 * Draw a fresh code and the fields of its record. An address with no account
 * (`deliver: false`) gets a marker record instead, whose hash is of a random
 * 32-byte secret rather than of a code: no guess can match it, and the secret
 * is never sent. Both values, and an attempt id, are drawn on every send, and
 * the record has the same attempts and expiry either way, so both branches do
 * the same random and store work and verification sees the same record
 * states. A `bound` code's digest covers the attempt id (see
 * {@link codeSecret}), which is answered for a marker record too.
 */
export const issueCode = (
  crypto: typeof SecureRandom.SecureRandom.Service,
  hash: (code: string) => Effect.Effect<string>,
  config: ResolvedCodeConfig,
  options: {
    readonly deliver: boolean;
    readonly alphabet: CodeAlphabet;
    readonly bound: boolean;
  },
): Effect.Effect<IssuedCode> =>
  Effect.gen(function* () {
    const code = yield* generateOtp(crypto, config.otpLength, options.alphabet);
    const markerSecret = yield* randomBase64UrlToken(crypto);
    const drawnId = yield* randomBase64UrlToken(crypto);
    const attemptId = options.bound ? Option.some(drawnId) : Option.none<string>();
    const now = yield* DateTime.now;

    return {
      code,
      attemptId,
      record: {
        otpHash: yield* hash(options.deliver ? codeSecret(code, attemptId) : markerSecret),
        attempts: 0,
        createdAt: now,
        expiresAt: DateTime.add(now, { milliseconds: config.expiresIn }),
      },
    };
  });
