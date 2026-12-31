/**
 * The rules a new password meets wherever one is chosen (sign-up, change, set,
 * reset). Internal: `EmailPasswordService` and `PasswordResetService` share it.
 */
import * as Effect from "effect/Effect";
import * as Predicate from "effect/Predicate";
import * as Errors from "../Errors.ts";
import { normalizePassword } from "./Password.ts";

/**
 * The shortest password allowed, in Unicode code points: one number for every
 * account, or one for an account with a second factor and one without. The
 * default is `{ withSecondFactor: 8, withoutSecondFactor: 15 }`, the OWASP
 * Authentication cheat sheet's (after NIST SP 800-63B) minimums.
 */
export type MinPasswordLength =
  | number
  | {
      readonly withSecondFactor: number;
      readonly withoutSecondFactor: number;
    };

/** The policy options `EmailPasswordConfig` and `PasswordResetConfig` share. */
export interface PasswordPolicyOptions {
  /**
   * The shortest new password, in code points of its NFC form. Default 15,
   * or 8 for an account with a second factor (whether the
   * `SecondFactorGate` requires one for the user, judged when the password is
   * set; a sign-up has none). Passwords already set keep verifying.
   */
  readonly minPasswordLength?: MinPasswordLength;
  /** The longest new password, in code points of its NFC form. Default 128. */
  readonly maxPasswordLength?: number;
  /**
   * Refuse a new password that starts or ends with whitespace, rather than
   * trim it silently. Default `true`. Passwords already set keep verifying.
   */
  readonly rejectSurroundingWhitespace?: boolean;
}

/** {@link PasswordPolicyOptions} with every default filled in. */
export interface PasswordPolicy {
  readonly minWithSecondFactor: number;
  readonly minWithoutSecondFactor: number;
  readonly max: number;
  readonly rejectSurroundingWhitespace: boolean;
}

/** The default minimum with a second factor. */
const MIN_WITH_SECOND_FACTOR = 8;
/** The default minimum without one. */
const MIN_WITHOUT_SECOND_FACTOR = 15;

export const resolvePasswordPolicy = (options: PasswordPolicyOptions): PasswordPolicy => {
  const min = options.minPasswordLength;
  return {
    minWithSecondFactor: Predicate.isNumber(min)
      ? min
      : (min?.withSecondFactor ?? MIN_WITH_SECOND_FACTOR),
    minWithoutSecondFactor: Predicate.isNumber(min)
      ? min
      : (min?.withoutSecondFactor ?? MIN_WITHOUT_SECOND_FACTOR),
    max: options.maxPasswordLength ?? 128,
    rejectSurroundingWhitespace: options.rejectSurroundingWhitespace ?? true,
  };
};

/** A password's length in Unicode code points of its NFC form, the unit the policy counts in. */
const passwordLength = (password: string): number => Array.from(normalizePassword(password)).length;

const SURROUNDING_WHITESPACE = /^\s|\s$/u;

/**
 * Check a new password against `policy`. `hasSecondFactor` is asked only when
 * the answer matters: the length is at least one minimum and under the other.
 */
export const checkNewPassword = <E>(
  policy: PasswordPolicy,
  password: string,
  hasSecondFactor: Effect.Effect<boolean, E>,
): Effect.Effect<void, Errors.PasswordPolicyError | E> =>
  Effect.gen(function* () {
    if (policy.rejectSurroundingWhitespace && SURROUNDING_WHITESPACE.test(password)) {
      return yield* new Errors.PasswordPolicyError({
        code: Errors.ErrorCode.PASSWORD_SURROUNDING_WHITESPACE,
        message: "Password must not start or end with a space",
        params: {},
      });
    }
    const length = passwordLength(password);
    if (length > policy.max) {
      return yield* new Errors.PasswordPolicyError({
        code: Errors.ErrorCode.PASSWORD_TOO_LONG,
        message: `Password must be at most ${policy.max} characters`,
        params: { maxLength: policy.max },
      });
    }
    const lower = Math.min(policy.minWithSecondFactor, policy.minWithoutSecondFactor);
    const upper = Math.max(policy.minWithSecondFactor, policy.minWithoutSecondFactor);
    const minLength =
      length >= upper
        ? upper
        : length < lower
          ? policy.minWithoutSecondFactor
          : (yield* hasSecondFactor)
            ? policy.minWithSecondFactor
            : policy.minWithoutSecondFactor;
    if (length < minLength) {
      return yield* new Errors.PasswordPolicyError({
        code: Errors.ErrorCode.PASSWORD_TOO_SHORT,
        message: `Password must be at least ${minLength} characters`,
        params: { minLength },
      });
    }
    return yield* Effect.void;
  });
