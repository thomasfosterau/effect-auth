/**
 * Email verification types for effect-auth
 */

import * as DateTime from "effect/DateTime";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest, SecureRandom } from "effect/crypto";
import {
  AuthError,
  EmailVerificationError,
  type RateLimitError,
  ResendTooSoonError,
} from "../Errors.ts";
import * as DeliveryScheduler from "../DeliveryScheduler.ts";
import { Hooks, type HookError } from "../Hooks.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import type { RateLimitStore } from "../RateLimit.ts";
import { buildRecipientSendGate } from "../RecipientSendLimit.ts";
import type { RecipientSendLimit } from "../Types.ts";
import { normalizeEmail } from "../Normalize.ts";

/**
 * Email verification token
 */
export interface EmailVerification {
  readonly token: string;
  readonly userId: string;
  readonly email: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Email verification result
 */
export interface EmailVerificationResult {
  readonly userId: string;
  readonly email: string;
  readonly verified: boolean;
}

/**
 * Email verification service configuration
 */
export interface EmailVerificationConfig {
  /**
   * How long a link stays valid (a number is milliseconds). Default `"1 hour"`; set
   * `24 * 60 * 60 * 1000` to keep the old 24-hour default.
   */
  readonly expiresIn?: Duration.Input;
  /**
   * Minimum interval (ms) between a user's verification email and a resend
   * (`resendVerification`), measured from the newest token for the user.
   * Inside it, `resendVerification` fails with {@link ResendTooSoonError} and
   * sends nothing, leaving the outstanding token usable. Default `60_000`
   * (60 s, as for the email and phone OTPs and the magic link); `0`
   * turns it off. `createVerification` (the first send, at sign-up) is never
   * held back.
   *
   * The HTTP tier and `AuthLifecycleService` answer a resend inside the window
   * as they answer any other, so the refusal never tells a caller whether the
   * address belongs to an unverified account.
   */
  readonly resendCooldown?: Duration.Input;
  /**
   * The per-recipient send cap: at most `max` resends
   * (`resendVerification`) to one email within `window`, counted through
   * the `RateLimitStore`. Default 5 an hour; `false` turns it off. A resend
   * past it fails with `RateLimitError` and sends nothing. `createVerification`
   * (the first send, at sign-up) is not counted.
   *
   * The HTTP tier and `AuthLifecycleService` answer a capped resend as they
   * answer any other (`isRecipientSendCapped`), so the refusal never tells an
   * unverified account from an unknown address.
   */
  readonly recipientSendLimit?: RecipientSendLimit | false;
  readonly sendEmail: (to: string, token: string) => Effect.Effect<void, EmailVerificationError>;
}

/**
 * Email verification service implementation
 *
 * Provides token-based email verification with secure random tokens,
 * configurable expiration, and rate limiting support.
 *
 * @module email-verification
 */
import { locateByToken, tokenDigests, tokenHasher } from "../TokenHash.ts";
import { randomBase64UrlToken } from "../RandomToken.ts";
import { lifetime } from "../Lifetime.ts";

/**
 * Storage interface for email verifications
 */
export class EmailVerificationStore extends Context.Service<
  EmailVerificationStore,
  {
    readonly create: (
      verification: EmailVerification,
    ) => Effect.Effect<EmailVerification, AuthError>;
    readonly get: (token: string) => Effect.Effect<Option.Option<EmailVerification>, AuthError>;
    /**
     * Atomically take the record for `token`: delete it and return it, or
     * return `None` when there is none. Of two concurrent callers
     * passing the same token, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (token: string) => Effect.Effect<Option.Option<EmailVerification>, AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, AuthError>;
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, AuthError>;
    /**
     * The user's most recently created verification (greatest `createdAt`),
     * expired or not, or `None` when the user has none. The resend cooldown
     * reads it.
     */
    readonly getLatestByUserId: (
      userId: string,
    ) => Effect.Effect<Option.Option<EmailVerification>, AuthError>;
  }
>()("@effect-auth/EmailVerificationStore") {}

/** Options for {@link EmailVerificationService} `createVerification` and `resendVerification`. */
export interface CreateVerificationOptions {
  /**
   * Hand the send to the host's `DeliveryScheduler` instead of awaiting it, so
   * a failed send does not fail the call. Sign-up sets it: under
   * `antiEnumeration` an address another user holds is answered without this
   * send, so an inline one would make a fresh sign-up slower than a duplicate.
   * `POST /email-verifications` sets it too: only an unverified account gets a
   * message there, so an inline send would answer it later, or with a `500`.
   */
  readonly offResponsePath?: boolean;
}

/**
 * Email verification service
 */
export class EmailVerificationService extends Context.Service<
  EmailVerificationService,
  {
    readonly createVerification: (
      userId: string,
      email: string,
      options?: CreateVerificationOptions,
    ) => Effect.Effect<
      { token: string; expiresAt: DateTime.Utc },
      AuthError | EmailVerificationError | HookError
    >;

    readonly verifyToken: (
      token: string,
    ) => Effect.Effect<EmailVerificationResult, EmailVerificationError | AuthError | HookError>;

    /**
     * Validate a token (run `beforeVerifyEmail` hook, check expiry) without
     * burning it. Returns the raw `EmailVerification` record so callers can
     * perform additional checks (e.g. email-change guard) before committing the
     * durable state change. Call `burnToken` afterward to complete the flow.
     */
    readonly peekToken: (
      rawToken: string,
    ) => Effect.Effect<EmailVerification, EmailVerificationError | AuthError | HookError>;

    /**
     * Spend the token with the store's atomic `consume` and fire the
     * `afterVerifyEmail` hook. Intended to be called AFTER the durable state
     * change (e.g. `markEmailVerified`) has succeeded, so a store failure
     * before that point leaves the token valid and the user can retry. Fails
     * with {@link EmailVerificationError} when the token is already spent, so
     * of concurrent verifications of one token only one completes.
     *
     * The `token` parameter is the stored hash, as returned in
     * `EmailVerification.token` by `peekToken`.
     */
    readonly burnToken: (
      token: string,
      result: EmailVerificationResult,
    ) => Effect.Effect<EmailVerificationResult, EmailVerificationError | AuthError | HookError>;

    /**
     * Invalidate any outstanding verification tokens for the user and send a
     * fresh one. Fails with {@link ResendTooSoonError}, sending nothing and
     * invalidating nothing, when the user's newest token was created within
     * `resendCooldown` (default 60 s), and with `RateLimitError`,
     * likewise sending and invalidating nothing, past the `recipientSendLimit`
     * cap (default 5 resends per email an hour).
     */
    readonly resendVerification: (
      userId: string,
      email: string,
      options?: CreateVerificationOptions,
    ) => Effect.Effect<
      { token: string; expiresAt: DateTime.Utc },
      AuthError | RateLimitError | ResendTooSoonError | EmailVerificationError | HookError
    >;
  }
>()("@effect-auth/EmailVerificationService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: EmailVerificationConfig) =>
    Layer.effect(EmailVerificationService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Generate a cryptographically secure verification token
 */
export const generateVerificationToken = (
  crypto: typeof SecureRandom.SecureRandom.Service,
): Effect.Effect<string> => randomBase64UrlToken(crypto);

/**
 * Create an email verification service
 */
export const make = (
  config: EmailVerificationConfig,
): Effect.Effect<
  typeof EmailVerificationService.Service,
  never,
  EmailVerificationStore | Hooks | RateLimitStore | SecureRandom.SecureRandom | Digest.Digest
> =>
  Effect.gen(function* () {
    const expiresIn = yield* lifetime(
      "EmailVerificationConfig.expiresIn",
      "1 hour",
      config.expiresIn,
    );
    const resendCooldown = yield* lifetime(
      "EmailVerificationConfig.resendCooldown",
      "1 minute",
      config.resendCooldown,
      {
        allowZero: true,
      },
    ); // 0 turns it off
    const store = yield* EmailVerificationStore;
    const hashToken = yield* tokenHasher;
    const digests = yield* tokenDigests;
    const hooks = yield* Hooks;
    const crypto = yield* SecureRandom.SecureRandom;
    const detached = yield* DeliveryScheduler.makeDetachedSend;
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);

    const createVerification = Effect.fn("EmailVerificationService.createVerification")(function* (
      rawUserId: string,
      rawEmail: string,
      options?: CreateVerificationOptions,
    ) {
      const { userId, email } = yield* hooks.beforeCreateVerification({
        userId: rawUserId,
        email: rawEmail,
      });

      const rawToken = yield* generateVerificationToken(crypto);

      const verification: EmailVerification = {
        // Store the hash — the raw token is delivered to the user via sendEmail.
        token: yield* hashToken(rawToken),
        userId,
        email,
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: expiresIn }),
      };

      yield* store.create(verification);

      // Send verification email with the raw token.
      if (options?.offResponsePath === true) {
        yield* detached("email-verification", config.sendEmail(email, rawToken));
      } else {
        yield* Effect.mapError(
          config.sendEmail(email, rawToken),
          (error) =>
            new EmailVerificationError({
              message: `Failed to send verification email to ${email}`,
              cause: error,
            }),
        );
      }

      yield* hooks.afterCreateVerification({ userId, email });

      return {
        token: rawToken,
        expiresAt: verification.expiresAt,
      };
    });

    return {
      createVerification,

      verifyToken: Effect.fn("EmailVerificationService.verifyToken")(function* (rawToken: string) {
        // Hook receives the raw token from the URL; hash after any hook transform.
        const { token } = yield* hooks.beforeVerifyEmail({ token: rawToken });

        const [tokenHash, foundVerification] = yield* locateByToken(digests, store.get)(token);

        if (Option.isNone(foundVerification)) {
          return yield* new EmailVerificationError({
            message: "Invalid or expired verification token",
          });
        }
        const verification = foundVerification.value;

        // Check expiration
        if (DateTime.isGreaterThan(yield* DateTime.now, verification.expiresAt)) {
          yield* store.delete(tokenHash);
          return yield* new EmailVerificationError({
            message: "Verification token has expired",
          });
        }

        // Spend the token atomically: of concurrent verifications of
        // one token, only one succeeds.
        if (Option.isNone(yield* store.consume(tokenHash))) {
          return yield* new EmailVerificationError({
            message: "Invalid or expired verification token",
          });
        }

        const result = {
          userId: verification.userId,
          email: verification.email,
          verified: true,
        } satisfies EmailVerificationResult;

        return yield* hooks.afterVerifyEmail(result);
      }),

      peekToken: Effect.fn("EmailVerificationService.peekToken")(function* (rawToken: string) {
        const { token } = yield* hooks.beforeVerifyEmail({ token: rawToken });
        const [tokenHash, foundVerification] = yield* locateByToken(digests, store.get)(token);
        if (Option.isNone(foundVerification)) {
          return yield* new EmailVerificationError({
            message: "Invalid or expired verification token",
          });
        }
        const verification = foundVerification.value;
        if (DateTime.isGreaterThan(yield* DateTime.now, verification.expiresAt)) {
          yield* store.delete(tokenHash);
          return yield* new EmailVerificationError({
            message: "Verification token has expired",
          });
        }

        return verification;
      }),

      burnToken: Effect.fn("EmailVerificationService.burnToken")(function* (
        token: string,
        result: EmailVerificationResult,
      ) {
        if (Option.isNone(yield* store.consume(token))) {
          return yield* new EmailVerificationError({
            message: "Invalid or expired verification token",
          });
        }
        return yield* hooks.afterVerifyEmail(result);
      }),

      resendVerification: Effect.fn("EmailVerificationService.resendVerification")(function* (
        userId: string,
        email: string,
        options?: CreateVerificationOptions,
      ) {
        // Resend cooldown: inside the window the outstanding token
        // stays usable and nothing is sent.
        const foundLatest =
          resendCooldown > 0 ? yield* store.getLatestByUserId(userId) : Option.none();
        if (Option.isSome(foundLatest)) {
          const latest = foundLatest.value;
          const elapsed =
            (yield* Clock.currentTimeMillis) - DateTime.toEpochMillis(latest.createdAt);
          if (elapsed < resendCooldown) {
            return yield* new ResendTooSoonError({
              message: "Please wait before requesting another verification email",
              retryAfter: Duration.millis(resendCooldown - elapsed),
            });
          }
        }
        // The per-recipient cap: past it the outstanding token stays
        // usable and nothing is sent.
        yield* recipientSendGate("email-verification", normalizeEmail(email));
        // Invalidate outstanding tokens so only the latest one is usable.
        yield* store.deleteByUserId(userId);
        return yield* createVerification(userId, email, options);
      }),
    };
  });
