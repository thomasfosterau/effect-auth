/**
 * Phone sign-in and verification by SMS one-time code: the `EmailOtp` flows
 * over a `phone` identifier ({@link getPhoneNumber}). Numbers are E.164: the
 * default `normalizePhoneNumber` refuses any other spelling.
 */
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Order from "effect/Order";
import * as Option from "effect/Option";
import * as Arr from "effect/Array";
import { Digest, Mac, SecureRandom } from "effect/crypto";
import * as Errors from "./Errors.ts";
import {
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "./email/EmailPassword.ts";
import * as Identifier from "./Identifier.ts";
import {
  createUserWithIdentifier,
  type CreateUserResult,
  type NewUserIdentifier,
  UserStore,
} from "./UserStore.ts";
import * as OtpCode from "./OtpCode.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as RootSecret from "./RootSecret.ts";
import type { RateLimitStore } from "./RateLimit.ts";
import { buildRecipientSendGate } from "./RecipientSendLimit.ts";
import type * as Types from "./Types.ts";
import * as DeliveryScheduler from "./DeliveryScheduler.ts";
import { deliverCode } from "./CodeDelivery.ts";
import {
  Hooks,
  reportAuthenticationFailure,
  type HookError,
  type SendCodeOptions,
} from "./Hooks.ts";
import { SessionService } from "./SessionService.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { normalizePhoneNumber } from "./Normalize.ts";

const invalidPhoneNumber = () =>
  new Errors.InvalidInputError({
    message: "Enter the phone number in international format, such as +15550100",
    field: "phoneNumber",
  });

/** Error raised by phone OTP verification failures. */
export class PhoneOtpError extends Schema.TaggedError<
  PhoneOtpError,
  { readonly brand: unique symbol }
>()("PhoneOtpError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/** The purposes a phone OTP can be issued for. */
export type PhoneOtpPurpose = "sign-in" | "phone-verification";

/** Stored phone OTP record. Only the peppered hash of the code (HMAC-SHA256 under the root secret) is persisted. */
export interface PhoneOtpRecord {
  readonly phoneNumber: string;
  readonly otpHash: string;
  readonly purpose: PhoneOtpPurpose;
  readonly attempts: number;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Persistence for phone OTPs, keyed by the (normalized phoneNumber, purpose)
 * pair; `upsert` replaces any existing record for the pair. Each pair also
 * has a failure budget (`getFailures`, `recordFailure`, `clearFailures`) that
 * outlives its OTP records, so a resend never resets the wrong codes counted
 * against the number.
 */
export class PhoneOtpStore extends Context.Service<
  PhoneOtpStore,
  {
    readonly upsert: (record: PhoneOtpRecord) => Effect.Effect<PhoneOtpRecord, Errors.AuthError>;
    readonly get: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
    ) => Effect.Effect<Option.Option<PhoneOtpRecord>, Errors.AuthError>;
    readonly delete: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
    ) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Spend the pair's code: delete it and return it, as one atomic step, or
     * `None` when there is none. Of concurrent calls with one pair, at
     * most one receives it (`DELETE … RETURNING` on SQL).
     */
    readonly consume: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
    ) => Effect.Effect<Option.Option<PhoneOtpRecord>, Errors.AuthError>;
    /**
     * Count one attempt against the pair's code, atomically, and return the
     * new count, or `None` when the pair has no code. The service
     * counts before it compares, so of concurrent guesses each gets its own
     * count and at most `maxAttempts` are ever compared: two calls must never
     * return the same number. On SQL this is one `UPDATE … RETURNING`.
     */
    readonly incrementAttempts: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
    ) => Effect.Effect<Option.Option<number>, Errors.AuthError>;
    /**
     * The pair's failure budget, or `None` when it has none. It is
     * kept apart from the OTP record: `upsert` and `delete` leave it as it
     * was.
     */
    readonly getFailures: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
    ) => Effect.Effect<Option.Option<Types.OtpFailures>, Errors.AuthError>;
    /**
     * Count one wrong code against the pair, at `at` (epoch ms), and return
     * the budget after it: `count` from 1, `lastFailureAt` set to `at`. One
     * atomic step where the backend allows, so concurrent wrong codes are all
     * counted.
     */
    readonly recordFailure: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
      at: DateTime.Utc,
    ) => Effect.Effect<Types.OtpFailures, Errors.AuthError>;
    /** Forget the pair's failure budget (after a successful verification); a no-op when it has none. */
    readonly clearFailures: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
    ) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/PhoneOtpStore") {}

/**
 * Fields for a user created during phone OTP sign-in. The phone number itself
 * is recorded as a verified `phone` `Identifier` by the service, and
 * `identifier` carries it to the store as well.
 */
export interface PhoneOtpCreateUserInput {
  readonly name?: string;
  /**
   * The login handle the user is created with: a store that keeps it on the
   * user row writes it there on insert, and any other store ignores it (see
   * {@link NewUserIdentifier}).
   */
  readonly identifier?: NewUserIdentifier;
}

/** User creation seam for phone-OTP sign-up. */
export class PhoneOtpUserStore extends Context.Service<
  PhoneOtpUserStore,
  {
    /**
     * Create a user. `created` in the result is `true` only when this call
     * inserted the user; a user that already existed (as a find-or-create on
     * the address returns) reports `false`, and sign-up then fails without
     * writing to it. The store must leave that row as it was: never an upsert
     * that updates it (see {@link CreateUserResult}).
     */
    readonly createUser: (
      input: PhoneOtpCreateUserInput,
    ) => Effect.Effect<CreateUserResult, Errors.AuthError>;
  }
>()("@effect-auth/PhoneOtpUserStore") {}

/**
 * Configuration for {@link PhoneOtpService}.
 */
export interface PhoneOtpConfig {
  /** Characters in a code. Default 8. */
  readonly otpLength?: number;
  /**
   * What codes are drawn from. Default `"digits"`, which a phone's one-time
   * code autofill reads; `"base32"` gives 40 bits in 8 characters.
   * Verification ignores case, spaces and hyphens.
   */
  readonly alphabet?: OtpCode.CodeAlphabet;
  /**
   * Bind each `sign-in` code to the request that asked for it. Off by
   * default. When on, `send` answers an `attemptId` (the HTTP tier keeps it
   * in an `HttpOnly` cookie) and the code redeems only beside it (`signIn`'s
   * `attemptId`), so a number and an intercepted code alone sign no one in.
   * A code checked without its attempt id counts as a wrong code.
   */
  readonly requesterBinding?: boolean;
  readonly expiresIn?: Duration.Input; // Default: 5 minutes
  /**
   * Wrong codes one OTP accepts before it is deleted. Default 3. A resend
   * issues a new OTP with its own attempts; what bounds the guesses at a
   * number across resends is the `Hooks` base's per-number token bucket
   * (five, then one a minute) and {@link PhoneOtpConfig.recipientSendLimit}.
   */
  readonly maxAttempts?: number;
  /**
   * @deprecated Ignored. Sends are no longer delayed after wrong codes:
   * someone who knew a number could push its owner's codes out for most of a
   * day. Wrong codes now draw from the per-address token bucket of the
   * `Hooks` base (`AuthenticationThrottleConfig.oneTimeCode`), which costs the
   * guesser time and leaves sends alone.
   */
  readonly backoff?: Types.OtpBackoffConfig;
  /**
   * Refuse to create a user at `sign-in`. Off by default. When set, `sign-in`
   * hides whether a number has an account: see {@link PhoneOtpService} `send`
   * and `signIn`.
   */
  readonly disableSignUp?: boolean;
  /**
   * Minimum interval (ms) between successive send requests for the same phone
   * number + purpose pair. When an outstanding OTP created within this window
   * already exists, `send` fails with {@link Errors.ResendTooSoonError}.
   * Default 60 000 (60 s), which also limits carrier cost and DoS exposure;
   * `0` turns it off. Complements the global RateLimit and
   * {@link PhoneOtpConfig.recipientSendLimit}. It applies to every
   * number alike, whether or not it has an account, so the error reveals
   * nothing about which numbers are registered. With sign-up disabled, a
   * `sign-in` request for a number with no account stores an undelivered
   * marker record, so if that number gains an account within the window,
   * its first `sign-in` send is delayed by up to the cooldown.
   */
  readonly resendCooldown?: Duration.Input;
  /**
   * The per-recipient send cap: at most `max` sends to one number for
   * one purpose within `window`, counted through the `RateLimitStore`,
   * which bounds SMS toll fraud against one number from many clients.
   * Default 5 an hour; `false` turns it off. A send past it fails with
   * {@link Errors.RateLimitError}. It counts every send the resend cooldown
   * lets through, for a number with and without an account
   * alike, so the refusal reveals nothing about which numbers are registered.
   * `phone-verification` sends count too, though a signed-in user asks for
   * them: `send` does not tell the two apart.
   */
  readonly recipientSendLimit?: Types.RecipientSendLimit | false;
  readonly sendOtp: (
    phoneNumber: string,
    otp: string,
    purpose: PhoneOtpPurpose,
  ) => Effect.Effect<void, Errors.AuthError | PhoneOtpError>;
  /**
   * Normalize a raw phone number before storage and lookup. Default:
   * `Normalize.normalizePhoneNumber`, which trims whitespace and refuses
   * anything not in E.164 form with `InvalidInputError`. Pass a normaliser
   * that canonicalises other spellings to E.164 to accept them.
   */
  readonly normalizePhoneNumber?: (raw: string) => Effect.Effect<string, Errors.AuthError>;
}

/** Options for {@link PhoneOtpService.signIn}. */
export interface PhoneOtpSignInOptions {
  readonly sessionAttributes?: Types.Attributes;
  /** The attempt id `send` answered, for a code bound to its requester. */
  readonly attemptId?: string;
}

/**
 * What a successful `send` answers: the attempt id the code is bound to,
 * under {@link PhoneOtpConfig.requesterBinding} for `sign-in`, else `None`.
 * It is answered alike whether or not the number has an account.
 */
export interface PhoneOtpSent {
  readonly attemptId: Option.Option<string>;
}

/** The user and session issued by a phone OTP sign-in. */
export type PhoneOtpAuthResult = { readonly user: Types.User } & SessionOrChallenge;

/**
 * Sign-in and phone-number verification by SMS one-time code. Codes are stored hashed, with an attempt limit.
 *
 * Requires `PhoneOtpStore`, `PhoneOtpUserStore`, `UserStore`, `IdentifierStore`, `SessionService`, `Hooks` and `RateLimitStore` (the per-recipient send cap).
 */
export class PhoneOtpService extends Context.Service<
  PhoneOtpService,
  {
    /**
     * Generate an OTP for the given phone number + purpose (replacing any
     * outstanding one) and send it. Only a peppered hash of the code is stored.
     * Anti-enumeration: for `sign-in` with sign-up disabled and no user, this
     * succeeds without sending. It stores an undelivered marker record in
     * place of the code: the record holds the hash of a random 32-byte secret
     * that is never sent, so no code redeems it, and it expires and counts
     * attempts exactly as a code's record does. `signIn` then sees the same
     * record states for a number with and without an account.
     *
     * When an outstanding OTP for the phone + purpose was created within the
     * `resendCooldown` window, fails with {@link Errors.ResendTooSoonError} containing
     * the remaining wait time.
     * The marker record makes the cooldown apply to a number with no account
     * as well, so a repeat within the window fails the same way for a known
     * and an unknown number.
     *
     * Past the `recipientSendLimit` cap (default 5 sends per number and
     * purpose an hour), fails with {@link Errors.RateLimitError}, for a
     * known and an unknown number alike.
     *
     * The `beforeSendCode` hook runs first, before the number is looked up,
     * with `options.captchaToken` (`CaptchaPlugin` guards it).
     */
    readonly send: (
      phoneNumber: string,
      purpose: PhoneOtpPurpose,
      options?: SendCodeOptions,
    ) => Effect.Effect<
      PhoneOtpSent,
      | PhoneOtpError
      | Errors.AuthError
      | Errors.InvalidInputError
      | Errors.ResendTooSoonError
      | HookError
    >;

    /**
     * Verify a `sign-in` OTP (single use) and sign the user in, creating a new
     * user with a verified `phone` identifier when none exists (unless `disableSignUp`).
     *
     * A code that fails verification fails with {@link PhoneOtpError}. With
     * sign-up disabled, each such failure answers `"Invalid or expired OTP"`,
     * whether the code was wrong, had expired or reached `maxAttempts`, so the
     * answer is the same for a number with and without an outstanding code.
     * With sign-up enabled, an expired code answers `"OTP has expired"` and
     * the attempt limit answers `"Too many attempts"`. Every attempt first
     * draws from the number's token bucket in the `Hooks` base
     * (`beforeAuthenticate`).
     */
    readonly signIn: (
      phoneNumber: string,
      otp: string,
      options?: PhoneOtpSignInOptions,
    ) => Effect.Effect<
      PhoneOtpAuthResult,
      PhoneOtpError | Errors.AuthError | Errors.InvalidInputError | HookError
    >;

    /**
     * Verify a `phone-verification` OTP (single use) for an existing user and
     * mark their phone number verified.
     */
    readonly verifyPhoneNumber: (
      userId: string,
      phoneNumber: string,
      otp: string,
    ) => Effect.Effect<
      Types.User,
      | PhoneOtpError
      | Errors.AuthError
      | Errors.InvalidInputError
      | Errors.UserNotFoundError
      | HookError
    >;
  }
>()("@effect-auth/PhoneOtpService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: PhoneOtpConfig) =>
    Layer.effect(PhoneOtpService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Resolve a user's phone number from their `phone` identifier, or `None`.
 * Prefers a verified phone identifier; falls back to the earliest unverified
 * one.
 */
export const getPhoneNumber = (
  identifierStore: typeof Identifier.IdentifierStore.Service,
  userId: string,
): Effect.Effect<Option.Option<string>, Errors.AuthError> =>
  Effect.map(identifierStore.listByUser(userId), (all) => {
    const phones = Arr.sort(
      all.filter((id) => id.type === "phone"),
      Order.mapInput(Order.Number, (id: (typeof all)[number]) =>
        DateTime.toEpochMillis(id.createdAt),
      ),
    );
    return Option.map(
      Option.orElse(
        Arr.findFirst(phones, (id) => id.verified),
        () => Arr.head(phones),
      ),
      (id) => id.value,
    );
  });

export const make = (
  config: PhoneOtpConfig,
): Effect.Effect<
  typeof PhoneOtpService.Service,
  never,
  | PhoneOtpStore
  | PhoneOtpUserStore
  | Identifier.IdentifierStore
  | UserStore
  | Hooks
  | SessionService
  | RateLimitStore
  | SecureRandom.SecureRandom
  | Digest.Digest
  | Mac.Mac
  | RootSecret.RootSecret
> =>
  Effect.gen(function* () {
    const codes = OtpCode.resolveCodeConfig(config);
    const { disableSignUp } = codes;

    const store = yield* PhoneOtpStore;
    const userStore = yield* PhoneOtpUserStore;
    const identifiers = yield* Identifier.IdentifierStore;
    const users = yield* UserStore;
    const sessionManager = yield* SessionService;
    const checkSecondFactor = yield* resolveSecondFactorCheck;
    const hooks = yield* Hooks;
    const reportFailure = reportAuthenticationFailure(hooks);
    const crypto = yield* SecureRandom.SecureRandom;
    const hashCode = yield* RootSecret.pepperHasher;
    const codeMatches = yield* RootSecret.pepperMatcher;
    const detached = yield* DeliveryScheduler.makeDetachedSend;
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);

    const normalize = (
      raw: string,
    ): Effect.Effect<string, Errors.AuthError | Errors.InvalidInputError> =>
      config.normalizePhoneNumber !== undefined
        ? config.normalizePhoneNumber(raw)
        : Option.match(normalizePhoneNumber(raw), {
            onSome: Effect.succeed,
            onNone: () => Effect.fail(invalidPhoneNumber()),
          });

    /**
     * Whether `send` hides, for this purpose, whether the number has an
     * account. It then answers alike for both, and verification must too.
     */
    const hidesAccount = (purpose: PhoneOtpPurpose): boolean =>
      purpose === "sign-in" && disableSignUp;

    const rejectOtp = OtpCode.makeReject(hidesAccount, (message) => new PhoneOtpError({ message }));

    /** Whether a code for `purpose` is bound to its requester. */
    const bound = (purpose: PhoneOtpPurpose): boolean =>
      codes.requesterBinding && purpose === "sign-in";

    const verifyOtp = (
      phoneNumber: string,
      otp: string,
      purpose: PhoneOtpPurpose,
      attemptId?: string,
    ): Effect.Effect<void, PhoneOtpError | Errors.AuthError> =>
      OtpCode.verifyCode(store, {
        address: phoneNumber,
        code: otp,
        purpose,
        bound: bound(purpose),
        ...(attemptId !== undefined && { attemptId }),
        maxAttempts: codes.maxAttempts,
        reject: rejectOtp,
        matches: codeMatches,
      });

    return {
      send: Effect.fn("PhoneOtpService.send")(function* (
        rawPhoneNumber: string,
        purpose: PhoneOtpPurpose,
        options?: SendCodeOptions,
      ) {
        const phoneNumber = yield* normalize(rawPhoneNumber);
        if (!phoneNumber) {
          return { attemptId: Option.none() } satisfies PhoneOtpSent;
        }

        // The send gate (captcha) runs before the number is looked
        // up, so it answers alike for every number.
        yield* hooks.beforeSendCode(
          definedKeys({
            method: "phone-otp",
            purpose,
            address: phoneNumber,
            captchaToken: options?.captchaToken,
          }),
        );

        // Anti-enumeration: sign-in with sign-up disabled and no user
        // succeeds without sending.
        const deliver = hidesAccount(purpose)
          ? Option.isSome(yield* Identifier.lookupIdentifier(identifiers, "phone", phoneNumber))
          : true;

        // Resend cooldown. It runs for a number with no account too, whose
        // earlier request stored an undelivered marker record below, so a
        // known and an unknown number get the same answer.
        yield* OtpCode.gateSend(store, phoneNumber, purpose, codes);

        // The per-recipient cap, counted whatever the lookup found.
        yield* recipientSendGate(`phone-otp:${purpose}`, phoneNumber);

        // A number with no account gets a marker record that no code
        // redeems (see `issueCode`).
        const {
          code: otp,
          record: fields,
          attemptId,
        } = yield* OtpCode.issueCode(crypto, hashCode, codes, {
          deliver,
          alphabet: config.alphabet ?? "digits",
          bound: bound(purpose),
        });
        const record: PhoneOtpRecord = { phoneNumber, purpose, ...fields };

        yield* store.upsert(record);

        // With sign-up disabled, only a known number gets a code, so its send
        // goes off the response path.
        yield* deliverCode(detached, {
          purpose: `phone-otp:${purpose}`,
          code: otp,
          send: (code) => config.sendOtp(phoneNumber, code, purpose),
          onFailure: (error) =>
            new PhoneOtpError({ message: `Failed to send OTP to ${phoneNumber}`, cause: error }),
          deliver,
          hidesAccount: hidesAccount(purpose),
        });
        return { attemptId } satisfies PhoneOtpSent;
      }),

      signIn: Effect.fn("PhoneOtpService.signIn")(function* (
        rawPhoneNumber: string,
        otp: string,
        options?: PhoneOtpSignInOptions,
      ) {
        const phoneNumber = yield* normalize(rawPhoneNumber);

        const owned = yield* Identifier.findIdentifierOwner(
          identifiers,
          users.get,
          "phone",
          phoneNumber,
          () => new PhoneOtpError({ message: "Account is unavailable" }),
        );
        yield* hooks.beforeAuthenticate(
          definedKeys({
            method: "phone-otp",
            identifier: { type: "phone", value: phoneNumber },
            userId: Option.getOrUndefined(Option.map(owned, (o) => o.user.id)),
          }),
        );

        yield* verifyOtp(phoneNumber, otp, "sign-in", options?.attemptId);

        let user: Types.User;
        if (Option.isNone(owned)) {
          if (disableSignUp) {
            return yield* new PhoneOtpError({ message: "Sign-up is disabled" });
          }
          // A verified OTP proves ownership of the phone number.
          const created = yield* createUserWithIdentifier(
            identifiers,
            {
              type: "phone",
              value: phoneNumber,
              verified: true,
              verifiedAt: yield* DateTime.now,
            },
            (claimed) => userStore.createUser({ identifier: claimed }),
          ).pipe(
            Effect.catchTag("IdentifierTakenError", () =>
              Effect.fail(new PhoneOtpError({ message: "This phone number is already in use" })),
            ),
          );
          user = created.user;
        } else {
          user = owned.value.user;
          if (!owned.value.identifier.verified) {
            // The OTP proves ownership — promote the identifier to verified.
            yield* identifiers.setVerified(owned.value.identifier.id, yield* DateTime.now);
          }
        }

        const issued = yield* sessionOrChallenge(
          sessionManager,
          checkSecondFactor,
          user,
          "phone-otp",
          options?.sessionAttributes,
        );
        return { user, ...issued } satisfies PhoneOtpAuthResult;
      }, reportFailure),

      verifyPhoneNumber: Effect.fn("PhoneOtpService.verifyPhoneNumber")(function* (
        userId: string,
        rawPhoneNumber: string,
        otp: string,
      ) {
        const phoneNumber = yield* normalize(rawPhoneNumber);
        // The signed-in user proves a number: the gate keys on them.
        yield* hooks.beforeAuthenticate({
          method: "phone-otp",
          identifier: { type: "phone", value: phoneNumber },
          userId,
        });

        yield* verifyOtp(phoneNumber, otp, "phone-verification");

        // Attach (or verify) the phone identifier for this user.
        const existing = yield* Identifier.lookupIdentifier(identifiers, "phone", phoneNumber);
        if (Option.exists(existing, (found) => found.userId !== userId)) {
          return yield* new PhoneOtpError({ message: "This phone number is already in use" });
        }
        if (Option.isNone(existing)) {
          const verifiedAt = yield* DateTime.now;
          yield* Identifier.claimIdentifier(
            identifiers,
            Identifier.makeIdentifier({
              userId,
              type: "phone",
              value: phoneNumber,
              verified: true,
              verifiedAt,
              now: verifiedAt,
            }),
          ).pipe(
            Effect.catchTags({
              IdentifierTakenError: () =>
                Effect.fail(new PhoneOtpError({ message: "This phone number is already in use" })),
              IdentifierRefusedError: (error) => Effect.fail(Identifier.refusalAuthError(error)),
            }),
          );
        } else if (!existing.value.verified) {
          yield* identifiers.setVerified(existing.value.id, yield* DateTime.now);
        }

        const foundUser = yield* users.get(userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const user = foundUser.value;
        return user;
      }, reportFailure),
    };
  });
