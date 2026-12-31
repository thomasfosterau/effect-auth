/**
 * Magic link sign-in for effect-auth.
 *
 * Implements passwordless sign-in via single-use, expiring tokens delivered by
 * email (better-auth "magic link" parity). Requesting a link never reveals
 * whether an account exists; verifying a link proves ownership of the email,
 * so newly created users are marked `emailVerified: true`.
 *
 * @module magic-link
 */
import * as DateTime from "effect/DateTime";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest, SecureRandom } from "effect/crypto";
import * as Errors from "./Errors.ts";
import { IdentifierStore, findIdentifierOwner, lookupIdentifier } from "./Identifier.ts";
import { type CreateUserResult, type NewUserIdentifier, UserStore } from "./UserStore.ts";
import * as DeliveryScheduler from "./DeliveryScheduler.ts";
import {
  Hooks,
  reportAuthenticationFailure,
  type HookError,
  type SendCodeOptions,
} from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import type { RateLimitStore } from "./RateLimit.ts";
import { buildRecipientSendGate } from "./RecipientSendLimit.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { SessionService } from "./SessionService.ts";
import {
  EmailPasswordStore,
  resolveSecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "./email/EmailPassword.ts";
import { firstProofServices, userForProvenEmail } from "./FirstProof.ts";
import { locateByToken, tokenDigests, tokenHasher } from "./TokenHash.ts";
import type * as Types from "./Types.ts";
import { EmailPolicy, parseEmail } from "./Normalize.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { lifetime } from "./Lifetime.ts";

/**
 * Magic link token record
 */
export interface MagicLinkToken {
  readonly token: string;
  readonly email: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Fields for a user created during magic link verification. The email itself
 * is recorded as a verified `Identifier` by the service, and `identifier`
 * carries it to the store as well.
 */
export interface MagicLinkCreateUserInput {
  readonly name?: string;
  /**
   * The login handle the user is created with: a store that keeps it on the
   * user row writes it there on insert, and any other store ignores it (see
   * {@link NewUserIdentifier}).
   */
  readonly identifier?: NewUserIdentifier;
}

/**
 * Storage interface for magic link tokens
 *
 * Magic link store context tag
 */
export class MagicLinkStore extends Context.Service<
  MagicLinkStore,
  {
    readonly create: (token: MagicLinkToken) => Effect.Effect<MagicLinkToken, Errors.AuthError>;
    readonly get: (token: string) => Effect.Effect<Option.Option<MagicLinkToken>, Errors.AuthError>;
    readonly getByEmail: (
      email: string,
    ) => Effect.Effect<Option.Option<MagicLinkToken>, Errors.AuthError>;
    /**
     * Atomically take the record for `token`: delete it and return it, or
     * return `None` when there is none. Of two concurrent callers
     * passing the same token, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (
      token: string,
    ) => Effect.Effect<Option.Option<MagicLinkToken>, Errors.AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, Errors.AuthError>;
    readonly deleteByEmail: (email: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/MagicLinkStore") {}

/**
 * User store interface for magic link sign-in
 *
 * Magic link user store context tag
 */
export class MagicLinkUserStore extends Context.Service<
  MagicLinkUserStore,
  {
    /**
     * Create a user. `created` in the result is `true` only when this call
     * inserted the user; a user that already existed (as a find-or-create on
     * the address returns) reports `false`, and sign-up then fails without
     * writing to it. The store must leave that row as it was: never an upsert
     * that updates it (see {@link CreateUserResult}).
     */
    readonly createUser: (
      input: MagicLinkCreateUserInput,
    ) => Effect.Effect<CreateUserResult, Errors.AuthError>;
  }
>()("@effect-auth/MagicLinkUserStore") {}

/**
 * Magic link service configuration
 */
export interface MagicLinkConfig {
  readonly expiresIn?: Duration.Input; // Default: 5 minutes
  readonly disableSignUp?: boolean; // Default: false
  /**
   * Minimum interval (ms) between successive send requests for the same email.
   * When an outstanding token created within this window already exists, `send`
   * fails with {@link Errors.ResendTooSoonError}. Default `60_000` (60 s, as
   * for the email and phone OTPs); `0` turns it off. Complements the
   * per-address limit on `POST /otp-challenges`. It applies
   * to every email alike, whether or not it has an account, so the error
   * reveals nothing about which emails are registered. With sign-up disabled,
   * a request for an email with no account stores an undelivered marker
   * token, so if that email gains an account within the window, its first
   * send is delayed by up to the cooldown.
   */
  readonly resendCooldown?: Duration.Input;
  /**
   * The per-recipient send cap: at most `max` links to one email
   * within `window`, counted through the `RateLimitStore`. Default 5 an
   * hour; `false` turns it off. A send past it fails with
   * {@link Errors.RateLimitError}. It counts every send the resend cooldown
   * lets through, for an email with and without an account alike, so the
   * refusal reveals nothing about which emails are registered.
   */
  readonly recipientSendLimit?: Types.RecipientSendLimit | false;
  readonly sendMagicLink: (
    email: string,
    token: string,
  ) => Effect.Effect<void, Errors.MagicLinkError>;
}

/**
 * Options for verifying a magic link token
 */
export interface MagicLinkVerifyOptions {
  readonly sessionAttributes?: Types.Attributes;
}

/**
 * Result of a successful magic link verification
 */
export type MagicLinkResult = { readonly user: Types.User } & SessionOrChallenge;

/**
 * Magic link service.
 *
 * Requires `MagicLinkStore`, `MagicLinkUserStore`, `IdentifierStore`, `UserStore`, `SessionService`, `EmailPasswordStore`, `Hooks`, `RateLimitStore` (the per-recipient send cap) and `SecureRandom`.
 *
 * Promoting an address held unverified to verified first clears the
 * account's password and revokes its sessions, through `EmailPasswordStore`:
 * the account was created by a sign-up that proved nothing about the
 * address, so its password may be someone else's.
 */
export class MagicLinkService extends Context.Service<
  MagicLinkService,
  {
    /**
     * Request a magic link for the given email. Outstanding tokens for the
     * email are invalidated first so only the latest link is usable.
     *
     * Anti-enumeration: when sign-up is enabled the link is always sent (the
     * user is created at verification time); when sign-up is disabled and no
     * user exists this succeeds without sending anything. It still replaces
     * the email's outstanding tokens with a marker token that is never sent,
     * so a known and an unknown email get the same store work.
     *
     * When an outstanding token for the email was created within the
     * `resendCooldown` window (default 60 s), fails with
     * {@link Errors.ResendTooSoonError} containing the remaining wait time.
     * The marker token makes the cooldown apply to an email with no account
     * as well, so a repeat within the window fails the same way for a known
     * and an unknown email.
     *
     * Past the `recipientSendLimit` cap (default 5 links per email an hour),
     * fails with {@link Errors.RateLimitError}, for a known and an
     * unknown email alike.
     *
     * The `beforeSendCode` hook runs first, before the address is looked up,
     * with `options.captchaToken` (`CaptchaPlugin` guards it).
     */
    readonly send: (
      email: string,
      options?: SendCodeOptions,
    ) => Effect.Effect<
      void,
      | Errors.AuthError
      | Errors.MagicLinkError
      | Errors.ResendTooSoonError
      | Errors.InvalidInputError
      | HookError
    >;

    /**
     * Verify a magic link token (single use) and sign the user in. A
     * successfully verified link proves ownership of the email, so users
     * created here are marked `emailVerified: true`.
     *
     * A known token fires `beforeAuthenticate` keyed on its address before
     * it is spent; an empty, unknown or expired one fires it unkeyed (no
     * `identifier`), so `IPRateLimitPlugin` counts guessed tokens,
     * then fails. `AccountLockoutPlugin` exempts magic links from its lock.
     */
    readonly verify: (
      token: string,
      options?: MagicLinkVerifyOptions,
    ) => Effect.Effect<MagicLinkResult, Errors.MagicLinkError | Errors.AuthError | HookError>;
  }
>()("@effect-auth/MagicLinkService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: MagicLinkConfig) =>
    Layer.effect(MagicLinkService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Generate a cryptographically secure magic link token
 */
export const generateMagicLinkToken = (
  crypto: typeof SecureRandom.SecureRandom.Service,
): Effect.Effect<string> => randomBase64UrlToken(crypto);

/**
 * Create a magic link service
 */
export const make = (
  config: MagicLinkConfig,
): Effect.Effect<
  typeof MagicLinkService.Service,
  never,
  | MagicLinkStore
  | MagicLinkUserStore
  | IdentifierStore
  | UserStore
  | SessionService
  | EmailPasswordStore
  | Hooks
  | RateLimitStore
  | SecureRandom.SecureRandom
  | Digest.Digest
> =>
  Effect.gen(function* () {
    const expiresIn = yield* lifetime("MagicLinkConfig.expiresIn", "5 minutes", config.expiresIn);
    const disableSignUp = config.disableSignUp ?? false;
    const resendCooldown = yield* lifetime(
      "MagicLinkConfig.resendCooldown",
      "1 minute",
      config.resendCooldown,
      {
        allowZero: true,
      },
    ); // 0 turns it off
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);
    const hashToken = yield* tokenHasher;
    const digests = yield* tokenDigests;

    const store = yield* MagicLinkStore;
    const userStore = yield* MagicLinkUserStore;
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
    const detached = yield* DeliveryScheduler.makeDetachedSend;

    return {
      send: Effect.fn("MagicLinkService.send")(function* (
        rawEmail: string,
        options?: SendCodeOptions,
      ) {
        const email = yield* parseEmail(rawEmail, emailPolicy);

        // The send gate (captcha) runs before the address is looked
        // up, so it answers alike for every address.
        yield* hooks.beforeSendCode(
          definedKeys({
            method: "magic-link",
            purpose: "sign-in",
            address: email,
            captchaToken: options?.captchaToken,
          }),
        );

        // Do not reveal whether the user exists to reduce email enumeration
        // risk: when sign-up is disabled and there is no matching account,
        // succeed without sending anything. When sign-up is enabled the link
        // is always sent (the user is created at verify time).
        const deliver = disableSignUp
          ? Option.isSome(yield* lookupIdentifier(identifiers, "email", email))
          : true;

        // Resend cooldown: reject if an outstanding token was created within
        // the configured window. It runs for an address with no account too,
        // whose earlier request stored an undelivered token below, so a known
        // and an unknown address get the same answer inside the window.
        if (resendCooldown > 0) {
          const foundExisting = yield* store.getByEmail(email);
          if (Option.isSome(foundExisting)) {
            const existing = foundExisting.value;
            const elapsed =
              (yield* Clock.currentTimeMillis) - DateTime.toEpochMillis(existing.createdAt);
            if (elapsed < resendCooldown) {
              return yield* new Errors.ResendTooSoonError({
                message: "Please wait before requesting another magic link",
                retryAfter: Duration.millis(resendCooldown - elapsed),
              });
            }
          }
        }

        // The per-recipient cap, counted whatever the lookup found.
        yield* recipientSendGate("magic-link", email);

        // Invalidate outstanding tokens so only the latest link is usable.
        yield* store.deleteByEmail(email);

        const rawToken = yield* generateMagicLinkToken(crypto);
        const magicLink: MagicLinkToken = {
          // Store the hash — the raw token is delivered to the user via sendMagicLink.
          token: yield* hashToken(rawToken),
          email,
          createdAt: yield* DateTime.now,
          expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: expiresIn }),
        };

        yield* store.create(magicLink);

        // An address with no account keeps the token only as a marker,
        // written whether or not a cooldown is set so both branches do the
        // same store work. Nobody receives the raw token, so it can never be
        // verified.
        if (!deliver) {
          return yield* Effect.void;
        }

        // With sign-up disabled, only a known address gets the link, so an
        // inline send would answer it later (and fail it when the vendor does)
        // than an unknown one: the send goes off the response path. With
        // sign-up enabled every address gets one, and a failed send is the
        // caller's to see.
        if (disableSignUp) {
          return yield* detached("magic-link", config.sendMagicLink(email, rawToken));
        }
        return yield* Effect.mapError(
          config.sendMagicLink(email, rawToken),
          (error) =>
            new Errors.MagicLinkError({
              message: `Failed to send magic link to ${email}`,
              cause: error,
            }),
        );
      }),

      verify: Effect.fn("MagicLinkService.verify")(function* (
        rawToken: string,
        options?: MagicLinkVerifyOptions,
      ) {
        const [tokenHash, foundMagicLink] = rawToken
          ? yield* locateByToken(digests, store.get)(rawToken)
          : (["", Option.none()] as const);
        if (Option.isNone(foundMagicLink)) {
          // Unkeyed: the token names no address, but the per-IP limit still
          // counts the guess.
          yield* hooks.beforeAuthenticate({ method: "magic-link" });
          return yield* new Errors.MagicLinkError({
            message: "Invalid or expired magic link token",
          });
        }
        const magicLink = foundMagicLink.value;

        // Check expiration
        if (DateTime.isGreaterThan(yield* DateTime.now, magicLink.expiresAt)) {
          yield* store.delete(tokenHash);
          yield* hooks.beforeAuthenticate({ method: "magic-link" });
          return yield* new Errors.MagicLinkError({
            message: "Magic link token has expired",
          });
        }

        const found = yield* findIdentifierOwner(
          identifiers,
          users.get,
          "email",
          magicLink.email,
          () => new Errors.MagicLinkError({ message: "Account is unavailable" }),
        );
        // The gate runs before the token is spent, so a refused attempt
        // leaves the link usable once the refusal lifts.
        yield* hooks.beforeAuthenticate(
          definedKeys({
            method: "magic-link",
            identifier: { type: "email", value: magicLink.email },
            userId: Option.getOrUndefined(Option.map(found, (owner) => owner.user.id)),
          }),
        );

        // Spend the token atomically: of concurrent redemptions of one
        // link, only the caller whose `consume` took the record signs in.
        if (Option.isNone(yield* store.consume(tokenHash))) {
          return yield* new Errors.MagicLinkError({
            message: "Invalid or expired magic link token",
          });
        }

        if (Option.isNone(found) && disableSignUp) {
          return yield* new Errors.MagicLinkError({ message: "Sign-up is disabled" });
        }
        if (Option.isNone(found)) {
          yield* hooks.beforeClaimEmail({ email: magicLink.email, flow: "sign-up" });
        }
        // A verified magic link proves ownership of the email.
        const user = yield* userForProvenEmail(
          firstProof,
          found,
          magicLink.email,
          (identifier) => userStore.createUser({ identifier }),
          () => new Errors.MagicLinkError({ message: "This email is already in use" }),
        );

        const issued = yield* sessionOrChallenge(
          sessionManager,
          checkSecondFactor,
          user,
          "magic-link",
          options?.sessionAttributes,
        );

        return { user, ...issued } satisfies MagicLinkResult;
      }, reportFailure),
    };
  });
