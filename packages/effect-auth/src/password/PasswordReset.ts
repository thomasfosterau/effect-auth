import * as CryptoProfile from "../CryptoProfile.ts";
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest, SecureRandom } from "effect/crypto";
import * as Errors from "../Errors.ts";
import { IdentifierStore, lookupIdentifier, resolveUserByIdentifier } from "../Identifier.ts";
import { UserStore } from "../UserStore.ts";
import { locateByToken, tokenDigests, tokenHasher } from "../TokenHash.ts";
import * as DeliveryScheduler from "../DeliveryScheduler.ts";
import { Hooks, type HookError, type SendCodeOptions } from "../Hooks.ts";
import { PasswordHasher } from "./Password.ts";
import {
  checkNewPassword,
  type PasswordPolicyOptions,
  resolvePasswordPolicy,
} from "./PasswordPolicy.ts";
import { resolveHasSecondFactor } from "../email/EmailPassword.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import type { RateLimitStore } from "../RateLimit.ts";
import { buildRecipientSendGate } from "../RecipientSendLimit.ts";
import type { RecipientSendLimit } from "../Types.ts";
import { SessionService } from "../SessionService.ts";
import { EmailPolicy, parseEmail } from "../Normalize.ts";
import { randomBase64UrlToken } from "../RandomToken.ts";
import { evictionStores, revokeStandingAccess } from "../Eviction.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { lifetime } from "../Lifetime.ts";
import { firstProofServices, proveAddress } from "../FirstProof.ts";
import { type PasswordResetToken, PasswordResetStore } from "./PasswordResetStore.ts";

export { type PasswordResetToken, PasswordResetStore } from "./PasswordResetStore.ts";

/** The store {@link PasswordResetService} writes the new password hash through. */
export class PasswordResetUserStore extends Context.Service<
  PasswordResetUserStore,
  {
    readonly setPasswordHash: (
      userId: string,
      hash: string,
    ) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/PasswordResetUserStore") {}

/**
 * Configuration for {@link PasswordResetService}.
 */
export interface PasswordResetConfig extends PasswordPolicyOptions {
  readonly expiresIn?: Duration.Input;
  readonly revokeSessionsOnPasswordReset?: boolean;
  /**
   * The per-recipient send cap: at most `max` reset requests for one
   * email within `window`, counted through the `RateLimitStore` before the
   * email is looked up. Default 5 an hour; `false` turns it off. A request
   * past it fails with `RateLimitError`, for an email with and without an
   * account alike, so the refusal reveals nothing about which emails are
   * registered.
   */
  readonly recipientSendLimit?: RecipientSendLimit | false;
  readonly sendResetPassword: (
    email: string,
    token: string,
  ) => Effect.Effect<void, Errors.PasswordResetError>;
}

/** Outcome of a completed password reset. */
export interface PasswordResetResult {
  readonly userId: string;
  readonly email: string;
  readonly reset: true;
}

/**
 * Password reset by emailed single-use token. Requests for unknown addresses succeed silently (anti-enumeration), a reset can revoke the user's sessions, and it always revokes the user's trusted devices (`TrustedDeviceStore`, when present), API keys, the OIDC provider's tokens and consents and every pending grant.
 *
 * Past the `recipientSendLimit` cap (default 5 requests per email an hour), `requestPasswordReset` fails with `RateLimitError`, whether or not the email has an account.
 *
 * Requires `PasswordResetStore`, `PasswordResetUserStore`, `PasswordHasher`, `UserStore`, `IdentifierStore`, `SessionService`, `Hooks` and `RateLimitStore` (the per-recipient send cap).
 */
export class PasswordResetService extends Context.Service<
  PasswordResetService,
  {
    /**
     * Send a reset link to the account holding `email`, answering alike
     * whether or not one does. `beforeRequestPasswordReset` runs first, then
     * the send gate `beforeSendCode` (with `options.captchaToken`, which
     * `CaptchaPlugin` verifies), both before the address is looked up.
     */
    readonly requestPasswordReset: (
      email: string,
      options?: SendCodeOptions,
    ) => Effect.Effect<
      void,
      Errors.AuthError | Errors.PasswordResetError | Errors.InvalidInputError | HookError
    >;

    readonly resetPassword: (
      token: string,
      newPassword: string,
    ) => Effect.Effect<
      PasswordResetResult,
      Errors.AuthError | Errors.PasswordResetError | Errors.HashingError | HookError
    >;
  }
>()("@effect-auth/PasswordResetService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: PasswordResetConfig) =>
    Layer.effect(PasswordResetService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/** The prefix of a marker's owner: no user id starts with it. */
const UNKNOWN_ADDRESS_OWNER = "password-reset-unknown-address:";

/**
 * Build a {@link PasswordResetService} from its config, for embedding in a custom layer inside the package. The `password` barrel doesn't re-export it, so it never reads as `Password.make`; use {@link PasswordResetService.layer} from the public API.
 */
export const make = (
  config: PasswordResetConfig,
): Effect.Effect<
  typeof PasswordResetService.Service,
  never,
  | PasswordResetStore
  | PasswordResetUserStore
  | IdentifierStore
  | UserStore
  | PasswordHasher
  | SessionService
  | Hooks
  | RateLimitStore
  | SecureRandom.SecureRandom
  | Digest.Digest
> =>
  Effect.gen(function* () {
    const expiresIn = yield* lifetime("PasswordResetConfig.expiresIn", "1 hour", config.expiresIn);
    const policy = resolvePasswordPolicy(config);
    const revokeSessionsOnPasswordReset = config.revokeSessionsOnPasswordReset ?? true;

    const resetStore = yield* PasswordResetStore;
    const hashToken = yield* tokenHasher;
    const digests = yield* tokenDigests;
    const userStore = yield* PasswordResetUserStore;
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const passwordHasher = yield* PasswordHasher;
    yield* CryptoProfile.requirePasswordHasher(passwordHasher);
    const sessionManager = yield* SessionService;
    const hooks = yield* Hooks;
    const emailPolicy = yield* EmailPolicy;
    const crypto = yield* SecureRandom.SecureRandom;
    const hasSecondFactor = yield* resolveHasSecondFactor;
    const eviction = yield* evictionStores;
    const detached = yield* DeliveryScheduler.makeDetachedSend;
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);
    // The reset writes the new hash right after a first proof, so the proof's
    // own password clearing would only be overwritten.
    const firstProof = yield* firstProofServices({
      identifiers,
      passwords: { clearPasswordHash: () => Effect.void },
      sessions: sessionManager,
    });

    const generateResetToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    return {
      requestPasswordReset: Effect.fn("PasswordResetService.requestPasswordReset")(function* (
        rawEmail: string,
        options?: SendCodeOptions,
      ) {
        const { email } = yield* hooks.beforeRequestPasswordReset({ email: rawEmail });

        const normalizedEmail = yield* parseEmail(email, emailPolicy);

        // The send gate (captcha) runs before the address is looked up, so
        // it answers alike for every address.
        yield* hooks.beforeSendCode(
          definedKeys({
            method: "password-reset",
            purpose: "password-reset",
            address: normalizedEmail,
            captchaToken: options?.captchaToken,
          }),
        );

        // The per-recipient cap, counted before the lookup, so an
        // unknown email is capped exactly as a known one.
        yield* recipientSendGate("password-reset", normalizedEmail);

        const resolved = yield* resolveUserByIdentifier(
          identifiers,
          users.get,
          "email",
          normalizedEmail,
        );

        // An unknown address makes the same two store writes as a known one,
        // of a marker whose token nobody holds, so neither the answer nor the
        // store work tells them apart. The marker's owner is derived from the
        // address and names no user, so a repeat replaces it; were its token
        // ever guessed, redeeming it would find no account.
        const owner = Option.isNone(resolved)
          ? {
              userId: `${UNKNOWN_ADDRESS_OWNER}${yield* hashToken(normalizedEmail)}`,
              email: normalizedEmail,
            }
          : { userId: resolved.value.user.id, email: resolved.value.identifier.value };

        yield* resetStore.deleteByUserId(owner.userId);

        const rawToken = yield* generateResetToken();
        const reset: PasswordResetToken = {
          // Store the hash — the raw token is delivered to the user via sendResetPassword.
          token: yield* hashToken(rawToken),
          userId: owner.userId,
          email: owner.email,
          createdAt: yield* DateTime.now,
          expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: expiresIn }),
        };

        yield* resetStore.create(reset);

        // Only a known address gets a link, so an inline send would answer it
        // later, and fail it when the vendor does, than an unknown one: the
        // send goes off the response path. The token is bound to the
        // identifier's owner, so it goes only to the identifier's own address,
        // never to the one the caller typed.
        if (Option.isSome(resolved)) {
          yield* detached("password-reset", config.sendResetPassword(owner.email, rawToken));
        }

        // The after-hook fires uniformly (existence is not signalled to plugins).
        yield* hooks.afterRequestPasswordReset({ email: normalizedEmail });
      }),

      resetPassword: Effect.fn("PasswordResetService.resetPassword")(function* (
        rawToken: string,
        rawNewPassword: string,
      ) {
        // Hook receives the raw token from the URL; hash after any hook transform.
        const { token, newPassword } = yield* hooks.beforeResetPassword({
          token: rawToken,
          newPassword: rawNewPassword,
        });

        if (!token) {
          return yield* new Errors.PasswordResetError({
            message: "Invalid password reset token",
          });
        }

        const [tokenHash, foundReset] = yield* locateByToken(digests, resetStore.get)(token);
        if (
          Option.isNone(foundReset) ||
          foundReset.value.userId.startsWith(UNKNOWN_ADDRESS_OWNER)
        ) {
          return yield* new Errors.PasswordResetError({
            message: "Invalid or expired password reset token",
          });
        }
        const reset = foundReset.value;

        if (DateTime.isGreaterThan(yield* DateTime.now, reset.expiresAt)) {
          yield* resetStore.delete(tokenHash);
          return yield* new Errors.PasswordResetError({
            message: "Password reset token has expired",
          });
        }

        // The link went to `reset.email`: it proves that mailbox, so it
        // resets only an account that still holds the address.
        const address = Option.filter(
          yield* lookupIdentifier(identifiers, "email", reset.email),
          (identifier) => identifier.userId === reset.userId,
        );
        if (Option.isNone(address)) {
          yield* resetStore.delete(tokenHash);
          return yield* new Errors.PasswordResetError({
            message: "Invalid or expired password reset token",
          });
        }

        // Checked once the account is known, since the minimum depends on
        // whether it has a second factor; the token is not spent on a refusal.
        yield* checkNewPassword(
          policy,
          newPassword,
          Effect.flatMap(users.get(reset.userId), (user) =>
            Option.isSome(user) ? hasSecondFactor(user.value) : Effect.succeed(false),
          ),
        ).pipe(
          Effect.catchTag("PasswordPolicyError", (error) =>
            Effect.fail(new Errors.PasswordResetError({ message: error.message })),
          ),
        );

        const hashedPassword = yield* passwordHasher.hash(newPassword);

        // Spend the token atomically before the password is written:
        // of concurrent resets with one token, only one sets a password.
        if (Option.isNone(yield* resetStore.consume(tokenHash))) {
          return yield* new Errors.PasswordResetError({
            message: "Invalid or expired password reset token",
          });
        }

        // Following the link is the address's first proof when it is
        // unverified: whatever a squatter attached to the account goes
        // before the new password is written.
        if (!address.value.verified) yield* proveAddress(firstProof, address.value);

        yield* userStore.setPasswordHash(reset.userId, hashedPassword.hash);
        // Whoever held the old password loses what it let them mint: API
        // keys, OIDC grants and every pending link or code.
        yield* revokeStandingAccess(eviction, reset.userId);

        if (revokeSessionsOnPasswordReset) {
          yield* sessionManager.invalidateUserSessions(reset.userId);
        }
        // Whatever the session setting: a device trusted before the reset
        // must pass the second factor again.
        if (eviction.trustedDevices !== undefined) {
          yield* eviction.trustedDevices.deleteByUserId(reset.userId);
        }

        const result = {
          userId: reset.userId,
          email: reset.email,
          reset: true,
        } satisfies PasswordResetResult;

        return yield* hooks.afterResetPassword(result);
      }),
    };
  });
