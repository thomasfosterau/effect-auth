/**
 * Account management: verification-gated email change and self-service account
 * deletion, each through a single-use, expiring token sent out of band and
 * confirmed to apply the change. Sensitive changes invalidate sessions.
 */
import * as CryptoProfile from "./CryptoProfile.ts";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { guardCurrentSession } from "./Impersonation.ts";
import { isRecent } from "./Reauthentication.ts";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import { type Digest, SecureRandom } from "effect/crypto";
import {
  atStoredDigest,
  lookupByToken,
  tokenDigests,
  tokenHasher,
  type TokenDigests,
} from "./TokenHash.ts";
import { AccountDeletion } from "./AccountDeletion.ts";
import { EmailPasswordStore } from "./email/EmailPassword.ts";
import { PasswordHasher } from "./password/Password.ts";
import { storedPasswordVerifier } from "./password/DecoyVerify.ts";
import * as Errors from "./Errors.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import type * as Types from "./Types.ts";
import { UserServiceStore, userOrNotFound } from "./User.ts";
import { SessionService } from "./SessionService.ts";
import { type HookError, Hooks, reportAuthenticationFailure } from "./Hooks.ts";
import { ensureUserRemovable, purgeUser, userPurgeStores } from "./UserPurge.ts";
import { EmailPolicy, parseEmail } from "./Normalize.ts";
import * as Identifier from "./Identifier.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { lifetime } from "./Lifetime.ts";
import { evictionStores, revokePendingGrants } from "./Eviction.ts";
import * as DeliveryScheduler from "./DeliveryScheduler.ts";
import type { RateLimitStore } from "./RateLimit.ts";
import { buildRecipientSendGate } from "./RecipientSendLimit.ts";

import { AccountManagementStore } from "./AccountManagementStore.ts";

export {
  type AccountToken,
  type AccountTokenPurpose,
  AccountManagementStore,
} from "./AccountManagementStore.ts";

/** Raised when a confirm token is missing, expired, or of the wrong purpose. */
export class AccountTokenError extends Schema.TaggedError<
  AccountTokenError,
  { readonly brand: unique symbol }
>()("AccountTokenError", {
  message: Schema.String,
}) {}

/**
 * Configuration for {@link AccountManagementService}.
 */
export interface AccountManagementConfig {
  /** Lifetime of a change-email token (a number is milliseconds). Default `"1 hour"`. */
  readonly changeEmailExpiresIn?: Duration.Input;
  /** Lifetime of a delete-account token (a number is milliseconds). Default `"1 hour"`. */
  readonly deleteAccountExpiresIn?: Duration.Input;
  /**
   * Deliver the change-email confirmation token to the NEW address. Sent off
   * the response path (`DeliveryScheduler`), so whether the address is free
   * never shows in the answer's timing; a failure reaches the
   * `afterDeliveryFailure` hook, not the caller.
   */
  readonly sendChangeEmailVerification: (params: {
    readonly user: Types.User;
    readonly newEmail: string;
    readonly token: string;
  }) => Effect.Effect<void, Errors.AuthError>;
  /**
   * Deliver the account-deletion confirmation token to the user's address.
   * `email` is the user's resolved email identifier value, or `None` when the
   * user has no email on file (deliver via another channel or fail).
   */
  readonly sendDeleteAccountVerification: (params: {
    readonly user: Types.User;
    readonly email: Option.Option<string>;
    readonly token: string;
  }) => Effect.Effect<void, Errors.AuthError>;
  /**
   * Tell the account's current address that an email change was requested,
   * naming the new address, so the holder hears of it while it can still be
   * stopped (the confirmation link goes only to the new address). Sent, and
   * awaited, on every request that passes re-authentication, before the new
   * address is checked, whether or not it is free; a failed send fails the
   * request. Not sent for an account with no email. `emailCallbacks` derives
   * it from an `EmailSender` (purpose `"email-change-requested"`).
   */
  readonly sendEmailChangeNotice: (params: {
    readonly user: Types.User;
    readonly oldEmail: string;
    readonly newEmail: string;
  }) => Effect.Effect<void, Errors.AuthError>;
  /**
   * How recent a sign-in must be (a number is milliseconds) to start an email
   * change on an account that has no password (see
   * {@link AccountManagementService.requestEmailChange}). Default `"5 minutes"`.
   */
  readonly reauthenticationMaxAge?: Duration.Input;
  /**
   * The per-recipient send cap on change requests: at most `max` for one new
   * address within `window`, counted through the `RateLimitStore` before
   * the address is looked up, so a taken address is capped exactly as a free
   * one. Default 5 an hour; `false` turns it off. A request past it fails
   * with `RateLimitError`.
   */
  readonly recipientSendLimit?: Types.RecipientSendLimit | false;
  /**
   * Optional notice to the OLD address once an email change is confirmed. A
   * confirmation submitted twice concurrently may send this notice twice.
   */
  readonly notifyEmailChanged?: (params: {
    readonly user: Types.User;
    /** The address the account held before the change, `None` when it held none. */
    readonly oldEmail: Option.Option<string>;
    readonly newEmail: string;
  }) => Effect.Effect<void, Errors.AuthError>;
  /**
   * Optional app-data cleanup run before anything of the user's is deleted
   * (the user, its credentials and its identifiers all still exist, so related
   * rows can be resolved). A failure here aborts the deletion.
   */
  readonly beforeDelete?: (user: Types.User) => Effect.Effect<void, Errors.AuthError>;
  /**
   * Revoke all of the user's other sessions when their email changes. Default
   * `true` (an email change is a credential-adjacent event).
   */
  readonly revokeSessionsOnEmailChange?: boolean;
}

/**
 * The proof that the caller of
 * {@link AccountManagementService.requestEmailChange} is the account holder.
 */
export interface EmailChangeReauthentication {
  /** The account's current password. Required when the account has one. */
  readonly currentPassword?: string;
  /**
   * The session the request arrives on. For an account without a password it
   * must be the user's own interactive session (not a device grant's),
   * whose last proof (a sign-in or `ReauthenticationService.reauthenticate`) is within `reauthenticationMaxAge`, and not an impersonation.
   */
  readonly session?: Types.Session;
}

/** Result of confirming an email change. */
export interface EmailChangeResult {
  readonly user: Types.User;
}

/**
 * Self-service account changes: a verification-gated email change and account deletion, each confirmed by a single-use token.
 *
 * Requires `AccountManagementStore`, `UserServiceStore`, `IdentifierStore`, `SessionService` and `RateLimitStore` (the per-recipient cap on change requests); account deletion also clears the user-keyed credential stores present where the layer is built. Re-authenticating an email change reads the password through `EmailPasswordStore` and `PasswordHasher` (and `MultiAlgorithmVerifier`) when they are present where the layer is built; without `EmailPasswordStore`, every account re-authenticates by a recent sign-in.
 */
export class AccountManagementService extends Context.Service<
  AccountManagementService,
  {
    /**
     * Begin an email change. The caller re-authenticates first:
     *
     * - an account with a password gives its current password
     *   (`InvalidCredentialsError` when it is wrong,
     *   `ReauthenticationRequiredError` when it is missing);
     * - an account without one (passwordless: magic link, one-time codes,
     *   passkeys, OAuth) gives the session it is signed in on, which must have
     *   proved its holder within `reauthenticationMaxAge` (default 5 minutes),
     *   by a sign-in or a re-authentication, be interactive (not a device
     *   grant) and not an impersonation, else `ReauthenticationRequiredError`:
     *   the user re-authenticates (`POST /reauthentications`) and retries. When
     *   the account is enrolled in a second factor, that sign-in passed it.
     *
     * Then it notifies the current address (`sendEmailChangeNotice`), runs
     * the `beforeClaimEmail` hook (when a `Hooks` layer is present), counts
     * the request against the new address's send cap (`recipientSendLimit`),
     * writes a token, and checks the new address is free. A taken address
     * fails with `EmailInUseError` after the same write, with a token nobody
     * is sent; a free one has its token sent off the response path. Returns
     * the token (the HTTP layer answers `202` either way).
     */
    readonly requestEmailChange: (
      userId: string,
      newEmail: string,
      reauthentication: EmailChangeReauthentication,
    ) => Effect.Effect<
      { readonly token: string; readonly expiresAt: DateTime.Utc },
      | Errors.AuthError
      | Errors.UserNotFoundError
      | Errors.InvalidInputError
      | Errors.EmailInUseError
      | Errors.InvalidCredentialsError
      | Errors.ReauthenticationRequiredError
      | Errors.HashingError
      | Errors.ImpersonationForbiddenError
      | Errors.RateLimitError
      | HookError
    >;

    /**
     * Confirm an email change by token, for `requesterId`, the signed-in user
     * who asked for it: a token issued to another account fails with
     * `AccountTokenError` exactly as an unknown one does, and is kept. The
     * link proves only that someone reads the new address; the requester's
     * own session is what ties the address to their account, so the holder
     * of an address can never be made to attach it to someone else's.
     *
     * It replaces the user's email of record
     * with the new address, verified, through `IdentifierStore.replace`, then
     * releases any other email the user holds. If the replacement fails (the
     * address was taken meanwhile, or the store failed) the previous address
     * is left in place and the token is not consumed. A user with no email
     * claims the new address instead.
     *
     * When the email of record changes between the read and the replacement,
     * the confirmation succeeds if the user now holds the new address (a
     * concurrent confirmation of the same change, such as a double submit, made
     * it first) and consumes the token; otherwise it fails with
     * `AccountTokenError` and the token is not consumed. A user with no email
     * whose claim finds the address already theirs converges the same way.
     * Either way the new address ends verified.
     *
     * A confirmed change revokes the user's trusted devices and every pending
     * grant (reset links, other email-change and deletion tokens, unexchanged
     * OIDC codes, device grants, one-time tokens), so nothing minted for the
     * previous address outlives it.
     *
     * Every identifier store supports it, including one that holds a single
     * email per user (the single-table store in
     * `@thomasfosterau/effect-auth-drizzle`), whose `replace` rewrites that
     * one address in place.
     */
    readonly confirmEmailChange: (
      token: string,
      requesterId: string,
    ) => Effect.Effect<
      EmailChangeResult,
      Errors.AuthError | Errors.UserNotFoundError | AccountTokenError
    >;

    /** Begin account deletion: issue a token delivered to the user's address. */
    readonly requestAccountDeletion: (
      userId: string,
    ) => Effect.Effect<
      { readonly token: string; readonly expiresAt: DateTime.Utc },
      Errors.AuthError | Errors.UserNotFoundError | Errors.ImpersonationForbiddenError
    >;

    /**
     * Confirm deletion by token: runs `beforeDelete`, then deletes the user
     * and everything the account holds: every credential and token in
     * the user-keyed stores present where this layer is built (OAuth links,
     * passkeys, API keys, the multi-factor enrolment, trusted devices, OIDC
     * provider tokens and consents, password-reset and email-verification
     * tokens, this store's pending tokens), then the sessions, then the
     * organization memberships, then the identifiers, and the user row last.
     * A user who is the last active owner of an organization that has other
     * members fails with `LastOrganizationOwnerError` before `beforeDelete`
     * runs, with nothing deleted and the token kept. A failure part-way leaves the user
     * row (and whatever was not yet removed); the token is gone by then, so
     * the user requests deletion again. Wrap the call in the stores' shared
     * transaction, where they have one, to make it atomic.
     */
    readonly confirmAccountDeletion: (
      token: string,
    ) => Effect.Effect<
      { readonly userId: string },
      | Errors.AuthError
      | Errors.UserNotFoundError
      | Errors.LastOrganizationOwnerError
      | AccountTokenError
    >;
  }
>()("@effect-auth/AccountManagementService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: AccountManagementConfig) =>
    Layer.effect(AccountManagementService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/** `store` keyed by the digest of each token, never the emailed token itself. */
const hashedAccountTokens = (
  store: typeof AccountManagementStore.Service,
  hash: (token: string) => Effect.Effect<string>,
  digests: TokenDigests,
): typeof AccountManagementStore.Service => ({
  create: (record) =>
    Effect.flatMap(hash(record.token), (token) => store.create({ ...record, token })),
  get: lookupByToken(digests, store.get),
  delete: (token) => atStoredDigest(digests, store.get, store.delete)(token),
  deleteByUserId: store.deleteByUserId,
});

const make = (
  config: AccountManagementConfig,
): Effect.Effect<
  typeof AccountManagementService.Service,
  never,
  | AccountManagementStore
  | UserServiceStore
  | Identifier.IdentifierStore
  | SessionService
  | RateLimitStore
  | SecureRandom.SecureRandom
  | Digest.Digest
> =>
  Effect.gen(function* () {
    const changeEmailExpiresIn = yield* lifetime(
      "AccountManagementConfig.changeEmailExpiresIn",
      "1 hour",
      config.changeEmailExpiresIn,
    );
    const deleteAccountExpiresIn = yield* lifetime(
      "AccountManagementConfig.deleteAccountExpiresIn",
      "1 hour",
      config.deleteAccountExpiresIn,
    );
    const revokeSessionsOnEmailChange = config.revokeSessionsOnEmailChange ?? true;
    const reauthenticationMaxAge = yield* lifetime(
      "AccountManagementConfig.reauthenticationMaxAge",
      "5 minutes",
      config.reauthenticationMaxAge,
    );

    const users = yield* UserServiceStore;
    const identifiers = yield* Identifier.IdentifierStore;
    const store = hashedAccountTokens(
      yield* AccountManagementStore,
      yield* tokenHasher,
      yield* tokenDigests,
    );
    const eviction = yield* evictionStores;
    const sessions = yield* SessionService;
    const crypto = yield* SecureRandom.SecureRandom;
    const detached = yield* DeliveryScheduler.makeDetachedSend;
    const recipientSendGate = yield* buildRecipientSendGate(config.recipientSendLimit);
    // Optional, so an app that wires no plugins needs no `Hooks` layer.
    const hooks = yield* Effect.serviceOption(Hooks);
    const reportFailure = <A, E, R>(flow: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
      Option.isSome(hooks) ? reportAuthenticationFailure(hooks.value)(flow) : flow;
    const emailPolicy = yield* EmailPolicy;
    // Optional: an app without passwords re-authenticates every account by
    // a recent sign-in.
    const passwords = Option.getOrUndefined(yield* Effect.serviceOption(EmailPasswordStore));
    const hasher = yield* Effect.serviceOption(PasswordHasher);
    if (Option.isSome(hasher)) yield* CryptoProfile.requirePasswordHasher(hasher.value);
    const verifyPassword = Option.isSome(hasher)
      ? yield* storedPasswordVerifier(hasher.value)
      : undefined;
    const purgeServices = {
      ...(yield* userPurgeStores),
      identifiers: Option.some(identifiers),
      revokeSessions: sessions.invalidateUserSessions,
      deleteUser: users.delete,
    };

    const generateToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    const reauthenticate = Effect.fn("AccountManagementService.reauthenticate")(function* (
      userId: string,
      proof: EmailChangeReauthentication,
    ) {
      const storedHash =
        passwords === undefined ? Option.none() : yield* passwords.getPasswordHash(userId);
      if (Option.isSome(storedHash)) {
        const passwordHash = storedHash.value;
        if (proof.currentPassword === undefined) {
          return yield* new Errors.ReauthenticationRequiredError({
            message: "Enter your current password to change your email address",
          });
        }
        if (verifyPassword === undefined) {
          return yield* new Errors.AuthError({
            message: "A PasswordHasher is required to verify the current password",
          });
        }
        // A guess at the password like any sign-in: the lockout, captcha and
        // rate-limit plugins see it.
        if (Option.isSome(hooks)) {
          yield* hooks.value.beforeAuthenticate({
            method: "email-password",
            identifier: { type: "user", value: userId },
            userId,
          });
        }
        if (!(yield* verifyPassword(proof.currentPassword, passwordHash))) {
          return yield* new Errors.InvalidCredentialsError({ message: "Invalid password" });
        }
        return yield* Effect.void;
      }
      const session = proof.session;
      const now = yield* Clock.currentTimeMillis;
      if (
        session === undefined ||
        session.userId !== userId ||
        !isRecent(session, now, { maxAge: reauthenticationMaxAge })
      ) {
        return yield* new Errors.ReauthenticationRequiredError({
          message: "Sign in again to change your email address",
        });
      }
      return yield* Effect.void;
    }, reportFailure);

    return {
      requestEmailChange: Effect.fn("AccountManagementService.requestEmailChange")(function* (
        userId: string,
        rawNewEmail: string,
        proof: EmailChangeReauthentication,
      ) {
        yield* guardCurrentSession;
        const foundUser = yield* users.get(userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const user = foundUser.value;
        yield* reauthenticate(userId, proof);
        const newEmail = yield* parseEmail(rawNewEmail, emailPolicy);

        // Tell the current address before anything else, so an attempt is
        // reported whether or not the new address turns out to be free.
        const oldEmail = Identifier.anyEmailValue(yield* identifiers.listByUser(userId));
        if (Option.isSome(oldEmail) && oldEmail.value !== newEmail) {
          yield* config.sendEmailChangeNotice({ user, oldEmail: oldEmail.value, newEmail });
        }
        if (Option.isSome(hooks)) {
          yield* hooks.value.beforeClaimEmail({ email: newEmail, flow: "email-change", userId });
        }

        yield* recipientSendGate("change-email", newEmail);

        // The same writes whether or not the address is taken, and the send
        // off the response path, so neither the answer nor its timing tells
        // a taken address from a free one. A taken address's token is never
        // sent, and its confirmation would fail on the claim.
        const existing = yield* Identifier.lookupIdentifier(identifiers, "email", newEmail);
        const token = yield* generateToken();
        const now = yield* DateTime.now;
        yield* store.create({
          token,
          userId,
          purpose: "change-email",
          newEmail,
          createdAt: now,
          expiresAt: DateTime.add(now, { milliseconds: changeEmailExpiresIn }),
        });
        if (Option.exists(existing, (held) => held.userId !== userId)) {
          return yield* new Errors.EmailInUseError({
            message: "Email already in use",
            email: newEmail,
          });
        }

        yield* detached(
          "change-email",
          config.sendChangeEmailVerification({ user, newEmail, token }),
        );

        return { token, expiresAt: DateTime.add(now, { milliseconds: changeEmailExpiresIn }) };
      }),

      confirmEmailChange: Effect.fn("AccountManagementService.confirmEmailChange")(function* (
        token: string,
        requesterId: string,
      ) {
        const foundRecord = yield* store.get(token);
        // Only the account that asked for the change may confirm it: whoever
        // else follows the link (the new address's holder, a mail scanner)
        // proves nothing about that account. The token stays, so the
        // requester can still confirm.
        if (
          Option.isNone(foundRecord) ||
          foundRecord.value.purpose !== "change-email" ||
          foundRecord.value.userId !== requesterId
        ) {
          return yield* new AccountTokenError({ message: "Invalid or expired token" });
        }
        const record = foundRecord.value;
        const newEmail = record.newEmail;
        if (newEmail === undefined) {
          return yield* new AccountTokenError({ message: "Invalid or expired token" });
        }
        if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
          yield* store.delete(token);
          return yield* new AccountTokenError({ message: "Token has expired" });
        }

        const foundUser = yield* users.get(record.userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({
            message: "User not found",
            userId: record.userId,
          });
        }
        const user = foundUser.value;
        const currentIdentifiers = yield* identifiers.listByUser(user.id);
        const current = Identifier.anyEmail(currentIdentifiers);
        const oldEmail = Option.map(current, (identifier) => identifier.value);

        // Re-check uniqueness at confirm time (the address may have been
        // taken between request and confirm).
        const clash = yield* Identifier.lookupIdentifier(identifiers, "email", newEmail);
        if (Option.exists(clash, (held) => held.userId !== user.id)) {
          yield* store.delete(token);
          return yield* new AccountTokenError({ message: "Email already in use" });
        }

        // Swap the email of record for the confirmed address (the token proved
        // ownership) in one store call: the store claims the new address before
        // it releases the previous one, or does both at once. A failed claim,
        // whether another account took the address meanwhile or the store
        // failed, leaves the user's previous address in place and verified.
        let replaced: Option.Option<string> = Option.none();
        let held = currentIdentifiers;
        // The identifier holding the confirmed address once this user has it.
        let confirmed: Identifier.Identifier;
        if (Option.isNone(clash)) {
          const verifiedAt = yield* DateTime.now;
          const next = Identifier.makeIdentifier({
            userId: user.id,
            type: "email",
            value: newEmail,
            verified: true,
            verifiedAt,
            now: verifiedAt,
          });
          const outcome = yield* (
            Option.isNone(current)
              ? Identifier.claimIdentifier(identifiers, next).pipe(
                  Effect.catchTag("IdentifierRefusedError", (error) =>
                    Effect.fail(Identifier.refusalAuthError(error)),
                  ),
                )
              : Identifier.replaceIdentifier(identifiers, current.value, next)
          ).pipe(
            Effect.map((identifier) => ({ identifier, converged: null })),
            Effect.catchTags({
              // Another account holds the address. Or, for a user with no
              // email, a concurrent confirmation (a double submit) claimed it
              // for this user first: finish that change as this request's own.
              IdentifierTakenError: () =>
                Effect.gen(function* () {
                  const found = Option.isNone(current)
                    ? yield* Identifier.lookupIdentifier(identifiers, "email", newEmail)
                    : Option.none();
                  if (Option.isSome(found) && found.value.userId === user.id) {
                    return { identifier: found.value, converged: currentIdentifiers };
                  }
                  return yield* new AccountTokenError({ message: "Email already in use" });
                }),
              // The email of record changed between the read and the replace.
              // When the user now holds the confirmed address, a concurrent
              // confirmation (a double submit) made this change first: finish it
              // as this request's own. Otherwise refuse and keep the token, so
              // the user can confirm again.
              IdentifierNotFoundError: () =>
                Effect.gen(function* () {
                  const now = yield* identifiers.listByUser(user.id);
                  const found = now.find((id) => id.type === "email" && id.value === newEmail);
                  if (found !== undefined) return { identifier: found, converged: now };
                  return yield* new AccountTokenError({
                    message: "The account's email changed during the confirmation; try again",
                  });
                }),
            }),
          );
          if (outcome.converged === null)
            replaced = Option.map(current, (identifier) => identifier.id);
          else held = outcome.converged;
          confirmed = outcome.identifier;
        } else {
          confirmed = clash.value;
        }

        // The token proves ownership, so the confirmed address ends verified,
        // whichever write put it there: this user's earlier claim, a concurrent
        // confirmation, or a store that reports a row already holding it.
        // A concurrent delete may remove the identifier first; then refuse and
        // keep the token, so the user can confirm again.
        if (!confirmed.verified) {
          const verified = yield* identifiers.setVerified(confirmed.id, yield* DateTime.now);
          if (Option.isNone(verified)) {
            return yield* new AccountTokenError({
              message: "The account's email changed during the confirmation; try again",
            });
          }
        }

        // Release every other email identifier the user held. This also runs
        // when the new address is already this user's, so a retry after a
        // failed release converges instead of leaving a previous address
        // behind. The replaced identifier is skipped: it is gone, and a store
        // that keeps one email per user reuses its id for the new address.
        yield* Effect.forEach(
          Array.filter(
            held,
            (id) =>
              id.type === "email" && id.value !== newEmail && !Option.contains(replaced, id.id),
          ),
          (id) => identifiers.delete(id.id),
          { concurrency: 1, discard: true },
        );

        // Only `updatedAt` moves: a whole-record write of the user read above
        // would undo a ban or role change that landed since.
        const updated = yield* userOrNotFound(user.id)(
          users.updateProfile(user.id, { updatedAt: yield* DateTime.now }),
        );

        // Single-use.
        yield* store.delete(token);
        // A link, code or trusted device minted for the previous address of
        // record (a reset link, another change or a deletion token, a device
        // grant) must not outlive the change.
        yield* revokePendingGrants(eviction, user.id);
        if (eviction.trustedDevices !== undefined) {
          yield* eviction.trustedDevices.deleteByUserId(user.id);
        }

        if (revokeSessionsOnEmailChange) {
          yield* sessions.invalidateUserSessions(user.id);
        }

        if (config.notifyEmailChanged !== undefined) {
          yield* Effect.ignore(config.notifyEmailChanged({ user: updated, oldEmail, newEmail }));
        }

        return { user: updated };
      }),

      requestAccountDeletion: Effect.fn("AccountManagementService.requestAccountDeletion")(
        function* (userId: string) {
          yield* guardCurrentSession;
          const foundUser = yield* users.get(userId);
          if (Option.isNone(foundUser)) {
            return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
          }
          const user = foundUser.value;

          const token = yield* generateToken();
          const now = yield* DateTime.now;
          yield* store.create({
            token,
            userId,
            purpose: "delete-account",
            createdAt: now,
            expiresAt: DateTime.add(now, { milliseconds: deleteAccountExpiresIn }),
          });

          const email = Identifier.anyEmailValue(yield* identifiers.listByUser(userId));
          yield* config.sendDeleteAccountVerification({ user, email, token });

          return { token, expiresAt: DateTime.add(now, { milliseconds: deleteAccountExpiresIn }) };
        },
      ),

      confirmAccountDeletion: Effect.fn("AccountManagementService.confirmAccountDeletion")(
        function* (token: string) {
          const foundRecord = yield* store.get(token);
          if (Option.isNone(foundRecord) || foundRecord.value.purpose !== "delete-account") {
            return yield* new AccountTokenError({ message: "Invalid or expired token" });
          }
          const record = foundRecord.value;
          if (DateTime.isGreaterThan(yield* DateTime.now, record.expiresAt)) {
            yield* store.delete(token);
            return yield* new AccountTokenError({ message: "Token has expired" });
          }

          const foundUser = yield* users.get(record.userId);
          if (Option.isNone(foundUser)) {
            return yield* new Errors.UserNotFoundError({
              message: "User not found",
              userId: record.userId,
            });
          }
          const user = foundUser.value;

          // Refuse before anything is deleted, the app's data included.
          yield* ensureUserRemovable(purgeServices, user.id);

          // App-data cleanup while the user still exists (a failure aborts).
          if (config.beforeDelete !== undefined) {
            yield* config.beforeDelete(user);
          }

          // Credentials and tokens (this one included), sessions, identifiers,
          // and the user row last.
          yield* purgeUser(purgeServices, user.id);

          return { userId: user.id };
        },
      ),
    };
  });

/**
 * Provides {@link AccountDeletion}: the purge every account deletion runs,
 * over the stores present where it is built. It deletes the user's
 * credentials and tokens from every user-keyed store in the context (OAuth
 * links, passkeys, API keys, the multi-factor enrolment, trusted devices,
 * OIDC-provider tokens and consents, password-reset, email-verification and
 * account-management tokens), the unspent magic links and one-time codes
 * sent to the user's addresses, then the sessions, then the organization
 * memberships, then the identifiers, and the user row last. The last active
 * owner of an organization with other members is refused
 * (`LastOrganizationOwnerError`) before anything is deleted.
 * `UserService.deleteUser` delegates to it.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Option } from "effect"
 * import * as Auth from "@thomasfosterau/effect-auth"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 * import * as DateTime from "effect/DateTime"
 *
 * const ada = Testing.fixtureUser({ name: "Ada" })
 *
 * const program = Effect.gen(function* () {
 *   yield* (yield* Auth.User.UserServiceStore).update(ada)
 *   // Credentials are enrolled only on an account with a verified address.
 *   yield* (yield* Auth.Identifier.IdentifierStore).create(
 *     Auth.Identifier.makeIdentifier({
 *       userId: ada.id,
 *       type: "email",
 *       value: "ada@example.com",
 *       verified: true,
 *       now: DateTime.makeUnsafe(0),
 *     }),
 *   )
 *   const { key } = yield* (yield* Auth.ApiKey.ApiKeyService).create(ada.id)
 *   yield* (yield* Auth.User.UserService).deleteUser(ada.id)
 *   assert.ok(Option.isNone(yield* (yield* Auth.User.UserServiceStore).get(ada.id)))
 *   assert.deepEqual(yield* (yield* Auth.ApiKey.ApiKeyStore).listByUserId(ada.id), [])
 *   assert.equal((yield* (yield* Auth.ApiKey.ApiKeyService).verify(key)).valid, false)
 * })
 *
 * const sessions = Auth.SessionService.SessionService.layer(Testing.defaultSessionConfig).pipe(
 *   Layer.provideMerge(Layer.merge(Testing.memoryStores, Auth.Hooks.Hooks.Default)),
 * )
 * const services = Layer.mergeAll(
 *   Auth.User.UserService.layer(),
 *   Auth.ApiKey.ApiKeyService.layer().pipe(Layer.provideMerge(Auth.RateLimit.RateLimiter.layer())),
 * ).pipe(Layer.provideMerge(Auth.AccountManagement.accountDeletionLayer), Layer.provideMerge(sessions))
 *
 * await Effect.runPromise(program.pipe(Effect.provide(services)))
 * ```
 *
 * @since 0.5.0
 * @category layers
 */
export const accountDeletionLayer: Layer.Layer<
  AccountDeletion,
  never,
  UserServiceStore | Identifier.IdentifierStore | SessionService
> = Layer.effect(
  AccountDeletion,
  Effect.gen(function* () {
    const users = yield* UserServiceStore;
    const sessions = yield* SessionService;
    const purgeServices = definedKeys({
      ...(yield* userPurgeStores),
      identifiers: Option.some(yield* Identifier.IdentifierStore),
      revokeSessions: sessions.invalidateUserSessions,
      deleteUser: users.delete,
    });

    return {
      deleteUser: Effect.fn("AccountDeletion.deleteUser")((userId: string) =>
        purgeUser(purgeServices, userId),
      ),
    };
  }),
);
