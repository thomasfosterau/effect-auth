/**
 * Two-factor authentication with TOTP and backup codes: enrolment behind the
 * password, confirmed by a first TOTP code, and a pending challenge after the
 * first factor that a TOTP or backup code redeems for a session.
 *
 * @module multi-factor
 */

import * as CryptoProfile from "../CryptoProfile.ts";
import * as DateTime from "effect/DateTime";
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import { guardCurrentSession } from "../Impersonation.ts";
import { stampAuthentication } from "../Reauthentication.ts";
import { verifiedAccountGate } from "../VerifiedAccount.ts";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { Hex } from "effect/encoding";
import { Aead, Digest, Kdf, Mac, SecureRandom } from "effect/crypto";
import { optionalSecret } from "../OptionalSecretConfig.ts";
import type { TokenCipher } from "../Cipher.ts";
import * as Errors from "../Errors.ts";
import * as Obs from "../Observability.ts";
import { EmailPasswordStore, SecondFactorGate } from "../email/EmailPassword.ts";
import { Hooks, notifyAfter, reportAuthenticationFailure, type HookError } from "../Hooks.ts";
import { generateBase32Secret, generateOtpUri, verifyTotp, type TotpConfig } from "./Otp.ts";
import { PasswordHasher } from "../password/Password.ts";
import { storedPasswordVerifier } from "../password/DecoyVerify.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import * as RootSecret from "../RootSecret.ts";
import {
  atStoredDigest,
  constantTimeHashEqual,
  hashToken,
  lookupByToken,
  sha256TokenHasher,
  tokenDigests,
  tokenHasher,
  type TokenDigests,
} from "../TokenHash.ts";
import type * as Types from "../Types.ts";
import { UserStore } from "../UserStore.ts";
import { anyEmailValue, IdentifierStore } from "../Identifier.ts";
import { SessionService } from "../SessionService.ts";
import { randomBase64UrlToken } from "../RandomToken.ts";
import { lifetime } from "../Lifetime.ts";
import { evictionStores, revokePendingGrants } from "../Eviction.ts";
import { ssoSessionLinks } from "../SsoSessionLinks.ts";

/**
 * Two-factor error
 */
export class MultiFactorError extends Schema.TaggedError<
  MultiFactorError,
  { readonly brand: unique symbol }
>()("MultiFactorError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/**
 * `MultiFactorService.enable` on a user whose enrolment is already verified.
 * Re-enrolling would overwrite the record unverified and leave the account
 * without a second factor until (or unless) the new one is confirmed, so the
 * user removes the enrolment with `disable` first.
 */
export class MultiFactorAlreadyEnabledError extends Schema.TaggedError<
  MultiFactorAlreadyEnabledError,
  { readonly brand: unique symbol }
>()("MultiFactorAlreadyEnabledError", {
  message: Schema.String,
}) {}

/**
 * Persistent multi-factor state for a user.
 *
 * `backupCodes` holds sha256 hex digests of the (normalized) plaintext
 * codes — the plaintext is only ever returned once, at generation time.
 * `verified` stays `false` until the user confirms enrollment with a valid
 * TOTP code (unless `skipVerificationOnEnable` is set).
 */
export interface MultiFactorRecord {
  readonly userId: string;
  /** Base32-encoded TOTP secret */
  readonly secret: string;
  /** sha256 hex hashes of the remaining (unused) backup codes */
  readonly backupCodes: readonly string[];
  /** False until the first successful TOTP confirmation */
  readonly verified: boolean;
  readonly createdAt: DateTime.Utc;
  /**
   * The TOTP time-step counter of the last accepted code. Any code whose
   * matched counter is ≤ this value is a replay and must be rejected.
   * Stores must persist this field; absent means no code has been accepted yet.
   */
  readonly lastUsedCounter?: number;
}

/**
 * Storage interface for multi-factor records
 */
export class MultiFactorStore extends Context.Service<
  MultiFactorStore,
  {
    readonly get: (
      userId: string,
    ) => Effect.Effect<Option.Option<MultiFactorRecord>, Errors.AuthError>;
    readonly upsert: (
      record: MultiFactorRecord,
    ) => Effect.Effect<MultiFactorRecord, Errors.AuthError>;
    /**
     * Delete `userId`'s enrolment (secret and backup codes); a no-op when
     * they have none. The record is keyed by user id, so this is the store's
     * per-user delete: deleting a user calls it before the user row goes,
     * and the first proof of an address calls it too.
     */
    readonly delete: (userId: string) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Spend a TOTP time step: set `lastUsedCounter` to `counter` on
     * `userId`'s _verified_ record, but only while its `lastUsedCounter` is
     * absent or below `counter`, and resolve to whether it did. Must be one
     * compare-and-set (`UPDATE … WHERE last_used_counter IS NULL OR
     * last_used_counter < ? RETURNING`), so of two concurrent submissions of
     * one code only one is accepted, and it never recreates a record a
     * concurrent `delete` removed.
     */
    readonly useTotpCounter: (
      userId: string,
      counter: number,
    ) => Effect.Effect<boolean, Errors.AuthError>;
    /**
     * Spend a backup code: remove `codeHash` from `userId`'s
     * _verified_ record and resolve to whether this call removed it. Must be
     * atomic (a compare-and-set on the stored list, retried when a
     * concurrent change to another code moved it), so of two concurrent
     * redemptions of one code only one gets `true`, and it never recreates a
     * record a concurrent `delete` removed.
     */
    readonly useBackupCode: (
      userId: string,
      codeHash: string,
    ) => Effect.Effect<boolean, Errors.AuthError>;
    /**
     * Confirm `userId`'s enrolment: mark the record verified and set
     * `lastUsedCounter` to `counter`, but only while it is still unverified
     * and still holds `secret` (the stored, sealed form `confirmEnable`
     * checked the code against), and resolve to whether it did. One
     * compare-and-set (`UPDATE … WHERE verified = 0 AND secret = ? RETURNING`),
     * so a code never confirms an enrolment that was replaced meanwhile, and a
     * verified one is never written again.
     */
    readonly confirm: (
      userId: string,
      secret: string,
      counter: number,
    ) => Effect.Effect<boolean, Errors.AuthError>;
    /**
     * Replace the backup codes of `userId`'s _verified_ record with
     * `codeHashes`, touching no other field, and resolve to whether there was
     * one. Never a whole-record write, so a concurrent spend of a TOTP step
     * survives it, and it never recreates a deleted enrolment.
     */
    readonly replaceBackupCodes: (
      userId: string,
      codeHashes: ReadonlyArray<string>,
    ) => Effect.Effect<boolean, Errors.AuthError>;
    /**
     * Replace the sealed TOTP secret of `userId`'s _verified_ record with
     * `secret`, but only while it still holds `expected`, touching no other
     * field, and resolve to whether it did. One compare-and-set
     * (`UPDATE … WHERE verified = 1 AND secret = ? RETURNING`), so resealing
     * a secret after a rotation of the root secret never overwrites a
     * re-enrolment and never recreates a deleted enrolment.
     */
    readonly resealSecret: (
      userId: string,
      expected: string,
      secret: string,
    ) => Effect.Effect<boolean, Errors.AuthError>;
  }
>()("@effect-auth/MultiFactorStore") {}

/**
 * Short-lived "password OK, awaiting second factor" state created by
 * `beginChallenge` and redeemed (one-time) by `verifyTotp`/`verifyBackupCode`.
 */
export interface PendingMultiFactor {
  readonly token: string;
  readonly userId: string;
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
}

/**
 * Storage interface for pending multi-factor challenges.
 *
 * `recordFailedAttempt` counts one code submitted against a challenge and
 * resolves to the count so far, this one included. `MultiFactorService` calls
 * it for a challenge it just read *before* it checks the code, refuses
 * the code uncompared once the count passes `MultiFactorConfig.maxFailedAttempts`,
 * and deletes the challenge on a wrong code that reaches it; a correct code
 * spends the challenge, so only wrong ones are left counted. It must be a
 * single atomic increment (the SQL store's is an
 * `INSERT … ON CONFLICT … DO UPDATE … RETURNING`): two concurrent calls must
 * never resolve to the same count, or a burst of guesses would all be
 * compared under the cap. `delete` removes the challenge and its count.
 * */
export class PendingMultiFactorStore extends Context.Service<
  PendingMultiFactorStore,
  {
    readonly create: (
      pending: PendingMultiFactor,
    ) => Effect.Effect<PendingMultiFactor, Errors.AuthError>;
    readonly get: (
      token: string,
    ) => Effect.Effect<Option.Option<PendingMultiFactor>, Errors.AuthError>;
    readonly recordFailedAttempt: (token: string) => Effect.Effect<number, Errors.AuthError>;
    /**
     * Atomically take the record for `token`: delete it and return it (dropping its failed-attempt count too), or
     * return `None` when there is none. Of two concurrent callers
     * passing the same challenge token, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (
      token: string,
    ) => Effect.Effect<Option.Option<PendingMultiFactor>, Errors.AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Delete every pending challenge of `userId`, with their counts; a no-op
     * when they have none. `beginChallenge` calls it before it creates a new
     * one, so a user has at most one live challenge.
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/PendingMultiFactorStore") {}

/**
 * Two-factor service configuration
 */
export interface MultiFactorConfig {
  /** Issuer name embedded in the otpauth:// URI (e.g. your app name) */
  readonly issuer: string;
  /** TOTP parameters (period/digits/algorithm/window). Default: RFC 6238 defaults */
  readonly totp?: TotpConfig;
  /** Number of backup codes to generate (default: 10) */
  readonly backupCodeCount?: number;
  /** Lifetime of a pending challenge (a number is milliseconds; default `"5 minutes"`) */
  readonly pendingExpiresIn?: Duration.Input;
  /**
   * Wrong codes (TOTP and backup codes together) one pending challenge
   * accepts before it is deleted (default: 5). The attempt that reaches the
   * cap, and every later one against the same token, answers exactly as a
   * wrong code does, so a caller cannot tell a capped challenge from a wrong
   * code; the user signs in again for a fresh challenge.
   */
  readonly maxFailedAttempts?: number;
  /**
   * Mark the record verified immediately on enable, skipping the
   * `confirmEnable` TOTP confirmation step (default: false).
   */
  readonly skipVerificationOnEnable?: boolean;
  /**
   * How the base32 TOTP `secret` in {@link MultiFactorStore} is encrypted at
   * rest; it always is, bound to its user. By default the key is derived from
   * the {@link RootSecret.RootSecret}. Pass `{ secret }` to derive it from an
   * override secret instead (ciphertexts written under it before still
   * open), or `{ cipher }` for a custom {@link TokenCipher} (envelope
   * encryption, HSM-backed keys, etc.). A secret stored as plaintext before
   * encryption was on still reads.
   *
   * Backup codes are peppered with the root secret and are unaffected.
   */
  readonly encryptSecret?:
    | { readonly secret: Redacted.Redacted }
    | { readonly cipher: TokenCipher };
}

/**
 * Result of enabling multi-factor: the secret and backup codes are returned
 * in plaintext exactly once — show them to the user, then discard.
 */
export interface MultiFactorEnableResult {
  /** Base32-encoded TOTP secret */
  readonly secret: string;
  /** otpauth:// URI for QR code generation */
  readonly totpUri: string;
  /** Plaintext single-use backup codes (shown once) */
  readonly backupCodes: readonly string[];
}

/**
 * A pending second-factor challenge handed back to the caller.
 */
export interface MultiFactorChallenge {
  readonly token: string;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Result of redeeming a pending challenge with a valid second factor.
 */
export interface MultiFactorVerifyResult {
  readonly userId: string;
  readonly session: Types.Session;
  /** The raw session token, the credential the client presents; `session.id` is its digest. */
  readonly token: string;
}

/** Options for completing a second-factor challenge: attributes for the session it issues. */
export interface MultiFactorVerifyOptions {
  readonly sessionAttributes?: Types.Attributes;
}

/**
 * Two-factor authentication service
 */
export class MultiFactorService extends Context.Service<
  MultiFactorService,
  {
    /**
     * Enable multi-factor for a user. Verifies the user's password, generates a
     * TOTP secret plus backup codes, and stores the record (unverified unless
     * `skipVerificationOnEnable`). Returns the plaintext secret, otpauth:// URI
     * (labelled with the user's email) and plaintext backup codes — shown once.
     *
     * Fails with `MultiFactorAlreadyEnabledError` when the user already has a
     * verified enrolment, which stays in force: `disable` it first. An
     * unverified one (an enrolment never confirmed) is replaced.
     */
    readonly enable: (
      userId: string,
      password: string,
    ) => Effect.Effect<
      MultiFactorEnableResult,
      | MultiFactorError
      | MultiFactorAlreadyEnabledError
      | Errors.InvalidCredentialsError
      | Errors.HashingError
      | Errors.AuthError
      | Errors.UserNotFoundError
      | Errors.ImpersonationForbiddenError
      | Errors.UnverifiedAccountError
      | HookError
    >;

    /**
     * Confirm enrollment with a TOTP code generated from the stored secret.
     * Marks the record verified; multi-factor is only enforced once verified.
     * Fails with `MultiFactorAlreadyEnabledError` once the enrolment is
     * verified, so it is never a way to test codes or reopen a spent time
     * step. It fires `beforeAuthenticate` before checking the code, like a
     * second-factor redemption.
     */
    readonly confirmEnable: (
      userId: string,
      code: string,
    ) => Effect.Effect<
      void,
      | MultiFactorError
      | MultiFactorAlreadyEnabledError
      | Errors.HashingError
      | Errors.AuthError
      | Errors.ImpersonationForbiddenError
      | HookError
    >;

    /**
     * Disable multi-factor after re-verifying the user's password, and revoke
     * every trusted device of the user (`TrustedDeviceStore`, when present)
     * and every pending grant (reset links, email-change and deletion tokens,
     * unexchanged OIDC codes, device grants, one-time tokens).
     */
    readonly disable: (
      userId: string,
      password: string,
    ) => Effect.Effect<
      void,
      | Errors.InvalidCredentialsError
      | Errors.HashingError
      | Errors.AuthError
      | Errors.ImpersonationForbiddenError
      | HookError
    >;

    /**
     * Whether the user has a verified multi-factor record.
     */
    readonly isEnabled: (userId: string) => Effect.Effect<boolean, Errors.AuthError>;

    /**
     * Start a second-factor challenge for a user whose first factor (e.g.
     * password) already checked out. Returns a one-time pending token to be
     * redeemed with `verifyTotp` or `verifyBackupCode`. The user's older
     * pending challenges are deleted first, so only the newest is live.
     */
    readonly beginChallenge: (
      userId: string,
    ) => Effect.Effect<MultiFactorChallenge, MultiFactorError | Errors.AuthError>;

    /**
     * Redeem a pending challenge with a TOTP code. On success the pending
     * token is consumed (one-time use) and a session is created.
     */
    readonly verifyTotp: (
      pendingToken: string,
      code: string,
      options?: MultiFactorVerifyOptions,
    ) => Effect.Effect<
      MultiFactorVerifyResult,
      MultiFactorError | Errors.HashingError | Errors.AuthError | HookError
    >;

    /**
     * Check a TOTP code against the user's verified enrolment without a
     * challenge or a session, for re-authentication
     * (`ReauthenticationService`). It fires `beforeAuthenticate`
     * (`second-factor`) first, so the per-account bucket bounds guesses, and
     * spends the code's time step, so a code is accepted once whatever it
     * was used for.
     */
    readonly verifyTotpCode: (
      userId: string,
      code: string,
    ) => Effect.Effect<void, MultiFactorError | Errors.HashingError | Errors.AuthError | HookError>;

    /**
     * Redeem a pending challenge with a backup code. The matched code is
     * removed from the record (single use) and a session is created.
     */
    readonly verifyBackupCode: (
      pendingToken: string,
      code: string,
      options?: MultiFactorVerifyOptions,
    ) => Effect.Effect<MultiFactorVerifyResult, MultiFactorError | Errors.AuthError | HookError>;

    /**
     * Replace all backup codes of a verified enrolment after re-verifying the
     * user's password. Returns the new plaintext codes (shown once); old codes
     * are invalidated.
     */
    readonly regenerateBackupCodes: (
      userId: string,
      password: string,
    ) => Effect.Effect<
      readonly string[],
      | MultiFactorError
      | Errors.InvalidCredentialsError
      | Errors.HashingError
      | Errors.AuthError
      | Errors.ImpersonationForbiddenError
      | HookError
    >;
  }
>()("@effect-auth/MultiFactorService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: MultiFactorConfig) =>
    Layer.effect(MultiFactorService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));

  /**
   * Construct a Layer from environment variables via {@link multiFactorConfig}.
   *
   * Required env vars: `TWO_FACTOR_ISSUER`.
   * Optional: `TWO_FACTOR_ENCRYPT_SECRET`.
   */
  static readonly layerFromEnv = Layer.effect(
    MultiFactorService,
    Effect.gen(function* () {
      const cfg = yield* multiFactorConfig;
      return yield* make({
        issuer: cfg.issuer,
        ...(cfg.encryptSecret !== undefined && { encryptSecret: cfg.encryptSecret }),
      });
    }),
  ).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Effect `Config` for {@link MultiFactorConfig}.
 *
 * Required env vars: `TWO_FACTOR_ISSUER`.
 * Optional: `TWO_FACTOR_ENCRYPT_SECRET`.
 */
export const multiFactorConfig = Config.all({
  issuer: Config.String("TWO_FACTOR_ISSUER"),
  encryptSecret: optionalSecret("TWO_FACTOR_ENCRYPT_SECRET").pipe(
    Config.map((secret) =>
      Option.getOrUndefined(Option.map(secret, (value) => ({ secret: value }) as const)),
    ),
  ),
});

/** The answer to a wrong TOTP code, and to any code against an unknown challenge. */
const invalidTotpCode = "Invalid multi-factor code";

/** The answer to a wrong backup code, and to any code against an unknown challenge. */
const invalidBackupCode = "Invalid backup code";

/**
 * Normalize a backup code for hashing/comparison (strip separators and
 * whitespace, lowercase) so `xxxxx-xxxxx` and `xxxxxxxxxx` both match.
 */
const normalizeBackupCode = (code: string): string => code.replace(/[\s-]/g, "").toLowerCase();

/**
 * The unkeyed SHA-256 hex digest of a normalized backup code: the form codes
 * were stored in before they were peppered, still accepted on redemption.
 */
export const hashBackupCode = (code: string): Effect.Effect<string, never, Digest.Digest> =>
  hashToken(normalizeBackupCode(code));

/**
 * Find the index of a backup-code hash using timing-safe comparison.
 * Scans the full list (no early exit) to avoid leaking the match position.
 */
const findBackupCodeIndex = (hashes: readonly string[], candidateHash: string): number =>
  Array.reduce(hashes, -1, (match, hash, index) =>
    constantTimeHashEqual(hash, candidateHash) && match === -1 ? index : match,
  );

/**
 * `store` keyed by the digest of each pending token, so the store never holds
 * the raw token that stands for an already-verified password.
 */
const hashedPendingStore = (
  store: typeof PendingMultiFactorStore.Service,
  hash: (token: string) => Effect.Effect<string>,
  digests: TokenDigests,
): typeof PendingMultiFactorStore.Service => ({
  create: (pending) =>
    Effect.flatMap(hash(pending.token), (token) => store.create({ ...pending, token })),
  get: lookupByToken(digests, store.get),
  recordFailedAttempt: (token) =>
    atStoredDigest(digests, store.get, store.recordFailedAttempt)(token),
  consume: lookupByToken(digests, store.consume),
  delete: (token) => atStoredDigest(digests, store.get, store.delete)(token),
  deleteByUserId: store.deleteByUserId,
});

/** Trace a second-factor verification and count its outcome. */
const observeVerification =
  (type: "totp" | "backup-code") =>
  <A, E, R>(self: Effect.Effect<A, E, R>) =>
    self.pipe(
      Effect.withSpan(Obs.spanNames.twoFactorVerify, { attributes: { type } }),
      Effect.tap(() => Obs.recordMultiFactorVerification(type, "success")),
      Effect.tapError(() => Obs.recordMultiFactorVerification(type, "failure")),
    );

/**
 * Create a multi-factor service
 */
export const make = (
  config: MultiFactorConfig,
): Effect.Effect<
  typeof MultiFactorService.Service,
  never,
  | MultiFactorStore
  | PendingMultiFactorStore
  | EmailPasswordStore
  | IdentifierStore
  | PasswordHasher
  | UserStore
  | SessionService
  | Hooks
  | SecureRandom.SecureRandom
  | Aead.Aead
  | Digest.Digest
  | Kdf.Kdf
  | Mac.Mac
  | RootSecret.RootSecret
> =>
  Effect.gen(function* () {
    const backupCodeCount = config.backupCodeCount ?? 10;
    const pendingExpiresIn = yield* lifetime(
      "MultiFactorConfig.pendingExpiresIn",
      "5 minutes",
      config.pendingExpiresIn,
    );
    const skipVerificationOnEnable = config.skipVerificationOnEnable ?? false;

    const sealer = yield* RootSecret.sealerFor("totp-secret", config.encryptSecret);
    const openSecret = (stored: string, userId: string) =>
      sealer.openWithStatus?.(stored, userId) ??
      Effect.map(sealer.open(stored, userId), (plaintext) => ({ plaintext, stale: false }));
    // A secret that opened under a previous root secret (or in an older
    // format) moves to the current key once its owner has proved a code. The
    // sign-in never waits on it: a failure is logged and the next one retries.
    const resealStale = (userId: string, stored: string, plaintext: string) =>
      sealer.seal(plaintext, userId).pipe(
        Effect.flatMap((sealed) => store.resealSecret(userId, stored, sealed)),
        Effect.tapError((error) =>
          Effect.logWarning("Resealing a TOTP secret failed", error.message),
        ),
        Effect.ignore,
      );
    const digestToken = yield* tokenHasher;
    const sha256Token = yield* sha256TokenHasher;
    const pepper = yield* RootSecret.pepperHasher;
    const pepperCandidates = yield* RootSecret.pepperCandidates;
    const hashBackup = (code: string): Effect.Effect<string> => pepper(normalizeBackupCode(code));
    const legacyHashBackup = (code: string): Effect.Effect<string> =>
      sha256Token(normalizeBackupCode(code));

    const store = yield* MultiFactorStore;
    const pendingStore = hashedPendingStore(
      yield* PendingMultiFactorStore,
      digestToken,
      yield* tokenDigests,
    );
    const emailPasswordStore = yield* EmailPasswordStore;
    // Through `MultiAlgorithmVerifier` when present, so a hash written by a
    // previous hasher still verifies after a switch.
    const passwordHasher = yield* PasswordHasher;
    yield* CryptoProfile.requirePasswordHasher(passwordHasher);
    const verifyStoredPassword = yield* storedPasswordVerifier(passwordHasher);
    const userStore = yield* UserStore;
    const identifierStore = yield* IdentifierStore;
    const requireVerifiedAccount = yield* verifiedAccountGate;
    const sessionManager = yield* SessionService;
    const hooks = yield* Hooks;
    const reportFailure = reportAuthenticationFailure(hooks);
    const crypto = yield* SecureRandom.SecureRandom;
    const eviction = yield* evictionStores;
    const ssoLinks = yield* ssoSessionLinks();
    const maxFailedAttempts = config.maxFailedAttempts ?? 5;

    /**
     * Count a code against its pending challenge before it is checked,
     * so concurrent guesses each get their own count and at most
     * `maxFailedAttempts` are ever compared. Past the cap the challenge is
     * deleted and the code refused uncompared, with the method's own
     * wrong-code message. Resolves to the count for {@link rejectCode}.
     */
    const countAttempt = (pendingToken: string, message: string) =>
      Effect.gen(function* () {
        const attempts = yield* pendingStore.recordFailedAttempt(pendingToken);
        if (attempts > maxFailedAttempts) {
          yield* pendingStore.delete(pendingToken);
          return yield* new MultiFactorError({ message });
        }
        // A concurrent code may have capped (or spent) the challenge between
        // the read and the count, and `delete` drops the count with it, so a
        // count taken after that starts again from 1. The challenge must
        // still be there; if not, drop the stray count and refuse.
        if (Option.isNone(yield* pendingStore.get(pendingToken))) {
          yield* pendingStore.delete(pendingToken);
          return yield* new MultiFactorError({ message });
        }

        return attempts;
      });

    /**
     * Refuse a wrong code, deleting the challenge when its count (from
     * {@link countAttempt}) reached `maxFailedAttempts`, with the method's
     * own wrong-code message.
     */
    /**
     * Tell the hooks that a challenge, which only a correct first factor
     * earns, saw a wrong or reused code or was redeemed late.
     */
    const secondFactorFailed = (userId: string, method: "totp" | "backup-code") =>
      notifyAfter(hooks.afterSecondFactorFailure, { userId, method });

    const rejectCode = (pendingToken: string, attempts: number, message: string) =>
      Effect.gen(function* () {
        if (attempts >= maxFailedAttempts) yield* pendingStore.delete(pendingToken);
        return yield* new MultiFactorError({ message });
      });

    /**
     * Run the `beforeAuthenticate` gate for a second-factor redemption by
     * the challenge's user, before the code is checked, so lockout and rate
     * limits count attempts per user across challenges.
     */
    const authenticate = (userId: string) =>
      hooks.beforeAuthenticate({
        method: "second-factor",
        identifier: { type: "user", value: userId },
        userId,
      });

    /**
     * The TOTP counter `code` matches under the enrolment's sealed secret,
     * after the gate counts the attempt; a miss fails as a wrong code.
     */
    const matchTotpCode = Effect.fn("MultiFactorService.matchTotpCode")(function* (
      userId: string,
      sealedSecret: string,
      code: string,
    ) {
      yield* authenticate(userId);
      const plainSecret = yield* sealer.open(sealedSecret, userId);
      const matchedCounter = yield* verifyTotp(code, plainSecret, config.totp);
      if (Option.isNone(matchedCounter)) {
        return yield* new MultiFactorError({ message: invalidTotpCode });
      }

      return matchedCounter.value;
    });

    /**
     * Generate a cryptographically secure pending-challenge token
     */
    const generatePendingToken = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    /**
     * Generate a single plaintext backup code: 10 crypto-random hex characters
     * formatted as `xxxxx-xxxxx`.
     */
    const generateBackupCode = (): Effect.Effect<string> =>
      crypto.randomBytes(5).pipe(
        Effect.map((bytes) => {
          const raw = Hex.encode(bytes);
          return `${raw.slice(0, 5)}-${raw.slice(5)}`;
        }),
      );

    /**
     * Verify the user's password against the hash held by the email/password
     * store. Fails with InvalidCredentialsError on mismatch or missing hash.
     */
    const verifyPassword = (userId: string, password: string) =>
      Effect.gen(function* () {
        // A re-authentication is a password guess like any sign-in, so the
        // lockout, captcha and rate-limit plugins see it.
        yield* hooks.beforeAuthenticate({
          method: "email-password",
          identifier: { type: "user", value: userId },
          userId,
        });
        const foundPasswordHash = yield* emailPasswordStore.getPasswordHash(userId);
        if (Option.isNone(foundPasswordHash)) {
          return yield* new Errors.InvalidCredentialsError({
            message: "Invalid password",
          });
        }
        const passwordHash = foundPasswordHash.value;

        const isValid = yield* verifyStoredPassword(password, passwordHash);
        if (!isValid) {
          return yield* new Errors.InvalidCredentialsError({
            message: "Invalid password",
          });
        }
        return yield* Effect.void;
      });

    /**
     * Resolve a pending challenge token, enforcing expiry. Expired tokens are
     * deleted eagerly; the token itself is only consumed on successful
     * verification (see verifyTotp/verifyBackupCode). An unknown token fails
     * with `invalidCode`, the method's wrong-code message, because a
     * challenge deleted at the attempt cap is unknown from then on and must
     * answer as a wrong code does. An unknown or expired token names no
     * user, so it fires the gate unkeyed before failing, for the per-IP
     * limit.
     */
    const resolvePending = (
      pendingToken: string,
      invalidCode: string,
      method: "totp" | "backup-code",
    ) =>
      Effect.gen(function* () {
        const foundPending = yield* pendingStore.get(pendingToken);
        if (Option.isNone(foundPending)) {
          yield* hooks.beforeAuthenticate({ method: "second-factor" });
          return yield* new MultiFactorError({ message: invalidCode });
        }
        const pending = foundPending.value;

        if (DateTime.isGreaterThan(yield* DateTime.now, pending.expiresAt)) {
          yield* pendingStore.delete(pendingToken);
          yield* hooks.beforeAuthenticate({ method: "second-factor" });
          yield* secondFactorFailed(pending.userId, method);
          return yield* new MultiFactorError({
            message: "Two-factor challenge token has expired",
          });
        }

        return pending;
      });

    /**
     * Spend a pending challenge once its code has passed. The challenge
     * is taken with the store's atomic `consume`, so of concurrent
     * redemptions of one challenge only one creates a session; the others
     * answer as a wrong code does.
     */
    const consumePending = (pendingToken: string, invalidCode: string) =>
      Effect.gen(function* () {
        const foundSpent = yield* pendingStore.consume(pendingToken);
        if (Option.isNone(foundSpent)) return yield* new MultiFactorError({ message: invalidCode });

        const spent = foundSpent.value;
        return spent;
      });

    /** Spend the challenge, then issue the session its second factor earned. */
    const redeemPending = (
      pendingToken: string,
      userId: string,
      invalidCode: string,
      method: "totp" | "backup-code",
      options?: MultiFactorVerifyOptions,
    ) =>
      Effect.gen(function* () {
        yield* consumePending(pendingToken, invalidCode);
        const ssoLink = yield* ssoLinks.fromChallenge(pendingToken);
        if (Option.exists(ssoLink, (link) => link.endedAt !== undefined)) {
          return yield* new MultiFactorError({
            message: "The identity provider ended this sign-in; start again",
          });
        }
        const { session, token } = yield* sessionManager.createSession(
          userId,
          stampAuthentication(options?.sessionAttributes ?? {}, [method]),
        );
        if (Option.isSome(ssoLink)) yield* ssoLinks.toSession(ssoLink.value, session);

        return { userId, session, token } satisfies MultiFactorVerifyResult;
      });

    /**
     * Load the verified multi-factor record for a user, failing if multi-factor
     * is not (fully) enabled.
     */
    const getVerifiedRecord = (userId: string) =>
      Effect.gen(function* () {
        const foundRecord = yield* store.get(userId);
        if (Option.isNone(foundRecord) || !foundRecord.value.verified) {
          return yield* new MultiFactorError({
            message: "Two-factor authentication is not enabled for this user",
          });
        }

        return foundRecord.value;
      });

    return {
      enable: Effect.fn("MultiFactorService.enable")(function* (userId: string, password: string) {
        yield* guardCurrentSession;
        yield* requireVerifiedAccount(userId);
        yield* verifyPassword(userId, password);

        const existing = yield* store.get(userId);
        if (Option.exists(existing, (record) => record.verified)) {
          return yield* new MultiFactorAlreadyEnabledError({
            message: "Two-factor authentication is already enabled; disable it first",
          });
        }

        // The otpauth:// label is the user's email
        const foundUser = yield* userStore.get(userId);
        if (Option.isNone(foundUser)) {
          return yield* new Errors.UserNotFoundError({ message: "User not found", userId });
        }
        const user = foundUser.value;

        const secret = yield* generateBase32Secret(crypto);
        const storedSecret = yield* sealer.seal(secret, userId);

        const backupCodes = yield* Effect.all(
          globalThis.Array.from({ length: backupCodeCount }, () => generateBackupCode()),
          { concurrency: 1 },
        );

        const record: MultiFactorRecord = {
          userId,
          secret: storedSecret,
          backupCodes: yield* Effect.forEach(backupCodes, hashBackup, { concurrency: "unbounded" }),
          verified: skipVerificationOnEnable,
          createdAt: yield* DateTime.now,
        };

        yield* store.upsert(record);
        if (skipVerificationOnEnable) {
          yield* notifyAfter(hooks.afterMultiFactorChange, {
            userId,
            kind: "totp",
            change: "added",
          });
        }

        const totp = config.totp;
        // otpauth URI label: prefer the user's email identifier for a
        // recognizable authenticator entry; fall back to name, then id.
        const label =
          Option.getOrUndefined(anyEmailValue(yield* identifierStore.listByUser(user.id))) ??
          user.name ??
          user.id;
        const totpUri = yield* Effect.fromResult(
          generateOtpUri({
            type: "totp",
            label,
            issuer: config.issuer,
            secret, // always use plaintext for URI generation
            ...(totp?.period !== undefined && { period: totp.period }),
            ...(totp?.digits !== undefined && { digits: totp.digits }),
            ...(totp?.algorithm !== undefined && { algorithm: totp.algorithm }),
          }),
        ).pipe(
          Effect.mapError(
            (error) =>
              new MultiFactorError({ message: "Failed to generate otpauth URI", cause: error }),
          ),
        );

        return {
          secret, // always return plaintext secret
          totpUri,
          backupCodes,
        } satisfies MultiFactorEnableResult;
      }, reportFailure),

      confirmEnable: Effect.fn("MultiFactorService.confirmEnable")(function* (
        userId: string,
        code: string,
      ) {
        yield* guardCurrentSession;
        const foundRecord = yield* store.get(userId);
        if (Option.isNone(foundRecord)) {
          return yield* new MultiFactorError({
            message: "Two-factor authentication has not been set up for this user",
          });
        }
        const record = foundRecord.value;
        if (record.verified) {
          return yield* new MultiFactorAlreadyEnabledError({
            message: "Two-factor authentication is already enabled",
          });
        }

        const matchedCounter = yield* matchTotpCode(userId, record.secret, code);

        // Only the enrolment the code was checked against, and only while it
        // is unverified: a concurrent re-enable or confirmation wins.
        const confirmed = yield* store.confirm(userId, record.secret, matchedCounter);
        if (!confirmed) return yield* new MultiFactorError({ message: invalidTotpCode });
        return yield* notifyAfter(hooks.afterMultiFactorChange, {
          userId,
          kind: "totp",
          change: "added",
        });
      }, reportFailure),

      disable: Effect.fn("MultiFactorService.disable")(function* (
        userId: string,
        password: string,
      ) {
        yield* guardCurrentSession;
        yield* verifyPassword(userId, password);
        yield* store.delete(userId);
        // A device trusted under this enrolment must not skip a later one.
        if (eviction.trustedDevices !== undefined) {
          yield* eviction.trustedDevices.deleteByUserId(userId);
        }
        // A link or code minted while the factor guarded the account would
        // otherwise outlive it.
        yield* revokePendingGrants(eviction, userId);
        yield* notifyAfter(hooks.afterMultiFactorChange, {
          userId,
          kind: "totp",
          change: "removed",
        });
      }, reportFailure),

      isEnabled: Effect.fn("MultiFactorService.isEnabled")(function* (userId: string) {
        const record = yield* store.get(userId);

        return Option.exists(record, (found) => found.verified);
      }),

      beginChallenge: Effect.fn("MultiFactorService.beginChallenge")((userId: string) =>
        Effect.gen(function* () {
          // Only users with a verified record can be challenged
          yield* getVerifiedRecord(userId);
          // One live challenge per user: an older one is no longer redeemable.
          yield* pendingStore.deleteByUserId(userId);

          const token = yield* generatePendingToken();

          const pending: PendingMultiFactor = {
            token,
            userId,
            createdAt: yield* DateTime.now,
            expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: pendingExpiresIn }),
          };

          yield* pendingStore.create(pending);

          return {
            token,
            expiresAt: pending.expiresAt,
          } satisfies MultiFactorChallenge;
        }).pipe(
          Effect.withSpan(Obs.spanNames.twoFactorChallenge),
          Effect.tap(() => Obs.recordMultiFactorChallenge),
        ),
      ),

      verifyTotp: Effect.fn("MultiFactorService.verifyTotp")(
        (pendingToken: string, code: string, options?: MultiFactorVerifyOptions) =>
          Effect.gen(function* () {
            const pending = yield* resolvePending(pendingToken, invalidTotpCode, "totp");
            yield* authenticate(pending.userId);
            const record = yield* getVerifiedRecord(pending.userId);
            const attempts = yield* countAttempt(pendingToken, invalidTotpCode);

            const opened = yield* openSecret(record.secret, pending.userId);
            const matchedCounter = yield* verifyTotp(code, opened.plaintext, config.totp);
            if (Option.isNone(matchedCounter)) {
              yield* secondFactorFailed(pending.userId, "totp");
              return yield* rejectCode(pendingToken, attempts, invalidTotpCode);
            }

            // Reject replays: a code whose matched counter has already been used.
            if (
              record.lastUsedCounter !== undefined &&
              matchedCounter.value <= record.lastUsedCounter
            ) {
              yield* secondFactorFailed(pending.userId, "totp");
              return yield* new MultiFactorError({
                message: "Multi-factor code has already been used",
              });
            }

            // Spend the time step with one compare-and-set before the session
            // is created: of concurrent submissions of the same code,
            // across challenges too, only one passes.
            if (!(yield* store.useTotpCounter(pending.userId, matchedCounter.value))) {
              yield* secondFactorFailed(pending.userId, "totp");
              return yield* new MultiFactorError({
                message: "Multi-factor code has already been used",
              });
            }

            if (opened.stale) {
              yield* resealStale(pending.userId, record.secret, opened.plaintext);
            }

            return yield* redeemPending(
              pendingToken,
              pending.userId,
              invalidTotpCode,
              "totp",
              options,
            );
          }).pipe(reportFailure, observeVerification("totp")),
      ),

      verifyTotpCode: Effect.fn("MultiFactorService.verifyTotpCode")(function* (
        userId: string,
        code: string,
      ) {
        const record = yield* getVerifiedRecord(userId);
        const counter = yield* matchTotpCode(userId, record.secret, code);
        // The time step is spent as a redemption spends it, so a code that
        // re-authenticated never signs in, nor the reverse.
        const fresh = record.lastUsedCounter === undefined || counter > record.lastUsedCounter;
        if (!fresh || !(yield* store.useTotpCounter(userId, counter))) {
          return yield* new MultiFactorError({
            message: "Multi-factor code has already been used",
          });
        }
        return yield* Effect.void;
      }, reportFailure),

      verifyBackupCode: Effect.fn("MultiFactorService.verifyBackupCode")(
        (pendingToken: string, code: string, options?: MultiFactorVerifyOptions) =>
          Effect.gen(function* () {
            const pending = yield* resolvePending(pendingToken, invalidBackupCode, "backup-code");
            yield* authenticate(pending.userId);
            const record = yield* getVerifiedRecord(pending.userId);
            const attempts = yield* countAttempt(pendingToken, invalidBackupCode);

            // Peppered under the current secret first, then under each previous
            // one; codes stored before the pepper still redeem under their
            // unkeyed digest. Every digest is computed, whichever matches.
            const candidates = [
              ...(yield* pepperCandidates(normalizeBackupCode(code))),
              yield* legacyHashBackup(code),
            ];
            const index = Array.reduce(candidates, -1, (found, candidate) => {
              const at = findBackupCodeIndex(record.backupCodes, candidate);
              return found === -1 ? at : found;
            });
            if (index === -1) {
              yield* secondFactorFailed(pending.userId, "backup-code");
              return yield* rejectCode(pendingToken, attempts, invalidBackupCode);
            }

            // Spend the code atomically: of concurrent redemptions of
            // one code, across challenges too, only one passes.
            const storedHash = record.backupCodes[index];
            if (
              storedHash === undefined ||
              !(yield* store.useBackupCode(pending.userId, storedHash))
            ) {
              yield* secondFactorFailed(pending.userId, "backup-code");
              return yield* new MultiFactorError({ message: invalidBackupCode });
            }

            return yield* redeemPending(
              pendingToken,
              pending.userId,
              invalidBackupCode,
              "backup-code",
              options,
            );
          }).pipe(reportFailure, observeVerification("backup-code")),
      ),

      regenerateBackupCodes: Effect.fn("MultiFactorService.regenerateBackupCodes")(function* (
        userId: string,
        password: string,
      ) {
        yield* guardCurrentSession;
        yield* verifyPassword(userId, password);
        yield* getVerifiedRecord(userId);

        const backupCodes = yield* Effect.all(
          globalThis.Array.from({ length: backupCodeCount }, () => generateBackupCode()),
          { concurrency: 1 },
        );

        // Only the codes, only on a verified enrolment that still exists: a
        // concurrent spend or `disable` is never undone.
        const replaced = yield* store.replaceBackupCodes(
          userId,
          yield* Effect.forEach(backupCodes, hashBackup, { concurrency: "unbounded" }),
        );
        if (!replaced) {
          return yield* new MultiFactorError({
            message: "Two-factor authentication is not enabled for this user",
          });
        }
        yield* notifyAfter(hooks.afterMultiFactorChange, {
          userId,
          kind: "backup-codes",
          change: "regenerated",
        });

        return backupCodes;
      }, reportFailure),
    };
  });

/**
 * Provides the {@link SecondFactorGate} seam so password sign-in returns a
 * multi-factor challenge (instead of a session) for enrolled users.
 *
 * The gate's methods are self-contained (`R = never`): `MultiFactorService`
 * already resolved its own stores at Layer-construction time, so this Layer
 * only requires `MultiFactorService` itself:
 *
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import { EmailPasswordService } from "@thomasfosterau/effect-auth/Email"
 * import {
 *   MultiFactorGateLayer,
 *   MultiFactorService,
 *   type MultiFactorStore,
 *   type PendingMultiFactorStore,
 * } from "@thomasfosterau/effect-auth/MultiFactor"
 * import { PasswordHasher } from "@thomasfosterau/effect-auth/Password"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * // The app's MultiFactorStore / PendingMultiFactorStore adapters, passed in.
 * export const makeServices = (
 *   multiFactorStores: Layer.Layer<MultiFactorStore | PendingMultiFactorStore>,
 * ) =>
 *   Layer.mergeAll(
 *     EmailPasswordService.layer(),
 *     // provideMerge keeps MultiFactorService in the output for enrollment and verification.
 *     MultiFactorGateLayer.pipe(
 *       Layer.provideMerge(
 *         MultiFactorService.layer({ issuer: "MyApp" }).pipe(Layer.provide(multiFactorStores)),
 *       ),
 *     ),
 *   )
 *
 * // Built here over the in-memory reference stores; an app passes its own.
 * const services = makeServices(Testing.memoryStores).pipe(
 *   Layer.provideMerge(
 *     SessionService.layer({ sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 } }),
 *   ),
 *   Layer.provideMerge(Layer.mergeAll(Testing.memoryStores, PasswordHasher.layer(), Hooks.Default)),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const emailPassword = yield* EmailPasswordService
 *   const credentials = { email: "ada@example.com", password: "correct horse battery staple" }
 *   yield* emailPassword.signUp(credentials)
 *   // Not enrolled in TOTP: the gate lets the sign-in straight through to a session.
 *   const signedIn = yield* emailPassword.signIn(credentials)
 *   assert.equal(signedIn.secondFactor, undefined)
 *   assert.equal(signedIn.session?.userId, signedIn.user.id)
 *   assert.equal(yield* (yield* MultiFactorService).isEnabled(signedIn.user.id), false)
 * })
 *
 * await Effect.runPromise(program.pipe(Effect.provide(services)))
 * ```
 */
export const totpSecondFactorGate = (
  multiFactor: typeof MultiFactorService.Service,
): typeof SecondFactorGate.Service => ({
  required: (user) => multiFactor.isEnabled(user.id),
  begin: (user) =>
    multiFactor
      .beginChallenge(user.id)
      .pipe(
        Effect.catchTag("MultiFactorError", (error) =>
          Effect.fail(new Errors.AuthError({ message: error.message, cause: error })),
        ),
      ),
});

export const MultiFactorGateLayer: Layer.Layer<SecondFactorGate, never, MultiFactorService> =
  Layer.effect(
    SecondFactorGate,
    Effect.gen(function* () {
      const multiFactor = yield* MultiFactorService;

      return totpSecondFactorGate(multiFactor);
    }),
  );
