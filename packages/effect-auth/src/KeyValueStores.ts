/**
 * `KeyValueStore` (`effect/persistence`) implementations of the ephemeral
 * stores. The token and state stores ({@link layerKV}) suit a deployment; the
 * counter stores and `IdentifierStoreKV` ({@link layerKVSingleProcess}) are
 * single-process only. Never keep single-use records on an eventually
 * consistent backend, and provide a {@link KeyValueStoreTake} behind several
 * instances.
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Semaphore from "effect/Semaphore";
import * as Struct from "effect/Struct";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { Base64 } from "effect/encoding";
import { KeyValueStore } from "effect/persistence";
import * as Errors from "./Errors.ts";
import { type EmailOtpPurpose, type EmailOtpRecord, EmailOtpStore } from "./email/EmailOtp.ts";
import {
  type Identifier,
  IdentifierStore,
  type IdentifierType,
  replaceInputError,
} from "./Identifier.ts";
import { type EmailVerification, EmailVerificationStore } from "./email/EmailVerification.ts";
import { MagicLinkStore, type MagicLinkToken } from "./MagicLink.ts";
import { type OAuthState, OAuthStateStore } from "./oauth/OAuth.ts";
import { PasswordResetStore, type PasswordResetToken } from "./password/PasswordReset.ts";
import {
  bucketFullAt,
  type RateLimitEntry,
  RateLimitStore,
  takeFromBucket,
  type TokenBucketState,
} from "./RateLimit.ts";
import { type PendingMultiFactor, PendingMultiFactorStore } from "./multifactor/MultiFactor.ts";
import {
  ChallengeStore,
  isWebAuthnCeremony,
  type WebAuthnChallenge,
} from "./multifactor/WebAuthn.ts";
import { type GoogleOneTapNonceEntry, GoogleOneTapNonceStore } from "./GoogleOneTap.ts";
import type { OtpFailures } from "./Types.ts";
import { definedKeys } from "./DefinedKeys.ts";

// ---------------------------------------------------------------------------
// Codecs & helpers
// ---------------------------------------------------------------------------

const toAuthError =
  (label: string) =>
  (cause: unknown): Errors.AuthError =>
    new Errors.AuthError({
      message: `KeyValueStore ${label} failed${
        Predicate.hasProperty(cause, "message") && Predicate.isString(cause.message)
          ? `: ${cause.message}`
          : ""
      }`,
      cause,
    });

const toBase64 = (bytes: Uint8Array): string => Base64.encode(bytes);
/** Bytes this module wrote with {@link toBase64}; a corrupted value decodes to no bytes. */
const fromBase64 = (text: string): Uint8Array =>
  Result.getOrElse(Base64.decode(text), () => new Uint8Array(0));

/** Any JSON value to and from its JSON text; record shapes are this module's own. */
const JsonText = Schema.fromJsonString(Schema.Unknown);
const decodeJsonText = Schema.decodeEffect(JsonText);
const encodeJsonText = Schema.encodeSync(JsonText);

/**
 * The member an expiring entry's JSON carries beside its `value`: the epoch-ms
 * instant after which the entry counts for nothing. No record shape in this
 * module has a member of that name, so an entry without it is a bare record
 * (one written before envelopes, or one that never expires).
 */
const EXPIRES_AT = "~expiresAt";

/** A decoded entry: its value, and its expiry when it was written with one. */
interface StoredEntry<A> {
  readonly value: A;
  readonly expiresAt: Option.Option<number>;
}

/** An entry's JSON as `writeExpiring` writes it. */
const isEnvelope = Schema.is(Schema.Struct({ [EXPIRES_AT]: Schema.Finite, value: Schema.Unknown }));

/**
 * Small JSON codec over a raw {@link KeyValueStore.KeyValueStore}, mapping
 * storage failures to {@link Errors.AuthError}.
 *
 * `writeExpiring` wraps the record in an expiry envelope that `read` opens:
 * `KeyValueStore` has no per-entry TTL, so the envelope is what tells
 * {@link purgeExpiredKV} an entry is spent, whatever its record shape.
 */
/**
 * The record shapes this module writes, decoded on every read so a value that
 * is not the record its key names fails with `AuthError` instead of reaching
 * a service.
 */
const Millis = Schema.Finite;
const Instant = Schema.DateTimeUtcFromMillis;
const OAuthStateRecord: Schema.Codec<OAuthState, unknown> = Schema.Struct({
  state: Schema.String,
  provider: Schema.String,
  codeVerifier: Schema.optionalKey(Schema.String),
  nonce: Schema.optionalKey(Schema.String),
  returnTo: Schema.optionalKey(Schema.String),
  linkUserId: Schema.optionalKey(Schema.String),
  createdAt: Instant,
  expiresAt: Instant,
});
const encodeOAuthStateRecord = Schema.encodeSync(OAuthStateRecord);
const StoredChallengeRecord: Schema.Codec<StoredChallenge> = Schema.Struct({
  challenge: Schema.String,
  ceremony: Schema.optionalKey(Schema.Unknown),
  expiresAt: Millis,
  userId: Schema.optionalKey(Schema.String),
});
const RateLimitRecord: Schema.Codec<RateLimitEntry> = Schema.Struct({
  key: Schema.String,
  count: Schema.Finite,
  resetAt: Millis,
  blockedUntil: Schema.optionalKey(Millis),
});
const TokenBucketRecord: Schema.Codec<TokenBucketState> = Schema.Struct({
  tokens: Schema.Finite,
  refilledAt: Millis,
});
const EmailVerificationRecord: Schema.Codec<EmailVerification, unknown> = Schema.Struct({
  token: Schema.String,
  userId: Schema.String,
  email: Schema.String,
  createdAt: Instant,
  expiresAt: Instant,
});
const encodeEmailVerificationRecord = Schema.encodeSync(EmailVerificationRecord);
const PasswordResetRecord: Schema.Codec<PasswordResetToken, unknown> = EmailVerificationRecord;
const encodePasswordResetRecord = Schema.encodeSync(PasswordResetRecord);
const MagicLinkRecord: Schema.Codec<MagicLinkToken, unknown> = Schema.Struct({
  token: Schema.String,
  email: Schema.String,
  createdAt: Instant,
  expiresAt: Instant,
});
const encodeMagicLinkRecord = Schema.encodeSync(MagicLinkRecord);
const EmailOtpPurposeRecord: Schema.Codec<EmailOtpPurpose> = Schema.Literals([
  "sign-in",
  "email-verification",
  "forget-password",
]);
const EmailOtpStoredRecord: Schema.Codec<EmailOtpRecord, unknown> = Schema.Struct({
  email: Schema.String,
  otpHash: Schema.String,
  purpose: EmailOtpPurposeRecord,
  attempts: Schema.Finite,
  createdAt: Instant,
  expiresAt: Instant,
});
const encodeEmailOtpStoredRecord = Schema.encodeSync(EmailOtpStoredRecord);
const OtpFailuresRecord: Schema.Codec<OtpFailures, unknown> = Schema.Struct({
  count: Schema.Finite,
  lastFailureAt: Instant,
});
const encodeOtpFailuresRecord = Schema.encodeSync(OtpFailuresRecord);
const PendingMultiFactorRecord: Schema.Codec<StoredPendingMultiFactor, unknown> = Schema.Struct({
  token: Schema.String,
  userId: Schema.String,
  expiresAt: Instant,
  createdAt: Instant,
  failedAttempts: Schema.optionalKey(Schema.Finite),
});
const encodePendingMultiFactorRecord = Schema.encodeSync(PendingMultiFactorRecord);
const StoredIdentifierRecord: Schema.Codec<StoredIdentifier> = Schema.Struct({
  id: Schema.String,
  userId: Schema.String,
  type: Schema.Literals(["email", "username", "phone"]),
  value: Schema.String,
  verified: Schema.Boolean,
  verifiedAt: Schema.optionalKey(Millis),
  createdAt: Millis,
});
const NonceRecord: Schema.Codec<GoogleOneTapNonceEntry, unknown> = Schema.Struct({
  expiresAt: Instant,
});
const encodeNonceRecord = Schema.encodeSync(NonceRecord);
const IndexRecord = Schema.Array(Schema.String);

/** A stored JSON text, `None` for a miss, with its envelope opened. */
const decodeEntry = <A>(
  schema: Schema.Decoder<A>,
  stored: Option.Option<string>,
  label: string,
): Effect.Effect<Option.Option<StoredEntry<A>>, Errors.AuthError> => {
  const decode = Schema.decodeUnknownEffect(schema);
  return Option.isNone(stored)
    ? Effect.succeedNone
    : decodeJsonText(stored.value).pipe(
        Effect.flatMap((parsed): Effect.Effect<StoredEntry<A>, Schema.SchemaError> =>
          isEnvelope(parsed)
            ? Effect.map(decode(parsed.value), (record) => ({
                value: record,
                expiresAt: Option.some(parsed[EXPIRES_AT]),
              }))
            : Effect.map(decode(parsed), (record) => ({
                value: record,
                expiresAt: Option.none(),
              })),
        ),
        Effect.asSome,
        Effect.mapError(toAuthError(label)),
      );
};

/** The read-modify-writes a backend's locks serialize, one lock each. */
type LockName =
  | "index"
  | "rate-limit"
  | "otp-failures"
  | "identifier-claim"
  | "pending-multi-factor";

const backendLocks = new WeakMap<
  KeyValueStore.KeyValueStore,
  Readonly<Record<LockName, Semaphore.Semaphore>>
>();

/**
 * The lock `name` of the backend `kv`: one per backend instance, shared by
 * every store and `purgeExpiredKV` built over it, so two stores in one
 * process never interleave a read and a write of the same record. A
 * `KeyValueStore` has no compare-and-set, so this holds within one process
 * only.
 */
const backendLock = (kv: KeyValueStore.KeyValueStore, name: LockName): Semaphore.Semaphore => {
  const existing = backendLocks.get(kv);
  if (existing !== undefined) return existing[name];
  const locks = {
    index: Semaphore.makeUnsafe(1),
    "rate-limit": Semaphore.makeUnsafe(1),
    "otp-failures": Semaphore.makeUnsafe(1),
    "identifier-claim": Semaphore.makeUnsafe(1),
    "pending-multi-factor": Semaphore.makeUnsafe(1),
  };
  backendLocks.set(kv, locks);
  return locks[name];
};

const jsonKv = (kv: KeyValueStore.KeyValueStore) => {
  const indexLock = backendLock(kv, "index");
  /** The entry under `key`, expired or not, with its envelope opened. */
  const readEntry = <A>(
    schema: Schema.Decoder<A>,
    key: string,
    label: string,
  ): Effect.Effect<Option.Option<StoredEntry<A>>, Errors.AuthError> =>
    kv.get(key).pipe(
      Effect.mapError(toAuthError(label)),
      Effect.flatMap((value) => decodeEntry(schema, Option.fromUndefinedOr(value), label)),
    );

  /**
   * The record under `key`, if any. An entry past its envelope's expiry is
   * still returned: stores are dumb persistence, and the services judge expiry
   * from the record itself, as they do over every other store.
   */
  const read = <A>(
    schema: Schema.Decoder<A>,
    key: string,
    label: string,
  ): Effect.Effect<Option.Option<A>, Errors.AuthError> =>
    readEntry(schema, key, label).pipe(Effect.map(Option.map((entry) => entry.value)));

  const write = (
    key: string,
    value: unknown,
    label: string,
  ): Effect.Effect<void, Errors.AuthError> =>
    kv.set(key, encodeJsonText(value)).pipe(Effect.mapError(toAuthError(label)));

  /** Write `value` in an envelope that expires after `expiresAt` (epoch ms). */
  const writeExpiring = (
    key: string,
    value: unknown,
    expiresAt: number,
    label: string,
  ): Effect.Effect<void, Errors.AuthError> => write(key, { [EXPIRES_AT]: expiresAt, value }, label);

  const remove = (key: string, label: string): Effect.Effect<void, Errors.AuthError> =>
    kv.remove(key).pipe(Effect.mapError(toAuthError(label)));

  const readIndex = (
    key: string,
    label: string,
  ): Effect.Effect<readonly string[], Errors.AuthError> =>
    read(IndexRecord, key, label).pipe(Effect.map(Option.getOrElse(() => [])));

  /** Append an entry to a secondary index key (deduplicated), under the backend's index lock. */
  const indexAdd = (
    key: string,
    entry: string,
    label: string,
  ): Effect.Effect<void, Errors.AuthError> =>
    indexLock.withPermit(
      readIndex(key, label).pipe(
        Effect.flatMap((entries) =>
          entries.includes(entry) ? Effect.void : write(key, [...entries, entry], label),
        ),
      ),
    );

  /** Remove an entry from a secondary index key, deleting the key when empty, under the backend's index lock. */
  const indexRemove = (
    key: string,
    entry: string,
    label: string,
  ): Effect.Effect<void, Errors.AuthError> =>
    indexLock.withPermit(
      readIndex(key, label).pipe(
        Effect.flatMap((entries) => {
          const next = entries.filter((existing) => existing !== entry);
          return Array.match(next, {
            onEmpty: () => remove(key, label),
            onNonEmpty: (remaining) => write(key, remaining, label),
          });
        }),
      ),
    );

  /**
   * A per-owner delete: under the backend's index lock, hand every entry of
   * the index key to `removeEntries`, then delete the key, so no entry added
   * meanwhile is dropped from the index unremoved. `removeEntries` must not
   * touch an index itself.
   */
  const clearIndex = (
    key: string,
    label: string,
    removeEntries: (entries: readonly string[]) => Effect.Effect<void, Errors.AuthError>,
  ): Effect.Effect<void, Errors.AuthError> =>
    indexLock.withPermit(
      readIndex(key, label).pipe(
        Effect.flatMap(removeEntries),
        Effect.andThen(remove(key, label)),
        Effect.asVoid,
      ),
    );

  return {
    readEntry,
    read,
    write,
    writeExpiring,
    remove,
    readIndex,
    indexAdd,
    indexRemove,
    clearIndex,
  };
};

/**
 * An atomic get-and-delete over the same backend as the `KeyValueStore`
 * (Redis `GETDEL`, a Durable Object, a `DELETE … RETURNING`), for the
 * single-use stores' `consume`.
 *
 * A `KeyValueStore` has no get-and-delete, so without this service each
 * `*StoreKV` `consume` runs its read and remove under a semaphore the store
 * owns: atomic within one process, but behind several instances sharing one
 * backend, two of them can both read a record before either removes it.
 * Provide this service where the stores are built and their `consume` takes
 * the record with one `take` call instead, which holds across processes.
 *
 * `take(key)` deletes the value under `key` and returns it, or returns
 * `None` when there is none, as one indivisible operation: of two
 * concurrent calls with one key, at most one receives the value. It must name
 * keys as the `KeyValueStore` does: behind a `KeyValueStore.prefix` view, add
 * that prefix before calling the backend.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Option } from "effect"
 * import * as Auth from "@thomasfosterau/effect-auth"
 *
 * // A Redis client's `getDel`, standing in for a host's binding.
 * const redis = new Map([["oauth-state:s1", "{}"]])
 * const getDel = async (key: string) => {
 *   const value = redis.get(key)
 *   redis.delete(key)
 *   return value ?? null
 * }
 *
 * const TakeLive = Layer.succeed(Auth.KeyValueStores.KeyValueStoreTake, {
 *   take: (key) =>
 *     Effect.tryPromise({
 *       try: async () => Option.fromNullishOr(await getDel(key)),
 *       catch: (cause) => new Auth.Errors.AuthError({ message: "GETDEL failed", cause }),
 *     }),
 * })
 *
 * const program = Effect.gen(function* () {
 *   const { take } = yield* Auth.KeyValueStores.KeyValueStoreTake
 *   return [yield* take("oauth-state:s1"), yield* take("oauth-state:s1")]
 * })
 * assert.deepEqual(await Effect.runPromise(program.pipe(Effect.provide(TakeLive))), [
 *   Option.some("{}"),
 *   Option.none(),
 * ])
 * ```
 *
 * @since 0.1.0
 * @category services
 */
export class KeyValueStoreTake extends Context.Service<
  KeyValueStoreTake,
  {
    /** Delete the value under `key` and return it, as one indivisible step. */
    readonly take: (key: string) => Effect.Effect<Option.Option<string>, Errors.AuthError>;
  }
>()("@effect-auth/KeyValueStoreTake") {}

/**
 * The ambient `KeyValueStore` and the {@link KeyValueStoreTake}, when one is
 * provided, for building the single-use stores.
 */
const singleUseContext = Effect.all(
  {
    store: Effect.service(KeyValueStore.KeyValueStore),
    take: Effect.serviceOption(KeyValueStoreTake),
  },
  { concurrency: 1 },
);

/**
 * A single-use store's spend of the record under a key: one
 * {@link KeyValueStoreTake} call when the service is provided, otherwise its
 * read and remove under one permit of a semaphore the store owns, so within
 * one process two concurrent callers never both receive the record.
 */
const makeTakeRecord = (
  store: KeyValueStore.KeyValueStore,
  take: Option.Option<typeof KeyValueStoreTake.Service>,
) => {
  const kv = jsonKv(store);
  const lock = Semaphore.makeUnsafe(1);
  return <A>(
    schema: Schema.Decoder<A>,
    key: string,
    label: string,
  ): Effect.Effect<Option.Option<A>, Errors.AuthError> =>
    Option.match(take, {
      onSome: (service) =>
        service.take(key).pipe(
          Effect.flatMap((value) => decodeEntry(schema, value, label)),
          Effect.map(Option.map((entry) => entry.value)),
        ),
      onNone: () =>
        lock.withPermit(
          kv
            .read(schema, key, label)
            .pipe(
              Effect.tap((found) => (Option.isNone(found) ? Effect.void : kv.remove(key, label))),
            ),
        ),
    });
};

// ---------------------------------------------------------------------------
// OAuthStateStore
// ---------------------------------------------------------------------------

const oauthStateKey = (state: string) => `oauth-state:${state}`;

/**
 * Build an {@link OAuthStateStore} over the ambient `KeyValueStore`.
 *
 * `consume` takes the state with one {@link KeyValueStoreTake} call when that
 * service is provided where the store is built, which holds across
 * instances sharing one backend. Without it, `consume` is the read and the
 * remove under one permit of a semaphore this store owns: two concurrent
 * callers in one process never both receive a state, but two instances
 * sharing a backend can, so this store is then single-instance only. Behind
 * several instances, provide a `KeyValueStoreTake` or use `./sql`'s store
 * (`DELETE ... RETURNING`, D1 included).
 */
export const oauthStateStoreKV: Effect.Effect<
  typeof OAuthStateStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  return {
    create: (state) =>
      kv
        .writeExpiring(
          oauthStateKey(state.state),
          encodeOAuthStateRecord(state),
          DateTime.toEpochMillis(state.expiresAt),
          "oauthState.create",
        )
        .pipe(Effect.as(state)),
    consume: (state) => takeRecord(OAuthStateRecord, oauthStateKey(state), "oauthState.consume"),
  } satisfies typeof OAuthStateStore.Service;
});

/**
 * `OAuthStateStore` layer backed by `KeyValueStore`.
 */
export const OAuthStateStoreKV: Layer.Layer<OAuthStateStore, never, KeyValueStore.KeyValueStore> =
  Layer.effect(OAuthStateStore, oauthStateStoreKV);

// ---------------------------------------------------------------------------
// WebAuthn ChallengeStore
// ---------------------------------------------------------------------------

/**
 * JSON-safe encoding of a {@link WebAuthnChallenge} (bytes as base64). An
 * entry written before ceremonies were recorded has no `ceremony`.
 */
interface StoredChallenge {
  readonly challenge: string;
  readonly ceremony?: unknown;
  readonly expiresAt: number;
  readonly userId?: string;
}

const challengeKey = (challenge: Uint8Array) => `webauthn-challenge:${toBase64(challenge)}`;

/** A stored challenge without a known ceremony reads as missing, so no ceremony redeems it. */
const decodeChallenge = (stored: StoredChallenge): Option.Option<WebAuthnChallenge> =>
  isWebAuthnCeremony(stored.ceremony)
    ? Option.some({
        challenge: fromBase64(stored.challenge),
        ceremony: stored.ceremony,
        expiresAt: DateTime.makeUnsafe(stored.expiresAt),
        ...definedKeys({ userId: stored.userId }),
      })
    : Option.none();

/**
 * Build a WebAuthn {@link ChallengeStore} over the ambient `KeyValueStore`.
 *
 * `consume` takes the challenge with one {@link KeyValueStoreTake} call when
 * that service is provided where the store is built, else it reads and
 * removes it under a semaphore this store owns (atomic within one process),
 * as {@link oauthStateStoreKV} does.
 */
export const challengeStoreKV: Effect.Effect<
  typeof ChallengeStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  return {
    create: (challenge) =>
      kv
        .writeExpiring(
          challengeKey(challenge.challenge),
          {
            challenge: toBase64(challenge.challenge),
            ceremony: challenge.ceremony,
            expiresAt: DateTime.toEpochMillis(challenge.expiresAt),
            ...definedKeys({ userId: challenge.userId }),
          } satisfies StoredChallenge,
          DateTime.toEpochMillis(challenge.expiresAt),
          "challenge.create",
        )
        .pipe(Effect.as(challenge)),
    get: (challenge) =>
      kv
        .read(StoredChallengeRecord, challengeKey(challenge), "challenge.get")
        .pipe(Effect.map(Option.flatMap(decodeChallenge))),
    delete: (challenge) => kv.remove(challengeKey(challenge), "challenge.delete"),
    consume: (challenge) =>
      takeRecord(StoredChallengeRecord, challengeKey(challenge), "challenge.consume").pipe(
        Effect.map(Option.flatMap(decodeChallenge)),
      ),
  } satisfies typeof ChallengeStore.Service;
});

/**
 * WebAuthn `ChallengeStore` layer backed by `KeyValueStore`.
 */
export const ChallengeStoreKV: Layer.Layer<ChallengeStore, never, KeyValueStore.KeyValueStore> =
  Layer.effect(ChallengeStore, challengeStoreKV);

// ---------------------------------------------------------------------------
// RateLimitStore
// ---------------------------------------------------------------------------

const rateLimitKey = (key: string) => `rate-limit:${key}`;
const tokenBucketKey = (key: string) => `token-bucket:${key}`;

/** When an entry stops counting: its window, its block and `until`, whichever ends last. */
const rateLimitExpiry = (entry: RateLimitEntry, until: number): number =>
  Math.max(entry.resetAt, entry.blockedUntil ?? 0, until);

/**
 * Build a {@link RateLimitStore} over the ambient `KeyValueStore`.
 *
 * **Development and single-process use only**:
 * `increment` is read-modify-write under a lock this backend holds in one
 * process, so across processes parallel requests share a count and
 * overshoot the limit. In production use `./sql` or another store with an
 * atomic increment.
 *
 * The `ttl` arguments are honoured logically via each entry's `resetAt`
 * rather than by backend-level expiry, since `KeyValueStore` has no TTL API:
 * `set` takes a key and a value only. An entry therefore stays until
 * {@link purgeExpiredKV} deletes it once its window and block have both
 * passed. A token bucket is its own `token-bucket:` entry, taken from under a
 * store-owned semaphore (atomic per process only) and kept until it would be
 * full again.
 */
export const rateLimitStoreKV: Effect.Effect<
  typeof RateLimitStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = KeyValueStore.KeyValueStore.useSync((store) => {
  const kv = jsonKv(store);
  const incrementLock = backendLock(store, "rate-limit");
  const readEntry = (key: string) => kv.read(RateLimitRecord, rateLimitKey(key), "rateLimit.get");
  const bucketLock = Semaphore.makeUnsafe(1);
  return {
    get: readEntry,
    set: (key, entry, ttl) =>
      Effect.flatMap(Clock.currentTimeMillis, (now) =>
        kv.writeExpiring(
          rateLimitKey(key),
          entry,
          rateLimitExpiry(entry, now + ttl * 1000),
          "rateLimit.set",
        ),
      ),
    increment: (key, ttlSeconds) =>
      incrementLock.withPermit(
        Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis;
          const found = yield* readEntry(key);
          if (Option.isNone(found) || now >= found.value.resetAt) {
            const entry: RateLimitEntry = { key, count: 1, resetAt: now + ttlSeconds * 1000 };
            yield* kv.writeExpiring(rateLimitKey(key), entry, entry.resetAt, "rateLimit.increment");
            return 1;
          }
          const updated: RateLimitEntry = { ...found.value, count: found.value.count + 1 };
          yield* kv.writeExpiring(
            rateLimitKey(key),
            updated,
            rateLimitExpiry(updated, updated.resetAt),
            "rateLimit.increment",
          );

          return updated.count;
        }),
      ),
    delete: (key) => kv.remove(rateLimitKey(key), "rateLimit.delete"),
    takeToken: (key, config, now) =>
      bucketLock.withPermit(
        Effect.gen(function* () {
          const stored = yield* kv.read(
            TokenBucketRecord,
            tokenBucketKey(key),
            "rateLimit.takeToken",
          );
          const take = takeFromBucket(stored, config, now);
          yield* kv.writeExpiring(
            tokenBucketKey(key),
            take.state,
            bucketFullAt(take.state, config),
            "rateLimit.takeToken",
          );

          return take;
        }),
      ),
  } satisfies typeof RateLimitStore.Service;
});

/**
 * `RateLimitStore` layer backed by `KeyValueStore`. Development and
 * single-process use only; see {@link rateLimitStoreKV}.
 */
export const RateLimitStoreKV: Layer.Layer<RateLimitStore, never, KeyValueStore.KeyValueStore> =
  Layer.effect(RateLimitStore, rateLimitStoreKV);

// ---------------------------------------------------------------------------
// EmailVerificationStore
// ---------------------------------------------------------------------------

const emailVerificationTokenKey = (token: string) => `email-verification:token:${token}`;
const emailVerificationUserKey = (userId: string) => `email-verification:user:${userId}`;
const verificationByCreatedAt: Order.Order<EmailVerification> = Order.mapInput(
  DateTime.Order,
  (verification) => verification.createdAt,
);

/**
 * Build an {@link EmailVerificationStore} over the ambient `KeyValueStore`.
 *
 * `deleteByUserId` is served by a secondary index key per user holding the
 * user's live tokens, which {@link purgeExpiredKV} prunes as it deletes them.
 */
export const emailVerificationStoreKV: Effect.Effect<
  typeof EmailVerificationStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  const self = {
    create: (verification) =>
      Effect.gen(function* () {
        yield* kv.writeExpiring(
          emailVerificationTokenKey(verification.token),
          encodeEmailVerificationRecord(verification),
          DateTime.toEpochMillis(verification.expiresAt),
          "emailVerification.create",
        );
        yield* kv.indexAdd(
          emailVerificationUserKey(verification.userId),
          verification.token,
          "emailVerification.create",
        );

        return verification;
      }),
    get: (token) =>
      kv.read(EmailVerificationRecord, emailVerificationTokenKey(token), "emailVerification.get"),
    delete: (token) =>
      Effect.gen(function* () {
        const existing = yield* kv.read(
          EmailVerificationRecord,
          emailVerificationTokenKey(token),
          "emailVerification.delete",
        );
        if (Option.isNone(existing)) return;
        yield* kv.remove(emailVerificationTokenKey(token), "emailVerification.delete");
        yield* kv.indexRemove(
          emailVerificationUserKey(existing.value.userId),
          token,
          "emailVerification.delete",
        );
      }),
    deleteByUserId: (userId) =>
      kv.clearIndex(
        emailVerificationUserKey(userId),
        "emailVerification.deleteByUserId",
        (tokens) =>
          Effect.forEach(
            tokens,
            (token) =>
              kv.remove(emailVerificationTokenKey(token), "emailVerification.deleteByUserId"),
            { concurrency: 1, discard: true },
          ),
      ),
    getLatestByUserId: (userId) =>
      Effect.gen(function* () {
        const tokens = yield* kv.readIndex(
          emailVerificationUserKey(userId),
          "emailVerification.getLatestByUserId",
        );
        const records = yield* Effect.forEach(
          tokens,
          (token) =>
            kv.read(
              EmailVerificationRecord,
              emailVerificationTokenKey(token),
              "emailVerification.getLatestByUserId",
            ),
          { concurrency: 1 },
        );

        // A stale index entry reads as a miss and is skipped.
        const live = Array.getSomes(records);
        return Array.isReadonlyArrayNonEmpty(live)
          ? Option.some(Array.max(live, verificationByCreatedAt))
          : Option.none();
      }),
  } satisfies Omit<typeof EmailVerificationStore.Service, "consume">;
  return {
    ...self,
    consume: (token) =>
      takeRecord(
        EmailVerificationRecord,
        emailVerificationTokenKey(token),
        "emailVerification.consume",
      ).pipe(
        Effect.tap((taken) =>
          Option.isNone(taken)
            ? Effect.void
            : kv.indexRemove(
                emailVerificationUserKey(taken.value.userId),
                token,
                "emailVerification.consume",
              ),
        ),
      ),
  } satisfies typeof EmailVerificationStore.Service;
});

/**
 * `EmailVerificationStore` layer backed by `KeyValueStore`.
 */
export const EmailVerificationStoreKV: Layer.Layer<
  EmailVerificationStore,
  never,
  KeyValueStore.KeyValueStore
> = Layer.effect(EmailVerificationStore, emailVerificationStoreKV);

// ---------------------------------------------------------------------------
// PasswordResetStore
// ---------------------------------------------------------------------------

const passwordResetTokenKey = (token: string) => `password-reset:token:${token}`;
const passwordResetUserKey = (userId: string) => `password-reset:user:${userId}`;

/**
 * Build a {@link PasswordResetStore} over the ambient `KeyValueStore`.
 *
 * `deleteByUserId` is served by a secondary index key per user.
 */
export const passwordResetStoreKV: Effect.Effect<
  typeof PasswordResetStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  const self = {
    create: (reset) =>
      Effect.gen(function* () {
        yield* kv.writeExpiring(
          passwordResetTokenKey(reset.token),
          encodePasswordResetRecord(reset),
          DateTime.toEpochMillis(reset.expiresAt),
          "passwordReset.create",
        );
        yield* kv.indexAdd(passwordResetUserKey(reset.userId), reset.token, "passwordReset.create");

        return reset;
      }),
    get: (token) => kv.read(PasswordResetRecord, passwordResetTokenKey(token), "passwordReset.get"),
    delete: (token) =>
      Effect.gen(function* () {
        const existing = yield* kv.read(
          PasswordResetRecord,
          passwordResetTokenKey(token),
          "passwordReset.delete",
        );
        if (Option.isNone(existing)) return;
        yield* kv.remove(passwordResetTokenKey(token), "passwordReset.delete");
        yield* kv.indexRemove(
          passwordResetUserKey(existing.value.userId),
          token,
          "passwordReset.delete",
        );
      }),
    deleteByUserId: (userId) =>
      kv.clearIndex(passwordResetUserKey(userId), "passwordReset.deleteByUserId", (tokens) =>
        Effect.forEach(
          tokens,
          (token) => kv.remove(passwordResetTokenKey(token), "passwordReset.deleteByUserId"),
          { concurrency: 1, discard: true },
        ),
      ),
  } satisfies Omit<typeof PasswordResetStore.Service, "consume">;
  return {
    ...self,
    consume: (token) =>
      takeRecord(PasswordResetRecord, passwordResetTokenKey(token), "passwordReset.consume").pipe(
        Effect.tap((taken) =>
          Option.isNone(taken)
            ? Effect.void
            : kv.indexRemove(
                passwordResetUserKey(taken.value.userId),
                token,
                "passwordReset.consume",
              ),
        ),
      ),
  } satisfies typeof PasswordResetStore.Service;
});

/**
 * `PasswordResetStore` layer backed by `KeyValueStore`.
 */
export const PasswordResetStoreKV: Layer.Layer<
  PasswordResetStore,
  never,
  KeyValueStore.KeyValueStore
> = Layer.effect(PasswordResetStore, passwordResetStoreKV);

// ---------------------------------------------------------------------------
// MagicLinkStore
// ---------------------------------------------------------------------------

const magicLinkTokenKey = (token: string) => `magic-link:token:${token}`;
const magicLinkEmailKey = (email: string) => `magic-link:email:${email}`;

/**
 * Build a {@link MagicLinkStore} over the ambient `KeyValueStore`.
 *
 * `deleteByEmail` is served by a secondary index key per email address.
 */
export const magicLinkStoreKV: Effect.Effect<
  typeof MagicLinkStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  const self = {
    create: (token) =>
      Effect.gen(function* () {
        yield* kv.writeExpiring(
          magicLinkTokenKey(token.token),
          encodeMagicLinkRecord(token),
          DateTime.toEpochMillis(token.expiresAt),
          "magicLink.create",
        );
        yield* kv.indexAdd(magicLinkEmailKey(token.email), token.token, "magicLink.create");

        return token;
      }),
    get: (token) => kv.read(MagicLinkRecord, magicLinkTokenKey(token), "magicLink.get"),
    getByEmail: (email) =>
      Effect.gen(function* () {
        const tokens = yield* kv.readIndex(magicLinkEmailKey(email), "magicLink.getByEmail");
        const latest = Array.last(tokens);
        if (Option.isNone(latest)) return Option.none();
        return yield* kv.read(
          MagicLinkRecord,
          magicLinkTokenKey(latest.value),
          "magicLink.getByEmail",
        );
      }),
    delete: (token) =>
      Effect.gen(function* () {
        const existing = yield* kv.read(
          MagicLinkRecord,
          magicLinkTokenKey(token),
          "magicLink.delete",
        );
        if (Option.isNone(existing)) return;
        yield* kv.remove(magicLinkTokenKey(token), "magicLink.delete");
        yield* kv.indexRemove(magicLinkEmailKey(existing.value.email), token, "magicLink.delete");
      }),
    deleteByEmail: (email) =>
      kv.clearIndex(magicLinkEmailKey(email), "magicLink.deleteByEmail", (tokens) =>
        Effect.forEach(
          tokens,
          (token) => kv.remove(magicLinkTokenKey(token), "magicLink.deleteByEmail"),
          { concurrency: 1, discard: true },
        ),
      ),
  } satisfies Omit<typeof MagicLinkStore.Service, "consume">;
  return {
    ...self,
    consume: (token) =>
      takeRecord(MagicLinkRecord, magicLinkTokenKey(token), "magicLink.consume").pipe(
        Effect.tap((taken) =>
          Option.isNone(taken)
            ? Effect.void
            : kv.indexRemove(magicLinkEmailKey(taken.value.email), token, "magicLink.consume"),
        ),
      ),
  } satisfies typeof MagicLinkStore.Service;
});

/**
 * `MagicLinkStore` layer backed by `KeyValueStore`.
 */
export const MagicLinkStoreKV: Layer.Layer<MagicLinkStore, never, KeyValueStore.KeyValueStore> =
  Layer.effect(MagicLinkStore, magicLinkStoreKV);

// ---------------------------------------------------------------------------
// EmailOtpStore
// ---------------------------------------------------------------------------

const emailOtpKey = (email: string, purpose: EmailOtpPurpose) => `email-otp:${purpose}:${email}`;
/** The pair's failure budget: a key of its own, outside the `email-otp:` prefix the codes live under. */
const emailOtpFailuresKey = (email: string, purpose: EmailOtpPurpose) =>
  `email-otp-failures:${purpose}:${email}`;

/**
 * Build an {@link EmailOtpStore} over the ambient `KeyValueStore`.
 *
 * There is at most one active OTP per email + purpose pair, so the pair is
 * the key itself and no secondary index is needed. The pair's failure budget
 * lives under its own `email-otp-failures:` key, so replacing or
 * deleting the OTP leaves it; `clearFailures` removes it, and
 * {@link purgeExpiredKV} once its backoff has long decayed.
 *
 * **Development and single-process use only**: its
 * counts are read-modify-write under locks held in one process, so across
 * processes parallel attempts share a count. In production use `./sql` or another store with atomic counters.
 */
export const emailOtpStoreKV: Effect.Effect<
  typeof EmailOtpStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = KeyValueStore.KeyValueStore.useSync((store) => {
  const kv = jsonKv(store);
  const attemptsLock = Semaphore.makeUnsafe(1);
  const failuresLock = backendLock(store, "otp-failures");
  return {
    upsert: (record) =>
      kv
        .writeExpiring(
          emailOtpKey(record.email, record.purpose),
          encodeEmailOtpStoredRecord(record),
          DateTime.toEpochMillis(record.expiresAt),
          "emailOtp.upsert",
        )
        .pipe(Effect.as(record)),
    get: (email, purpose) =>
      kv.read(EmailOtpStoredRecord, emailOtpKey(email, purpose), "emailOtp.get"),
    delete: (email, purpose) => kv.remove(emailOtpKey(email, purpose), "emailOtp.delete"),
    // Under the counter's lock: a take between an increment's read and its
    // write would otherwise be undone by that write, and the code spent twice.
    consume: (email, purpose) =>
      attemptsLock.withPermit(
        kv
          .read(EmailOtpStoredRecord, emailOtpKey(email, purpose), "emailOtp.consume")
          .pipe(
            Effect.tap((found) =>
              Option.isNone(found)
                ? Effect.void
                : kv.remove(emailOtpKey(email, purpose), "emailOtp.consume"),
            ),
          ),
      ),
    incrementAttempts: (email, purpose) =>
      attemptsLock.withPermit(
        Effect.gen(function* () {
          const record = yield* kv.read(
            EmailOtpStoredRecord,
            emailOtpKey(email, purpose),
            "emailOtp.incrementAttempts",
          );
          if (Option.isNone(record)) return Option.none();
          const updated: EmailOtpRecord = { ...record.value, attempts: record.value.attempts + 1 };
          yield* kv.writeExpiring(
            emailOtpKey(email, purpose),
            encodeEmailOtpStoredRecord(updated),
            DateTime.toEpochMillis(updated.expiresAt),
            "emailOtp.incrementAttempts",
          );

          return Option.some(updated.attempts);
        }),
      ),
    getFailures: (email, purpose) =>
      kv.read(OtpFailuresRecord, emailOtpFailuresKey(email, purpose), "emailOtp.getFailures"),
    recordFailure: (email, purpose, at) =>
      failuresLock.withPermit(
        Effect.gen(function* () {
          const key = emailOtpFailuresKey(email, purpose);
          const stored = yield* kv.read(OtpFailuresRecord, key, "emailOtp.recordFailure");
          const failures: OtpFailures = {
            count:
              Option.match(stored, {
                onNone: () => 0,
                onSome: (otpFailures) => otpFailures.count,
              }) + 1,
            lastFailureAt: at,
          };
          yield* kv.write(key, encodeOtpFailuresRecord(failures), "emailOtp.recordFailure");

          return failures;
        }),
      ),
    clearFailures: (email, purpose) =>
      kv.remove(emailOtpFailuresKey(email, purpose), "emailOtp.clearFailures"),
  } satisfies typeof EmailOtpStore.Service;
});

/**
 * `EmailOtpStore` layer backed by `KeyValueStore`. Development and
 * single-process use only; see {@link emailOtpStoreKV}.
 */
export const EmailOtpStoreKV: Layer.Layer<EmailOtpStore, never, KeyValueStore.KeyValueStore> =
  Layer.effect(EmailOtpStore, emailOtpStoreKV);

// ---------------------------------------------------------------------------
// purgeExpiredKV
// ---------------------------------------------------------------------------

/**
 * An optional prefix listing for {@link purgeExpiredKV}, for a backend that
 * lists by prefix more cheaply than it lists everything.
 *
 * Without it, the purge reads the `KeyValueStore`'s own `keys` (every key, new
 * in Effect 4.1) and keeps those under each prefix it purges. That is enough
 * for the in-memory, file-system, SQL and browser-storage stores. Provide this
 * when the store's namespace is large or shared and the backend can list one
 * prefix: Workers KV `list({ prefix })` followed through every `cursor`, Redis
 * `SCAN … MATCH prefix*`.
 *
 * `list(prefix)` returns every key that starts with `prefix`, exactly as the
 * `KeyValueStore` sees it: when the store is a `KeyValueStore.prefix` view,
 * strip that prefix from the backend's keys. A key listed but gone by the
 * time it is read is skipped, so a listing need not be a snapshot.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import * as Auth from "@thomasfosterau/effect-auth"
 *
 * // A host's binding, here a fixed key list standing in for a backend.
 * const keys = ["email-otp:sign-in:a@example.com", "oauth-state:s1"]
 * const KeysLive = Layer.succeed(Auth.KeyValueStores.KeyValueStoreKeys, {
 *   list: (prefix) => Effect.succeed(keys.filter((key) => key.startsWith(prefix))),
 * })
 *
 * const program = Effect.gen(function* () {
 *   const listing = yield* Auth.KeyValueStores.KeyValueStoreKeys
 *   return yield* listing.list("email-otp:")
 * })
 * assert.deepEqual(await Effect.runPromise(program.pipe(Effect.provide(KeysLive))), [
 *   "email-otp:sign-in:a@example.com",
 * ])
 * ```
 */
export class KeyValueStoreKeys extends Context.Service<
  KeyValueStoreKeys,
  {
    /** Every key starting with `prefix`, as the `KeyValueStore` names it. */
    readonly list: (prefix: string) => Effect.Effect<ReadonlyArray<string>, Errors.AuthError>;
  }
>()("@effect-auth/KeyValueStoreKeys") {}

/**
 * An in-memory `KeyValueStore` together with the {@link KeyValueStoreKeys}
 * listing and the {@link KeyValueStoreTake} over the same map, for tests,
 * examples and single-process demos. Each build of the layer starts empty.
 * `KeyValueStore.layerMemory` serves {@link purgeExpiredKV} too (through its
 * `keys`); this layer also provides the listing, for code that reads it.
 */
export const layerMemoryKeyValueStore: Layer.Layer<
  KeyValueStore.KeyValueStore | KeyValueStoreKeys | KeyValueStoreTake
> = Layer.unwrap(
  Effect.sync(() => {
    const entries = MutableHashMap.empty<string, string>();
    return Layer.mergeAll(
      Layer.succeed(
        KeyValueStore.KeyValueStore,
        KeyValueStore.makeStringOnly({
          get: (key) => Effect.sync(() => Option.getOrUndefined(MutableHashMap.get(entries, key))),
          set: (key, value) => Effect.sync(() => void MutableHashMap.set(entries, key, value)),
          remove: (key) => Effect.sync(() => void MutableHashMap.remove(entries, key)),
          clear: Effect.sync(() => void MutableHashMap.clear(entries)),
          size: Effect.sync(() => MutableHashMap.size(entries)),
          keys: Effect.sync(() => Array.fromIterable(MutableHashMap.keys(entries))),
        }),
      ),
      Layer.succeed(KeyValueStoreKeys, {
        list: (prefix) =>
          Effect.sync(() =>
            Array.filter(Array.fromIterable(MutableHashMap.keys(entries)), (key) =>
              key.startsWith(prefix),
            ),
          ),
      }),
      Layer.succeed(KeyValueStoreTake, {
        take: (key) =>
          Effect.sync(() => {
            const value = MutableHashMap.get(entries, key);
            MutableHashMap.remove(entries, key);
            return value;
          }),
      }),
    );
  }),
);

/**
 * How many expired records one {@link purgeExpiredKV} run deleted, per store.
 */
export interface PurgeExpiredKVResult {
  /** OAuth states deleted (`OAuthStateStoreKV`). */
  readonly oauthStates: number;
  /** WebAuthn challenges deleted (`ChallengeStoreKV`). */
  readonly webauthnChallenges: number;
  /** Pending second-factor challenges deleted, with their counts (`PendingMultiFactorStoreKV`). */
  readonly pendingMultiFactor: number;
  /** Email verification tokens deleted (`EmailVerificationStoreKV`). */
  readonly emailVerifications: number;
  /** Password reset tokens deleted (`PasswordResetStoreKV`). */
  readonly passwordResets: number;
  /** Magic-link tokens deleted (`MagicLinkStoreKV`). */
  readonly magicLinks: number;
  /** Email OTP records deleted (`EmailOtpStoreKV`). */
  readonly emailOtps: number;
  /** Email OTP failure budgets deleted (`EmailOtpStoreKV`): no wrong code for `otpFailureRetention`. */
  readonly emailOtpFailures: number;
  /** Rate-limit entries deleted (`RateLimitStoreKV`): their window, block and TTL have all passed. */
  readonly rateLimits: number;
  /** Token buckets deleted (`RateLimitStoreKV`): full again, so the same as none. */
  readonly tokenBuckets: number;
  /** Google One Tap nonces deleted (`GoogleOneTapNonceStoreKV`). */
  readonly googleOneTapNonces: number;
}

/** Options for {@link purgeExpiredKVWith}. */
export interface PurgeExpiredKVOptions {
  /**
   * How long an email-OTP failure budget outlives its latest wrong code.
   * Default 25 hours: the default backoff cap (`backoff.maxDelay`, a day) and
   * an hour's margin. Keep it at least your `maxDelay`.
   */
  readonly otpFailureRetention?: Duration.Input;
}

/** The listing a store's own `keys` gives: every key, kept under `prefix`. */
const storeKeys = (store: KeyValueStore.KeyValueStore): typeof KeyValueStoreKeys.Service => ({
  list: (prefix) =>
    store.keys.pipe(
      Effect.map(Array.filter((key) => key.startsWith(prefix))),
      Effect.mapError(
        (cause) => new Errors.AuthError({ message: "KeyValueStore keys failed", cause }),
      ),
    ),
});

/**
 * The services refuse a record once `now > expiresAt`, so an entry whose
 * expiry is `now` is still live and stays. The envelope's expiry is the
 * record's own `expiresAt`; an entry written before envelopes has only the
 * record's.
 */
const hasExpired =
  (now: number) =>
  (entry: StoredEntry<{ readonly expiresAt: number | DateTime.Utc }>): boolean =>
    Option.getOrElse(entry.expiresAt, () => epochMillis(entry.value.expiresAt)) < now;

const epochMillis = (instant: number | DateTime.Utc): number =>
  DateTime.isDateTime(instant) ? DateTime.toEpochMillis(instant) : instant;

/**
 * `RateLimiter` opens a fresh window once `now >= resetAt` and lifts a block
 * once `now >= blockedUntil`, so an entry past both counts for nothing: the
 * limiter treats its key as one it has never seen (as `./sql`'s does). The
 * envelope also carries the TTL `set` was given, which the entry outlives too.
 */
const isSpentRateLimit =
  (now: number) =>
  ({ value: entry, expiresAt }: StoredEntry<RateLimitEntry>): boolean =>
    entry.resetAt <= now &&
    (entry.blockedUntil === undefined || entry.blockedUntil <= now) &&
    !Option.exists(expiresAt, (at) => at > now);

const purgeExpiredRecords = <A>(options: {
  readonly schema: Schema.Decoder<A>;
  readonly kv: ReturnType<typeof jsonKv>;
  readonly keys: typeof KeyValueStoreKeys.Service;
  readonly prefix: string;
  readonly label: string;
  /** Whether the entry can go: the services would no longer honour it. */
  readonly isPurgeable: (entry: StoredEntry<A>) => boolean;
  readonly onRemoved?: (record: A) => Effect.Effect<void, Errors.AuthError>;
}): Effect.Effect<number, Errors.AuthError> =>
  options.keys.list(options.prefix).pipe(
    Effect.flatMap((keys) =>
      Effect.reduce(
        keys,
        () => 0,
        (removed, key) =>
          Effect.gen(function* () {
            const entry = yield* options.kv.readEntry(options.schema, key, options.label);
            if (Option.isNone(entry) || !options.isPurgeable(entry.value)) return removed;
            yield* options.kv.remove(key, options.label);
            if (options.onRemoved !== undefined) yield* options.onRemoved(entry.value.value);

            return removed + 1;
          }),
      ),
    ),
  );

/**
 * Delete every expired record from the `KeyValueStore`-backed stores (the
 * `*StoreKV` layers, and so `layerKV` and the testing package's
 * `memoryStores`); requires the `KeyValueStore`. It finds the records through
 * {@link KeyValueStoreKeys} when one is provided, and through the store's own
 * `keys` otherwise, and reads only the prefixes those stores write, so a
 * namespace shared with other data loses nothing else.
 *
 * `KeyValueStore` has no per-entry expiry, so no record goes on its own, and
 * most are written for unauthenticated requests: an OAuth state per authorize
 * redirect, a WebAuthn challenge per begin, a rate-limit entry per key counted,
 * a code or link per send. Schedule this from the host (a cron trigger on
 * Workers, a timer on a long-lived server) so the store stays bounded. Expiry
 * is read from the `Clock`, and a purge changes no outcome:
 *
 * - An OAuth state, WebAuthn challenge, pending second factor (its failure
 *   count with it), email verification, password reset, magic link, email OTP
 *   or One Tap nonce goes once its expiry is before now; the services already
 *   refuse it. A deleted token also leaves its user's or address's index.
 * - A rate-limit entry goes once its `resetAt`, its `blockedUntil` and the TTL
 *   it was `set` with are all not after now: the limiter then treats the key as
 *   one it has never seen.
 * - A token bucket goes once it would be full again: a full bucket and none
 *   are the same.
 * - An email-OTP failure budget goes once its latest wrong code is
 *   `otpFailureRetention` old ({@link purgeExpiredKVWith}): past the backoff
 *   cap the delay has fully decayed.
 *
 * Like the stores' other multi-step writes, this is read-then-delete, not
 * atomic: an OTP re-sent for the same address and
 * purpose between the read and the delete is deleted too, so that code is
 * refused and the user asks for another. That fails closed.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { DateTime, Effect, Layer, Option } from "effect"
 * import { TestClock } from "effect/testing"
 * import * as Auth from "@thomasfosterau/effect-auth"
 *
 * const StoresLive = Layer.provideMerge(
 *   Layer.merge(Auth.KeyValueStores.MagicLinkStoreKV, Auth.KeyValueStores.EmailOtpStoreKV),
 *   Auth.KeyValueStores.layerMemoryKeyValueStore,
 * )
 *
 * const program = Effect.gen(function* () {
 *   yield* TestClock.setTime(10_000)
 *   const otps = yield* Auth.Email.EmailOtpStore
 *   const record = {
 *     email: "a@example.com",
 *     otpHash: "hash",
 *     attempts: 0,
 *     createdAt: DateTime.makeUnsafe(0),
 *   }
 *   yield* otps.upsert({ ...record, purpose: "sign-in", expiresAt: DateTime.makeUnsafe(5_000) })
 *   yield* otps.upsert({
 *     ...record,
 *     purpose: "forget-password",
 *     expiresAt: DateTime.makeUnsafe(60_000),
 *   })
 *
 *   const purged = yield* Auth.KeyValueStores.purgeExpiredKV
 *   assert.equal(purged.emailOtps, 1)
 *   assert.ok(Option.isNone(yield* otps.get("a@example.com", "sign-in")))
 *   assert.ok(Option.isSome(yield* otps.get("a@example.com", "forget-password")))
 * })
 *
 * await Effect.runPromise(
 *   program.pipe(Effect.provide(Layer.merge(StoresLive, TestClock.layer()))),
 * )
 * ```
 */
export const purgeExpiredKV: Effect.Effect<
  PurgeExpiredKVResult,
  Errors.AuthError,
  KeyValueStore.KeyValueStore
> = Effect.suspend(() => purgeExpiredKVWith());

/** {@link PurgeExpiredKVOptions.otpFailureRetention}'s default. */
export const DEFAULT_KV_OTP_FAILURE_RETENTION: Duration.Duration = Duration.hours(25);

/**
 * {@link purgeExpiredKV} with options; requires the `KeyValueStore`. A
 * retention that is negative or infinite fails with `AuthError` before
 * anything is read.
 */
export const purgeExpiredKVWith = (
  options?: PurgeExpiredKVOptions,
): Effect.Effect<PurgeExpiredKVResult, Errors.AuthError, KeyValueStore.KeyValueStore> => {
  const retention = Duration.toMillis(
    options?.otpFailureRetention ?? DEFAULT_KV_OTP_FAILURE_RETENTION,
  );
  if (!(Number.isFinite(retention) && retention >= 0)) {
    return Effect.fail(
      new Errors.AuthError({
        message: "purgeExpiredKV otpFailureRetention must be a finite, non-negative duration",
      }),
    );
  }
  return KeyValueStore.KeyValueStore.use((store) =>
    Effect.gen(function* () {
      const listing = yield* Effect.serviceOption(KeyValueStoreKeys);
      const keys = Option.getOrElse(listing, () => storeKeys(store));
      const now = yield* Clock.currentTimeMillis;

      const kv = jsonKv(store);
      const expired = hasExpired(now);
      const purge = <A>(
        schema: Schema.Decoder<A>,
        label: string,
        prefix: string,
        isPurgeable: (entry: StoredEntry<A>) => boolean,
        onRemoved?: (record: A) => Effect.Effect<void, Errors.AuthError>,
      ) =>
        purgeExpiredRecords<A>({
          schema,
          kv,
          keys,
          prefix,
          label: `purgeExpired.${label}`,
          isPurgeable,
          ...definedKeys({ onRemoved }),
        });
      return {
        oauthStates: yield* purge(OAuthStateRecord, "oauthStates", oauthStateKey(""), expired),
        webauthnChallenges: yield* purge(
          StoredChallengeRecord,
          "webauthnChallenges",
          "webauthn-challenge:",
          expired,
        ),
        pendingMultiFactor: yield* purge(
          PendingMultiFactorRecord,
          "pendingMultiFactor",
          pendingMultiFactorKey(""),
          expired,
          (pending) =>
            kv.indexRemove(
              pendingMultiFactorUserKey(pending.userId),
              pending.token,
              "purgeExpired.pendingMultiFactor",
            ),
        ),
        emailVerifications: yield* purge(
          EmailVerificationRecord,
          "emailVerifications",
          emailVerificationTokenKey(""),
          expired,
          (verification) =>
            kv.indexRemove(
              emailVerificationUserKey(verification.userId),
              verification.token,
              "purgeExpired.emailVerifications",
            ),
        ),
        passwordResets: yield* purge(
          PasswordResetRecord,
          "passwordResets",
          passwordResetTokenKey(""),
          expired,
          (reset) =>
            kv.indexRemove(
              passwordResetUserKey(reset.userId),
              reset.token,
              "purgeExpired.passwordResets",
            ),
        ),
        magicLinks: yield* purge(
          MagicLinkRecord,
          "magicLinks",
          magicLinkTokenKey(""),
          expired,
          (token) =>
            kv.indexRemove(magicLinkEmailKey(token.email), token.token, "purgeExpired.magicLinks"),
        ),
        emailOtps: yield* purge(EmailOtpStoredRecord, "emailOtps", "email-otp:", expired),
        emailOtpFailures: yield* purge(
          OtpFailuresRecord,
          "emailOtpFailures",
          "email-otp-failures:",
          ({ value }) => DateTime.toEpochMillis(value.lastFailureAt) < now - retention,
        ),
        rateLimits: yield* purge(
          RateLimitRecord,
          "rateLimits",
          rateLimitKey(""),
          isSpentRateLimit(now),
        ),
        tokenBuckets: yield* purge(TokenBucketRecord, "tokenBuckets", tokenBucketKey(""), (entry) =>
          Option.exists(entry.expiresAt, (at) => at <= now),
        ),
        googleOneTapNonces: yield* purge(
          NonceRecord,
          "googleOneTapNonces",
          googleOneTapNonceKey(""),
          expired,
        ),
      } satisfies PurgeExpiredKVResult;
    }),
  );
};

// ---------------------------------------------------------------------------
// PendingMultiFactorStore
// ---------------------------------------------------------------------------

const pendingMultiFactorKey = (token: string) => `pending-multi-factor:${token}`;
const pendingMultiFactorUserKey = (userId: string) => `pending-multi-factor-user:${userId}`;

/**
 * A pending challenge as stored: the record plus its failed-attempt count, so
 * deleting (or purging) the challenge drops the count with it. Records
 * written before the count existed read as zero attempts.
 */
interface StoredPendingMultiFactor extends PendingMultiFactor {
  readonly failedAttempts?: number;
}

const withoutAttempts = (stored: StoredPendingMultiFactor): PendingMultiFactor =>
  Struct.omit(stored, ["failedAttempts"]);

/**
 * Build a {@link PendingMultiFactorStore} over the ambient `KeyValueStore`.
 *
 * `deleteByUserId` is served by a secondary index key per user holding the
 * user's live challenges, which {@link purgeExpiredKV} prunes as it deletes
 * them.
 *
 * **Development and single-process use only**: its
 * counts are read-modify-write, so across processes parallel attempts share
 * a count. In production use `./sql` or another store with atomic counters.
 */
export const pendingMultiFactorStoreKV: Effect.Effect<
  typeof PendingMultiFactorStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  // Counting a failure rewrites the record, so whatever removes one waits for
  // it: a count landing later would bring the challenge back.
  const recordLock = backendLock(store, "pending-multi-factor");
  const read = (token: string, label: string) =>
    kv.read(PendingMultiFactorRecord, pendingMultiFactorKey(token), label);
  const self = {
    create: (pending) =>
      Effect.gen(function* () {
        yield* kv.writeExpiring(
          pendingMultiFactorKey(pending.token),
          encodePendingMultiFactorRecord({ ...pending, failedAttempts: 0 }),
          DateTime.toEpochMillis(pending.expiresAt),
          "pendingMultiFactor.create",
        );
        yield* kv.indexAdd(
          pendingMultiFactorUserKey(pending.userId),
          pending.token,
          "pendingMultiFactor.create",
        );

        return pending;
      }),
    get: (token) =>
      read(token, "pendingMultiFactor.get").pipe(Effect.map(Option.map(withoutAttempts))),
    recordFailedAttempt: (token) =>
      recordLock.withPermit(
        Effect.gen(function* () {
          const found = yield* read(token, "pendingMultiFactor.recordFailedAttempt");
          if (Option.isNone(found)) {
            return yield* new Errors.AuthError({
              message: "Pending multi-factor challenge not found",
            });
          }
          const stored = found.value;
          const failedAttempts = (stored.failedAttempts ?? 0) + 1;
          yield* kv.writeExpiring(
            pendingMultiFactorKey(token),
            encodePendingMultiFactorRecord({ ...stored, failedAttempts }),
            DateTime.toEpochMillis(stored.expiresAt),
            "pendingMultiFactor.recordFailedAttempt",
          );

          return failedAttempts;
        }),
      ),
    delete: (token) =>
      recordLock.withPermit(
        Effect.gen(function* () {
          const existing = yield* read(token, "pendingMultiFactor.delete");
          yield* kv.remove(pendingMultiFactorKey(token), "pendingMultiFactor.delete");
          if (Option.isSome(existing)) {
            yield* kv.indexRemove(
              pendingMultiFactorUserKey(existing.value.userId),
              token,
              "pendingMultiFactor.delete",
            );
          }
        }),
      ),
    deleteByUserId: (userId) =>
      recordLock.withPermit(
        kv.clearIndex(
          pendingMultiFactorUserKey(userId),
          "pendingMultiFactor.deleteByUserId",
          (tokens) =>
            Effect.forEach(
              tokens,
              (token) =>
                kv.remove(pendingMultiFactorKey(token), "pendingMultiFactor.deleteByUserId"),
              { concurrency: 1, discard: true },
            ),
        ),
      ),
  } satisfies Omit<typeof PendingMultiFactorStore.Service, "consume">;
  return {
    ...self,
    consume: (token) =>
      takeRecord(
        PendingMultiFactorRecord,
        pendingMultiFactorKey(token),
        "pendingMultiFactor.consume",
      ).pipe(
        (taking) => recordLock.withPermit(taking),
        Effect.tap((taken) =>
          Option.isSome(taken)
            ? kv.indexRemove(
                pendingMultiFactorUserKey(taken.value.userId),
                token,
                "pendingMultiFactor.consume",
              )
            : Effect.void,
        ),
        Effect.map(Option.map(withoutAttempts)),
      ),
  } satisfies typeof PendingMultiFactorStore.Service;
});

/**
 * `PendingMultiFactorStore` layer backed by `KeyValueStore`. Development and
 * single-process use only; see {@link pendingMultiFactorStoreKV}.
 */
export const PendingMultiFactorStoreKV: Layer.Layer<
  PendingMultiFactorStore,
  never,
  KeyValueStore.KeyValueStore
> = Layer.effect(PendingMultiFactorStore, pendingMultiFactorStoreKV);

// ---------------------------------------------------------------------------
// IdentifierStore
// ---------------------------------------------------------------------------

/** Wire format: dates stored as epoch-millisecond integers. */
interface StoredIdentifier {
  readonly id: string;
  readonly userId: string;
  readonly type: IdentifierType;
  readonly value: string;
  readonly verified: boolean;
  readonly verifiedAt?: number;
  readonly createdAt: number;
}

const identifierKey = (id: string) => `identifier:${id}`;
/** Oldest identifier first. */
const identifierByCreatedAt: Order.Order<Identifier> = Order.mapInput(
  DateTime.Order,
  (identifier: Identifier) => identifier.createdAt,
);
const identifierTypeValueKey = (type: IdentifierType, value: string) =>
  `identifier:type-value:${type}:${value}`;
const identifierUserKey = (userId: string) => `identifier:user:${userId}`;

const decodeIdentifier = (stored: StoredIdentifier): Identifier => ({
  id: stored.id,
  userId: stored.userId,
  type: stored.type,
  value: stored.value,
  verified: stored.verified,
  ...definedKeys({
    verifiedAt:
      stored.verifiedAt !== undefined ? DateTime.makeUnsafe(stored.verifiedAt) : undefined,
  }),
  createdAt: DateTime.makeUnsafe(stored.createdAt),
});

const encodeIdentifier = (identifier: Identifier): StoredIdentifier => ({
  id: identifier.id,
  userId: identifier.userId,
  type: identifier.type,
  value: identifier.value,
  verified: identifier.verified,
  ...definedKeys({
    verifiedAt:
      identifier.verifiedAt !== undefined
        ? DateTime.toEpochMillis(identifier.verifiedAt)
        : undefined,
  }),
  createdAt: DateTime.toEpochMillis(identifier.createdAt),
});

/**
 * Build an {@link IdentifierStore} over the ambient `KeyValueStore`.
 *
 * **Development and single-process use only**: a
 * `KeyValueStore` has no unique index, so `create` and `replace` check that
 * a value is free with a read before they write. Within one process the
 * check and the write run under the backend's claim lock, but two processes
 * can both claim one address. `byo-stores.md` makes a real unique constraint a must;
 * in production use `./sql` or another store with one.
 *
 * Key layout:
 * - `identifier:${id}` — primary record (full `StoredIdentifier`)
 * - `identifier:type-value:${type}:${value}` — id for `getByValue` lookups
 * - `identifier:user:${userId}` — JSON array of ids for `listByUser` /
 *   `deleteByUser`
 */
export const identifierStoreKV: Effect.Effect<
  typeof IdentifierStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = KeyValueStore.KeyValueStore.useSync((store) => {
  const kv = jsonKv(store);
  const claimLock = backendLock(store, "identifier-claim");

  const getByValue = (type: IdentifierType, value: string, label: string) =>
    Effect.gen(function* () {
      const id = yield* kv.read(Schema.String, identifierTypeValueKey(type, value), label);
      if (Option.isNone(id)) return Option.none<Identifier>();
      const stored = yield* kv.read(StoredIdentifierRecord, identifierKey(id.value), label);

      return Option.map(stored, decodeIdentifier);
    });

  const create = (identifier: Identifier, label: string) =>
    Effect.gen(function* () {
      const stored = encodeIdentifier(identifier);
      yield* kv.write(identifierKey(identifier.id), stored, label);
      yield* kv.write(
        identifierTypeValueKey(identifier.type, identifier.value),
        identifier.id,
        label,
      );
      yield* kv.indexAdd(identifierUserKey(identifier.userId), identifier.id, label);

      return identifier;
    });

  const remove = (id: string, label: string) =>
    Effect.gen(function* () {
      const found = yield* kv.read(StoredIdentifierRecord, identifierKey(id), label);
      if (Option.isNone(found)) return;
      const stored = found.value;
      yield* kv.remove(identifierKey(id), label);
      yield* kv.remove(identifierTypeValueKey(stored.type, stored.value), label);
      yield* kv.indexRemove(identifierUserKey(stored.userId), id, label);
    });

  return {
    getByValue: (type, value) => getByValue(type, value, "identifier.getByValue"),

    listByUser: (userId) =>
      Effect.gen(function* () {
        const ids = yield* kv.readIndex(identifierUserKey(userId), "identifier.listByUser");
        const records = yield* Effect.forEach(
          ids,
          (id) => kv.read(StoredIdentifierRecord, identifierKey(id), "identifier.listByUser"),
          { concurrency: "unbounded" },
        );

        return Array.sort(
          Array.map(Array.getSomes(records), decodeIdentifier),
          identifierByCreatedAt,
        );
      }),

    // `(type, value)` is unique: a claimed pair is refused with `AuthError`, as
    // a unique index would refuse it, so `claimIdentifier` reports it as taken.
    // A read before the write, under the claim lock.
    create: (identifier) =>
      claimLock.withPermit(
        Effect.gen(function* () {
          if (
            Option.isSome(yield* getByValue(identifier.type, identifier.value, "identifier.create"))
          ) {
            return yield* new Errors.AuthError({
              message: `Identifier (${identifier.type}) already exists`,
            });
          }
          return yield* create(identifier, "identifier.create");
        }),
      ),

    // A KeyValueStore has no transactions: the replacement is claimed before
    // the old record is released, so a failure in between leaves the user
    // holding both, never neither. The taken-value check is a read before the
    // write, under the claim lock as in `create`.
    replace: (from, to) =>
      claimLock.withPermit(
        Effect.gen(function* () {
          const invalid = replaceInputError(from, to);
          if (Option.isSome(invalid)) return yield* invalid.value;
          const held = yield* kv.read(
            StoredIdentifierRecord,
            identifierKey(from.id),
            "identifier.replace",
          );
          if (
            Option.isNone(held) ||
            held.value.userId !== from.userId ||
            held.value.type !== from.type ||
            held.value.value !== from.value
          ) {
            return Option.none();
          }
          if (Option.isSome(yield* getByValue(to.type, to.value, "identifier.replace"))) {
            return yield* new Errors.AuthError({
              message: `Identifier (${to.type}) already exists`,
            });
          }
          yield* create(to, "identifier.replace");
          yield* remove(from.id, "identifier.replace");

          return Option.some(to);
        }),
      ),

    setVerified: (id, verifiedAt) =>
      Effect.gen(function* () {
        const stored = yield* kv.read(
          StoredIdentifierRecord,
          identifierKey(id),
          "identifier.setVerified",
        );
        if (Option.isNone(stored)) return Option.none();
        const updated: StoredIdentifier = {
          ...stored.value,
          verified: true,
          verifiedAt: DateTime.toEpochMillis(verifiedAt),
        };
        yield* kv.write(identifierKey(id), updated, "identifier.setVerified");

        return Option.some(decodeIdentifier(updated));
      }),

    delete: (id) => remove(id, "identifier.delete"),

    deleteByUser: (userId) =>
      kv.clearIndex(identifierUserKey(userId), "identifier.deleteByUser", (ids) =>
        Effect.forEach(
          ids,
          (id) =>
            Effect.gen(function* () {
              const stored = yield* kv.read(
                StoredIdentifierRecord,
                identifierKey(id),
                "identifier.deleteByUser",
              );
              if (Option.isNone(stored)) return;
              yield* kv.remove(identifierKey(id), "identifier.deleteByUser");
              yield* kv.remove(
                identifierTypeValueKey(stored.value.type, stored.value.value),
                "identifier.deleteByUser",
              );
            }),
          { concurrency: 1, discard: true },
        ),
      ),
  } satisfies typeof IdentifierStore.Service;
});

/**
 * `IdentifierStore` layer backed by `KeyValueStore`.
 *
 * Development and single-process use only; see {@link identifierStoreKV}.
 * Unlike the ephemeral stores, identifier records are long-lived, so even
 * then give it a `KeyValueStore` backend that persists data across restarts
 * (the file system, SQLite through `KeyValueStore.layerSql`).
 */
export const IdentifierStoreKV: Layer.Layer<IdentifierStore, never, KeyValueStore.KeyValueStore> =
  Layer.effect(IdentifierStore, identifierStoreKV);

// ---------------------------------------------------------------------------
// GoogleOneTapNonceStore
// ---------------------------------------------------------------------------

const googleOneTapNonceKey = (nonceHash: string) => `google-one-tap-nonce:${nonceHash}`;

/**
 * Build a {@link GoogleOneTapNonceStore} over the ambient `KeyValueStore`.
 *
 * Entries are keyed by the nonce's digest and hold its `expiresAt` (stored as epoch
 * ms), which `GoogleOneTap.signIn` checks after spending the entry, so every
 * nonce is single-use whether or not it is still valid. `consume` takes the
 * entry with one {@link KeyValueStoreTake} call when that service is provided
 * where the store is built, else under a semaphore this store owns (atomic
 * within one process).
 */
export const googleOneTapNonceStoreKV: Effect.Effect<
  typeof GoogleOneTapNonceStore.Service,
  never,
  KeyValueStore.KeyValueStore
> = Effect.map(singleUseContext, ({ store, take }) => {
  const kv = jsonKv(store);
  const takeRecord = makeTakeRecord(store, take);
  return {
    create: (nonceHash, expiresAt) =>
      kv.writeExpiring(
        googleOneTapNonceKey(nonceHash),
        encodeNonceRecord({ expiresAt }),
        DateTime.toEpochMillis(expiresAt),
        "googleOneTapNonce.create",
      ),
    consume: (nonceHash) =>
      takeRecord(NonceRecord, googleOneTapNonceKey(nonceHash), "googleOneTapNonce.consume"),
  } satisfies typeof GoogleOneTapNonceStore.Service;
});

/**
 * `GoogleOneTapNonceStore` layer backed by `KeyValueStore`. It is also
 * `FedCm.FedCmNonceStore`, which is the same service.
 */
export const GoogleOneTapNonceStoreKV: Layer.Layer<
  GoogleOneTapNonceStore,
  never,
  KeyValueStore.KeyValueStore
> = Layer.effect(GoogleOneTapNonceStore, googleOneTapNonceStoreKV);

// ---------------------------------------------------------------------------
// Aggregate layer
// ---------------------------------------------------------------------------

/**
 * The token and state stores, backed by the ambient `KeyValueStore`: OAuth
 * states, WebAuthn challenges, email verification, password reset and
 * magic-link tokens. This is the bundle for a deployment; it leaves out the
 * counter stores, which are single-process only ({@link layerKVSingleProcess}), so
 * provide `RateLimitStore`, `EmailOtpStore` and `PendingMultiFactorStore`
 * from `@thomasfosterau/effect-auth/sql` or another store with atomic counters.
 * {@link layerKVSingleProcess} adds the KV counter stores, for development,
 * tests and one process.
 *
 * Their single-use `consume` is atomic within one process, and across
 * processes only when a {@link KeyValueStoreTake} is provided beneath, and an
 * eventually consistent backend such as Cloudflare KV can hand
 * a spent record out again, so keep these on a strongly consistent backend.
 */
export const layerKV: Layer.Layer<
  OAuthStateStore | ChallengeStore | EmailVerificationStore | PasswordResetStore | MagicLinkStore,
  never,
  KeyValueStore.KeyValueStore
> = Layer.mergeAll(
  OAuthStateStoreKV,
  ChallengeStoreKV,
  EmailVerificationStoreKV,
  PasswordResetStoreKV,
  MagicLinkStoreKV,
);

/**
 * {@link layerKV} and the KV counter stores (`RateLimitStoreKV`,
 * `EmailOtpStoreKV`, `PendingMultiFactorStoreKV`): every ephemeral store over
 * the ambient `KeyValueStore`. **Development, tests and a single process
 * only**: across processes the counters' read-modify-write lets parallel
 * guesses share a count.
 */
export const layerKVSingleProcess: Layer.Layer<
  Layer.Success<typeof layerKV> | RateLimitStore | EmailOtpStore | PendingMultiFactorStore,
  never,
  KeyValueStore.KeyValueStore
> = Layer.mergeAll(layerKV, RateLimitStoreKV, EmailOtpStoreKV, PendingMultiFactorStoreKV);
