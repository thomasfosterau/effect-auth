/**
 * A tamper-evident audit trail: an append-only chain of records, each holding
 * the SHA-256 digest of the one before, anchored by signed checkpoints, and a
 * verifier that walks it and reports the first break.
 *
 * @module AuditLog
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Order from "effect/Order";
import * as Record from "effect/Record";
import * as Ref from "effect/Ref";
import * as Result from "effect/Result";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import { Digest, Mac, Signature } from "effect/crypto";
import { Base64Url, Hex } from "effect/encoding";
import { Jwk } from "effect/jose";
import * as Errors from "./Errors.ts";
import { everyKey, keySets, macAlgorithm, RootSecret, type KeySuite } from "./RootSecret.ts";
import * as Signer from "./Signer.ts";
import { timingSafeEqualBytes } from "./TokenHash.ts";

/**
 * A record's fields beside its event: identifiers, discriminators and flags,
 * never a credential or personal data.
 *
 * @since 0.13.0
 */
export const AuditFields = Schema.Record(
  Schema.String,
  Schema.Union([Schema.String, Schema.Boolean]),
);

/** @since 0.13.0 */
export type AuditFields = typeof AuditFields.Type;

/**
 * The severity an event was logged at.
 *
 * @since 0.13.0
 */
export const AuditLevel = Schema.Literals(["info", "warning", "error"]);

/** @since 0.13.0 */
export type AuditLevel = typeof AuditLevel.Type;

/**
 * What a caller records: the event's name (an OWASP Logging Vocabulary name
 * such as `authn_login_success`), its level and its fields.
 *
 * @since 0.13.0
 */
export interface AuditEntry {
  readonly event: string;
  readonly level: AuditLevel;
  readonly fields: AuditFields;
}

/**
 * One link of the chain. `sequence` counts from 1 with no gaps;
 * `previousDigest` is the digest of record `sequence - 1` ({@link genesisDigest}
 * for the first); `digest` is the SHA-256 of the record's canonical encoding,
 * `previousDigest` included, as lowercase hex. `occurredAt` is epoch
 * milliseconds.
 *
 * @since 0.13.0
 */
export const AuditRecord = Schema.Struct({
  sequence: Schema.Int,
  occurredAt: Schema.Int,
  event: Schema.String,
  level: AuditLevel,
  fields: AuditFields,
  previousDigest: Schema.String,
  digest: Schema.String,
});

/** @since 0.13.0 */
export type AuditRecord = typeof AuditRecord.Type;

/**
 * A signed statement that the chain's record `sequence` has `digest`: an
 * anchor that a writer of the store alone cannot forge, so rewriting or
 * truncating the chain behind it is detectable. `signature` is base64url;
 * `keyId` names the signer's key.
 *
 * @since 0.13.0
 */
export const AuditCheckpoint = Schema.Struct({
  sequence: Schema.Int,
  digest: Schema.String,
  signedAt: Schema.Int,
  keyId: Schema.String,
  signature: Schema.String,
});

/** @since 0.13.0 */
export type AuditCheckpoint = typeof AuditCheckpoint.Type;

/**
 * The `previousDigest` of the first record: 64 zeros.
 *
 * @since 0.13.0
 */
export const genesisDigest = "0".repeat(64);

/**
 * Storage for the chain. It has no update and no delete: an implementation
 * keeps both tables insert-only, and a deployment withholds `UPDATE` and
 * `DELETE` from the application's role (`docs/OBSERVABILITY.md`).
 *
 * @since 0.13.0
 */
export class AuditStore extends Context.Service<
  AuditStore,
  {
    /**
     * Writes `record` unless its `sequence` is taken, and answers whether it
     * wrote. Of concurrent appends of one sequence exactly one lands, so the
     * chain never forks across processes.
     */
    readonly append: (record: AuditRecord) => Effect.Effect<boolean, Errors.AuthError>;
    /** The record with the highest sequence, or none on an empty chain. */
    readonly head: Effect.Effect<Option.Option<AuditRecord>, Errors.AuthError>;
    /** At most `limit` records with a sequence above `after`, in sequence order. */
    readonly records: (
      after: number,
      limit: number,
    ) => Effect.Effect<ReadonlyArray<AuditRecord>, Errors.AuthError>;
    /** Writes a checkpoint; one for a sequence already anchored is a no-op. */
    readonly appendCheckpoint: (
      checkpoint: AuditCheckpoint,
    ) => Effect.Effect<void, Errors.AuthError>;
    /** At most `limit` checkpoints with a sequence above `after`, in sequence order. */
    readonly checkpoints: (
      after: number,
      limit: number,
    ) => Effect.Effect<ReadonlyArray<AuditCheckpoint>, Errors.AuthError>;
  }
>()("@effect-auth/AuditStore") {}

/**
 * Signs and verifies checkpoints. {@link AuditCheckpointSigner.layerSigner}
 * signs through the {@link Signer.Signer} with its active asymmetric key, so
 * anyone holding the public keys can verify the anchors without a secret
 * (non-repudiation). {@link AuditCheckpointSigner.layerRootSecret} uses
 * HMAC-SHA256 under a key derived from the root secret instead: anyone holding
 * the store but not the secret cannot forge an anchor, but only a holder of
 * the secret can verify one.
 *
 * @since 0.13.0
 */
export class AuditCheckpointSigner extends Context.Service<
  AuditCheckpointSigner,
  {
    /** The id of the key new checkpoints are signed with, stored with each one. */
    readonly activeKeyId: Effect.Effect<string, Errors.AuthError>;
    /** Sign `payload` with the key `keyId`. */
    readonly sign: (
      keyId: string,
      payload: Uint8Array,
    ) => Effect.Effect<Uint8Array, Errors.AuthError>;
    /** Whether `signature` is valid for `payload` under the key `keyId`; an unknown key is `false`. */
    readonly verify: (
      keyId: string,
      payload: Uint8Array,
      signature: Uint8Array,
    ) => Effect.Effect<boolean, Errors.AuthError>;
  }
>()("@effect-auth/AuditCheckpointSigner") {
  /**
   * HMAC-SHA256 under the root secret's `audit-checkpoint` key (HMAC-SHA384
   * under its `sha384` key in the `cnsa2` crypto profile, checkpoints signed
   * under the SHA-256 one still verifying); checkpoints
   * signed under a previous secret (`RootSecretOptions.previous`) still
   * verify until it is dropped.
   */
  static readonly layerRootSecret: Layer.Layer<AuditCheckpointSigner, never, RootSecret | Mac.Mac> =
    Layer.effect(
      AuditCheckpointSigner,
      Effect.gen(function* () {
        const mac = yield* Mac.Mac;
        const all = yield* everyKey(yield* keySets("audit-checkpoint", { readAll: true }));
        const keys = yield* Effect.forEach(
          all,
          Effect.fn("AuditCheckpointSigner.importKey")(function* (entry: {
            readonly suite: KeySuite;
            readonly key: Uint8Array;
          }) {
            const key = yield* Effect.orDie(Mac.key(macAlgorithm[entry.suite], entry.key));
            const sign = (data: Uint8Array) => Effect.orDie(mac.sign(key, data));
            const id = Hex.encode((yield* sign(keyIdLabel)).subarray(0, 8));

            return { id, sign } as const;
          }),
          { concurrency: 1 },
        );

        const [signing] = keys;
        const find = (keyId: string) => Array.findFirst(keys, (key) => key.id === keyId);
        return AuditCheckpointSigner.of({
          activeKeyId: Effect.succeed(signing.id),
          sign: (keyId, payload) =>
            Option.match(find(keyId), {
              onNone: () =>
                Effect.fail(new Errors.AuthError({ message: "Unknown checkpoint key" })),
              onSome: (key) => key.sign(payload),
            }),
          verify: (keyId, payload, signature) =>
            Option.match(find(keyId), {
              onNone: () => Effect.succeed(false),
              onSome: (key) =>
                Effect.map(key.sign(payload), (expected) =>
                  timingSafeEqualBytes(expected, signature),
                ),
            }),
        });
      }),
    );

  /**
   * Signs with the {@link Signer.Signer}'s active key and verifies against
   * the public JWK ({@link Signer.publicJwk}) of whichever of its `keys`
   * signed. A checkpoint stays verifiable only while the signer still lists
   * its key: keep retired keys, or archive their public JWKs, for as long as
   * the trail is kept.
   */
  static readonly layerSigner: Layer.Layer<
    AuditCheckpointSigner,
    never,
    Signer.Signer | Signature.Signature
  > = Layer.effect(
    AuditCheckpointSigner,
    Effect.gen(function* () {
      const signer = yield* Signer.Signer;
      const signature = yield* Signature.Signature;

      return AuditCheckpointSigner.of({
        activeKeyId: Effect.map(signer.activeKey, (key) => key.id).pipe(asAuthError),
        sign: (keyId, payload) => asAuthError(signer.sign(keyId, payload)),
        verify: Effect.fn("AuditCheckpointSigner.verify")(function* (
          keyId: string,
          payload: Uint8Array,
          bytes: Uint8Array,
        ) {
          const key = Array.findFirst(
            yield* asAuthError(signer.keys),
            (signerKey) => signerKey.id === keyId,
          );
          if (Option.isNone(key)) return false;
          return yield* Jwk.importPublic(Signer.publicJwk(key.value), key.value.algorithm).pipe(
            Effect.flatMap((publicKey) => signature.verify(publicKey.key, bytes, payload)),
            Effect.mapError(
              (cause) => new Errors.AuthError({ message: "Cannot verify a checkpoint", cause }),
            ),
          );
        }),
      });
    }),
  );
}

/** A {@link Signer.SignerError} as the `AuthError` the audit log fails with. */
const asAuthError = <A>(
  self: Effect.Effect<A, Signer.SignerError | Errors.AuthError>,
): Effect.Effect<A, Errors.AuthError> =>
  Effect.mapError(self, (error) =>
    Predicate.isTagged(error, "SignerError")
      ? new Errors.AuthError({ message: error.message, cause: error })
      : error,
  );

const encoder = new TextEncoder();
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));
const keyIdLabel = encoder.encode("effect-auth audit checkpoint key id");

/** The bytes a record's digest covers: a JSON array, its fields sorted by key. */
const canonicalRecord = (record: Omit<AuditRecord, "digest">): Uint8Array =>
  encoder.encode(
    encodeJson([
      "effect-auth/audit/v1",
      record.sequence,
      record.occurredAt,
      record.event,
      record.level,
      Array.sortWith(Record.toEntries(record.fields), ([key]) => key, Order.String),
      record.previousDigest,
    ]),
  );

/** The bytes a checkpoint's signature covers. */
const checkpointPayload = (checkpoint: Omit<AuditCheckpoint, "signature">): Uint8Array =>
  encoder.encode(
    encodeJson([
      "effect-auth/audit-checkpoint/v1",
      checkpoint.sequence,
      checkpoint.digest,
      checkpoint.signedAt,
      checkpoint.keyId,
    ]),
  );

/**
 * The digest a record with these contents must carry.
 *
 * @since 0.13.0
 */
export const recordDigest = (
  record: Omit<AuditRecord, "digest">,
): Effect.Effect<string, never, Digest.Digest> =>
  Digest.Digest.use((digest) => digest.digestHex(Digest.sha256, canonicalRecord(record)));

/**
 * Where and why {@link verify} found the chain broken.
 *
 * - `gap`: record `sequence` is missing (deleted, or never written).
 * - `link`: its `previousDigest` is not the digest of the record before.
 * - `digest`: its contents do not hash to its `digest` (edited).
 * - `checkpoint-signature`: the checkpoint at `sequence` does not verify.
 * - `checkpoint-mismatch`: the checkpoint at `sequence` names another digest
 *   than the record's (the chain was rewritten behind it).
 * - `truncated`: a checkpoint anchors `sequence`, which the chain no longer
 *   reaches (its tail was deleted).
 *
 * @since 0.13.0
 */
export type AuditBreakReason =
  | "gap"
  | "link"
  | "digest"
  | "checkpoint-signature"
  | "checkpoint-mismatch"
  | "truncated";

/**
 * The outcome of {@link verify}.
 *
 * @since 0.13.0
 */
export type AuditVerification =
  | {
      readonly _tag: "Intact";
      /** How many records were checked. */
      readonly records: number;
      /** The last record checked; `0` when there was none. */
      readonly lastSequence: number;
      /**
       * The last record a valid checkpoint anchors; `0` when none does. The
       * records after it are protected only by the chain, so deleting them
       * together with nothing else goes unnoticed until the next checkpoint.
       */
      readonly anchoredThrough: number;
    }
  | {
      readonly _tag: "Broken";
      /** The first sequence at which the chain is broken. */
      readonly sequence: number;
      readonly reason: AuditBreakReason;
    };

/**
 * Options for {@link verify}.
 *
 * @since 0.13.0
 */
export interface VerifyOptions {
  /** The first sequence to check. Default 1. */
  readonly from?: number;
  /** The last sequence to check. Default the chain's head. */
  readonly to?: number;
  /** Records read per query. Default 500. */
  readonly pageSize?: number;
}

const broken = (sequence: number, reason: AuditBreakReason): AuditVerification => ({
  _tag: "Broken",
  sequence,
  reason,
});

/** Every item `read` pages out after `after`, up to and including `to`. */
const pages = <A extends { readonly sequence: number }>(
  read: (after: number, limit: number) => Effect.Effect<ReadonlyArray<A>, Errors.AuthError>,
  after: number,
  to: number,
  pageSize: number,
  visit: (item: A) => Effect.Effect<Option.Option<AuditVerification>, Errors.AuthError>,
): Effect.Effect<Option.Option<AuditVerification>, Errors.AuthError> =>
  Effect.flatMap(read(after, pageSize), (page) => {
    const inRange = Array.takeWhile(page, (item) => item.sequence <= to);
    const next = Array.last(page).pipe(
      Option.filter(() => page.length === pageSize && inRange.length === page.length),
    );
    return Effect.flatMap(
      firstBreak(inRange, visit),
      Option.match({
        onSome: (found) => Effect.succeedSome(found),
        onNone: () =>
          Option.match(next, {
            onNone: () => Effect.succeedNone,
            onSome: (last) => pages(read, last.sequence, to, pageSize, visit),
          }),
      }),
    );
  });

/** The first break `visit` reports, visiting `items` in order and stopping there. */
const firstBreak = <A>(
  items: ReadonlyArray<A>,
  visit: (item: A) => Effect.Effect<Option.Option<AuditVerification>, Errors.AuthError>,
): Effect.Effect<Option.Option<AuditVerification>, Errors.AuthError> =>
  Array.match(items, {
    onEmpty: () => Effect.succeedNone,
    onNonEmpty: (nonEmpty) =>
      Effect.flatMap(
        visit(Array.headNonEmpty(nonEmpty)),
        Option.match({
          onSome: (found) => Effect.succeedSome(found),
          onNone: () => firstBreak(Array.tailNonEmpty(nonEmpty), visit),
        }),
      ),
  });

/**
 * Walks the chain from `from` to `to` and reports the first break: a missing
 * record, a broken link, an edited record, or a checkpoint that does not
 * verify or no longer matches the chain. Every checkpoint at or after `from`
 * is checked, those past `to` only for truncation when `to` is the head.
 *
 * @since 0.13.0
 */
export const verify = (
  options: VerifyOptions = {},
): Effect.Effect<
  AuditVerification,
  Errors.AuthError,
  AuditStore | AuditCheckpointSigner | Digest.Digest
> =>
  Effect.gen(function* () {
    const store = yield* AuditStore;
    const signer = yield* AuditCheckpointSigner;
    const digestService = yield* Digest.Digest;
    const pageSize = Math.max(1, options.pageSize ?? 500);
    const from = Math.max(1, options.from ?? 1);
    const head = Option.match(yield* store.head, {
      onNone: () => 0,
      onSome: (result) => result.sequence,
    });
    const to = Math.min(options.to ?? head, head);

    // The digest of record `sequence - 1`, as stored, so the first link checks.
    const before = from === 1 ? [] : yield* store.records(from - 2, 1);
    let previous = Option.match(Array.head(before), {
      onNone: () => genesisDigest,
      onSome: (record) => record.digest,
    });
    if (
      from > 1 &&
      Array.head(before).pipe(Option.exists((result) => result.sequence !== from - 1))
    ) {
      return broken(from - 1, "gap");
    }

    // Checkpoints at or after `from`, keyed by the sequence they anchor.
    const anchors = MutableHashMap.empty<number, AuditCheckpoint>();
    const checkpointBreak = yield* pages(
      store.checkpoints,
      from - 1,
      Number.MAX_SAFE_INTEGER,
      pageSize,
      (checkpoint) =>
        Effect.gen(function* () {
          const signature = Base64Url.decode(checkpoint.signature);
          const valid =
            Result.isSuccess(signature) &&
            (yield* signer.verify(
              checkpoint.keyId,
              checkpointPayload(checkpoint),
              signature.success,
            ));

          if (!valid) return Option.some(broken(checkpoint.sequence, "checkpoint-signature"));
          if (checkpoint.sequence > head)
            return Option.some(broken(checkpoint.sequence, "truncated"));
          MutableHashMap.set(anchors, checkpoint.sequence, checkpoint);
          return Option.none();
        }),
    );
    if (Option.isSome(checkpointBreak)) return checkpointBreak.value;

    let expected = from;
    let anchoredThrough = 0;
    const recordBreak = yield* pages(store.records, from - 1, to, pageSize, (record) =>
      Effect.gen(function* () {
        if (record.sequence !== expected) return Option.some(broken(expected, "gap"));
        if (record.previousDigest !== previous) return Option.some(broken(record.sequence, "link"));
        const recomputed = yield* digestService.digestHex(Digest.sha256, canonicalRecord(record));

        if (recomputed !== record.digest) return Option.some(broken(record.sequence, "digest"));
        const anchor = MutableHashMap.get(anchors, record.sequence);
        if (Option.isSome(anchor)) {
          if (anchor.value.digest !== record.digest) {
            return Option.some(broken(record.sequence, "checkpoint-mismatch"));
          }
          anchoredThrough = record.sequence;
        }
        previous = record.digest;
        expected = record.sequence + 1;
        return Option.none();
      }),
    );

    if (Option.isSome(recordBreak)) return recordBreak.value;
    if (expected <= to) return broken(expected, "gap");
    return {
      _tag: "Intact",
      records: expected - from,
      lastSequence: expected - 1,
      anchoredThrough,
    } satisfies AuditVerification;
  });

/**
 * Options for {@link AuditLog.layer}.
 *
 * @since 0.13.0
 */
export interface AuditLogOptions {
  /** Write a checkpoint after this many records. Default 100; `0` turns it off. */
  readonly checkpointEvery?: number;
  /**
   * Also write one this often while records arrive, from a fiber the layer's
   * scope owns. Default one minute; a zero duration turns it off.
   */
  readonly checkpointInterval?: Duration.Input;
}

/** How many times an append re-reads the head after another writer took its sequence. */
const APPEND_ATTEMPTS = 16;

/**
 * Appends audit records to the chain and anchors it with checkpoints. Appends
 * from one process are serialised; across processes the store's unique
 * sequence settles races, and the loser re-reads the head and retries.
 *
 * @since 0.13.0
 */
export class AuditLog extends Context.Service<
  AuditLog,
  {
    /** Appends `entry` as the chain's next record and returns it. */
    readonly record: (entry: AuditEntry) => Effect.Effect<AuditRecord, Errors.AuthError>;
    /** Signs the head when no checkpoint anchors it yet; returns the new checkpoint. */
    readonly checkpoint: Effect.Effect<Option.Option<AuditCheckpoint>, Errors.AuthError>;
    /** {@link verify} over this log's store and signer. */
    readonly verify: (
      options?: VerifyOptions,
    ) => Effect.Effect<AuditVerification, Errors.AuthError>;
  }
>()("@effect-auth/AuditLog") {
  /**
   * The log over an {@link AuditStore} and an {@link AuditCheckpointSigner}.
   * Each checkpoint is also logged (`audit_checkpoint`, info) so a copy of the
   * anchors leaves the database with the application's logs.
   */
  static readonly layer = (
    options: AuditLogOptions = {},
  ): Layer.Layer<AuditLog, never, AuditStore | AuditCheckpointSigner | Digest.Digest> =>
    Layer.effect(AuditLog, make(options));
}

const make = (options: AuditLogOptions) =>
  Effect.gen(function* () {
    const store = yield* AuditStore;
    const signer = yield* AuditCheckpointSigner;
    const context = yield* Effect.context<AuditStore | AuditCheckpointSigner | Digest.Digest>();
    const digestService = yield* Digest.Digest;
    const every = Math.max(0, Math.floor(options.checkpointEvery ?? 100));
    const interval = Duration.fromInputUnsafe(options.checkpointInterval ?? Duration.minutes(1));
    const lock = yield* Semaphore.make(1);
    // The chain's head as this process last saw it: none until first read.
    const cachedHead = yield* Ref.make<Option.Option<Option.Option<AuditRecord>>>(Option.none());
    // The last sequence a checkpoint anchors, as this process last saw it.
    const anchored = yield* Ref.make(0);

    const readHead = Effect.tap(store.head, (head) => Ref.set(cachedHead, Option.some(head)));
    const currentHead = Effect.flatMap(Ref.get(cachedHead), (cached) =>
      Option.match(cached, { onNone: () => readHead, onSome: Effect.succeed }),
    );

    const signHead = (head: AuditRecord) =>
      Effect.gen(function* () {
        const unsigned = {
          sequence: head.sequence,
          digest: head.digest,
          signedAt: yield* Clock.currentTimeMillis,
          keyId: yield* signer.activeKeyId,
        };
        const signature = Base64Url.encode(
          yield* signer.sign(unsigned.keyId, checkpointPayload(unsigned)),
        );
        const checkpoint: AuditCheckpoint = { ...unsigned, signature };
        yield* store.appendCheckpoint(checkpoint);
        yield* Ref.set(anchored, head.sequence);
        yield* Effect.logInfo("audit_checkpoint", {
          sequence: checkpoint.sequence,
          digest: checkpoint.digest,
          keyId: checkpoint.keyId,
          signature,
        });

        return checkpoint;
      });

    const checkpointUnlocked = Effect.fn("AuditLog.checkpoint")(function* () {
      const head = yield* readHead;
      if (Option.isNone(head) || head.value.sequence <= (yield* Ref.get(anchored))) {
        return Option.none<AuditCheckpoint>();
      }

      return Option.some(yield* signHead(head.value));
    });

    const appendOnce = Effect.fn("AuditLog.appendOnce")(function* (entry: AuditEntry) {
      const head = yield* currentHead;
      const unsigned = {
        sequence: Option.match(head, { onNone: () => 1, onSome: (result) => result.sequence + 1 }),
        occurredAt: yield* Clock.currentTimeMillis,
        event: entry.event,
        level: entry.level,
        fields: entry.fields,
        previousDigest: Option.match(head, {
          onNone: () => genesisDigest,
          onSome: (result) => result.digest,
        }),
      };
      const record: AuditRecord = {
        ...unsigned,
        digest: yield* digestService.digestHex(Digest.sha256, canonicalRecord(unsigned)),
      };
      if (yield* store.append(record)) {
        yield* Ref.set(cachedHead, Option.some(Option.some(record)));
        return Option.some(record);
      }
      yield* readHead;

      return Option.none<AuditRecord>();
    });

    // Another process took the sequence: back off with jitter, so writers in
    // step do not keep colliding, and try again on the new head.
    const append = (entry: AuditEntry) =>
      appendOnce(entry).pipe(
        Effect.mapError(Option.some),
        Effect.flatMap(
          Option.match({
            onNone: () => Effect.fail(Option.none<Errors.AuthError>()),
            onSome: Effect.succeed,
          }),
        ),
        Effect.retry({
          schedule: Schedule.jittered(Schedule.exponential(Duration.millis(1))),
          times: APPEND_ATTEMPTS,
          while: Option.isNone,
        }),
        Effect.mapError(
          Option.getOrElse(
            () =>
              new Errors.AuthError({
                message: "audit append lost the race for its sequence too often",
              }),
          ),
        ),
      );

    const record = (entry: AuditEntry) =>
      lock.withPermit(
        Effect.gen(function* () {
          const written = yield* append(entry);
          if (every > 0 && written.sequence - (yield* Ref.get(anchored)) >= every) {
            yield* signHead(written);
          }

          return written;
        }),
      );

    const checkpoint = lock.withPermit(checkpointUnlocked());

    if (Duration.isPositive(interval)) {
      yield* checkpoint.pipe(
        Effect.catch((error) => Effect.logError("audit_checkpoint failed", error)),
        Effect.delay(interval),
        Effect.forever,
        Effect.forkScoped,
      );
    }

    return AuditLog.of({
      record,
      checkpoint,
      verify: (verifyOptions) => Effect.provide(verify(verifyOptions), context),
    });
  });
