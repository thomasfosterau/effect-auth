import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Duration from "effect/Duration";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest } from "effect/crypto";
import { Jwk } from "effect/jose";
import {
  AuditCheckpointSigner,
  type AuditCheckpoint,
  AuditLog,
  type AuditLogOptions,
  type AuditRecord,
  AuditStore,
  recordDigest,
} from "./AuditLog.ts";
import * as Errors from "./Errors.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { RootSecret, type RootSecretError } from "./RootSecret.ts";
import * as Signer from "./Signer.ts";
import { memoryAuditStore } from "./testing/MemoryStores.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";

const secret = "an audit test root secret, 32 bytes or more";
const rotated = "the rotated audit test root secret, also long";

interface Tables {
  readonly records: Array<AuditRecord>;
  readonly checkpoints: Array<AuditCheckpoint>;
}

const tables = (): Tables => ({ records: [], checkpoints: [] });

type SignerLayer = Layer.Layer<AuditCheckpointSigner, never, PlatformCrypto.Services>;

const rootSecretSigner = (
  rootSecret: Layer.Layer<RootSecret, RootSecretError> = RootSecret.layer(secret),
): SignerLayer =>
  AuditCheckpointSigner.layerRootSecret.pipe(Layer.provide(Layer.orDie(rootSecret)));

/** A public-key signer over `keys`: the first one not retired is active. */
const publicKeySigner = (keys: ReadonlyArray<SignerKeyPair>): SignerLayer =>
  AuditCheckpointSigner.layerSigner.pipe(
    Layer.provide(Layer.effect(Signer.Signer, Effect.orDie(Signer.fromPrivateKeys(keys)))),
  );

interface SignerKeyPair {
  readonly key: Signer.SignerKey;
  readonly privateKey: Jwk.PrivateKey;
}

const keyPair = (id: string, retiredAt?: DateTime.Utc) =>
  Effect.gen(function* () {
    const pair = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: id });

    return {
      key: {
        id,
        algorithm: "ES256" as const,
        publicKey: pair.publicKey,
        ...(retiredAt !== undefined && { retiredAt }),
      },
      privateKey: yield* Jwk.importPrivate(pair.privateKey, "ES256"),
    };
  }).pipe(Effect.provide(PlatformCrypto.layer));

const logLayer = (
  state: Tables,
  options: AuditLogOptions = {},
  signer: SignerLayer = rootSecretSigner(),
  store: typeof AuditStore.Service = memoryAuditStore(state.records, state.checkpoints),
) =>
  AuditLog.layer({ checkpointInterval: 0, ...options }).pipe(
    Layer.provide(Layer.succeed(AuditStore, store)),
    Layer.provide(signer),
    Layer.provide(PlatformCrypto.layer),
  );

const run = <A, E>(
  state: Tables,
  effect: Effect.Effect<A, E, AuditLog>,
  options?: AuditLogOptions,
  signer?: SignerLayer,
) => effect.pipe(Effect.provide(logLayer(state, options, signer)));

const write = (count: number) =>
  AuditLog.use((log) =>
    Effect.forEach(
      Array.range(1, count),
      (index) =>
        log.record({
          event: "authn_login_success",
          level: "info",
          fields: { userId: `u-${index}`, secondFactorPending: index % 2 === 0 },
        }),
      { concurrency: 1, discard: true },
    ),
  );

/** Record `sequence` (from 1) of a chain a test holds. */
const nth = (records: ReadonlyArray<AuditRecord>, sequence: number): AuditRecord =>
  Array.getUnsafe(records, sequence - 1);

const digestOf = (record: Omit<AuditRecord, "digest">) =>
  recordDigest(record).pipe(Effect.provide(Digest.layerWebCrypto));

const verified = AuditLog.use((log) => log.verify());

/** The chain rewritten from `from` on, every digest recomputed, as a database writer could. */
const rewrite = (records: Array<AuditRecord>, from: number) =>
  Array.reduce(Array.range(from, records.length), Promise.resolve(), async (done, sequence) => {
    await done;
    const record = nth(records, sequence);
    const changed = {
      ...record,
      fields: sequence === from ? { ...record.fields, userId: "mallory" } : record.fields,
      previousDigest: sequence === 1 ? record.previousDigest : nth(records, sequence - 1).digest,
    };
    records[sequence - 1] = { ...changed, digest: await Effect.runPromise(digestOf(changed)) };
  });

describe("AuditLog", () => {
  it.effect("chains each record to the one before and verifies intact", () =>
    Effect.gen(function* () {
      const state = tables();
      const result = yield* run(state, Effect.andThen(write(5), verified), { checkpointEvery: 2 });

      expect(result).toEqual({ _tag: "Intact", records: 5, lastSequence: 5, anchoredThrough: 4 });
      expect(state.records.map((record) => record.sequence)).toEqual([1, 2, 3, 4, 5]);
      expect(nth(state.records, 1).previousDigest).toBe("0".repeat(64));
      expect(nth(state.records, 4).previousDigest).toBe(nth(state.records, 3).digest);
      expect(state.checkpoints.map((checkpoint) => checkpoint.sequence)).toEqual([2, 4]);
    }),
  );

  it.effect("anchors the head on demand, once", () =>
    Effect.gen(function* () {
      const state = tables();
      const [first, second] = yield* run(
        state,
        Effect.gen(function* () {
          yield* write(3);
          const log = yield* AuditLog;

          return [yield* log.checkpoint, yield* log.checkpoint] as const;
        }),
        { checkpointEvery: 0 },
      );
      expect(Option.map(first, (current) => current.sequence)).toEqual(Option.some(3));
      expect(second).toEqual(Option.none());
    }),
  );

  it.effect("anchors new records on the interval, and only new ones", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* Effect.gen(function* () {
        // The checkpoint signs through Web Crypto, whose promises the test clock does not drive.
        const tick = Effect.andThen(
          TestClock.adjust(Duration.minutes(1)),
          Effect.callback<void>((resume) => {
            setTimeout(() => resume(Effect.void), 20);
          }),
        );
        yield* write(2);
        yield* tick;
        yield* tick;
        yield* write(1);
        yield* tick;
      }).pipe(
        Effect.provide(
          logLayer(state, { checkpointEvery: 0, checkpointInterval: Duration.minutes(1) }).pipe(
            Layer.provideMerge(TestClock.layer()),
          ),
        ),
        Effect.scoped,
      );
      expect(state.checkpoints.map((checkpoint) => checkpoint.sequence)).toEqual([2, 3]);
    }),
  );

  it.effect("reports an edited record", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(4));
      state.records[1] = { ...nth(state.records, 2), fields: { userId: "mallory" } };

      expect(yield* run(state, verified)).toEqual({
        _tag: "Broken",
        sequence: 2,
        reason: "digest",
      });
    }),
  );

  it.effect("reports a deleted record", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(4));
      state.records.splice(2, 1);

      expect(yield* run(state, verified)).toEqual({
        _tag: "Broken",
        sequence: 3,
        reason: "gap",
      });
    }),
  );

  it.effect("reports a record whose link was rewritten", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(3));
      const record = { ...nth(state.records, 3), previousDigest: "f".repeat(64) };
      state.records[2] = {
        ...record,
        digest: yield* digestOf(record),
      };

      expect(yield* run(state, verified)).toEqual({
        _tag: "Broken",
        sequence: 3,
        reason: "link",
      });
    }),
  );

  it.effect("detects a chain rewritten behind a checkpoint, which hashes alone cannot", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(6), { checkpointEvery: 3 });
      yield* Effect.promise(() => rewrite(state.records, 2));

      expect(yield* run(state, verified)).toEqual({
        _tag: "Broken",
        sequence: 3,
        reason: "checkpoint-mismatch",
      });
    }),
  );

  it.effect("detects a tail deleted past a checkpoint", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(6), { checkpointEvery: 3 });
      state.records.splice(4);

      expect(yield* run(state, verified)).toEqual({
        _tag: "Broken",
        sequence: 6,
        reason: "truncated",
      });
    }),
  );

  it.effect("refuses a checkpoint that does not verify, or one under an unknown key", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const forged = tables();
      yield* run(forged, write(2), { checkpointEvery: 2 });
      forged.checkpoints[0] = { ...Array.getUnsafe(forged.checkpoints, 0), signedAt: 0 };
      expect(yield* run(forged, verified)).toEqual({
        _tag: "Broken",
        sequence: 2,
        reason: "checkpoint-signature",
      });

      const foreign = tables();
      yield* run(
        foreign,
        write(2),
        { checkpointEvery: 2 },
        rootSecretSigner(RootSecret.layer(rotated)),
      );
      expect(yield* run(foreign, verified)).toEqual({
        _tag: "Broken",
        sequence: 2,
        reason: "checkpoint-signature",
      });
    }),
  );

  it.effect("still verifies checkpoints signed under a previous root secret", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(2), { checkpointEvery: 2 });
      const result = yield* run(
        state,
        verified,
        {},
        rootSecretSigner(RootSecret.layer(rotated, { previous: [secret] })),
      );
      expect(result).toEqual({ _tag: "Intact", records: 2, lastSequence: 2, anchoredThrough: 2 });
    }),
  );

  it.effect("anchors with a public key, verifiable after rotation while the key is listed", () =>
    Effect.gen(function* () {
      const state = tables();
      const first = yield* keyPair("audit-1");
      yield* run(state, write(2), { checkpointEvery: 2 }, publicKeySigner([first]));
      expect(Array.getUnsafe(state.checkpoints, 0).keyId).toBe("audit-1");

      const second = yield* keyPair("audit-2");
      const rotatedSigner = publicKeySigner([
        second,
        { ...first, key: { ...first.key, retiredAt: DateTime.makeUnsafe(1) } },
      ]);
      yield* run(state, write(2), { checkpointEvery: 2 }, rotatedSigner);
      expect(Array.map(state.checkpoints, (checkpoint) => checkpoint.keyId)).toEqual([
        "audit-1",
        "audit-2",
      ]);
      expect(yield* run(state, verified, {}, rotatedSigner)).toMatchObject({
        _tag: "Intact",
        records: 4,
      });

      // The first key dropped: its checkpoint no longer verifies.
      expect(yield* run(state, verified, {}, publicKeySigner([second]))).toEqual({
        _tag: "Broken",
        sequence: 2,
        reason: "checkpoint-signature",
      });
    }),
  );

  it.effect("refuses a public-key checkpoint whose contents were changed", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const state = tables();
      const signer = publicKeySigner([yield* keyPair("audit-1")]);
      yield* run(state, write(2), { checkpointEvery: 2 }, signer);
      state.checkpoints[0] = { ...Array.getUnsafe(state.checkpoints, 0), signedAt: 0 };
      expect(yield* run(state, verified, {}, signer)).toEqual({
        _tag: "Broken",
        sequence: 2,
        reason: "checkpoint-signature",
      });
    }),
  );

  it.effect("verifies a range, linking its first record to the one before", () =>
    Effect.gen(function* () {
      const state = tables();
      yield* run(state, write(5));
      const log = AuditLog.use((item) => item.verify({ from: 3, to: 4, pageSize: 1 }));
      expect(yield* run(state, log)).toEqual({
        _tag: "Intact",
        records: 2,
        lastSequence: 4,
        anchoredThrough: 0,
      });
      state.records[1] = { ...nth(state.records, 2), digest: "0".repeat(64) };
      expect(yield* run(state, log)).toEqual({
        _tag: "Broken",
        sequence: 3,
        reason: "link",
      });
    }),
  );

  // Live: contending appends retry on a real backoff.
  it.live("keeps one linear chain when two processes append to one store", () =>
    Effect.gen(function* () {
      const state = tables();
      const store = memoryAuditStore(state.records, state.checkpoints);
      const process = () => logLayer(state, {}, undefined, store);
      yield* Effect.all(
        [write(20).pipe(Effect.provide(process())), write(20).pipe(Effect.provide(process()))],
        { concurrency: 2 },
      );
      expect(state.records.map((record) => record.sequence)).toEqual(
        globalThis.Array.from({ length: 40 }, (_, index) => index + 1),
      );
      expect(yield* run(state, verified)).toMatchObject({
        _tag: "Intact",
        records: 40,
      });
    }),
  );

  it.effect("fails an append when the store fails", () =>
    Effect.gen(function* () {
      const state = tables();
      const failing: typeof AuditStore.Service = {
        ...memoryAuditStore(state.records, state.checkpoints),
        append: () => Effect.fail(new Errors.AuthError({ message: "read-only replica" })),
      };
      const exit = yield* Effect.exit(
        write(1).pipe(Effect.provide(logLayer(state, {}, undefined, failing))),
      );
      expectFailTag(exit, "AuthError");
    }),
  );
});
