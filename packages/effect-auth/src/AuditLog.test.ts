import { describe, expect, it } from "vite-plus/test";
import * as Arr from "effect/Array";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Digest } from "effect/crypto";
import { TestClock } from "effect/testing";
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
import { memoryAuditStore } from "./testing/MemoryStores.ts";

const secret = "an audit test root secret, 32 bytes or more";
const rotated = "the rotated audit test root secret, also long";

interface Tables {
  readonly records: Array<AuditRecord>;
  readonly checkpoints: Array<AuditCheckpoint>;
}

const tables = (): Tables => ({ records: [], checkpoints: [] });

const logLayer = (
  state: Tables,
  options: AuditLogOptions = {},
  rootSecret: Layer.Layer<RootSecret, RootSecretError> = RootSecret.layer(secret),
  store: typeof AuditStore.Service = memoryAuditStore(state.records, state.checkpoints),
) =>
  AuditLog.layer({ checkpointInterval: 0, ...options }).pipe(
    Layer.provide(Layer.succeed(AuditStore, store)),
    Layer.provide(
      AuditCheckpointSigner.layerRootSecret.pipe(Layer.provide(Layer.orDie(rootSecret))),
    ),
    Layer.provide(PlatformCrypto.layer),
  );

const run = <A, E>(
  state: Tables,
  effect: Effect.Effect<A, E, AuditLog>,
  options?: AuditLogOptions,
  rootSecret?: Layer.Layer<RootSecret, RootSecretError>,
) => Effect.runPromise(effect.pipe(Effect.provide(logLayer(state, options, rootSecret))));

const write = (count: number) =>
  AuditLog.use((log) =>
    Effect.forEach(
      Arr.range(1, count),
      (i) =>
        log.record({
          event: "authn_login_success",
          level: "info",
          fields: { userId: `u-${i}`, secondFactorPending: i % 2 === 0 },
        }),
      { concurrency: 1, discard: true },
    ),
  );

/** Record `sequence` (from 1) of a chain a test holds. */
const nth = (records: ReadonlyArray<AuditRecord>, sequence: number): AuditRecord =>
  Arr.getUnsafe(records, sequence - 1);

const digestOf = (record: Omit<AuditRecord, "digest">) =>
  Effect.runPromise(recordDigest(record).pipe(Effect.provide(Digest.layerWebCrypto)));

const verified = AuditLog.use((log) => log.verify());

/** The chain rewritten from `from` on, every digest recomputed, as a database writer could. */
const rewrite = (records: Array<AuditRecord>, from: number) =>
  Arr.reduce(Arr.range(from, records.length), Promise.resolve(), async (done, sequence) => {
    await done;
    const record = nth(records, sequence);
    const changed = {
      ...record,
      fields: sequence === from ? { ...record.fields, userId: "mallory" } : record.fields,
      previousDigest: sequence === 1 ? record.previousDigest : nth(records, sequence - 1).digest,
    };
    records[sequence - 1] = { ...changed, digest: await digestOf(changed) };
  });

describe("AuditLog", () => {
  it("chains each record to the one before and verifies intact", async () => {
    const state = tables();
    const result = await run(state, Effect.andThen(write(5), verified), { checkpointEvery: 2 });

    expect(result).toEqual({ _tag: "Intact", records: 5, lastSequence: 5, anchoredThrough: 4 });
    expect(state.records.map((r) => r.sequence)).toEqual([1, 2, 3, 4, 5]);
    expect(nth(state.records, 1).previousDigest).toBe("0".repeat(64));
    expect(nth(state.records, 4).previousDigest).toBe(nth(state.records, 3).digest);
    expect(state.checkpoints.map((c) => c.sequence)).toEqual([2, 4]);
  });

  it("anchors the head on demand, once", async () => {
    const state = tables();
    const [first, second] = await run(
      state,
      Effect.gen(function* () {
        yield* write(3);
        const log = yield* AuditLog;
        return [yield* log.checkpoint, yield* log.checkpoint] as const;
      }),
      { checkpointEvery: 0 },
    );
    expect(Option.map(first, (c) => c.sequence)).toEqual(Option.some(3));
    expect(second).toEqual(Option.none());
  });

  it("anchors new records on the interval, and only new ones", async () => {
    const state = tables();
    await Effect.runPromise(
      Effect.gen(function* () {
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
      ),
    );
    expect(state.checkpoints.map((c) => c.sequence)).toEqual([2, 3]);
  });

  it("reports an edited record", async () => {
    const state = tables();
    await run(state, write(4));
    state.records[1] = { ...nth(state.records, 2), fields: { userId: "mallory" } };

    expect(await run(state, verified)).toEqual({ _tag: "Broken", sequence: 2, reason: "digest" });
  });

  it("reports a deleted record", async () => {
    const state = tables();
    await run(state, write(4));
    state.records.splice(2, 1);

    expect(await run(state, verified)).toEqual({ _tag: "Broken", sequence: 3, reason: "gap" });
  });

  it("reports a record whose link was rewritten", async () => {
    const state = tables();
    await run(state, write(3));
    const record = { ...nth(state.records, 3), previousDigest: "f".repeat(64) };
    state.records[2] = {
      ...record,
      digest: await digestOf(record),
    };

    expect(await run(state, verified)).toEqual({ _tag: "Broken", sequence: 3, reason: "link" });
  });

  it("detects a chain rewritten behind a checkpoint, which hashes alone cannot", async () => {
    const state = tables();
    await run(state, write(6), { checkpointEvery: 3 });
    await rewrite(state.records, 2);

    expect(await run(state, verified)).toEqual({
      _tag: "Broken",
      sequence: 3,
      reason: "checkpoint-mismatch",
    });
  });

  it("detects a tail deleted past a checkpoint", async () => {
    const state = tables();
    await run(state, write(6), { checkpointEvery: 3 });
    state.records.splice(4);

    expect(await run(state, verified)).toEqual({
      _tag: "Broken",
      sequence: 6,
      reason: "truncated",
    });
  });

  it("refuses a checkpoint that does not verify, or one under an unknown key", async () => {
    const forged = tables();
    await run(forged, write(2), { checkpointEvery: 2 });
    forged.checkpoints[0] = { ...Arr.getUnsafe(forged.checkpoints, 0), signedAt: 0 };
    expect(await run(forged, verified)).toEqual({
      _tag: "Broken",
      sequence: 2,
      reason: "checkpoint-signature",
    });

    const foreign = tables();
    await run(foreign, write(2), { checkpointEvery: 2 }, RootSecret.layer(rotated));
    expect(await run(foreign, verified)).toEqual({
      _tag: "Broken",
      sequence: 2,
      reason: "checkpoint-signature",
    });
  });

  it("still verifies checkpoints signed under a previous root secret", async () => {
    const state = tables();
    await run(state, write(2), { checkpointEvery: 2 });
    const result = await run(
      state,
      verified,
      {},
      RootSecret.layer(rotated, { previous: [secret] }),
    );
    expect(result).toEqual({ _tag: "Intact", records: 2, lastSequence: 2, anchoredThrough: 2 });
  });

  it("verifies a range, linking its first record to the one before", async () => {
    const state = tables();
    await run(state, write(5));
    const log = AuditLog.use((l) => l.verify({ from: 3, to: 4, pageSize: 1 }));
    expect(await run(state, log)).toEqual({
      _tag: "Intact",
      records: 2,
      lastSequence: 4,
      anchoredThrough: 0,
    });
    state.records[1] = { ...nth(state.records, 2), digest: "0".repeat(64) };
    expect(await run(state, log)).toEqual({ _tag: "Broken", sequence: 3, reason: "link" });
  });

  it("keeps one linear chain when two processes append to one store", async () => {
    const state = tables();
    const store = memoryAuditStore(state.records, state.checkpoints);
    const process = () => logLayer(state, {}, undefined, store);
    await Effect.runPromise(
      Effect.all(
        [write(20).pipe(Effect.provide(process())), write(20).pipe(Effect.provide(process()))],
        { concurrency: 2 },
      ),
    );
    expect(state.records.map((r) => r.sequence)).toEqual(
      Array.from({ length: 40 }, (_, i) => i + 1),
    );
    expect(await run(state, verified)).toMatchObject({ _tag: "Intact", records: 40 });
  });

  it("fails an append when the store fails", async () => {
    const state = tables();
    const failing: typeof AuditStore.Service = {
      ...memoryAuditStore(state.records, state.checkpoints),
      append: () => Effect.fail(new Errors.AuthError({ message: "read-only replica" })),
    };
    const exit = await Effect.runPromiseExit(
      write(1).pipe(Effect.provide(logLayer(state, {}, undefined, failing))),
    );
    expect(Exit.isFailure(exit)).toBe(true);
  });
});
