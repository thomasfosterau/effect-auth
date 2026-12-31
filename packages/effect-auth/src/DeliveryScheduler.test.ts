import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Metric from "effect/Metric";
import { DeliveryScheduler, makeDetachedSend } from "./DeliveryScheduler.ts";
import { AuthError } from "./Errors.ts";
import { type DeliveryFailure, Hooks, makePlugin } from "./Hooks.ts";
import * as Obs from "./Observability.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";

/** Hooks that record every `afterDeliveryFailure` they see. */
const recordingHooks = () => {
  const failures: DeliveryFailure[] = [];
  const layer = makePlugin({
    afterDeliveryFailure: Hooks.tap((failure: DeliveryFailure) =>
      Effect.sync(() => void failures.push(failure)),
    ),
  }).pipe(Layer.provide(Hooks.Default));
  return { failures, layer };
};

const failureCount = (purpose: string) =>
  Effect.map(
    Metric.value(Metric.withAttributes(Obs.deliverySends, { purpose, outcome: "failure" })),
    (state) => state.count,
  );

describe("makeDetachedSend", () => {
  it.effect("hands the send to the provided scheduler and returns without running it", () =>
    Effect.gen(function* () {
      const scheduled: Array<Effect.Effect<void>> = [];
      let sent = 0;
      const scheduler = Layer.succeed(DeliveryScheduler, {
        schedule: (task) => Effect.sync(() => void scheduled.push(task)),
      });

      yield* Effect.gen(function* () {
        const detached = yield* makeDetachedSend;
        yield* detached(
          "magic-link",
          Effect.sync(() => {
            sent++;
          }),
        );
        expect(scheduled).toHaveLength(1);
        expect(sent).toBe(0);
        yield* Effect.all(scheduled, { concurrency: 1, discard: true });
        expect(sent).toBe(1);
      }).pipe(Effect.provide(scheduler));
    }),
  );

  it.effect("reads the scheduler from the calling fiber, not from where it was built", () =>
    Effect.gen(function* () {
      let scheduled = 0;
      const perRequest = Layer.succeed(DeliveryScheduler, {
        schedule: () =>
          Effect.sync(() => {
            scheduled++;
          }),
      });

      const detached = yield* makeDetachedSend;
      yield* detached("password-reset", Effect.void).pipe(Effect.provide(perRequest));

      expect(scheduled).toBe(1);
    }),
  );

  it("returns even when the send never finishes, with no scheduler provided", async () => {
    const detached = await Effect.runPromise(makeDetachedSend);

    const outcome = await Promise.race([
      Effect.runPromise(detached("magic-link", Effect.never)).then(() => "returned" as const),
      new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), 250)),
    ]);

    expect(outcome).toBe("returned");
  });

  it.effect(
    "never fails the caller; a failed send is counted and reaches afterDeliveryFailure",
    () =>
      Effect.gen(function* () {
        const hooks = recordingHooks();
        const purpose = "email-otp:forget-password";
        const before = yield* failureCount(purpose);
        const cause = new AuthError({ message: "provider down" });

        const outcome = yield* Effect.gen(function* () {
          const detached = yield* makeDetachedSend;
          return yield* detached(purpose, Effect.fail(cause));
        }).pipe(Effect.provide(Layer.merge(hooks.layer, inlineDeliveryScheduler)));

        expect(outcome).toBeUndefined();
        expect(yield* failureCount(purpose)).toBe(before + 1);
        expect(hooks.failures).toEqual([{ purpose, cause }]);
      }),
  );
});

describe("DeliveryScheduler.waitUntil", () => {
  it("passes waitUntil a promise that settles once the send has run", async () => {
    const promises: Array<Promise<unknown>> = [];
    let sent = false;

    await Effect.runPromise(
      Effect.gen(function* () {
        const gate = yield* Deferred.make<void>();
        const detached = yield* makeDetachedSend;
        yield* detached(
          "existing-account",
          Deferred.await(gate).pipe(Effect.andThen(Effect.sync(() => void (sent = true)))),
        );
        expect(promises).toHaveLength(1);
        expect(sent).toBe(false);
        yield* Deferred.succeed(gate, undefined);
      }).pipe(
        Effect.provide(DeliveryScheduler.waitUntil((promise) => void promises.push(promise))),
      ),
    );

    await promises[0];
    expect(sent).toBe(true);
  });
});

describe("DeliveryScheduler.forkDetach", () => {
  it("returns before the send finishes, and the send still runs", async () => {
    let sent = false;

    await Effect.runPromise(
      Effect.gen(function* () {
        const gate = yield* Deferred.make<void>();
        const done = yield* Deferred.make<void>();
        const detached = yield* makeDetachedSend;
        yield* detached(
          "password-reset",
          Deferred.await(gate).pipe(
            Effect.andThen(Effect.sync(() => void (sent = true))),
            Effect.andThen(Deferred.succeed(done, undefined)),
          ),
        );
        expect(sent).toBe(false);
        yield* Deferred.succeed(gate, undefined);
        yield* Deferred.await(done);
      }).pipe(Effect.provide(DeliveryScheduler.forkDetach)),
    );

    expect(sent).toBe(true);
  });
});

describe("DeliveryScheduler.layer", () => {
  // Live: closing the layer waits on the send in real time.
  it.live("returns before the send runs, and closing the layer awaits the send", () =>
    Effect.gen(function* () {
      let sent = false;

      yield* Effect.gen(function* () {
        const detached = yield* makeDetachedSend;
        yield* detached(
          "password-reset",
          Effect.sleep("20 millis").pipe(Effect.andThen(Effect.sync(() => void (sent = true)))),
        );
        expect(sent).toBe(false);
      }).pipe(Effect.provide(DeliveryScheduler.layer()));

      expect(sent).toBe(true);
    }),
  );

  it.live("interrupts a send still running when the shutdown timeout passes", () =>
    Effect.gen(function* () {
      let interrupted = false;

      yield* Effect.gen(function* () {
        const detached = yield* makeDetachedSend;
        yield* detached(
          "magic-link",
          Effect.never.pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
        );
      }).pipe(Effect.provide(DeliveryScheduler.layer({ shutdownTimeout: "10 millis" })));

      expect(interrupted).toBe(true);
    }),
  );
});
