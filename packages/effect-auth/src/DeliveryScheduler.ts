/**
 * The host scheduler for sends that must not sit on the response path ({@link
 * DeliveryScheduler}), and the detached send built on it ({@link
 * makeDetachedSend}). The flows that hide whether an account exists use it;
 * failures go to the `afterDeliveryFailure` hook and the delivery metric.
 *
 * @module deliveryScheduler
 */
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as FiberSet from "effect/FiberSet";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type { DeliveryPurpose } from "./Delivery.ts";
import { Hooks } from "./Hooks.ts";
import * as Obs from "./Observability.ts";

// ---------------------------------------------------------------------------
// Off-response-path scheduling
// ---------------------------------------------------------------------------

/**
 * The host's way to run work after the response: `ExecutionContext.waitUntil`
 * on Cloudflare Workers, a queue producer, or a daemon fiber on a long-lived
 * server.
 *
 * Only the sends that must not sit on the response path use it: the ones in
 * configurations that hide whether an account exists, where an inline send
 * would put a vendor round-trip (and any vendor failure) on the known-address
 * branch only. Every other send is awaited inline, so its failure reaches the
 * caller. Which flows detach is listed in the sign-in methods guide ("Delivery").
 *
 * `schedule` receives a task that never fails and needs no services; it must
 * return once the task is handed off, not when it finishes. Without this
 * service the detached sends fork a detached fiber ({@link DeliveryScheduler.forkDetach}),
 * which a long-lived server runs to completion but cannot await on shutdown,
 * and which Workers can drop once the response is returned. On a long-lived
 * server, provide {@link DeliveryScheduler.layer} so shutdown waits for the
 * sends in flight; on Workers, provide {@link DeliveryScheduler.waitUntil}.
 */
/**
 * `forkDetach` rather than `forkChild`: a child fiber is interrupted when its
 * parent (the request's fiber) completes, which can happen before the send has
 * even started; a detached fiber outlives the request and finishes the send.
 */
const forkDetachSchedule = (task: Effect.Effect<void>): Effect.Effect<void> =>
  Effect.asVoid(Effect.forkDetach(task));

/** Options for {@link DeliveryScheduler.layer}. */
export interface DeliverySchedulerOptions {
  /**
   * How long closing the layer waits for the sends still in flight before it
   * interrupts them. Default 10 seconds.
   */
  readonly shutdownTimeout?: Duration.Input;
}

const DEFAULT_SHUTDOWN_TIMEOUT = Duration.seconds(10);

export class DeliveryScheduler extends Context.Service<
  DeliveryScheduler,
  {
    readonly schedule: (task: Effect.Effect<void>) => Effect.Effect<void>;
  }
>()("@effect-auth/DeliveryScheduler") {
  /**
   * Run each task on a fiber held in the layer's scope, for long-lived
   * servers. The fiber outlives the request, as with {@link forkDetach}, but
   * closing the layer (the server shutting down) waits up to
   * `shutdownTimeout` for the sends in flight, then interrupts the rest.
   */
  static readonly layer = (
    options: DeliverySchedulerOptions = {},
  ): Layer.Layer<DeliveryScheduler> =>
    Layer.effect(
      DeliveryScheduler,
      Effect.gen(function* () {
        const fibers = yield* FiberSet.make<void>();
        // Added after the set, so it runs before the set's own finalizer,
        // which interrupts whatever is still running.
        yield* Effect.addFinalizer(() =>
          FiberSet.awaitEmpty(fibers).pipe(
            Effect.timeoutOption(options.shutdownTimeout ?? DEFAULT_SHUTDOWN_TIMEOUT),
          ),
        );

        return {
          // Started later, as `forkDetach` is, so none of the send runs on
          // the response path.
          schedule: (task) =>
            Effect.asVoid(FiberSet.run(fibers, task, { startImmediately: false })),
        };
      }),
    );

  /**
   * Run each task on a detached fiber, which nothing can await or interrupt:
   * what happens with no scheduler. Prefer {@link layer} on a long-lived
   * server.
   */
  static readonly forkDetach: Layer.Layer<DeliveryScheduler> = Layer.succeed(DeliveryScheduler, {
    schedule: forkDetachSchedule,
  });

  /**
   * Hand each task to a `waitUntil`-style function as a promise, as Workers'
   * `ExecutionContext.waitUntil` takes one, so the runtime keeps the isolate
   * alive until the send finishes. Build it per request from that request's
   * context.
   */
  static readonly waitUntil = (
    waitUntil: (promise: Promise<unknown>) => void,
  ): Layer.Layer<DeliveryScheduler> =>
    Layer.succeed(DeliveryScheduler, {
      // The task runs on a detached fiber, as without a scheduler; the promise
      // only tells the runtime when that fiber is done.
      schedule: (task) =>
        Effect.flatMap(Effect.forkDetach(task), (fiber) =>
          Effect.sync(() =>
            waitUntil(new Promise<void>((resolve) => void fiber.addObserver(() => resolve()))),
          ),
        ),
    });
}

/**
 * Run `task` off the response path: on the calling fiber's
 * {@link DeliveryScheduler}, else on a detached fiber.
 *
 * @since 0.20.0
 */
export const runDetached = (task: Effect.Effect<void>): Effect.Effect<void> =>
  Effect.flatMap(
    Effect.serviceOption(DeliveryScheduler),
    Option.match({
      onNone: () => forkDetachSchedule(task),
      onSome: (scheduler) => scheduler.schedule(task),
    }),
  );

/**
 * A send run off the response path: the flow carries on without waiting, and
 * the send's outcome never reaches the caller.
 */
export type DetachedSend = <E>(
  purpose: DeliveryPurpose,
  send: Effect.Effect<void, E>,
) => Effect.Effect<void>;

/**
 * Build a {@link DetachedSend} over {@link Hooks} (no hook when none is
 * provided). Each send reads the {@link DeliveryScheduler} from the calling
 * fiber, so a scheduler provided per request (Workers' `waitUntil`) is the one
 * used even when the services were built once; with none, the send runs on a
 * detached fiber. Both are optional, so a flow that detaches gains no
 * requirement.
 *
 * A detached send cannot fail the request that triggered it, so its failure is
 * observed here instead: logged, counted on `effect_auth_delivery_sends_total`
 * (which counts every detached send by purpose and outcome) and passed to the
 * `afterDeliveryFailure` hook, which `AuditPlugin` logs. The logged failure
 * carries the purpose and the sender's error, never the message's parameters,
 * since those hold the token or code.
 */
export const makeDetachedSend: Effect.Effect<DetachedSend> = Effect.map(
  Effect.serviceOption(Hooks),
  (hooks): DetachedSend => {
    const observed = <E>(purpose: DeliveryPurpose, send: Effect.Effect<void, E>) =>
      send.pipe(
        Effect.tap(() => Obs.recordDeliverySend(purpose, "success")),
        Effect.tapError((cause) =>
          Effect.logError("[effect-auth] delivery send failed", { purpose, cause }).pipe(
            Effect.andThen(Obs.recordDeliverySend(purpose, "failure")),
            Effect.andThen(
              Option.match(hooks, {
                onNone: () => Effect.void,
                onSome: (h) => Effect.ignore(h.afterDeliveryFailure({ purpose, cause })),
              }),
            ),
          ),
        ),
        Effect.ignore,
      );
    return (purpose, send) => runDetached(observed(purpose, send));
  },
);
