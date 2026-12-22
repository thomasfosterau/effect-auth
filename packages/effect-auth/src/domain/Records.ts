/**
 * The query-and-erase port beside an aggregate's repository. effect-domain's
 * `Repository` loads and saves one instance by id and never deletes; accounts
 * must be findable by other fields and erasable, so a backend fills this too.
 */
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type { TransientFailure, VersionConflict } from "@thomasfosterau/effect-domain/Errors";
import type { Version } from "@thomasfosterau/effect-domain/Repository";
import type { InTransaction } from "@thomasfosterau/effect-domain/Transaction";

/**
 * The fields a lookup matches: each by equality, or by membership of a list.
 * An empty one matches every instance, an empty list none.
 *
 * @since 0.20.0
 * @category models
 */
export type Where<State, Lookup extends keyof State> = {
  readonly [Field in Lookup]?: State[Field] | ReadonlyArray<State[Field]>;
};

/**
 * An erased instance, and the version it was erased at.
 *
 * @since 0.20.0
 * @category models
 */
export interface Erased {
  readonly id: string;
  readonly version: Version;
}

/**
 * Finds and erases one aggregate's instances.
 *
 * - `find` reads committed instances, in no particular order. It needs no
 *   transaction; inside one it may read the transaction's own writes.
 * - `erase` deletes every instance `where` matches for good, history included,
 *   inside the caller's transaction, and answers what it deleted: the events
 *   recorded come from it, so only a backend whose `Outbox` discards them may
 *   answer nothing. A backend that stages its writes guards each by the
 *   version it read, and fails `VersionConflict` when that moved.
 *
 * @since 0.20.0
 * @category models
 */
export interface Records<out State, in Lookup> {
  readonly find: (where: Lookup) => Effect.Effect<ReadonlyArray<State>, TransientFailure>;
  readonly erase: (
    where: Lookup,
  ) => Effect.Effect<ReadonlyArray<Erased>, VersionConflict | TransientFailure, InTransaction>;
}

/**
 * The context identifier of the {@link Records} of the aggregate named `Name`.
 *
 * @since 0.20.0
 * @category models
 */
export interface For<in out Name extends string> {
  readonly records: Name;
}

/** The context key of an aggregate's {@link Records}. */
export const recordsKey = <Name extends string, State, Lookup extends keyof State>(name: Name) =>
  Context.Service<For<Name>, Records<State, Where<State, Lookup>>>(
    `@effect-auth/domain/Records/${name}`,
  );
