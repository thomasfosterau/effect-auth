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
 * The fields a lookup matches, all by equality; an empty one matches every
 * instance.
 *
 * @since 0.20.0
 * @category models
 */
export type Where<State, Lookup extends keyof State> = Partial<Pick<State, Lookup>>;

/**
 * Finds and erases one aggregate's instances.
 *
 * - `find` reads committed instances, in no particular order. It needs no
 *   transaction; inside one it may read the transaction's own writes.
 * - `erase` deletes the instance for good, history included, inside the
 *   caller's transaction. It fails `VersionConflict` when the stored version
 *   is not `expected`, as `Repository.save` does.
 *
 * @since 0.20.0
 * @category models
 */
export interface Records<out State, in Lookup> {
  readonly find: (where: Lookup) => Effect.Effect<ReadonlyArray<State>, TransientFailure>;
  readonly erase: (
    id: string,
    expected: Version,
  ) => Effect.Effect<void, VersionConflict | TransientFailure, InTransaction>;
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
