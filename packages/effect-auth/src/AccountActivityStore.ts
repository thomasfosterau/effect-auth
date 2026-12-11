/**
 * When each user last signed in, for the idle-account sweep
 * (`AccountHygiene`). `SessionService.createSession` records every
 * interactive sign-in here when the store is provided.
 *
 * @since 0.13.0
 * @module account-activity-store
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";

/**
 * A user the sweep found idle: `lastSignInAt` is `None` for one who never
 * signed in, whose creation is then the last use.
 *
 * @since 0.13.0
 * @category models
 */
export interface IdleAccount {
  readonly userId: string;
  readonly lastSignInAt: Option.Option<DateTime.Utc>;
}

/**
 * One page of {@link AccountActivityStore}'s `listIdle`.
 *
 * @since 0.13.0
 * @category models
 */
export interface IdleAccountQuery {
  /** A user is idle when their last sign-in, or their creation if they never signed in, is before this. */
  readonly before: DateTime.Utc;
  /** Only users whose id sorts after this one: the last id of the previous page. */
  readonly after?: string;
  readonly limit: number;
}

/**
 * Persistence for each user's last successful sign-in.
 *
 * @since 0.13.0
 * @category services
 */
export class AccountActivityStore extends Context.Service<
  AccountActivityStore,
  {
    /**
     * Record that `userId` signed in at `at`. Keeps the later of `at` and the
     * instant already stored, so a delayed write never moves it back.
     */
    readonly recordSignIn: (
      userId: string,
      at: DateTime.Utc,
    ) => Effect.Effect<void, Errors.AuthError>;

    /** When `userId` last signed in, or `None` when no sign-in is recorded. */
    readonly lastSignIn: (
      userId: string,
    ) => Effect.Effect<Option.Option<DateTime.Utc>, Errors.AuthError>;

    /**
     * The users who are idle under `query.before`, in ascending id order,
     * after `query.after`, at most `query.limit` of them. Reads every user the
     * user store holds, the never-signed-in included (by their `createdAt`).
     */
    readonly listIdle: (
      query: IdleAccountQuery,
    ) => Effect.Effect<ReadonlyArray<IdleAccount>, Errors.AuthError>;

    /** Forget `userId`'s activity: deleting the user deletes it. */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/AccountActivityStore") {}
