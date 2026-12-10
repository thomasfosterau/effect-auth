/**
 * The one-time-token record and store, apart from `OneTimeToken.ts` so the
 * per-user sweep (`UserCredentials.ts`) can import the store without importing
 * the sign-in flows.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";
import type * as Types from "./Types.ts";

// ---------------------------------------------------------------------------
// Store record
// ---------------------------------------------------------------------------

/**
 * A persisted one-time-token record.
 * The `token` field holds the SHA-256 hex digest — the raw token is never
 * stored.
 */
export interface OneTimeTokenRecord {
  readonly token: string;
  readonly subject: string;
  readonly metadata?: Types.JsonObject;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

// ---------------------------------------------------------------------------
// Store shape + Context tag
// ---------------------------------------------------------------------------

/**
 * Bring-your-own store for one-time tokens.
 *
 * Provide via `Layer.succeed(OneTimeTokenStore)(impl)`.
 */
export class OneTimeTokenStore extends Context.Service<
  OneTimeTokenStore,
  {
    readonly create: (
      record: OneTimeTokenRecord,
    ) => Effect.Effect<OneTimeTokenRecord, Errors.AuthError>;
    readonly get: (
      token: string,
    ) => Effect.Effect<Option.Option<OneTimeTokenRecord>, Errors.AuthError>;
    /**
     * Atomically take the record for `token`: delete it and return it, or
     * return `None` when there is none. Of two concurrent callers
     * passing the same token, at most one receives the record; the other
     * gets `None`. Must be one indivisible operation (`DELETE … RETURNING`,
     * Redis `GETDEL`, a conditional delete checked by its affected-row
     * count), never a `get` then a `delete`.
     */
    readonly consume: (
      token: string,
    ) => Effect.Effect<Option.Option<OneTimeTokenRecord>, Errors.AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Delete every token whose `subject` is `userId`, so a token that
     * `redeemOneTimeTokenForSession` would turn into a session goes when the
     * user's old holder is evicted.
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/OneTimeTokenStore") {}
