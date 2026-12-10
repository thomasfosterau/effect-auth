/**
 * The password-reset record and store, apart from `PasswordReset.ts` so the
 * per-user sweep (`UserCredentials.ts`) can import the store while the reset
 * flow imports the first proof, which imports the sweep.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";

/** A pending password reset, keyed by the SHA-256 digest of its token. */
export interface PasswordResetToken {
  readonly token: string;
  readonly userId: string;
  readonly email: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/** The store {@link PasswordResetService} keeps pending resets in. */
export class PasswordResetStore extends Context.Service<
  PasswordResetStore,
  {
    readonly create: (
      reset: PasswordResetToken,
    ) => Effect.Effect<PasswordResetToken, Errors.AuthError>;
    readonly get: (
      token: string,
    ) => Effect.Effect<Option.Option<PasswordResetToken>, Errors.AuthError>;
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
    ) => Effect.Effect<Option.Option<PasswordResetToken>, Errors.AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, Errors.AuthError>;
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/PasswordResetStore") {}
