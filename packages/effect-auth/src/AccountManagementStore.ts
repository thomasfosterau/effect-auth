/**
 * The account-management token record and store, apart from
 * `AccountManagement.ts` so the per-user sweep (`UserCredentials.ts`) can
 * import the store without importing the flow, which imports the sweep.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";

/** Which flow a pending token belongs to. */
export type AccountTokenPurpose = "change-email" | "delete-account";

/**
 * A pending, single-use account-management token. `newEmail` is only present
 * for `change-email` tokens.
 */
export interface AccountToken {
  /** The token's SHA-256 digest, the store key; the raw token is only emailed. */
  readonly token: string;
  readonly userId: string;
  readonly purpose: AccountTokenPurpose;
  readonly newEmail?: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * Persistence for pending account-management tokens. Implement over your
 * database; keys are the opaque token strings.
 */
export class AccountManagementStore extends Context.Service<
  AccountManagementStore,
  {
    readonly create: (token: AccountToken) => Effect.Effect<AccountToken, Errors.AuthError>;
    readonly get: (token: string) => Effect.Effect<Option.Option<AccountToken>, Errors.AuthError>;
    readonly delete: (token: string) => Effect.Effect<void, Errors.AuthError>;
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/AccountManagementStore") {}
