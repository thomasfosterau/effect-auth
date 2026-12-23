/**
 * The SCIM connection record and store, apart from `Scim.ts` so
 * `OrganizationService.deleteOrganization` can revoke an organization's
 * connections without importing the SCIM service.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";

/**
 * A tenant's SCIM connection: the provisioning credential one organization's
 * IdP presents, and the scope of everything it may do.
 */
export interface ScimConnection {
  readonly id: string;
  /** The only organization this connection can read or write. */
  readonly organizationId: string;
  /** SHA-256 hex digest of the bearer provisioning token; the raw token is never stored. */
  readonly tokenHash: string;
  readonly createdAt: DateTime.Utc;
  /** Refreshed on each authenticated request. */
  readonly lastUsedAt?: DateTime.Utc;
}

/**
 * Persistent registry of SCIM connections.
 *
 * {@link getByTokenHash} is the authentication path, so index the `tokenHash`
 * column: it is looked up on every SCIM request. Conventions match the rest of
 * the library — `None` on a miss, no-op deletes, `AuthError` for infrastructure
 * failures.
 */
export class ScimConnectionStore extends Context.Service<
  ScimConnectionStore,
  {
    readonly create: (
      connection: ScimConnection,
    ) => Effect.Effect<ScimConnection, Errors.AuthError>;
    readonly getById: (
      id: string,
    ) => Effect.Effect<Option.Option<ScimConnection>, Errors.AuthError>;
    /** Resolve a connection by the digest of its provisioning token. */
    readonly getByTokenHash: (
      tokenHash: string,
    ) => Effect.Effect<Option.Option<ScimConnection>, Errors.AuthError>;
    readonly listByOrganization: (
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<ScimConnection>, Errors.AuthError>;
    /**
     * Write a connection that exists, never one that was revoked: each request
     * stamps `lastUsedAt` through this, so an upsert here would bring a
     * connection revoked meanwhile back, its token with it.
     */
    readonly update: (
      connection: ScimConnection,
    ) => Effect.Effect<ScimConnection, Errors.AuthError>;
    /** Revoke a connection. A no-op for unknown ids. */
    readonly delete: (id: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/ScimConnectionStore") {}
