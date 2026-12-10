/**
 * Permission helpers over {@link PermissionRef}, a `{ resource, action }` pair.
 * A granted permission may use `"*"` in either part. Pure, with no Effect, for
 * stores, policies, tests and application code.
 */

import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

/** The failure of {@link parsePermission} for a malformed permission string. */
export class InvalidPermissionStringError extends Schema.TaggedError<
  InvalidPermissionStringError,
  { readonly brand: unique symbol }
>()("InvalidPermissionStringError", {
  message: Schema.String,
}) {}

/**
 * A permission reference: a resource paired with an action.
 *
 * In a granted permission, `"*"` matches any resource or action. For example
 * `{ resource: "posts", action: "*" }` grants every action on `posts`, and
 * `{ resource: "*", action: "*" }` grants everything (superadmin).
 */
export interface PermissionRef {
  readonly resource: string;
  readonly action: string;
}

/**
 * Construct a {@link PermissionRef}.
 */
export const make = (resource: string, action: string): PermissionRef => ({
  resource,
  action,
});

/**
 * Parse a `"resource:action"` string into a {@link PermissionRef}.
 *
 * The string must contain a `:` separator. Both sides are trimmed. An empty
 * action (e.g. `"posts:"`) or an empty resource (e.g. `":read"`) is a parse
 * error. Use the `"*"` wildcard explicitly to match all resources or actions
 * (e.g. `"posts:*"` or `"*:*"`).
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import * as Result from "effect/Result"
 * import { parsePermission } from "@thomasfosterau/effect-auth/Permission"
 *
 * assert.deepEqual(parsePermission("posts:read"), Result.succeed({ resource: "posts", action: "read" }))
 * assert.deepEqual(parsePermission("*:*"), Result.succeed({ resource: "*", action: "*" }))
 * // No colon: a failure, never a throw.
 * assert.ok(Result.isFailure(parsePermission("posts")))
 * ```
 */
export const parsePermission = (
  input: string,
): Result.Result<PermissionRef, InvalidPermissionStringError> => {
  const invalid = (reason: string) =>
    Result.fail(
      new InvalidPermissionStringError({
        message: `parsePermission: invalid permission string "${input}" — ${reason}`,
      }),
    );
  const trimmed = input.trim();
  const separator = trimmed.indexOf(":");
  if (separator === -1) return invalid(`must be in "resource:action" format`);

  const resource = trimmed.slice(0, separator).trim();
  const action = trimmed.slice(separator + 1).trim();
  if (resource === "") return invalid("resource must not be empty");
  if (action === "") return invalid(`action must not be empty (use "*" to match all)`);
  return Result.succeed({ resource, action });
};

/**
 * Format a {@link PermissionRef} as a `"resource:action"` string.
 */
export const formatPermission = (permission: PermissionRef): string =>
  `${permission.resource}:${permission.action}`;

/**
 * Check whether a `granted` permission satisfies a `requested` one.
 *
 * A `"*"` wildcard in the granted resource or action matches anything. The
 * requested permission is matched literally — wildcards there are not expanded.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { permissionMatches } from "@thomasfosterau/effect-auth/Permission"
 *
 * assert.equal(permissionMatches({ resource: "posts", action: "*" }, { resource: "posts", action: "read" }), true)
 * assert.equal(permissionMatches({ resource: "*", action: "*" }, { resource: "users", action: "delete" }), true)
 * assert.equal(permissionMatches({ resource: "posts", action: "read" }, { resource: "posts", action: "delete" }), false)
 * ```
 */
export const permissionMatches = (granted: PermissionRef, requested: PermissionRef): boolean => {
  const resourceMatches = granted.resource === "*" || granted.resource === requested.resource;
  const actionMatches = granted.action === "*" || granted.action === requested.action;
  return resourceMatches && actionMatches;
};
