/**
 * How an API key maps to its row. Shared by the store and the aggregate's
 * repository. Not re-exported.
 *
 * @internal
 */

import type * as DateTime from "effect/DateTime";
import * as Option from "effect/Option";
import type * as Auth from "@thomasfosterau/effect-auth";
import type { ApiKeyPermissions } from "./Columns.ts";
import { presentKeys, valueOption, valueOrElse, writeOptional } from "./internal.ts";

/** An API keys row as the store selects it. */
export interface ApiKeyRow {
  readonly id: string;
  readonly userId: string;
  readonly name: string | Option.Option<string>;
  readonly prefix: string | Option.Option<string>;
  readonly start: string;
  readonly keyHash: string;
  readonly enabled: boolean;
  readonly expiresAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly lastUsedAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly permissions: ApiKeyPermissions | Option.Option<ApiKeyPermissions>;
  readonly metadata: Auth.Types.JsonObject | Option.Option<Auth.Types.JsonObject>;
  readonly remaining: number | Option.Option<number>;
  readonly refillAmount: number | Option.Option<number>;
  readonly refillInterval: number | Option.Option<number>;
  readonly refillMax: number | Option.Option<number>;
  readonly lastRefillAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly rateLimitMaxRequests: number | Option.Option<number>;
  readonly rateLimitWindowMs: number | Option.Option<number>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

/** A row back to its key. */
export const toApiKey = (row: ApiKeyRow): Auth.ApiKey.ApiKey => ({
  id: row.id,
  start: row.start,
  keyHash: row.keyHash,
  userId: row.userId,
  enabled: row.enabled,
  metadata: valueOrElse(row.metadata, () => ({})),
  createdAt: row.createdAt,
  updatedAt: row.updatedAt,
  ...presentKeys({
    name: row.name,
    prefix: row.prefix,
    expiresAt: row.expiresAt,
    lastUsedAt: row.lastUsedAt,
    permissions: row.permissions,
    remaining: row.remaining,
    refillAmount: row.refillAmount,
    refillInterval: row.refillInterval,
    refillMax: row.refillMax,
    lastRefillAt: row.lastRefillAt,
    rateLimit: Option.all({
      maxRequests: valueOption(row.rateLimitMaxRequests),
      windowMs: valueOption(row.rateLimitWindowMs),
    }),
  }),
});

/** Every column but the id and creation time, as a write of `apiKey` sets them. */
export const mutableValues = (apiKey: Auth.ApiKey.ApiKey) => ({
  userId: apiKey.userId,
  name: writeOptional(apiKey.name),
  prefix: writeOptional(apiKey.prefix),
  start: apiKey.start,
  keyHash: apiKey.keyHash,
  enabled: apiKey.enabled,
  expiresAt: writeOptional(apiKey.expiresAt),
  lastUsedAt: writeOptional(apiKey.lastUsedAt),
  permissions: writeOptional(apiKey.permissions),
  metadata: apiKey.metadata,
  remaining: writeOptional(apiKey.remaining),
  refillAmount: writeOptional(apiKey.refillAmount),
  refillInterval: writeOptional(apiKey.refillInterval),
  refillMax: writeOptional(apiKey.refillMax),
  lastRefillAt: writeOptional(apiKey.lastRefillAt),
  rateLimitMaxRequests: writeOptional(apiKey.rateLimit?.maxRequests),
  rateLimitWindowMs: writeOptional(apiKey.rateLimit?.windowMs),
  updatedAt: apiKey.updatedAt,
});

/** The columns an owner's edit names. */
export const changedValues = ({ rateLimit, ...plain }: Auth.ApiKey.ApiKeyChanges) => ({
  ...plain,
  ...(rateLimit !== undefined && {
    rateLimitMaxRequests: rateLimit.maxRequests,
    rateLimitWindowMs: rateLimit.windowMs,
  }),
});
