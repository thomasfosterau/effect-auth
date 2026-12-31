/**
 * This package's tables for SQLite, under their `effect_auth_*` names. Add
 * `defineTables().group` to the application's `Database.make(...)` so its
 * migrator creates them.
 */

import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import * as OrmDatabase from "@thomasfosterau/effect-orm/Database";
import * as Index from "@thomasfosterau/effect-orm/TableIndex";
import * as Column from "@thomasfosterau/effect-orm-sqlite/Column";
import * as Table from "@thomasfosterau/effect-orm-sqlite/Table";
import { type ColumnKit, defineCoreTables } from "./CoreTables.ts";
import { type TableNames, resolveTableNames } from "./TableNames.ts";

const Permissions = Schema.Record(Schema.String, Schema.Array(Schema.String));
const kit: ColumnKit = {
  text: Column.text,
  integer: Column.integer,
  millis: Column.integer,
  timestamp: Column.timestamp,
  boolean: Column.boolean,
  json: (schema) => Column.json(schema),
};

const instant = (name: string) => Column.timestamp().named(name);

/**
 * Declare the tables, renaming any of them. Their column keys are the stores'
 * field names, so they need no `defineSchema` mapping.
 */
export const defineTables = (names?: Partial<TableNames>) => {
  const resolved = resolveTableNames(names);

  const sessions = Table.make(resolved.sessions, {
    id: Column.text().primaryKey(),
    userId: Column.text().named("user_id"),
    expiresAt: instant("expires_at"),
    createdAt: instant("created_at"),
    lastActivityAt: instant("last_activity_at"),
    attributes: Column.json(Auth.Types.JsonObject).default({}),
  });

  const users = Table.make(resolved.users, {
    id: Column.text().primaryKey(),
    name: Column.text().nullable(),
    image: Column.text().nullable(),
    passwordHash: Column.text().named("password_hash").nullable(),
    attributes: Column.json(Auth.Types.JsonObject).default({}),
    createdAt: instant("created_at"),
    updatedAt: instant("updated_at"),
  });

  const identifiers = Table.make(resolved.identifiers, {
    id: Column.text().primaryKey(),
    userId: Column.text().named("user_id"),
    type: Column.text(),
    value: Column.text(),
    verified: Column.boolean().default(false),
    verifiedAt: instant("verified_at").nullable(),
    createdAt: instant("created_at"),
  });

  const apiKeys = Table.make(resolved.apiKeys, {
    id: Column.text().primaryKey(),
    userId: Column.text().named("user_id"),
    name: Column.text().nullable(),
    prefix: Column.text().nullable(),
    start: Column.text(),
    keyHash: Column.text().named("key_hash"),
    enabled: Column.boolean().default(true),
    expiresAt: instant("expires_at").nullable(),
    lastUsedAt: instant("last_used_at").nullable(),
    permissions: Column.json(Permissions).nullable(),
    metadata: Column.json(Auth.Types.JsonObject).default({}),
    remaining: Column.integer().nullable(),
    refillAmount: Column.integer().named("refill_amount").nullable(),
    refillInterval: Column.integer().named("refill_interval").nullable(),
    refillMax: Column.integer().named("refill_max").nullable(),
    lastRefillAt: instant("last_refill_at").nullable(),
    rateLimitMaxRequests: Column.integer().named("rate_limit_max_requests").nullable(),
    rateLimitWindowMs: Column.integer().named("rate_limit_window_ms").nullable(),
    createdAt: instant("created_at"),
    updatedAt: instant("updated_at"),
  });

  const rateLimits = Table.make(resolved.rateLimits, {
    key: Column.text().primaryKey(),
    count: Column.integer(),
    resetAt: instant("reset_at"),
    blockedUntil: instant("blocked_until").nullable(),
  });

  const tokens = Table.make(resolved.tokens, {
    token: Column.text().primaryKey(),
    purpose: Column.text(),
    userId: Column.text().named("user_id"),
    email: Column.text(),
    createdAt: instant("created_at"),
    expiresAt: instant("expires_at"),
  });

  const deviceAuthorizations = Table.make(resolved.deviceAuthorizations, {
    deviceCode: Column.text().named("device_code").primaryKey(),
    userCode: Column.text().named("user_code"),
    clientId: Column.text().named("client_id"),
    scopes: Column.json(Schema.Array(Schema.String)),
    status: Column.text(),
    userId: Column.text().named("user_id").nullable(),
    createdAt: instant("created_at"),
    expiresAt: instant("expires_at"),
    lastPolledAt: instant("last_polled_at"),
    interval: Column.integer().named("poll_interval"),
  });

  const core = defineCoreTables(kit, resolved);

  return {
    ...core.tables,
    sessions,
    users,
    identifiers,
    apiKeys,
    rateLimits,
    tokens,
    deviceAuthorizations,
    /** The tables and their indexes, for the application's `Database.make(...)`. */
    group: OrmDatabase.group(
      sessions,
      Index.make(`${resolved.sessions}_user_id_idx`, sessions, [sessions.userId]),
      users,
      identifiers,
      Index.make(
        `${resolved.identifiers}_type_value_key`,
        identifiers,
        [identifiers.type, identifiers.value],
        { unique: true },
      ),
      Index.make(`${resolved.identifiers}_user_id_idx`, identifiers, [identifiers.userId]),
      apiKeys,
      Index.make(`${resolved.apiKeys}_key_hash_key`, apiKeys, [apiKeys.keyHash], { unique: true }),
      Index.make(`${resolved.apiKeys}_user_id_idx`, apiKeys, [apiKeys.userId]),
      rateLimits,
      tokens,
      Index.make(`${resolved.tokens}_purpose_user_id_idx`, tokens, [tokens.purpose, tokens.userId]),
      deviceAuthorizations,
      Index.make(
        `${resolved.deviceAuthorizations}_user_code_key`,
        deviceAuthorizations,
        [deviceAuthorizations.userCode],
        { unique: true },
      ),
      ...Record.values(core.tables),
      ...core.indexes,
    ),
  };
};

/** The tables under their default names. */
export const tables = defineTables();

export type Tables = ReturnType<typeof defineTables>;
