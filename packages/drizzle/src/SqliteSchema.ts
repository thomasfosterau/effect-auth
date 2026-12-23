/**
 * Drizzle `sqlite-core` tables: the `Pg` tables under the same names and
 * columns. Instants are epoch-millisecond integers, bags JSON text with a
 * `'{}'` default and booleans `0`/`1`, and `(type, value)` is unique. Every
 * drizzle SQLite driver works, synchronous or not.
 */

import { index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";
import { sql } from "drizzle-orm";
import type * as Auth from "@thomasfosterau/effect-auth";
import { sqliteDialect, renderDdl, renderScript } from "./Ddl.ts";
import { resolveTableNames } from "./internal.ts";
import type { ApiKeyPermissions, TableNames, TokenPurpose } from "./Schema.ts";

// ---------------------------------------------------------------------------
// Columns
// ---------------------------------------------------------------------------

/** The JSON attribute bag, `{}` when unset. */
const attributesColumn = () =>
  text("attributes", { mode: "json" }).$type<Auth.Types.JsonObject>().notNull().default({});

const sessionColumns = () => ({
  /** SHA-256 hex digest of the bearer token — never the raw token itself. */
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  lastActivityAt: integer("last_activity_at", { mode: "timestamp_ms" }).notNull(),
  attributes: attributesColumn(),
});

const userColumns = () => ({
  id: text("id").primaryKey(),
  name: text("name"),
  image: text("image"),
  passwordHash: text("password_hash"),
  attributes: attributesColumn(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
});

const identifierColumns = () => ({
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  type: text("type").$type<Auth.Identifier.IdentifierType>().notNull(),
  value: text("value").notNull(),
  verified: integer("verified", { mode: "boolean" }).notNull().default(false),
  verifiedAt: integer("verified_at", { mode: "timestamp_ms" }),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
});

/** An epoch-milliseconds `integer` read back as a `Date`. */
const instant = (name: string) => integer(name, { mode: "timestamp_ms" });

const apiKeyColumns = () => ({
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  name: text("name"),
  prefix: text("prefix"),
  start: text("start").notNull(),
  /** SHA-256 hex digest of the full key — never the key itself. */
  keyHash: text("key_hash").notNull(),
  enabled: integer("enabled", { mode: "boolean" }).notNull().default(true),
  expiresAt: instant("expires_at"),
  lastUsedAt: instant("last_used_at"),
  permissions: text("permissions", { mode: "json" }).$type<ApiKeyPermissions>(),
  metadata: text("metadata", { mode: "json" }).$type<Auth.Types.JsonObject>().notNull().default({}),
  remaining: integer("remaining"),
  refillAmount: integer("refill_amount"),
  refillInterval: integer("refill_interval"),
  refillMax: integer("refill_max"),
  lastRefillAt: instant("last_refill_at"),
  rateLimitMaxRequests: integer("rate_limit_max_requests"),
  rateLimitWindowMs: integer("rate_limit_window_ms"),
  createdAt: instant("created_at").notNull(),
  updatedAt: instant("updated_at").notNull(),
});

const rateLimitColumns = () => ({
  key: text("key").primaryKey(),
  count: integer("count").notNull(),
  resetAt: instant("reset_at").notNull(),
  blockedUntil: instant("blocked_until"),
});

const tokenColumns = () => ({
  /** SHA-256 hex digest of the token — never the token itself. */
  token: text("token").primaryKey(),
  purpose: text("purpose").$type<TokenPurpose>().notNull(),
  userId: text("user_id").notNull(),
  email: text("email").notNull(),
  createdAt: instant("created_at").notNull(),
  expiresAt: instant("expires_at").notNull(),
});

// Device authorization: `DeviceAuthorizationStore`.

const deviceAuthorizationColumns = () => ({
  /** SHA-256 hex digest of the device code — never the code itself. */
  deviceCode: text("device_code").primaryKey(),
  /** SHA-256 hex digest of the user code. */
  userCode: text("user_code").notNull(),
  clientId: text("client_id").notNull(),
  scopes: text("scopes", { mode: "json" }).$type<ReadonlyArray<string>>().notNull(),
  status: text("status").$type<Auth.DeviceAuthorization.DeviceAuthorizationStatus>().notNull(),
  userId: text("user_id"),
  createdAt: instant("created_at").notNull(),
  expiresAt: instant("expires_at").notNull(),
  lastPolledAt: instant("last_polled_at").notNull(),
  interval: integer("poll_interval").notNull(),
});

// Audit trail: `AuditStore`. Insert-only.

const auditRecordColumns = () => ({
  sequence: integer("sequence").primaryKey(),
  occurredAt: instant("occurred_at").notNull(),
  event: text("event").notNull(),
  level: text("level").$type<Auth.AuditLog.AuditLevel>().notNull(),
  fields: text("fields", { mode: "json" }).$type<Auth.AuditLog.AuditFields>().notNull(),
  previousDigest: text("previous_digest").notNull(),
  digest: text("digest").notNull(),
});

const auditCheckpointColumns = () => ({
  sequence: integer("sequence").primaryKey(),
  digest: text("digest").notNull(),
  signedAt: instant("signed_at").notNull(),
  keyId: text("key_id").notNull(),
  signature: text("signature").notNull(),
});

// Account hygiene: `AccountActivityStore`, one row per user who signed in.

const accountActivityColumns = () => ({
  userId: text("user_id").primaryKey(),
  lastSignInAt: instant("last_sign_in_at").notNull(),
});

// Organizations: `OrganizationStores` and `OrganizationDomainStore`.

const organizationColumns = () => ({
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  logo: text("logo"),
  metadata: text("metadata", { mode: "json" }).$type<Auth.Types.JsonObject>().notNull().default({}),
  defaultRole: text("default_role"),
  jitProvisioning: integer("jit_provisioning", { mode: "boolean" }),
  createdAt: instant("created_at").notNull(),
});

const organizationMemberColumns = () => ({
  id: text("id").primaryKey(),
  organizationId: text("organization_id").notNull(),
  userId: text("user_id").notNull(),
  role: text("role").notNull(),
  status: text("status").$type<Auth.Organization.MemberStatus>(),
  previousRole: text("previous_role"),
  createdAt: instant("created_at").notNull(),
});

const organizationInvitationColumns = () => ({
  id: text("id").primaryKey(),
  organizationId: text("organization_id").notNull(),
  email: text("email").notNull(),
  tokenHash: text("token_hash").notNull(),
  role: text("role").notNull(),
  status: text("status").$type<Auth.Organization.InvitationStatus>().notNull(),
  inviterId: text("inviter_id").notNull(),
  expiresAt: instant("expires_at").notNull(),
  createdAt: instant("created_at").notNull(),
  sentAt: instant("sent_at"),
});

const teamColumns = () => ({
  id: text("id").primaryKey(),
  organizationId: text("organization_id").notNull(),
  name: text("name").notNull(),
  createdAt: instant("created_at").notNull(),
  updatedAt: instant("updated_at").notNull(),
});

const teamMemberColumns = () => ({
  id: text("id").primaryKey(),
  teamId: text("team_id").notNull(),
  userId: text("user_id").notNull(),
  createdAt: instant("created_at").notNull(),
});

const organizationRoleColumns = () => ({
  id: text("id").primaryKey(),
  organizationId: text("organization_id").notNull(),
  role: text("role").notNull(),
  permissions: text("permissions", { mode: "json" }).$type<ReadonlyArray<string>>().notNull(),
  createdAt: instant("created_at").notNull(),
  updatedAt: instant("updated_at").notNull(),
});

const organizationDomainColumns = () => ({
  id: text("id").primaryKey(),
  organizationId: text("organization_id").notNull(),
  domain: text("domain").notNull(),
  verificationState: text("verification_state")
    .$type<Auth.Organization.DomainVerificationState>()
    .notNull(),
  verificationStrategy: text("verification_strategy")
    .$type<Auth.Organization.DomainVerificationStrategy>()
    .notNull(),
  verificationToken: text("verification_token"),
  createdAt: instant("created_at").notNull(),
  verifiedAt: instant("verified_at"),
  attestedBy: text("attested_by"),
});

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

/**
 * Build the SQLite auth tables under the given names. Omitted names fall
 * back to `defaultTableNames`.
 *
 * @example
 * ```ts
 * const tables = Sqlite.defineTables({ sessions: "app_sessions" });
 * const stores = layer(tables);
 * ```
 */
export const defineTables = (names?: Partial<TableNames>) => {
  const resolved = resolveTableNames(names);
  return {
    sessions: sqliteTable(resolved.sessions, sessionColumns(), (table) => [
      index(`${resolved.sessions}_user_id_idx`).on(table.userId),
    ]),
    users: sqliteTable(resolved.users, userColumns()),
    identifiers: sqliteTable(resolved.identifiers, identifierColumns(), (table) => [
      uniqueIndex(`${resolved.identifiers}_type_value_key`).on(table.type, table.value),
      index(`${resolved.identifiers}_user_id_idx`).on(table.userId),
    ]),
    apiKeys: sqliteTable(resolved.apiKeys, apiKeyColumns(), (table) => [
      uniqueIndex(`${resolved.apiKeys}_key_hash_key`).on(table.keyHash),
      index(`${resolved.apiKeys}_user_id_idx`).on(table.userId),
    ]),
    rateLimits: sqliteTable(resolved.rateLimits, rateLimitColumns()),
    tokens: sqliteTable(resolved.tokens, tokenColumns(), (table) => [
      index(`${resolved.tokens}_purpose_user_id_idx`).on(table.purpose, table.userId),
    ]),
    organizations: sqliteTable(resolved.organizations, organizationColumns(), (table) => [
      uniqueIndex(`${resolved.organizations}_slug_key`).on(table.slug),
    ]),
    organizationMembers: sqliteTable(
      resolved.organizationMembers,
      organizationMemberColumns(),
      (table) => [
        uniqueIndex(`${resolved.organizationMembers}_organization_id_user_id_key`).on(
          table.organizationId,
          table.userId,
        ),
        index(`${resolved.organizationMembers}_user_id_idx`).on(table.userId),
        index(`${resolved.organizationMembers}_organization_id_created_at_idx`).on(
          table.organizationId,
          table.createdAt,
        ),
      ],
    ),
    organizationInvitations: sqliteTable(
      resolved.organizationInvitations,
      organizationInvitationColumns(),
      (table) => [
        index(`${resolved.organizationInvitations}_organization_id_idx`).on(table.organizationId),
        index(`${resolved.organizationInvitations}_email_idx`).on(table.email),
      ],
    ),
    teams: sqliteTable(resolved.teams, teamColumns(), (table) => [
      index(`${resolved.teams}_organization_id_idx`).on(table.organizationId),
    ]),
    teamMembers: sqliteTable(resolved.teamMembers, teamMemberColumns(), (table) => [
      uniqueIndex(`${resolved.teamMembers}_team_id_user_id_key`).on(table.teamId, table.userId),
      index(`${resolved.teamMembers}_user_id_idx`).on(table.userId),
    ]),
    organizationRoles: sqliteTable(
      resolved.organizationRoles,
      organizationRoleColumns(),
      (table) => [
        uniqueIndex(`${resolved.organizationRoles}_organization_id_role_key`).on(
          table.organizationId,
          table.role,
        ),
      ],
    ),
    organizationDomains: sqliteTable(
      resolved.organizationDomains,
      organizationDomainColumns(),
      (table) => [
        uniqueIndex(`${resolved.organizationDomains}_organization_id_domain_key`).on(
          table.organizationId,
          table.domain,
        ),
        uniqueIndex(`${resolved.organizationDomains}_verified_domain_key`)
          .on(table.domain)
          .where(sql`verification_state = 'verified'`),
        index(`${resolved.organizationDomains}_domain_idx`).on(table.domain, table.createdAt),
      ],
    ),
    deviceAuthorizations: sqliteTable(
      resolved.deviceAuthorizations,
      deviceAuthorizationColumns(),
      (table) => [uniqueIndex(`${resolved.deviceAuthorizations}_user_code_key`).on(table.userCode)],
    ),
    auditRecords: sqliteTable(resolved.auditRecords, auditRecordColumns()),
    auditCheckpoints: sqliteTable(resolved.auditCheckpoints, auditCheckpointColumns()),
    accountActivity: sqliteTable(resolved.accountActivity, accountActivityColumns()),
  };
};

/** The SQLite member of the shared `Tables` union. */
export type Tables = ReturnType<typeof defineTables>;

/** The SQLite tables under their default `effect_auth_*` names. */
export const tables: Tables = defineTables();

/** `effect_auth_sessions` — session records keyed by token hash. */
export const sessionsTable = tables.sessions;
/** `effect_auth_users` — user records; login handles live in identifiers. */
export const usersTable = tables.users;
/** `effect_auth_identifiers` — email/username/phone claims, unique per `(type, value)`. */
export const identifiersTable = tables.identifiers;
/** `effect_auth_api_keys` — API keys by SHA-256 digest, unique per digest. */
export const apiKeysTable = tables.apiKeys;
/** `effect_auth_rate_limits` — one fixed-window counter per rate-limit key. */
export const rateLimitsTable = tables.rateLimits;
/** `effect_auth_tokens` — pending email-verification and password-reset tokens, by digest. */
export const tokensTable = tables.tokens;
/** `effect_auth_organizations` — organizations, unique per slug. */
export const organizationsTable = tables.organizations;
/** `effect_auth_organization_members` — memberships, unique per `(organization_id, user_id)`. */
export const organizationMembersTable = tables.organizationMembers;
/** `effect_auth_organization_invitations` — invitations, by the digest of their token. */
export const organizationInvitationsTable = tables.organizationInvitations;
/** `effect_auth_teams` — teams within an organization. */
export const teamsTable = tables.teams;
/** `effect_auth_team_members` — team memberships, unique per `(team_id, user_id)`. */
export const teamMembersTable = tables.teamMembers;
/** `effect_auth_organization_roles` — custom roles, unique per `(organization_id, role)`. */
export const organizationRolesTable = tables.organizationRoles;
/** `effect_auth_organization_domains` — domain claims, unique per `(organization_id, domain)`. */
export const organizationDomainsTable = tables.organizationDomains;
/** `effect_auth_device_authorizations` — RFC 8628 requests, by device-code digest, unique per user-code digest. */
export const deviceAuthorizationsTable = tables.deviceAuthorizations;
/** `effect_auth_audit_records` — the hash-chained audit records, by sequence; insert-only. */
export const auditRecordsTable = tables.auditRecords;
/** `effect_auth_audit_checkpoints` — signed checkpoints of the audit chain, by sequence; insert-only. */
export const auditCheckpointsTable = tables.auditCheckpoints;
/** `effect_auth_account_activity` — each user's last sign-in, for the idle-account sweep. */
export const accountActivityTable = tables.accountActivity;

/** Row shapes selected from each SQLite table. */
export type SessionRow = Tables["sessions"]["$inferSelect"];
/** The row `select()` returns from this dialect's users table. */
export type UserRow = Tables["users"]["$inferSelect"];
/** The row `select()` returns from this dialect's identifiers table. */
export type IdentifierRow = Tables["identifiers"]["$inferSelect"];

// ---------------------------------------------------------------------------
// SQL migration
// ---------------------------------------------------------------------------

/**
 * The DDL equivalent of {@link defineTables}, one statement per entry, in
 * dependency order. Every statement is idempotent (`IF NOT EXISTS`), so it is
 * safe to replay on each deploy.
 */
export const migrationStatements = (names?: Partial<TableNames>): ReadonlyArray<string> =>
  renderDdl(sqliteDialect, names);

/** {@link migrationStatements} joined into a single runnable SQL script. */
export const migrationSql = (names?: Partial<TableNames>): string =>
  renderScript(migrationStatements(names));
