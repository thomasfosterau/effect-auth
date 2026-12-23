/**
 * Drizzle `pg-core` tables for the six auth tables, prefixed `effect_auth_` and
 * ready for `drizzle-kit`. Instants are `timestamptz`, bags `jsonb` with a
 * `'{}'` default, and `(type, value)` is unique. {@link defineTables} builds
 * them under other names, and {@link migrationStatements} emits their DDL.
 */

import {
  bigint,
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";
import { sql } from "drizzle-orm";
import type * as Auth from "@thomasfosterau/effect-auth";
import { pgDialect, renderDdl, renderScript } from "./Ddl.ts";
import { resolveTableNames } from "./internal.ts";
import type { ApiKeyPermissions, TableNames, TokenPurpose } from "./Schema.ts";

// ---------------------------------------------------------------------------
// Columns
//
// Each column set is built by a function rather than shared as a value:
// drizzle column builders are consumed (and named) by `pgTable`, so a fresh
// set per table keeps `defineTables` re-entrant.
// ---------------------------------------------------------------------------

const sessionColumns = () => ({
  /** SHA-256 hex digest of the bearer token — never the raw token itself. */
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  expiresAt: timestamp("expires_at", { mode: "date", withTimezone: true }).notNull(),
  createdAt: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
  lastActivityAt: timestamp("last_activity_at", { mode: "date", withTimezone: true }).notNull(),
  attributes: jsonb("attributes").$type<Auth.Types.JsonObject>().notNull().default({}),
});

const userColumns = () => ({
  id: text("id").primaryKey(),
  name: text("name"),
  image: text("image"),
  passwordHash: text("password_hash"),
  attributes: jsonb("attributes").$type<Auth.Types.JsonObject>().notNull().default({}),
  createdAt: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
  updatedAt: timestamp("updated_at", { mode: "date", withTimezone: true }).notNull(),
});

const identifierColumns = () => ({
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  type: text("type").$type<Auth.Identifier.IdentifierType>().notNull(),
  value: text("value").notNull(),
  verified: boolean("verified").notNull().default(false),
  verifiedAt: timestamp("verified_at", { mode: "date", withTimezone: true }),
  createdAt: timestamp("created_at", { mode: "date", withTimezone: true }).notNull(),
});

/** A `timestamptz` read back as a `Date`. */
const instant = (name: string) => timestamp(name, { mode: "date", withTimezone: true });

const apiKeyColumns = () => ({
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  name: text("name"),
  prefix: text("prefix"),
  start: text("start").notNull(),
  /** SHA-256 hex digest of the full key — never the key itself. */
  keyHash: text("key_hash").notNull(),
  enabled: boolean("enabled").notNull().default(true),
  expiresAt: instant("expires_at"),
  lastUsedAt: instant("last_used_at"),
  permissions: jsonb("permissions").$type<ApiKeyPermissions>(),
  metadata: jsonb("metadata").$type<Auth.Types.JsonObject>().notNull().default({}),
  remaining: integer("remaining"),
  refillAmount: integer("refill_amount"),
  refillInterval: bigint("refill_interval", { mode: "number" }),
  refillMax: integer("refill_max"),
  lastRefillAt: instant("last_refill_at"),
  rateLimitMaxRequests: integer("rate_limit_max_requests"),
  rateLimitWindowMs: bigint("rate_limit_window_ms", { mode: "number" }),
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
  scopes: jsonb("scopes").$type<ReadonlyArray<string>>().notNull(),
  status: text("status").$type<Auth.DeviceAuthorization.DeviceAuthorizationStatus>().notNull(),
  userId: text("user_id"),
  createdAt: instant("created_at").notNull(),
  expiresAt: instant("expires_at").notNull(),
  lastPolledAt: instant("last_polled_at").notNull(),
  interval: integer("poll_interval").notNull(),
});

// Audit trail: `AuditStore`. Insert-only.

const auditRecordColumns = () => ({
  sequence: bigint("sequence", { mode: "number" }).primaryKey(),
  occurredAt: instant("occurred_at").notNull(),
  event: text("event").notNull(),
  level: text("level").$type<Auth.AuditLog.AuditLevel>().notNull(),
  fields: jsonb("fields").$type<Auth.AuditLog.AuditFields>().notNull(),
  previousDigest: text("previous_digest").notNull(),
  digest: text("digest").notNull(),
});

const auditCheckpointColumns = () => ({
  sequence: bigint("sequence", { mode: "number" }).primaryKey(),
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
  metadata: jsonb("metadata").$type<Auth.Types.JsonObject>().notNull().default({}),
  defaultRole: text("default_role"),
  jitProvisioning: boolean("jit_provisioning"),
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
  permissions: jsonb("permissions").$type<ReadonlyArray<string>>().notNull(),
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
 * Build the PostgreSQL auth tables under the given names. Omitted names
 * fall back to `defaultTableNames`.
 *
 * @example
 * ```ts
 * const tables = Pg.defineTables({ sessions: "app_sessions" });
 * const stores = layer(tables);
 * ```
 */
export const defineTables = (names?: Partial<TableNames>) => {
  const resolved = resolveTableNames(names);
  return {
    sessions: pgTable(resolved.sessions, sessionColumns(), (table) => [
      index(`${resolved.sessions}_user_id_idx`).on(table.userId),
    ]),
    users: pgTable(resolved.users, userColumns()),
    identifiers: pgTable(resolved.identifiers, identifierColumns(), (table) => [
      uniqueIndex(`${resolved.identifiers}_type_value_key`).on(table.type, table.value),
      index(`${resolved.identifiers}_user_id_idx`).on(table.userId),
    ]),
    apiKeys: pgTable(resolved.apiKeys, apiKeyColumns(), (table) => [
      uniqueIndex(`${resolved.apiKeys}_key_hash_key`).on(table.keyHash),
      index(`${resolved.apiKeys}_user_id_idx`).on(table.userId),
    ]),
    rateLimits: pgTable(resolved.rateLimits, rateLimitColumns()),
    tokens: pgTable(resolved.tokens, tokenColumns(), (table) => [
      index(`${resolved.tokens}_purpose_user_id_idx`).on(table.purpose, table.userId),
    ]),
    organizations: pgTable(resolved.organizations, organizationColumns(), (table) => [
      uniqueIndex(`${resolved.organizations}_slug_key`).on(table.slug),
    ]),
    organizationMembers: pgTable(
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
    organizationInvitations: pgTable(
      resolved.organizationInvitations,
      organizationInvitationColumns(),
      (table) => [
        index(`${resolved.organizationInvitations}_organization_id_idx`).on(table.organizationId),
        index(`${resolved.organizationInvitations}_email_idx`).on(table.email),
      ],
    ),
    teams: pgTable(resolved.teams, teamColumns(), (table) => [
      index(`${resolved.teams}_organization_id_idx`).on(table.organizationId),
    ]),
    teamMembers: pgTable(resolved.teamMembers, teamMemberColumns(), (table) => [
      uniqueIndex(`${resolved.teamMembers}_team_id_user_id_key`).on(table.teamId, table.userId),
      index(`${resolved.teamMembers}_user_id_idx`).on(table.userId),
    ]),
    organizationRoles: pgTable(resolved.organizationRoles, organizationRoleColumns(), (table) => [
      uniqueIndex(`${resolved.organizationRoles}_organization_id_role_key`).on(
        table.organizationId,
        table.role,
      ),
    ]),
    organizationDomains: pgTable(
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
    deviceAuthorizations: pgTable(
      resolved.deviceAuthorizations,
      deviceAuthorizationColumns(),
      (table) => [uniqueIndex(`${resolved.deviceAuthorizations}_user_code_key`).on(table.userCode)],
    ),
    auditRecords: pgTable(resolved.auditRecords, auditRecordColumns()),
    auditCheckpoints: pgTable(resolved.auditCheckpoints, auditCheckpointColumns()),
    accountActivity: pgTable(resolved.accountActivity, accountActivityColumns()),
  };
};

/** The PostgreSQL member of the shared `Tables` union. */
export type Tables = ReturnType<typeof defineTables>;

/** The PostgreSQL tables under their default `effect_auth_*` names. */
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

/** Row shapes selected from each PostgreSQL table. */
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
 * dependency order. Every statement is idempotent (`IF NOT EXISTS`) so it is
 * safe to replay on each deploy.
 *
 * Use this when you do not run `drizzle-kit` — hand the statements to your own
 * migration runner, or paste {@link migrationSql} into a `.sql` file.
 */
export const migrationStatements = (names?: Partial<TableNames>): ReadonlyArray<string> =>
  renderDdl(pgDialect, names);

/** {@link migrationStatements} joined into a single runnable SQL script. */
export const migrationSql = (names?: Partial<TableNames>): string =>
  renderScript(migrationStatements(names));
