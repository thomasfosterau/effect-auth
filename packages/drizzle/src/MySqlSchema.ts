/**
 * Drizzle `mysql-core` tables: the `Pg` tables under the same names and
 * columns. Keys are `varchar(255)` so `(type, value)` can be indexed, instants
 * `datetime(3)`, bags `json` with no default, and identifier values
 * `utf8mb4_bin` ({@link binaryVarchar}). No integration suite runs on MySQL.
 */

import {
  bigint,
  boolean,
  customType,
  datetime,
  index,
  int,
  json,
  mysqlTable,
  text,
  uniqueIndex,
  varchar,
} from "drizzle-orm/mysql-core";
import type * as Auth from "@thomasfosterau/effect-auth";
import { type DdlDialect, renderDdl, renderScript } from "./Ddl.ts";
import { resolveTableNames } from "./internal.ts";
import type { ApiKeyPermissions, TableNames, TokenPurpose } from "./Schema.ts";

// ---------------------------------------------------------------------------
// Columns
// ---------------------------------------------------------------------------

/** Long enough for a SHA-256 hex digest, a UUID, an email or a URL-ish handle. */
const KEY_LENGTH = 255;

/**
 * The collation identifier values are stored and compared under: binary, so
 * two values are equal only when their bytes are. `utf8mb4_bin` rather
 * than MySQL 8's `utf8mb4_0900_bin` because MariaDB and MySQL 5.7 have it too.
 * It is a `PAD SPACE` collation, so trailing spaces still compare equal; core
 * trims the emails and usernames it stores and treats a returned identifier
 * whose value differs from the one it asked for as a miss, so that never
 * resolves another account.
 */
export const identifierCollation = "utf8mb4_bin";

/**
 * A `varchar` column under {@link identifierCollation}, for a column that holds
 * identifier values: `identifiers.value` here, and an application's own column
 * the stores look identifiers up in (the single-table store's `users.email`, or
 * the value column of a table mapped through `defineSchema`). drizzle-kit
 * emits its SQL type as written:
 * `varchar(<length>) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`.
 *
 * A custom type (it predates drizzle-orm 1.0's `collate`, and drizzle-kit reads
 * the collation off the SQL type); `varchar(name, { length }).collate("utf8mb4_bin")`
 * declares the same column.
 *
 * @example
 * ```ts
 * const users = mysqlTable("users", {
 *   id: varchar("id", { length: 255 }).primaryKey(),
 *   email: MySql.binaryVarchar("email", { length: 255 }).unique(),
 *   emailVerified: boolean("email_verified").notNull().default(false),
 * });
 * ```
 */
export const binaryVarchar = customType<{
  data: string;
  driverData: string;
  config: { readonly length: number };
  configRequired: true;
}>({
  dataType: (config) =>
    `varchar(${config.length}) CHARACTER SET utf8mb4 COLLATE ${identifierCollation}`,
});

const sessionColumns = () => ({
  /** SHA-256 hex digest of the bearer token — never the raw token itself. */
  id: varchar("id", { length: KEY_LENGTH }).primaryKey(),
  userId: varchar("user_id", { length: KEY_LENGTH }).notNull(),
  expiresAt: datetime("expires_at", { mode: "date", fsp: 3 }).notNull(),
  createdAt: datetime("created_at", { mode: "date", fsp: 3 }).notNull(),
  lastActivityAt: datetime("last_activity_at", { mode: "date", fsp: 3 }).notNull(),
  attributes: json("attributes").$type<Auth.Types.JsonObject>().notNull(),
});

const userColumns = () => ({
  id: varchar("id", { length: KEY_LENGTH }).primaryKey(),
  name: varchar("name", { length: KEY_LENGTH }),
  image: varchar("image", { length: 2048 }),
  passwordHash: varchar("password_hash", { length: 512 }),
  attributes: json("attributes").$type<Auth.Types.JsonObject>().notNull(),
  createdAt: datetime("created_at", { mode: "date", fsp: 3 }).notNull(),
  updatedAt: datetime("updated_at", { mode: "date", fsp: 3 }).notNull(),
});

const identifierColumns = () => ({
  id: varchar("id", { length: KEY_LENGTH }).primaryKey(),
  userId: varchar("user_id", { length: KEY_LENGTH }).notNull(),
  type: varchar("type", { length: 32 }).$type<Auth.Identifier.IdentifierType>().notNull(),
  value: binaryVarchar("value", { length: KEY_LENGTH }).notNull(),
  verified: boolean("verified").notNull().default(false),
  verifiedAt: datetime("verified_at", { mode: "date", fsp: 3 }),
  createdAt: datetime("created_at", { mode: "date", fsp: 3 }).notNull(),
});

/** A `datetime(3)` read back as a `Date`. */
const instant = (name: string) => datetime(name, { mode: "date", fsp: 3 });

/** A key column: long enough for a SHA-256 hex digest, a UUID or an email. */
const key = (name: string) => varchar(name, { length: KEY_LENGTH });

/**
 * A key column the stores look up by and the services compare exactly (an
 * invitation's address, a role name, a domain): byte for byte, as
 * `identifiers.value`, so `Owner` or `josé@…` never matches `owner` or `jose@…`.
 */
const exactKey = (name: string) => binaryVarchar(name, { length: KEY_LENGTH });

const apiKeyColumns = () => ({
  id: key("id").primaryKey(),
  userId: key("user_id").notNull(),
  name: key("name"),
  prefix: varchar("prefix", { length: 64 }),
  start: varchar("start", { length: 64 }).notNull(),
  /** SHA-256 hex digest of the full key — never the key itself. */
  keyHash: key("key_hash").notNull(),
  enabled: boolean("enabled").notNull().default(true),
  expiresAt: instant("expires_at"),
  lastUsedAt: instant("last_used_at"),
  permissions: json("permissions").$type<ApiKeyPermissions>(),
  metadata: json("metadata").$type<Auth.Types.JsonObject>().notNull(),
  remaining: int("remaining"),
  refillAmount: int("refill_amount"),
  refillInterval: bigint("refill_interval", { mode: "number" }),
  refillMax: int("refill_max"),
  lastRefillAt: instant("last_refill_at"),
  rateLimitMaxRequests: int("rate_limit_max_requests"),
  rateLimitWindowMs: bigint("rate_limit_window_ms", { mode: "number" }),
  createdAt: instant("created_at").notNull(),
  updatedAt: instant("updated_at").notNull(),
});

const rateLimitColumns = () => ({
  key: key("key").primaryKey(),
  count: int("count").notNull(),
  resetAt: instant("reset_at").notNull(),
  blockedUntil: instant("blocked_until"),
});

const tokenColumns = () => ({
  /** SHA-256 hex digest of the token — never the token itself. */
  token: key("token").primaryKey(),
  purpose: varchar("purpose", { length: 32 }).$type<TokenPurpose>().notNull(),
  userId: key("user_id").notNull(),
  email: key("email").notNull(),
  createdAt: instant("created_at").notNull(),
  expiresAt: instant("expires_at").notNull(),
});

// Device authorization: `DeviceAuthorizationStore`.

const deviceAuthorizationColumns = () => ({
  /** SHA-256 hex digest of the device code — never the code itself. */
  deviceCode: key("device_code").primaryKey(),
  /** SHA-256 hex digest of the user code. */
  userCode: key("user_code").notNull(),
  clientId: key("client_id").notNull(),
  scopes: json("scopes").$type<ReadonlyArray<string>>().notNull(),
  status: varchar("status", { length: 32 })
    .$type<Auth.DeviceAuthorization.DeviceAuthorizationStatus>()
    .notNull(),
  userId: key("user_id"),
  createdAt: instant("created_at").notNull(),
  expiresAt: instant("expires_at").notNull(),
  lastPolledAt: instant("last_polled_at").notNull(),
  interval: int("poll_interval").notNull(),
});

// Audit trail: `AuditStore`. Insert-only.

const auditRecordColumns = () => ({
  sequence: bigint("sequence", { mode: "number" }).primaryKey(),
  occurredAt: instant("occurred_at").notNull(),
  event: varchar("event", { length: 64 }).notNull(),
  level: varchar("level", { length: 32 }).$type<Auth.AuditLog.AuditLevel>().notNull(),
  fields: json("fields").$type<Auth.AuditLog.AuditFields>().notNull(),
  previousDigest: key("previous_digest").notNull(),
  digest: key("digest").notNull(),
});

const auditCheckpointColumns = () => ({
  sequence: bigint("sequence", { mode: "number" }).primaryKey(),
  digest: key("digest").notNull(),
  signedAt: instant("signed_at").notNull(),
  keyId: key("key_id").notNull(),
  signature: text("signature").notNull(),
});

// Account hygiene: `AccountActivityStore`, one row per user who signed in.

const accountActivityColumns = () => ({
  userId: key("user_id").primaryKey(),
  lastSignInAt: instant("last_sign_in_at").notNull(),
});

// Organizations: `OrganizationStores` and `OrganizationDomainStore`.

const organizationColumns = () => ({
  id: key("id").primaryKey(),
  name: key("name").notNull(),
  slug: key("slug").notNull(),
  logo: varchar("logo", { length: 2048 }),
  metadata: json("metadata").$type<Auth.Types.JsonObject>().notNull(),
  defaultRole: exactKey("default_role"),
  jitProvisioning: boolean("jit_provisioning"),
  createdAt: instant("created_at").notNull(),
});

const organizationMemberColumns = () => ({
  id: key("id").primaryKey(),
  organizationId: key("organization_id").notNull(),
  userId: key("user_id").notNull(),
  role: exactKey("role").notNull(),
  status: varchar("status", { length: 32 }).$type<Auth.Organization.MemberStatus>(),
  previousRole: exactKey("previous_role"),
  createdAt: instant("created_at").notNull(),
});

const organizationInvitationColumns = () => ({
  id: key("id").primaryKey(),
  organizationId: key("organization_id").notNull(),
  email: exactKey("email").notNull(),
  tokenHash: key("token_hash").notNull(),
  role: exactKey("role").notNull(),
  status: varchar("status", { length: 32 }).$type<Auth.Organization.InvitationStatus>().notNull(),
  inviterId: key("inviter_id").notNull(),
  expiresAt: instant("expires_at").notNull(),
  createdAt: instant("created_at").notNull(),
  sentAt: instant("sent_at"),
});

const teamColumns = () => ({
  id: key("id").primaryKey(),
  organizationId: key("organization_id").notNull(),
  name: key("name").notNull(),
  createdAt: instant("created_at").notNull(),
  updatedAt: instant("updated_at").notNull(),
});

const teamMemberColumns = () => ({
  id: key("id").primaryKey(),
  teamId: key("team_id").notNull(),
  userId: key("user_id").notNull(),
  createdAt: instant("created_at").notNull(),
});

const organizationRoleColumns = () => ({
  id: key("id").primaryKey(),
  organizationId: key("organization_id").notNull(),
  role: exactKey("role").notNull(),
  permissions: json("permissions").$type<ReadonlyArray<string>>().notNull(),
  createdAt: instant("created_at").notNull(),
  updatedAt: instant("updated_at").notNull(),
});

const organizationDomainColumns = () => ({
  id: key("id").primaryKey(),
  organizationId: key("organization_id").notNull(),
  domain: exactKey("domain").notNull(),
  verificationState: varchar("verification_state", { length: 32 })
    .$type<Auth.Organization.DomainVerificationState>()
    .notNull(),
  verificationStrategy: varchar("verification_strategy", { length: 32 })
    .$type<Auth.Organization.DomainVerificationStrategy>()
    .notNull(),
  verificationToken: key("verification_token"),
  createdAt: instant("created_at").notNull(),
  verifiedAt: instant("verified_at"),
  attestedBy: key("attested_by"),
});

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

/**
 * Build the MySQL auth tables under the given names. Omitted names fall
 * back to `defaultTableNames`.
 *
 * @example
 * ```ts
 * const tables = MySql.defineTables({ sessions: "app_sessions" });
 * const stores = layer(tables);
 * ```
 */
export const defineTables = (names?: Partial<TableNames>) => {
  const resolved = resolveTableNames(names);
  return {
    sessions: mysqlTable(resolved.sessions, sessionColumns(), (table) => [
      index(`${resolved.sessions}_user_id_idx`).on(table.userId),
    ]),
    users: mysqlTable(resolved.users, userColumns()),
    identifiers: mysqlTable(resolved.identifiers, identifierColumns(), (table) => [
      uniqueIndex(`${resolved.identifiers}_type_value_key`).on(table.type, table.value),
      index(`${resolved.identifiers}_user_id_idx`).on(table.userId),
    ]),
    apiKeys: mysqlTable(resolved.apiKeys, apiKeyColumns(), (table) => [
      uniqueIndex(`${resolved.apiKeys}_key_hash_key`).on(table.keyHash),
      index(`${resolved.apiKeys}_user_id_idx`).on(table.userId),
    ]),
    rateLimits: mysqlTable(resolved.rateLimits, rateLimitColumns()),
    tokens: mysqlTable(resolved.tokens, tokenColumns(), (table) => [
      index(`${resolved.tokens}_purpose_user_id_idx`).on(table.purpose, table.userId),
    ]),
    organizations: mysqlTable(resolved.organizations, organizationColumns(), (table) => [
      uniqueIndex(`${resolved.organizations}_slug_key`).on(table.slug),
    ]),
    organizationMembers: mysqlTable(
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
    organizationInvitations: mysqlTable(
      resolved.organizationInvitations,
      organizationInvitationColumns(),
      (table) => [
        index(`${resolved.organizationInvitations}_organization_id_idx`).on(table.organizationId),
        index(`${resolved.organizationInvitations}_email_idx`).on(table.email),
      ],
    ),
    teams: mysqlTable(resolved.teams, teamColumns(), (table) => [
      index(`${resolved.teams}_organization_id_idx`).on(table.organizationId),
    ]),
    teamMembers: mysqlTable(resolved.teamMembers, teamMemberColumns(), (table) => [
      uniqueIndex(`${resolved.teamMembers}_team_id_user_id_key`).on(table.teamId, table.userId),
      index(`${resolved.teamMembers}_user_id_idx`).on(table.userId),
    ]),
    organizationRoles: mysqlTable(
      resolved.organizationRoles,
      organizationRoleColumns(),
      (table) => [
        uniqueIndex(`${resolved.organizationRoles}_organization_id_role_key`).on(
          table.organizationId,
          table.role,
        ),
      ],
    ),
    organizationDomains: mysqlTable(
      resolved.organizationDomains,
      organizationDomainColumns(),
      (table) => [
        uniqueIndex(`${resolved.organizationDomains}_organization_id_domain_key`).on(
          table.organizationId,
          table.domain,
        ),
        index(`${resolved.organizationDomains}_domain_idx`).on(table.domain, table.createdAt),
      ],
    ),
    deviceAuthorizations: mysqlTable(
      resolved.deviceAuthorizations,
      deviceAuthorizationColumns(),
      (table) => [uniqueIndex(`${resolved.deviceAuthorizations}_user_code_key`).on(table.userCode)],
    ),
    auditRecords: mysqlTable(resolved.auditRecords, auditRecordColumns()),
    auditCheckpoints: mysqlTable(resolved.auditCheckpoints, auditCheckpointColumns()),
    accountActivity: mysqlTable(resolved.accountActivity, accountActivityColumns()),
  };
};

/** The MySQL member of the shared `Tables` union. */
export type Tables = ReturnType<typeof defineTables>;

/** The MySQL tables under their default `effect_auth_*` names. */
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

/** Row shapes selected from each MySQL table. */
export type SessionRow = Tables["sessions"]["$inferSelect"];
/** The row `select()` returns from this dialect's users table. */
export type UserRow = Tables["users"]["$inferSelect"];
/** The row `select()` returns from this dialect's identifiers table. */
export type IdentifierRow = Tables["identifiers"]["$inferSelect"];

// ---------------------------------------------------------------------------
// SQL migration
// ---------------------------------------------------------------------------

/** How this dialect spells the shared DDL spec (`Ddl.ts`). */
const dialect: DdlDialect = {
  types: {
    key: "VARCHAR(255)",
    image: "VARCHAR(2048)",
    password: "VARCHAR(512)",
    tag: "VARCHAR(32)",
    short: "VARCHAR(64)",
    identifierValue: `VARCHAR(255) CHARACTER SET utf8mb4 COLLATE ${identifierCollation}`,
    exactKey: `VARCHAR(255) CHARACTER SET utf8mb4 COLLATE ${identifierCollation}`,
    instant: "DATETIME(3)",
    json: "JSON",
    boolean: "TINYINT",
    integer: "INT",
    bigint: "BIGINT",
    longText: "TEXT",
  },
  primaryKey: " NOT NULL PRIMARY KEY",
  // MySQL takes no literal DEFAULT on a JSON column; every insert writes the bag.
  defaults: { emptyObject: undefined, true: "1", false: "0" },
  // `key` is reserved.
  quote: (name) => (name === "key" ? `\`${name}\`` : name),
  inlineIndexes: true,
};

/**
 * The DDL equivalent of {@link defineTables}, one statement per entry, in
 * dependency order.
 *
 * One statement per table, where the other dialects add one per index: MySQL has no
 * `CREATE INDEX IF NOT EXISTS`, so the indexes are declared inside their
 * `CREATE TABLE IF NOT EXISTS`, which keeps the whole script replayable on
 * every deploy.
 *
 * `identifiers.value` is declared under {@link identifierCollation}.
 */
export const migrationStatements = (names?: Partial<TableNames>): ReadonlyArray<string> =>
  renderDdl(dialect, names);

/** {@link migrationStatements} joined into a single runnable SQL script. */
export const migrationSql = (names?: Partial<TableNames>): string =>
  renderScript(migrationStatements(names));
