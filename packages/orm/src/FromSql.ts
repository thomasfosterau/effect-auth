/**
 * Moves a database the core `./sql` (`Sql.migrate`) created onto
 * {@link Portable.tables}: the token tables merge into `auth_tokens`, the side
 * tables `./sql`'s append-only DDL added become columns, and the tables `./sql`
 * never had are created.
 */

import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Sql from "@thomasfosterau/effect-auth/sql";

/**
 * The SQL dialects the statements are written for. D1 is `"sqlite"`.
 *
 * @since 0.17.0
 */
export type Dialect = "pg" | "sqlite";

const tokens = [
  `CREATE TABLE auth_tokens (
    token TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
  )`,
  `INSERT INTO auth_tokens (token, purpose, user_id, email, created_at, expires_at)
    SELECT token, 'email-verification', user_id, email, created_at, expires_at FROM auth_email_verifications`,
  `INSERT INTO auth_tokens (token, purpose, user_id, email, created_at, expires_at)
    SELECT token, 'password-reset', user_id, email, created_at, expires_at FROM auth_password_resets`,
  `DROP TABLE auth_email_verifications`,
  `DROP TABLE auth_password_resets`,
  `CREATE INDEX auth_tokens_purpose_user_id_idx ON auth_tokens (purpose, user_id)`,
  `CREATE INDEX auth_tokens_expires_idx ON auth_tokens (expires_at)`,
];

const deviceAuthorizations = [
  `CREATE TABLE auth_device_authorizations (
    device_code TEXT PRIMARY KEY,
    user_code TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,
    status TEXT NOT NULL,
    user_id TEXT,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    last_polled_at BIGINT NOT NULL,
    poll_interval INTEGER NOT NULL
  )`,
  `CREATE UNIQUE INDEX auth_device_authorizations_user_code_key ON auth_device_authorizations (user_code)`,
];

// A challenge with no ceremony was redeemable by neither ceremony under
// `./sql`, so it goes rather than taking a ceremony it was never issued for.
const challengesPg = [
  `ALTER TABLE auth_webauthn_challenges ADD COLUMN ceremony TEXT`,
  `UPDATE auth_webauthn_challenges SET ceremony = (SELECT c.ceremony FROM auth_webauthn_challenge_ceremonies c WHERE c.challenge = auth_webauthn_challenges.challenge)`,
  `DELETE FROM auth_webauthn_challenges WHERE ceremony IS NULL`,
  `ALTER TABLE auth_webauthn_challenges ALTER COLUMN ceremony SET NOT NULL`,
];

// SQLite adds no NOT NULL column without a default, so the table is rebuilt.
const challengesSqlite = [
  `CREATE TABLE auth_webauthn_challenges_next (
    challenge TEXT PRIMARY KEY,
    ceremony TEXT NOT NULL,
    user_id TEXT,
    expires_at BIGINT NOT NULL
  )`,
  `INSERT INTO auth_webauthn_challenges_next (challenge, ceremony, user_id, expires_at)
    SELECT w.challenge, c.ceremony, w.user_id, w.expires_at
    FROM auth_webauthn_challenges w JOIN auth_webauthn_challenge_ceremonies c ON c.challenge = w.challenge`,
  `DROP TABLE auth_webauthn_challenges`,
  `ALTER TABLE auth_webauthn_challenges_next RENAME TO auth_webauthn_challenges`,
  `CREATE INDEX auth_webauthn_challenges_expires_idx ON auth_webauthn_challenges (expires_at)`,
];

// `./sql` wrote bytes as base64, this package as unpadded base64url.
const base64url = (column: string) => `RTRIM(REPLACE(REPLACE(${column}, '+', '-'), '/', '_'), '=')`;

const sideTables = [
  `DROP TABLE auth_webauthn_challenge_ceremonies`,
  `UPDATE auth_webauthn_challenges SET challenge = ${base64url("challenge")}`,
  `UPDATE auth_webauthn_credentials SET public_key = ${base64url("public_key")}`,
  `ALTER TABLE auth_webauthn_credentials ADD COLUMN backup_eligible INTEGER`,
  `ALTER TABLE auth_webauthn_credentials ADD COLUMN backup_state INTEGER`,
  `ALTER TABLE auth_webauthn_credentials ADD COLUMN aaguid TEXT`,
  `ALTER TABLE auth_webauthn_credentials ADD COLUMN attestation_format TEXT`,
  `ALTER TABLE auth_webauthn_credentials ADD COLUMN attestation_trust TEXT`,
  `ALTER TABLE auth_webauthn_credentials ADD COLUMN prf_enabled INTEGER`,
  `UPDATE auth_webauthn_credentials SET
    backup_eligible = (SELECT f.backup_eligible FROM auth_webauthn_credential_flags f WHERE f.credential_id = auth_webauthn_credentials.id),
    backup_state = (SELECT f.backup_state FROM auth_webauthn_credential_flags f WHERE f.credential_id = auth_webauthn_credentials.id),
    aaguid = (SELECT f.aaguid FROM auth_webauthn_credential_flags f WHERE f.credential_id = auth_webauthn_credentials.id),
    attestation_format = (SELECT a.format FROM auth_webauthn_credential_attestations a WHERE a.credential_id = auth_webauthn_credentials.id),
    attestation_trust = (SELECT a.trust FROM auth_webauthn_credential_attestations a WHERE a.credential_id = auth_webauthn_credentials.id),
    prf_enabled = (SELECT p.prf_enabled FROM auth_webauthn_credential_prf p WHERE p.credential_id = auth_webauthn_credentials.id)`,
  `DROP TABLE auth_webauthn_credential_flags`,
  `DROP TABLE auth_webauthn_credential_prf`,
  `DROP TABLE auth_webauthn_credential_attestations`,
  `ALTER TABLE auth_oauth_states ADD COLUMN link_user_id TEXT`,
  `UPDATE auth_oauth_states SET link_user_id = (SELECT l.user_id FROM auth_oauth_state_links l WHERE l.state = auth_oauth_states.state)`,
  `DROP TABLE auth_oauth_state_links`,
  `ALTER TABLE auth_pending_multi_factor ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0`,
  `UPDATE auth_pending_multi_factor SET attempts = COALESCE((SELECT a.attempts FROM auth_pending_multi_factor_attempts a WHERE a.token = auth_pending_multi_factor.token), 0)`,
  `DROP TABLE auth_pending_multi_factor_attempts`,
  `ALTER TABLE auth_account_lockouts ADD COLUMN last_attempt_at BIGINT`,
  `UPDATE auth_account_lockouts SET last_attempt_at = (SELECT a.last_attempt_at FROM auth_account_lockout_attempts a WHERE a.key = auth_account_lockouts.key)`,
  `DROP TABLE auth_account_lockout_attempts`,
  `CREATE INDEX auth_account_lockouts_last_attempt_at_idx ON auth_account_lockouts (last_attempt_at)`,
];

/**
 * The Shared Signals tables, which the core's `./sql` never had. `IF NOT
 * EXISTS`, since `Preset.migrate` also runs them on a database an earlier
 * release's {@link statements} moved before these tables were declared.
 *
 * @internal
 */
export const sharedSignals: ReadonlyArray<string> = [
  `CREATE TABLE IF NOT EXISTS auth_ssf_streams (
    id TEXT PRIMARY KEY NOT NULL,
    receiver_id TEXT NOT NULL,
    audience TEXT NOT NULL,
    status TEXT NOT NULL,
    status_reason TEXT,
    events_requested TEXT,
    endpoint_url TEXT NOT NULL,
    authorization_header TEXT,
    description TEXT,
    verified_at BIGINT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS auth_ssf_streams_receiver_id_idx ON auth_ssf_streams (receiver_id)`,
  `CREATE TABLE IF NOT EXISTS auth_ssf_stream_subjects (
    stream_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    included INTEGER NOT NULL,
    PRIMARY KEY (stream_id, user_id)
  )`,
  `CREATE INDEX IF NOT EXISTS auth_ssf_stream_subjects_user_idx ON auth_ssf_stream_subjects (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_ssf_pending_sets (
    id TEXT PRIMARY KEY NOT NULL,
    stream_id TEXT NOT NULL,
    claims TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS auth_ssf_pending_sets_stream_id_idx ON auth_ssf_pending_sets (stream_id)`,
  `CREATE INDEX IF NOT EXISTS auth_ssf_pending_sets_next_attempt_at_idx ON auth_ssf_pending_sets (next_attempt_at)`,
  `CREATE INDEX IF NOT EXISTS auth_ssf_pending_sets_created_at_idx ON auth_ssf_pending_sets (created_at)`,
  `CREATE TABLE IF NOT EXISTS auth_ssf_received_sets (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    digest TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (issuer, jti)
  )`,
  `CREATE INDEX IF NOT EXISTS auth_ssf_received_sets_expires_idx ON auth_ssf_received_sets (expires_at)`,
];

// SQLite stores any integer in an INTEGER column and changes no default in
// place; the stores write both defaulted columns on every insert.
const pgOnly = [
  `ALTER TABLE auth_webauthn_credentials ALTER COLUMN counter TYPE BIGINT`,
  `ALTER TABLE auth_multi_factor ALTER COLUMN last_used_counter TYPE BIGINT`,
  `ALTER TABLE auth_api_keys ALTER COLUMN enabled SET DEFAULT 1`,
  `ALTER TABLE auth_organizations ALTER COLUMN metadata SET DEFAULT '{}'`,
];

/** The tables an `Auth.Domain` aggregate is stored in, which carry its version. */
const versionedTables = [
  "auth_users",
  "auth_api_keys",
  "auth_organizations",
  "auth_organization_members",
  "auth_organization_invitations",
  "auth_teams",
  "auth_team_members",
  "auth_organization_roles",
];

/**
 * The statements that add the version columns, the last of {@link statements}.
 * Run them alone on a database an effect-auth-orm before 0.20 moved with
 * migration files.
 *
 * @since 0.20.0
 */
export const versionStatements: ReadonlyArray<string> = versionedTables.map(
  (table) => `ALTER TABLE ${table} ADD COLUMN version BIGINT NOT NULL DEFAULT 0`,
);

/**
 * The statements that move a database at `Sql.migrate`'s latest layout onto
 * {@link Portable.tables}, for a migration file (D1, Alchemy). Run them once,
 * in one transaction, after `Sql.migrate` and before the stores switch over.
 *
 * @since 0.17.0
 */
export const statements = (dialect: Dialect): ReadonlyArray<string> =>
  dialect === "pg"
    ? [
        ...tokens,
        ...deviceAuthorizations,
        ...challengesPg,
        ...sideTables,
        ...sharedSignals,
        ...pgOnly,
        ...versionStatements,
      ]
    : [
        ...tokens,
        ...deviceAuthorizations,
        ...challengesSqlite,
        ...sideTables,
        ...sharedSignals,
        ...versionStatements,
      ];

const fail = (cause: unknown) =>
  new Auth.Errors.AuthError({ message: "effect-orm migration from ./sql failed", cause });

/**
 * Moves the database behind the ambient `SqlClient` from `Sql.migrate`'s tables
 * onto {@link Portable.tables}, in one transaction: it first brings the old
 * tables to `Sql.migrate`'s latest layout, then runs {@link statements}. A
 * database with none of `Sql.migrate`'s tables, or one already moved, is left
 * as it is, so this is safe on every start. Record the result with the
 * dialect's `Migrator.baseline` before applying later changes with `apply`.
 *
 * @since 0.17.0
 */
export const migrate: Effect.Effect<void, Auth.Errors.AuthError, SqlClient.SqlClient> = Effect.gen(
  function* () {
    const sql = yield* SqlClient.SqlClient;
    const dialect: Dialect = sql.onDialectOrElse({ pg: () => "pg", orElse: () => "sqlite" });
    const found = yield* dialect === "pg"
      ? sql<{
          readonly found: unknown;
        }>`SELECT to_regclass('auth_password_resets') IS NOT NULL AS found`
      : sql<{
          readonly found: unknown;
        }>`SELECT COUNT(*) > 0 AS found FROM sqlite_master WHERE type = 'table' AND name = 'auth_password_resets'`;
    if (found[0] === undefined || !found[0].found) return;
    yield* Sql.migrate;
    yield* Effect.forEach(statements(dialect), (statement) => sql.unsafe(statement), {
      concurrency: 1,
      discard: true,
    }).pipe(sql.withTransaction);
  },
).pipe(Effect.mapError((cause) => (cause instanceof Auth.Errors.AuthError ? cause : fail(cause))));
