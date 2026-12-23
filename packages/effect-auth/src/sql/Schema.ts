/**
 * The `auth_`-prefixed tables of the `SqlClient` stores, as idempotent DDL
 * ({@link schemaStatements}), so {@link migrate} is safe on every deploy.
 * Instants are epoch-millisecond `BIGINT`s, booleans and counters `INTEGER`,
 * structured values JSON `TEXT`, and token columns hold the service's SHA-256
 * digests.
 */

import * as Effect from "effect/Effect";
import { SqlClient } from "effect/sql";
import * as Auth from "../index.ts";

/**
 * The ordered list of DDL statements that create the auth schema. Each entry
 * is a single statement so it can be executed through a prepared statement.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const schemaStatements: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS auth_users (
    id TEXT PRIMARY KEY,
    name TEXT,
    image TEXT,
    password_hash TEXT,
    attributes TEXT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    last_activity_at BIGINT NOT NULL,
    attributes TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS auth_sessions_user_idx ON auth_sessions (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_user_roles (
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
  )`,
  `CREATE TABLE IF NOT EXISTS auth_role_permissions (
    role TEXT NOT NULL,
    resource TEXT NOT NULL,
    action TEXT NOT NULL,
    PRIMARY KEY (role, resource, action)
  )`,
  `CREATE TABLE IF NOT EXISTS auth_rate_limits (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    reset_at BIGINT NOT NULL,
    blocked_until BIGINT
  )`,
  `CREATE TABLE IF NOT EXISTS auth_email_verifications (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS auth_email_verifications_user_idx ON auth_email_verifications (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_webauthn_challenges (
    challenge TEXT PRIMARY KEY,
    expires_at BIGINT NOT NULL,
    user_id TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS auth_webauthn_credentials (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    algorithm INTEGER NOT NULL,
    counter INTEGER NOT NULL,
    created_at BIGINT NOT NULL,
    name TEXT,
    transports TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS auth_webauthn_credentials_user_idx ON auth_webauthn_credentials (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_oauth_states (
    state TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    code_verifier TEXT,
    nonce TEXT,
    return_to TEXT,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_oauth_accounts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    email TEXT,
    name TEXT,
    picture TEXT,
    access_token TEXT NOT NULL,
    refresh_token TEXT,
    expires_at BIGINT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_oauth_accounts_provider_idx ON auth_oauth_accounts (provider, provider_id)`,
  `CREATE INDEX IF NOT EXISTS auth_oauth_accounts_user_idx ON auth_oauth_accounts (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_password_resets (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    email TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS auth_password_resets_user_idx ON auth_password_resets (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_magic_links (
    token TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS auth_magic_links_email_idx ON auth_magic_links (email)`,
  `CREATE TABLE IF NOT EXISTS auth_email_otps (
    email TEXT NOT NULL,
    purpose TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (email, purpose)
  )`,
  `CREATE TABLE IF NOT EXISTS auth_multi_factor (
    user_id TEXT PRIMARY KEY,
    secret TEXT NOT NULL,
    backup_codes TEXT NOT NULL,
    verified INTEGER NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_counter INTEGER
  )`,
  `CREATE TABLE IF NOT EXISTS auth_pending_multi_factor (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_identifiers (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    verified_at BIGINT,
    created_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_identifiers_type_value_idx ON auth_identifiers (type, value)`,
  `CREATE INDEX IF NOT EXISTS auth_identifiers_user_idx ON auth_identifiers (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_account_lockouts (
    key TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    locked_until BIGINT
  )`,
  `CREATE TABLE IF NOT EXISTS auth_api_keys (
    id TEXT PRIMARY KEY,
    name TEXT,
    prefix TEXT,
    start TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    user_id TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    expires_at BIGINT,
    last_used_at BIGINT,
    permissions TEXT,
    metadata TEXT,
    remaining INTEGER,
    refill_amount INTEGER,
    refill_interval BIGINT,
    refill_max INTEGER,
    last_refill_at BIGINT,
    rate_limit_max_requests INTEGER,
    rate_limit_window_ms BIGINT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_api_keys_hash_idx ON auth_api_keys (key_hash)`,
  `CREATE INDEX IF NOT EXISTS auth_api_keys_user_idx ON auth_api_keys (user_id)`,
  // `purgeExpired` deletes by expiry.
  `CREATE INDEX IF NOT EXISTS auth_magic_links_expires_idx ON auth_magic_links (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_email_otps_expires_idx ON auth_email_otps (expires_at)`,
  // Wrong second-factor codes per pending challenge. A table of its
  // own rather than a column on `auth_pending_multi_factor`: SQLite has no
  // `ADD COLUMN IF NOT EXISTS`, and every statement here must be idempotent.
  `CREATE TABLE IF NOT EXISTS auth_pending_multi_factor_attempts (
    token TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL
  )`,
  // Wrong email-OTP codes per (email, purpose), kept across resends.
  // A table of its own so `emailOtp.upsert`'s DELETE + INSERT leave it; a
  // successful verification deletes the row, and `purgeExpired` deletes one
  // whose backoff has long decayed.
  `CREATE TABLE IF NOT EXISTS auth_email_otp_failures (
    email TEXT NOT NULL,
    purpose TEXT NOT NULL,
    failures INTEGER NOT NULL,
    last_failure_at BIGINT NOT NULL,
    PRIMARY KEY (email, purpose)
  )`,
  // The ceremony each WebAuthn challenge was issued for, a table of
  // its own for the same reason. A challenge with no row here reads as
  // missing, so one written before the table existed is redeemable by neither
  // ceremony.
  `CREATE TABLE IF NOT EXISTS auth_webauthn_challenge_ceremonies (
    challenge TEXT PRIMARY KEY,
    ceremony TEXT NOT NULL
  )`,
  // Each passkey's backup flags and AAGUID, a table of its own because the
  // DDL is append-only. A credential with no row here (one stored before the
  // table existed) reads with the three absent, and its next sign-in records
  // the flags.
  `CREATE TABLE IF NOT EXISTS auth_webauthn_credential_flags (
    credential_id TEXT PRIMARY KEY,
    backup_eligible INTEGER,
    backup_state INTEGER,
    aaguid TEXT
  )`,
  // The attestation each passkey was registered with: its statement format
  // and how far it was verified. A credential with no row here (one stored
  // before the table existed) reads with no attestation.
  `CREATE TABLE IF NOT EXISTS auth_webauthn_credential_attestations (
    credential_id TEXT PRIMARY KEY,
    format TEXT NOT NULL,
    trust TEXT NOT NULL
  )`,
  // Whether each passkey supports PRF, for the ones registered under
  // `WebAuthnConfig.prf`; a credential with no row here reads without it.
  `CREATE TABLE IF NOT EXISTS auth_webauthn_credential_prf (
    credential_id TEXT PRIMARY KEY,
    prf_enabled INTEGER NOT NULL
  )`,
  // The latest attempt per lockout key, so `purgeExpired` can drop a failure
  // counter nobody has touched for a while; a table of its own because the DDL
  // is append-only.
  `CREATE TABLE IF NOT EXISTS auth_account_lockout_attempts (
    key TEXT PRIMARY KEY,
    last_attempt_at BIGINT NOT NULL
  )`,
  // `purgeExpired` deletes by expiry from these too.
  `CREATE INDEX IF NOT EXISTS auth_sessions_expires_idx ON auth_sessions (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_oauth_states_expires_idx ON auth_oauth_states (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_webauthn_challenges_expires_idx ON auth_webauthn_challenges (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_pending_multi_factor_expires_idx ON auth_pending_multi_factor (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_email_verifications_expires_idx ON auth_email_verifications (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_password_resets_expires_idx ON auth_password_resets (expires_at)`,
  `CREATE INDEX IF NOT EXISTS auth_rate_limits_reset_idx ON auth_rate_limits (reset_at)`,
  `CREATE INDEX IF NOT EXISTS auth_account_lockouts_locked_idx ON auth_account_lockouts (locked_until)`,
  `CREATE INDEX IF NOT EXISTS auth_account_lockout_attempts_last_idx ON auth_account_lockout_attempts (last_attempt_at)`,
  `CREATE INDEX IF NOT EXISTS auth_email_otp_failures_last_idx ON auth_email_otp_failures (last_failure_at)`,
  // Organizations and everything the organization stores keep under one. The
  // unique indexes hold the rules the service checks before writing (one
  // slug, one membership per user, one definition per role name, one team
  // membership per user) under concurrency.
  `CREATE TABLE IF NOT EXISTS auth_organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    logo TEXT,
    metadata TEXT NOT NULL,
    default_role TEXT,
    jit_provisioning INTEGER,
    created_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_organizations_slug_idx ON auth_organizations (slug)`,
  `CREATE TABLE IF NOT EXISTS auth_organization_members (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT,
    previous_role TEXT,
    created_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_organization_members_org_user_idx ON auth_organization_members (organization_id, user_id)`,
  `CREATE INDEX IF NOT EXISTS auth_organization_members_user_idx ON auth_organization_members (user_id)`,
  `CREATE INDEX IF NOT EXISTS auth_organization_members_org_created_idx ON auth_organization_members (organization_id, created_at, id)`,
  `CREATE TABLE IF NOT EXISTS auth_organization_invitations (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    email TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL,
    inviter_id TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    sent_at BIGINT
  )`,
  `CREATE INDEX IF NOT EXISTS auth_organization_invitations_org_idx ON auth_organization_invitations (organization_id)`,
  `CREATE INDEX IF NOT EXISTS auth_organization_invitations_email_idx ON auth_organization_invitations (email)`,
  `CREATE TABLE IF NOT EXISTS auth_teams (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS auth_teams_org_idx ON auth_teams (organization_id)`,
  `CREATE TABLE IF NOT EXISTS auth_team_members (
    id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    created_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_team_members_team_user_idx ON auth_team_members (team_id, user_id)`,
  `CREATE INDEX IF NOT EXISTS auth_team_members_user_idx ON auth_team_members (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_organization_roles (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    role TEXT NOT NULL,
    permissions TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_organization_roles_org_role_idx ON auth_organization_roles (organization_id, role)`,
  // Domain claims: one per organization and domain, and at most one verified
  // claim per domain across organizations (a partial index, so a pending
  // claim squats nothing). Never a unique index on `domain` alone.
  `CREATE TABLE IF NOT EXISTS auth_organization_domains (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    verification_state TEXT NOT NULL,
    verification_strategy TEXT NOT NULL,
    verification_token TEXT,
    created_at BIGINT NOT NULL,
    verified_at BIGINT,
    attested_by TEXT
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_organization_domains_org_domain_idx ON auth_organization_domains (organization_id, domain)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS auth_organization_domains_verified_idx ON auth_organization_domains (domain) WHERE verification_state = 'verified'`,
  `CREATE INDEX IF NOT EXISTS auth_organization_domains_domain_idx ON auth_organization_domains (domain, created_at)`,
  // The user each OAuth link state was started for, a table of its own
  // because the DDL is append-only. A state with no row here is a sign-in
  // state; the row goes before the state on create and after it on consume,
  // so a live link state never reads as a sign-in one.
  `CREATE TABLE IF NOT EXISTS auth_oauth_state_links (
    state TEXT PRIMARY KEY,
    user_id TEXT NOT NULL
  )`,
  // `PendingMultiFactorStore.deleteByUserId`, which each new challenge runs.
  `CREATE INDEX IF NOT EXISTS auth_pending_multi_factor_user_idx ON auth_pending_multi_factor (user_id)`,
  `CREATE TABLE IF NOT EXISTS auth_audit_records (
    sequence BIGINT PRIMARY KEY,
    occurred_at BIGINT NOT NULL,
    event TEXT NOT NULL,
    level TEXT NOT NULL,
    fields TEXT NOT NULL,
    previous_digest TEXT NOT NULL,
    digest TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_audit_checkpoints (
    sequence BIGINT PRIMARY KEY,
    digest TEXT NOT NULL,
    signed_at BIGINT NOT NULL,
    key_id TEXT NOT NULL,
    signature TEXT NOT NULL
  )`,
  // Dual authorization: held requests and their approvals. Records, not
  // tokens: `purgeExpired` leaves them, like invitations.
  `CREATE TABLE IF NOT EXISTS auth_dual_authorizations (
    id TEXT PRIMARY KEY,
    action_type TEXT NOT NULL,
    action_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    context TEXT NOT NULL,
    requester_type TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    status TEXT NOT NULL,
    decided_by_type TEXT,
    decided_by_id TEXT,
    decided_at BIGINT,
    reason TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS auth_dual_authorizations_pending_idx ON auth_dual_authorizations (status, expires_at)`,
  `CREATE TABLE IF NOT EXISTS auth_dual_authorization_approvals (
    request_id TEXT NOT NULL,
    approver_type TEXT NOT NULL,
    approver_id TEXT NOT NULL,
    approved_at BIGINT NOT NULL,
    authentication_methods TEXT NOT NULL,
    authenticated_at BIGINT,
    PRIMARY KEY (request_id, approver_type, approver_id)
  )`,
  // Each user's last sign-in, which the idle-account sweep reads.
  `CREATE TABLE IF NOT EXISTS auth_account_activity (
    user_id TEXT PRIMARY KEY,
    last_sign_in_at BIGINT NOT NULL
  )`,
];

const CREATE_TABLE = /create\s+table\s+if\s+not\s+exists\s+(\w+)/i;

/**
 * Every table the auth schema creates, parsed from {@link schemaStatements} so
 * it cannot drift from the DDL that is actually applied. A tool that owns the
 * schema's lifecycle (the Alchemy `AuthSchema` resources) reads it to list or
 * drop the tables.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const authTableNames: readonly string[] = schemaStatements.flatMap((statement) => {
  const name = CREATE_TABLE.exec(statement)?.[1];
  return name === undefined ? [] : [name];
});

/**
 * Create every auth table and index through the ambient `SqlClient`.
 *
 * Run this once during provisioning, or on each cold start — every statement
 * uses `IF NOT EXISTS`, so repeated runs are no-ops.
 * @deprecated Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`); see the `./sql` module doc.
 */
export const migrate: Effect.Effect<void, Auth.Errors.AuthError, SqlClient.SqlClient> =
  SqlClient.SqlClient.use((sql) =>
    Effect.forEach(
      schemaStatements,
      (statement) =>
        sql
          .unsafe(statement)
          .pipe(
            Effect.mapError(
              (cause) => new Auth.Errors.AuthError({ message: "sql migrate failed", cause }),
            ),
          ),
      { concurrency: 1, discard: true },
    ),
  );
