/**
 * The `effect_auth_*` tables beyond the sign-in, API-key, rate-limit, token
 * and device-authorization ones: passkeys, OAuth, magic links, one-time
 * codes, second factors, lockouts, RBAC, organizations, dual authorization,
 * the audit chain, account activity and Shared Signals. Declared once over a dialect's column
 * kit, which `Pg` and `Sqlite` hand over.
 *
 * @internal
 */

import * as Schema from "effect/Schema";
import type * as OrmColumn from "@thomasfosterau/effect-orm/Column";
import * as OrmTable from "@thomasfosterau/effect-orm/Table";
import * as Constraint from "@thomasfosterau/effect-orm/Constraint";
import * as Index from "@thomasfosterau/effect-orm/TableIndex";
import { eq } from "@thomasfosterau/effect-orm";
import * as Entity from "@thomasfosterau/effect-auth/Entity";
import { SubjectIdentifier } from "@thomasfosterau/effect-auth/SharedSignals";
import { JsonObject } from "@thomasfosterau/effect-auth/Types";

type Builder = OrmColumn.AnyColumnBuilder;

/** The column types the core tables use, as one dialect spells them. */
export interface ColumnKit {
  readonly text: () => Builder;
  readonly integer: () => Builder;
  /** A duration or counter in milliseconds, past the 32-bit range, read as a `number`. */
  readonly millis: () => Builder;
  /** An instant, read as a `DateTime.Utc`. */
  readonly timestamp: () => Builder;
  readonly boolean: () => Builder;
  /** A JSON value under `schema`. */
  readonly json: (schema: OrmColumn.AnyCodec) => Builder;
  /**
   * The version column of each organization table an `Auth.Domain` aggregate is
   * stored in; without it the tables have none.
   */
  readonly version?: () => Builder;
}

/** The SQL names of the core tables. */
export interface CoreTableNames {
  readonly userRoles: string;
  readonly rolePermissions: string;
  readonly webauthnChallenges: string;
  readonly webauthnCredentials: string;
  readonly oauthStates: string;
  readonly oauthAccounts: string;
  readonly magicLinks: string;
  readonly emailOtps: string;
  readonly emailOtpFailures: string;
  readonly multiFactor: string;
  readonly pendingMultiFactor: string;
  readonly accountLockouts: string;
  readonly organizations: string;
  readonly organizationMembers: string;
  readonly organizationInvitations: string;
  readonly teams: string;
  readonly teamMembers: string;
  readonly organizationRoles: string;
  readonly organizationDomains: string;
  readonly auditRecords: string;
  readonly auditCheckpoints: string;
  readonly dualAuthorizations: string;
  readonly dualAuthorizationApprovals: string;
  readonly accountActivity: string;
  readonly ssfStreams: string;
  readonly ssfStreamSubjects: string;
  readonly ssfPendingSets: string;
  readonly ssfReceivedSets: string;
}

/** The `effect_auth_*` names. */
export const defaultCoreTableNames: CoreTableNames = {
  userRoles: "effect_auth_user_roles",
  rolePermissions: "effect_auth_role_permissions",
  webauthnChallenges: "effect_auth_webauthn_challenges",
  webauthnCredentials: "effect_auth_webauthn_credentials",
  oauthStates: "effect_auth_oauth_states",
  oauthAccounts: "effect_auth_oauth_accounts",
  magicLinks: "effect_auth_magic_links",
  emailOtps: "effect_auth_email_otps",
  emailOtpFailures: "effect_auth_email_otp_failures",
  multiFactor: "effect_auth_multi_factor",
  pendingMultiFactor: "effect_auth_pending_multi_factor",
  accountLockouts: "effect_auth_account_lockouts",
  organizations: "effect_auth_organizations",
  organizationMembers: "effect_auth_organization_members",
  organizationInvitations: "effect_auth_organization_invitations",
  teams: "effect_auth_teams",
  teamMembers: "effect_auth_team_members",
  organizationRoles: "effect_auth_organization_roles",
  organizationDomains: "effect_auth_organization_domains",
  auditRecords: "effect_auth_audit_records",
  auditCheckpoints: "effect_auth_audit_checkpoints",
  dualAuthorizations: "effect_auth_dual_authorizations",
  dualAuthorizationApprovals: "effect_auth_dual_authorization_approvals",
  accountActivity: "effect_auth_account_activity",
  ssfStreams: "effect_auth_ssf_streams",
  ssfStreamSubjects: "effect_auth_ssf_stream_subjects",
  ssfPendingSets: "effect_auth_ssf_pending_sets",
  ssfReceivedSets: "effect_auth_ssf_received_sets",
};

const StringList = Schema.Array(Schema.String);
const JsonRecord = Schema.Record(Schema.String, Schema.Unknown);
const RequestContext = Schema.Record(Schema.String, Entity.AttributeValue);

const named = (builder: Builder, name: string) => builder.named(name);

/** An index's SQL name, from its table's name and what it indexes. */
export type IndexNamer = (table: string, suffix: string) => string;

const defaultIndexName: IndexNamer = (table, suffix) => `${table}_${suffix}`;

/** Declare the core tables and their indexes in one dialect. */
export const defineCoreTables = (
  kit: ColumnKit,
  names: CoreTableNames,
  indexName: IndexNamer = defaultIndexName,
) => {
  const { text, integer, millis, timestamp, boolean, json } = kit;
  const index = (
    table: OrmTable.AnyTable,
    suffix: string,
    columns: ReadonlyArray<OrmTable.AnyColumn>,
    options?: Parameters<typeof Index.make>[3],
  ) => Index.make(indexName(OrmTable.getName(table), suffix), table, columns, options);

  const userRoles = OrmTable.make(
    names.userRoles,
    { userId: named(text(), "user_id"), role: text() },
    (table) => [Constraint.primaryKey({ columns: [table.userId, table.role] })],
  );

  const rolePermissions = OrmTable.make(
    names.rolePermissions,
    { role: text(), resource: text(), action: text() },
    (table) => [Constraint.primaryKey({ columns: [table.role, table.resource, table.action] })],
  );

  // WebAuthn bytes are base64url text in both dialects: D1 hands a BLOB back
  // as a plain array, and a challenge is looked up by its text anyway.
  const webauthnChallenges = OrmTable.make(names.webauthnChallenges, {
    challenge: text().primaryKey(),
    ceremony: text(),
    userId: named(text(), "user_id").nullable(),
    expiresAt: named(timestamp(), "expires_at"),
  });

  const webauthnCredentials = OrmTable.make(names.webauthnCredentials, {
    id: text().primaryKey(),
    userId: named(text(), "user_id"),
    publicKey: named(text(), "public_key"),
    algorithm: integer(),
    counter: millis(),
    createdAt: named(timestamp(), "created_at"),
    name: text().nullable(),
    transports: json(StringList).nullable(),
    backupEligible: named(boolean(), "backup_eligible").nullable(),
    backupState: named(boolean(), "backup_state").nullable(),
    aaguid: text().nullable(),
    attestationFormat: named(text(), "attestation_format").nullable(),
    attestationTrust: named(text(), "attestation_trust").nullable(),
    prfEnabled: named(boolean(), "prf_enabled").nullable(),
  });

  const oauthStates = OrmTable.make(names.oauthStates, {
    state: text().primaryKey(),
    provider: text(),
    codeVerifier: named(text(), "code_verifier").nullable(),
    nonce: text().nullable(),
    returnTo: named(text(), "return_to").nullable(),
    linkUserId: named(text(), "link_user_id").nullable(),
    createdAt: named(timestamp(), "created_at"),
    expiresAt: named(timestamp(), "expires_at"),
  });

  const oauthAccounts = OrmTable.make(names.oauthAccounts, {
    id: text().primaryKey(),
    userId: named(text(), "user_id"),
    provider: text(),
    providerId: named(text(), "provider_id"),
    email: text().nullable(),
    name: text().nullable(),
    picture: text().nullable(),
    accessToken: named(text(), "access_token"),
    refreshToken: named(text(), "refresh_token").nullable(),
    expiresAt: named(timestamp(), "expires_at").nullable(),
    createdAt: named(timestamp(), "created_at"),
    updatedAt: named(timestamp(), "updated_at"),
  });

  const magicLinks = OrmTable.make(names.magicLinks, {
    token: text().primaryKey(),
    email: text(),
    createdAt: named(timestamp(), "created_at"),
    expiresAt: named(timestamp(), "expires_at"),
  });

  const emailOtps = OrmTable.make(
    names.emailOtps,
    {
      email: text(),
      purpose: text(),
      otpHash: named(text(), "otp_hash"),
      attempts: integer(),
      createdAt: named(timestamp(), "created_at"),
      expiresAt: named(timestamp(), "expires_at"),
    },
    (table) => [Constraint.primaryKey({ columns: [table.email, table.purpose] })],
  );

  const emailOtpFailures = OrmTable.make(
    names.emailOtpFailures,
    {
      email: text(),
      purpose: text(),
      failures: integer(),
      lastFailureAt: named(timestamp(), "last_failure_at"),
    },
    (table) => [Constraint.primaryKey({ columns: [table.email, table.purpose] })],
  );

  const multiFactor = OrmTable.make(names.multiFactor, {
    userId: named(text(), "user_id").primaryKey(),
    secret: text(),
    backupCodes: named(json(StringList), "backup_codes"),
    verified: boolean(),
    createdAt: named(timestamp(), "created_at"),
    lastUsedCounter: named(millis(), "last_used_counter").nullable(),
  });

  const pendingMultiFactor = OrmTable.make(names.pendingMultiFactor, {
    token: text().primaryKey(),
    userId: named(text(), "user_id"),
    attempts: integer().default(0),
    createdAt: named(timestamp(), "created_at"),
    expiresAt: named(timestamp(), "expires_at"),
  });

  const accountLockouts = OrmTable.make(names.accountLockouts, {
    key: text().primaryKey(),
    failures: integer(),
    // Epoch milliseconds, as `AccountLockoutStore` speaks them.
    lockedUntil: named(millis(), "locked_until").nullable(),
    lastAttemptAt: named(millis(), "last_attempt_at").nullable(),
  });

  // Left out of the tables' types: the dialects differ in having it, and only
  // `Aggregates` reads it, by name.
  const versioned = (): object => (kit.version === undefined ? {} : { version: kit.version() });

  const organizations = OrmTable.make(names.organizations, {
    id: text().primaryKey(),
    name: text(),
    slug: text(),
    logo: text().nullable(),
    metadata: json(JsonRecord).default({}),
    defaultRole: named(text(), "default_role").nullable(),
    jitProvisioning: named(boolean(), "jit_provisioning").nullable(),
    createdAt: named(timestamp(), "created_at"),
    ...versioned(),
  });

  const organizationMembers = OrmTable.make(names.organizationMembers, {
    id: text().primaryKey(),
    organizationId: named(text(), "organization_id"),
    userId: named(text(), "user_id"),
    role: text(),
    status: text().nullable(),
    previousRole: named(text(), "previous_role").nullable(),
    createdAt: named(timestamp(), "created_at"),
    ...versioned(),
  });

  const organizationInvitations = OrmTable.make(names.organizationInvitations, {
    id: text().primaryKey(),
    organizationId: named(text(), "organization_id"),
    email: text(),
    tokenHash: named(text(), "token_hash"),
    role: text(),
    status: text(),
    inviterId: named(text(), "inviter_id"),
    expiresAt: named(timestamp(), "expires_at"),
    createdAt: named(timestamp(), "created_at"),
    sentAt: named(timestamp(), "sent_at").nullable(),
    ...versioned(),
  });

  const teams = OrmTable.make(names.teams, {
    id: text().primaryKey(),
    organizationId: named(text(), "organization_id"),
    name: text(),
    createdAt: named(timestamp(), "created_at"),
    updatedAt: named(timestamp(), "updated_at"),
    ...versioned(),
  });

  const teamMembers = OrmTable.make(names.teamMembers, {
    id: text().primaryKey(),
    teamId: named(text(), "team_id"),
    userId: named(text(), "user_id"),
    createdAt: named(timestamp(), "created_at"),
    ...versioned(),
  });

  const organizationRoles = OrmTable.make(names.organizationRoles, {
    id: text().primaryKey(),
    organizationId: named(text(), "organization_id"),
    role: text(),
    permissions: json(StringList),
    createdAt: named(timestamp(), "created_at"),
    updatedAt: named(timestamp(), "updated_at"),
    ...versioned(),
  });

  const organizationDomains = OrmTable.make(names.organizationDomains, {
    id: text().primaryKey(),
    organizationId: named(text(), "organization_id"),
    domain: text(),
    verificationState: named(text(), "verification_state"),
    verificationStrategy: named(text(), "verification_strategy"),
    verificationToken: named(text(), "verification_token").nullable(),
    createdAt: named(timestamp(), "created_at"),
    verifiedAt: named(timestamp(), "verified_at").nullable(),
    attestedBy: named(text(), "attested_by").nullable(),
  });

  const auditRecords = OrmTable.make(names.auditRecords, {
    sequence: millis().primaryKey(),
    occurredAt: named(timestamp(), "occurred_at"),
    event: text(),
    level: text(),
    fields: json(JsonRecord),
    previousDigest: named(text(), "previous_digest"),
    digest: text(),
  });

  const auditCheckpoints = OrmTable.make(names.auditCheckpoints, {
    sequence: millis().primaryKey(),
    digest: text(),
    signedAt: named(timestamp(), "signed_at"),
    keyId: named(text(), "key_id"),
    signature: text(),
  });

  const dualAuthorizations = OrmTable.make(names.dualAuthorizations, {
    id: text().primaryKey(),
    actionType: named(text(), "action_type"),
    actionId: named(text(), "action_id"),
    resourceType: named(text(), "resource_type"),
    resourceId: named(text(), "resource_id"),
    context: json(RequestContext),
    requesterType: named(text(), "requester_type"),
    requesterId: named(text(), "requester_id"),
    createdAt: named(timestamp(), "created_at"),
    expiresAt: named(timestamp(), "expires_at"),
    status: text(),
    decidedByType: named(text(), "decided_by_type").nullable(),
    decidedById: named(text(), "decided_by_id").nullable(),
    decidedAt: named(timestamp(), "decided_at").nullable(),
    reason: text().nullable(),
  });

  const dualAuthorizationApprovals = OrmTable.make(
    names.dualAuthorizationApprovals,
    {
      requestId: named(text(), "request_id"),
      approverType: named(text(), "approver_type"),
      approverId: named(text(), "approver_id"),
      approvedAt: named(timestamp(), "approved_at"),
      authenticationMethods: named(json(StringList), "authentication_methods"),
      authenticatedAt: named(timestamp(), "authenticated_at").nullable(),
    },
    (table) => [
      Constraint.primaryKey({ columns: [table.requestId, table.approverType, table.approverId] }),
    ],
  );

  const accountActivity = OrmTable.make(names.accountActivity, {
    userId: named(text(), "user_id").primaryKey(),
    lastSignInAt: named(timestamp(), "last_sign_in_at"),
  });

  const ssfStreams = OrmTable.make(names.ssfStreams, {
    id: text().primaryKey(),
    receiverId: named(text(), "receiver_id"),
    audience: text(),
    status: text(),
    statusReason: named(text(), "status_reason").nullable(),
    eventsRequested: named(json(StringList), "events_requested").nullable(),
    endpointUrl: named(text(), "endpoint_url"),
    authorizationHeader: named(text(), "authorization_header").nullable(),
    description: text().nullable(),
    verifiedAt: named(timestamp(), "verified_at").nullable(),
    createdAt: named(timestamp(), "created_at"),
    updatedAt: named(timestamp(), "updated_at"),
  });

  const ssfStreamSubjects = OrmTable.make(
    names.ssfStreamSubjects,
    {
      streamId: named(text(), "stream_id"),
      userId: named(text(), "user_id"),
      subject: json(SubjectIdentifier),
      included: boolean(),
    },
    (table) => [Constraint.primaryKey({ columns: [table.streamId, table.userId] })],
  );

  const ssfPendingSets = OrmTable.make(names.ssfPendingSets, {
    id: text().primaryKey(),
    streamId: named(text(), "stream_id"),
    claims: json(JsonObject),
    attempts: integer(),
    nextAttemptAt: named(timestamp(), "next_attempt_at"),
    createdAt: named(timestamp(), "created_at"),
  });

  const ssfReceivedSets = OrmTable.make(
    names.ssfReceivedSets,
    { issuer: text(), jti: text(), digest: text(), expiresAt: named(timestamp(), "expires_at") },
    (table) => [Constraint.primaryKey({ columns: [table.issuer, table.jti] })],
  );

  const tables = {
    userRoles,
    rolePermissions,
    webauthnChallenges,
    webauthnCredentials,
    oauthStates,
    oauthAccounts,
    magicLinks,
    emailOtps,
    emailOtpFailures,
    multiFactor,
    pendingMultiFactor,
    accountLockouts,
    organizations,
    organizationMembers,
    organizationInvitations,
    teams,
    teamMembers,
    organizationRoles,
    organizationDomains,
    auditRecords,
    auditCheckpoints,
    dualAuthorizations,
    dualAuthorizationApprovals,
    accountActivity,
    ssfStreams,
    ssfStreamSubjects,
    ssfPendingSets,
    ssfReceivedSets,
  };

  /**
   * The indexes: the unique ones are the claims the services rely on under
   * concurrency; the rest serve per-user deletes and `purgeExpired`, which
   * reads every expiring table by its expiry.
   */
  const indexes = [
    index(webauthnChallenges, "expires_at_idx", [webauthnChallenges.expiresAt]),
    index(webauthnCredentials, "user_id_idx", [webauthnCredentials.userId]),
    index(oauthStates, "expires_at_idx", [oauthStates.expiresAt]),
    index(oauthAccounts, "provider_key", [oauthAccounts.provider, oauthAccounts.providerId], {
      unique: true,
    }),
    index(oauthAccounts, "user_id_idx", [oauthAccounts.userId]),
    index(magicLinks, "email_idx", [magicLinks.email]),
    index(magicLinks, "expires_at_idx", [magicLinks.expiresAt]),
    index(emailOtps, "expires_at_idx", [emailOtps.expiresAt]),
    index(emailOtpFailures, "last_failure_at_idx", [emailOtpFailures.lastFailureAt]),
    index(pendingMultiFactor, "expires_at_idx", [pendingMultiFactor.expiresAt]),
    index(pendingMultiFactor, "user_id_idx", [pendingMultiFactor.userId]),
    index(accountLockouts, "locked_until_idx", [accountLockouts.lockedUntil]),
    index(accountLockouts, "last_attempt_at_idx", [accountLockouts.lastAttemptAt]),
    index(organizations, "slug_key", [organizations.slug], { unique: true }),
    index(
      organizationMembers,
      "organization_id_user_id_key",
      [organizationMembers.organizationId, organizationMembers.userId],
      { unique: true },
    ),
    index(organizationMembers, "user_id_idx", [organizationMembers.userId]),
    index(organizationMembers, "organization_id_created_at_idx", [
      organizationMembers.organizationId,
      organizationMembers.createdAt,
      organizationMembers.id,
    ]),
    index(organizationInvitations, "organization_id_idx", [organizationInvitations.organizationId]),
    index(organizationInvitations, "email_idx", [organizationInvitations.email]),
    index(teams, "organization_id_idx", [teams.organizationId]),
    index(teamMembers, "team_id_user_id_key", [teamMembers.teamId, teamMembers.userId], {
      unique: true,
    }),
    index(teamMembers, "user_id_idx", [teamMembers.userId]),
    index(
      organizationRoles,
      "organization_id_role_key",
      [organizationRoles.organizationId, organizationRoles.role],
      { unique: true },
    ),
    index(
      organizationDomains,
      "organization_id_domain_key",
      [organizationDomains.organizationId, organizationDomains.domain],
      { unique: true },
    ),
    // At most one verified claim per domain; a pending claim squats nothing.
    // Never a unique index on `domain` alone.
    index(organizationDomains, "verified_domain_key", [organizationDomains.domain], {
      unique: true,
      where: eq(organizationDomains.verificationState, "verified"),
    }),
    index(organizationDomains, "domain_created_at_idx", [
      organizationDomains.domain,
      organizationDomains.createdAt,
    ]),
    index(dualAuthorizations, "status_expires_at_idx", [
      dualAuthorizations.status,
      dualAuthorizations.expiresAt,
    ]),
    index(ssfStreams, "receiver_id_idx", [ssfStreams.receiverId]),
    index(ssfStreamSubjects, "user_id_idx", [ssfStreamSubjects.userId]),
    index(ssfPendingSets, "stream_id_idx", [ssfPendingSets.streamId]),
    index(ssfPendingSets, "next_attempt_at_idx", [ssfPendingSets.nextAttemptAt]),
    index(ssfPendingSets, "created_at_idx", [ssfPendingSets.createdAt]),
    index(ssfReceivedSets, "expires_at_idx", [ssfReceivedSets.expiresAt]),
  ];

  return { tables, indexes };
};

export type CoreTables = ReturnType<typeof defineCoreTables>["tables"];
