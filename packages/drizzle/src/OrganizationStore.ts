/**
 * Drizzle organization stores and `OrganizationDomainStore` over a dialect's
 * {@link Tables}: organizations, memberships, invitations, teams, team
 * memberships, custom roles and domain claims. The unique indexes in the
 * tables hold what the service checks before writing, under concurrency.
 * Neither store opens a transaction: a cascade deletes the rows beneath before
 * the parent, so an interrupted one leaves a parent a retry finishes.
 */

import { and, asc, eq, inArray, isNull } from "drizzle-orm";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import type { SQL, Table } from "drizzle-orm";
import { getTableColumns } from "drizzle-orm";
import * as Auth from "@thomasfosterau/effect-auth";
import {
  type NullableColumn,
  resolveTable,
  type StoreColumn,
  type TableSchema,
  writeValues,
} from "./Columns.ts";
import { type DrizzleSelected, DrizzleDatabase } from "./Database.ts";
import { affectedRows, presentKeys, type Query, queryRunner } from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";
import type { Tables } from "./Schema.ts";

// ---------------------------------------------------------------------------
// Columns
// ---------------------------------------------------------------------------

type OrganizationColumns = {
  readonly id: StoreColumn<string>;
  readonly name: StoreColumn<string>;
  readonly slug: StoreColumn<string>;
  readonly logo: NullableColumn<string>;
  readonly metadata: StoreColumn<Auth.Types.JsonObject>;
  readonly defaultRole: NullableColumn<string>;
  readonly jitProvisioning: NullableColumn<boolean>;
  readonly createdAt: StoreColumn<Date>;
};

type MemberColumns = {
  readonly id: StoreColumn<string>;
  readonly organizationId: StoreColumn<string>;
  readonly userId: StoreColumn<string>;
  readonly role: StoreColumn<string>;
  readonly status: NullableColumn<Auth.Organization.MemberStatus>;
  readonly previousRole: NullableColumn<string>;
  readonly createdAt: StoreColumn<Date>;
};

type InvitationColumns = {
  readonly id: StoreColumn<string>;
  readonly organizationId: StoreColumn<string>;
  readonly email: StoreColumn<string>;
  readonly tokenHash: StoreColumn<string>;
  readonly role: StoreColumn<string>;
  readonly status: StoreColumn<Auth.Organization.InvitationStatus>;
  readonly inviterId: StoreColumn<string>;
  readonly expiresAt: StoreColumn<Date>;
  readonly createdAt: StoreColumn<Date>;
  readonly sentAt: NullableColumn<Date>;
};

type TeamColumns = {
  readonly id: StoreColumn<string>;
  readonly organizationId: StoreColumn<string>;
  readonly name: StoreColumn<string>;
  readonly createdAt: StoreColumn<Date>;
  readonly updatedAt: StoreColumn<Date>;
};

type TeamMemberColumns = {
  readonly id: StoreColumn<string>;
  readonly teamId: StoreColumn<string>;
  readonly userId: StoreColumn<string>;
  readonly createdAt: StoreColumn<Date>;
};

type OrgRoleColumns = {
  readonly id: StoreColumn<string>;
  readonly organizationId: StoreColumn<string>;
  readonly role: StoreColumn<string>;
  readonly permissions: StoreColumn<ReadonlyArray<string>>;
  readonly createdAt: StoreColumn<Date>;
  readonly updatedAt: StoreColumn<Date>;
};

type DomainColumns = {
  readonly id: StoreColumn<string>;
  readonly organizationId: StoreColumn<string>;
  readonly domain: StoreColumn<string>;
  readonly verificationState: StoreColumn<Auth.Organization.DomainVerificationState>;
  readonly verificationStrategy: StoreColumn<Auth.Organization.DomainVerificationStrategy>;
  readonly verificationToken: NullableColumn<string>;
  readonly createdAt: StoreColumn<Date>;
  readonly verifiedAt: NullableColumn<Date>;
  readonly attestedBy: NullableColumn<string>;
};

/** A dialect's table under its own column names, the identity mapping. */
const identity = <TColumns>(table: Table): TableSchema<TColumns> =>
  resolveTable<TColumns>({
    table,
    columns: Record.map(getTableColumns(table), (_column, key) => key),
  });

const instant: (value: DateTime.Utc) => Date = DateTime.toDateUtc;

const fromColumn = (date: Date | null): DateTime.Utc | undefined =>
  date === null ? undefined : DateTime.fromDateUnsafe(date);

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

const toOrganization = (
  row: DrizzleSelected<OrganizationColumns>,
): Auth.Organization.Organization => ({
  id: row.id,
  name: row.name,
  slug: row.slug,
  metadata: row.metadata,
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  ...presentKeys({
    logo: row.logo,
    defaultRole: row.defaultRole,
    jitProvisioning: row.jitProvisioning,
  }),
});

const toMember = (row: DrizzleSelected<MemberColumns>): Auth.Organization.Member => ({
  id: row.id,
  organizationId: row.organizationId,
  userId: row.userId,
  role: row.role,
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  ...presentKeys({ status: row.status, previousRole: row.previousRole }),
});

const toInvitation = (row: DrizzleSelected<InvitationColumns>): Auth.Organization.Invitation => ({
  id: row.id,
  organizationId: row.organizationId,
  email: row.email,
  tokenHash: row.tokenHash,
  role: row.role,
  status: row.status,
  inviterId: row.inviterId,
  expiresAt: DateTime.fromDateUnsafe(row.expiresAt),
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  ...presentKeys({ sentAt: fromColumn(row.sentAt) }),
});

const toTeam = (row: DrizzleSelected<TeamColumns>): Auth.Organization.Team => ({
  id: row.id,
  organizationId: row.organizationId,
  name: row.name,
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  updatedAt: DateTime.fromDateUnsafe(row.updatedAt),
});

const toTeamMember = (row: DrizzleSelected<TeamMemberColumns>): Auth.Organization.TeamMember => ({
  id: row.id,
  teamId: row.teamId,
  userId: row.userId,
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
});

const toOrgRole = (row: DrizzleSelected<OrgRoleColumns>): Auth.Organization.OrgRole => ({
  id: row.id,
  organizationId: row.organizationId,
  role: row.role,
  permissions: row.permissions,
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  updatedAt: DateTime.fromDateUnsafe(row.updatedAt),
});

const toDomain = (row: DrizzleSelected<DomainColumns>): Auth.Organization.OrganizationDomain => ({
  id: row.id,
  organizationId: row.organizationId,
  domain: row.domain,
  verificationState: row.verificationState,
  verificationStrategy: row.verificationStrategy,
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  ...presentKeys({
    verificationToken: row.verificationToken,
    verifiedAt: fromColumn(row.verifiedAt),
    attestedBy: row.attestedBy,
  }),
});

// ---------------------------------------------------------------------------
// Queries every table shares
// ---------------------------------------------------------------------------

/** Reads and deletes over one table, oldest first where they list. */
const tableQueries = <
  TColumns extends Readonly<Record<string, StoreColumn<unknown> | NullableColumn<unknown>>> & {
    readonly id: StoreColumn<string>;
    readonly createdAt: StoreColumn<Date>;
  },
>(
  query: Query,
  schema: TableSchema<TColumns>,
) => {
  const { table, columns } = schema;
  return {
    one: (label: string, where: SQL | undefined) =>
      query(label, (db) => db.select(columns).from(table).where(where).limit(1).execute()).pipe(
        Effect.map(Array.head),
      ),
    list: (label: string, where: SQL | undefined) =>
      query(label, (db) =>
        db
          .select(columns)
          .from(table)
          .where(where)
          .orderBy(asc(columns.createdAt), asc(columns.id))
          .execute(),
      ),
    remove: (label: string, where: SQL | undefined) =>
      query(label, (db) => db.delete(table).where(where).execute()).pipe(Effect.asVoid),
  };
};

/** The tables {@link makeOrganizationStore} and {@link makeOrganizationDomainStore} address. */
const schemas = (tables: Tables) => ({
  organizations: identity<OrganizationColumns>(tables.organizations),
  members: identity<MemberColumns>(tables.organizationMembers),
  invitations: identity<InvitationColumns>(tables.organizationInvitations),
  teams: identity<TeamColumns>(tables.teams),
  teamMembers: identity<TeamMemberColumns>(tables.teamMembers),
  orgRoles: identity<OrgRoleColumns>(tables.organizationRoles),
  domains: identity<DomainColumns>(tables.organizationDomains),
});

// ---------------------------------------------------------------------------
// OrganizationStore
// ---------------------------------------------------------------------------

/**
 * Build one implementation of the five `Auth.Organization.OrganizationStores`
 * over the ambient {@link DrizzleDatabase}.
 *
 * `upsertOrgRole` updates the `(organization_id, role)` row, inserts when it
 * matched none, and updates again when a concurrent insert won the unique
 * index, so a replacement keeps the stored id and creation time. It omits the
 * optional `listMembersByOrganizationPage`, so SCIM pages in memory.
 */
export const makeOrganizationStore = (
  tables: Tables = defaultTables,
): Effect.Effect<Auth.Organization.OrganizationStoresImplementation, never, DrizzleDatabase> =>
  Effect.gen(function* () {
    const query = queryRunner(yield* DrizzleDatabase);
    const schemasResult = schemas(tables);
    const organizations = tableQueries(query, schemasResult.organizations);
    const members = tableQueries(query, schemasResult.members);
    const invitations = tableQueries(query, schemasResult.invitations);
    const teams = tableQueries(query, schemasResult.teams);
    const teamMembers = tableQueries(query, schemasResult.teamMembers);
    const orgRoles = tableQueries(query, schemasResult.orgRoles);
    const domains = tableQueries(query, schemasResult.domains);
    const org = schemasResult.organizations.columns;
    const member = schemasResult.members.columns;
    const invitation = schemasResult.invitations.columns;
    const team = schemasResult.teams.columns;
    const teamMember = schemasResult.teamMembers.columns;
    const orgRole = schemasResult.orgRoles.columns;

    const organizationValues = (organization: Auth.Organization.Organization) =>
      writeValues(schemasResult.organizations, {
        name: organization.name,
        slug: organization.slug,
        logo: organization.logo ?? null,
        metadata: organization.metadata,
        defaultRole: organization.defaultRole ?? null,
        jitProvisioning: organization.jitProvisioning ?? null,
      });

    const memberValues = (value: Auth.Organization.Member) =>
      writeValues(schemasResult.members, {
        organizationId: value.organizationId,
        userId: value.userId,
        role: value.role,
        status: value.status ?? null,
        previousRole: value.previousRole ?? null,
      });

    const invitationValues = (value: Auth.Organization.Invitation) =>
      writeValues(schemasResult.invitations, {
        organizationId: value.organizationId,
        email: value.email,
        tokenHash: value.tokenHash,
        role: value.role,
        status: value.status,
        inviterId: value.inviterId,
        expiresAt: instant(value.expiresAt),
        sentAt: value.sentAt === undefined ? null : instant(value.sentAt),
      });

    const teamValues = (value: Auth.Organization.Team) =>
      writeValues(schemasResult.teams, {
        organizationId: value.organizationId,
        name: value.name,
        createdAt: instant(value.createdAt),
        updatedAt: instant(value.updatedAt),
      });

    const roleKey = (organizationId: string, role: string) =>
      and(eq(orgRole.organizationId, organizationId), eq(orgRole.role, role));

    const replaceOrgRole = (value: Auth.Organization.OrgRole) =>
      affectedRows(
        "organization.upsertOrgRole",
        query("organization.upsertOrgRole", (db) =>
          db
            .update(schemasResult.orgRoles.table)
            .set(
              writeValues(schemasResult.orgRoles, {
                permissions: value.permissions,
                updatedAt: instant(value.updatedAt),
              }),
            )
            .where(roleKey(value.organizationId, value.role))
            .execute(),
        ),
      );

    const insertOrgRole = (value: Auth.Organization.OrgRole) =>
      query("organization.upsertOrgRole", (db) =>
        db
          .insert(schemasResult.orgRoles.table)
          .values(
            writeValues(schemasResult.orgRoles, {
              id: value.id,
              organizationId: value.organizationId,
              role: value.role,
              permissions: value.permissions,
              createdAt: instant(value.createdAt),
              updatedAt: instant(value.updatedAt),
            }),
          )
          .execute(),
      );

    const teamIdsOf = (label: string, where: SQL | undefined) =>
      query(label, (db) =>
        db.select({ id: team.id }).from(schemasResult.teams.table).where(where).execute(),
      ).pipe(Effect.map(Array.map((row) => row.id)));

    const removeTeamMembersOf = (label: string, teamIds: ReadonlyArray<string>) =>
      Array.isReadonlyArrayNonEmpty(teamIds)
        ? teamMembers.remove(label, inArray(teamMember.teamId, [...teamIds]))
        : Effect.void;

    return {
      createOrganization: (organization) =>
        query("organization.createOrganization", (db) =>
          db
            .insert(schemasResult.organizations.table)
            .values({
              ...organizationValues(organization),
              ...writeValues(schemasResult.organizations, {
                id: organization.id,
                createdAt: instant(organization.createdAt),
              }),
            })
            .execute(),
        ).pipe(Effect.as(organization)),
      getOrganizationById: (organizationId) =>
        organizations
          .one("organization.getOrganizationById", eq(org.id, organizationId))
          .pipe(Effect.map(Option.map(toOrganization))),
      getOrganizationBySlug: (slug) =>
        organizations
          .one("organization.getOrganizationBySlug", eq(org.slug, slug))
          .pipe(Effect.map(Option.map(toOrganization))),
      updateOrganization: (organization) =>
        query("organization.updateOrganization", (db) =>
          db
            .update(schemasResult.organizations.table)
            .set(organizationValues(organization))
            .where(eq(org.id, organization.id))
            .execute(),
        ).pipe(Effect.as(organization)),
      deleteOrganization: (organizationId) =>
        Effect.gen(function* () {
          const label = "organization.deleteOrganization";
          const teamIds = yield* teamIdsOf(label, eq(team.organizationId, organizationId));
          yield* removeTeamMembersOf(label, teamIds);
          yield* teams.remove(label, eq(team.organizationId, organizationId));
          yield* members.remove(label, eq(member.organizationId, organizationId));
          yield* invitations.remove(label, eq(invitation.organizationId, organizationId));
          yield* orgRoles.remove(label, eq(orgRole.organizationId, organizationId));
          yield* domains.remove(
            label,
            eq(schemasResult.domains.columns.organizationId, organizationId),
          );
          yield* organizations.remove(label, eq(org.id, organizationId));
        }),

      createMember: (value) =>
        query("organization.createMember", (db) =>
          db
            .insert(schemasResult.members.table)
            .values({
              ...memberValues(value),
              ...writeValues(schemasResult.members, {
                id: value.id,
                createdAt: instant(value.createdAt),
              }),
            })
            .execute(),
        ).pipe(Effect.as(value)),
      getMember: (organizationId, userId) =>
        members
          .one(
            "organization.getMember",
            and(eq(member.organizationId, organizationId), eq(member.userId, userId)),
          )
          .pipe(Effect.map(Option.map(toMember))),
      getMemberById: (memberId) =>
        members
          .one("organization.getMemberById", eq(member.id, memberId))
          .pipe(Effect.map(Option.map(toMember))),
      updateMember: (value) =>
        query("organization.updateMember", (db) =>
          db
            .update(schemasResult.members.table)
            .set(memberValues(value))
            .where(eq(member.id, value.id))
            .execute(),
        ).pipe(Effect.as(value)),
      deleteMember: (memberId) =>
        members.remove("organization.deleteMember", eq(member.id, memberId)),
      listMembersByOrganization: (organizationId) =>
        members
          .list("organization.listMembersByOrganization", eq(member.organizationId, organizationId))
          .pipe(Effect.map(Array.map(toMember))),
      listMembersByUser: (userId) =>
        members
          .list("organization.listMembersByUser", eq(member.userId, userId))
          .pipe(Effect.map(Array.map(toMember))),
      countMembersByOrganization: (organizationId) =>
        query("organization.countMembersByOrganization", (db) =>
          db
            .select({ id: member.id })
            .from(schemasResult.members.table)
            .where(eq(member.organizationId, organizationId))
            .execute(),
        ).pipe(Effect.map((rows) => rows.length)),

      createInvitation: (value) =>
        query("organization.createInvitation", (db) =>
          db
            .insert(schemasResult.invitations.table)
            .values({
              ...invitationValues(value),
              ...writeValues(schemasResult.invitations, {
                id: value.id,
                createdAt: instant(value.createdAt),
              }),
            })
            .execute(),
        ).pipe(Effect.as(value)),
      getInvitation: (invitationId) =>
        invitations
          .one("organization.getInvitation", eq(invitation.id, invitationId))
          .pipe(Effect.map(Option.map(toInvitation))),
      updateInvitation: (value) =>
        query("organization.updateInvitation", (db) =>
          db
            .update(schemasResult.invitations.table)
            .set(invitationValues(value))
            .where(eq(invitation.id, value.id))
            .execute(),
        ).pipe(Effect.as(value)),
      listInvitationsByOrganization: (organizationId) =>
        invitations
          .list(
            "organization.listInvitationsByOrganization",
            eq(invitation.organizationId, organizationId),
          )
          .pipe(Effect.map(Array.map(toInvitation))),
      listInvitationsByEmail: (email) =>
        invitations
          .list("organization.listInvitationsByEmail", eq(invitation.email, email))
          .pipe(Effect.map(Array.map(toInvitation))),

      createTeam: (value) =>
        query("organization.createTeam", (db) =>
          db
            .insert(schemasResult.teams.table)
            .values({ ...teamValues(value), ...writeValues(schemasResult.teams, { id: value.id }) })
            .execute(),
        ).pipe(Effect.as(value)),
      getTeam: (teamId) =>
        teams.one("organization.getTeam", eq(team.id, teamId)).pipe(Effect.map(Option.map(toTeam))),
      // No `RETURNING` on MySQL: update, then read back what is stored.
      updateTeam: (value) =>
        query("organization.updateTeam", (db) =>
          db
            .update(schemasResult.teams.table)
            .set(teamValues(value))
            .where(eq(team.id, value.id))
            .execute(),
        ).pipe(
          Effect.andThen(teams.one("organization.updateTeam.read", eq(team.id, value.id))),
          Effect.map(Option.map(toTeam)),
        ),
      deleteTeam: (teamId) =>
        removeTeamMembersOf("organization.deleteTeam", [teamId]).pipe(
          Effect.andThen(teams.remove("organization.deleteTeam", eq(team.id, teamId))),
        ),
      listTeams: (organizationId) =>
        teams
          .list("organization.listTeams", eq(team.organizationId, organizationId))
          .pipe(Effect.map(Array.map(toTeam))),

      addTeamMember: (value) =>
        query("organization.addTeamMember", (db) =>
          db
            .insert(schemasResult.teamMembers.table)
            .values(
              writeValues(schemasResult.teamMembers, {
                id: value.id,
                teamId: value.teamId,
                userId: value.userId,
                createdAt: instant(value.createdAt),
              }),
            )
            .execute(),
        ).pipe(Effect.as(value)),
      getTeamMemberById: (teamMemberId) =>
        teamMembers
          .one("organization.getTeamMemberById", eq(teamMember.id, teamMemberId))
          .pipe(Effect.map(Option.map(toTeamMember))),
      removeTeamMember: (teamId, userId) =>
        teamMembers.remove(
          "organization.removeTeamMember",
          and(eq(teamMember.teamId, teamId), eq(teamMember.userId, userId)),
        ),
      listTeamMembers: (teamId) =>
        teamMembers
          .list("organization.listTeamMembers", eq(teamMember.teamId, teamId))
          .pipe(Effect.map(Array.map(toTeamMember))),
      listTeamsForMember: (organizationId, userId) =>
        Effect.gen(function* () {
          const label = "organization.listTeamsForMember";
          const memberships = yield* teamMembers.list(label, eq(teamMember.userId, userId));
          const teamIds = memberships.map((row) => row.teamId);
          if (!Array.isReadonlyArrayNonEmpty(teamIds)) return [];
          const rows = yield* teams.list(
            label,
            and(eq(team.organizationId, organizationId), inArray(team.id, [...teamIds])),
          );

          return rows.map(toTeam);
        }),

      upsertOrgRole: (value) =>
        Effect.gen(function* () {
          if ((yield* replaceOrgRole(value)) === 0) {
            // A concurrent upsert may win the unique index between the two
            // statements; its row is then the one to replace.
            yield* insertOrgRole(value).pipe(
              Effect.catch((error) =>
                Effect.flatMap(replaceOrgRole(value), (replaced) =>
                  replaced > 0 ? Effect.void : Effect.fail(error),
                ),
              ),
            );
          }
          const stored = yield* orgRoles.one(
            "organization.upsertOrgRole.read",
            roleKey(value.organizationId, value.role),
          );

          return Option.match(stored, { onNone: () => value, onSome: toOrgRole });
        }),
      getOrgRole: (organizationId, role) =>
        orgRoles
          .one("organization.getOrgRole", roleKey(organizationId, role))
          .pipe(Effect.map(Option.map(toOrgRole))),
      getOrgRoleById: (orgRoleId) =>
        orgRoles
          .one("organization.getOrgRoleById", eq(orgRole.id, orgRoleId))
          .pipe(Effect.map(Option.map(toOrgRole))),
      listOrgRoles: (organizationId) =>
        orgRoles
          .list("organization.listOrgRoles", eq(orgRole.organizationId, organizationId))
          .pipe(Effect.map(Array.map(toOrgRole))),
      deleteOrgRole: (organizationId, role) =>
        orgRoles.remove("organization.deleteOrgRole", roleKey(organizationId, role)),
    } satisfies Auth.Organization.OrganizationStoresImplementation;
  });

/** The five `Auth.Organization.OrganizationStores` backed by drizzle, on top of {@link DrizzleDatabase}. */
export const layer = (
  tables: Tables = defaultTables,
): Layer.Layer<Auth.Organization.OrganizationStores, never, DrizzleDatabase> =>
  Layer.effectContext(
    Effect.map(makeOrganizationStore(tables), Auth.Organization.organizationStores),
  );

// ---------------------------------------------------------------------------
// OrganizationDomainStore
// ---------------------------------------------------------------------------

/**
 * Build an `OrganizationDomainStore` over the ambient {@link DrizzleDatabase}.
 * On PostgreSQL and SQLite a partial unique index allows one verified claim
 * per domain; MySQL has no partial indexes, so there the service's own check
 * stands alone.
 */
export const makeOrganizationDomainStore = (
  tables: Tables = defaultTables,
): Effect.Effect<
  typeof Auth.Organization.OrganizationDomainStore.Service,
  never,
  DrizzleDatabase
> =>
  Effect.gen(function* () {
    const query = queryRunner(yield* DrizzleDatabase);
    const schema = schemas(tables).domains;
    const domains = tableQueries(query, schema);
    const column = schema.columns;

    const values = (value: Auth.Organization.OrganizationDomain) =>
      writeValues(schema, {
        organizationId: value.organizationId,
        domain: value.domain,
        verificationState: value.verificationState,
        verificationStrategy: value.verificationStrategy,
        verificationToken: value.verificationToken ?? null,
        verifiedAt: value.verifiedAt === undefined ? null : instant(value.verifiedAt),
        attestedBy: value.attestedBy ?? null,
      });

    return {
      create: (value) =>
        query("organizationDomain.create", (db) =>
          db
            .insert(schema.table)
            .values({
              ...values(value),
              ...writeValues(schema, { id: value.id, createdAt: instant(value.createdAt) }),
            })
            .execute(),
        ).pipe(Effect.as(value)),
      getById: (domainId) =>
        domains
          .one("organizationDomain.getById", eq(column.id, domainId))
          .pipe(Effect.map(Option.map(toDomain))),
      getVerifiedByDomain: (domain) =>
        domains
          .one(
            "organizationDomain.getVerifiedByDomain",
            and(eq(column.domain, domain), eq(column.verificationState, "verified")),
          )
          .pipe(Effect.map(Option.map(toDomain))),
      listByOrganization: (organizationId) =>
        domains
          .list("organizationDomain.listByOrganization", eq(column.organizationId, organizationId))
          .pipe(Effect.map(Array.map(toDomain))),
      listByDomain: (domain) =>
        domains
          .list("organizationDomain.listByDomain", eq(column.domain, domain))
          .pipe(Effect.map(Array.map(toDomain))),
      update: (value) =>
        query("organizationDomain.update", (db) =>
          db.update(schema.table).set(values(value)).where(eq(column.id, value.id)).execute(),
        ).pipe(Effect.as(value)),
      recordVerification: (checked, result) =>
        Effect.gen(function* () {
          const label = "organizationDomain.recordVerification";
          const matched = yield* affectedRows(
            label,
            query(label, (db) =>
              db
                .update(schema.table)
                .set(
                  writeValues(schema, {
                    verificationState: result.verificationState,
                    verifiedAt:
                      result.verificationState === "verified" ? instant(result.verifiedAt) : null,
                  }),
                )
                .where(
                  and(
                    eq(column.id, checked.id),
                    eq(column.verificationState, checked.verificationState),
                    checked.verificationToken === undefined
                      ? isNull(column.verificationToken)
                      : eq(column.verificationToken, checked.verificationToken),
                  ),
                )
                .execute(),
            ),
          );

          return matched > 0
            ? Option.map(yield* domains.one(label, eq(column.id, checked.id)), toDomain)
            : Option.none();
        }),
      delete: (domainId) => domains.remove("organizationDomain.delete", eq(column.id, domainId)),
    } satisfies typeof Auth.Organization.OrganizationDomainStore.Service;
  });

/** `OrganizationDomainStore` backed by drizzle, on top of {@link DrizzleDatabase}. */
export const domainLayer = (
  tables: Tables = defaultTables,
): Layer.Layer<Auth.Organization.OrganizationDomainStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.Organization.OrganizationDomainStore, makeOrganizationDomainStore(tables));
