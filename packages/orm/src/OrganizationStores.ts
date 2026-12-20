/**
 * `OrganizationStore` and `OrganizationDomainStore` over effect-orm:
 * organizations, memberships, invitations, teams, team memberships, custom
 * roles and domain claims. The unique indexes hold what the service checks
 * before writing, under concurrency.
 */

import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as R from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, asc, count, eq, inArray } from "@thomasfosterau/effect-orm";
import type * as Expr from "@thomasfosterau/effect-orm/Expr";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { columnOf } from "./Columns.ts";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import {
  presentKeys,
  type PresentKeys,
  type Query,
  queryRunner,
  routed,
  rowsAs,
  transaction,
  writeOptional,
} from "./internal.ts";

/** What `OrganizationStore` takes. */
export interface OrganizationTables {
  readonly organizations: CoreTables["organizations"];
  readonly organizationMembers: CoreTables["organizationMembers"];
  readonly organizationInvitations: CoreTables["organizationInvitations"];
  readonly teams: CoreTables["teams"];
  readonly teamMembers: CoreTables["teamMembers"];
  readonly organizationRoles: CoreTables["organizationRoles"];
  readonly organizationDomains: CoreTables["organizationDomains"];
}

/** What `OrganizationDomainStore` takes. */
export interface OrganizationDomainTables {
  readonly organizationDomains: CoreTables["organizationDomains"];
}

/** `A` as its row reads: every optional field a nullable column. */
type Row<A> = {
  readonly [K in keyof A]-?: undefined extends A[K]
    ? Option.Option<Exclude<A[K], undefined>>
    : A[K];
};

type WriteRow<A> = {
  readonly [K in keyof A]-?: OrmTable.WriteValue<Row<A>[K]>;
};

/** `A` as its row writes: every optional field `Option.none()` when absent. */
const nulls = <A extends object>(
  value: A,
  optional: ReadonlyArray<keyof A & string>,
): WriteRow<A> => {
  const absent = R.fromEntries(
    Arr.map(optional, (key) => [key, writeOptional(value[key])] as const),
  );
  // SAFETY: `absent` fills every optional key named, with `Option.none()` when it was absent.
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion, effect/casting-awareness -- the spread loses which keys `absent` holds
  return { ...value, ...absent } as WriteRow<A>;
};

/** The row's own columns, keyed as the record's fields. */
const columnsOf = (
  table: OrmTable.AnyTable,
  fields: ReadonlyArray<string>,
): Readonly<Record<string, OrmTable.AnyColumn>> =>
  R.fromEntries(Arr.map(fields, (field) => [field, columnOf(table, field)] as const));

// oxlint-disable-next-line effect/no-unsafe-dictionary-type -- a row for whichever table, which effect-orm encodes
type Values = Readonly<Record<string, unknown>>;

const removeWhere = (
  run: Query,
  label: string,
  table: OrmTable.AnyTable,
  where: Expr.Predicate<string>,
) => run(label, (db) => db.deleteFrom(table).where(where)).pipe(Effect.asVoid);

const decode =
  <A extends object>() =>
  (rows: ReadonlyArray<unknown>): ReadonlyArray<PresentKeys<Row<A>>> =>
    rowsAs<Row<A>>()(rows).map((row) => presentKeys(row));

/** Reads and deletes over one table, oldest first where they list. */
const tableQueries = <A extends object>(
  query: Query,
  read: <Q extends { primary(): Q }>(q: Q) => Q,
  table: OrmTable.AnyTable & {
    readonly id: OrmTable.AnyColumn;
    readonly createdAt: OrmTable.AnyColumn;
  },
  fields: ReadonlyArray<keyof A & string>,
) => {
  const columns = columnsOf(table, fields);
  const many = decode<A>();
  return {
    columns,
    many,
    one: (label: string, where: Expr.Predicate<string>) =>
      query(label, (db) =>
        read(db.select(columns).from(table).where(where).limit(1)).asEffect(),
      ).pipe(Effect.map((rows) => Arr.head(many(rows)))),
    list: (label: string, where: Expr.Predicate<string>) =>
      query(label, (db) =>
        read(
          db.select(columns).from(table).where(where).orderBy(asc(table.createdAt), asc(table.id)),
        ).asEffect(),
      ).pipe(Effect.map(many)),
  };
};

const organizationFields = [
  "id",
  "name",
  "slug",
  "logo",
  "metadata",
  "defaultRole",
  "jitProvisioning",
  "createdAt",
] as const;
const memberFields = [
  "id",
  "organizationId",
  "userId",
  "role",
  "status",
  "previousRole",
  "createdAt",
] as const;
const invitationFields = [
  "id",
  "organizationId",
  "email",
  "tokenHash",
  "role",
  "status",
  "inviterId",
  "expiresAt",
  "createdAt",
  "sentAt",
] as const;
const teamFields = ["id", "organizationId", "name", "createdAt", "updatedAt"] as const;
const teamMemberFields = ["id", "teamId", "userId", "createdAt"] as const;
const orgRoleFields = [
  "id",
  "organizationId",
  "role",
  "permissions",
  "createdAt",
  "updatedAt",
] as const;
const domainFields = [
  "id",
  "organizationId",
  "domain",
  "verificationState",
  "verificationStrategy",
  "verificationToken",
  "createdAt",
  "verifiedAt",
  "attestedBy",
] as const;

type Organization = Auth.Organization.Organization;
type Member = Auth.Organization.Member;
type Invitation = Auth.Organization.Invitation;
type Team = Auth.Organization.Team;
type TeamMember = Auth.Organization.TeamMember;
type OrgRole = Auth.Organization.OrgRole;
type Domain = Auth.Organization.OrganizationDomain;

const domainValues = ({ id: _id, createdAt: _createdAt, ...value }: Domain) =>
  nulls(value, ["verificationToken", "verifiedAt", "attestedBy"]);

const makeDomainQueries = (
  query: Query,
  read: <Q extends { primary(): Q }>(q: Q) => Q,
  tables: OrganizationDomainTables,
) => tableQueries<Domain>(query, read, tables.organizationDomains, domainFields);

/** `OrganizationStore` over `tables`. */
export const makeOrganizationStore = (
  tables: OrganizationTables,
): Effect.Effect<typeof Auth.Organization.OrganizationStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const org = tables.organizations;
    const member = tables.organizationMembers;
    const invitation = tables.organizationInvitations;
    const team = tables.teams;
    const teamMember = tables.teamMembers;
    const orgRole = tables.organizationRoles;
    const domain = tables.organizationDomains;
    const organizations = tableQueries<Organization>(query, read, org, organizationFields);
    const members = tableQueries<Member>(query, read, member, memberFields);
    const invitations = tableQueries<Invitation>(query, read, invitation, invitationFields);
    const teams = tableQueries<Team>(query, read, team, teamFields);
    const teamMembers = tableQueries<TeamMember>(query, read, teamMember, teamMemberFields);
    const orgRoles = tableQueries<OrgRole>(query, read, orgRole, orgRoleFields);

    const organizationValues = ({ id: _id, createdAt: _createdAt, ...value }: Organization) =>
      nulls(value, ["logo", "defaultRole", "jitProvisioning"]);
    const memberValues = ({ id: _id, createdAt: _createdAt, ...value }: Member) =>
      nulls(value, ["status", "previousRole"]);
    const invitationValues = ({ id: _id, createdAt: _createdAt, ...value }: Invitation) =>
      nulls(value, ["sentAt"]);
    const insert = (label: string, table: OrmTable.AnyTable, values: Values) =>
      query(label, (db) => db.insert(table).values(values));
    const update = (
      label: string,
      table: OrmTable.AnyTable & { readonly id: OrmTable.AnyColumn },
      id: string,
      values: Values,
    ) => query(label, (db) => db.update(table).set(values).where(eq(table.id, id)));
    const roleKey = (organizationId: string, role: string) =>
      and(eq(orgRole.organizationId, organizationId), eq(orgRole.role, role));

    return {
      createOrganization: (organization) =>
        insert(
          "organization.createOrganization",
          org,
          nulls(organization, ["logo", "defaultRole", "jitProvisioning"]),
        ).pipe(Effect.as(organization)),
      getOrganizationById: (organizationId) =>
        organizations.one("organization.getOrganizationById", eq(org.id, organizationId)),
      getOrganizationBySlug: (slug) =>
        organizations.one("organization.getOrganizationBySlug", eq(org.slug, slug)),
      updateOrganization: (organization) =>
        update(
          "organization.updateOrganization",
          org,
          organization.id,
          organizationValues(organization),
        ).pipe(Effect.as(organization)),
      // The rows beneath go before their parent, in one transaction, so an
      // interrupted D1 batch leaves a parent a retry finishes.
      deleteOrganization: (organizationId) =>
        transaction(handle, "organization.deleteOrganization", (run) => {
          const label = "organization.deleteOrganization";
          return Effect.gen(function* () {
            const teamIds = rowsAs<{ readonly id: string }>()(
              yield* run(label, (db) =>
                db
                  .select({ id: team.id })
                  .from(team)
                  .where(eq(team.organizationId, organizationId))
                  .primary()
                  .asEffect(),
              ),
            ).map((row) => row.id);
            if (Arr.isReadonlyArrayNonEmpty(teamIds)) {
              yield* removeWhere(run, label, teamMember, inArray(teamMember.teamId, teamIds));
            }
            yield* removeWhere(run, label, team, eq(team.organizationId, organizationId));
            yield* removeWhere(run, label, member, eq(member.organizationId, organizationId));
            yield* removeWhere(
              run,
              label,
              invitation,
              eq(invitation.organizationId, organizationId),
            );
            yield* removeWhere(run, label, orgRole, eq(orgRole.organizationId, organizationId));
            yield* removeWhere(run, label, domain, eq(domain.organizationId, organizationId));
            yield* removeWhere(run, label, org, eq(org.id, organizationId));
          });
        }),

      // The (organization_id, user_id) unique index refuses a second membership.
      createMember: (value) =>
        insert("organization.createMember", member, nulls(value, ["status", "previousRole"])).pipe(
          Effect.as(value),
        ),
      getMember: (organizationId, userId) =>
        members.one(
          "organization.getMember",
          and(eq(member.organizationId, organizationId), eq(member.userId, userId)),
        ),
      getMemberById: (memberId) =>
        members.one("organization.getMemberById", eq(member.id, memberId)),
      updateMember: (value) =>
        update("organization.updateMember", member, value.id, memberValues(value)).pipe(
          Effect.as(value),
        ),
      deleteMember: (memberId) =>
        removeWhere(query, "organization.deleteMember", member, eq(member.id, memberId)),
      listMembersByOrganization: (organizationId) =>
        members.list(
          "organization.listMembersByOrganization",
          eq(member.organizationId, organizationId),
        ),
      listMembersByOrganizationPage: (organizationId, page) =>
        query("organization.listMembersByOrganizationPage", (db) =>
          read(
            db
              .select(members.columns)
              .from(member)
              .where(eq(member.organizationId, organizationId))
              .orderBy(asc(member.createdAt), asc(member.id))
              .limit(page.limit)
              .offset(page.offset),
          ).asEffect(),
        ).pipe(Effect.map(members.many)),
      listMembersByUser: (userId) =>
        members.list("organization.listMembersByUser", eq(member.userId, userId)),
      countMembersByOrganization: (organizationId) =>
        query("organization.countMembersByOrganization", (db) =>
          read(
            db.select({ n: count() }).from(member).where(eq(member.organizationId, organizationId)),
          ).asEffect(),
        ).pipe(
          Effect.map((rows) =>
            Option.match(Arr.head(rowsAs<{ readonly n: number | bigint }>()(rows)), {
              onNone: () => 0,
              onSome: (row) => Number(row.n),
            }),
          ),
        ),

      createInvitation: (value) =>
        insert("organization.createInvitation", invitation, nulls(value, ["sentAt"])).pipe(
          Effect.as(value),
        ),
      getInvitation: (invitationId) =>
        invitations.one("organization.getInvitation", eq(invitation.id, invitationId)),
      updateInvitation: (value) =>
        update("organization.updateInvitation", invitation, value.id, invitationValues(value)).pipe(
          Effect.as(value),
        ),
      listInvitationsByOrganization: (organizationId) =>
        invitations.list(
          "organization.listInvitationsByOrganization",
          eq(invitation.organizationId, organizationId),
        ),
      listInvitationsByEmail: (email) =>
        invitations.list("organization.listInvitationsByEmail", eq(invitation.email, email)),

      createTeam: (value) =>
        insert("organization.createTeam", team, { ...value }).pipe(Effect.as(value)),
      getTeam: (teamId) => teams.one("organization.getTeam", eq(team.id, teamId)),
      updateTeam: ({ id, createdAt: _createdAt, ...value }) =>
        query("organization.updateTeam", (db) =>
          db.update(team).set(value).where(eq(team.id, id)).returning(teams.columns),
        ).pipe(Effect.map((rows) => Arr.head(teams.many(rows)))),
      deleteTeam: (teamId) =>
        transaction(handle, "organization.deleteTeam", (run) =>
          Effect.andThen(
            removeWhere(run, "organization.deleteTeam", teamMember, eq(teamMember.teamId, teamId)),
            removeWhere(run, "organization.deleteTeam", team, eq(team.id, teamId)),
          ),
        ),
      listTeams: (organizationId) =>
        teams.list("organization.listTeams", eq(team.organizationId, organizationId)),

      // The (team_id, user_id) unique index refuses a second team membership.
      addTeamMember: (value) =>
        insert("organization.addTeamMember", teamMember, { ...value }).pipe(Effect.as(value)),
      getTeamMemberById: (teamMemberId) =>
        teamMembers.one("organization.getTeamMemberById", eq(teamMember.id, teamMemberId)),
      removeTeamMember: (teamId, userId) =>
        removeWhere(
          query,
          "organization.removeTeamMember",
          teamMember,
          and(eq(teamMember.teamId, teamId), eq(teamMember.userId, userId)),
        ),
      listTeamMembers: (teamId) =>
        teamMembers.list("organization.listTeamMembers", eq(teamMember.teamId, teamId)),
      listTeamsForMember: (organizationId, userId) =>
        Effect.gen(function* () {
          const label = "organization.listTeamsForMember";
          const teamIds = (yield* teamMembers.list(label, eq(teamMember.userId, userId))).map(
            (row) => row.teamId,
          );
          return Arr.isReadonlyArrayNonEmpty(teamIds)
            ? yield* teams.list(
                label,
                and(eq(team.organizationId, organizationId), inArray(team.id, teamIds)),
              )
            : [];
        }),

      // One upsert on (organization_id, role): a replacement keeps the stored
      // id and creation time.
      upsertOrgRole: (value) =>
        query("organization.upsertOrgRole", (db) =>
          db
            .insert(orgRole)
            .values(value)
            .onConflictDoUpdate({
              target: [orgRole.organizationId, orgRole.role],
              set: { permissions: value.permissions, updatedAt: value.updatedAt },
            })
            .returning(orgRoles.columns),
        ).pipe(Effect.map((rows) => Option.getOrElse(Arr.head(orgRoles.many(rows)), () => value))),
      getOrgRole: (organizationId, role) =>
        orgRoles.one("organization.getOrgRole", roleKey(organizationId, role)),
      getOrgRoleById: (orgRoleId) =>
        orgRoles.one("organization.getOrgRoleById", eq(orgRole.id, orgRoleId)),
      listOrgRoles: (organizationId) =>
        orgRoles.list("organization.listOrgRoles", eq(orgRole.organizationId, organizationId)),
      deleteOrgRole: (organizationId, role) =>
        removeWhere(query, "organization.deleteOrgRole", orgRole, roleKey(organizationId, role)),
    };
  });

/**
 * `OrganizationDomainStore` over `tables`. A partial unique index allows one
 * verified claim per domain.
 */
export const makeOrganizationDomainStore = (
  tables: OrganizationDomainTables,
): Effect.Effect<typeof Auth.Organization.OrganizationDomainStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const domains = makeDomainQueries(query, routed(handle), tables);
    const table = tables.organizationDomains;

    return {
      create: (value) =>
        query("organizationDomain.create", (db) =>
          db.insert(table).values(nulls(value, ["verificationToken", "verifiedAt", "attestedBy"])),
        ).pipe(Effect.as(value)),
      getById: (domainId) => domains.one("organizationDomain.getById", eq(table.id, domainId)),
      getVerifiedByDomain: (domain) =>
        domains.one(
          "organizationDomain.getVerifiedByDomain",
          and(eq(table.domain, domain), eq(table.verificationState, "verified")),
        ),
      listByOrganization: (organizationId) =>
        domains.list(
          "organizationDomain.listByOrganization",
          eq(table.organizationId, organizationId),
        ),
      listByDomain: (domain) =>
        domains.list("organizationDomain.listByDomain", eq(table.domain, domain)),
      update: (value) =>
        query("organizationDomain.update", (db) =>
          db.update(table).set(domainValues(value)).where(eq(table.id, value.id)),
        ).pipe(Effect.as(value)),
      delete: (domainId) =>
        query("organizationDomain.delete", (db) =>
          db.deleteFrom(table).where(eq(table.id, domainId)),
        ).pipe(Effect.asVoid),
    };
  });

/** `OrganizationStore` as a layer. */
export const organizationLayer = (
  tables: OrganizationTables,
): Layer.Layer<Auth.Organization.OrganizationStore, never, OrmDatabase> =>
  Layer.effect(Auth.Organization.OrganizationStore, makeOrganizationStore(tables));

/**
 * `OrganizationDomainStore` as a layer; outside `Layers.layer`, since
 * providing it turns on domain claims and JIT provisioning.
 */
export const organizationDomainLayer = (
  tables: OrganizationDomainTables,
): Layer.Layer<Auth.Organization.OrganizationDomainStore, never, OrmDatabase> =>
  Layer.effect(Auth.Organization.OrganizationDomainStore, makeOrganizationDomainStore(tables));
