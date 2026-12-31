import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Errors from "../Errors.ts";
import type {
  Organization,
  Member,
  Invitation,
  Team,
  TeamMember,
  OrgRole,
  OrganizationDomain,
  DomainVerificationResult,
} from "./Model.ts";

/** The refusal every write of a `disabled` store answers. */
const refuseWrite = (what: string) => () =>
  Effect.fail(
    new Errors.AuthError({ message: `This application stores no ${what}; provide their store` }),
  );

/**
 * Storage of the organizations themselves.
 *
 * `deleteOrganization` cascades: it removes the organization's members,
 * invitations, teams, team memberships and custom roles ({@link OrgRole})
 * too, in one transaction where the database has them. The records live in
 * the sibling stores ({@link MemberStore}, {@link InvitationStore},
 * {@link TeamStore}, {@link OrgRoleStore}), so back them all with the same
 * database.
 *
 * Conventions, for every organization store: lookups answer `None` when the
 * record does not exist, deletes of unknown ids are no-ops, and failures are
 * reported as `AuthError`.
 */
export class OrganizationStore extends Context.Service<
  OrganizationStore,
  {
    readonly createOrganization: (
      organization: Organization,
    ) => Effect.Effect<Organization, Errors.AuthError>;
    readonly getOrganizationById: (
      organizationId: string,
    ) => Effect.Effect<Option.Option<Organization>, Errors.AuthError>;
    readonly getOrganizationBySlug: (
      slug: string,
    ) => Effect.Effect<Option.Option<Organization>, Errors.AuthError>;
    readonly updateOrganization: (
      organization: Organization,
    ) => Effect.Effect<Organization, Errors.AuthError>;
    readonly deleteOrganization: (organizationId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/OrganizationStore") {}

/**
 * Storage of organization memberships ({@link Member}).
 *
 * @since 0.21.0
 * @category services
 */
export class MemberStore extends Context.Service<
  MemberStore,
  {
    /**
     * Create a membership. Memberships are unique per `(organizationId,
     * userId)`: a second one for the same pair fails with `AuthError` and
     * writes nothing, so of two concurrent invitation accepts (or JIT and an
     * accept) only one creates a membership. `organizationStoreConformance`
     * pins it.
     */
    readonly createMember: (member: Member) => Effect.Effect<Member, Errors.AuthError>;
    readonly getMember: (
      organizationId: string,
      userId: string,
    ) => Effect.Effect<Option.Option<Member>, Errors.AuthError>;

    /**
     * The membership whose {@link Member.id} is `memberId`, in whatever
     * organization it belongs to; `None` when there is none. The HTTP tier
     * addresses a membership by this id (`/organization-members/:id`).
     */
    readonly getMemberById: (
      memberId: string,
    ) => Effect.Effect<Option.Option<Member>, Errors.AuthError>;
    readonly updateMember: (member: Member) => Effect.Effect<Member, Errors.AuthError>;
    readonly deleteMember: (memberId: string) => Effect.Effect<void, Errors.AuthError>;
    readonly listMembersByOrganization: (
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<Member>, Errors.AuthError>;
    readonly listMembersByUser: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Member>, Errors.AuthError>;
    readonly countMembersByOrganization: (
      organizationId: string,
    ) => Effect.Effect<number, Errors.AuthError>;

    /**
     * Optional: one page of the organization's memberships, oldest first
     * (`createdAt`, then `id`), skipping `offset` and returning at most
     * `limit`. SCIM's `GET /Users` pages through it, so a sync reads one page
     * of users rather than the whole directory; push the `ORDER BY … LIMIT …
     * OFFSET …` into the database. Absent, SCIM lists every membership and
     * slices the page out of it.
     */
    readonly listMembersByOrganizationPage?: (
      organizationId: string,
      page: { readonly offset: number; readonly limit: number },
    ) => Effect.Effect<ReadonlyArray<Member>, Errors.AuthError>;
  }
>()("@effect-auth/MemberStore") {}

/**
 * Storage of invitations. An application that never invites provides
 * {@link InvitationStore.disabled}.
 *
 * @since 0.21.0
 * @category services
 */
export class InvitationStore extends Context.Service<
  InvitationStore,
  {
    readonly createInvitation: (
      invitation: Invitation,
    ) => Effect.Effect<Invitation, Errors.AuthError>;
    readonly getInvitation: (
      invitationId: string,
    ) => Effect.Effect<Option.Option<Invitation>, Errors.AuthError>;
    readonly updateInvitation: (
      invitation: Invitation,
    ) => Effect.Effect<Invitation, Errors.AuthError>;
    readonly listInvitationsByOrganization: (
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, Errors.AuthError>;
    readonly listInvitationsByEmail: (
      email: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, Errors.AuthError>;
  }
>()("@effect-auth/InvitationStore") {
  /**
   * A store for an application without invitations: every lookup finds nothing and
   * every write fails.
   *
   * @since 0.21.0
   */
  static readonly disabled: Layer.Layer<InvitationStore> = Layer.sync(InvitationStore, () => {
    const refuse = refuseWrite("invitations");
    return {
      createInvitation: refuse,
      getInvitation: () => Effect.succeedNone,
      updateInvitation: refuse,
      listInvitationsByOrganization: () => Effect.succeed([]),
      listInvitationsByEmail: () => Effect.succeed([]),
    };
  });
}

/**
 * Storage of teams and team memberships. `deleteTeam` cascades: it removes
 * the team's team-member rows along with the team. An application without teams
 * provides {@link TeamStore.disabled}.
 *
 * @since 0.21.0
 * @category services
 */
export class TeamStore extends Context.Service<
  TeamStore,
  {
    readonly createTeam: (team: Team) => Effect.Effect<Team, Errors.AuthError>;
    readonly getTeam: (teamId: string) => Effect.Effect<Option.Option<Team>, Errors.AuthError>;

    /** Persist an updated team; answers `null` when the team no longer exists. */
    readonly updateTeam: (team: Team) => Effect.Effect<Option.Option<Team>, Errors.AuthError>;

    /** Delete a team *and* its team-member rows. A no-op for unknown ids. */
    readonly deleteTeam: (teamId: string) => Effect.Effect<void, Errors.AuthError>;
    readonly listTeams: (
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<Team>, Errors.AuthError>;

    /** Persist a new team membership, its id chosen by the caller. */
    readonly addTeamMember: (teamMember: TeamMember) => Effect.Effect<TeamMember, Errors.AuthError>;

    /**
     * The team membership whose {@link TeamMember.id} is `teamMemberId`, in
     * whatever team it belongs to; `None` when there is none. The HTTP tier
     * addresses a team membership by this id (`/team-members/:id`).
     */
    readonly getTeamMemberById: (
      teamMemberId: string,
    ) => Effect.Effect<Option.Option<TeamMember>, Errors.AuthError>;

    /** Remove a team membership. A no-op when the user is not in the team. */
    readonly removeTeamMember: (
      teamId: string,
      userId: string,
    ) => Effect.Effect<void, Errors.AuthError>;
    readonly listTeamMembers: (
      teamId: string,
    ) => Effect.Effect<ReadonlyArray<TeamMember>, Errors.AuthError>;

    /** The teams of `organizationId` that `userId` belongs to. */
    readonly listTeamsForMember: (
      organizationId: string,
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Team>, Errors.AuthError>;
  }
>()("@effect-auth/TeamStore") {
  /**
   * A store for an application without teams: every lookup finds nothing and
   * every write fails.
   *
   * @since 0.21.0
   */
  static readonly disabled: Layer.Layer<TeamStore> = Layer.sync(TeamStore, () => {
    const refuse = refuseWrite("teams");
    return {
      createTeam: refuse,
      getTeam: () => Effect.succeedNone,
      updateTeam: refuse,
      deleteTeam: () => Effect.void,
      listTeams: () => Effect.succeed([]),
      addTeamMember: refuse,
      getTeamMemberById: () => Effect.succeedNone,
      removeTeamMember: () => Effect.void,
      listTeamMembers: () => Effect.succeed([]),
      listTeamsForMember: () => Effect.succeed([]),
    };
  });
}

/**
 * Storage of custom roles ({@link OrgRole}), which replace the static ones of
 * the same name in one organization. An application whose organizations define
 * none provides {@link OrgRoleStore.disabled}.
 *
 * @since 0.21.0
 * @category services
 */
export class OrgRoleStore extends Context.Service<
  OrgRoleStore,
  {
    /**
     * Create or replace a custom role definition, keyed by
     * `(organizationId, role)`. A replacement carries the stored
     * {@link OrgRole.id} (the service reads it first), so the id of a
     * definition never changes.
     */
    readonly upsertOrgRole: (orgRole: OrgRole) => Effect.Effect<OrgRole, Errors.AuthError>;
    readonly getOrgRole: (
      organizationId: string,
      role: string,
    ) => Effect.Effect<Option.Option<OrgRole>, Errors.AuthError>;

    /**
     * The role definition whose {@link OrgRole.id} is `orgRoleId`, in whatever
     * organization it belongs to; `None` when there is none. The HTTP tier
     * addresses a definition by this id (`/organization-roles/:id`).
     */
    readonly getOrgRoleById: (
      orgRoleId: string,
    ) => Effect.Effect<Option.Option<OrgRole>, Errors.AuthError>;
    readonly listOrgRoles: (
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<OrgRole>, Errors.AuthError>;

    /** Delete a custom role definition. A no-op when it does not exist. */
    readonly deleteOrgRole: (
      organizationId: string,
      role: string,
    ) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/OrgRoleStore") {
  /**
   * A store for an application without custom roles: every lookup finds nothing and
   * every write fails.
   *
   * @since 0.21.0
   */
  static readonly disabled: Layer.Layer<OrgRoleStore> = Layer.sync(OrgRoleStore, () => {
    const refuse = refuseWrite("custom roles");
    return {
      upsertOrgRole: refuse,
      getOrgRole: () => Effect.succeedNone,
      getOrgRoleById: () => Effect.succeedNone,
      listOrgRoles: () => Effect.succeed([]),
      deleteOrgRole: () => Effect.void,
    };
  });
}

/**
 * The five stores an organization's records live in, which one database backs
 * together.
 *
 * @since 0.21.0
 * @category stores
 */
export type OrganizationStores =
  | OrganizationStore
  | MemberStore
  | InvitationStore
  | TeamStore
  | OrgRoleStore;

/**
 * One object implementing every one of the {@link OrganizationStores}.
 *
 * @since 0.21.0
 * @category stores
 */
export type OrganizationStoresImplementation = typeof OrganizationStore.Service &
  typeof MemberStore.Service &
  typeof InvitationStore.Service &
  typeof TeamStore.Service &
  typeof OrgRoleStore.Service;

/**
 * Offer one implementation as each of the {@link OrganizationStores}: what an
 * adapter over one database provides, with `Layer.succeedContext` or
 * `Layer.effectContext`.
 *
 * @since 0.21.0
 * @category stores
 */
export const organizationStores = (
  stores: OrganizationStoresImplementation,
): Context.Context<OrganizationStores> =>
  Context.make(OrganizationStore, stores).pipe(
    Context.add(MemberStore, stores),
    Context.add(InvitationStore, stores),
    Context.add(TeamStore, stores),
    Context.add(OrgRoleStore, stores),
  );

/**
 * Storage for {@link OrganizationDomain} claims.
 *
 * A separate contract from {@link OrganizationStore} so apps that never use
 * domains implement nothing: {@link OrganizationService} resolves it from
 * ambient context and answers "Organization domains are not enabled" when it
 * is absent, exactly as the SAML pieces do in `Sso.ts`.
 *
 * Conventions: lookups answer `None` when the record does not exist, deletes of
 * unknown ids are no-ops, and failures are reported as `AuthError`. Put a
 * unique index on `(organizationId, domain)` and, where the database has
 * partial indexes, a unique index on `domain` over the `verified` rows: the
 * service checks both rules before writing, but the indexes are what make
 * them hold under concurrency. Never a unique index on `domain` alone, which
 * would let one tenant's pending claim block every other organization.
 * {@link OrganizationService.deleteOrganization} releases an organization's
 * claims before deleting it, so this store needs no cascade of its own - but a
 * direct `OrganizationStore.deleteOrganization` call bypasses that, so delete
 * the domain rows alongside it if you go around the service.
 */
export class OrganizationDomainStore extends Context.Service<
  OrganizationDomainStore,
  {
    readonly create: (
      domain: OrganizationDomain,
    ) => Effect.Effect<OrganizationDomain, Errors.AuthError>;
    readonly getById: (
      domainId: string,
    ) => Effect.Effect<Option.Option<OrganizationDomain>, Errors.AuthError>;
    /**
     * The `verified` claim on a normalized domain, across every organization;
     * `None` when no claim on it is verified. Unverified claims are never
     * answered here.
     */
    readonly getVerifiedByDomain: (
      domain: string,
    ) => Effect.Effect<Option.Option<OrganizationDomain>, Errors.AuthError>;
    readonly listByOrganization: (
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<OrganizationDomain>, Errors.AuthError>;
    /**
     * Every claim on a normalized domain, across every organization and in
     * any state, oldest first. Only the operator's lookup
     * ({@link OrganizationDomainService.listDomainClaims}) reads it; index `domain`.
     */
    readonly listByDomain: (
      domain: string,
    ) => Effect.Effect<ReadonlyArray<OrganizationDomain>, Errors.AuthError>;
    /** Write a claim whole: the operator's attestation, which overrides whatever is stored. */
    readonly update: (
      domain: OrganizationDomain,
    ) => Effect.Effect<OrganizationDomain, Errors.AuthError>;
    /**
     * Record what a DNS check of `checked` found: write only the state and
     * `verifiedAt`, in one atomic step, and only while the stored claim still
     * has the state and token `checked` was read with. Answers the claim as
     * stored after the write, or `None` when nothing was written (released, or
     * changed while the check waited on DNS).
     * {@link applyDomainVerification} is the contract as a pure function.
     *
     * @since 0.21.0
     */
    readonly recordVerification: (
      checked: OrganizationDomain,
      result: DomainVerificationResult,
    ) => Effect.Effect<Option.Option<OrganizationDomain>, Errors.AuthError>;
    /** Release a claim. A no-op for unknown ids. */
    readonly delete: (domainId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/OrganizationDomainStore") {}

/**
 * {@link OrganizationDomainStore}'s `recordVerification` as a pure function
 * over the stored claim: the claim after the write, or `None` when it is no
 * longer the one that was `checked`.
 *
 * @since 0.21.0
 * @category utils
 */
export const applyDomainVerification = (
  stored: OrganizationDomain,
  checked: OrganizationDomain,
  result: DomainVerificationResult,
): Option.Option<OrganizationDomain> =>
  stored.id === checked.id &&
  stored.verificationState === checked.verificationState &&
  stored.verificationToken === checked.verificationToken
    ? Option.some({ ...stored, ...result })
    : Option.none();

/**
 * In-memory {@link OrganizationDomainStore}, keyed by claim id. Single-process
 * only - good for tests and single-instance deployments.
 *
 * Pass your own `MutableHashMap` to inspect or pre-seed state in tests.
 */
export const memoryOrganizationDomainStore = (
  records: MutableHashMap.MutableHashMap<string, OrganizationDomain> = MutableHashMap.empty(),
): typeof OrganizationDomainStore.Service => ({
  create: (domain) => Effect.sync(() => (MutableHashMap.set(records, domain.id, domain), domain)),
  getById: (domainId) => Effect.sync(() => MutableHashMap.get(records, domainId)),
  getVerifiedByDomain: (domain) =>
    Effect.sync(() =>
      Array.findFirst(
        MutableHashMap.values(records),
        (record) => record.domain === domain && record.verificationState === "verified",
      ),
    ),
  listByOrganization: (organizationId) =>
    Effect.sync(() =>
      Array.sort(
        Array.fromIterable(MutableHashMap.values(records)).filter(
          (record) => record.organizationId === organizationId,
        ),
        Order.mapInput(DateTime.Order, (record: OrganizationDomain) => record.createdAt),
      ),
    ),
  listByDomain: (domain) =>
    Effect.sync(() =>
      Array.sort(
        Array.fromIterable(MutableHashMap.values(records)).filter(
          (record) => record.domain === domain,
        ),
        Order.mapInput(DateTime.Order, (record: OrganizationDomain) => record.createdAt),
      ),
    ),
  update: (domain) =>
    Effect.sync(() => {
      MutableHashMap.modify(records, domain.id, () => domain);
      return domain;
    }),
  recordVerification: (checked, result) =>
    Effect.sync(() =>
      MutableHashMap.get(records, checked.id).pipe(
        Option.flatMap((stored) => applyDomainVerification(stored, checked, result)),
        Option.tap((recorded) => {
          MutableHashMap.set(records, recorded.id, recorded);
          return Option.some(recorded);
        }),
      ),
    ),
  delete: (domainId) => Effect.sync(() => void MutableHashMap.remove(records, domainId)),
});

/**
 * Proof-of-control check for a claimed domain, kept as a contract so core adds
 * no DNS dependency.
 *
 * `verify` answers whether `domain` currently publishes `token` (conventionally
 * as a TXT record). Implement it over whatever resolver your runtime has - Node
 * `dns/promises`, Cloudflare's DoH endpoint, a hosting provider's API - and
 * provide it with `Layer.succeed(DomainVerifier)(impl)`. Without it in context
 * no organization can verify a domain, and the operator's
 * {@link OrganizationDomainService.attestDomain} is the only route to a verified one.
 */
export class DomainVerifier extends Context.Service<
  DomainVerifier,
  {
    readonly verify: (domain: string, token: string) => Effect.Effect<boolean, Errors.AuthError>;
  }
>()("@effect-auth/DomainVerifier") {}
