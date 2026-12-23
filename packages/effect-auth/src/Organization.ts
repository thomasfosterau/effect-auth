/**
 * Organizations: members with role-checked `"resource:action"` permissions,
 * invitations, teams, per-organization roles that replace the static ones,
 * deactivatable memberships and DNS-verified domains. The active organization
 * is a session attribute; authorize every request against the membership, never
 * the attribute.
 *
 * @module organization
 */

import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as Duration from "effect/Duration";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as R from "effect/Record";
import { Hex } from "effect/encoding";
import { Digest, SecureRandom } from "effect/crypto";
import { IdentifierStore } from "./Identifier.ts";
import { emailDomain, isManagedUser } from "./ManagedUser.ts";
import * as Errors from "./Errors.ts";
import { EmailPasswordStore } from "./email/EmailPassword.ts";
import { firstProofServices, proveAddress } from "./FirstProof.ts";
import { parsePermission, permissionMatches } from "./Permission.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import { SessionService } from "./SessionService.ts";
import { UserStore } from "./UserStore.ts";
import { tokenHasher, tokenMatcher } from "./TokenHash.ts";
import type * as Types from "./Types.ts";
import { normalizeDomain, normalizeEmail } from "./Normalize.ts";
import { lifetime } from "./Lifetime.ts";
import { ScimConnectionStore } from "./ScimConnectionStore.ts";
import { SsoProviderStore } from "./SsoProviderStore.ts";

/**
 * Organization error
 */
export class OrganizationError extends Schema.TaggedError<
  OrganizationError,
  { readonly brand: unique symbol }
>()("OrganizationError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/**
 * {@link OrganizationService}'s layer was built with a
 * {@link OrganizationConfig.creatorRole} other than the
 * {@link OrganizationOwnerRole} in the context. The build dies with it, since
 * deleting a user would otherwise guard a different role than organizations
 * give their creators.
 *
 * @since 0.9.0
 * @category errors
 */
export class OrganizationConfigError extends Schema.TaggedError<
  OrganizationConfigError,
  { readonly brand: unique symbol }
>()("OrganizationConfigError", {
  message: Schema.String,
}) {}

/**
 * An organization (team / tenant).
 */
export interface Organization {
  readonly id: string;
  readonly name: string;
  /** URL-friendly unique identifier */
  readonly slug: string;
  readonly logo?: string;
  /** Arbitrary app-specific metadata */
  readonly metadata: Types.JsonObject;
  /**
   * Role given to members added without an explicit one (direct
   * {@link OrganizationService.addMember}, JIT provisioning, SCIM). Absent
   * means `"member"`. Only owners may change it - see
   * {@link OrganizationService.setDefaultRole}.
   */
  readonly defaultRole?: string;
  /**
   * Whether a user signing in through SSO whose verified email domain matches
   * one of this organization's *verified* domains is added as a member
   * automatically. Absent means `false`: silent domain absorption is opt-in.
   */
  readonly jitProvisioning?: boolean;
  readonly createdAt: DateTime.Utc;
}

/**
 * Lifecycle states of a membership.
 *
 * An `inactive` member keeps its row (history, team memberships and the
 * restorable role survive) but is treated as a non-member by every
 * authorization question - see {@link isActiveMember}.
 */
export type MemberStatus = "active" | "inactive";

/**
 * A user's membership in an organization.
 */
export interface Member {
  readonly id: string;
  readonly organizationId: string;
  readonly userId: string;
  /** Role name, resolved against the configured role → permission map */
  readonly role: string;
  /**
   * Membership lifecycle state. Absent means `"active"`, so rows written
   * before member deactivation existed keep working unchanged.
   */
  readonly status?: MemberStatus;
  /**
   * The role the member held when they were deactivated, restored on
   * reactivation. Only set while `status` is `"inactive"`.
   */
  readonly previousRole?: string;
  readonly createdAt: DateTime.Utc;
}

/**
 * Whether a membership counts for authorization: `status` absent (the
 * historical shape) or `"active"`.
 */
export const isActiveMember = (member: Member): boolean => member.status !== "inactive";

/**
 * The refusal of an operation that needs `permission` in an organization. A
 * stranger, a deactivated member, a member without the permission and an id
 * that names no record get this same error, so the refusal never
 * confirms that an organization or a record exists.
 */
export const missingPermission = (permission: string): OrganizationError =>
  new OrganizationError({ message: `Missing permission '${permission}' in this organization` });

/**
 * The refusal of a member-only read. A stranger, a deactivated member and an
 * id that names no record get this same error.
 */
export const notAMember = (): OrganizationError =>
  new OrganizationError({ message: "You are not a member of this organization" });

/**
 * Lifecycle states of an invitation.
 */
export type InvitationStatus = "pending" | "accepted" | "rejected" | "canceled";

/**
 * An email invitation to join an organization.
 *
 * The invitation link carries a secret token: only the token's SHA-256
 * digest is stored, and presenting the token is what proves the invitee holds
 * the invited address. The id alone accepts nothing.
 */
export interface Invitation {
  readonly id: string;
  readonly organizationId: string;
  /** Normalized (trimmed, lowercased) invitee email */
  readonly email: string;
  /**
   * SHA-256 hex digest (`hashToken`) of the invitation's secret token. The
   * raw token reaches the invitee once, through
   * {@link OrganizationConfig.sendInvitationEmail}; a resend replaces it.
   */
  readonly tokenHash: string;
  /** Role the invitee receives upon acceptance */
  readonly role: string;
  readonly status: InvitationStatus;
  /**
   * User id of the member who issued the invitation, or last resent it. At
   * acceptance they must still hold `invitation:create` and be able to grant
   * {@link role}.
   */
  readonly inviterId: string;
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
  /**
   * When the invitation's latest email was sent; the
   * resend cooldown runs from it. Absent on rows written before it existed,
   * which read as {@link createdAt}.
   */
  readonly sentAt?: DateTime.Utc;
}

/**
 * A team: a named sub-group of an organization.
 *
 * Teams are managed with the organization-scoped `team:*` permissions; the
 * membership rows ({@link TeamMember}) deliberately carry no role of their own.
 */
export interface Team {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

/**
 * A user's membership in a team.
 *
 * Team membership is orthogonal to the organization role: it grants no
 * permissions by itself. The user is always also a {@link Member} of the
 * team's organization.
 */
export interface TeamMember {
  /** The membership's own id; the HTTP tier addresses it as `/team-members/:id`. */
  readonly id: string;
  readonly teamId: string;
  readonly userId: string;
  readonly createdAt: DateTime.Utc;
}

/**
 * A role defined at runtime by one organization (dynamic access control).
 *
 * An `OrgRole` **replaces** the static {@link OrganizationConfig.roles} entry
 * of the same name, for that organization only: permission resolution never
 * merges the two, so a tenant's role grants exactly the permissions it lists.
 * Permissions are `"resource:action"` strings and may use the `"*"` wildcard
 * (`"team:*"`, `"*:*"`), matched with `permissionMatches`.
 *
 * The protected owner role (`OrganizationOwnerRole`, default `owner`) can never
 * be redefined this way - see {@link OrganizationService.upsertOrgRole}.
 */
export interface OrgRole {
  /**
   * The definition's own id, kept when the role is redefined; the HTTP tier
   * addresses it as `/organization-roles/:id`.
   */
  readonly id: string;
  readonly organizationId: string;
  /** Role name, as it appears on a {@link Member} */
  readonly role: string;
  /** `"resource:action"` permission strings, `"*"` wildcards allowed */
  readonly permissions: ReadonlyArray<string>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

/**
 * How far along a domain claim is.
 *
 * `pending` - the claim exists but nothing has proved it yet; `verified` - the
 * organization has proved control (and only then does the domain carry any
 * authority, e.g. for JIT provisioning); `failed` - the last verification
 * attempt did not find the proof. A `failed` claim can be retried.
 */
export type DomainVerificationState = "pending" | "verified" | "failed";

/**
 * How a domain claim is proved.
 *
 * `dns` - a TXT record carrying {@link OrganizationDomain.verificationToken},
 * checked by a {@link DomainVerifier} the app provides; the only proof an
 * organization can offer for its own claim. `manual` - the application
 * operator attested the claim out of band
 * ({@link OrganizationService.attestDomain}); no organization member can make
 * or verify a `manual` claim.
 */
export type DomainVerificationStrategy = "dns" | "manual";

/**
 * An email domain claimed by an organization.
 *
 * An organization holds at most one claim per domain, and at most one claim
 * per domain is `verified` across all organizations. Several organizations
 * may hold unverified claims on the same domain, each with its own token:
 * whether another tenant claims a domain is never revealed to a tenant, and a
 * pending claim cannot squat a domain its real owner later proves.
 * Only the verified claim carries authority.
 */
export interface OrganizationDomain {
  readonly id: string;
  readonly organizationId: string;
  /** Normalized (trimmed, lowercased) domain, e.g. `"acme.test"` */
  readonly domain: string;
  readonly verificationState: DomainVerificationState;
  readonly verificationStrategy: DomainVerificationStrategy;
  /**
   * Random token the DNS TXT record must contain, generated server-side when
   * an organization adds the claim. Absent for `manual` claims.
   */
  readonly verificationToken?: string;
  readonly createdAt: DateTime.Utc;
  /**
   * Set when the claim reached `verified`. For a `manual`
   * claim this is when the operator attested it.
   */
  readonly verifiedAt?: DateTime.Utc;
  /**
   * Who attested a `manual` claim: the id of the platform admin whose
   * `POST /admin/organization-domains` attested it, or whatever the operator's
   * own tooling passed as {@link AttestDomainOptions.attestedBy}. Absent for
   * `dns` claims and for an attestation made without one.
   */
  readonly attestedBy?: string;
}

/**
 * What a DNS check found, for {@link OrganizationDomainStore}'s
 * `recordVerification`.
 *
 * @since 0.21.0
 * @category models
 */
export type DomainVerificationResult =
  | { readonly verificationState: "verified"; readonly verifiedAt: DateTime.Utc }
  | { readonly verificationState: "failed" };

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
     * ({@link OrganizationService.listDomainClaims}) reads it; index `domain`.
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
      Arr.findFirst(
        MutableHashMap.values(records),
        (record) => record.domain === domain && record.verificationState === "verified",
      ),
    ),
  listByOrganization: (organizationId) =>
    Effect.sync(() =>
      Arr.sort(
        Arr.fromIterable(MutableHashMap.values(records)).filter(
          (record) => record.organizationId === organizationId,
        ),
        Order.mapInput(DateTime.Order, (record: OrganizationDomain) => record.createdAt),
      ),
    ),
  listByDomain: (domain) =>
    Effect.sync(() =>
      Arr.sort(
        Arr.fromIterable(MutableHashMap.values(records)).filter(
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
 * {@link OrganizationService.attestDomain} is the only route to a verified one.
 */
export class DomainVerifier extends Context.Service<
  DomainVerifier,
  {
    readonly verify: (domain: string, token: string) => Effect.Effect<boolean, Errors.AuthError>;
  }
>()("@effect-auth/DomainVerifier") {}

/**
 * Default role → permission map, mirroring better-auth's built-in
 * organization roles. Permissions are `"resource:action"` strings.
 *
 * - `owner` - `"*:*"`, every permission: organization update/delete,
 *   member, invitation, domain and team management, `role:manage` for custom
 *   organization roles and the default role, and any application permission,
 *   so an owner can grant every custom role under the grant rule
 * - `admin` - member, invitation, domain and team management plus organization
 *   updates, but cannot delete the organization or manage custom roles
 * - `member` - read-only participant (no management permissions; may still
 *   read the organization's teams and domains)
 *
 * Override via {@link OrganizationConfig.roles}. A map that omits
 * `domain:manage` simply leaves domain management to nobody - resolution fails
 * closed, as it does for every other permission.
 */
export const defaultOrganizationRoles: NonNullable<OrganizationConfig["roles"]> = {
  owner: ["*:*"],
  admin: [
    "organization:update",
    "member:create",
    "member:update",
    "member:delete",
    "invitation:create",
    "invitation:cancel",
    "domain:manage",
    "team:create",
    "team:update",
    "team:delete",
    "team:manage-members",
  ],
  member: [],
};

/**
 * Storage interface for organizations, members, invitations, teams, and
 * custom organization roles. Implement with your preferred backend (SQL,
 * Redis, ...).
 *
 * Note: `deleteOrganization` should cascade - implementations are expected to
 * remove the organization's members, invitations, teams, team memberships,
 * and custom roles ({@link OrgRole}) as well. `deleteTeam` cascades too: it
 * must remove the team's team-member rows along with the team.
 *
 * Conventions: lookups answer `None` when the record does not exist, deletes
 * of unknown ids are no-ops, and failures are reported as `AuthError`.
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
>()("@effect-auth/OrganizationStore") {}

/**
 * The protected owner role of every organization: what
 * {@link OrganizationService} gives a creator and guards in its last-owner
 * checks, and what deleting a user reads to refuse removing an
 * organization's last owner. Provide it where both are built to change the
 * role for both.
 *
 * @since 0.9.0
 * @category references
 */
export const OrganizationOwnerRole: Context.Reference<string> = Context.Reference<string>(
  "@effect-auth/OrganizationOwnerRole",
  { defaultValue: () => "owner" },
);

/**
 * Organization service configuration.
 *
 * The limits (`organizationLimit`, `membershipLimit`,
 * `pendingInvitationLimit`) and the slug check read a count and then write, so
 * requests that run concurrently can each pass the same remaining slot: they
 * bound ordinary use, not a determined burst. The guarantee that holds under
 * concurrency is the store's unique `(organizationId, userId)` membership.
 */
export interface OrganizationConfig {
  /** Whether users may create organizations at all (default: true) */
  readonly allowUserToCreateOrganization?: boolean;
  /**
   * Maximum number of organizations a user may hold before creating another
   * (default: 5). Only memberships the user chose count: organizations they
   * own (hold the creator role in) or joined by accepting an invitation. A
   * membership someone else made for them (a managed user's direct add, JIT
   * provisioning, SCIM) does not, so nobody can fill another user's quota.
   */
  readonly organizationLimit?: number;
  /** Maximum number of members per organization (default: 100) */
  readonly membershipLimit?: number;
  /**
   * Maximum number of pending, unexpired invitations per organization
   * (default: 100). `inviteMember`, and a resend that revives an expired
   * invitation, refuse past it.
   */
  readonly pendingInvitationLimit?: number;
  /**
   * Minimum time in milliseconds between two invitation emails from one
   * organization to one address (default: 60 seconds; `0` turns it off).
   * It covers `resendInvitation` and a fresh `inviteMember` after a
   * cancellation alike; a send inside it fails with `ResendTooSoonError`.
   */
  readonly invitationResendCooldown?: Duration.Input;
  /** Invitation lifetime (a number is milliseconds; default `"48 hours"`) */
  readonly invitationExpiresIn?: Duration.Input;
  /**
   * Role assigned to the creator of an organization, and the protected owner
   * role of the last-owner safeguards.
   *
   * @deprecated Provide {@link OrganizationOwnerRole} instead, which user
   * deletion reads too. A value other than the reference's makes the layer
   * build die with {@link OrganizationConfigError}.
   */
  readonly creatorRole?: string;
  /**
   * Static role → permission map (default: {@link defaultOrganizationRoles}).
   * A per-organization {@link OrgRole} of the same name replaces the entry
   * here for that organization.
   *
   * A member grants a role (adds, invites or promotes someone to it) only
   * when their own role carries every permission that role carries.
   * The default owner role is `"*:*"`; a map that narrows it leaves owners
   * unable to hand out roles carrying what it omits.
   */
  readonly roles?: Record<string, ReadonlyArray<string>>;
  /**
   * Invitation email delivery. The email's link carries `delivery.token`,
   * the invitation's secret, which the invitee presents to accept or reject
   * it; the token is never stored and is handed to nothing else.
   * Without this callback no token can reach an invitee, so
   * `inviteMember` and `resendInvitation` refuse.
   */
  readonly sendInvitationEmail?: (
    delivery: InvitationDelivery,
  ) => Effect.Effect<void, OrganizationError>;
  /**
   * Called after a member is deactivated, with the updated (inactive)
   * membership.
   *
   * **Deliberate deviation from WorkOS:** deactivating a member there ends
   * that user's sessions. Here it does not, because a session is *app*-scoped
   * while a membership is *organization*-scoped: one user may belong to
   * several organizations, and revoking their sessions because one tenant
   * deactivated them would sign them out of the others too. Everything
   * organization-scoped is already denied the moment the row flips (every
   * permission check treats an inactive member as a non-member), so what
   * remains is an app-level policy question - single-tenant apps usually do
   * want the sign-out, multi-tenant ones usually do not. This hook is where
   * that policy goes: call
   * `sessionManager.invalidateUserSessions(member.userId)` from it if your app
   * wants WorkOS's behavior.
   *
   * Failures propagate to the caller of `deactivateMember` (the membership is
   * already stored by then), matching `sendInvitationEmail`.
   */
  readonly onMemberDeactivated?: (
    member: Member,
    organization: Organization,
  ) => Effect.Effect<void, OrganizationError>;
}

/**
 * Input for creating an organization
 */
export interface CreateOrganizationInput {
  readonly name: string;
  readonly slug: string;
  readonly logo?: string;
  readonly metadata?: Types.JsonObject;
}

/**
 * Partial update of an organization's fields
 */
export interface UpdateOrganizationInput {
  readonly name?: string;
  readonly slug?: string;
  readonly logo?: string;
  readonly metadata?: Types.JsonObject;
  /**
   * Turn JIT provisioning on or off. Gated on `organization:update` like the
   * rest of this input - the same tier that adds the verified domains JIT
   * acts on. The *role* JIT hands out stays owner-only
   * ({@link OrganizationService.setDefaultRole}).
   */
  readonly jitProvisioning?: boolean;
}

/**
 * Input for claiming an email domain for an organization
 */
export interface AddOrganizationDomainInput {
  /**
   * Domain to claim; normalized (trimmed, lowercased) before storage. The
   * claim is always proved through DNS: an organization cannot choose
   * `manual` attestation, which is the operator's
   * ({@link OrganizationService.attestDomain}).
   */
  readonly domain: string;
}

/**
 * Options for the operator's {@link OrganizationService.attestDomain}.
 */
export interface AttestDomainOptions {
  /**
   * Who is attesting, recorded on the claim as
   * {@link OrganizationDomain.attestedBy}: the platform admin's user id
   * over HTTP, or any identifier the operator's tooling uses for its
   * operators. Omitted, the claim records no attester.
   */
  readonly attestedBy?: string;
}

/**
 * Input for inviting a member by email
 */
export interface InviteMemberInput {
  readonly email: string;
  readonly role: string;
}

/**
 * What {@link OrganizationConfig.sendInvitationEmail} delivers: the stored
 * invitation, its organization, and the raw secret token for the link.
 */
export interface InvitationDelivery {
  readonly invitation: Invitation;
  readonly organization: Organization;
  /** The invitation's secret token (256 bits, base64url); put it in the link. */
  readonly token: string;
}

/**
 * The invitee's answer to an invitation: its id and, unless the user's
 * matching email identifier is verified, the secret token the invitation
 * email carried.
 */
export interface InvitationResponseInput {
  readonly invitationId: string;
  /**
   * The invitation email's secret token. Omit it to answer from a verified
   * matching email identifier (an in-app "pending invitations" list); an
   * unverified one needs the token, which is then its first proof.
   */
  readonly token?: string;
}

/**
 * Input for accepting an invitation.
 */
export interface AcceptInvitationInput extends InvitationResponseInput {
  /**
   * The stored id (the token's digest, as `validateSession` answers it) of
   * the session the acceptance arrives over. When the
   * token is the first proof of the invited address (the account's matching
   * email identifier is unverified), every other session of the account is
   * revoked and this one kept; without it, all are revoked.
   */
  readonly currentSessionId?: string;
}

/**
 * Input for creating a team
 */
export interface CreateTeamInput {
  readonly name: string;
}

/**
 * Partial update of a team's fields
 */
export interface UpdateTeamInput {
  readonly name?: string;
}

/**
 * Input for defining (or redefining) a custom organization role
 */
export interface UpsertOrgRoleInput {
  /** Role name; the protected owner role is rejected */
  readonly role: string;
  /** `"resource:action"` permission strings, `"*"` wildcards allowed */
  readonly permissions: ReadonlyArray<string>;
}

/**
 * An organization together with its member list
 */
export interface FullOrganization {
  readonly organization: Organization;
  readonly members: ReadonlyArray<Member>;
}

/**
 * What accepting an invitation answers: the membership it created and the
 * invitation as stored after the answer (status `accepted`). The invitation
 * comes back here because the invitee cannot read it through
 * `listInvitations`, which takes `invitation:create`.
 */
export interface AcceptedInvitation {
  readonly member: Member;
  readonly invitation: Invitation;
}

/**
 * Organization service
 */
export class OrganizationService extends Context.Service<
  OrganizationService,
  {
    /**
     * Create an organization. Enforces `allowUserToCreateOrganization`,
     * `organizationLimit` (organizations the user owns or joined by invitation)
     * and slug uniqueness. The creator becomes a member with the owner role (`OrganizationOwnerRole`).
     */
    readonly createOrganization: (
      userId: string,
      input: CreateOrganizationInput,
    ) => Effect.Effect<Organization, OrganizationError | Errors.AuthError>;

    /**
     * Update an organization's fields. Requires the `organization:update`
     * permission. Slug changes are checked for uniqueness.
     */
    readonly updateOrganization: (
      userId: string,
      organizationId: string,
      updates: UpdateOrganizationInput,
    ) => Effect.Effect<Organization, OrganizationError | Errors.AuthError>;

    /**
     * Delete an organization. Requires the `organization:delete` permission.
     * Its domain claims are released first (they are globally unique, so
     * leaving them behind would squat those domains forever), then its SSO
     * and SCIM connections are removed (when their stores are provided), so
     * no IdP keeps a binding to the deleted id; the store cascades members,
     * invitations, teams and custom roles.
     */
    readonly deleteOrganization: (
      userId: string,
      organizationId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Fetch an organization together with all of its members, as `actorId`.
     * Any active member may read it, as the team, domain and role listings:
     * the member list carries every member's user id and role. A
     * non-member (a deactivated member included) and an organization that
     * does not exist are refused with the same `OrganizationError`, so the
     * refusal does not tell which organization ids exist.
     */
    readonly getFullOrganization: (
      actorId: string,
      organizationId: string,
    ) => Effect.Effect<FullOrganization, OrganizationError | Errors.AuthError>;

    /**
     * The membership with this id, in whatever organization it belongs to;
     * `None` when there is none. No permission is checked: the id names the
     * row, and the operation applied to it (`updateMemberRole`,
     * `removeMember`, ...) decides whether the actor may act on it. A caller
     * that answers `None` differently from that operation's refusal confirms
     * which ids exist; the HTTP tier answers both alike.
     */
    readonly getMemberById: (
      memberId: string,
    ) => Effect.Effect<Option.Option<Member>, Errors.AuthError>;

    /**
     * The team membership with this id; `None` when there is none. No
     * permission is checked, as for {@link getMemberById}: the operation
     * applied to it (`removeTeamMember`) decides.
     */
    readonly getTeamMemberById: (
      teamMemberId: string,
    ) => Effect.Effect<Option.Option<TeamMember>, Errors.AuthError>;

    /**
     * The custom role definition with this id; `None` when there is none. No
     * permission is checked, as for {@link getMemberById}: the operation
     * applied to it (`upsertOrgRole`, `deleteOrgRole`) decides.
     */
    readonly getOrgRoleById: (
      orgRoleId: string,
    ) => Effect.Effect<Option.Option<OrgRole>, Errors.AuthError>;

    /**
     * The domain claim with this id; `None` when there is none. No permission
     * is checked, as for {@link getMemberById}: the operation applied to it
     * (`removeDomain`, `verifyDomain`) decides. Fails with an
     * `OrganizationError` when no {@link OrganizationDomainStore} is
     * configured.
     */
    readonly getDomainById: (
      domainId: string,
    ) => Effect.Effect<Option.Option<OrganizationDomain>, OrganizationError | Errors.AuthError>;

    /**
     * List the organizations a user is an active member of. A deactivated
     * membership is left out, since its holder may not read the organization
     * (`getFullOrganization`).
     */
    readonly listOrganizations: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Organization>, Errors.AuthError>;

    /**
     * Invite a user (by email) to the organization. Requires the
     * `invitation:create` permission, a `role` the organization defines, and
     * that the inviter holds every permission that role carries (no granting
     * beyond your own permissions). Rejects duplicate pending invitations for
     * the same email + organization and enforces `membershipLimit` and
     * `pendingInvitationLimit`. Fails with `ResendTooSoonError` inside
     * `invitationResendCooldown` of the organization's last email to the
     * address. Mints the invitation's secret token, stores its digest and
     * hands the raw token to `sendInvitationEmail`, which must be configured.
     */
    readonly inviteMember: (
      inviterId: string,
      organizationId: string,
      input: InviteMemberInput,
    ) => Effect.Effect<
      Invitation,
      OrganizationError | Errors.ResendTooSoonError | Errors.AuthError
    >;

    /**
     * Accept a pending invitation with the secret token its email carried,
     * or by id alone from a verified matching email identifier:
     * the invitation must be pending and unexpired, a token must
     * match its digest (a wrong token answers "Invitation not found"), and it
     * must be addressed to one of the user's email identifiers (without a
     * token, a verified one; anyone else is told "Invitation not found").
     * Its inviter must still be an active member holding `invitation:create`
     * and every permission of the invitation's role, so an invitation does
     * not outlive its inviter's demotion or removal.
     * Creates the membership and marks the invitation accepted.
     *
     * The token proves the address, so acceptance works for apps that run
     * without email verification. When the matching identifier is not
     * verified yet, the token is its first proof: like a magic link or an
     * email OTP, the account's password is cleared and its other
     * sessions are revoked (all of them without `currentSessionId`) before
     * the identifier is marked verified, so whoever signed up with the
     * address unproven no longer holds the account.
     *
     * Answers the new membership with the accepted invitation.
     */
    readonly acceptInvitation: (
      userId: string,
      input: AcceptInvitationInput,
    ) => Effect.Effect<AcceptedInvitation, OrganizationError | Errors.AuthError>;

    /**
     * Reject a pending invitation addressed to one of the user's email
     * identifiers, with the secret token its email carried or, without one,
     * from a verified matching identifier: declining is the addressee's act
     * too, so the id alone rejects nothing for anyone else.
     */
    readonly rejectInvitation: (
      userId: string,
      input: InvitationResponseInput,
    ) => Effect.Effect<Invitation, OrganizationError | Errors.AuthError>;

    /**
     * Cancel a pending invitation. The canceler needs the `invitation:cancel`
     * permission in the invitation's organization, checked before anything
     * else: an unknown id, a stranger and a member without it get the
     * same `OrganizationError`, and only a permitted member learns that the
     * invitation is no longer pending.
     */
    readonly cancelInvitation: (
      cancelerId: string,
      invitationId: string,
    ) => Effect.Effect<Invitation, OrganizationError | Errors.AuthError>;

    /**
     * List all invitations for an organization (any status). Requires the
     * `invitation:create` permission, as issuing one does: the list
     * carries every invitee's email, role and inviter. A non-member, a
     * member without the permission and an organization that does not exist
     * are refused with the same `OrganizationError`, so the refusal does not
     * tell which organization ids exist.
     */
    readonly listInvitations: (
      actorId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, OrganizationError | Errors.AuthError>;

    /**
     * List pending, unexpired invitations addressed to an email.
     */
    readonly listUserInvitations: (
      email: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, Errors.AuthError>;

    /**
     * List the pending, unexpired invitations addressed to `userId`'s own
     * *verified* email identifiers: what an in-app "pending
     * invitations" list shows, and exactly the invitations the user may
     * answer by id without the emailed token. An unverified email
     * identifier contributes nothing, since holding it proves nothing about
     * the address; its invitations stay reachable through the emailed link.
     * Invitations are returned as stored, `tokenHash` included: the HTTP tier
     * never puts the digest on the wire.
     */
    readonly listInvitationsForUser: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Invitation>, Errors.AuthError>;

    /**
     * Resend a pending invitation: the same row and id, a fresh secret token
     * (the link sent earlier stops working), its `expiresAt` pushed out by the
     * configured invitation TTL from now, and `sendInvitationEmail` invoked
     * again. Requires the `invitation:create` permission, like issuing one,
     * checked before anything else: an unknown id, a stranger and a
     * member without it get the same `OrganizationError`. A permitted member's
     * accepted, rejected or canceled invitation is refused with an
     * `OrganizationError` rather than silently re-issued. The actor must hold
     * every permission of the invitation's role and becomes its `inviterId`;
     * reviving an expired invitation counts against `pendingInvitationLimit`,
     * and a resend inside `invitationResendCooldown` fails with
     * `ResendTooSoonError`.
     */
    readonly resendInvitation: (
      actorId: string,
      invitationId: string,
    ) => Effect.Effect<
      Invitation,
      OrganizationError | Errors.ResendTooSoonError | Errors.AuthError
    >;

    /**
     * Add a user to the organization directly (no invitation). Requires the
     * `member:create` permission and enforces `membershipLimit`. Omitting
     * `role` uses the organization's `defaultRole` (default `"member"`). The
     * role (named or default) must be defined, and the actor must hold every
     * permission it carries.
     *
     * Only a user the organization manages (`ManagedUser.isManagedUser`:
     * provisioned by one of its SSO or SCIM connections, or with a primary
     * email on one of its verified domains) can be added this way; anyone
     * else joins by invitation. An unknown user id gets the same refusal.
     */
    readonly addMember: (
      actorId: string,
      organizationId: string,
      userId: string,
      role?: string,
    ) => Effect.Effect<Member, OrganizationError | Errors.AuthError>;

    /**
     * Leave an organization: the user removes their own membership, active
     * or not, with no permission needed. The last active owner cannot leave;
     * they transfer ownership or delete the organization instead. A user with
     * no membership is refused as `notAMember()`. Cascades to the
     * organization's teams, as `removeMember` does.
     */
    readonly leaveOrganization: (
      userId: string,
      organizationId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Remove a member. Requires the `member:delete` permission and that the
     * actor holds every permission the member's role carries. An owner
     * can only be removed by another owner, and the last owner can never be
     * removed. Cascades: the member's memberships in the organization's teams
     * are removed as well.
     */
    readonly removeMember: (
      actorId: string,
      organizationId: string,
      memberUserId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Change a member's role. Requires the `member:update` permission, a
     * `role` the organization defines, and that the actor holds every
     * permission of both the member's current role and the new one:
     * an admin can neither promote anyone, themselves included, to owner nor
     * demote an owner. The last active owner cannot be demoted, and an inactive member's role is not
     * editable - reactivate them first, or the restore would overwrite the
     * change.
     */
    readonly updateMemberRole: (
      actorId: string,
      organizationId: string,
      memberUserId: string,
      role: string,
    ) => Effect.Effect<Member, OrganizationError | Errors.AuthError>;

    /**
     * Suspend a membership without deleting it. Requires the `member:update`
     * permission and that the actor holds every permission the member's role
     * carries; an owner may only be deactivated by another owner, and
     * the last active owner never can.
     *
     * The row survives (history, team memberships and the member's role, kept
     * in `previousRole`), the member is demoted to the organization's
     * `defaultRole` so nothing reading `member.role` directly - the entity
     * projection, your own dashboards - still sees a privileged role, and
     * every permission check in this organization now denies them.
     * Application sessions are deliberately *not* revoked; see
     * {@link OrganizationConfig.onMemberDeactivated}.
     */
    readonly deactivateMember: (
      actorId: string,
      organizationId: string,
      memberUserId: string,
    ) => Effect.Effect<Member, OrganizationError | Errors.AuthError>;

    /**
     * Restore a deactivated membership, putting back the role it held when it
     * was deactivated. Requires the `member:update` permission and that the
     * actor holds every permission of the role it restores, so only
     * someone holding what the owner role carries brings back an owner. No capacity
     * check: the row never stopped occupying a seat, so reactivating it adds
     * nothing to `membershipLimit`.
     */
    readonly reactivateMember: (
      actorId: string,
      organizationId: string,
      memberUserId: string,
    ) => Effect.Effect<Member, OrganizationError | Errors.AuthError>;

    /**
     * Set the role new members receive when none is given (direct
     * `addMember`, JIT provisioning, SCIM). Requires the `role:manage`
     * permission - owner-only by default, matching custom-role management -
     * and the role must exist in the organization's role set (a custom
     * {@link OrgRole} or an entry of the static `config.roles` map).
     */
    readonly setDefaultRole: (
      actorUserId: string,
      organizationId: string,
      role: string,
    ) => Effect.Effect<Organization, OrganizationError | Errors.AuthError>;

    /**
     * List an organization's claimed email domains. Any member may do so.
     */
    readonly listDomains: (
      actorUserId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<OrganizationDomain>, OrganizationError | Errors.AuthError>;

    /**
     * Claim an email domain for the organization. Requires the
     * `domain:manage` permission. The claim starts `pending` with the `dns`
     * strategy, and a random verification token is generated server-side to
     * publish as a TXT record. A domain this organization already claims is
     * refused; other organizations' claims are not consulted, so the answer
     * never reveals one (only one claim per domain becomes verified, see
     * {@link verifyDomain}).
     */
    readonly addDomain: (
      actorUserId: string,
      organizationId: string,
      input: AddOrganizationDomainInput,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * Release a domain claim. Requires the `domain:manage` permission.
     * Releasing an unknown id is refused (the id is scoped to the
     * organization, so a wrong one is a mistake, not a no-op).
     */
    readonly removeDomain: (
      actorUserId: string,
      organizationId: string,
      domainId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Attempt to verify a domain claim through DNS. Requires the
     * `domain:manage` permission, which is never itself the proof.
     *
     * Asks the ambient {@link DomainVerifier} whether the domain publishes the
     * claim's token; without that service the call fails. A failed DNS check
     * answers with the claim in state `"failed"` (retryable) rather than an
     * error - "the record is not there yet" is an outcome, not a fault. A
     * passed check is refused while another organization holds the verified
     * claim on the domain (only the domain's controller learns of it). An
     * unverified `manual` claim is refused: only the operator attests one
     * ({@link attestDomain}).
     */
    readonly verifyDomain: (
      actorUserId: string,
      organizationId: string,
      domainId: string,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * The application operator's attestation that `organizationId` controls
     * `domain`, made after checking ownership out of band. No actor and
     * no organization permission is involved: this is a server-side call for
     * the operator's own tooling, or the platform-admin endpoint
     * `POST /admin/organization-domains` (admin-gated). Never expose it
     * on a route an organization member can reach.
     *
     * Answers the organization's claim on the domain, now `verified` with the
     * `manual` strategy: its existing claim is attested in place (keeping its
     * id and dropping its DNS token), or a new one is created. The claim
     * records the attestation time as `verifiedAt` and `options.attestedBy`,
     * when given, as {@link OrganizationDomain.attestedBy}. A claim
     * already verified is answered unchanged, its attester included. Refused
     * for an unknown organization, an invalid domain, a domain another
     * organization holds verified (release that claim first with
     * {@link releaseDomain}), or when no {@link OrganizationDomainStore} is
     * configured.
     */
    readonly attestDomain: (
      organizationId: string,
      domain: string,
      options?: AttestDomainOptions,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * The application operator's release of `organizationId`'s claim on
     * `domain`, whatever its state, for disputes: releasing a verified
     * claim frees the domain for another organization to prove or be attested
     * for. Like {@link attestDomain}, a server-side call with no actor and no
     * organization permission, also reached through the platform-admin
     * endpoint `DELETE /admin/organization-domains/:id`; never expose it on a
     * route an organization member can reach (a tenant releases its own claim
     * with {@link removeDomain}).
     *
     * Answers the released claim. Refused for an unknown organization, an
     * invalid domain, a domain the organization holds no claim on, or when no
     * {@link OrganizationDomainStore} is configured.
     */
    readonly releaseDomain: (
      organizationId: string,
      domain: string,
    ) => Effect.Effect<OrganizationDomain, OrganizationError | Errors.AuthError>;

    /**
     * The application operator's lookup of every claim on `domain`, across
     * every organization and in any state, oldest first: what a dispute
     * needs to find the claim to {@link releaseDomain}. Like
     * {@link attestDomain}, a server-side call with no actor and no
     * organization permission, also reached through the platform-admin
     * endpoint `GET /admin/organization-domains?filter[domain]=`; never expose
     * it on a route an organization member can reach, since it reveals
     * other tenants' claims.
     *
     * Refused for an invalid domain, or when no
     * {@link OrganizationDomainStore} is configured.
     */
    readonly listDomainClaims: (
      domain: string,
    ) => Effect.Effect<ReadonlyArray<OrganizationDomain>, OrganizationError | Errors.AuthError>;

    /**
     * Just-in-time membership for an SSO sign-in: if `email`'s domain is a
     * *verified* domain of an organization with `jitProvisioning` enabled and
     * the user is not a member yet, add them as an active member with that
     * organization's `defaultRole`.
     *
     * Answers the new membership, or `None` when nothing applies (no matching
     * domain, the claim is not verified, JIT is off, the user is already a
     * member, or no {@link OrganizationDomainStore} is configured). Only a
     * DNS-verified or operator-attested claim counts. Callers must only pass
     * addresses whose ownership has been proved - this is what turns a domain
     * claim into membership.
     */
    readonly provisionJitMembership: (
      userId: string,
      email: string,
    ) => Effect.Effect<Option.Option<Member>, OrganizationError | Errors.AuthError>;

    /**
     * Create a team inside an organization. Requires the `team:create`
     * permission.
     */
    readonly createTeam: (
      actorUserId: string,
      organizationId: string,
      input: CreateTeamInput,
    ) => Effect.Effect<Team, OrganizationError | Errors.AuthError>;

    /**
     * Rename a team. Requires the `team:update` permission in the team's
     * organization. As in every team operation, an unknown team id is refused
     * with the same `OrganizationError` a stranger and a member without the
     * permission get.
     */
    readonly updateTeam: (
      actorUserId: string,
      teamId: string,
      input: UpdateTeamInput,
    ) => Effect.Effect<Team, OrganizationError | Errors.AuthError>;

    /**
     * Delete a team, along with its memberships. Requires the `team:delete`
     * permission in the team's organization.
     */
    readonly deleteTeam: (
      actorUserId: string,
      teamId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Add a user to a team. Requires the `team:manage-members` permission in
     * the team's organization. The target user must already be a member of
     * that organization, and must not already be in the team.
     */
    readonly addTeamMember: (
      actorUserId: string,
      teamId: string,
      memberUserId: string,
    ) => Effect.Effect<TeamMember, OrganizationError | Errors.AuthError>;

    /**
     * Remove a user from a team. Requires the `team:manage-members` permission
     * in the team's organization.
     */
    readonly removeTeamMember: (
      actorUserId: string,
      teamId: string,
      memberUserId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * List an organization's teams. Any member of the organization may do so.
     */
    readonly listTeams: (
      actorUserId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<Team>, OrganizationError | Errors.AuthError>;

    /**
     * List a team's members. Any active member of the team's organization may
     * do so; a stranger and an unknown team id get the same `OrganizationError`.
     */
    readonly listTeamMembers: (
      actorUserId: string,
      teamId: string,
    ) => Effect.Effect<ReadonlyArray<TeamMember>, OrganizationError | Errors.AuthError>;

    /**
     * List the organization's teams a given user belongs to. Any member of the
     * organization may do so.
     */
    readonly listTeamsForMember: (
      actorUserId: string,
      organizationId: string,
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Team>, OrganizationError | Errors.AuthError>;

    /**
     * Define or redefine a custom role for the organization. Requires the
     * `role:manage` permission (owner-only by default).
     *
     * The definition *replaces* the static `config.roles` entry of the same
     * name for this organization, and takes effect immediately for every
     * member holding the role. Redefining the protected owner role
     * (`OrganizationOwnerRole`, default `owner`) is refused with an
     * `OrganizationError`: owner semantics stay static, so a tenant can never
     * lock itself out of role management.
     *
     * The grant rule applies: the actor's role must carry every
     * permission in the new definition and every permission the name
     * resolves to now (its custom definition, else its static entry), and an
     * actor may not redefine their own role.
     */
    readonly upsertOrgRole: (
      actorUserId: string,
      organizationId: string,
      input: UpsertOrgRoleInput,
    ) => Effect.Effect<OrgRole, OrganizationError | Errors.AuthError>;

    /**
     * Remove a custom role definition, falling back to the static
     * `config.roles` entry (if any) for members still holding the role.
     * Requires the `role:manage` permission; deleting the protected owner
     * role is refused, and deleting a role that was never defined is a no-op.
     * The grant rule applies: the actor's role must carry every
     * permission the definition held and every permission of the static
     * entry it falls back to, and an actor may not delete their own role.
     */
    readonly deleteOrgRole: (
      actorUserId: string,
      organizationId: string,
      role: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * List the organization's custom role definitions. Any member of the
     * organization may do so.
     */
    readonly listOrgRoles: (
      actorUserId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<OrgRole>, OrganizationError | Errors.AuthError>;

    /**
     * Whether the user's role in the organization grants the given
     * `"resource:action"` permission - resolved against the organization's
     * custom {@link OrgRole} first, then the static `config.roles` map, and
     * denied when neither defines the role. Non-members - and *inactive*
     * members, which every authorization path treats as non-members - simply
     * get `false`.
     */
    readonly checkPermission: (
      userId: string,
      organizationId: string,
      permission: string,
    ) => Effect.Effect<boolean, Errors.AuthError>;

    /**
     * Like {@link checkPermission} but fails with `OrganizationError` when the
     * permission is not granted.
     */
    readonly requirePermission: (
      userId: string,
      organizationId: string,
      permission: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Fail with `OrganizationError` unless the user is an active member of the
     * organization (any role), the check every member-only read makes. A
     * non-member, a deactivated member and an organization that does not
     * exist are refused alike.
     */
    readonly requireMembership: (
      userId: string,
      organizationId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;
  }
>()("@effect-auth/OrganizationService") {
  /**
   * Construct a Layer providing this service.
   *
   * Requires `OrganizationStore`, `IdentifierStore`, `EmailPasswordStore`,
   * `SessionService` and `UserStore`: accepting an invitation is a first proof
   * of the invited address, which clears an unproven account's password,
   * credentials and sessions, and `addMember` reads the user it adds to
   * check the organization manages them.
   */
  static readonly layer = (config: OrganizationConfig = {}) =>
    Layer.effect(OrganizationService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Delete a membership and its team memberships in the organization.
 *
 * @internal
 */
export const deleteMembershipFrom = (
  store: Pick<
    typeof OrganizationStore.Service,
    "deleteMember" | "listTeamsForMember" | "removeTeamMember"
  >,
  member: Member,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.gen(function* () {
    yield* store.deleteMember(member.id);
    // Cascade: leaving the organization also leaves all of its teams.
    const teams = yield* store.listTeamsForMember(member.organizationId, member.userId);
    return yield* Effect.forEach(teams, (team) => store.removeTeamMember(team.id, member.userId), {
      concurrency: 1,
      discard: true,
    });
  });

/** `input`, normalized, or a refusal when it is not a plausible domain. */
const validDomain = (input: string): Effect.Effect<string, OrganizationError> => {
  const domain = normalizeDomain(input);
  return domain === "" || domain.includes("@") || !domain.includes(".")
    ? Effect.fail(new OrganizationError({ message: `'${input}' is not a valid domain` }))
    : Effect.succeed(domain);
};

/**
 * Refuse a custom-role write against the actor's own role: a
 * `role:manage` holder never widens, narrows or removes what it acts with.
 */
const ensureNotOwnRole = (
  actor: Member,
  role: string,
  verb: "redefine" | "delete",
): Effect.Effect<void, OrganizationError> =>
  actor.role === role
    ? Effect.fail(new OrganizationError({ message: `You cannot ${verb} your own role` }))
    : Effect.void;

/**
 * Whether one granted permission string satisfies a requested one.
 *
 * Exact equality first - that is the historical behavior of the static
 * role map, and the only thing a string without a `:` separator can
 * support - then `"*"` wildcard matching via `permissionMatches`, so
 * `"team:*"` covers `"team:create"` exactly as an admin grant does.
 * Unparseable grants never match anything but themselves.
 */
const grantSatisfies = (granted: string, requested: string): boolean => {
  if (granted === requested) return true;
  return Result.getOrElse(
    Result.flatMap(parsePermission(granted), (grant) =>
      Result.map(parsePermission(requested), (request) => permissionMatches(grant, request)),
    ),
    () => false,
  );
};

/** The role new members get when the caller names none. */
const defaultRoleOf = (organization: Organization): string => organization.defaultRole ?? "member";

/**
 * Create an organization service
 */
export const make = (
  config: OrganizationConfig = {},
): Effect.Effect<
  typeof OrganizationService.Service,
  never,
  | OrganizationStore
  | IdentifierStore
  | EmailPasswordStore
  | SessionService
  | UserStore
  | SecureRandom.SecureRandom
  | Digest.Digest
> =>
  Effect.gen(function* () {
    const allowUserToCreateOrganization = config.allowUserToCreateOrganization ?? true;
    const organizationLimit = config.organizationLimit ?? 5;
    const membershipLimit = config.membershipLimit ?? 100;
    const pendingInvitationLimit = config.pendingInvitationLimit ?? 100;
    const invitationResendCooldown = yield* lifetime(
      "OrganizationConfig.invitationResendCooldown",
      "1 minute",
      config.invitationResendCooldown,
      { allowZero: true },
    );
    const invitationExpiresIn = yield* lifetime(
      "OrganizationConfig.invitationExpiresIn",
      "48 hours",
      config.invitationExpiresIn,
    );
    const creatorRole = yield* OrganizationOwnerRole;
    if (config.creatorRole !== undefined && config.creatorRole !== creatorRole) {
      return yield* Effect.die(
        new OrganizationConfigError({
          message: `OrganizationConfig.creatorRole is '${config.creatorRole}' but OrganizationOwnerRole is '${creatorRole}'; provide OrganizationOwnerRole instead, so deleting a user guards the same owner role`,
        }),
      );
    }
    const roles = config.roles ?? defaultOrganizationRoles;
    // A role name is caller input: read only the record's own keys, so a role
    // named `constructor` or `__proto__` is unknown rather than a prototype
    // member.
    const staticRolePermissions = (role: string): Option.Option<ReadonlyArray<string>> =>
      R.get(roles, role);

    const store = yield* OrganizationStore;
    const hashToken = yield* tokenHasher;
    const matchesToken = yield* tokenMatcher;
    const identifiers = yield* IdentifierStore;
    const passwords = yield* EmailPasswordStore;
    const sessions = yield* SessionService;
    const users = yield* UserStore;
    const firstProof = yield* firstProofServices({ identifiers, passwords, sessions });
    const crypto = yield* SecureRandom.SecureRandom;

    /**
     * Domains are an optional half of the module: resolved from ambient
     * context so apps that never claim one implement no extra store. Every
     * domain path goes through {@link requireDomainStore}, which explains the
     * absence rather than failing obscurely.
     */
    const domainStoreOption = yield* Effect.serviceOption(OrganizationDomainStore);
    const domainVerifierOption = yield* Effect.serviceOption(DomainVerifier);
    const ssoProviderStoreOption = yield* Effect.serviceOption(SsoProviderStore);
    const scimConnectionStoreOption = yield* Effect.serviceOption(ScimConnectionStore);

    /** Generate a random identifier for the module's records. */
    const generateId = (): Effect.Effect<string> =>
      crypto.randomBytes(16).pipe(Effect.map(Hex.encode));

    /**
     * The invitations addressed to exactly `email`. A store that compares
     * loosely (a MySQL `_ai_ci` collation) returns `josé@…`'s for `jose@…`;
     * those are another address's, so they are dropped here, as
     * `lookupIdentifier` drops a loose identifier match.
     */
    const invitationsTo = (email: string) =>
      Effect.map(store.listInvitationsByEmail(email), (invitations) =>
        invitations.filter((invitation) => invitation.email === email),
      );

    /**
     * The organization's custom definition of exactly `role`, never one a
     * loosely comparing store matched (`Owner` or `owner ` for `owner`).
     */
    const customRole = (organizationId: string, role: string) =>
      Effect.map(
        store.getOrgRole(organizationId, role),
        Option.filter((found) => found.role === role),
      );

    /**
     * The permissions a role name resolves to in an organization: the custom
     * {@link OrgRole} when one exists (it *replaces* the static entry - no
     * merging), else the static `config.roles` entry, else `None` for an
     * unknown role (fail closed: no permissions at all).
     */
    const resolveRolePermissions = (
      organizationId: string,
      role: string,
    ): Effect.Effect<Option.Option<ReadonlyArray<string>>, Errors.AuthError> =>
      Effect.gen(function* () {
        const custom = yield* customRole(organizationId, role);
        if (Option.isSome(custom)) return Option.some(custom.value.permissions);
        return staticRolePermissions(role);
      });

    /** Whether a member's role grants a `"resource:action"` permission. */
    const roleHasPermission = (
      organizationId: string,
      role: string,
      permission: string,
    ): Effect.Effect<boolean, Errors.AuthError> =>
      Effect.map(
        resolveRolePermissions(organizationId, role),
        Option.exists((permissions) =>
          permissions.some((granted) => grantSatisfies(granted, permission)),
        ),
      );

    /**
     * The permissions a role carries, failing for a role nothing defines: a
     * role string no {@link OrgRole} or `config.roles` entry resolves is never
     * stored on a membership or an invitation, nor made the default.
     */
    const requireDefinedRole = (organizationId: string, role: string) =>
      resolveRolePermissions(organizationId, role).pipe(
        Effect.flatMap((permissions) =>
          Effect.mapError(
            Effect.fromOption(permissions),
            () =>
              new OrganizationError({
                message: `Role '${role}' is not defined for this organization`,
              }),
          ),
        ),
      );

    /**
     * No granting beyond your own permissions: refuse unless the
     * actor's role grants every one of `permissions`, the permissions some
     * role carries. `subject` names that role in the refusal.
     */
    const requireHoldsAll = (
      organizationId: string,
      actor: Member,
      permissions: ReadonlyArray<string>,
      subject: string,
    ) =>
      Effect.gen(function* () {
        const held = Option.getOrElse(
          yield* resolveRolePermissions(organizationId, actor.role),
          () => [],
        );
        const unheld = Arr.findFirst(
          permissions,
          (permission) => !held.some((granted) => grantSatisfies(granted, permission)),
        );
        if (Option.isSome(unheld)) {
          return yield* new OrganizationError({
            message: `${subject} carries '${unheld.value}', which your role does not grant`,
          });
        }
        return yield* Effect.void;
      });

    /**
     * Refuse to hand out `role` (on a membership or an invitation) unless it
     * is defined and the actor holds every permission it carries: the owner
     * role and custom roles alike.
     */
    const requireGrantable = (organizationId: string, actor: Member, role: string) =>
      Effect.flatMap(requireDefinedRole(organizationId, role), (permissions) =>
        requireHoldsAll(organizationId, actor, permissions, `The '${role}' role`),
      );

    /**
     * Refuse unless the actor holds every permission `role` resolves to now;
     * `subject` names it in the refusal. A role nothing defines carries no
     * permissions, so it never blocks.
     */
    const requireHoldsResolved = (
      organizationId: string,
      actor: Member,
      role: string,
      subject: string,
    ) =>
      Effect.flatMap(resolveRolePermissions(organizationId, role), (permissions) =>
        requireHoldsAll(
          organizationId,
          actor,
          Option.getOrElse(permissions, () => []),
          subject,
        ),
      );

    /**
     * Refuse to act on a member (change, deactivate, reactivate or remove
     * them) unless the actor holds every permission `role` carries: the
     * member's current role, or the `previousRole` a reactivation restores.
     */
    const requireOutranks = (organizationId: string, actor: Member, role: string) =>
      requireHoldsResolved(organizationId, actor, role, `This member's '${role}' role`);

    /**
     * Refuse to redefine or delete `role` unless the actor holds every
     * permission it currently resolves to, custom or static: a
     * custom-role write takes those away from every member holding it.
     */
    const requireHoldsCurrent = (organizationId: string, actor: Member, role: string) =>
      requireHoldsResolved(organizationId, actor, role, `The '${role}' role currently`);

    /** Load an organization, failing when it does not exist. */
    const getOrganizationOrFail = (organizationId: string) =>
      Effect.gen(function* () {
        const foundOrganization = yield* store.getOrganizationById(organizationId);
        if (Option.isNone(foundOrganization)) {
          return yield* new OrganizationError({ message: "Organization not found" });
        }
        const organization = foundOrganization.value;
        return organization;
      });

    /**
     * The actor's membership *for authorization purposes*: the row only counts
     * while it is active, so a deactivated member is indistinguishable from a
     * stranger everywhere a permission is decided.
     */
    const getActiveMember = (organizationId: string, userId: string) =>
      Effect.map(store.getMember(organizationId, userId), Option.filter(isActiveMember));

    /**
     * Resolve the actor's membership and enforce a permission, returning the
     * membership so callers can inspect the actor's role.
     */
    /** Remove the organization's SSO and SCIM connections, where those stores are provided. */
    const removeConnections = Effect.fn("OrganizationService.removeConnections")(function* (
      organizationId: string,
    ) {
      if (Option.isSome(ssoProviderStoreOption)) {
        const providers = yield* ssoProviderStoreOption.value.list;
        yield* Effect.forEach(
          Arr.filter(providers, (provider) => provider.organizationId === organizationId),
          (provider) => ssoProviderStoreOption.value.delete(provider.id),
          { concurrency: 1, discard: true },
        );
      }
      if (Option.isSome(scimConnectionStoreOption)) {
        const connections =
          yield* scimConnectionStoreOption.value.listByOrganization(organizationId);
        yield* Effect.forEach(
          connections,
          (connection) => scimConnectionStoreOption.value.delete(connection.id),
          { concurrency: 1, discard: true },
        );
      }
    });

    const requireMemberPermission = (userId: string, organizationId: string, permission: string) =>
      Effect.gen(function* () {
        const member = yield* getActiveMember(organizationId, userId);
        if (Option.isNone(member)) return yield* missingPermission(permission);
        if (!(yield* roleHasPermission(organizationId, member.value.role, permission))) {
          return yield* missingPermission(permission);
        }
        return member.value;
      });

    /**
     * Resolve the actor's membership without requiring any permission - used
     * by the read-only team/domain/role listings, which any organization
     * member may call. Inactive members are not members here either.
     */
    const requireMembership = (userId: string, organizationId: string) =>
      Effect.gen(function* () {
        const member = yield* getActiveMember(organizationId, userId);
        if (Option.isNone(member)) return yield* notAMember();
        return member.value;
      });

    /** Resolve the domain store, explaining its absence when it is not wired. */
    const requireDomainStore = Effect.fn("requireDomainStore")(function* () {
      if (Option.isNone(domainStoreOption)) {
        return yield* new OrganizationError({
          message: "Organization domains are not enabled: provide an OrganizationDomainStore layer",
        });
      }
      return domainStoreOption.value;
    });

    /**
     * Load a team, failing with `refusal` when it does not exist: the error
     * the caller's check gives a stranger, so an unknown team id and another
     * tenant's team are refused alike.
     */
    const getTeamOr = (teamId: string, refusal: OrganizationError) =>
      Effect.gen(function* () {
        const foundTeam = yield* store.getTeam(teamId);
        if (Option.isNone(foundTeam)) return yield* refusal;
        const team = foundTeam.value;
        return team;
      });

    /**
     * Load a team and enforce a permission in *its* organization, returning the
     * team so callers can use its `organizationId`. An unknown team id gets
     * the refusal a stranger or a member without the permission gets.
     */
    const requireTeamPermission = (userId: string, teamId: string, permission: string) =>
      Effect.gen(function* () {
        const team = yield* getTeamOr(teamId, missingPermission(permission));
        yield* requireMemberPermission(userId, team.organizationId, permission);
        return team;
      });

    /** Enforce the per-organization membership limit before adding a member. */
    const ensureMembershipCapacity = (organizationId: string) =>
      Effect.gen(function* () {
        const count = yield* store.countMembersByOrganization(organizationId);
        if (count >= membershipLimit) {
          return yield* new OrganizationError({
            message: "Organization has reached its membership limit",
          });
        }
        return yield* Effect.void;
      });

    /** Enforce the per-organization cap on pending, unexpired invitations. */
    const ensureInvitationCapacity = (organizationId: string, now: DateTime.Utc) =>
      Effect.gen(function* () {
        const invitations = yield* store.listInvitationsByOrganization(organizationId);
        const pending = Arr.filter(
          invitations,
          (invitation) =>
            invitation.status === "pending" && DateTime.isGreaterThan(invitation.expiresAt, now),
        );
        if (pending.length >= pendingInvitationLimit) {
          return yield* new OrganizationError({
            message: "Organization has reached its pending invitation limit",
          });
        }
        return yield* Effect.void;
      });

    /**
     * Refuse an invitation email sent inside `invitationResendCooldown` of
     * the organization's last one to the address, whatever that invitation's
     * status, so cancelling and re-inviting does not bypass it.
     */
    const ensureInvitationCooldown = (
      invitations: ReadonlyArray<Invitation>,
      organizationId: string,
      now: DateTime.Utc,
    ) => {
      const lastSent = Arr.reduce(invitations, Number.NEGATIVE_INFINITY, (latest, invitation) =>
        invitation.organizationId === organizationId
          ? Math.max(latest, DateTime.toEpochMillis(invitation.sentAt ?? invitation.createdAt))
          : latest,
      );
      const wait = lastSent + invitationResendCooldown - DateTime.toEpochMillis(now);
      return invitationResendCooldown > 0 && wait > 0
        ? Effect.fail(
            new Errors.ResendTooSoonError({
              message: "An invitation was sent to this address too recently; try again later",
              retryAfter: Duration.millis(wait),
            }),
          )
        : Effect.void;
    };

    /**
     * Refuse an acceptance whose inviter could no longer issue it: they must
     * still be an active member holding `invitation:create` and every
     * permission of the invitation's role.
     */
    const requireInviterStillGrants = (invitation: Invitation) =>
      Effect.gen(function* () {
        const stale = new OrganizationError({
          message: "This invitation is no longer valid; ask for a new one",
        });
        const inviter = yield* requireMemberPermission(
          invitation.inviterId,
          invitation.organizationId,
          "invitation:create",
        ).pipe(Effect.catchTag("OrganizationError", () => Effect.fail(stale)));
        yield* requireGrantable(invitation.organizationId, inviter, invitation.role).pipe(
          Effect.catchTag("OrganizationError", () => Effect.fail(stale)),
        );
      });

    /**
     * How many organizations count toward `organizationLimit` for `userId`:
     * the memberships they own (the creator role) or joined by accepting an
     * invitation to one of their email addresses.
     */
    const countChosenMemberships = (userId: string) =>
      Effect.gen(function* () {
        const memberships = yield* store.listMembersByUser(userId);
        const emails = Arr.filterMap(yield* identifiers.listByUser(userId), (identifier) =>
          identifier.type === "email" ? Result.succeed(identifier.value) : Result.failVoid,
        );
        const invitations = yield* Effect.forEach(emails, invitationsTo, {
          concurrency: 1,
        });
        const accepted = Arr.filterMap(invitations.flat(), (invitation) =>
          invitation.status === "accepted"
            ? Result.succeed(invitation.organizationId)
            : Result.failVoid,
        );
        return Arr.filter(
          memberships,
          (member) => member.role === creatorRole || Arr.contains(accepted, member.organizationId),
        ).length;
      });

    const deleteMembership = (member: Member) => deleteMembershipFrom(store, member);

    /**
     * Number of *active* members holding the protected owner (creator) role.
     * Inactive owners cannot act, so counting them would let an organization
     * deactivate its way into having nobody who can administer it.
     */
    const countOwners = (organizationId: string) =>
      Effect.gen(function* () {
        const members = yield* store.listMembersByOrganization(organizationId);
        return members.filter((member) => member.role === creatorRole && isActiveMember(member))
          .length;
      });

    /**
     * Refuse custom-role writes against the protected owner role: owner
     * semantics stay static, so no tenant can define its way out of
     * `role:manage` (or out of the last-owner safeguards).
     */
    const ensureNotOwnerRole = (role: string) =>
      role === creatorRole
        ? Effect.fail(
            new OrganizationError({
              message: `The '${creatorRole}' role is protected and cannot be redefined`,
            }),
          )
        : Effect.void;

    /** Create a membership record (after all checks have passed). */
    const createMembership = (organizationId: string, userId: string, role: string) =>
      Effect.gen(function* () {
        const member: Member = {
          id: yield* generateId(),
          organizationId,
          userId,
          role,
          status: "active",
          createdAt: yield* DateTime.now,
        };
        return yield* store.createMember(member);
      });

    /** Load a membership (active or not), failing when there is none. */
    const getMemberOrFail = (organizationId: string, memberUserId: string) =>
      Effect.gen(function* () {
        const foundMember = yield* store.getMember(organizationId, memberUserId);
        if (Option.isNone(foundMember)) {
          return yield* new OrganizationError({ message: "Member not found" });
        }
        const member = foundMember.value;
        return member;
      });

    /**
     * This organization's own claim on a normalized domain, `null` when it has
     * none. Other organizations' claims are never consulted.
     */
    const ownClaimOn = (
      domainStore: typeof OrganizationDomainStore.Service,
      organizationId: string,
      domain: string,
    ) =>
      domainStore
        .listByOrganization(organizationId)
        .pipe(Effect.map((claims) => claims.find((claim) => claim.domain === domain) ?? null));

    /**
     * Refuse when another organization holds the verified claim on `domain`:
     * at most one claim per domain is verified. Asked only once ownership is
     * proved (a passed DNS check, or the operator's attestation), so a tenant
     * that does not control the domain never learns of another's claim.
     */
    const requireNotVerifiedElsewhere = (
      domainStore: typeof OrganizationDomainStore.Service,
      organizationId: string,
      domain: string,
    ) =>
      domainStore.getVerifiedByDomain(domain).pipe(
        Effect.flatMap((holder) =>
          !Option.exists(holder, (claim) => claim.organizationId !== organizationId)
            ? Effect.void
            : Effect.fail(
                new OrganizationError({
                  message: "That domain is already verified for another organization",
                }),
              ),
        ),
      );

    /** Whether the claim's domain publishes its token, through the ambient verifier. */
    const proveByDns = (claim: OrganizationDomain) =>
      Option.isNone(domainVerifierOption)
        ? Effect.fail(
            new OrganizationError({
              message: "DNS domain verification is not available: provide a DomainVerifier layer",
            }),
          )
        : domainVerifierOption.value.verify(claim.domain, claim.verificationToken ?? "");

    /**
     * Load one of the organization's domain claims. Claims are addressed by id
     * *within* an organization: a claim belonging to another tenant answers
     * "not found" rather than confirming it exists.
     */
    const getDomainOrFail = (
      domainStore: typeof OrganizationDomainStore.Service,
      organizationId: string,
      domainId: string,
    ) =>
      Effect.gen(function* () {
        const foundDomain = yield* domainStore.getById(domainId);
        if (Option.isNone(foundDomain) || foundDomain.value.organizationId !== organizationId) {
          return yield* new OrganizationError({ message: "Domain not found" });
        }
        const domain = foundDomain.value;
        return domain;
      });

    /**
     * Load a domain claim the actor may manage: domains must be enabled, the
     * actor must hold `domain:manage` in the organization, and the claim must
     * belong to it.
     */
    const getManagedDomain = (actorUserId: string, organizationId: string, domainId: string) =>
      Effect.gen(function* () {
        const domainStore = yield* requireDomainStore();
        yield* requireMemberPermission(actorUserId, organizationId, "domain:manage");
        const domain = yield* getDomainOrFail(domainStore, organizationId, domainId);
        return { domainStore, domain };
      });

    /**
     * Mint an invitation's secret token and deliver it, returning the digest
     * to store. Refuses when no `sendInvitationEmail` is configured: the token
     * would reach nobody, and the invitation could never be accepted.
     */
    const issueInvitationToken = Effect.fn("issueInvitationToken")(function* () {
      const send = config.sendInvitationEmail;
      if (send === undefined) {
        return yield* new OrganizationError({
          message: "Invitations are not enabled: configure sendInvitationEmail",
        });
      }
      const token = yield* randomBase64UrlToken(crypto);
      const deliver = (invitation: Invitation, organization: Organization) =>
        send({ invitation, organization, token });
      return { tokenHash: yield* hashToken(token), deliver };
    });

    /** The pending, unexpired invitations addressed to `email`. */
    const pendingInvitationsTo = (email: string) =>
      Effect.gen(function* () {
        const invitations = yield* invitationsTo(email);
        const now = yield* DateTime.now;
        return invitations.filter(
          (invitation) =>
            invitation.status === "pending" && DateTime.isGreaterThan(invitation.expiresAt, now),
        );
      });

    /**
     * The proof an answer to `invitation` brings, with the user's email
     * identifier it is addressed to (if any). With a token, the token: it
     * must match the stored digest, and a mismatch answers "not found", so
     * the id alone confirms nothing. Without one, a verified matching
     * identifier is the proof: a user the invitation is not addressed
     * to still learns nothing ("not found"), and an unverified match is told
     * to bring the token, which then serves as the address's first proof.
     */
    const proveAnswer = (
      found: Option.Option<Invitation>,
      input: InvitationResponseInput,
      userId: string,
    ) =>
      Effect.gen(function* () {
        if (Option.isNone(found)) {
          return yield* new OrganizationError({ message: "Invitation not found" });
        }
        const invitation = found.value;
        const email = normalizeEmail(invitation.email);
        const identifier = Arr.findFirst(
          yield* identifiers.listByUser(userId),
          (id) => id.type === "email" && id.value === email,
        );
        const proved =
          input.token === undefined
            ? Option.isSome(identifier)
            : yield* matchesToken(input.token, invitation.tokenHash);
        if (!proved) {
          return yield* new OrganizationError({ message: "Invitation not found" });
        }
        if (input.token === undefined && Option.exists(identifier, (id) => !id.verified)) {
          return yield* new OrganizationError({
            message:
              "Answering an invitation without its emailed token takes a verified email address",
          });
        }
        return { invitation, identifier };
      });

    /**
     * Load a pending invitation the user answers, with its secret token or
     * from a verified matching address ({@link proveAnswer}): it must be
     * addressed to one of `userId`'s email identifiers, which is returned
     * with it. Enforces expiry.
     */
    const getPendingInvitationFor = (input: InvitationResponseInput, userId: string) =>
      Effect.gen(function* () {
        const { invitation, identifier } = yield* proveAnswer(
          yield* store.getInvitation(input.invitationId),
          input,
          userId,
        );
        if (invitation.status !== "pending") {
          return yield* new OrganizationError({ message: "Invitation is no longer pending" });
        }
        if (Option.isNone(identifier)) {
          return yield* new OrganizationError({
            message: "This invitation is addressed to a different email",
          });
        }
        if (DateTime.isGreaterThan(yield* DateTime.now, invitation.expiresAt)) {
          return yield* new OrganizationError({ message: "Invitation has expired" });
        }
        return { invitation, identifier: identifier.value };
      });

    return {
      createOrganization: Effect.fn("OrganizationService.createOrganization")(function* (
        userId: string,
        input: CreateOrganizationInput,
      ) {
        if (!allowUserToCreateOrganization) {
          return yield* new OrganizationError({
            message: "Users are not allowed to create organizations",
          });
        }

        if ((yield* countChosenMemberships(userId)) >= organizationLimit) {
          return yield* new OrganizationError({
            message: `You have reached the maximum of ${organizationLimit} organizations`,
          });
        }

        const existing = yield* store.getOrganizationBySlug(input.slug);
        if (Option.isSome(existing)) {
          return yield* new OrganizationError({
            message: `An organization with slug '${input.slug}' already exists`,
          });
        }

        const organization: Organization = {
          id: yield* generateId(),
          name: input.name,
          slug: input.slug,
          ...(input.logo !== undefined && { logo: input.logo }),
          metadata: input.metadata ?? {},
          defaultRole: "member",
          jitProvisioning: false,
          createdAt: yield* DateTime.now,
        };

        const created = yield* store.createOrganization(organization);
        yield* createMembership(created.id, userId, creatorRole);
        return created;
      }),

      updateOrganization: Effect.fn("OrganizationService.updateOrganization")(function* (
        userId: string,
        organizationId: string,
        updates: UpdateOrganizationInput,
      ) {
        yield* requireMemberPermission(userId, organizationId, "organization:update");

        const organization = yield* getOrganizationOrFail(organizationId);

        if (updates.slug !== undefined && updates.slug !== organization.slug) {
          const existing = yield* store.getOrganizationBySlug(updates.slug);
          if (Option.isSome(existing)) {
            return yield* new OrganizationError({
              message: `An organization with slug '${updates.slug}' already exists`,
            });
          }
        }

        const updated: Organization = {
          ...organization,
          ...(updates.name !== undefined && { name: updates.name }),
          ...(updates.slug !== undefined && { slug: updates.slug }),
          ...(updates.logo !== undefined && { logo: updates.logo }),
          ...(updates.metadata !== undefined && { metadata: updates.metadata }),
          ...(updates.jitProvisioning !== undefined && {
            jitProvisioning: updates.jitProvisioning,
          }),
        };

        return yield* store.updateOrganization(updated);
      }),

      deleteOrganization: Effect.fn("OrganizationService.deleteOrganization")(function* (
        userId: string,
        organizationId: string,
      ) {
        yield* requireMemberPermission(userId, organizationId, "organization:delete");
        yield* getOrganizationOrFail(organizationId);

        // Release the organization's domain claims first: they are globally
        // unique, so leaving them behind would squat those domains forever.
        if (Option.isSome(domainStoreOption)) {
          const claims = yield* domainStoreOption.value.listByOrganization(organizationId);
          yield* Effect.forEach(claims, (claim) => domainStoreOption.value.delete(claim.id), {
            concurrency: 1,
          });
        }

        yield* removeConnections(organizationId);
        yield* store.deleteOrganization(organizationId);
      }),

      getFullOrganization: Effect.fn("OrganizationService.getFullOrganization")(function* (
        actorId: string,
        organizationId: string,
      ) {
        // Any member reads it. An unknown organization has no member, so
        // it is refused exactly as a stranger is.
        yield* requireMembership(actorId, organizationId);
        const organization = yield* getOrganizationOrFail(organizationId);
        const members = yield* store.listMembersByOrganization(organizationId);
        return { organization, members } satisfies FullOrganization;
      }),

      getMemberById: Effect.fn("OrganizationService.getMemberById")(function* (memberId: string) {
        return yield* store.getMemberById(memberId);
      }),

      getTeamMemberById: Effect.fn("OrganizationService.getTeamMemberById")(function* (
        teamMemberId: string,
      ) {
        return yield* store.getTeamMemberById(teamMemberId);
      }),

      getOrgRoleById: Effect.fn("OrganizationService.getOrgRoleById")(function* (
        orgRoleId: string,
      ) {
        return yield* store.getOrgRoleById(orgRoleId);
      }),

      getDomainById: Effect.fn("OrganizationService.getDomainById")(function* (domainId: string) {
        const domainStore = yield* requireDomainStore();
        return yield* domainStore.getById(domainId);
      }),

      listOrganizations: Effect.fn("OrganizationService.listOrganizations")(function* (
        userId: string,
      ) {
        const memberships = yield* store.listMembersByUser(userId);
        // Only active memberships: a deactivated member may not read the
        // organization, so the listing does not show it either.
        const organizations = yield* Effect.forEach(
          Arr.filter(memberships, isActiveMember),
          (membership) => store.getOrganizationById(membership.organizationId),
          { concurrency: 1 },
        );
        return Arr.getSomes(organizations);
      }),

      inviteMember: Effect.fn("OrganizationService.inviteMember")(function* (
        inviterId: string,
        organizationId: string,
        input: InviteMemberInput,
      ) {
        const inviter = yield* requireMemberPermission(
          inviterId,
          organizationId,
          "invitation:create",
        );
        const organization = yield* getOrganizationOrFail(organizationId);
        yield* requireGrantable(organizationId, inviter, input.role);
        yield* ensureMembershipCapacity(organizationId);

        const email = normalizeEmail(input.email);

        const existingInvitations = yield* invitationsTo(email);
        const now = yield* DateTime.now;
        const duplicate = existingInvitations.find(
          (invitation) =>
            invitation.organizationId === organizationId &&
            invitation.status === "pending" &&
            DateTime.isGreaterThan(invitation.expiresAt, now),
        );
        if (duplicate) {
          return yield* new OrganizationError({
            message: "A pending invitation already exists for this email",
          });
        }
        yield* ensureInvitationCapacity(organizationId, now);
        yield* ensureInvitationCooldown(existingInvitations, organizationId, now);

        const { tokenHash, deliver } = yield* issueInvitationToken();
        const invitation: Invitation = {
          id: yield* generateId(),
          organizationId,
          email,
          tokenHash,
          role: input.role,
          status: "pending",
          inviterId,
          expiresAt: DateTime.add(now, { milliseconds: invitationExpiresIn }),
          createdAt: now,
          sentAt: now,
        };

        const created = yield* store.createInvitation(invitation);
        yield* deliver(created, organization);
        return created;
      }),

      acceptInvitation: Effect.fn("OrganizationService.acceptInvitation")(function* (
        userId: string,
        input: AcceptInvitationInput,
      ) {
        const { invitation, identifier } = yield* getPendingInvitationFor(input, userId);
        yield* requireInviterStillGrants(invitation);

        const existingMember = yield* store.getMember(invitation.organizationId, userId);
        if (Option.isSome(existingMember)) {
          return yield* new OrganizationError({
            message: "You are already a member of this organization",
          });
        }

        yield* ensureMembershipCapacity(invitation.organizationId);

        // The token proves the address. For an unverified identifier
        // it is the first proof, so it goes through proveAddress: the
        // password an unproven sign-up set is cleared and every session but
        // the prover's is revoked before the address counts as verified.
        // An answer without the token arrives only from a verified
        // identifier, so it never reaches proveAddress.
        if (!identifier.verified) {
          yield* proveAddress(firstProof, identifier, input.currentSessionId);
        }

        const member = yield* createMembership(invitation.organizationId, userId, invitation.role);
        const accepted = yield* store.updateInvitation({ ...invitation, status: "accepted" });
        return { member, invitation: accepted };
      }),

      rejectInvitation: Effect.fn("OrganizationService.rejectInvitation")(function* (
        userId: string,
        input: InvitationResponseInput,
      ) {
        const { invitation } = yield* getPendingInvitationFor(input, userId);
        return yield* store.updateInvitation({ ...invitation, status: "rejected" });
      }),

      cancelInvitation: Effect.fn("OrganizationService.cancelInvitation")(function* (
        cancelerId: string,
        invitationId: string,
      ) {
        // The permission first: an unknown id, a stranger and a member
        // without it are refused alike, and only a permitted member learns
        // that an invitation is no longer pending.
        const foundInvitation = yield* store.getInvitation(invitationId);
        if (Option.isNone(foundInvitation)) return yield* missingPermission("invitation:cancel");
        const invitation = foundInvitation.value;
        yield* requireMemberPermission(cancelerId, invitation.organizationId, "invitation:cancel");
        if (invitation.status !== "pending") {
          return yield* new OrganizationError({ message: "Invitation is no longer pending" });
        }

        return yield* store.updateInvitation({ ...invitation, status: "canceled" });
      }),

      resendInvitation: Effect.fn("OrganizationService.resendInvitation")(function* (
        actorId: string,
        invitationId: string,
      ) {
        // The permission first, as for `cancelInvitation`.
        const foundInvitation = yield* store.getInvitation(invitationId);
        if (Option.isNone(foundInvitation)) return yield* missingPermission("invitation:create");
        const invitation = foundInvitation.value;
        const actor = yield* requireMemberPermission(
          actorId,
          invitation.organizationId,
          "invitation:create",
        );
        if (invitation.status !== "pending") {
          return yield* new OrganizationError({ message: "Invitation is no longer pending" });
        }
        const organization = yield* getOrganizationOrFail(invitation.organizationId);
        // The resender becomes the inviter, so they must be able to grant it.
        yield* requireGrantable(invitation.organizationId, actor, invitation.role);
        const now = yield* DateTime.now;
        if (DateTime.isLessThanOrEqualTo(invitation.expiresAt, now)) {
          yield* ensureInvitationCapacity(invitation.organizationId, now);
        }
        yield* ensureInvitationCooldown(
          yield* invitationsTo(invitation.email),
          invitation.organizationId,
          now,
        );

        // The same row and id, so an expired-but-pending invitation is revived
        // rather than duplicated; only the digest is stored, so the token is
        // minted afresh and the link delivered earlier stops working.
        const { tokenHash, deliver } = yield* issueInvitationToken();
        const refreshed = yield* store.updateInvitation({
          ...invitation,
          tokenHash,
          inviterId: actorId,
          expiresAt: DateTime.add(now, { milliseconds: invitationExpiresIn }),
          sentAt: now,
        });
        yield* deliver(refreshed, organization);
        return refreshed;
      }),

      listInvitations: Effect.fn("OrganizationService.listInvitations")(function* (
        actorId: string,
        organizationId: string,
      ) {
        // The permission that issues invitations reads them. An unknown
        // organization has no member, so it is refused exactly as a stranger is.
        yield* requireMemberPermission(actorId, organizationId, "invitation:create");
        return yield* store.listInvitationsByOrganization(organizationId);
      }),

      listUserInvitations: Effect.fn("OrganizationService.listUserInvitations")(function* (
        email: string,
      ) {
        return yield* pendingInvitationsTo(email);
      }),

      listInvitationsForUser: Effect.fn("OrganizationService.listInvitationsForUser")(function* (
        userId: string,
      ) {
        const emails = (yield* identifiers.listByUser(userId))
          .filter((identifier) => identifier.type === "email" && identifier.verified)
          .map((identifier) => identifier.value);
        const invitations = yield* Effect.forEach(emails, pendingInvitationsTo, {
          concurrency: 1,
        });
        // Each invitation is addressed to one email, so the lists are disjoint.
        return invitations.flat();
      }),

      addMember: Effect.fn("OrganizationService.addMember")(function* (
        actorId: string,
        organizationId: string,
        userId: string,
        role?: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:create");
        const organization = yield* getOrganizationOrFail(organizationId);
        const granted = role ?? defaultRoleOf(organization);
        yield* requireGrantable(organizationId, actor, granted);

        const user = yield* users.get(userId);
        const managed =
          Option.isSome(user) &&
          (yield* isManagedUser(
            { identifiers, domains: domainStoreOption },
            organizationId,
            user.value,
          ));
        if (!managed) {
          return yield* new OrganizationError({
            message:
              "Only a user this organization manages can be added directly; invite anyone else",
          });
        }

        const existing = yield* store.getMember(organizationId, userId);
        if (Option.isSome(existing)) {
          return yield* new OrganizationError({
            message: "User is already a member of this organization",
          });
        }

        yield* ensureMembershipCapacity(organizationId);
        return yield* createMembership(organizationId, userId, granted);
      }),

      removeMember: Effect.fn("OrganizationService.removeMember")(function* (
        actorId: string,
        organizationId: string,
        memberUserId: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:delete");

        const target = yield* getMemberOrFail(organizationId, memberUserId);
        // A deactivated member holds the default role only until reactivated;
        // removing them ends the role they would return to.
        const rank = isActiveMember(target) ? target.role : (target.previousRole ?? target.role);
        yield* requireOutranks(organizationId, actor, rank);

        if (rank === creatorRole) {
          if (actor.role !== creatorRole) {
            return yield* new OrganizationError({
              message: "Only an owner can remove another owner",
            });
          }
          // A deactivated owner is not among the active owners counted here.
          const owners = yield* countOwners(organizationId);
          if (isActiveMember(target) && owners <= 1) {
            return yield* new OrganizationError({
              message: "The last owner of an organization cannot be removed",
            });
          }
        }

        return yield* deleteMembership(target);
      }),

      leaveOrganization: Effect.fn("OrganizationService.leaveOrganization")(function* (
        userId: string,
        organizationId: string,
      ) {
        const foundMember = yield* store.getMember(organizationId, userId);
        if (Option.isNone(foundMember)) return yield* notAMember();
        const member = foundMember.value;
        if (
          member.role === creatorRole &&
          isActiveMember(member) &&
          (yield* countOwners(organizationId)) <= 1
        ) {
          return yield* new OrganizationError({
            message:
              "The last owner of an organization cannot leave it; transfer ownership or delete the organization",
          });
        }
        return yield* deleteMembership(member);
      }),

      updateMemberRole: Effect.fn("OrganizationService.updateMemberRole")(function* (
        actorId: string,
        organizationId: string,
        memberUserId: string,
        role: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:update");

        const target = yield* getMemberOrFail(organizationId, memberUserId);

        if (!isActiveMember(target)) {
          return yield* new OrganizationError({
            message: "Reactivate the member before changing their role",
          });
        }

        yield* requireOutranks(organizationId, actor, target.role);
        yield* requireGrantable(organizationId, actor, role);

        if (target.role === creatorRole && role !== creatorRole) {
          const owners = yield* countOwners(organizationId);
          if (owners <= 1) {
            return yield* new OrganizationError({
              message: "The last owner of an organization cannot be demoted",
            });
          }
        }

        return yield* store.updateMember({ ...target, role });
      }),

      deactivateMember: Effect.fn("OrganizationService.deactivateMember")(function* (
        actorId: string,
        organizationId: string,
        memberUserId: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:update");
        const organization = yield* getOrganizationOrFail(organizationId);
        const target = yield* getMemberOrFail(organizationId, memberUserId);

        if (!isActiveMember(target)) {
          return yield* new OrganizationError({ message: "Member is already inactive" });
        }
        yield* requireOutranks(organizationId, actor, target.role);

        // Same shape as removal: owners are each other's peers, and the last
        // one standing keeps the organization administrable.
        if (target.role === creatorRole) {
          if (actor.role !== creatorRole) {
            return yield* new OrganizationError({
              message: "Only an owner can deactivate another owner",
            });
          }
          const owners = yield* countOwners(organizationId);
          if (owners <= 1) {
            return yield* new OrganizationError({
              message: "The last owner of an organization cannot be deactivated",
            });
          }
        }

        const deactivated = yield* store.updateMember({
          ...target,
          status: "inactive",
          previousRole: target.role,
          role: defaultRoleOf(organization),
        });

        if (config.onMemberDeactivated) {
          yield* config.onMemberDeactivated(deactivated, organization);
        }

        return deactivated;
      }),

      reactivateMember: Effect.fn("OrganizationService.reactivateMember")(function* (
        actorId: string,
        organizationId: string,
        memberUserId: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:update");
        const target = yield* getMemberOrFail(organizationId, memberUserId);

        if (isActiveMember(target)) {
          return yield* new OrganizationError({ message: "Member is already active" });
        }

        const { previousRole, ...rest } = target;
        const restored = previousRole ?? target.role;
        // Restoring a role is granting it back: a deactivated owner returns
        // only through someone who holds every permission the owner role carries.
        yield* requireOutranks(organizationId, actor, restored);
        return yield* store.updateMember({ ...rest, status: "active", role: restored });
      }),

      setDefaultRole: Effect.fn("OrganizationService.setDefaultRole")(function* (
        actorUserId: string,
        organizationId: string,
        role: string,
      ) {
        const actor = yield* requireMemberPermission(actorUserId, organizationId, "role:manage");
        const organization = yield* getOrganizationOrFail(organizationId);

        // The default role is granted to every member JIT or SCIM adds, so
        // setting it is granting it: the actor must hold all it carries. A
        // role nothing defines is refused too: a default nobody can resolve
        // would hand every new member an empty permission set silently.
        yield* requireGrantable(organizationId, actor, role);

        return yield* store.updateOrganization({ ...organization, defaultRole: role });
      }),

      createTeam: Effect.fn("OrganizationService.createTeam")(function* (
        actorUserId: string,
        organizationId: string,
        input: CreateTeamInput,
      ) {
        yield* requireMemberPermission(actorUserId, organizationId, "team:create");
        yield* getOrganizationOrFail(organizationId);

        const now = yield* DateTime.now;
        const team: Team = {
          id: yield* generateId(),
          organizationId,
          name: input.name,
          createdAt: now,
          updatedAt: now,
        };
        return yield* store.createTeam(team);
      }),

      updateTeam: Effect.fn("OrganizationService.updateTeam")(function* (
        actorUserId: string,
        teamId: string,
        input: UpdateTeamInput,
      ) {
        const team = yield* requireTeamPermission(actorUserId, teamId, "team:update");

        const foundUpdated = yield* store.updateTeam({
          ...team,
          ...(input.name !== undefined && { name: input.name }),
          updatedAt: yield* DateTime.now,
        });
        if (Option.isNone(foundUpdated)) {
          return yield* new OrganizationError({ message: "Team not found" });
        }
        const updated = foundUpdated.value;
        return updated;
      }),

      deleteTeam: Effect.fn("OrganizationService.deleteTeam")(function* (
        actorUserId: string,
        teamId: string,
      ) {
        yield* requireTeamPermission(actorUserId, teamId, "team:delete");
        // The store cascades the team's memberships.
        yield* store.deleteTeam(teamId);
      }),

      addTeamMember: Effect.fn("OrganizationService.addTeamMember")(function* (
        actorUserId: string,
        teamId: string,
        memberUserId: string,
      ) {
        const team = yield* requireTeamPermission(actorUserId, teamId, "team:manage-members");

        const member = yield* store.getMember(team.organizationId, memberUserId);
        if (Option.isNone(member)) {
          return yield* new OrganizationError({
            message: "User is not a member of this organization",
          });
        }

        const existing = yield* store.listTeamMembers(teamId);
        if (existing.some((teamMember) => teamMember.userId === memberUserId)) {
          return yield* new OrganizationError({ message: "User is already a member of this team" });
        }

        return yield* store.addTeamMember({
          id: yield* generateId(),
          teamId,
          userId: memberUserId,
          createdAt: yield* DateTime.now,
        });
      }),

      removeTeamMember: Effect.fn("OrganizationService.removeTeamMember")(function* (
        actorUserId: string,
        teamId: string,
        memberUserId: string,
      ) {
        yield* requireTeamPermission(actorUserId, teamId, "team:manage-members");
        yield* store.removeTeamMember(teamId, memberUserId);
      }),

      listTeams: Effect.fn("OrganizationService.listTeams")(function* (
        actorUserId: string,
        organizationId: string,
      ) {
        yield* requireMembership(actorUserId, organizationId);
        return yield* store.listTeams(organizationId);
      }),

      listTeamMembers: Effect.fn("OrganizationService.listTeamMembers")(function* (
        actorUserId: string,
        teamId: string,
      ) {
        const team = yield* getTeamOr(teamId, notAMember());
        yield* requireMembership(actorUserId, team.organizationId);
        return yield* store.listTeamMembers(teamId);
      }),

      listTeamsForMember: Effect.fn("OrganizationService.listTeamsForMember")(function* (
        actorUserId: string,
        organizationId: string,
        userId: string,
      ) {
        yield* requireMembership(actorUserId, organizationId);
        return yield* store.listTeamsForMember(organizationId, userId);
      }),

      listDomains: Effect.fn("OrganizationService.listDomains")(function* (
        actorUserId: string,
        organizationId: string,
      ) {
        const domainStore = yield* requireDomainStore();
        yield* requireMembership(actorUserId, organizationId);
        return yield* domainStore.listByOrganization(organizationId);
      }),

      addDomain: Effect.fn("OrganizationService.addDomain")(function* (
        actorUserId: string,
        organizationId: string,
        input: AddOrganizationDomainInput,
      ) {
        const domainStore = yield* requireDomainStore();
        yield* requireMemberPermission(actorUserId, organizationId, "domain:manage");
        yield* getOrganizationOrFail(organizationId);

        const domain = yield* validDomain(input.domain);
        // Only this organization's own claims are consulted: a refusal over
        // another tenant's claim would confirm it exists, and would let a
        // pending claim squat the domain.
        if ((yield* ownClaimOn(domainStore, organizationId, domain)) !== null) {
          return yield* new OrganizationError({
            message: "This organization has already claimed that domain",
          });
        }

        // A tenant's claim is always proved through DNS; `manual` attestation
        // is the operator's (`attestDomain`).
        const claim: OrganizationDomain = {
          id: yield* generateId(),
          organizationId,
          domain,
          verificationState: "pending",
          verificationStrategy: "dns",
          // The token is ours to mint: a client-chosen one would let a tenant
          // "prove" a domain with a record it had already published elsewhere.
          verificationToken: yield* generateId(),
          createdAt: yield* DateTime.now,
        };
        return yield* domainStore.create(claim);
      }),

      removeDomain: Effect.fn("OrganizationService.removeDomain")(function* (
        actorUserId: string,
        organizationId: string,
        domainId: string,
      ) {
        const { domainStore, domain } = yield* getManagedDomain(
          actorUserId,
          organizationId,
          domainId,
        );
        yield* domainStore.delete(domain.id);
      }),

      verifyDomain: Effect.fn("OrganizationService.verifyDomain")(function* (
        actorUserId: string,
        organizationId: string,
        domainId: string,
      ) {
        const { domainStore, domain } = yield* getManagedDomain(
          actorUserId,
          organizationId,
          domainId,
        );

        if (domain.verificationState === "verified") return domain;

        // `domain:manage` is never the proof: only the operator attests
        // a `manual` claim, through `attestDomain`.
        if (domain.verificationStrategy === "manual") {
          return yield* new OrganizationError({
            message: "A manual claim is attested by the application operator, not the organization",
          });
        }

        const proved = yield* proveByDns(domain);
        if (proved) {
          yield* requireNotVerifiedElsewhere(domainStore, organizationId, domain.domain);
        }
        const recorded = yield* domainStore.recordVerification(
          domain,
          proved
            ? { verificationState: "verified", verifiedAt: yield* DateTime.now }
            : { verificationState: "failed" },
        );
        // The claim changed while DNS answered (attested by the operator, or
        // checked by another call): what is stored stands, not this result.
        return Option.isSome(recorded)
          ? recorded.value
          : (yield* getManagedDomain(actorUserId, organizationId, domainId)).domain;
      }),

      attestDomain: Effect.fn("OrganizationService.attestDomain")(function* (
        organizationId: string,
        input: string,
        options: AttestDomainOptions = {},
      ) {
        const domainStore = yield* requireDomainStore();
        yield* getOrganizationOrFail(organizationId);
        const domain = yield* validDomain(input);
        yield* requireNotVerifiedElsewhere(domainStore, organizationId, domain);

        const existing = yield* ownClaimOn(domainStore, organizationId, domain);
        if (existing?.verificationState === "verified") return existing;

        const now = yield* DateTime.now;
        // Built field by field, so a pending DNS claim's token does not
        // survive its attestation.
        const claim: OrganizationDomain = {
          id: existing?.id ?? (yield* generateId()),
          organizationId,
          domain,
          verificationState: "verified",
          verificationStrategy: "manual",
          createdAt: existing?.createdAt ?? now,
          verifiedAt: now,
          ...(options.attestedBy !== undefined && { attestedBy: options.attestedBy }),
        };
        return yield* existing === null ? domainStore.create(claim) : domainStore.update(claim);
      }),

      releaseDomain: Effect.fn("OrganizationService.releaseDomain")(function* (
        organizationId: string,
        input: string,
      ) {
        const domainStore = yield* requireDomainStore();
        yield* getOrganizationOrFail(organizationId);
        const domain = yield* validDomain(input);
        const claim = yield* ownClaimOn(domainStore, organizationId, domain);
        if (claim === null) {
          return yield* new OrganizationError({
            message: "That organization holds no claim on that domain",
          });
        }
        yield* domainStore.delete(claim.id);
        return claim;
      }),

      listDomainClaims: Effect.fn("OrganizationService.listDomainClaims")(function* (
        input: string,
      ) {
        const domainStore = yield* requireDomainStore();
        return yield* domainStore.listByDomain(yield* validDomain(input));
      }),

      provisionJitMembership: Effect.fn("OrganizationService.provisionJitMembership")(function* (
        userId: string,
        email: string,
      ) {
        if (Option.isNone(domainStoreOption)) return Option.none<Member>();

        // A malformed address has no domain and so leads nowhere.
        const emailDomainName = emailDomain(email);
        if (emailDomainName === "") return Option.none<Member>();
        const domain = yield* domainStoreOption.value.getVerifiedByDomain(emailDomainName);
        // Only a *verified* claim carries authority; a pending one is just a
        // request, and honoring it would let anyone absorb a domain by asking.
        if (Option.isNone(domain) || domain.value.verificationState !== "verified")
          return Option.none<Member>();

        const foundOrganization = yield* store.getOrganizationById(domain.value.organizationId);
        if (Option.isNone(foundOrganization) || foundOrganization.value.jitProvisioning !== true)
          return Option.none<Member>();
        const organization = foundOrganization.value;

        const existing = yield* store.getMember(organization.id, userId);
        if (Option.isSome(existing)) return Option.none<Member>();

        yield* ensureMembershipCapacity(organization.id);
        return Option.some(
          yield* createMembership(organization.id, userId, defaultRoleOf(organization)),
        );
      }),

      upsertOrgRole: Effect.fn("OrganizationService.upsertOrgRole")(function* (
        actorUserId: string,
        organizationId: string,
        input: UpsertOrgRoleInput,
      ) {
        const actor = yield* requireMemberPermission(actorUserId, organizationId, "role:manage");
        yield* getOrganizationOrFail(organizationId);
        yield* ensureNotOwnerRole(input.role);
        yield* ensureNotOwnRole(actor, input.role, "redefine");
        // The grant rule: the new definition is a grant, and
        // whatever the name carries now (custom or static) is taken away.
        yield* requireHoldsAll(
          organizationId,
          actor,
          input.permissions,
          `The '${input.role}' role`,
        );
        yield* requireHoldsCurrent(organizationId, actor, input.role);

        const now = yield* DateTime.now;
        const existing = yield* customRole(organizationId, input.role);
        return yield* store.upsertOrgRole({
          id: Option.isSome(existing) ? existing.value.id : yield* generateId(),
          organizationId,
          role: input.role,
          permissions: input.permissions,
          createdAt: Option.match(existing, { onNone: () => now, onSome: (r) => r.createdAt }),
          updatedAt: now,
        });
      }),

      deleteOrgRole: Effect.fn("OrganizationService.deleteOrgRole")(function* (
        actorUserId: string,
        organizationId: string,
        role: string,
      ) {
        const actor = yield* requireMemberPermission(actorUserId, organizationId, "role:manage");
        yield* ensureNotOwnerRole(role);
        yield* ensureNotOwnRole(actor, role, "delete");
        const existing = yield* customRole(organizationId, role);
        if (Option.isNone(existing)) return;
        // Deleting takes away the custom definition and brings back the
        // static entry, if any: the actor must hold both.
        yield* requireHoldsCurrent(organizationId, actor, role);
        yield* requireHoldsAll(
          organizationId,
          actor,
          Option.getOrElse(staticRolePermissions(role), () => []),
          `The '${role}' role`,
        );
        yield* store.deleteOrgRole(organizationId, role);
      }),

      listOrgRoles: Effect.fn("OrganizationService.listOrgRoles")(function* (
        actorUserId: string,
        organizationId: string,
      ) {
        yield* requireMembership(actorUserId, organizationId);
        return yield* store.listOrgRoles(organizationId);
      }),

      checkPermission: Effect.fn("OrganizationService.checkPermission")(function* (
        userId: string,
        organizationId: string,
        permission: string,
      ) {
        const foundMember = yield* getActiveMember(organizationId, userId);
        if (Option.isNone(foundMember)) return false;
        const member = foundMember.value;
        return yield* roleHasPermission(organizationId, member.role, permission);
      }),

      requirePermission: Effect.fn("OrganizationService.requirePermission")(
        (userId: string, organizationId: string, permission: string) =>
          requireMemberPermission(userId, organizationId, permission).pipe(Effect.asVoid),
      ),

      requireMembership: Effect.fn("OrganizationService.requireMembership")(
        (userId: string, organizationId: string) =>
          requireMembership(userId, organizationId).pipe(Effect.asVoid),
      ),
    };
  });
