import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import type * as Types from "../Types.ts";
import type { MembershipConfig } from "./Memberships.ts";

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
 * {@link MembershipService}'s layer was built with a
 * {@link MembershipConfig.creatorRole} other than the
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
   * {@link MembershipService.addMember}, JIT provisioning, SCIM). Absent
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
   * {@link InvitationConfig.sendInvitationEmail}; a resend replaces it.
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
 * An `OrgRole` **replaces** the static {@link MembershipConfig.roles} entry
 * of the same name, for that organization only: permission resolution never
 * merges the two, so a tenant's role grants exactly the permissions it lists.
 * Permissions are `"resource:action"` strings and may use the `"*"` wildcard
 * (`"team:*"`, `"*:*"`), matched with `permissionMatches`.
 *
 * The protected owner role (`OrganizationOwnerRole`, default `owner`) can never
 * be redefined this way - see {@link OrgRoleService.upsertOrgRole}.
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
 * ({@link OrganizationDomainService.attestDomain}); no organization member can make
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
 * Override via {@link MembershipConfig.roles}. A map that omits
 * `domain:manage` simply leaves domain management to nobody - resolution fails
 * closed, as it does for every other permission.
 */
export const defaultOrganizationRoles: NonNullable<MembershipConfig["roles"]> = {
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
