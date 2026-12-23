/**
 * Organizations: members with role-checked `"resource:action"` permissions,
 * invitations, teams, per-organization roles that replace the static ones,
 * deactivatable memberships and DNS-verified domains. The active organization
 * is a session attribute; authorize every request against the membership, never
 * the attribute.
 *
 * @module organization
 */
import * as Layer from "effect/Layer";
import { OrganizationDomainService } from "./organization/Domains.ts";
import { type InvitationConfig, InvitationService } from "./organization/Invitations.ts";
import { type MembershipConfig, MembershipService } from "./organization/Memberships.ts";
import {
  type OrganizationServiceConfig,
  OrganizationService,
} from "./organization/Organizations.ts";
import { OrgRoleService } from "./organization/OrgRoles.ts";
import { TeamService } from "./organization/Teams.ts";

export { isActiveMember } from "./OrganizationOwners.ts";
export {
  OrganizationError,
  OrganizationConfigError,
  type Organization,
  type MemberStatus,
  type Member,
  missingPermission,
  notAMember,
  type InvitationStatus,
  type Invitation,
  type Team,
  type TeamMember,
  type OrgRole,
  type DomainVerificationState,
  type DomainVerificationStrategy,
  type OrganizationDomain,
  type DomainVerificationResult,
  defaultOrganizationRoles,
  OrganizationOwnerRole,
} from "./organization/Model.ts";
export {
  OrganizationStore,
  MemberStore,
  InvitationStore,
  TeamStore,
  OrgRoleStore,
  type OrganizationStores,
  type OrganizationStoresImplementation,
  organizationStores,
  OrganizationDomainStore,
  applyDomainVerification,
  memoryOrganizationDomainStore,
  DomainVerifier,
} from "./organization/Stores.ts";
export { type MembershipConfig, MembershipService } from "./organization/Memberships.ts";
export {
  type OrganizationServiceConfig,
  type CreateOrganizationInput,
  type UpdateOrganizationInput,
  type FullOrganization,
  OrganizationService,
} from "./organization/Organizations.ts";
export {
  type InvitationConfig,
  type InviteMemberInput,
  type InvitationDelivery,
  type InvitationResponseInput,
  type AcceptInvitationInput,
  type AcceptedInvitation,
  InvitationService,
} from "./organization/Invitations.ts";
export { type CreateTeamInput, type UpdateTeamInput, TeamService } from "./organization/Teams.ts";
export { type UpsertOrgRoleInput, OrgRoleService } from "./organization/OrgRoles.ts";
export {
  type AddOrganizationDomainInput,
  type AttestDomainOptions,
  OrganizationDomainService,
} from "./organization/Domains.ts";

/**
 * Configuration of every organization service, as {@link layer} takes it.
 *
 * The limits (`organizationLimit`, `membershipLimit`,
 * `pendingInvitationLimit`) and the slug check read a count and then write, so
 * requests that run concurrently can each pass the same remaining slot: they
 * bound ordinary use, not a determined burst. The guarantee that holds under
 * concurrency is the store's unique `(organizationId, userId)` membership.
 */
export interface OrganizationConfig
  extends OrganizationServiceConfig, MembershipConfig, InvitationConfig {}

/**
 * Every organization service: {@link OrganizationService},
 * {@link MembershipService}, {@link InvitationService}, {@link TeamService},
 * {@link OrgRoleService} and {@link OrganizationDomainService}.
 *
 * Requires the five `OrganizationStores`, `IdentifierStore`,
 * `EmailPasswordStore`, `SessionService` and `UserStore`. An application that
 * wants fewer features merges the services it uses over
 * `MembershipService.layer` instead, or provides a store's `disabled` layer.
 *
 * @since 0.21.0
 * @category layers
 */
export const layer = (config: OrganizationConfig = {}) =>
  Layer.mergeAll(
    OrganizationService.layer(config),
    InvitationService.layer(config),
    TeamService.layer,
    OrgRoleService.layer,
    OrganizationDomainService.layer,
  ).pipe(Layer.provideMerge(MembershipService.layer(config)));
