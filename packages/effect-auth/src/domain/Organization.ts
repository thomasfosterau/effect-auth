import * as Schema from "effect/Schema";
import type * as Organizations from "../Organization.ts";
import * as Types from "../Types.ts";
import * as Model from "./Model.ts";

const OrganizationState: Schema.Codec<Organizations.Organization, unknown> = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  slug: Schema.String,
  logo: Schema.optionalKey(Schema.String),
  metadata: Types.JsonObject,
  defaultRole: Schema.optionalKey(Schema.String),
  jitProvisioning: Schema.optionalKey(Schema.Boolean),
  createdAt: Schema.DateTimeUtc,
});

/** The organization aggregate. Its members, invitations, teams and roles are aggregates of their own. */
export const Organization = Model.wholeRecord("Organization", OrganizationState, {
  lookups: ["id", "slug"],
  unique: { "Organization.slug": ["slug"] },
});

const InvitationState: Schema.Codec<Organizations.Invitation, unknown> = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  email: Schema.String,
  tokenHash: Schema.String,
  role: Schema.String,
  status: Schema.Literals(["pending", "accepted", "rejected", "canceled"]),
  inviterId: Schema.String,
  expiresAt: Schema.DateTimeUtc,
  createdAt: Schema.DateTimeUtc,
  sentAt: Schema.optionalKey(Schema.DateTimeUtc),
});

/** The invitation aggregate. */
export const Invitation = Model.wholeRecord("Invitation", InvitationState, {
  lookups: ["id", "organizationId", "email"],
});

const TeamState: Schema.Codec<Organizations.Team, unknown> = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  name: Schema.String,
  createdAt: Schema.DateTimeUtc,
  updatedAt: Schema.DateTimeUtc,
});

/** The team aggregate. */
export const Team = Model.wholeRecord("Team", TeamState, { lookups: ["id", "organizationId"] });

const TeamMemberState: Schema.Codec<Organizations.TeamMember, unknown> = Schema.Struct({
  id: Schema.String,
  teamId: Schema.String,
  userId: Schema.String,
  createdAt: Schema.DateTimeUtc,
});

/** The team membership aggregate: one user in one team. */
export const TeamMembership = Model.wholeRecord("TeamMembership", TeamMemberState, {
  lookups: ["id", "teamId", "userId"],
  unique: { "TeamMembership.team_user": ["teamId", "userId"] },
});

const OrgRoleState: Schema.Codec<Organizations.OrgRole, unknown> = Schema.Struct({
  id: Schema.String,
  organizationId: Schema.String,
  role: Schema.String,
  permissions: Schema.Array(Schema.String),
  createdAt: Schema.DateTimeUtc,
  updatedAt: Schema.DateTimeUtc,
});

/** The custom role aggregate: one role definition in one organization. */
export const OrganizationRole = Model.wholeRecord("OrganizationRole", OrgRoleState, {
  lookups: ["id", "organizationId", "role"],
  unique: { "OrganizationRole.organization_role": ["organizationId", "role"] },
});
