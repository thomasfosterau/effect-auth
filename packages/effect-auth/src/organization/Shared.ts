/**
 * What the organization services share.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import { Hex } from "effect/encoding";
import { SecureRandom } from "effect/crypto";
import { OrganizationError, type Organization, type Member } from "./Model.ts";
import {
  OrganizationStore,
  MemberStore,
  InvitationStore,
  TeamStore,
  OrgRoleStore,
} from "./Stores.ts";

/** Generate a random identifier for the module's records. */
export const idGenerator = Effect.map(
  SecureRandom.SecureRandom,
  (crypto) => (): Effect.Effect<string> => crypto.randomBytes(16).pipe(Effect.map(Hex.encode)),
);

/** Load an organization, failing when it does not exist. */
export const getOrganizationOrFail = (
  organizations: Pick<typeof OrganizationStore.Service, "getOrganizationById">,
  organizationId: string,
): Effect.Effect<Organization, OrganizationError | Errors.AuthError> =>
  Effect.gen(function* () {
    const found = yield* organizations.getOrganizationById(organizationId);
    if (Option.isNone(found)) {
      return yield* new OrganizationError({ message: "Organization not found" });
    }

    return found.value;
  });

/**
 * The organization's custom definition of exactly `role`, never one a
 * loosely comparing store matched (`Owner` or `owner ` for `owner`).
 */
export const customRole = (
  orgRoles: Pick<typeof OrgRoleStore.Service, "getOrgRole">,
  organizationId: string,
  role: string,
) =>
  Effect.map(
    orgRoles.getOrgRole(organizationId, role),
    Option.filter((found) => found.role === role),
  );

/**
 * The invitations addressed to exactly `email`. A store that compares
 * loosely (a MySQL `_ai_ci` collation) returns `josé@…`'s for `jose@…`;
 * those are another address's, so they are dropped here, as
 * `lookupIdentifier` drops a loose identifier match.
 */
export const invitationsTo = (
  invitations: Pick<typeof InvitationStore.Service, "listInvitationsByEmail">,
  email: string,
) =>
  Effect.map(invitations.listInvitationsByEmail(email), (found) =>
    found.filter((invitation) => invitation.email === email),
  );

/** The role new members get when the caller names none. */
export const defaultRoleOf = (organization: Organization): string =>
  organization.defaultRole ?? "member";

/** Delete a membership and its team memberships in the organization. */
export const deleteMembershipFrom = (
  members: Pick<typeof MemberStore.Service, "deleteMember">,
  teams: Option.Option<Pick<typeof TeamStore.Service, "listTeamsForMember" | "removeTeamMember">>,
  member: Member,
): Effect.Effect<void, Errors.AuthError> =>
  Effect.gen(function* () {
    yield* members.deleteMember(member.id);
    // Cascade: leaving the organization also leaves all of its teams.
    if (Option.isNone(teams)) return;
    const store = teams.value;
    const joined = yield* store.listTeamsForMember(member.organizationId, member.userId);
    yield* Effect.forEach(joined, (team) => store.removeTeamMember(team.id, member.userId), {
      concurrency: 1,
      discard: true,
    });
  });
