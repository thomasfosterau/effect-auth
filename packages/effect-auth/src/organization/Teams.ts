import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import {
  OrganizationError,
  missingPermission,
  notAMember,
  type Team,
  type TeamMember,
} from "./Model.ts";
import { OrganizationStore, MemberStore, TeamStore } from "./Stores.ts";
import { idGenerator, getOrganizationOrFail } from "./Shared.ts";
import { MembershipService } from "./Memberships.ts";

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

const make = Effect.fnUntraced(function* () {
  const memberships = yield* MembershipService;
  const organizations = yield* OrganizationStore;
  const members = yield* MemberStore;
  const teams = yield* TeamStore;
  const generateId = yield* idGenerator;

  /**
   * Load a team, failing with `refusal` when it does not exist: the error
   * the caller's check gives a stranger, so an unknown team id and another
   * tenant's team are refused alike.
   */
  const getTeamOr = (teamId: string, refusal: OrganizationError) =>
    Effect.gen(function* () {
      const foundTeam = yield* teams.getTeam(teamId);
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
      yield* memberships.requirePermission(userId, team.organizationId, permission);

      return team;
    });

  return TeamService.of({
    createTeam: Effect.fn("TeamService.createTeam")(function* (
      actorUserId: string,
      organizationId: string,
      input: CreateTeamInput,
    ) {
      yield* memberships.requirePermission(actorUserId, organizationId, "team:create");
      yield* getOrganizationOrFail(organizations, organizationId);

      const now = yield* DateTime.now;
      const team: Team = {
        id: yield* generateId(),
        organizationId,
        name: input.name,
        createdAt: now,
        updatedAt: now,
      };
      return yield* teams.createTeam(team);
    }),

    updateTeam: Effect.fn("TeamService.updateTeam")(function* (
      actorUserId: string,
      teamId: string,
      input: UpdateTeamInput,
    ) {
      const team = yield* requireTeamPermission(actorUserId, teamId, "team:update");

      const foundUpdated = yield* teams.updateTeam({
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

    deleteTeam: Effect.fn("TeamService.deleteTeam")(function* (
      actorUserId: string,
      teamId: string,
    ) {
      yield* requireTeamPermission(actorUserId, teamId, "team:delete");
      // The store cascades the team's memberships.
      yield* teams.deleteTeam(teamId);
    }),

    addTeamMember: Effect.fn("TeamService.addTeamMember")(function* (
      actorUserId: string,
      teamId: string,
      memberUserId: string,
    ) {
      const team = yield* requireTeamPermission(actorUserId, teamId, "team:manage-members");

      const member = yield* members.getMember(team.organizationId, memberUserId);
      if (Option.isNone(member)) {
        return yield* new OrganizationError({
          message: "User is not a member of this organization",
        });
      }

      const existing = yield* teams.listTeamMembers(teamId);
      if (existing.some((teamMember) => teamMember.userId === memberUserId)) {
        return yield* new OrganizationError({ message: "User is already a member of this team" });
      }

      return yield* teams.addTeamMember({
        id: yield* generateId(),
        teamId,
        userId: memberUserId,
        createdAt: yield* DateTime.now,
      });
    }),

    removeTeamMember: Effect.fn("TeamService.removeTeamMember")(function* (
      actorUserId: string,
      teamId: string,
      memberUserId: string,
    ) {
      yield* requireTeamPermission(actorUserId, teamId, "team:manage-members");
      yield* teams.removeTeamMember(teamId, memberUserId);
    }),

    getTeamMemberById: Effect.fn("TeamService.getTeamMemberById")(function* (teamMemberId: string) {
      return yield* teams.getTeamMemberById(teamMemberId);
    }),

    listTeams: Effect.fn("TeamService.listTeams")(function* (
      actorUserId: string,
      organizationId: string,
    ) {
      yield* memberships.requireMembership(actorUserId, organizationId);
      return yield* teams.listTeams(organizationId);
    }),

    listTeamMembers: Effect.fn("TeamService.listTeamMembers")(function* (
      actorUserId: string,
      teamId: string,
    ) {
      const team = yield* getTeamOr(teamId, notAMember());
      yield* memberships.requireMembership(actorUserId, team.organizationId);
      return yield* teams.listTeamMembers(teamId);
    }),

    listTeamsForMember: Effect.fn("TeamService.listTeamsForMember")(function* (
      actorUserId: string,
      organizationId: string,
      userId: string,
    ) {
      yield* memberships.requireMembership(actorUserId, organizationId);
      return yield* teams.listTeamsForMember(organizationId, userId);
    }),
  });
});

/**
 * Teams inside an organization, and who is in them.
 *
 * @since 0.21.0
 * @category services
 */
export class TeamService extends Context.Service<
  TeamService,
  {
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
     * The team membership with this id; `None` when there is none. No
     * permission is checked, as for {@link MembershipService.getMemberById}: the operation
     * applied to it (`removeTeamMember`) decides.
     */
    readonly getTeamMemberById: (
      teamMemberId: string,
    ) => Effect.Effect<Option.Option<TeamMember>, Errors.AuthError>;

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
  }
>()("@effect-auth/TeamService") {
  /**
   * Construct a Layer providing this service.
   *
   * @since 0.21.0
   */
  static readonly layer = Layer.effect(TeamService, make()).pipe(
    Layer.provide(PlatformCrypto.layer),
  );
}
