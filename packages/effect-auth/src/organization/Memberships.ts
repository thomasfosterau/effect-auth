import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import type * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { isManagedUser } from "../ManagedUser.ts";
import { IdentifierStore } from "../Identifier.ts";
import { parsePermission, permissionMatches } from "../Permission.ts";
import { UserStore } from "../UserStore.ts";
import { activeOwners, isActiveMember } from "../OrganizationOwners.ts";
import {
  OrganizationError,
  OrganizationConfigError,
  type Organization,
  type Member,
  missingPermission,
  notAMember,
  defaultOrganizationRoles,
  OrganizationOwnerRole,
} from "./Model.ts";
import {
  OrganizationStore,
  MemberStore,
  TeamStore,
  OrgRoleStore,
  OrganizationDomainStore,
} from "./Stores.ts";
import {
  idGenerator,
  getOrganizationOrFail,
  customRole,
  defaultRoleOf,
  deleteMembershipFrom,
} from "./Shared.ts";

/**
 * Configuration of {@link MembershipService}.
 *
 * @since 0.21.0
 * @category models
 */
export interface MembershipConfig {
  /** Maximum number of members per organization (default: 100) */
  readonly membershipLimit?: number;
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

/**
 * Who belongs to an organization and what their role lets them do. Every other
 * organization service asks it for permissions, so the role map
 * ({@link MembershipConfig.roles}) is configured here alone.
 *
 * @since 0.21.0
 * @category services
 */
export class MembershipService extends Context.Service<
  MembershipService,
  {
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
     * {@link MembershipConfig.onMemberDeactivated}.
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
     * permission is not granted, and otherwise answers the membership that
     * grants it.
     */
    readonly requirePermission: (
      userId: string,
      organizationId: string,
      permission: string,
    ) => Effect.Effect<Member, OrganizationError | Errors.AuthError>;

    /**
     * Answer the user's active membership of the organization (any role), or fail
     * with `OrganizationError`: the check every member-only read makes. A
     * non-member, a deactivated member and an organization that does not
     * exist are refused alike.
     */
    readonly requireMembership: (
      userId: string,
      organizationId: string,
    ) => Effect.Effect<Member, OrganizationError | Errors.AuthError>;

    /**
     * The permissions `role` resolves to in the organization: its custom
     * {@link OrgRole} when one exists (it *replaces* the static entry, no
     * merging), else the static `config.roles` entry, else `None`, which grants
     * nothing.
     */
    readonly rolePermissions: (
      organizationId: string,
      role: string,
    ) => Effect.Effect<Option.Option<ReadonlyArray<string>>, Errors.AuthError>;

    /** The static `config.roles` entry of `role`, whatever an organization redefines. */
    readonly staticRolePermissions: (role: string) => Option.Option<ReadonlyArray<string>>;

    /**
     * Refuse unless `actor`'s role grants every one of `permissions`: nobody
     * grants beyond what they hold. `subject` names what carries them in the
     * refusal.
     */
    readonly requireHolds: (
      organizationId: string,
      actor: Member,
      permissions: ReadonlyArray<string>,
      subject: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Refuse to hand out `role` (on a membership, an invitation or as the
     * default) unless the organization defines it and `actor` holds every
     * permission it carries, the owner role and custom roles alike.
     */
    readonly requireGrant: (
      organizationId: string,
      actor: Member,
      role: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /** Refuse once the organization has `membershipLimit` members. */
    readonly ensureCapacity: (
      organizationId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Write an active membership with no check at all: no permission, no
     * limit, no grant rule. For code that has made them itself, as accepting
     * an invitation and JIT provisioning do; everything else calls
     * {@link addMember}.
     */
    readonly createMembership: (
      organizationId: string,
      userId: string,
      role: string,
    ) => Effect.Effect<Member, Errors.AuthError>;
  }
>()("@effect-auth/MembershipService") {
  /**
   * Construct a Layer providing this service.
   *
   * `addMember` reads the user it adds (`UserStore`, `IdentifierStore`, and
   * `OrganizationDomainStore` when provided) to check the organization manages
   * them.
   *
   * @since 0.21.0
   */
  static readonly layer = (config: MembershipConfig = {}) =>
    Layer.effect(MembershipService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Create the membership service.
 */
const make = (config: MembershipConfig) =>
  Effect.gen(function* () {
    const membershipLimit = config.membershipLimit ?? 100;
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
      Record.get(roles, role);

    const organizations = yield* OrganizationStore;
    const members = yield* MemberStore;
    const teams = yield* TeamStore;
    const orgRoles = yield* OrgRoleStore;
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const generateId = yield* idGenerator;
    // Organizations need not claim domains; where they do, a verified one
    // makes a user managed.
    const domainStoreOption = yield* Effect.serviceOption(OrganizationDomainStore);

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
        const custom = yield* customRole(orgRoles, organizationId, role);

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
        const unheld = Array.findFirst(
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
     * The actor's membership *for authorization purposes*: the row only counts
     * while it is active, so a deactivated member is indistinguishable from a
     * stranger everywhere a permission is decided.
     */
    const getActiveMember = (organizationId: string, userId: string) =>
      Effect.map(members.getMember(organizationId, userId), Option.filter(isActiveMember));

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

    /** Enforce the per-organization membership limit before adding a member. */
    const ensureMembershipCapacity = (organizationId: string) =>
      Effect.gen(function* () {
        const count = yield* members.countMembersByOrganization(organizationId);
        if (count >= membershipLimit) {
          return yield* new OrganizationError({
            message: "Organization has reached its membership limit",
          });
        }
        return yield* Effect.void;
      });

    /**
     * Number of *active* members holding the protected owner (creator) role.
     * Inactive owners cannot act, so counting them would let an organization
     * deactivate its way into having nobody who can administer it.
     */
    const countOwners = (organizationId: string) =>
      Effect.map(
        members.listMembersByOrganization(organizationId),
        (listed) => activeOwners(listed, creatorRole).length,
      );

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
        return yield* members.createMember(member);
      });

    /** Load a membership (active or not), failing when there is none. */
    const getMemberOrFail = (organizationId: string, memberUserId: string) =>
      Effect.gen(function* () {
        const foundMember = yield* members.getMember(organizationId, memberUserId);
        if (Option.isNone(foundMember)) {
          return yield* new OrganizationError({ message: "Member not found" });
        }

        const member = foundMember.value;
        return member;
      });

    return MembershipService.of({
      getMemberById: Effect.fn("MembershipService.getMemberById")(function* (memberId: string) {
        return yield* members.getMemberById(memberId);
      }),

      addMember: Effect.fn("MembershipService.addMember")(function* (
        actorId: string,
        organizationId: string,
        userId: string,
        role?: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:create");
        const organization = yield* getOrganizationOrFail(organizations, organizationId);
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

        const existing = yield* members.getMember(organizationId, userId);
        if (Option.isSome(existing)) {
          return yield* new OrganizationError({
            message: "User is already a member of this organization",
          });
        }

        yield* ensureMembershipCapacity(organizationId);
        return yield* createMembership(organizationId, userId, granted);
      }),

      leaveOrganization: Effect.fn("MembershipService.leaveOrganization")(function* (
        userId: string,
        organizationId: string,
      ) {
        const foundMember = yield* members.getMember(organizationId, userId);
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
        return yield* deleteMembershipFrom(members, Option.some(teams), member);
      }),

      removeMember: Effect.fn("MembershipService.removeMember")(function* (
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

        return yield* deleteMembershipFrom(members, Option.some(teams), target);
      }),

      updateMemberRole: Effect.fn("MembershipService.updateMemberRole")(function* (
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

        return yield* members.updateMember({ ...target, role });
      }),

      deactivateMember: Effect.fn("MembershipService.deactivateMember")(function* (
        actorId: string,
        organizationId: string,
        memberUserId: string,
      ) {
        const actor = yield* requireMemberPermission(actorId, organizationId, "member:update");
        const organization = yield* getOrganizationOrFail(organizations, organizationId);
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

        const deactivated = yield* members.updateMember({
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

      reactivateMember: Effect.fn("MembershipService.reactivateMember")(function* (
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
        return yield* members.updateMember({ ...rest, status: "active", role: restored });
      }),

      checkPermission: Effect.fn("MembershipService.checkPermission")(function* (
        userId: string,
        organizationId: string,
        permission: string,
      ) {
        const foundMember = yield* getActiveMember(organizationId, userId);
        if (Option.isNone(foundMember)) return false;
        const member = foundMember.value;
        return yield* roleHasPermission(organizationId, member.role, permission);
      }),

      requirePermission: Effect.fn("MembershipService.requirePermission")(requireMemberPermission),

      requireMembership: Effect.fn("MembershipService.requireMembership")(requireMembership),

      rolePermissions: resolveRolePermissions,
      staticRolePermissions,
      requireHolds: requireHoldsAll,
      requireGrant: requireGrantable,
      ensureCapacity: ensureMembershipCapacity,
      createMembership,
    });
  });
