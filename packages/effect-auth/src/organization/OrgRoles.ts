import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { OrganizationError, type Member, type OrgRole, OrganizationOwnerRole } from "./Model.ts";
import { OrganizationStore, OrgRoleStore } from "./Stores.ts";
import { idGenerator, getOrganizationOrFail, customRole } from "./Shared.ts";
import { MembershipService } from "./Memberships.ts";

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

const make = Effect.fnUntraced(function* () {
  const memberships = yield* MembershipService;
  const organizations = yield* OrganizationStore;
  const orgRoles = yield* OrgRoleStore;
  const creatorRole = yield* OrganizationOwnerRole;
  const generateId = yield* idGenerator;

  /**
   * Refuse to redefine or delete `role` unless the actor holds every
   * permission it currently resolves to, custom or static: a
   * custom-role write takes those away from every member holding it.
   */
  const requireHoldsCurrent = (organizationId: string, actor: Member, role: string) =>
    Effect.flatMap(memberships.rolePermissions(organizationId, role), (permissions) =>
      memberships.requireHolds(
        organizationId,
        actor,
        Option.getOrElse(permissions, () => []),
        `The '${role}' role currently`,
      ),
    );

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

  return OrgRoleService.of({
    upsertOrgRole: Effect.fn("OrgRoleService.upsertOrgRole")(function* (
      actorUserId: string,
      organizationId: string,
      input: UpsertOrgRoleInput,
    ) {
      const actor = yield* memberships.requirePermission(
        actorUserId,
        organizationId,
        "role:manage",
      );
      yield* getOrganizationOrFail(organizations, organizationId);
      yield* ensureNotOwnerRole(input.role);
      yield* ensureNotOwnRole(actor, input.role, "redefine");
      // The grant rule: the new definition is a grant, and
      // whatever the name carries now (custom or static) is taken away.
      yield* memberships.requireHolds(
        organizationId,
        actor,
        input.permissions,
        `The '${input.role}' role`,
      );
      yield* requireHoldsCurrent(organizationId, actor, input.role);

      const now = yield* DateTime.now;
      const existing = yield* customRole(orgRoles, organizationId, input.role);
      return yield* orgRoles.upsertOrgRole({
        id: Option.isSome(existing) ? existing.value.id : yield* generateId(),
        organizationId,
        role: input.role,
        permissions: input.permissions,
        createdAt: Option.match(existing, {
          onNone: () => now,
          onSome: (orgRole) => orgRole.createdAt,
        }),
        updatedAt: now,
      });
    }),

    deleteOrgRole: Effect.fn("OrgRoleService.deleteOrgRole")(function* (
      actorUserId: string,
      organizationId: string,
      role: string,
    ) {
      const actor = yield* memberships.requirePermission(
        actorUserId,
        organizationId,
        "role:manage",
      );
      yield* ensureNotOwnerRole(role);
      yield* ensureNotOwnRole(actor, role, "delete");
      const existing = yield* customRole(orgRoles, organizationId, role);
      if (Option.isNone(existing)) return;
      // Deleting takes away the custom definition and brings back the
      // static entry, if any: the actor must hold both.
      yield* requireHoldsCurrent(organizationId, actor, role);
      yield* memberships.requireHolds(
        organizationId,
        actor,
        Option.getOrElse(memberships.staticRolePermissions(role), () => []),
        `The '${role}' role`,
      );
      yield* orgRoles.deleteOrgRole(organizationId, role);
    }),

    getOrgRoleById: Effect.fn("OrgRoleService.getOrgRoleById")(function* (orgRoleId: string) {
      return yield* orgRoles.getOrgRoleById(orgRoleId);
    }),

    listOrgRoles: Effect.fn("OrgRoleService.listOrgRoles")(function* (
      actorUserId: string,
      organizationId: string,
    ) {
      yield* memberships.requireMembership(actorUserId, organizationId);
      return yield* orgRoles.listOrgRoles(organizationId);
    }),
  });
});

/**
 * Custom roles an organization defines for itself.
 *
 * @since 0.21.0
 * @category services
 */
export class OrgRoleService extends Context.Service<
  OrgRoleService,
  {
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
     * The custom role definition with this id; `None` when there is none. No
     * permission is checked, as for {@link MembershipService.getMemberById}: the operation
     * applied to it (`upsertOrgRole`, `deleteOrgRole`) decides.
     */
    readonly getOrgRoleById: (
      orgRoleId: string,
    ) => Effect.Effect<Option.Option<OrgRole>, Errors.AuthError>;

    /**
     * List the organization's custom role definitions. Any member of the
     * organization may do so.
     */
    readonly listOrgRoles: (
      actorUserId: string,
      organizationId: string,
    ) => Effect.Effect<ReadonlyArray<OrgRole>, OrganizationError | Errors.AuthError>;
  }
>()("@effect-auth/OrgRoleService") {
  /**
   * Construct a Layer providing this service.
   *
   * @since 0.21.0
   */
  static readonly layer = Layer.effect(OrgRoleService, make()).pipe(
    Layer.provide(PlatformCrypto.layer),
  );
}
