/**
 * Organizations, teams, memberships and roles as {@link Entity} values for the
 * policy kernel: a user under `Org::`, `Role::"org:<id>:<role>"` (active
 * memberships only) and `Team::`, and a team under its `Org::`. It resolves
 * only those types; merge its slice with the application's own resolver.
 *
 * @example Org admins may update what their organization owns
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import * as Auth from "@thomasfosterau/effect-auth"
 *
 * const orgId = "o1"
 *
 * // "org admins may update anything scoped to their organization"
 * const orgAdminsUpdate = Auth.Policy.role(Auth.OrganizationEntities.orgRoleId(orgId, "admin"), {
 *   resource: Auth.Policy.inScope(Auth.OrganizationEntities.organizationRef(orgId)),
 * })
 *
 * // The organization's projection: alice is an admin, bob a plain member, and
 * // the document belongs to the organization.
 * const alice = Auth.OrganizationEntities.userRef("alice")
 * const bob = Auth.OrganizationEntities.userRef("bob")
 * const doc = Auth.Entity.ref("Document", "doc-1")
 * const graph = Auth.Authorizer.memoryEntityResolver([
 *   Auth.Entity.entity(alice, {
 *     parents: [
 *       Auth.OrganizationEntities.organizationRef(orgId),
 *       Auth.OrganizationEntities.roleRef(orgId, "admin"),
 *     ],
 *   }),
 *   Auth.Entity.entity(bob, {
 *     parents: [
 *       Auth.OrganizationEntities.organizationRef(orgId),
 *       Auth.OrganizationEntities.roleRef(orgId, "member"),
 *     ],
 *   }),
 *   Auth.Entity.entity(doc, { parents: [Auth.OrganizationEntities.organizationRef(orgId)] }),
 * ])
 *
 * const authorizer = Auth.Authorizer.Authorizer.layer({ policies: [orgAdminsUpdate] }).pipe(
 *   Layer.provide(Layer.succeed(Auth.Authorizer.EntityResolver, graph)),
 * )
 *
 * const mayUpdate = (principal: Auth.Entity.EntityRef) =>
 *   Effect.gen(function* () {
 *     const decide = yield* Auth.Authorizer.Authorizer
 *     return yield* decide.check({ action: "document:update", resource: doc })
 *   }).pipe(Auth.Authorizer.CurrentPrincipal.provide(principal), Effect.provide(authorizer))
 *
 * await Effect.runPromise(
 *   Effect.gen(function* () {
 *     assert.equal(yield* mayUpdate(alice), true)
 *     assert.equal(yield* mayUpdate(bob), false)
 *   }),
 * )
 * ```
 *
 * @module organization-entities
 */
import * as Effect from "effect/Effect";
import * as HashSet from "effect/HashSet";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import type * as Errors from "./Errors.ts";
import { MemberStore, OrganizationStore, TeamStore, isActiveMember } from "./Organization.ts";
import * as Entity from "./Entity.ts";
import { EntityResolver } from "./Authorizer.ts";

/** Entity type for organizations. */
export const OrganizationEntityType = "Org";
/** Entity type for teams. */
export const TeamEntityType = "Team";
/** Entity type for users (principals). */
export const UserEntityType = "User";
/** Entity type for roles (principal parents). */
export const RoleEntityType = "Role";

/**
 * The role entity id for a role inside one organization:
 * `org:<organizationId>:<role>`. Roles are namespaced per organization so
 * `admin` in one tenant never matches `admin` in another.
 */
export const orgRoleId = (organizationId: string, role: string): string =>
  `org:${organizationId}:${role}`;

/** `Org::"<organizationId>"`. */
export const organizationRef = (organizationId: string): Entity.EntityRef =>
  Entity.ref(OrganizationEntityType, organizationId);

/** `Team::"<teamId>"`. */
export const teamRef = (teamId: string): Entity.EntityRef => Entity.ref(TeamEntityType, teamId);

/** `User::"<userId>"`. */
export const userRef = (userId: string): Entity.EntityRef => Entity.ref(UserEntityType, userId);

/** `Role::"org:<organizationId>:<role>"`. */
export const roleRef = (organizationId: string, role: string): Entity.EntityRef =>
  Entity.ref(RoleEntityType, orgRoleId(organizationId, role));

/**
 * Keyed by `refKey`: each key keeps its first position and its last entity
 * (the `Map.set` semantics the breadth-first walk relies on).
 */
const byKey = (entities: ReadonlyArray<Entity.Entity>): ReadonlyArray<Entity.Entity> =>
  Array.map(
    Array.dedupeWith(
      entities,
      (left, right) => Entity.refKey(left.ref) === Entity.refKey(right.ref),
    ),
    (first) =>
      Option.getOrElse(
        Array.findLast(
          entities,
          (entity) => Entity.refKey(entity.ref) === Entity.refKey(first.ref),
        ),
        () => first,
      ),
  );

/**
 * What {@link organizationEntityResolver} reads.
 *
 * @since 0.21.0
 * @category models
 */
export interface OrganizationEntityStores {
  readonly organizations: Pick<typeof OrganizationStore.Service, "getOrganizationById">;
  readonly members: Pick<typeof MemberStore.Service, "listMembersByUser">;
  readonly teams: Pick<typeof TeamStore.Service, "getTeam" | "listTeamsForMember">;
}

/**
 * An {@link EntityResolver} backed by the organization stores, projecting
 * users, teams and organizations as described in the module documentation.
 * Unknown references (including `Role::` and every application-defined type)
 * are omitted, which the kernel reads as "no attributes, no parents".
 */
export const organizationEntityResolver = (
  stores: OrganizationEntityStores,
): typeof EntityResolver.Service => {
  const resolveOrganization = (
    organizationId: string,
  ): Effect.Effect<Option.Option<Entity.Entity>, Errors.AuthError> =>
    Effect.map(
      stores.organizations.getOrganizationById(organizationId),
      Option.map((organization) =>
        Entity.entity(organizationRef(organization.id), {
          attributes: { name: organization.name, slug: organization.slug },
        }),
      ),
    );

  const resolveTeam = (
    teamId: string,
  ): Effect.Effect<Option.Option<Entity.Entity>, Errors.AuthError> =>
    Effect.map(
      stores.teams.getTeam(teamId),
      Option.map((team) =>
        Entity.entity(teamRef(team.id), {
          attributes: { name: team.name, organizationId: team.organizationId },
          parents: [organizationRef(team.organizationId)],
        }),
      ),
    );

  /**
   * A user's parents: one `Org::` and one `Role::` per membership, plus a
   * `Team::` per team membership. A user with no memberships still resolves
   * (to an entity with no parents) - absence of parents is the answer.
   *
   * Deactivated memberships are skipped: `Organization.ts` treats an inactive
   * member as a non-member for every permission question, and the policy
   * kernel has to agree - otherwise a deactivated owner would keep deciding
   * policies through `Role::"org:<id>:owner"`.
   */
  const resolveUser = (userId: string): Effect.Effect<Entity.Entity, Errors.AuthError> =>
    Effect.gen(function* () {
      const allMemberships = yield* stores.members.listMembersByUser(userId);
      const memberships = allMemberships.filter(isActiveMember);
      const membershipParents = Array.flatMap(memberships, (membership) => [
        organizationRef(membership.organizationId),
        roleRef(membership.organizationId, membership.role),
      ]);
      const teamsPerOrganization = yield* Effect.forEach(
        memberships,
        (membership) => stores.teams.listTeamsForMember(membership.organizationId, userId),
        { concurrency: 1 },
      );

      const teamParents = Array.flatMap(teamsPerOrganization, (teams) =>
        Array.map(teams, (team) => teamRef(team.id)),
      );
      return Entity.entity(userRef(userId), { parents: [...membershipParents, ...teamParents] });
    });

  const resolveOne = (
    ref: Entity.EntityRef,
  ): Effect.Effect<Option.Option<Entity.Entity>, Errors.AuthError> =>
    Match.value(ref.type).pipe(
      Match.when(UserEntityType, () => Effect.asSome(resolveUser(ref.id))),
      Match.when(TeamEntityType, () => resolveTeam(ref.id)),
      Match.when(OrganizationEntityType, () => resolveOrganization(ref.id)),
      Match.orElse(() => Effect.succeedNone),
    );

  /**
   * One breadth-first layer: resolve the not-yet-seen refs of `frontier`, then
   * recurse on their parents until no new refs remain.
   */
  const walk = (
    frontier: ReadonlyArray<Entity.EntityRef>,
    seen: HashSet.HashSet<string>,
    resolved: ReadonlyArray<Entity.Entity>,
  ): Effect.Effect<ReadonlyArray<Entity.Entity>, Errors.AuthError> => {
    if (Array.isReadonlyArrayEmpty(frontier)) return Effect.succeed(resolved);
    const pending = Array.filter(
      Array.dedupeWith(frontier, (left, right) => Entity.refKey(left) === Entity.refKey(right)),
      (ref) => !HashSet.has(seen, Entity.refKey(ref)),
    );
    const nextSeen = Array.reduce(pending, seen, (acc, ref) =>
      HashSet.add(acc, Entity.refKey(ref)),
    );
    return Effect.flatMap(Effect.forEach(pending, resolveOne, { concurrency: 1 }), (entities) => {
      const found = Array.getSomes(entities);
      return walk(
        Array.flatMap(found, (entity) => entity.parents),
        nextSeen,
        [...resolved, ...found],
      );
    });
  };

  return {
    resolve: Effect.fn("OrganizationEntities.resolve")(function* (
      refs: ReadonlyArray<Entity.EntityRef>,
    ) {
      // Breadth-first over the parent DAG so the slice carries the ancestors
      // the resolver contract promises (a user's teams, a team's organization).
      return byKey(yield* walk(refs, HashSet.empty<string>(), []));
    }),
  };
};

/**
 * Layer providing {@link EntityResolver} from the {@link OrganizationStore},
 * {@link MemberStore} and {@link TeamStore} in context.
 */
export const layer: Layer.Layer<
  EntityResolver,
  never,
  OrganizationStore | MemberStore | TeamStore
> = Layer.effect(
  EntityResolver,
  Effect.gen(function* () {
    return organizationEntityResolver({
      organizations: yield* OrganizationStore,
      members: yield* MemberStore,
      teams: yield* TeamStore,
    });
  }),
);
