/**
 * WorkOS roles in the core's authorization kernel. A session's `workos.role`
 * and `workos.roles` (from its verified access token) become `Role::` parents
 * of the signed-in `User::`, so `Auth.Rbac.policies` written for those role
 * slugs decide as they do over the core's own role tables. Organizations are
 * read-only here: membership and roles are managed in WorkOS.
 *
 * @since 0.1.0
 */
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import { SessionAttribute } from "./Session.ts";

/**
 * The role slugs a session carries, `workos.role` first, without duplicates.
 *
 * @since 0.1.0
 * @category utils
 */
export const sessionRoles = (session: Auth.Types.Session): ReadonlyArray<string> => {
  const role = session.attributes[SessionAttribute.role];
  const roles = session.attributes[SessionAttribute.roles];
  return Array.dedupe([
    ...(Predicate.isString(role) && role !== "" ? [role] : []),
    ...(globalThis.Array.isArray(roles)
      ? roles.filter((result): result is string => Predicate.isString(result) && result !== "")
      : []),
  ]);
};

/**
 * Options for {@link entityResolverLayer}.
 *
 * @since 0.1.0
 * @category models
 */
export interface EntityResolverOptions {
  /** Role inheritance, as `Auth.Rbac`'s `roleHierarchy`: `{ admin: ["member"] }`. */
  readonly roleHierarchy?: Readonly<Record<string, ReadonlyArray<string>>>;
  /** The principal type the session's user is, `User` by default (`Auth.Rbac.DefaultPrincipalType`). */
  readonly principalType?: string;
}

/**
 * An `EntityResolver` that gives the current session's user its WorkOS roles
 * as parents. It reads `CurrentSession` when it resolves, so it knows only
 * the caller: any other `User::` it is asked for is unknown (no roles). Role
 * entities carry their `roleHierarchy` parents.
 *
 * @since 0.1.0
 * @category layers
 */
export const entityResolverLayer = (
  options: EntityResolverOptions = {},
): Layer.Layer<Auth.Authorizer.EntityResolver> => {
  const principalType = options.principalType ?? Auth.Rbac.DefaultPrincipalType;
  const hierarchy = options.roleHierarchy ?? {};
  const roleEntities = Array.dedupe([
    ...Record.keys(hierarchy),
    ...Record.values(hierarchy).flat(),
  ]).map((role) =>
    Auth.Entity.entity(Auth.Rbac.roleRef(role), {
      parents: (hierarchy[role] ?? []).map(Auth.Rbac.roleRef),
    }),
  );
  return Layer.succeed(Auth.Authorizer.EntityResolver)({
    resolve: (refs) =>
      Effect.gen(function* () {
        const session = yield* Effect.serviceOption(Auth.SessionContext.CurrentSession);
        const caller = Option.map(session, (state) =>
          Auth.Entity.entity(Auth.Entity.ref(principalType, state.userId), {
            parents: sessionRoles(state).map(Auth.Rbac.roleRef),
          }),
        );
        const known = [...Option.toArray(caller), ...roleEntities];
        const extraRoles = Option.match(caller, {
          onNone: () => [],
          onSome: (entity) =>
            entity.parents
              .filter(
                (parent) =>
                  !roleEntities.some((roleEntity) => Auth.Entity.refEquals(roleEntity.ref, parent)),
              )
              .map((parent) => Auth.Entity.entity(parent)),
        });
        return yield* Auth.Authorizer.memoryEntityResolver([...known, ...extraRoles]).resolve(refs);
      }),
  });
};
