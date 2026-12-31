/**
 * Platform administration: users, bans and impersonation.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Predicate from "effect/Predicate";
import { HttpApiBuilder } from "effect/http-api";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { UserService } from "../../User.ts";
import type { BanUserOptions, ListUsersQuery } from "../../Admin.ts";
import * as Types from "../../Types.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import { hookFailures, adminFailures, internalServerError } from "../Failures.ts";
import { HttpCookieConfig } from "../CookieConfig.ts";
import { adminActor, asAdmin, lastOwnerConflict, adminAction } from "../AdminCaller.ts";
import { loadAdminUserResource, loadUserResource, CURRENT } from "../UserResources.ts";
import { issueSession, clearSessionCookies } from "../SessionResponse.ts";
import { resolveAdmin } from "../OptionalServices.ts";
import { resolveSession } from "../RequestSession.ts";

// The service inputs below leave an optional key out rather than set it to
// `undefined` (`exactOptionalPropertyTypes`), so each is built field by field.

/** `GET /admin/users`' query as the admin service's listing query. */
const listUsersQuery = (query: {
  readonly page?: { readonly offset?: number; readonly limit?: number };
  readonly filter?: { readonly email?: string };
}): ListUsersQuery => ({
  ...(query.page?.limit !== undefined && { limit: query.page.limit }),
  ...(query.page?.offset !== undefined && { offset: query.page.offset }),
  ...(query.filter?.email !== undefined && { searchEmail: query.filter.email }),
});

/** A ban's `reason` and `expiresIn`, as the admin service's ban options. */
const banOptions = (attributes: {
  readonly reason?: string;
  readonly expiresIn?: number;
}): BanUserOptions => ({
  ...(attributes.reason !== undefined && { reason: attributes.reason }),
  ...(attributes.expiresIn !== undefined && { expiresIn: attributes.expiresIn }),
});

/**
 * Layer implementing the `admin-users` group: user administration (see
 * `adminUsersGroup` in `HttpApi.ts`).
 */
export const adminUsersGroupLayer = HttpApiBuilder.group(AuthApi, "admin-users", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("list", ({ query, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          const result = yield* asAdmin(admin.listUsers(actor, listUsersQuery(query)));
          const users = yield* Effect.forEach(result.users, loadAdminUserResource, {
            concurrency: 1,
          });

          return Handlers.collection(users, { meta: { total: result.total } });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          const user = yield* asAdmin(
            admin.setRole(actor, params.id, payload.data.attributes.role),
          );

          return Handlers.data(yield* loadAdminUserResource(user));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          yield* Effect.catchTags(admin.removeUser(actor, params.id), {
            AdminError: adminFailures.AdminError,
            AuthError: adminFailures.AuthError,
            LastOrganizationOwnerError: lastOwnerConflict,
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle(
        "deleteSessions",
        adminAction(cfg, (admin, actor, id) => admin.revokeUserSessions(actor, id)),
      );
  }),
);

/** The `user-bans` resource of a banned user: the ban fields of its `attributes`. */
const userBanResource = (user: Types.User): R.UserBan => {
  const reason = user.attributes["banReason"];
  const expiresAt = user.attributes["banExpires"];
  return R.UserBan.make({
    id: user.id,
    attributes: {
      reason: Predicate.isString(reason) ? reason : "",
      ...(Predicate.isNumber(expiresAt) && { expiresAt }),
    },
    relationships: { user: { data: R.User.ref(user.id) } },
  });
};

/**
 * Layer implementing the `user-bans` group: ban and unban users (see
 * `userBansGroup` in `HttpApi.ts`).
 */
export const userBansGroupLayer = HttpApiBuilder.group(AuthApi, "user-bans", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          const banned = yield* asAdmin(
            admin.banUser(
              actor,
              payload.data.relationships.user.data.id,
              banOptions(definedKeys(payload.data.attributes ?? {})),
            ),
          );

          return Handlers.data(userBanResource(banned), {
            included: [yield* loadAdminUserResource(banned)],
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle(
        "delete",
        adminAction(cfg, (admin, actor, id) => admin.unbanUser(actor, id)),
      );
  }),
);

/**
 * Layer implementing the `impersonations` group: start and end an
 * administrator's impersonation of a user (see `impersonationsGroup` in
 * `HttpApi.ts`).
 */
export const impersonationsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "impersonations",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers
        .handle("create", ({ payload, request }) =>
          Effect.gen(function* () {
            const { admin, actor, session: actorSession } = yield* adminActor(request, cfg);
            const issued = yield* Effect.catchTags(
              admin.impersonateUser(actor, payload.data.relationships.user.data.id, actorSession),
              { ...hookFailures, ...adminFailures },
            );
            const { session } = issued;
            const userService = yield* UserService;
            const user = yield* userService
              .getUser(session.userId)
              .pipe(Effect.catch(internalServerError));
            // The session cookie becomes the impersonation's session.
            yield* issueSession(issued, cfg, undefined, undefined);

            return Handlers.data(
              R.Impersonation.make({
                id: session.id,
                attributes: { expiresAt: session.expiresAt, createdAt: session.createdAt },
                relationships: {
                  user: { data: R.User.ref(session.userId) },
                  impersonator: { data: R.User.ref(actor.id) },
                },
              }),
              { included: [yield* loadUserResource(user)] },
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("delete", ({ params, request }) =>
          Effect.gen(function* () {
            const admin = yield* resolveAdmin; // 404 when admin is not enabled
            if (params.id !== CURRENT) {
              return yield* new S.NotFound({ message: "Impersonation not found" });
            }
            const { resolved, token } = yield* resolveSession(request, cfg);
            if (!Types.isImpersonationSession(resolved.session)) {
              return yield* new S.NotFound({ message: "This session is not an impersonation" });
            }
            yield* admin.service.stopImpersonating(resolved.session, token).pipe(
              // A hook or store failure is a `500`, as signing out answers it.
              Effect.catch((error): Effect.Effect<never, S.NotFound | S.InternalServerError> =>
                Predicate.isTagged(error, "AdminError")
                  ? Effect.fail(new S.NotFound({ message: "This session is not an impersonation" }))
                  : internalServerError(error),
              ),
            );
            return yield* clearSessionCookies(request, cfg, token);
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);
