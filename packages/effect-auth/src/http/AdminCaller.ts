/**
 * The platform-admin gates every admin-only group shares.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type { AuthError, LastOrganizationOwnerError, UserNotFoundError } from "../Errors.ts";
import { HttpServerRequest } from "effect/http";
import * as S from "./HttpApiSchema.ts";
import * as JsonApiErrors from "./JsonApiErrors.ts";
import { type AdminError, AdminService, isAdmin } from "../Admin.ts";
import * as Types from "../Types.ts";
import { adminFailures } from "./Failures.ts";
import type { ResolvedCookieConfig } from "./CookieConfig.ts";
import { requireSession } from "./RequestSession.ts";
import { resolveAdmin } from "./OptionalServices.ts";

/** `409`: the user to delete is the last owner of an organization with other members. */
export const lastOwnerConflict = (error: LastOrganizationOwnerError) =>
  Effect.fail(new S.Conflict({ message: error.message, code: error.code }));

/**
 * An admin call's failures as the client sees them: a refusal (`isAdmin`
 * fails, or the target is protected) is `403`, an unknown user `400`, a store
 * failure `500`.
 */
export const asAdmin = <A, R>(
  self: Effect.Effect<A, AdminError | UserNotFoundError | AuthError, R>,
): Effect.Effect<A, S.Forbidden | S.BadRequest | S.InternalServerError, R> =>
  Effect.catchTags(self, adminFailures);

/**
 * The signed-in actor and the admin service: `401` without a session, `404`
 * when admin is not enabled.
 */
export const adminActor = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const resolved = yield* requireSession(request, cfg);
    const admin = yield* resolveAdmin;

    return { admin: admin.service, actor: resolved.user, session: resolved.session };
  });

/**
 * The signed-in caller, when they are an administrator (what the OAuth-client,
 * SSO-provider and domain attestation and release endpoints gate on): `401`
 * without a session, `403` otherwise. The rule is the mounted
 * `AdminService`'s `requireAdmin`, so its `AdminConfig` (`adminRoles`,
 * `adminUserIds`, `requireSecondFactor`)
 * governs these endpoints as it does `/admin/users`; without an
 * `AdminService`, the default `isAdmin` rule (role `admin`).
 */
export const requireAdminCaller = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const resolved = yield* requireSession(request, cfg);
    const admin = yield* Effect.serviceOption(AdminService);
    if (Option.isSome(admin)) {
      yield* asAdmin(admin.value.requireAdmin(resolved.user));
    } else if (!isAdmin(resolved.user)) {
      return yield* new S.Forbidden({ message: "Admin privileges required" });
    }

    return resolved.user;
  });

/**
 * A bodiless admin call on the user the URL's `:id` names (a removal, a
 * revocation, a lifted ban), as the signed-in actor: `204` once it is done.
 */
export const adminAction =
  (
    cfg: ResolvedCookieConfig,
    act: (
      admin: typeof AdminService.Service,
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<unknown, AdminError | UserNotFoundError | AuthError>,
  ) =>
  ({
    params,
    request,
  }: {
    readonly params: { readonly id: string };
    readonly request: HttpServerRequest.HttpServerRequest;
  }) =>
    Effect.gen(function* () {
      const { admin, actor } = yield* adminActor(request, cfg);
      yield* asAdmin(act(admin, actor, params.id));
    }).pipe(JsonApiErrors.mapHttpErrors);
