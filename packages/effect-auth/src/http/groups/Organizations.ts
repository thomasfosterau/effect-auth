/**
 * Organizations, members, invitations, domains, roles and teams.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import type { AuthError, ResendTooSoonError } from "../../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import { noReferrer } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { SessionService } from "../../SessionService.ts";
import {
  missingPermission,
  notAMember,
  OrganizationError,
  OrganizationService,
  type Organization,
  type Member,
  type Invitation,
  type Team,
  type TeamMember,
  type OrgRole,
  type OrganizationDomain,
} from "../../Organization.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import { storeFailure, internalServerError } from "../Failures.ts";
import { resolveOptional } from "../OptionalServices.ts";
import { type ResolvedCookieConfig, HttpCookieConfig } from "../CookieConfig.ts";
import { requireSession } from "../RequestSession.ts";
import { requireAdminCaller } from "../AdminCaller.ts";

/** Resolve the organization service, or fail with 404. */
const resolveOrganization = resolveOptional(OrganizationService, "Organizations are not enabled");

// --- Encoders for the organization / API-key domain types --------------------

// The stored record leaves the newer fields optional (rows written before they
// existed keep working); the wire view is total, so clients never branch on
// "absent means the default".
/** The `organizations` resource of a stored organization. */
const organizationResource = (o: Organization): R.Organization =>
  R.Organization.make({
    id: o.id,
    attributes: {
      name: o.name,
      slug: o.slug,
      ...(o.logo !== undefined && { logo: o.logo }),
      metadata: o.metadata,
      defaultRole: o.defaultRole ?? "member",
      jitProvisioning: o.jitProvisioning ?? false,
      createdAt: DateTime.toEpochMillis(o.createdAt),
    },
  });

/** The `organization-members` resource of a stored membership. */
const memberResource = (m: Member): R.OrganizationMember =>
  R.OrganizationMember.make({
    id: m.id,
    attributes: {
      role: m.role,
      status: m.status ?? "active",
      ...(m.previousRole !== undefined && { previousRole: m.previousRole }),
      createdAt: DateTime.toEpochMillis(m.createdAt),
    },
    relationships: {
      organization: { data: R.Organization.ref(m.organizationId) },
      user: { data: R.User.ref(m.userId) },
    },
  });

/** A stored domain claim's `organization-domains` attributes. */
const domainAttributes = (d: OrganizationDomain) => ({
  domain: d.domain,
  verificationState: d.verificationState,
  verificationStrategy: d.verificationStrategy,
  ...(d.verificationToken !== undefined && { verificationToken: d.verificationToken }),
  createdAt: DateTime.toEpochMillis(d.createdAt),
  ...(d.verifiedAt !== undefined && { verifiedAt: DateTime.toEpochMillis(d.verifiedAt) }),
});

/** The `organization-domains` resource of a stored domain claim, as a tenant reads it. */
const domainResource = (d: OrganizationDomain): R.OrganizationDomain =>
  R.OrganizationDomain.make({
    id: d.id,
    attributes: domainAttributes(d),
    relationships: { organization: { data: R.Organization.ref(d.organizationId) } },
  });

/** The `organization-domains` resource of a stored domain claim, with its attester. */
const operatorDomainResource = (d: OrganizationDomain): R.OperatorOrganizationDomain =>
  R.OperatorOrganizationDomain.make({
    id: d.id,
    attributes: domainAttributes(d),
    relationships: {
      organization: { data: R.Organization.ref(d.organizationId) },
      attester: { data: d.attestedBy === undefined ? null : R.User.ref(d.attestedBy) },
    },
  });

/** The `invitations` resource of a stored invitation. */
const invitationResource = (i: Invitation): R.Invitation =>
  R.Invitation.make({
    id: i.id,
    attributes: {
      email: i.email,
      role: i.role,
      status: i.status,
      expiresAt: DateTime.toEpochMillis(i.expiresAt),
      createdAt: DateTime.toEpochMillis(i.createdAt),
    },
    relationships: {
      organization: { data: R.Organization.ref(i.organizationId) },
      inviter: { data: R.User.ref(i.inviterId) },
    },
  });

/** The `teams` resource of a stored team. */
const teamResource = (t: Team): R.Team =>
  R.Team.make({
    id: t.id,
    attributes: {
      name: t.name,
      createdAt: DateTime.toEpochMillis(t.createdAt),
      updatedAt: DateTime.toEpochMillis(t.updatedAt),
    },
    relationships: { organization: { data: R.Organization.ref(t.organizationId) } },
  });

/** The `team-members` resource of a stored team membership. */
const teamMemberResource = (m: TeamMember): R.TeamMember =>
  R.TeamMember.make({
    id: m.id,
    attributes: { createdAt: DateTime.toEpochMillis(m.createdAt) },
    relationships: {
      team: { data: R.Team.ref(m.teamId) },
      user: { data: R.User.ref(m.userId) },
    },
  });

/** The `organization-roles` resource of a stored custom role definition. */
const orgRoleResource = (r: OrgRole): R.OrganizationRole =>
  R.OrganizationRole.make({
    id: r.id,
    attributes: {
      role: r.role,
      permissions: r.permissions,
      createdAt: DateTime.toEpochMillis(r.createdAt),
      updatedAt: DateTime.toEpochMillis(r.updatedAt),
    },
    relationships: { organization: { data: R.Organization.ref(r.organizationId) } },
  });

/**
 * Fail an organization operation the way its endpoint answers a refusal:
 * the service's `OrganizationError` as `refuse` builds it, an `AuthError` as
 * a `500`.
 */
const organizationRefusal =
  <F>(refuse: (message: string) => F) =>
  <A, R>(
    self: Effect.Effect<A, OrganizationError | AuthError, R>,
  ): Effect.Effect<A, F | S.InternalServerError, R> =>
    self.pipe(
      Effect.catchTags({
        OrganizationError: (e) => Effect.fail(refuse(e.message)),
        AuthError: (e) => internalServerError(e),
      }),
    );

/** A refused organization operation, answered `403`. */
const refusedForbidden = organizationRefusal((message) => new S.Forbidden({ message }));

/** A refused organization operation, answered `400`. */
const refusedBadRequest = organizationRefusal((message) => new S.BadRequest({ message }));

/**
 * An invitation send (`inviteMember`, `resendInvitation`): inside the resend
 * cooldown a `429`, any other refusal a `403`.
 */
const refusedInvitationSend = <A, R>(
  self: Effect.Effect<A, OrganizationError | ResendTooSoonError | AuthError, R>,
): Effect.Effect<A, S.Forbidden | S.TooManyRequests | S.InternalServerError, R> =>
  self.pipe(
    Effect.catchTags({
      ResendTooSoonError: (e) =>
        Effect.fail(new S.TooManyRequests({ message: e.message, code: e.code })),
      OrganizationError: (e) => Effect.fail(new S.Forbidden({ message: e.message })),
      AuthError: (e) => internalServerError(e),
    }),
  );

/**
 * The organization service and the signed-in actor's id: `404` when
 * organizations are not enabled, `401` when the request carries no session.
 */
const organizationActor = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const org = yield* resolveOrganization;
    const resolved = yield* requireSession(request, cfg);
    return { org: org.service, actorId: resolved.user.id, resolved };
  });

/** The organization service as the signed-in actor sees it, and the actor's id. */
type OrganizationOperation<A> = (
  org: typeof OrganizationService.Service,
  actorId: string,
) => Effect.Effect<A, OrganizationError | AuthError>;

/**
 * Run `operation` as the signed-in actor: `404` when organizations are not
 * enabled, `401` without a session, `403` when the service refuses.
 */
const asOrganizationActor = <A>(
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  operation: OrganizationOperation<A>,
) =>
  Effect.flatMap(organizationActor(request, cfg), ({ org, actorId }) =>
    refusedForbidden(operation(org, actorId)),
  );

/**
 * How an item group reads its record by the URL's id: as the signed-in actor,
 * the service and the record `lookup` finds, `403` when the lookup is refused.
 * An id that names no record fails with `refusal`, the error the operation
 * gives a stranger (`missingPermission` of the permission it needs, or
 * `notAMember` for a member-only read), and the operation checks that
 * permission before anything else. So an unknown id, another tenant's record
 * and a member without the permission get the same `403` and body.
 */
const organizationTarget =
  <A>(
    cfg: ResolvedCookieConfig,
    lookup: (
      org: typeof OrganizationService.Service,
      id: string,
    ) => Effect.Effect<Option.Option<A>, OrganizationError | AuthError>,
  ) =>
  (request: HttpServerRequest.HttpServerRequest, id: string, refusal: OrganizationError) =>
    Effect.gen(function* () {
      const { org, actorId } = yield* organizationActor(request, cfg);
      const target = yield* refusedForbidden(
        Effect.flatMap(
          lookup(org, id),
          Option.match({
            onNone: () => Effect.fail(refusal),
            onSome: Effect.succeed,
          }),
        ),
      );
      return { org, actorId, target };
    });

/**
 * Layer implementing the `organizations` group: the signed-in user's
 * organizations, the session's active one, and each organization's members
 * and invitations (see `organizationsGroup` in `HttpApi.ts`).
 */
export const organizationsGroupLayer = HttpApiBuilder.group(AuthApi, "organizations", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;
    const actor = (request: HttpServerRequest.HttpServerRequest) => organizationActor(request, cfg);

    /**
     * The organization `id` names with its members, as the signed-in actor: a
     * member's read. A stranger and an unknown id both answer the same
     * `403`, as the domain, role and team listings do.
     */
    const fullOrganization = (request: HttpServerRequest.HttpServerRequest, id: string) =>
      asOrganizationActor(request, cfg, (org, actorId) => org.getFullOrganization(actorId, id));

    return handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const organizations = yield* storeFailure(org.listOrganizations(resolved.user.id));
          return Handlers.collection(organizations.map(organizationResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const { name, slug, logo, metadata } = payload.data.attributes;
          const created = yield* refusedBadRequest(
            org.createOrganization(resolved.user.id, {
              name,
              slug,
              ...(logo !== undefined && { logo }),
              ...(metadata !== undefined && { metadata }),
            }),
          );
          return Handlers.data(organizationResource(created));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("setActive", ({ payload, request }) =>
        Effect.gen(function* () {
          const { org, actorId, resolved } = yield* actor(request);
          const organizationId = payload.data?.id ?? null;
          // Only an organization the actor is an active member of: a
          // stranger, a deactivated member and an unknown id get the same
          // `403`. Clearing it needs no check.
          if (organizationId !== null) {
            yield* refusedForbidden(org.requireMembership(actorId, organizationId));
          }
          const sessionManager = yield* SessionService;
          yield* sessionManager
            .setSessionAttributes(resolved.session.id, { activeOrganizationId: organizationId })
            .pipe(
              Effect.catchTags({
                SessionNotFoundError: (e) => internalServerError(e),
                AuthError: (e) => internalServerError(e),
              }),
            );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("get", ({ params, request }) =>
        Effect.gen(function* () {
          const full = yield* fullOrganization(request, params.id);
          return Handlers.data(organizationResource(full.organization));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const { defaultRole, ...fields } = payload.data.attributes ?? {};
          const updates = {
            ...(fields.name !== undefined && { name: fields.name }),
            ...(fields.slug !== undefined && { slug: fields.slug }),
            ...(fields.logo !== undefined && { logo: fields.logo }),
            ...(fields.metadata !== undefined && { metadata: fields.metadata }),
            ...(fields.jitProvisioning !== undefined && {
              jitProvisioning: fields.jitProvisioning,
            }),
          };
          // `defaultRole` alone needs only `role:manage`; anything else (or
          // nothing at all) goes through `organization:update` first.
          const updated =
            defaultRole === undefined ||
            Arr.some(
              [fields.name, fields.slug, fields.logo, fields.metadata, fields.jitProvisioning],
              P.isNotUndefined,
            )
              ? yield* refusedForbidden(
                  org.updateOrganization(resolved.user.id, params.id, updates),
                )
              : undefined;
          const organization =
            defaultRole === undefined
              ? updated
              : yield* refusedForbidden(
                  org.setDefaultRole(resolved.user.id, params.id, defaultRole),
                );
          if (organization === undefined) {
            return yield* new S.NotFound({ message: "Organization not found" });
          }
          return Handlers.data(organizationResource(organization));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          yield* refusedForbidden(org.deleteOrganization(resolved.user.id, params.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listMembers", ({ params, request }) =>
        Effect.gen(function* () {
          const full = yield* fullOrganization(request, params.id);
          return Handlers.collection(full.members.map(memberResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("addMember", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const member = yield* refusedForbidden(
            org.addMember(
              resolved.user.id,
              params.id,
              payload.data.relationships.user.data.id,
              payload.data.attributes?.role,
            ),
          );
          return Handlers.data(memberResource(member));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listInvitations", ({ params, request }) =>
        // `invitation:create`, as `invite` takes: a stranger, a member
        // without it and an unknown id all answer the same `403`.
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listInvitations(actorId, params.id),
        ).pipe(
          Effect.map((invitations) => Handlers.collection(invitations.map(invitationResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("invite", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const invitation = yield* refusedInvitationSend(
            org.inviteMember(resolved.user.id, params.id, payload.data.attributes),
          );
          return Handlers.data(invitationResource(invitation));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listDomains", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listDomains(actorId, params.id),
        ).pipe(
          Effect.map((domains) => Handlers.collection(domains.map(domainResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("addDomain", ({ params, payload, request }) =>
        // The payload admits only the `dns` strategy, so the domain is
        // all there is to pass on.
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.addDomain(actorId, params.id, { domain: payload.data.attributes.domain }),
        ).pipe(
          Effect.map((domain) => Handlers.data(domainResource(domain))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("listRoles", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listOrgRoles(actorId, params.id),
        ).pipe(
          Effect.map((roles) => Handlers.collection(roles.map(orgRoleResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("createRole", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, actorId } = yield* actor(request);
          const { role, permissions } = payload.data.attributes;
          yield* refusedForbidden(org.requirePermission(actorId, params.id, "role:manage"));
          // A create never replaces: an existing definition is changed through
          // its own resource.
          const defined = yield* refusedForbidden(org.listOrgRoles(actorId, params.id));
          if (Arr.some(defined, (definition) => definition.role === role)) {
            return yield* new S.Conflict({
              message: `Role '${role}' is already defined; change it with PATCH /organization-roles/:id`,
            });
          }
          const created = yield* refusedForbidden(
            org.upsertOrgRole(actorId, params.id, { role, permissions }),
          );
          return Handlers.data(orgRoleResource(created));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listTeams", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) => org.listTeams(actorId, params.id)).pipe(
          Effect.map((teams) => Handlers.collection(teams.map(teamResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("createTeam", ({ params, payload, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.createTeam(actorId, params.id, { name: payload.data.attributes.name }),
        ).pipe(
          Effect.map((team) => Handlers.data(teamResource(team))),
          JsonApiErrors.mapHttpErrors,
        ),
      );
  }),
);

/** Whether a membership is active (`status` absent reads as active). */
const memberStatus = (member: Member): "active" | "inactive" => member.status ?? "active";

/**
 * Layer implementing the `organization-members` group: one membership, by its
 * stored id (see `organizationMembersGroup` in `HttpApi.ts`).
 */
export const organizationMembersGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "organization-members",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      const target = organizationTarget(cfg, (org, id) => org.getMemberById(id));

      return handlers
        .handle("update", ({ params, payload, request }) =>
          Effect.gen(function* () {
            const {
              org,
              actorId,
              target: member,
            } = yield* target(request, params.id, missingPermission("member:update"));
            const { role, status } = payload.data.attributes ?? {};
            const { organizationId, userId } = member;
            // Reactivate before a role change (an inactive member's role is not
            // editable), deactivate after one (so the new role is the one kept).
            const reactivated =
              status === "active" && memberStatus(member) === "inactive"
                ? yield* refusedForbidden(org.reactivateMember(actorId, organizationId, userId))
                : member;
            const reassigned =
              role === undefined
                ? reactivated
                : yield* refusedForbidden(
                    org.updateMemberRole(actorId, organizationId, userId, role),
                  );
            const deactivates = status === "inactive" && memberStatus(reassigned) === "active";
            if (!deactivates && reassigned === member) {
              // Nothing changes; the answer still needs the permission a change would.
              yield* refusedForbidden(
                org.requirePermission(actorId, organizationId, "member:update"),
              );
            }
            const settled = deactivates
              ? yield* refusedForbidden(org.deactivateMember(actorId, organizationId, userId))
              : reassigned;
            return Handlers.data(memberResource(settled));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("delete", ({ params, request }) =>
          Effect.gen(function* () {
            const {
              org,
              actorId,
              target: member,
            } = yield* target(request, params.id, missingPermission("member:delete"));
            // Your own membership: leaving, which needs no permission.
            yield* refusedForbidden(
              member.userId === actorId
                ? org.leaveOrganization(actorId, member.organizationId)
                : org.removeMember(actorId, member.organizationId, member.userId),
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("listTeams", ({ params, request }) =>
          Effect.gen(function* () {
            const {
              org,
              actorId,
              target: member,
            } = yield* target(request, params.id, notAMember());
            const teams = yield* refusedForbidden(
              org.listTeamsForMember(actorId, member.organizationId, member.userId),
            );
            return Handlers.collection(teams.map(teamResource));
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);

/**
 * Layer implementing the `organization-domains` group: one domain claim, by
 * id, and the operator's attestation, lookup and release (see
 * `organizationDomainsGroup` in `HttpApi.ts`).
 */
export const organizationDomainsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "organization-domains",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;
      const target = organizationTarget(cfg, (org, id) => org.getDomainById(id));
      const manage = (request: HttpServerRequest.HttpServerRequest, id: string) =>
        target(request, id, missingPermission("domain:manage"));

      return (
        handlers
          .handle("delete", ({ params, request }) =>
            Effect.gen(function* () {
              const { org, actorId, target: domain } = yield* manage(request, params.id);
              yield* refusedForbidden(org.removeDomain(actorId, domain.organizationId, domain.id));
            }).pipe(JsonApiErrors.mapHttpErrors),
          )
          .handle("verify", ({ params, request }) =>
            Effect.gen(function* () {
              const { org, actorId, target: domain } = yield* manage(request, params.id);
              const verified = yield* refusedForbidden(
                org.verifyDomain(actorId, domain.organizationId, domain.id),
              );
              return Handlers.data(domainResource(verified));
            }).pipe(JsonApiErrors.mapHttpErrors),
          )
          // The operator's attestation: gated on `isAdmin`, never on an
          // organization permission, like SSO connection registration. The admin
          // is recorded as the claim's attester.
          .handle("attest", ({ payload, request }) =>
            Effect.gen(function* () {
              const admin = yield* requireAdminCaller(request, cfg);
              const org = yield* resolveOrganization;
              const attested = yield* refusedBadRequest(
                org.service.attestDomain(
                  payload.data.relationships.organization.data.id,
                  payload.data.attributes.domain,
                  { attestedBy: admin.id },
                ),
              );
              return Handlers.data(operatorDomainResource(attested));
            }).pipe(JsonApiErrors.mapHttpErrors),
          )
          // The operator's lookup of every organization's claim on a domain,
          // gated as the attestation is, before the domain is read.
          .handle("lookup", ({ query, request }) =>
            Effect.gen(function* () {
              yield* requireAdminCaller(request, cfg);
              const org = yield* resolveOrganization;
              const claims = yield* refusedBadRequest(
                org.service.listDomainClaims(query.filter?.domain ?? ""),
              );
              return Handlers.collection(claims.map(operatorDomainResource));
            }).pipe(JsonApiErrors.mapHttpErrors),
          )
          // The operator's release of any organization's claim, gated as
          // the attestation is. The admin check comes first, so a non-admin never
          // learns whether an id names a claim.
          .handle("release", ({ params, request }) =>
            Effect.gen(function* () {
              yield* requireAdminCaller(request, cfg);
              const org = yield* resolveOrganization;
              const found = yield* refusedBadRequest(org.service.getDomainById(params.id));
              if (Option.isNone(found))
                return yield* new S.NotFound({ message: "Domain not found" });
              const claim = found.value;
              return yield* refusedBadRequest(
                org.service.releaseDomain(claim.organizationId, claim.domain),
              ).pipe(Effect.asVoid);
            }).pipe(JsonApiErrors.mapHttpErrors),
          )
      );
    }),
);

/**
 * Layer implementing the `organization-roles` group: one custom role
 * definition, by its stored id (see `organizationRolesGroup` in `HttpApi.ts`).
 */
export const organizationRolesGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "organization-roles",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;
      const lookup = organizationTarget(cfg, (org, id) => org.getOrgRoleById(id));
      const target = (request: HttpServerRequest.HttpServerRequest, id: string) =>
        lookup(request, id, missingPermission("role:manage"));

      return handlers
        .handle("update", ({ params, payload, request }) =>
          Effect.gen(function* () {
            const { org, actorId, target: definition } = yield* target(request, params.id);
            const permissions = payload.data.attributes?.permissions;
            if (permissions === undefined) {
              // Nothing changes; the answer still needs the permission a change would.
              yield* refusedForbidden(
                org.requirePermission(actorId, definition.organizationId, "role:manage"),
              );
              return Handlers.data(orgRoleResource(definition));
            }
            const updated = yield* refusedForbidden(
              org.upsertOrgRole(actorId, definition.organizationId, {
                role: definition.role,
                permissions,
              }),
            );
            return Handlers.data(orgRoleResource(updated));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("delete", ({ params, request }) =>
          Effect.gen(function* () {
            const { org, actorId, target: definition } = yield* target(request, params.id);
            yield* refusedForbidden(
              org.deleteOrgRole(actorId, definition.organizationId, definition.role),
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);

/**
 * Layer implementing the `teams` group: one team and its memberships (see
 * `teamsGroup` in `HttpApi.ts`).
 */
export const teamsGroupLayer = HttpApiBuilder.group(AuthApi, "teams", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("update", ({ params, payload, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) => {
          const name = payload.data.attributes?.name;
          return org.updateTeam(actorId, params.id, { ...(name !== undefined && { name }) });
        }).pipe(
          Effect.map((team) => Handlers.data(teamResource(team))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("delete", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.deleteTeam(actorId, params.id),
        ).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listMembers", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listTeamMembers(actorId, params.id),
        ).pipe(
          Effect.map((members) => Handlers.collection(members.map(teamMemberResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("addMember", ({ params, payload, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.addTeamMember(actorId, params.id, payload.data.relationships.user.data.id),
        ).pipe(
          Effect.map((member) => Handlers.data(teamMemberResource(member))),
          JsonApiErrors.mapHttpErrors,
        ),
      );
  }),
);

/**
 * Layer implementing the `team-members` group: one team membership, by its
 * stored id (see `teamMembersGroup` in `HttpApi.ts`).
 */
export const teamMembersGroupLayer = HttpApiBuilder.group(AuthApi, "team-members", (handlers) =>
  Effect.gen(function* () {
    const target = organizationTarget(yield* HttpCookieConfig, (org, id) =>
      org.getTeamMemberById(id),
    );

    return handlers.handle("delete", ({ params, request }) =>
      Effect.gen(function* () {
        const {
          org,
          actorId,
          target: member,
        } = yield* target(request, params.id, missingPermission("team:manage-members"));
        yield* refusedForbidden(org.removeTeamMember(actorId, member.teamId, member.userId));
      }).pipe(JsonApiErrors.mapHttpErrors),
    );
  }),
);

/**
 * Layer implementing the `invitations` group: the caller's own pending
 * invitations, an invitation's status transitions and re-deliveries (see
 * `invitationsGroup` in `HttpApi.ts`).
 */
export const invitationsGroupLayer = HttpApiBuilder.group(AuthApi, "invitations", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;
    const actor = (request: HttpServerRequest.HttpServerRequest) => organizationActor(request, cfg);

    return handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          // Only the caller's own verified addresses; `invitationResource`
          // never carries the token digest.
          const { org, actorId } = yield* actor(request);
          const invitations = yield* storeFailure(org.listInvitationsForUser(actorId));
          return Handlers.collection(invitations.map(invitationResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          const { org, actorId, resolved } = yield* actor(request);
          // Without the emailed token, the service takes a verified matching
          // address as the proof.
          const { status, token } = payload.data.attributes ?? {};
          const answer = { invitationId: params.id, token };
          if (status === "accepted") {
            const { member, invitation } = yield* refusedBadRequest(
              org.acceptInvitation(
                actorId,
                definedKeys({ ...answer, currentSessionId: resolved.session.id }),
              ),
            );
            return Handlers.data(invitationResource(invitation), {
              meta: { membership: memberResource(member) },
            });
          }
          if (status === "rejected") {
            const rejected = yield* refusedBadRequest(
              org.rejectInvitation(actorId, definedKeys(answer)),
            );
            return Handlers.data(invitationResource(rejected));
          }
          if (status === "canceled") {
            const canceled = yield* refusedForbidden(org.cancelInvitation(actorId, params.id));
            return Handlers.data(invitationResource(canceled));
          }
          return yield* new S.BadRequest({
            message: "An invitation's status can move only to accepted, rejected or canceled",
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("deliver", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, actorId } = yield* actor(request);
          const invitation = yield* refusedInvitationSend(org.resendInvitation(actorId, params.id));
          return Handlers.data(invitationResource(invitation));
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);
