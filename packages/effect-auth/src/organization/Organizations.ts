import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import type * as Types from "../Types.ts";
import { IdentifierStore } from "../Identifier.ts";
import { isActiveMember } from "../OrganizationOwners.ts";
import { ScimConnectionStore } from "../ScimConnectionStore.ts";
import { SsoProviderStore } from "../SsoProviderStore.ts";
import {
  OrganizationError,
  type Organization,
  type Member,
  OrganizationOwnerRole,
} from "./Model.ts";
import {
  OrganizationStore,
  MemberStore,
  InvitationStore,
  OrganizationDomainStore,
} from "./Stores.ts";
import { idGenerator, getOrganizationOrFail, invitationsTo } from "./Shared.ts";
import { MembershipService } from "./Memberships.ts";

/**
 * Configuration of {@link OrganizationService}.
 *
 * @since 0.21.0
 * @category models
 */
export interface OrganizationServiceConfig {
  /** Whether users may create organizations at all (default: true) */
  readonly allowUserToCreateOrganization?: boolean;
  /**
   * Maximum number of organizations a user may hold before creating another
   * (default: 5). Only memberships the user chose count: organizations they
   * own (hold the creator role in) or joined by accepting an invitation. A
   * membership someone else made for them (a managed user's direct add, JIT
   * provisioning, SCIM) does not, so nobody can fill another user's quota.
   */
  readonly organizationLimit?: number;
}

/**
 * Input for creating an organization
 */
export interface CreateOrganizationInput {
  readonly name: string;
  readonly slug: string;
  readonly logo?: string;
  readonly metadata?: Types.JsonObject;
}

/**
 * Partial update of an organization's fields
 */
export interface UpdateOrganizationInput {
  readonly name?: string;
  readonly slug?: string;
  readonly logo?: string;
  readonly metadata?: Types.JsonObject;
  /**
   * Turn JIT provisioning on or off. Gated on `organization:update` like the
   * rest of this input - the same tier that adds the verified domains JIT
   * acts on. The *role* JIT hands out stays owner-only
   * ({@link OrganizationService.setDefaultRole}).
   */
  readonly jitProvisioning?: boolean;
}

/**
 * An organization together with its member list
 */
export interface FullOrganization {
  readonly organization: Organization;
  readonly members: ReadonlyArray<Member>;
}

/**
 * Organizations themselves: creating, changing, listing and deleting them.
 */
export class OrganizationService extends Context.Service<
  OrganizationService,
  {
    /**
     * Create an organization. Enforces `allowUserToCreateOrganization`,
     * `organizationLimit` (organizations the user owns or joined by invitation)
     * and slug uniqueness. The creator becomes a member with the owner role (`OrganizationOwnerRole`).
     */
    readonly createOrganization: (
      userId: string,
      input: CreateOrganizationInput,
    ) => Effect.Effect<Organization, OrganizationError | Errors.AuthError>;

    /**
     * Update an organization's fields. Requires the `organization:update`
     * permission. Slug changes are checked for uniqueness.
     */
    readonly updateOrganization: (
      userId: string,
      organizationId: string,
      updates: UpdateOrganizationInput,
    ) => Effect.Effect<Organization, OrganizationError | Errors.AuthError>;

    /**
     * Delete an organization. Requires the `organization:delete` permission.
     * Its domain claims are released first (they are globally unique, so
     * leaving them behind would squat those domains forever), then its SSO
     * and SCIM connections are removed (when their stores are provided), so
     * no IdP keeps a binding to the deleted id; the store cascades members,
     * invitations, teams and custom roles.
     */
    readonly deleteOrganization: (
      userId: string,
      organizationId: string,
    ) => Effect.Effect<void, OrganizationError | Errors.AuthError>;

    /**
     * Fetch an organization together with all of its members, as `actorId`.
     * Any active member may read it, as the team, domain and role listings:
     * the member list carries every member's user id and role. A
     * non-member (a deactivated member included) and an organization that
     * does not exist are refused with the same `OrganizationError`, so the
     * refusal does not tell which organization ids exist.
     */
    readonly getFullOrganization: (
      actorId: string,
      organizationId: string,
    ) => Effect.Effect<FullOrganization, OrganizationError | Errors.AuthError>;

    /**
     * List the organizations a user is an active member of. A deactivated
     * membership is left out, since its holder may not read the organization
     * (`getFullOrganization`).
     */
    readonly listOrganizations: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Organization>, Errors.AuthError>;

    /**
     * Set the role new members receive when none is given (direct
     * `addMember`, JIT provisioning, SCIM). Requires the `role:manage`
     * permission - owner-only by default, matching custom-role management -
     * and the role must exist in the organization's role set (a custom
     * {@link OrgRole} or an entry of the static `config.roles` map).
     */
    readonly setDefaultRole: (
      actorUserId: string,
      organizationId: string,
      role: string,
    ) => Effect.Effect<Organization, OrganizationError | Errors.AuthError>;
  }
>()("@effect-auth/OrganizationService") {
  /**
   * Construct a Layer providing this service. {@link layer} builds it with the
   * other organization services.
   */
  static readonly layer = (config: OrganizationServiceConfig = {}) =>
    Layer.effect(OrganizationService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Create the organization service.
 */
const make = (config: OrganizationServiceConfig) =>
  Effect.gen(function* () {
    const allowUserToCreateOrganization = config.allowUserToCreateOrganization ?? true;
    const organizationLimit = config.organizationLimit ?? 5;
    const creatorRole = yield* OrganizationOwnerRole;

    const memberships = yield* MembershipService;
    const organizations = yield* OrganizationStore;
    const members = yield* MemberStore;
    const invitations = yield* InvitationStore;
    const identifiers = yield* IdentifierStore;
    const generateId = yield* idGenerator;
    // What deleting an organization also releases, where the application has it.
    const domainStoreOption = yield* Effect.serviceOption(OrganizationDomainStore);
    const ssoProviderStoreOption = yield* Effect.serviceOption(SsoProviderStore);
    const scimConnectionStoreOption = yield* Effect.serviceOption(ScimConnectionStore);

    /**
     * How many organizations count toward `organizationLimit` for `userId`:
     * the memberships they own (the creator role) or joined by accepting an
     * invitation to one of their email addresses.
     */
    const countChosenMemberships = (userId: string) =>
      Effect.gen(function* () {
        const held = yield* members.listMembersByUser(userId);
        const emails = Array.filterMap(yield* identifiers.listByUser(userId), (identifier) =>
          identifier.type === "email" ? Result.succeed(identifier.value) : Result.failVoid,
        );
        const addressed = yield* Effect.forEach(
          emails,
          (email) => invitationsTo(invitations, email),
          {
            concurrency: 1,
          },
        );

        const accepted = Array.filterMap(addressed.flat(), (invitation) =>
          invitation.status === "accepted"
            ? Result.succeed(invitation.organizationId)
            : Result.failVoid,
        );
        return Array.filter(
          held,
          (member) =>
            member.role === creatorRole || Array.contains(accepted, member.organizationId),
        ).length;
      });

    /** Remove the organization's SSO and SCIM connections, where those stores are provided. */
    const removeConnections = Effect.fn("OrganizationService.removeConnections")(function* (
      organizationId: string,
    ) {
      if (Option.isSome(ssoProviderStoreOption)) {
        const providers = yield* ssoProviderStoreOption.value.list;
        yield* Effect.forEach(
          Array.filter(providers, (provider) => provider.organizationId === organizationId),
          (provider) => ssoProviderStoreOption.value.delete(provider.id),
          { concurrency: 1, discard: true },
        );
      }
      if (Option.isSome(scimConnectionStoreOption)) {
        const connections =
          yield* scimConnectionStoreOption.value.listByOrganization(organizationId);
        yield* Effect.forEach(
          connections,
          (connection) => scimConnectionStoreOption.value.delete(connection.id),
          { concurrency: 1, discard: true },
        );
      }
    });

    return OrganizationService.of({
      createOrganization: Effect.fn("OrganizationService.createOrganization")(function* (
        userId: string,
        input: CreateOrganizationInput,
      ) {
        if (!allowUserToCreateOrganization) {
          return yield* new OrganizationError({
            message: "Users are not allowed to create organizations",
          });
        }

        if ((yield* countChosenMemberships(userId)) >= organizationLimit) {
          return yield* new OrganizationError({
            message: `You have reached the maximum of ${organizationLimit} organizations`,
          });
        }

        const existing = yield* organizations.getOrganizationBySlug(input.slug);
        if (Option.isSome(existing)) {
          return yield* new OrganizationError({
            message: `An organization with slug '${input.slug}' already exists`,
          });
        }

        const organization: Organization = {
          id: yield* generateId(),
          name: input.name,
          slug: input.slug,
          ...(input.logo !== undefined && { logo: input.logo }),
          metadata: input.metadata ?? {},
          defaultRole: "member",
          jitProvisioning: false,
          createdAt: yield* DateTime.now,
        };

        const created = yield* organizations.createOrganization(organization);
        yield* memberships.createMembership(created.id, userId, creatorRole);

        return created;
      }),

      updateOrganization: Effect.fn("OrganizationService.updateOrganization")(function* (
        userId: string,
        organizationId: string,
        updates: UpdateOrganizationInput,
      ) {
        yield* memberships.requirePermission(userId, organizationId, "organization:update");

        const organization = yield* getOrganizationOrFail(organizations, organizationId);

        if (updates.slug !== undefined && updates.slug !== organization.slug) {
          const existing = yield* organizations.getOrganizationBySlug(updates.slug);
          if (Option.isSome(existing)) {
            return yield* new OrganizationError({
              message: `An organization with slug '${updates.slug}' already exists`,
            });
          }
        }

        const updated: Organization = {
          ...organization,
          ...(updates.name !== undefined && { name: updates.name }),
          ...(updates.slug !== undefined && { slug: updates.slug }),
          ...(updates.logo !== undefined && { logo: updates.logo }),
          ...(updates.metadata !== undefined && { metadata: updates.metadata }),
          ...(updates.jitProvisioning !== undefined && {
            jitProvisioning: updates.jitProvisioning,
          }),
        };

        return yield* organizations.updateOrganization(updated);
      }),

      deleteOrganization: Effect.fn("OrganizationService.deleteOrganization")(function* (
        userId: string,
        organizationId: string,
      ) {
        yield* memberships.requirePermission(userId, organizationId, "organization:delete");
        yield* getOrganizationOrFail(organizations, organizationId);

        // Release the organization's domain claims first: they are globally
        // unique, so leaving them behind would squat those domains forever.
        if (Option.isSome(domainStoreOption)) {
          const claims = yield* domainStoreOption.value.listByOrganization(organizationId);
          yield* Effect.forEach(claims, (claim) => domainStoreOption.value.delete(claim.id), {
            concurrency: 1,
          });
        }

        yield* removeConnections(organizationId);
        yield* organizations.deleteOrganization(organizationId);
      }),

      getFullOrganization: Effect.fn("OrganizationService.getFullOrganization")(function* (
        actorId: string,
        organizationId: string,
      ) {
        // Any member reads it. An unknown organization has no member, so
        // it is refused exactly as a stranger is.
        yield* memberships.requireMembership(actorId, organizationId);
        const organization = yield* getOrganizationOrFail(organizations, organizationId);

        return {
          organization,
          members: yield* members.listMembersByOrganization(organizationId),
        } satisfies FullOrganization;
      }),

      listOrganizations: Effect.fn("OrganizationService.listOrganizations")(function* (
        userId: string,
      ) {
        const held = yield* members.listMembersByUser(userId);
        // Only active memberships: a deactivated member may not read the
        // organization, so the listing does not show it either.
        const found = yield* Effect.forEach(
          Array.filter(held, isActiveMember),
          (membership) => organizations.getOrganizationById(membership.organizationId),
          { concurrency: 1 },
        );

        return Array.getSomes(found);
      }),

      setDefaultRole: Effect.fn("OrganizationService.setDefaultRole")(function* (
        actorUserId: string,
        organizationId: string,
        role: string,
      ) {
        const actor = yield* memberships.requirePermission(
          actorUserId,
          organizationId,
          "role:manage",
        );
        const organization = yield* getOrganizationOrFail(organizations, organizationId);

        // The default role is granted to every member JIT or SCIM adds, so
        // setting it is granting it: the actor must hold all it carries. A
        // role nothing defines is refused too: a default nobody can resolve
        // would hand every new member an empty permission set silently.
        yield* memberships.requireGrant(organizationId, actor, role);

        return yield* organizations.updateOrganization({ ...organization, defaultRole: role });
      }),
    });
  });
