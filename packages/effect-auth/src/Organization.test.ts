import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import {
  DomainVerifier,
  OrganizationDomainStore,
  defaultOrganizationRoles,
  memoryOrganizationDomainStore,
  type Invitation,
  type InvitationDelivery,
  type Member,
  type Organization,
  type OrganizationConfig,
  type OrganizationDomain,
  InvitationService,
  InvitationStore,
  MemberStore,
  OrganizationStore,
  OrgRoleStore,
  TeamStore,
  MembershipService,
  OrganizationDomainService,
  OrganizationService,
  organizationStores,
  type OrganizationStores,
  type OrganizationStoresImplementation,
  OrgRoleService,
  TeamService,
  type OrgRole,
  type Team,
  type TeamMember,
} from "./Organization.ts";
import * as OrganizationModule from "./Organization.ts";
import * as Testing from "./testing/index.ts";
import { AuthError, type ResendTooSoonError } from "./Errors.ts";
import { EmailPasswordStore } from "./email/EmailPassword.ts";
import { SessionService } from "./SessionService.ts";
import { type ApiKey, ApiKeyStore } from "./ApiKey.ts";
import { provisionedByAttributes } from "./ManagedUser.ts";
import { UserStore } from "./UserStore.ts";
import { type ScimConnection, ScimConnectionStore, memoryScimConnectionStore } from "./Scim.ts";
import { type SsoProvider, SsoProviderStore } from "./Sso.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

const organizations = MutableHashMap.empty<string, Organization>();
const members = MutableHashMap.empty<string, Member>();
const invitations = MutableHashMap.empty<string, Invitation>();
const storedInvitation = () =>
  Option.getOrElse(Array.head(Array.fromIterable(MutableHashMap.values(invitations))), () =>
    assert.fail("expected a stored invitation"),
  );
const teams = MutableHashMap.empty<string, Team>();
const teamMembers: TeamMember[] = [];
const orgRoles = MutableHashMap.empty<string, OrgRole>();
const domainRecords = MutableHashMap.empty<string, OrganizationDomain>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();

/** Composite key for the custom-role table. */
const orgRoleKey = (organizationId: string, role: string): string =>
  `${organizationId}\u0000${role}`;

/** Give a user an email identifier (unverified unless `verified`) so
 * invitations addressed to it can be accepted/rejected by that user. */
const seedEmail = (userId: string, email: string, verified = false): void => {
  const identifier = makeIdentifier({
    userId,
    type: "email",
    value: email,
    verified,
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifierRecords, identifier.id, identifier);
};

/** Drop every team-membership row matching `predicate` (in-place). */
const removeTeamMemberRows = (predicate: (teamMember: TeamMember) => boolean): void => {
  const kept = teamMembers.filter((teamMember) => !predicate(teamMember));
  teamMembers.splice(0, teamMembers.length, ...kept);
};

const organizationStore = {
  createOrganization: (organization: Organization) =>
    Effect.sync(() => {
      MutableHashMap.set(organizations, organization.id, organization);
      return organization;
    }),

  getOrganizationById: (organizationId: string) =>
    Effect.sync(() => MutableHashMap.get(organizations, organizationId)),

  getOrganizationBySlug: (slug: string) =>
    Effect.sync(() =>
      Array.findFirst(
        MutableHashMap.values(organizations),
        (organization) => organization.slug === slug,
      ),
    ),

  updateOrganization: (organization: Organization) =>
    Effect.sync(() => {
      MutableHashMap.set(organizations, organization.id, organization);
      return organization;
    }),

  deleteOrganization: (organizationId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(organizations, organizationId);
      MutableHashMap.forEach(members, (member, id) => {
        if (member.organizationId === organizationId) {
          MutableHashMap.remove(members, id);
        }
      });
      MutableHashMap.forEach(invitations, (invitation, id) => {
        if (invitation.organizationId === organizationId) {
          MutableHashMap.remove(invitations, id);
        }
      });
      MutableHashMap.forEach(teams, (team, id) => {
        if (team.organizationId === organizationId) {
          MutableHashMap.remove(teams, id);
          removeTeamMemberRows((teamMember) => teamMember.teamId === id);
        }
      });
      MutableHashMap.forEach(orgRoles, (orgRole, key) => {
        if (orgRole.organizationId === organizationId) {
          MutableHashMap.remove(orgRoles, key);
        }
      });
    }),

  createMember: (member: Member) =>
    Array.some(
      Array.fromIterable(MutableHashMap.values(members)),
      (existing) =>
        existing.organizationId === member.organizationId && existing.userId === member.userId,
    )
      ? Effect.fail(new AuthError({ message: "membership already exists" }))
      : Effect.sync(() => {
          MutableHashMap.set(members, member.id, member);
          return member;
        }),

  getMember: (organizationId: string, userId: string) =>
    Effect.sync(() =>
      Array.findFirst(
        MutableHashMap.values(members),
        (member) => member.organizationId === organizationId && member.userId === userId,
      ),
    ),

  getMemberById: (memberId: string) => Effect.sync(() => MutableHashMap.get(members, memberId)),

  updateMember: (member: Member) =>
    Effect.sync(() => {
      MutableHashMap.set(members, member.id, member);
      return member;
    }),

  deleteMember: (memberId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(members, memberId);
    }),

  listMembersByOrganization: (organizationId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(members)).filter(
        (member) => member.organizationId === organizationId,
      ),
    ),

  listMembersByUser: (userId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(members)).filter(
        (member) => member.userId === userId,
      ),
    ),

  countMembersByOrganization: (organizationId: string) =>
    Effect.sync(
      () =>
        globalThis.Array.from(MutableHashMap.values(members)).filter(
          (member) => member.organizationId === organizationId,
        ).length,
    ),

  createInvitation: (invitation: Invitation) =>
    Effect.sync(() => {
      MutableHashMap.set(invitations, invitation.id, invitation);
      return invitation;
    }),

  getInvitation: (invitationId: string) =>
    Effect.sync(() => MutableHashMap.get(invitations, invitationId)),

  updateInvitation: (invitation: Invitation) =>
    Effect.sync(() => {
      MutableHashMap.set(invitations, invitation.id, invitation);
      return invitation;
    }),

  listInvitationsByOrganization: (organizationId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(invitations)).filter(
        (invitation) => invitation.organizationId === organizationId,
      ),
    ),

  listInvitationsByEmail: (email: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(invitations)).filter(
        (invitation) => invitation.email === email,
      ),
    ),

  createTeam: (team: Team) =>
    Effect.sync(() => {
      MutableHashMap.set(teams, team.id, team);
      return team;
    }),

  getTeam: (teamId: string) => Effect.sync(() => MutableHashMap.get(teams, teamId)),

  updateTeam: (team: Team) =>
    Effect.sync(() => {
      if (!MutableHashMap.has(teams, team.id)) return Option.none();
      MutableHashMap.set(teams, team.id, team);
      return Option.some(team);
    }),

  deleteTeam: (teamId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(teams, teamId);
      removeTeamMemberRows((teamMember) => teamMember.teamId === teamId);
    }),

  listTeams: (organizationId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(teams)).filter(
        (team) => team.organizationId === organizationId,
      ),
    ),

  addTeamMember: (teamMember: TeamMember) =>
    Effect.sync(() => {
      teamMembers.push(teamMember);
      return teamMember;
    }),

  getTeamMemberById: (teamMemberId: string) =>
    Effect.sync(() => Array.findFirst(teamMembers, (teamMember) => teamMember.id === teamMemberId)),

  removeTeamMember: (teamId: string, userId: string) =>
    Effect.sync(() => {
      removeTeamMemberRows(
        (teamMember) => teamMember.teamId === teamId && teamMember.userId === userId,
      );
    }),

  listTeamMembers: (teamId: string) =>
    Effect.sync(() => teamMembers.filter((teamMember) => teamMember.teamId === teamId)),

  listTeamsForMember: (organizationId: string, userId: string) =>
    Effect.sync(() =>
      teamMembers
        .filter((teamMember) => teamMember.userId === userId)
        .map((teamMember) => Option.getOrUndefined(MutableHashMap.get(teams, teamMember.teamId)))
        .filter(
          (team): team is Team => team !== undefined && team.organizationId === organizationId,
        ),
    ),

  upsertOrgRole: (orgRole: OrgRole) =>
    Effect.sync(() => {
      MutableHashMap.set(orgRoles, orgRoleKey(orgRole.organizationId, orgRole.role), orgRole);
      return orgRole;
    }),

  getOrgRole: (organizationId: string, role: string) =>
    Effect.sync(() => MutableHashMap.get(orgRoles, orgRoleKey(organizationId, role))),

  getOrgRoleById: (orgRoleId: string) =>
    Effect.sync(() =>
      Array.findFirst(MutableHashMap.values(orgRoles), (orgRole) => orgRole.id === orgRoleId),
    ),

  listOrgRoles: (organizationId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(orgRoles)).filter(
        (orgRole) => orgRole.organizationId === organizationId,
      ),
    ),

  deleteOrgRole: (organizationId: string, role: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(orgRoles, orgRoleKey(organizationId, role));
    }),
};

/** Everything the service needs except the optional domain half. */
const baseContext = Context.merge(
  Context.merge(
    organizationStores(organizationStore),
    Context.make(IdentifierStore, memoryIdentifierStore(identifierRecords)),
  ),
  PlatformCrypto.context(),
);

const testContext = Context.merge(
  baseContext,
  Context.make(OrganizationDomainStore, memoryOrganizationDomainStore(domainRecords)),
);

/** The accounts the first-proof tests sign in; passwords live in `userTable`. */
const userTable = Testing.memoryUserTable();
const accountUsers = Array.map(["invitee-user", "other-user"], (id) => Testing.fixtureUser({ id }));

/** Invitations the service "emailed", with their secret tokens (newest last). */
const sentInvitations: InvitationDelivery[] = [];

/** The token the invitation's latest email carried. */
const tokenFor = (invitationId: string): string =>
  Option.match(
    Array.findLast(sentInvitations, (sent) => sent.invitation.id === invitationId),
    { onNone: () => assert.fail(`no email for ${invitationId}`), onSome: (sent) => sent.token },
  );

/** The invitee's answer to `invitation`, with the token its email carried. */
const answer = (invitation: Invitation) => ({
  invitationId: invitation.id,
  token: tokenFor(invitation.id),
});

/** API keys, so a test can see a first proof remove the invitee's. */
const apiKeyRecords = MutableHashMap.empty<string, ApiKey>();

/** The invitee's API key, minted before the address was proved. */
const seedInviteeKey = () =>
  MutableHashMap.set(apiKeyRecords, "invitee-key", {
    id: "invitee-key",
    start: "abcdef",
    keyHash: "invitee-key-hash",
    userId: "invitee-user",
    enabled: true,
    metadata: {},
    createdAt: DateTime.makeUnsafe(0),
    updatedAt: DateTime.makeUnsafe(0),
  });

/**
 * A fresh `SessionService` over {@link accountUsers}, the {@link userTable}
 * passwords and the {@link apiKeyRecords}.
 */
const proofLayer = () =>
  Layer.mergeAll(
    Layer.succeed(EmailPasswordStore, Testing.memoryEmailPasswordStore(userTable)),
    Layer.succeed(ApiKeyStore, Testing.memoryApiKeyStore(apiKeyRecords)),
    Testing.sessionServiceLayer({ users: accountUsers }),
  );

/**
 * The organization each user is stamped as provisioned by, which makes them
 * a managed user `addMember` accepts. {@link runServiceIn}'s service stamps
 * every user it adds, except the {@link unmanagedUsers}; ids in
 * {@link unknownUsers} have no user row at all.
 */
const managedBy = MutableHashMap.empty<string, string>();
const unmanagedUsers = MutableHashSet.empty<string>();
const unknownUsers = MutableHashSet.empty<string>();

const userStore: typeof UserStore.Service = {
  get: (userId) =>
    Effect.sync(() =>
      Option.fromNullishOr(
        MutableHashSet.has(unknownUsers, userId)
          ? null
          : Testing.fixtureUser({
              id: userId,
              attributes: Option.match(MutableHashMap.get(managedBy, userId), {
                onNone: () => ({}),
                onSome: (organizationId) =>
                  provisionedByAttributes({ kind: "scim", connectionId: "scim-1", organizationId }),
              }),
            }),
      ),
    ),
};

/** Every organization service as one object: their method names never overlap. */
type OrganizationServices = typeof OrganizationService.Service &
  typeof MembershipService.Service &
  typeof InvitationService.Service &
  typeof TeamService.Service &
  typeof OrgRoleService.Service &
  typeof OrganizationDomainService.Service;

/** Build the services from `config` with `OrganizationModule.layer`. */
const makeServices = (config: OrganizationConfig) =>
  Effect.gen(function* () {
    return {
      ...(yield* OrganizationService),
      ...(yield* MembershipService),
      ...(yield* InvitationService),
      ...(yield* TeamService),
      ...(yield* OrgRoleService),
      ...(yield* OrganizationDomainService),
    } satisfies OrganizationServices;
  }).pipe(Effect.provide(OrganizationModule.layer(config)));

/** `service` with `addMember` stamping the added user as managed first. */
const stampingAddMember = (service: OrganizationServices): OrganizationServices => ({
  ...service,
  addMember: (actorId, organizationId, userId, role) =>
    Effect.andThen(
      Effect.sync(() => {
        if (!MutableHashSet.has(unmanagedUsers, userId))
          MutableHashMap.set(managedBy, userId, organizationId);
      }),
      service.addMember(actorId, organizationId, userId, role),
    ),
});

/** What every service under test is built over, besides the stores in `context`. */
type ProofServices = EmailPasswordStore | ApiKeyStore | SessionService;

/** The stores every run's context holds. */
type BaseServices = OrganizationStores | IdentifierStore | PlatformCrypto.Services;

/**
 * Build the service from `config` (delivering invitations into
 * {@link sentInvitations} unless the config says otherwise) over `context`,
 * a fresh `SessionService` and the {@link userTable} passwords, and run
 * `program` with it.
 */
const runServiceIn = <A, E>(
  context: Context.Context<BaseServices>,
  config: OrganizationConfig,
  program: (service: OrganizationServices) => Effect.Effect<A, E, BaseServices | ProofServices>,
) =>
  Effect.gen(function* () {
    const service = yield* makeServices({
      sendInvitationEmail: (delivery) => Effect.sync(() => void sentInvitations.push(delivery)),
      ...config,
    });
    return yield* program(stampingAddMember(service));
  }).pipe(
    Effect.provide(
      Layer.mergeAll(
        Layer.succeedContext(context),
        proofLayer(),
        Layer.succeed(UserStore, userStore),
      ),
    ),
  );

const runService = <A, E>(
  config: OrganizationConfig,
  program: (service: OrganizationServices) => Effect.Effect<A, E, BaseServices | ProofServices>,
) => runServiceIn(testContext, config, program);

/** A {@link DomainVerifier} that answers `true` only for the domains it was given. */
const stubDomainVerifier = (
  proved: ReadonlyArray<{ readonly domain: string; readonly token: string }>,
  seen: Array<{ readonly domain: string; readonly token: string }> = [],
): typeof DomainVerifier.Service => ({
  verify: (domain, token) =>
    Effect.sync(() => {
      seen.push({ domain, token });
      return proved.some((entry) => entry.domain === domain && entry.token === token);
    }),
});

/** Run with a {@link DomainVerifier} in context on top of {@link testContext}. */
const runServiceWithVerifier = <A, E>(
  config: OrganizationConfig,
  verifier: typeof DomainVerifier.Service,
  program: (
    service: OrganizationServices,
  ) => Effect.Effect<A, E, OrganizationStores | IdentifierStore | ProofServices>,
) =>
  runServiceIn(Context.merge(testContext, Context.make(DomainVerifier, verifier)), config, program);
/** A SAML connection `id` of `organizationId`. */
const ssoConnection = (id: string, organizationId: string): SsoProvider => ({
  id,
  protocol: "saml",
  domain: `${id}.test`,
  entityId: "https://idp.test",
  ssoUrl: "https://idp.test/sso",
  idpCertificates: ["PEM"],
  spEntityId: "https://app.test",
  acsUrl: "https://app.test/acs",
  organizationId,
  userId: "owner-1",
  createdAt: DateTime.makeUnsafe(0),
});

/** Empty every in-memory table between tests. */
const resetStores = (): void => {
  MutableHashMap.clear(organizations);
  MutableHashMap.clear(members);
  MutableHashMap.clear(invitations);
  MutableHashMap.clear(teams);
  teamMembers.length = 0;
  MutableHashMap.clear(orgRoles);
  MutableHashMap.clear(domainRecords);
  MutableHashMap.clear(identifierRecords);
  MutableHashMap.clear(userTable.passwordHashes);
  sentInvitations.length = 0;
  MutableHashMap.clear(managedBy);
  MutableHashSet.clear(unmanagedUsers);
  MutableHashSet.clear(unknownUsers);
};

/** An organization operation on a record named by id, as `actorId`. */
type ByIdOperation<A> = (
  actorId: string,
  id: string,
) => Effect.Effect<A, OrganizationModule.OrganizationError | ResendTooSoonError | AuthError>;

/**
 * The refusals of `operation` for an unknown id (as `owner-1`) and for each of
 * `actors` on the record `id` names.
 */
const refusals = <A>(
  operation: ByIdOperation<A>,
  id: string,
  actors: ReadonlyArray<string> = ["stranger-1", "member-1"],
) =>
  Effect.all(
    {
      unknown: Effect.flip(operation("owner-1", "no-such-id")),
      others: Effect.forEach(actors, (actorId) => Effect.flip(operation(actorId, id)), {
        concurrency: 1,
      }),
    },
    { concurrency: 1 },
  );

/** An error's tag and message: its own equality ignores the message. */
const errorSummary = (error: { readonly _tag: string; readonly message: string }) => ({
  tag: error._tag,
  message: error.message,
});

/** Every refusal is the `OrganizationError` carrying `message`. */
const expectAlike = (
  refused: {
    readonly unknown: OrganizationModule.OrganizationError | ResendTooSoonError | AuthError;
    readonly others: ReadonlyArray<
      OrganizationModule.OrganizationError | ResendTooSoonError | AuthError
    >;
  },
  message: string,
) => {
  const expected = { tag: "OrganizationError", message };
  expect(errorSummary(refused.unknown)).toEqual(expected);
  expect(refused.others.map(errorSummary)).toEqual(refused.others.map(() => expected));
};

/** The refusal of an operation needing `permission`. */
const missingPermission = (permission: string) =>
  `Missing permission '${permission}' in this organization`;

const buildWithCreatorRole = (context: Context.Context<BaseServices>) =>
  Effect.exit(
    makeServices({ creatorRole: "founder" }).pipe(
      Effect.provide(Layer.merge(Layer.succeedContext(context), proofLayer())),
      Effect.provideService(UserStore, userStore),
    ),
  );

describe("OrganizationService", () => {
  beforeEach(resetStores);

  it.effect("creates an organization with the creator as owner", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("user-1", {
            name: "Acme",
            slug: "acme",
            logo: "https://example.com/logo.png",
            metadata: { plan: "pro" },
          });
          const full = yield* service.getFullOrganization("user-1", organization.id);
          const listed = yield* service.listOrganizations("user-1");

          return { organization, full, listed };
        }),
      );

      expect(result.organization.name).toBe("Acme");
      expect(result.organization.slug).toBe("acme");
      expect(result.organization.logo).toBe("https://example.com/logo.png");
      expect(result.organization.metadata).toEqual({ plan: "pro" });
      expect(result.full.members).toHaveLength(1);
      const [member] = result.full.members;
      assert(member !== undefined);
      expect(member.userId).toBe("user-1");
      expect(member.role).toBe("owner");
      expect(result.listed).toHaveLength(1);
      const [listed] = result.listed;
      assert(listed !== undefined);
      expect(listed.id).toBe(result.organization.id);
    }),
  );

  it.effect("reads an organization and its members only as an active member", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          yield* service.addMember("owner-1", organization.id, "former-1", "member");
          yield* service.deactivateMember("owner-1", organization.id, "former-1");
          yield* service.createOrganization("stranger-1", { name: "Other", slug: "other" });

          const refusal = (actorId: string, organizationId: string) =>
            Effect.flip(service.getFullOrganization(actorId, organizationId));
          return {
            owner: yield* service.getFullOrganization("owner-1", organization.id),
            member: yield* service.getFullOrganization("member-1", organization.id),
            stranger: yield* refusal("stranger-1", organization.id),
            deactivated: yield* refusal("former-1", organization.id),
            unknown: yield* refusal("owner-1", "no-such-organization"),
            listedForMember: yield* service.listOrganizations("member-1"),
            listedForDeactivated: yield* service.listOrganizations("former-1"),
          };
        }),
      );

      // The listing shows only what its holder may read.
      expect(result.listedForMember.map((organization) => organization.slug)).toEqual(["acme"]);
      expect(result.listedForDeactivated).toEqual([]);
      expect(result.owner.members.map((member) => member.userId)).toEqual([
        "owner-1",
        "member-1",
        "former-1",
      ]);
      // Any active member reads it, whatever the role carries.
      expect(result.member).toEqual(result.owner);
      // A stranger, a deactivated member and an unknown id are refused alike,
      // so the refusal tells no one which ids exist.
      expect(result.stranger._tag).toBe("OrganizationError");
      expect(result.deactivated).toEqual(result.stranger);
      expect(result.unknown).toEqual(result.stranger);
    }),
  );

  it.effect("rejects a duplicate slug", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          yield* service.createOrganization("user-1", { name: "Acme", slug: "acme" });
          return yield* Effect.result(
            service.createOrganization("user-2", { name: "Acme Two", slug: "acme" }),
          );
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OrganizationError");
      expect(MutableHashMap.size(organizations)).toBe(1);
    }),
  );

  it.effect("enforces the per-user organization limit", () =>
    Effect.gen(function* () {
      const result = yield* runService({ organizationLimit: 2 }, (service) =>
        Effect.gen(function* () {
          yield* service.createOrganization("user-1", { name: "One", slug: "one" });
          yield* service.createOrganization("user-1", { name: "Two", slug: "two" });
          return yield* Effect.result(
            service.createOrganization("user-1", { name: "Three", slug: "three" }),
          );
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OrganizationError");
      expect(MutableHashMap.size(organizations)).toBe(2);
    }),
  );

  it.effect("respects allowUserToCreateOrganization: false", () =>
    Effect.gen(function* () {
      const result = yield* runService({ allowUserToCreateOrganization: false }, (service) =>
        Effect.result(service.createOrganization("user-1", { name: "Acme", slug: "acme" })),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OrganizationError");
      expect(MutableHashMap.size(organizations)).toBe(0);
    }),
  );

  it.effect("permission-checks organization update and delete", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const nonMemberUpdate = yield* Effect.result(
            service.updateOrganization("stranger", organization.id, { name: "Nope" }),
          );
          const memberUpdate = yield* Effect.result(
            service.updateOrganization("member-1", organization.id, { name: "Nope" }),
          );
          const ownerUpdate = yield* service.updateOrganization("owner-1", organization.id, {
            name: "Acme Renamed",
            slug: "acme-renamed",
          });

          const memberDelete = yield* Effect.result(
            service.deleteOrganization("member-1", organization.id),
          );
          yield* service.deleteOrganization("owner-1", organization.id);
          const afterDelete = yield* Effect.result(
            service.getFullOrganization("owner-1", organization.id),
          );

          return { nonMemberUpdate, memberUpdate, ownerUpdate, memberDelete, afterDelete };
        }),
      );

      expect(result.nonMemberUpdate._tag).toBe("Failure");
      expect(result.memberUpdate._tag).toBe("Failure");
      expect(result.ownerUpdate.name).toBe("Acme Renamed");
      expect(result.ownerUpdate.slug).toBe("acme-renamed");
      expect(result.memberDelete._tag).toBe("Failure");
      expect(result.afterDelete._tag).toBe("Failure");
      expect(MutableHashMap.size(organizations)).toBe(0);
    }),
  );

  it.effect("rejects an organization update to a taken slug", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          yield* service.createOrganization("user-1", { name: "One", slug: "one" });
          const two = yield* service.createOrganization("user-1", { name: "Two", slug: "two" });
          return yield* Effect.result(
            service.updateOrganization("user-1", two.id, { slug: "one" }),
          );
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OrganizationError");
    }),
  );

  it.effect("runs the invitation lifecycle: invite, send email, accept", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "invitee@example.com");

      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });

          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "Invitee@Example.com",
            role: "member",
          });

          const duplicate = yield* Effect.result(
            service.inviteMember("owner-1", organization.id, {
              email: "invitee@example.com",
              role: "member",
            }),
          );

          const userInvitations = yield* service.listUserInvitations("invitee@example.com");

          const { member, invitation: accepted } = yield* service.acceptInvitation(
            "invitee-user",
            answer(invitation),
          );

          const afterAccept = yield* service.listUserInvitations("invitee@example.com");
          const full = yield* service.getFullOrganization("owner-1", organization.id);

          return { invitation, duplicate, userInvitations, member, accepted, afterAccept, full };
        }),
      );

      expect(result.invitation.email).toBe("invitee@example.com");
      expect(result.invitation.status).toBe("pending");
      expect(result.invitation.inviterId).toBe("owner-1");
      expect(sentInvitations).toHaveLength(1);
      const [delivery] = sentInvitations;
      assert(delivery !== undefined);
      expect(delivery.invitation.id).toBe(result.invitation.id);
      expect(delivery.organization.slug).toBe("acme");
      // Only the token's digest is stored.
      expect(result.invitation.tokenHash).toBe(sha256Hex(delivery.token));
      const { sentAt, ...stored } = result.invitation;
      expect([...Record.values(stored), sentAt]).not.toContain(delivery.token);
      expect(result.duplicate._tag).toBe("Failure");
      expect(result.userInvitations).toHaveLength(1);
      expect(result.member.userId).toBe("invitee-user");
      expect(result.member.role).toBe("member");
      expect(result.accepted.id).toBe(result.invitation.id);
      expect(result.accepted.status).toBe("accepted");
      expect(result.afterAccept).toHaveLength(0);
      expect(
        Option.getOrUndefined(MutableHashMap.get(invitations, result.invitation.id))?.status,
      ).toBe("accepted");
      expect(result.full.members).toHaveLength(2);
    }),
  );

  it.effect("rejects accepting an invitation addressed to a different email", () =>
    Effect.gen(function* () {
      seedEmail("other-user", "other@example.com");

      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "invitee@example.com",
            role: "member",
          });
          return yield* Effect.result(service.acceptInvitation("other-user", answer(invitation)));
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OrganizationError");
      expect(storedInvitation().status).toBe("pending");
    }),
  );

  it.effect("rejects accepting an expired invitation", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      seedEmail("invitee-user", "invitee@example.com");

      const result = yield* runService({ invitationExpiresIn: 1 }, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "invitee@example.com",
            role: "member",
          });
          // Outlive the 1 ms lifetime.
          yield* TestClock.adjust("10 millis");
          const accept = yield* Effect.result(
            service.acceptInvitation("invitee-user", answer(invitation)),
          );
          const userInvitations = yield* service.listUserInvitations("invitee@example.com");

          return { accept, userInvitations };
        }),
      );

      expect(result.accept._tag).toBe("Failure");
      assert(Result.isFailure(result.accept));
      expect(result.accept.failure._tag).toBe("OrganizationError");
      // Expired invitations are excluded from the user's pending list
      expect(result.userInvitations).toHaveLength(0);
    }),
  );

  it.effect("lists a user's own pending invitations, to their verified addresses only", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "invitee@example.com", true);
      seedEmail("invitee-user", "invitee@work.example", true);
      seedEmail("invitee-user", "claimed@example.com");
      seedEmail("other-user", "other@example.com", true);

      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const invite = (email: string) =>
            service.inviteMember("owner-1", organization.id, { email, role: "member" });
          const home = yield* invite("invitee@example.com");
          const work = yield* invite("invitee@work.example");
          // Addressed to an unverified identifier the user holds, and to another user.
          yield* invite("claimed@example.com");
          yield* invite("other@example.com");
          const before = yield* service.listInvitationsForUser("invitee-user");

          // An answered invitation leaves the list, and so does an expired one.
          yield* service.rejectInvitation("invitee-user", { invitationId: home.id });
          yield* Effect.sync(() =>
            MutableHashMap.set(invitations, work.id, {
              ...work,
              expiresAt: DateTime.makeUnsafe(0),
            }),
          );
          const after = yield* service.listInvitationsForUser("invitee-user");
          const stranger = yield* service.listInvitationsForUser("no-identifiers");

          return { home, work, before, after, stranger };
        }),
      );

      expect(result.before.map((invitation) => invitation.id)).toEqual([
        result.home.id,
        result.work.id,
      ]);
      expect(result.after).toEqual([]);
      expect(result.stranger).toEqual([]);
    }),
  );

  it.effect("supports rejecting an invitation and blocks re-acceptance", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "invitee@example.com");

      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "invitee@example.com",
            role: "member",
          });

          const rejected = yield* service.rejectInvitation("invitee-user", answer(invitation));
          const acceptAfterReject = yield* Effect.result(
            service.acceptInvitation("invitee-user", answer(invitation)),
          );

          return { rejected, acceptAfterReject };
        }),
      );

      expect(result.rejected.status).toBe("rejected");
      expect(result.acceptAfterReject._tag).toBe("Failure");
    }),
  );

  it.effect("permission-checks invitation creation and cancelation", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const memberInvite = yield* Effect.result(
            service.inviteMember("member-1", organization.id, {
              email: "friend@example.com",
              role: "member",
            }),
          );

          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "invitee@example.com",
            role: "member",
          });

          const memberCancel = yield* Effect.result(
            service.cancelInvitation("member-1", invitation.id),
          );
          const ownerCancel = yield* service.cancelInvitation("owner-1", invitation.id);
          const orgInvitations = yield* service.listInvitations("owner-1", organization.id);

          return { memberInvite, memberCancel, ownerCancel, orgInvitations };
        }),
      );

      expect(result.memberInvite._tag).toBe("Failure");
      expect(result.memberCancel._tag).toBe("Failure");
      expect(result.ownerCancel.status).toBe("canceled");
      expect(result.orgInvitations).toHaveLength(1);
      const [invitation] = result.orgInvitations;
      assert(invitation !== undefined);
      expect(invitation.status).toBe("canceled");
    }),
  );

  it.effect("lists an organization's invitations only for a member holding invitation:create", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          yield* service.createOrganization("stranger-1", { name: "Other", slug: "other" });
          yield* service.inviteMember("owner-1", organization.id, {
            email: "invitee@example.com",
            role: "member",
          });

          const refusal = (actorId: string, organizationId: string) =>
            Effect.flip(service.listInvitations(actorId, organizationId));
          return {
            owner: yield* service.listInvitations("owner-1", organization.id),
            admin: yield* service.listInvitations("admin-1", organization.id),
            stranger: yield* refusal("stranger-1", organization.id),
            member: yield* refusal("member-1", organization.id),
            unknown: yield* refusal("owner-1", "no-such-organization"),
          };
        }),
      );

      expect(result.owner.map((invitation) => invitation.email)).toEqual(["invitee@example.com"]);
      expect(result.admin).toEqual(result.owner);
      // A stranger, a member without the permission and an unknown id are
      // refused alike, so the refusal tells no one which ids exist.
      expect(result.stranger._tag).toBe("OrganizationError");
      expect(result.member).toEqual(result.stranger);
      expect(result.unknown).toEqual(result.stranger);
    }),
  );

  it.effect(
    "refuses an unknown team or invitation id exactly as a stranger and a member without the permission",
    () =>
      Effect.gen(function* () {
        const result = yield* runService({ invitationResendCooldown: 0 }, (service) =>
          Effect.gen(function* () {
            const organization = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            yield* service.addMember("owner-1", organization.id, "member-1", "member");
            // The stranger owns another tenant, so holds every permission there.
            yield* service.createOrganization("stranger-1", { name: "Other", slug: "other" });
            const team = yield* service.createTeam("owner-1", organization.id, { name: "Eng" });
            const pending = yield* service.inviteMember("owner-1", organization.id, {
              email: "invitee@example.com",
              role: "member",
            });
            const canceled = yield* service.inviteMember("owner-1", organization.id, {
              email: "gone@example.com",
              role: "member",
            });
            yield* service.cancelInvitation("owner-1", canceled.id);

            return {
              updateTeam: yield* refusals(
                (actorId, id) => service.updateTeam(actorId, id, { name: "X" }),
                team.id,
              ),
              deleteTeam: yield* refusals(service.deleteTeam, team.id),
              addTeamMember: yield* refusals(
                (actorId, id) => service.addTeamMember(actorId, id, "member-1"),
                team.id,
              ),
              removeTeamMember: yield* refusals(
                (actorId, id) => service.removeTeamMember(actorId, id, "member-1"),
                team.id,
              ),
              listTeamMembers: yield* refusals(service.listTeamMembers, team.id, ["stranger-1"]),
              cancelPending: yield* refusals(service.cancelInvitation, pending.id),
              cancelCanceled: yield* refusals(service.cancelInvitation, canceled.id),
              resendPending: yield* refusals(service.resendInvitation, pending.id),
              resendCanceled: yield* refusals(service.resendInvitation, canceled.id),
              // A permitted member still learns an invitation is no longer pending.
              ownerRecancel: yield* Effect.flip(service.cancelInvitation("owner-1", canceled.id)),
              ownerResendCanceled: yield* Effect.flip(
                service.resendInvitation("owner-1", canceled.id),
              ),
              memberListsTeam: yield* service.listTeamMembers("member-1", team.id),
              ownerResends: yield* service.resendInvitation("owner-1", pending.id),
              ownerCancels: yield* service.cancelInvitation("owner-1", pending.id),
              ownerRenames: yield* service.updateTeam("owner-1", team.id, { name: "Platform" }),
            };
          }),
        );

        expectAlike(result.updateTeam, missingPermission("team:update"));
        expectAlike(result.deleteTeam, missingPermission("team:delete"));
        expectAlike(result.addTeamMember, missingPermission("team:manage-members"));
        expectAlike(result.removeTeamMember, missingPermission("team:manage-members"));
        expectAlike(result.listTeamMembers, "You are not a member of this organization");
        expectAlike(result.cancelPending, missingPermission("invitation:cancel"));
        expectAlike(result.cancelCanceled, missingPermission("invitation:cancel"));
        expectAlike(result.resendPending, missingPermission("invitation:create"));
        expectAlike(result.resendCanceled, missingPermission("invitation:create"));
        expect(result.ownerRecancel.message).toBe("Invitation is no longer pending");
        expect(result.ownerResendCanceled.message).toBe("Invitation is no longer pending");
        expect(result.memberListsTeam).toEqual([]);
        expect(result.ownerResends.status).toBe("pending");
        expect(result.ownerCancels.status).toBe("canceled");
        expect(result.ownerRenames.name).toBe("Platform");
      }),
  );

  it.effect("enforces the membership limit on invites and direct adds", () =>
    Effect.gen(function* () {
      const result = yield* runService({ membershipLimit: 2 }, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const addOverLimit = yield* Effect.result(
            service.addMember("owner-1", organization.id, "member-2", "member"),
          );
          const inviteOverLimit = yield* Effect.result(
            service.inviteMember("owner-1", organization.id, {
              email: "late@example.com",
              role: "member",
            }),
          );

          return { addOverLimit, inviteOverLimit };
        }),
      );

      expect(result.addOverLimit._tag).toBe("Failure");
      expect(result.inviteOverLimit._tag).toBe("Failure");
    }),
  );

  it.effect("manages member roles with last-owner protection", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          // A plain member has no member:update permission
          const memberPromotes = yield* Effect.result(
            service.updateMemberRole("member-1", organization.id, "admin-1", "member"),
          );

          // An admin (member:delete) cannot remove an owner
          const adminRemovesOwner = yield* Effect.result(
            service.removeMember("admin-1", organization.id, "owner-1"),
          );

          // The last owner cannot be removed or demoted, even by an owner
          const removeLastOwner = yield* Effect.result(
            service.removeMember("owner-1", organization.id, "owner-1"),
          );
          const demoteLastOwner = yield* Effect.result(
            service.updateMemberRole("owner-1", organization.id, "owner-1", "member"),
          );

          // Promote a second owner, then the original owner can step down
          const promoted = yield* service.updateMemberRole(
            "owner-1",
            organization.id,
            "admin-1",
            "owner",
          );
          const demoteWithTwoOwners = yield* service.updateMemberRole(
            "owner-1",
            organization.id,
            "owner-1",
            "member",
          );

          // An owner can remove members
          yield* service.removeMember("admin-1", organization.id, "member-1");
          const full = yield* service.getFullOrganization("admin-1", organization.id);

          return {
            memberPromotes,
            adminRemovesOwner,
            removeLastOwner,
            demoteLastOwner,
            promoted,
            demoteWithTwoOwners,
            full,
          };
        }),
      );

      expect(result.memberPromotes._tag).toBe("Failure");
      expect(result.adminRemovesOwner._tag).toBe("Failure");
      expect(result.removeLastOwner._tag).toBe("Failure");
      expect(result.demoteLastOwner._tag).toBe("Failure");
      expect(result.promoted.role).toBe("owner");
      expect(result.demoteWithTwoOwners.role).toBe("member");
      expect(result.full.members).toHaveLength(2);
    }),
  );

  it.effect("rejects adding a duplicate member and removing a missing member", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const duplicateAdd = yield* Effect.result(
            service.addMember("owner-1", organization.id, "member-1", "admin"),
          );
          const removeMissing = yield* Effect.result(
            service.removeMember("owner-1", organization.id, "ghost"),
          );

          return { duplicateAdd, removeMissing };
        }),
      );

      expect(result.duplicateAdd._tag).toBe("Failure");
      expect(result.removeMissing._tag).toBe("Failure");
    }),
  );

  it.effect("answers checkPermission and requirePermission", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const ownerCanDelete = yield* service.checkPermission(
            "owner-1",
            organization.id,
            "organization:delete",
          );
          const memberCanDelete = yield* service.checkPermission(
            "member-1",
            organization.id,
            "organization:delete",
          );
          const strangerCanDelete = yield* service.checkPermission(
            "stranger",
            organization.id,
            "organization:delete",
          );
          const required = yield* Effect.result(
            service.requirePermission("member-1", organization.id, "member:create"),
          );

          return { ownerCanDelete, memberCanDelete, strangerCanDelete, required };
        }),
      );

      expect(result.ownerCanDelete).toBe(true);
      expect(result.memberCanDelete).toBe(false);
      expect(result.strangerCanDelete).toBe(false);
      expect(result.required._tag).toBe("Failure");
    }),
  );

  it.effect("supports custom roles and a custom owner role (OrganizationOwnerRole)", () =>
    Effect.gen(function* () {
      const config: OrganizationConfig = {
        roles: {
          founder: Option.match(Record.get(defaultOrganizationRoles, "owner"), {
            onNone: () => assert.fail("missing the default owner role"),
            onSome: (role) => [...role],
          }),
          collaborator: ["invitation:create"],
        },
      };

      const founders = Context.add(
        testContext,
        OrganizationModule.OrganizationOwnerRole,
        "founder",
      );
      const result = yield* runServiceIn(founders, config, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("founder-1", {
            name: "Startup",
            slug: "startup",
          });
          yield* service.addMember("founder-1", organization.id, "collab-1", "collaborator");

          const collaboratorInvites = yield* service.inviteMember("collab-1", organization.id, {
            email: "new@example.com",
            role: "collaborator",
          });
          const collaboratorRemoves = yield* Effect.result(
            service.removeMember("collab-1", organization.id, "founder-1"),
          );
          const demoteLastFounder = yield* Effect.result(
            service.updateMemberRole("founder-1", organization.id, "founder-1", "collaborator"),
          );
          const full = yield* service.getFullOrganization("founder-1", organization.id);

          return { collaboratorInvites, collaboratorRemoves, demoteLastFounder, full };
        }),
      );

      expect(result.full.members.find((member) => member.userId === "founder-1")?.role).toBe(
        "founder",
      );
      expect(result.collaboratorInvites.status).toBe("pending");
      expect(result.collaboratorRemoves._tag).toBe("Failure");
      expect(result.demoteLastFounder._tag).toBe("Failure");
    }),
  );

  it.effect(
    "dies at build when the deprecated creatorRole disagrees with OrganizationOwnerRole",
    () =>
      Effect.gen(function* () {
        const disagreeing = yield* buildWithCreatorRole(testContext);
        assert(Exit.isFailure(disagreeing));
        expect(Cause.squash(disagreeing.cause)).toBeInstanceOf(
          OrganizationModule.OrganizationConfigError,
        );
        const agreeing = yield* buildWithCreatorRole(
          Context.add(testContext, OrganizationModule.OrganizationOwnerRole, "founder"),
        );
        expect(Exit.isSuccess(agreeing)).toBe(true);
      }),
  );

  it.effect("creates teams and lists them in both directions", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const engineering = yield* service.createTeam("owner-1", organization.id, {
            name: "Engineering",
          });
          const design = yield* service.createTeam("owner-1", organization.id, {
            name: "Design",
          });

          const added = yield* service.addTeamMember("owner-1", engineering.id, "member-1");

          // Any organization member may read the team structure.
          const listed = yield* service.listTeams("member-1", organization.id);
          const teamMembership = yield* service.listTeamMembers("member-1", engineering.id);
          const forMember = yield* service.listTeamsForMember(
            "member-1",
            organization.id,
            "member-1",
          );

          const renamed = yield* service.updateTeam("owner-1", design.id, { name: "Design Ops" });
          const byId = yield* service.getTeamMemberById(added.id);

          return { engineering, design, added, listed, teamMembership, forMember, renamed, byId };
        }),
      );

      expect(result.engineering.name).toBe("Engineering");
      expect(result.engineering.createdAt).toBe(result.engineering.updatedAt);
      expect(result.added.userId).toBe("member-1");
      expect(result.added.teamId).toBe(result.engineering.id);
      expect(
        Array.sort(
          result.listed.map((team) => team.name),
          Order.String,
        ),
      ).toEqual(["Design", "Engineering"]);
      expect(result.teamMembership).toHaveLength(1);
      const [membership] = result.teamMembership;
      assert(membership !== undefined);
      expect(membership.userId).toBe("member-1");
      // The service mints the team membership's id; the store reads it back.
      expect(membership.id).toBe(result.added.id);
      expect(result.byId).toEqual(Option.some(result.added));
      expect(result.forMember.map((team) => team.id)).toEqual([result.engineering.id]);
      expect(result.renamed.name).toBe("Design Ops");
      expect(
        DateTime.isGreaterThanOrEqualTo(result.renamed.updatedAt, result.design.createdAt),
      ).toBe(true);
    }),
  );

  it.effect("permission-checks team management per role", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          // `member` holds none of the mutating team permissions.
          const memberCreates = yield* Effect.result(
            service.createTeam("member-1", organization.id, { name: "Rogue" }),
          );

          // `admin` holds all four.
          const adminCreates = yield* service.createTeam("admin-1", organization.id, {
            name: "Support",
          });
          const memberUpdates = yield* Effect.result(
            service.updateTeam("member-1", adminCreates.id, { name: "Hijacked" }),
          );
          const memberAdds = yield* Effect.result(
            service.addTeamMember("member-1", adminCreates.id, "member-1"),
          );
          const memberRemoves = yield* Effect.result(
            service.removeTeamMember("member-1", adminCreates.id, "member-1"),
          );
          const memberDeletes = yield* Effect.result(
            service.deleteTeam("member-1", adminCreates.id),
          );

          // Non-members cannot even read.
          const strangerLists = yield* Effect.result(
            service.listTeams("stranger", organization.id),
          );
          const strangerListsMembers = yield* Effect.result(
            service.listTeamMembers("stranger", adminCreates.id),
          );
          const strangerListsForMember = yield* Effect.result(
            service.listTeamsForMember("stranger", organization.id, "member-1"),
          );

          const adminDeletes = yield* service.deleteTeam("admin-1", adminCreates.id);

          return {
            memberCreates,
            adminCreates,
            memberUpdates,
            memberAdds,
            memberRemoves,
            memberDeletes,
            strangerLists,
            strangerListsMembers,
            strangerListsForMember,
            adminDeletes,
          };
        }),
      );

      expect(result.memberCreates._tag).toBe("Failure");
      assert(Result.isFailure(result.memberCreates));
      expect(result.memberCreates.failure._tag).toBe("OrganizationError");
      expect(result.adminCreates.name).toBe("Support");
      expect(result.memberUpdates._tag).toBe("Failure");
      expect(result.memberAdds._tag).toBe("Failure");
      expect(result.memberRemoves._tag).toBe("Failure");
      expect(result.memberDeletes._tag).toBe("Failure");
      expect(result.strangerLists._tag).toBe("Failure");
      expect(result.strangerListsMembers._tag).toBe("Failure");
      expect(result.strangerListsForMember._tag).toBe("Failure");
      expect(MutableHashMap.size(teams)).toBe(0);
    }),
  );

  it.effect("requires team members to already belong to the organization", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const other = yield* service.createOrganization("owner-2", {
            name: "Other",
            slug: "other",
          });
          yield* service.addMember("owner-1", acme.id, "member-1", "member");

          const team = yield* service.createTeam("owner-1", acme.id, { name: "Engineering" });

          // Not a member of Acme at all.
          const outsider = yield* Effect.result(
            service.addTeamMember("owner-1", team.id, "stranger"),
          );
          // Member of a *different* organization.
          const otherOrgMember = yield* Effect.result(
            service.addTeamMember("owner-1", team.id, "owner-2"),
          );

          yield* service.addTeamMember("owner-1", team.id, "member-1");
          const duplicate = yield* Effect.result(
            service.addTeamMember("owner-1", team.id, "member-1"),
          );

          const missingTeam = yield* Effect.result(
            service.addTeamMember("owner-1", "no-such-team", "member-1"),
          );

          const listedMembers = yield* service.listTeamMembers("owner-1", team.id);

          return {
            other,
            outsider,
            otherOrgMember,
            duplicate,
            missingTeam,
            members: listedMembers,
          };
        }),
      );

      expect(result.outsider._tag).toBe("Failure");
      assert(Result.isFailure(result.outsider));
      expect(result.outsider.failure._tag).toBe("OrganizationError");
      expect(result.otherOrgMember._tag).toBe("Failure");
      expect(result.duplicate._tag).toBe("Failure");
      expect(result.missingTeam._tag).toBe("Failure");
      expect(result.members).toHaveLength(1);
    }),
  );

  it.effect("cascades team memberships on deleteTeam", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const team = yield* service.createTeam("owner-1", organization.id, {
            name: "Engineering",
          });
          yield* service.addTeamMember("owner-1", team.id, "member-1");
          yield* service.addTeamMember("owner-1", team.id, "owner-1");

          yield* service.deleteTeam("owner-1", team.id);

          const listed = yield* service.listTeams("owner-1", organization.id);
          const forMember = yield* service.listTeamsForMember(
            "owner-1",
            organization.id,
            "member-1",
          );
          const gone = yield* Effect.result(service.listTeamMembers("owner-1", team.id));

          return { listed, forMember, gone };
        }),
      );

      expect(result.listed).toHaveLength(0);
      expect(result.forMember).toHaveLength(0);
      expect(result.gone._tag).toBe("Failure");
      expect(teamMembers).toHaveLength(0);
    }),
  );

  it.effect("removes team memberships when a member leaves the organization", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const other = yield* service.createOrganization("owner-1", {
            name: "Other",
            slug: "other",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          yield* service.addMember("owner-1", other.id, "member-1", "member");

          const engineering = yield* service.createTeam("owner-1", organization.id, {
            name: "Engineering",
          });
          const design = yield* service.createTeam("owner-1", organization.id, {
            name: "Design",
          });
          const otherTeam = yield* service.createTeam("owner-1", other.id, { name: "Keep Me" });

          yield* service.addTeamMember("owner-1", engineering.id, "member-1");
          yield* service.addTeamMember("owner-1", design.id, "member-1");
          yield* service.addTeamMember("owner-1", otherTeam.id, "member-1");

          yield* service.removeMember("owner-1", organization.id, "member-1");

          const inRemovedOrg = yield* service.listTeamsForMember(
            "owner-1",
            organization.id,
            "member-1",
          );
          // Teams in other organizations are untouched.
          const inOtherOrg = yield* service.listTeamsForMember("owner-1", other.id, "member-1");
          const engineeringMembers = yield* service.listTeamMembers("owner-1", engineering.id);

          return { inRemovedOrg, inOtherOrg, engineeringMembers, otherTeam };
        }),
      );

      expect(result.inRemovedOrg).toHaveLength(0);
      expect(result.inOtherOrg.map((team) => team.id)).toEqual([result.otherTeam.id]);
      expect(result.engineeringMembers).toHaveLength(0);
    }),
  );

  it.effect("fails team operations on an unknown team", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          yield* service.createOrganization("owner-1", { name: "Acme", slug: "acme" });

          const update = yield* Effect.result(
            service.updateTeam("owner-1", "no-such-team", { name: "Nope" }),
          );
          const remove = yield* Effect.result(service.deleteTeam("owner-1", "no-such-team"));
          const list = yield* Effect.result(service.listTeamMembers("owner-1", "no-such-team"));

          return { update, remove, list };
        }),
      );

      expect(result.update._tag).toBe("Failure");
      assert(Result.isFailure(result.update));
      expect(result.update.failure._tag).toBe("OrganizationError");
      expect(result.remove._tag).toBe("Failure");
      expect(result.list._tag).toBe("Failure");
    }),
  );

  it.effect("lets a custom role replace the static definition of the same name", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const other = yield* service.createOrganization("owner-1", {
            name: "Other",
            slug: "other",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          yield* service.addMember("owner-1", other.id, "member-1", "member");

          // The static `member` role grants nothing.
          const beforeUpsert = yield* Effect.result(
            service.createTeam("member-1", organization.id, { name: "Nope" }),
          );

          const defined = yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "member",
            permissions: ["team:create"],
          });

          // The replacement is effective immediately, for this organization only.
          const team = yield* service.createTeam("member-1", organization.id, {
            name: "Engineering",
          });
          const inOtherOrg = yield* Effect.result(
            service.createTeam("member-1", other.id, { name: "Nope" }),
          );
          // It *replaces* rather than merges: nothing else the role could have
          // been granted statically survives.
          const canManageTeamMembers = yield* service.checkPermission(
            "member-1",
            organization.id,
            "team:manage-members",
          );

          // Removing the definition falls back to the static map.
          yield* service.deleteOrgRole("owner-1", organization.id, "member");
          const afterDelete = yield* Effect.result(
            service.createTeam("member-1", organization.id, { name: "Nope" }),
          );

          return { beforeUpsert, defined, team, inOtherOrg, canManageTeamMembers, afterDelete };
        }),
      );

      expect(result.beforeUpsert._tag).toBe("Failure");
      expect(result.defined.permissions).toEqual(["team:create"]);
      expect(DateTime.isLessThanOrEqualTo(result.defined.createdAt, result.defined.updatedAt)).toBe(
        true,
      );
      expect(result.team.name).toBe("Engineering");
      expect(result.inOtherOrg._tag).toBe("Failure");
      expect(result.canManageTeamMembers).toBe(false);
      expect(result.afterDelete._tag).toBe("Failure");
    }),
  );

  it.effect("denies every permission for a role no map defines (fail closed)", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          // A role must be defined to be granted, so the member gets
          // `auditor` while it exists, and keeps it once the definition is gone.
          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "auditor",
            permissions: [],
          });
          yield* service.addMember("owner-1", organization.id, "ghost-1", "auditor");
          yield* service.deleteOrgRole("owner-1", organization.id, "auditor");

          const beforeDefinition = yield* service.checkPermission(
            "ghost-1",
            organization.id,
            "team:create",
          );
          const requireBefore = yield* Effect.result(
            service.requirePermission("ghost-1", organization.id, "team:create"),
          );

          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "auditor",
            permissions: ["team:create"],
          });
          const afterDefinition = yield* service.checkPermission(
            "ghost-1",
            organization.id,
            "team:create",
          );

          return { beforeDefinition, requireBefore, afterDefinition };
        }),
      );

      expect(result.beforeDefinition).toBe(false);
      expect(result.requireBefore._tag).toBe("Failure");
      expect(result.afterDefinition).toBe(true);
    }),
  );

  it.effect("honors wildcard permissions in custom role definitions", () =>
    Effect.gen(function* () {
      // Granting `superuser` takes an owner who holds `*:*` itself.
      const config: OrganizationConfig = { roles: { ...defaultOrganizationRoles, owner: ["*:*"] } };
      const result = yield* runService(config, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "lead",
            permissions: ["team:*"],
          });
          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "superuser",
            permissions: ["*:*"],
          });
          yield* service.addMember("owner-1", organization.id, "lead-1", "lead");
          yield* service.addMember("owner-1", organization.id, "root-1", "superuser");

          const leadCreatesTeams = yield* service.checkPermission(
            "lead-1",
            organization.id,
            "team:create",
          );
          const leadManagesTeamMembers = yield* service.checkPermission(
            "lead-1",
            organization.id,
            "team:manage-members",
          );
          const leadInvites = yield* service.checkPermission(
            "lead-1",
            organization.id,
            "invitation:create",
          );
          const rootDeletesOrganization = yield* service.checkPermission(
            "root-1",
            organization.id,
            "organization:delete",
          );
          const team = yield* service.createTeam("lead-1", organization.id, { name: "Platform" });

          return {
            leadCreatesTeams,
            leadManagesTeamMembers,
            leadInvites,
            rootDeletesOrganization,
            team,
          };
        }),
      );

      expect(result.leadCreatesTeams).toBe(true);
      expect(result.leadManagesTeamMembers).toBe(true);
      expect(result.leadInvites).toBe(false);
      expect(result.rootDeletesOrganization).toBe(true);
      expect(result.team.name).toBe("Platform");
    }),
  );

  it.effect("refuses to redefine or delete the protected owner role", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });

          const redefine = yield* Effect.result(
            service.upsertOrgRole("owner-1", organization.id, {
              role: "owner",
              permissions: ["member:create"],
            }),
          );
          const remove = yield* Effect.result(
            service.deleteOrgRole("owner-1", organization.id, "owner"),
          );
          const stillManagesRoles = yield* service.checkPermission(
            "owner-1",
            organization.id,
            "role:manage",
          );
          const listed = yield* service.listOrgRoles("owner-1", organization.id);

          return { redefine, remove, stillManagesRoles, listed };
        }),
      );

      expect(result.redefine._tag).toBe("Failure");
      assert(Result.isFailure(result.redefine));
      expect(result.redefine.failure._tag).toBe("OrganizationError");
      expect(result.remove._tag).toBe("Failure");
      expect(result.stillManagesRoles).toBe(true);
      expect(result.listed).toHaveLength(0);
    }),
  );

  it.effect("gates role management on role:manage and listing on membership", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const adminUpserts = yield* Effect.result(
            service.upsertOrgRole("admin-1", organization.id, {
              role: "auditor",
              permissions: ["team:create"],
            }),
          );
          const ownerUpserts = yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "auditor",
            permissions: ["team:create"],
          });
          const adminDeletes = yield* Effect.result(
            service.deleteOrgRole("admin-1", organization.id, "auditor"),
          );

          const memberLists = yield* service.listOrgRoles("member-1", organization.id);
          const strangerLists = yield* Effect.result(
            service.listOrgRoles("stranger", organization.id),
          );

          return { adminUpserts, ownerUpserts, adminDeletes, memberLists, strangerLists };
        }),
      );

      expect(result.adminUpserts._tag).toBe("Failure");
      expect(result.adminDeletes._tag).toBe("Failure");
      expect(result.ownerUpserts.role).toBe("auditor");
      expect(result.memberLists.map((orgRole) => orgRole.role)).toEqual(["auditor"]);
      expect(result.strangerLists._tag).toBe("Failure");
    }),
  );

  it.effect("cascades custom roles when the organization is deleted", () =>
    Effect.gen(function* () {
      yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const kept = yield* service.createOrganization("owner-1", {
            name: "Keep",
            slug: "keep",
          });

          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "auditor",
            permissions: ["team:create"],
          });
          yield* service.upsertOrgRole("owner-1", kept.id, {
            role: "auditor",
            permissions: ["team:create"],
          });

          yield* service.deleteOrganization("owner-1", organization.id);

          return kept;
        }),
      );

      expect(
        Array.fromIterable(MutableHashMap.values(orgRoles)).map((orgRole) => orgRole.role),
      ).toEqual(["auditor"]);
    }),
  );

  it.effect("re-upserting a role keeps createdAt and refreshes updatedAt", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const first = yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "auditor",
            permissions: ["team:create"],
          });
          const second = yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "auditor",
            permissions: ["team:create", "team:delete"],
          });
          const listed = yield* service.listOrgRoles("owner-1", organization.id);

          return { first, second, listed };
        }),
      );

      // A redefinition keeps the definition's id and creation time.
      expect(result.second.id).toBe(result.first.id);
      expect(result.second.createdAt).toBe(result.first.createdAt);
      expect(DateTime.isGreaterThanOrEqualTo(result.second.updatedAt, result.first.updatedAt)).toBe(
        true,
      );
      expect(result.listed).toHaveLength(1);
      const [listed] = result.listed;
      assert(listed !== undefined);
      expect(listed.permissions).toEqual(["team:create", "team:delete"]);
    }),
  );
});

/** An organization owned by `owner-1`, with `admin-1` as an admin. */
const withAdmin = <A, E>(
  config: OrganizationConfig,
  program: (
    service: OrganizationServices,
    organization: Organization,
  ) => Effect.Effect<A, E, OrganizationStores | IdentifierStore>,
) =>
  runService(config, (service) =>
    Effect.gen(function* () {
      const organization = yield* service.createOrganization("owner-1", {
        name: "Acme",
        slug: "acme",
      });
      yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
      return yield* program(service, organization);
    }),
  );

/** The `OrganizationError` message `effect` was refused with. */
const refusal = <A, R>(
  effect: Effect.Effect<
    A,
    OrganizationModule.OrganizationError | ResendTooSoonError | AuthError,
    R
  >,
) =>
  Effect.map(Effect.flip(effect), (error) => {
    expect(error._tag).toBe("OrganizationError");
    return error.message;
  });

describe("OrganizationService - no granting beyond your own permissions", () => {
  beforeEach(resetStores);

  it.effect("refuses an admin promoting themselves, or anyone, to owner", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          const self = yield* refusal(
            service.updateMemberRole("admin-1", organization.id, "admin-1", "owner"),
          );
          const other = yield* refusal(
            service.updateMemberRole("admin-1", organization.id, "member-1", "owner"),
          );
          const full = yield* service.getFullOrganization("owner-1", organization.id);

          return { self, other, full };
        }),
      );

      expect(result.self).toBe("The 'owner' role carries '*:*', which your role does not grant");
      expect(result.other).toBe(result.self);
      expect(result.full.members.filter((member) => member.role === "owner")).toHaveLength(1);
    }),
  );

  it.effect("refuses an admin adding or inviting someone as owner", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          const added = yield* refusal(
            service.addMember("admin-1", organization.id, "user-2", "owner"),
          );
          const invited = yield* refusal(
            service.inviteMember("admin-1", organization.id, {
              email: "second@example.com",
              role: "owner",
            }),
          );
          // At or below their own permissions, both still work.
          const peer = yield* service.addMember("admin-1", organization.id, "user-3", "admin");

          return { added, invited, peer };
        }),
      );

      expect(result.added).toContain("The 'owner' role carries");
      expect(result.invited).toContain("The 'owner' role carries");
      expect(MutableHashMap.size(invitations)).toBe(0);
      expect(result.peer.role).toBe("admin");
    }),
  );

  it.effect("refuses an admin changing an owner's role", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          yield* service.addMember("owner-1", organization.id, "owner-2", "owner");
          return yield* refusal(
            service.updateMemberRole("admin-1", organization.id, "owner-2", "member"),
          );
        }),
      );

      expect(result).toBe(
        "This member's 'owner' role carries '*:*', which your role does not grant",
      );
    }),
  );

  it.effect("refuses an admin reactivating a deactivated owner", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          yield* service.addMember("owner-1", organization.id, "owner-2", "owner");
          yield* service.deactivateMember("owner-1", organization.id, "owner-2");
          const byAdmin = yield* refusal(
            service.reactivateMember("admin-1", organization.id, "owner-2"),
          );
          const byOwner = yield* service.reactivateMember("owner-1", organization.id, "owner-2");

          return { byAdmin, byOwner };
        }),
      );

      expect(result.byAdmin).toContain("This member's 'owner' role carries");
      expect(result.byOwner.role).toBe("owner");
    }),
  );

  it.effect(
    "applies to custom roles: no granting, changing or removing above your own permissions",
    () =>
      Effect.gen(function* () {
        const result = yield* withAdmin({}, (service, organization) =>
          Effect.gen(function* () {
            yield* service.upsertOrgRole("owner-1", organization.id, {
              role: "billing",
              permissions: ["role:manage"],
            });
            yield* service.addMember("owner-1", organization.id, "billing-1", "billing");
            const grant = yield* refusal(
              service.addMember("admin-1", organization.id, "user-2", "billing"),
            );
            const change = yield* refusal(
              service.updateMemberRole("admin-1", organization.id, "billing-1", "member"),
            );
            const deactivate = yield* refusal(
              service.deactivateMember("admin-1", organization.id, "billing-1"),
            );
            const remove = yield* refusal(
              service.removeMember("admin-1", organization.id, "billing-1"),
            );

            return { grant, change, deactivate, remove };
          }),
        );

        expect(result.grant).toBe(
          "The 'billing' role carries 'role:manage', which your role does not grant",
        );
        expect(result.change).toContain("This member's 'billing' role carries 'role:manage'");
        expect(result.deactivate).toBe(result.change);
        expect(result.remove).toBe(result.change);
      }),
  );

  it.effect("matches wildcards: a `team:*` role takes a granter holding `team:*` or `*:*`", () =>
    Effect.gen(function* () {
      const config: OrganizationConfig = {
        roles: { ...defaultOrganizationRoles, owner: ["*:*"], lead: ["team:*"], root: ["*:*"] },
      };
      const result = yield* withAdmin(config, (service, organization) =>
        Effect.gen(function* () {
          // The admin holds every team:<action> by name, but not the wildcard.
          const byAdmin = yield* refusal(
            service.addMember("admin-1", organization.id, "lead-1", "lead"),
          );
          yield* service.addMember("owner-1", organization.id, "root-1", "root");
          const byRoot = yield* service.addMember("root-1", organization.id, "lead-1", "lead");

          return { byAdmin, byRoot };
        }),
      );

      expect(result.byAdmin).toBe(
        "The 'lead' role carries 'team:*', which your role does not grant",
      );
      expect(result.byRoot.role).toBe("lead");
    }),
  );

  it.effect("rejects a role string nothing defines, on every write path", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          const add = yield* refusal(
            service.addMember("owner-1", organization.id, "user-2", "superadmin"),
          );
          const invite = yield* refusal(
            service.inviteMember("owner-1", organization.id, {
              email: "x@example.com",
              role: "superadmin",
            }),
          );
          const update = yield* refusal(
            service.updateMemberRole("owner-1", organization.id, "member-1", "superadmin"),
          );

          return { add, invite, update };
        }),
      );

      const undefinedRole = "Role 'superadmin' is not defined for this organization";
      expect(result).toEqual({ add: undefinedRole, invite: undefinedRole, update: undefinedRole });
    }),
  );

  it.effect("checks the organization's default role when addMember names none", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          yield* service.setDefaultRole("owner-1", organization.id, "owner");
          return yield* refusal(service.addMember("admin-1", organization.id, "user-2"));
        }),
      );

      expect(result).toContain("The 'owner' role carries");
    }),
  );
});

/**
 * An organization whose `manager` role holds `role:manage` and
 * `posts:read` only, held by `manager-1`, beside an owner-defined
 * `publisher` role that also carries `posts:write`.
 */
const withManager = <A, E>(
  program: (
    service: OrganizationServices,
    organization: Organization,
  ) => Effect.Effect<A, E, OrganizationStores | IdentifierStore>,
) =>
  withAdmin({}, (service, organization) =>
    Effect.gen(function* () {
      yield* service.upsertOrgRole("owner-1", organization.id, {
        role: "manager",
        permissions: ["role:manage", "posts:read"],
      });
      yield* service.upsertOrgRole("owner-1", organization.id, {
        role: "publisher",
        permissions: ["posts:read", "posts:write"],
      });
      yield* service.addMember("owner-1", organization.id, "manager-1", "manager");
      return yield* program(service, organization);
    }),
  );

describe("OrganizationService - custom-role management follows the grant rule", () => {
  beforeEach(resetStores);

  it.effect(
    "lets the default owner (`*:*`) grant custom roles with app permissions and wildcards",
    () =>
      Effect.gen(function* () {
        const result = yield* withAdmin({}, (service, organization) =>
          Effect.gen(function* () {
            yield* service.upsertOrgRole("owner-1", organization.id, {
              role: "editor",
              permissions: ["posts:write", "team:*"],
            });
            const added = yield* service.addMember(
              "owner-1",
              organization.id,
              "editor-1",
              "editor",
            );
            const invited = yield* service.inviteMember("owner-1", organization.id, {
              email: "editor-2@example.com",
              role: "editor",
            });
            const writes = yield* service.checkPermission(
              "editor-1",
              organization.id,
              "posts:write",
            );

            return { added, invited, writes };
          }),
        );

        expect(defaultOrganizationRoles["owner"]).toEqual(["*:*"]);
        expect(result.added.role).toBe("editor");
        expect(result.invited.role).toBe("editor");
        expect(result.writes).toBe(true);
      }),
  );

  it.effect("refuses a `role:manage` holder defining a role beyond its own permissions", () =>
    Effect.gen(function* () {
      const result = yield* withManager((service, organization) =>
        Effect.gen(function* () {
          const beyond = yield* refusal(
            service.upsertOrgRole("manager-1", organization.id, {
              role: "writer",
              permissions: ["posts:write"],
            }),
          );
          const wildcard = yield* refusal(
            service.upsertOrgRole("manager-1", organization.id, {
              role: "writer",
              permissions: ["posts:*"],
            }),
          );
          // Within its own permissions it still defines roles.
          const within = yield* service.upsertOrgRole("manager-1", organization.id, {
            role: "reader",
            permissions: ["posts:read"],
          });
          const roles = yield* service.listOrgRoles("owner-1", organization.id);

          return { beyond, wildcard, within, roles };
        }),
      );

      expect(result.beyond).toBe(
        "The 'writer' role carries 'posts:write', which your role does not grant",
      );
      expect(result.wildcard).toBe(
        "The 'writer' role carries 'posts:*', which your role does not grant",
      );
      expect(result.within.permissions).toEqual(["posts:read"]);
      expect(result.roles.map((role) => role.role).toSorted()).toEqual([
        "manager",
        "publisher",
        "reader",
      ]);
    }),
  );

  it.effect(
    "refuses redefining or deleting a role whose current permissions exceed the actor's",
    () =>
      Effect.gen(function* () {
        const result = yield* withManager((service, organization) =>
          Effect.gen(function* () {
            // Narrowing `publisher` to what the manager holds still takes away
            // `posts:write`, which the manager could not have granted.
            const narrow = yield* refusal(
              service.upsertOrgRole("manager-1", organization.id, {
                role: "publisher",
                permissions: ["posts:read"],
              }),
            );
            const remove = yield* refusal(
              service.deleteOrgRole("manager-1", organization.id, "publisher"),
            );
            // A static role counts as the name's current definition too.
            const shadowAdmin = yield* refusal(
              service.upsertOrgRole("manager-1", organization.id, {
                role: "admin",
                permissions: [],
              }),
            );
            const roles = yield* service.listOrgRoles("owner-1", organization.id);

            return { narrow, remove, shadowAdmin, roles };
          }),
        );

        expect(result.narrow).toBe(
          "The 'publisher' role currently carries 'posts:write', which your role does not grant",
        );
        expect(result.remove).toBe(result.narrow);
        expect(result.shadowAdmin).toBe(
          "The 'admin' role currently carries 'organization:update', which your role does not grant",
        );
        expect(result.roles.find((role) => role.role === "publisher")?.permissions).toEqual([
          "posts:read",
          "posts:write",
        ]);
        expect(result.roles.some((role) => role.role === "admin")).toBe(false);
      }),
  );

  it.effect("refuses editing or deleting your own role", () =>
    Effect.gen(function* () {
      const result = yield* withManager((service, organization) =>
        Effect.gen(function* () {
          const edit = yield* refusal(
            service.upsertOrgRole("manager-1", organization.id, {
              role: "manager",
              permissions: ["role:manage"],
            }),
          );
          const remove = yield* refusal(
            service.deleteOrgRole("manager-1", organization.id, "manager"),
          );
          // The owner may still redefine and delete it.
          const byOwner = yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "manager",
            permissions: ["role:manage"],
          });
          yield* service.deleteOrgRole("owner-1", organization.id, "publisher");
          const roles = yield* service.listOrgRoles("owner-1", organization.id);

          return { edit, remove, byOwner, roles };
        }),
      );

      expect(result.edit).toBe("You cannot redefine your own role");
      expect(result.remove).toBe("You cannot delete your own role");
      expect(result.byOwner.permissions).toEqual(["role:manage"]);
      expect(result.roles.map((role) => role.role)).toEqual(["manager"]);
    }),
  );
});
describe("OrganizationService - member status", () => {
  beforeEach(resetStores);

  it.effect("deactivates a member, denying every permission, then restores the role", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
          const team = yield* service.createTeam("owner-1", organization.id, {
            name: "Platform",
          });
          yield* service.addTeamMember("owner-1", team.id, "admin-1");

          const beforeDeactivation = yield* service.checkPermission(
            "admin-1",
            organization.id,
            "team:create",
          );

          const deactivated = yield* service.deactivateMember(
            "owner-1",
            organization.id,
            "admin-1",
          );
          const afterDeactivation = yield* service.checkPermission(
            "admin-1",
            organization.id,
            "team:create",
          );
          // A non-member for authorization, in both the permission and the
          // membership-only paths.
          const managementDenied = yield* Effect.result(
            service.createTeam("admin-1", organization.id, { name: "Nope" }),
          );
          const listingDenied = yield* Effect.result(service.listTeams("admin-1", organization.id));
          // ... but the row, and the team membership, are still there.
          const stillInTheOrganization = yield* service.getFullOrganization(
            "owner-1",
            organization.id,
          );
          const stillInTheTeam = yield* service.listTeamMembers("owner-1", team.id);

          const reactivated = yield* service.reactivateMember(
            "owner-1",
            organization.id,
            "admin-1",
          );
          const afterReactivation = yield* service.checkPermission(
            "admin-1",
            organization.id,
            "team:create",
          );

          return {
            beforeDeactivation,
            deactivated,
            afterDeactivation,
            managementDenied,
            listingDenied,
            stillInTheOrganization,
            stillInTheTeam,
            reactivated,
            afterReactivation,
          };
        }),
      );

      expect(result.beforeDeactivation).toBe(true);
      expect(result.deactivated.status).toBe("inactive");
      // Demoted to the organization's default role, with the real one parked.
      expect(result.deactivated.role).toBe("member");
      expect(result.deactivated.previousRole).toBe("admin");
      expect(result.afterDeactivation).toBe(false);
      expect(result.managementDenied._tag).toBe("Failure");
      expect(result.listingDenied._tag).toBe("Failure");
      expect(result.stillInTheOrganization.members).toHaveLength(2);
      expect(result.stillInTheTeam.map((member) => member.userId)).toEqual(["admin-1"]);
      expect(result.reactivated.status).toBe("active");
      expect(result.reactivated.role).toBe("admin");
      expect(result.reactivated.previousRole).toBeUndefined();
      expect(result.afterReactivation).toBe(true);
    }),
  );

  it.effect("refuses to deactivate the last active owner, or an owner as a non-owner", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");
          yield* service.addMember("owner-1", organization.id, "owner-2", "owner");

          const byAdmin = yield* Effect.result(
            service.deactivateMember("admin-1", organization.id, "owner-2"),
          );
          // Two owners: the first may go.
          const first = yield* service.deactivateMember("owner-1", organization.id, "owner-2");
          // One active owner left: they may not.
          const last = yield* Effect.result(
            service.deactivateMember("owner-1", organization.id, "owner-1"),
          );
          // And the inactive owner does not prop the count back up.
          const demoteLast = yield* Effect.result(
            service.updateMemberRole("owner-1", organization.id, "owner-1", "member"),
          );

          return { byAdmin, first, last, demoteLast };
        }),
      );

      expect(result.byAdmin._tag).toBe("Failure");
      expect(result.first.status).toBe("inactive");
      expect(result.last._tag).toBe("Failure");
      assert(Result.isFailure(result.last));
      expect(result.last.failure._tag).toBe("OrganizationError");
      expect(result.demoteLast._tag).toBe("Failure");
    }),
  );

  it.effect(
    "refuses double deactivation, reactivating an active member, and inactive role edits",
    () =>
      Effect.gen(function* () {
        const result = yield* runService({}, (service) =>
          Effect.gen(function* () {
            const organization = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            yield* service.addMember("owner-1", organization.id, "member-1", "member");

            const reactivateActive = yield* Effect.result(
              service.reactivateMember("owner-1", organization.id, "member-1"),
            );
            yield* service.deactivateMember("owner-1", organization.id, "member-1");
            const deactivateAgain = yield* Effect.result(
              service.deactivateMember("owner-1", organization.id, "member-1"),
            );
            const editRole = yield* Effect.result(
              service.updateMemberRole("owner-1", organization.id, "member-1", "admin"),
            );
            const unknown = yield* Effect.result(
              service.deactivateMember("owner-1", organization.id, "ghost"),
            );

            return { reactivateActive, deactivateAgain, editRole, unknown };
          }),
        );

        expect(result.reactivateActive._tag).toBe("Failure");
        expect(result.deactivateAgain._tag).toBe("Failure");
        expect(result.editRole._tag).toBe("Failure");
        expect(result.unknown._tag).toBe("Failure");
      }),
  );

  it.effect("hands the deactivated membership to onMemberDeactivated", () =>
    Effect.gen(function* () {
      const seen: Array<{ readonly userId: string; readonly slug: string }> = [];
      const result = yield* runService(
        {
          onMemberDeactivated: (member, organization) =>
            Effect.sync(() => void seen.push({ userId: member.userId, slug: organization.slug })),
        },
        (service) =>
          Effect.gen(function* () {
            const organization = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            yield* service.addMember("owner-1", organization.id, "member-1", "member");
            return yield* service.deactivateMember("owner-1", organization.id, "member-1");
          }),
      );

      expect(result.status).toBe("inactive");
      expect(seen).toEqual([{ userId: "member-1", slug: "acme" }]);
    }),
  );
});

describe("OrganizationService - default role", () => {
  beforeEach(resetStores);

  it.effect("uses the organization's default role when addMember names none", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const beforeChange = yield* service.addMember("owner-1", organization.id, "user-1");

          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "contributor",
            permissions: ["team:create"],
          });
          const updated = yield* service.setDefaultRole("owner-1", organization.id, "contributor");
          const afterChange = yield* service.addMember("owner-1", organization.id, "user-2");
          const explicit = yield* service.addMember("owner-1", organization.id, "user-3", "admin");

          return { beforeChange, updated, afterChange, explicit };
        }),
      );

      expect(result.beforeChange.role).toBe("member");
      expect(result.updated.defaultRole).toBe("contributor");
      expect(result.afterChange.role).toBe("contributor");
      expect(result.explicit.role).toBe("admin");
    }),
  );

  it.effect("gates the default role on role:manage and validates it against the role set", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "admin-1", "admin");

          const byAdmin = yield* Effect.result(
            service.setDefaultRole("admin-1", organization.id, "admin"),
          );
          const undefinedRole = yield* Effect.result(
            service.setDefaultRole("owner-1", organization.id, "auditor"),
          );
          const staticRole = yield* service.setDefaultRole("owner-1", organization.id, "admin");

          return { byAdmin, undefinedRole, staticRole };
        }),
      );

      expect(result.byAdmin._tag).toBe("Failure");
      expect(result.undefinedRole._tag).toBe("Failure");
      assert(Result.isFailure(result.undefinedRole));
      expect(result.undefinedRole.failure._tag).toBe("OrganizationError");
      expect(result.staticRole.defaultRole).toBe("admin");
    }),
  );
});

describe("OrganizationService - the default role follows the grant rule", () => {
  beforeEach(resetStores);

  it.effect("refuses a role:manage holder a default role beyond its own permissions", () =>
    Effect.gen(function* () {
      const result = yield* withManager((service, organization) =>
        Effect.gen(function* () {
          const owner = yield* refusal(
            service.setDefaultRole("manager-1", organization.id, "owner"),
          );
          const publisher = yield* refusal(
            service.setDefaultRole("manager-1", organization.id, "publisher"),
          );
          const within = yield* service.setDefaultRole("manager-1", organization.id, "manager");

          return { owner, publisher, within };
        }),
      );

      expect(result.owner).toBe("The 'owner' role carries '*:*', which your role does not grant");
      expect(result.publisher).toBe(
        "The 'publisher' role carries 'posts:write', which your role does not grant",
      );
      expect(result.within.defaultRole).toBe("manager");
    }),
  );
});

describe("OrganizationService - a deactivated member keeps their rank", () => {
  beforeEach(resetStores);

  it.effect("refuses an admin removing a deactivated owner, and lets an owner do it", () =>
    Effect.gen(function* () {
      const result = yield* withAdmin({}, (service, organization) =>
        Effect.gen(function* () {
          yield* service.addMember("owner-1", organization.id, "owner-2", "owner");
          yield* service.deactivateMember("owner-1", organization.id, "owner-2");
          const byAdmin = yield* refusal(
            service.removeMember("admin-1", organization.id, "owner-2"),
          );
          // The deactivated owner is not an active one, so the last active
          // owner may still remove them.
          yield* service.removeMember("owner-1", organization.id, "owner-2");
          const full = yield* service.getFullOrganization("owner-1", organization.id);

          return { byAdmin, members: full.members.map((member) => member.userId) };
        }),
      );

      expect(result.byAdmin).toBe(
        "This member's 'owner' role carries '*:*', which your role does not grant",
      );
      expect(result.members).not.toContain("owner-2");
    }),
  );
});

describe("OrganizationService - invitations", () => {
  beforeEach(resetStores);

  it.effect("resends a pending invitation on the same row, with a fresh token and expiry", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "new@acme.test");
      const result = yield* runService(
        { invitationExpiresIn: 60_000, invitationResendCooldown: 0 },
        (service) =>
          Effect.gen(function* () {
            const organization = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            const invitation = yield* service.inviteMember("owner-1", organization.id, {
              email: "new@acme.test",
              role: "member",
            });

            // Age the row: a pending-but-expired invitation is exactly what a
            // resend is for.
            MutableHashMap.set(invitations, invitation.id, {
              ...invitation,
              expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1_000 }),
            });

            const firstToken = tokenFor(invitation.id);
            const resent = yield* service.resendInvitation("owner-1", invitation.id);
            const listed = yield* service.listInvitations("owner-1", organization.id);
            // Only the digest is stored, so the resend mints a new token: the
            // link delivered first stops working.
            const staleLink = yield* Effect.result(
              service.acceptInvitation("invitee-user", {
                invitationId: invitation.id,
                token: firstToken,
              }),
            );
            const { member: accepted } = yield* service.acceptInvitation(
              "invitee-user",
              answer(invitation),
            );

            return { invitation, resent, listed, firstToken, staleLink, accepted };
          }),
      );

      expect(result.resent.id).toBe(result.invitation.id);
      expect(result.resent.status).toBe("pending");
      expect(DateTime.isGreaterThan(result.resent.expiresAt, yield* DateTime.now)).toBe(true);
      expect(result.listed).toHaveLength(1);
      const delivered = sentInvitations.map((sent) => sent.invitation);
      expect(delivered.map((entry) => entry.id)).toEqual([
        result.invitation.id,
        result.invitation.id,
      ]);
      // The resend re-dates from "now", which in a single tick can equal the
      // original expiry - what matters is that the aged row was pushed forward.
      const [firstDelivery, secondDelivery] = delivered;
      assert(firstDelivery !== undefined && secondDelivery !== undefined);
      expect(
        DateTime.isGreaterThanOrEqualTo(secondDelivery.expiresAt, firstDelivery.expiresAt),
      ).toBe(true);
      expect(tokenFor(result.invitation.id)).not.toBe(result.firstToken);
      expect(result.resent.tokenHash).not.toBe(result.invitation.tokenHash);
      expect(result.staleLink._tag).toBe("Failure");
      expect(result.accepted.userId).toBe("invitee-user");
    }),
  );

  it.effect("refuses to resend an unknown, accepted or canceled invitation", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          seedEmail("invitee-1", "invitee@acme.test");

          const accepted = yield* service.inviteMember("owner-1", organization.id, {
            email: "invitee@acme.test",
            role: "member",
          });
          yield* service.acceptInvitation("invitee-1", answer(accepted));

          const canceled = yield* service.inviteMember("owner-1", organization.id, {
            email: "other@acme.test",
            role: "member",
          });
          yield* service.cancelInvitation("owner-1", canceled.id);

          const pending = yield* service.inviteMember("owner-1", organization.id, {
            email: "third@acme.test",
            role: "member",
          });

          const unknown = yield* Effect.result(service.resendInvitation("owner-1", "no-such-id"));
          const resendAccepted = yield* Effect.result(
            service.resendInvitation("owner-1", accepted.id),
          );
          const resendCanceled = yield* Effect.result(
            service.resendInvitation("owner-1", canceled.id),
          );
          const byPlainMember = yield* Effect.result(
            service.resendInvitation("member-1", pending.id),
          );

          return { unknown, resendAccepted, resendCanceled, byPlainMember };
        }),
      );

      expect(result.unknown._tag).toBe("Failure");
      assert(Result.isFailure(result.unknown));
      expect(result.unknown.failure._tag).toBe("OrganizationError");
      expect(result.resendAccepted._tag).toBe("Failure");
      expect(result.resendCanceled._tag).toBe("Failure");
      expect(result.byPlainMember._tag).toBe("Failure");
    }),
  );
});

/** The invitee's stored email identifier. */
const inviteeEmail = () =>
  Array.findFirst(
    Array.fromIterable(MutableHashMap.values(identifierRecords)),
    (identifier) => identifier.userId === "invitee-user",
  );

/**
 * An organization with an admin invitation to `invitee@example.com`, whose
 * holder has a password and two sessions; runs `program` with them (each
 * session's stored id and its raw token).
 */
const withInvitation = <A, E>(
  verified: boolean,
  program: (
    service: OrganizationServices,
    invitation: Invitation,
    sessions: readonly [IssuedSession, IssuedSession],
  ) => Effect.Effect<A, E, BaseServices | ProofServices>,
) => {
  seedEmail("invitee-user", "invitee@example.com", verified);
  MutableHashMap.set(userTable.passwordHashes, "invitee-user", "hash-set-at-sign-up");
  return Effect.runPromise(
    runService({}, (service) =>
      Effect.gen(function* () {
        const organization = yield* service.createOrganization("owner-1", {
          name: "Acme",
          slug: "acme",
        });
        const invitation = yield* service.inviteMember("owner-1", organization.id, {
          email: "invitee@example.com",
          role: "admin",
        });
        const sessions = yield* SessionService;
        const first = yield* sessions.createSession("invitee-user");
        const second = yield* sessions.createSession("invitee-user");
        return yield* program(service, invitation, [
          { id: first.session.id, token: first.token },
          { id: second.session.id, token: second.token },
        ]);
      }),
    ),
  );
};

/** A session the fixture issued: its stored id (the token's digest) and its raw token. */
interface IssuedSession {
  readonly id: string;
  readonly token: string;
}

/** Whether each session's raw token still validates. */
const alive = (issued: ReadonlyArray<IssuedSession>) =>
  Effect.gen(function* () {
    const sessions = yield* SessionService;
    return yield* Effect.forEach(
      issued,
      ({ token }) => Effect.isSuccess(sessions.validateSession(token)),
      { concurrency: 1 },
    );
  });

describe("OrganizationService - invitation tokens", () => {
  beforeEach(resetStores);

  it.effect("accepts and rejects nothing on the invitation id alone, or a wrong token", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        withInvitation(false, (service, invitation) =>
          Effect.gen(function* () {
            const forged = { invitationId: invitation.id, token: "forged" };
            const accept = yield* Effect.flip(service.acceptInvitation("invitee-user", forged));
            const empty = yield* Effect.flip(
              service.acceptInvitation("invitee-user", { invitationId: invitation.id, token: "" }),
            );
            const reject = yield* Effect.flip(service.rejectInvitation("invitee-user", forged));
            const full = yield* service.getFullOrganization("owner-1", invitation.organizationId);

            return { accept, empty, reject, full };
          }),
        ),
      );

      expect(result.accept.message).toBe("Invitation not found");
      expect(result.empty.message).toBe("Invitation not found");
      expect(result.reject.message).toBe("Invitation not found");
      expect(result.full.members.map((member) => member.userId)).toEqual(["owner-1"]);
      expect(Option.getOrUndefined(inviteeEmail())?.verified).toBe(false);
      expect(storedInvitation().status).toBe("pending");
    }),
  );

  it.effect("treats the token as the first proof of an unverified address", () =>
    Effect.gen(function* () {
      seedInviteeKey();
      const result = yield* Effect.promise(() =>
        withInvitation(false, (service, invitation, [current, other]) =>
          Effect.gen(function* () {
            const { member } = yield* service.acceptInvitation("invitee-user", {
              ...answer(invitation),
              currentSessionId: current.id,
            });

            return { member, sessions: yield* alive([current, other]) };
          }),
        ),
      );

      expect(result.member.role).toBe("admin");
      expect(Option.getOrUndefined(inviteeEmail())?.verified).toBe(true);
      // Whoever signed up with the address unproven no longer holds the
      // account: the password is gone, and only the accepting session survives.
      expect(MutableHashMap.has(userTable.passwordHashes, "invitee-user")).toBe(false);
      expect(result.sessions).toEqual([true, false]);
      // So are the credentials it held, such as an API key.
      expect(MutableHashMap.has(apiKeyRecords, "invitee-key")).toBe(false);
    }),
  );

  it.effect(
    "revokes every session of an unverified address accepted without a current session",
    () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          withInvitation(false, (service, invitation, issued) =>
            Effect.gen(function* () {
              yield* service.acceptInvitation("invitee-user", answer(invitation));
              return yield* alive(issued);
            }),
          ),
        );

        expect(result).toEqual([false, false]);
      }),
  );

  it.effect("leaves a verified address's password and sessions alone", () =>
    Effect.gen(function* () {
      seedInviteeKey();
      const result = yield* Effect.promise(() =>
        withInvitation(true, (service, invitation, issued) =>
          Effect.gen(function* () {
            yield* service.acceptInvitation("invitee-user", answer(invitation));
            return yield* alive(issued);
          }),
        ),
      );

      expect(result).toEqual([true, true]);
      expect(MutableHashMap.has(userTable.passwordHashes, "invitee-user")).toBe(true);
      expect(MutableHashMap.has(apiKeyRecords, "invitee-key")).toBe(true);
    }),
  );

  it.effect("refuses to invite when no sendInvitationEmail would carry the token", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const service = yield* makeServices({});
        const organization = yield* service.createOrganization("owner-1", {
          name: "Acme",
          slug: "acme",
        });
        return yield* Effect.flip(
          service.inviteMember("owner-1", organization.id, {
            email: "invitee@example.com",
            role: "member",
          }),
        );
      }).pipe(Effect.provide(Layer.merge(Layer.succeedContext(testContext), proofLayer())));

      expect(result.message).toBe("Invitations are not enabled: configure sendInvitationEmail");
      expect(MutableHashMap.size(invitations)).toBe(0);
    }),
  );
});

describe("OrganizationService - answering by id from a verified address", () => {
  beforeEach(resetStores);

  it.effect("accepts by id, without the token, for a verified matching address", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        withInvitation(true, (service, invitation, issued) =>
          Effect.gen(function* () {
            const { member } = yield* service.acceptInvitation("invitee-user", {
              invitationId: invitation.id,
            });

            return { member, sessions: yield* alive(issued) };
          }),
        ),
      );

      expect(result.member).toMatchObject({ userId: "invitee-user", role: "admin" });
      expect(storedInvitation().status).toBe("accepted");
      // The verified address was the proof: nothing is revoked or cleared.
      expect(result.sessions).toEqual([true, true]);
      expect(MutableHashMap.has(userTable.passwordHashes, "invitee-user")).toBe(true);
    }),
  );

  it.effect("rejects by id, without the token, for a verified matching address", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        withInvitation(true, (service, invitation) =>
          service.rejectInvitation("invitee-user", { invitationId: invitation.id }),
        ),
      );

      expect(result.status).toBe("rejected");
    }),
  );

  it.effect("refuses an unverified address without the token, and still takes the token", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        withInvitation(false, (service, invitation, [current]) =>
          Effect.gen(function* () {
            const accept = yield* refusal(
              service.acceptInvitation("invitee-user", { invitationId: invitation.id }),
            );
            const reject = yield* refusal(
              service.rejectInvitation("invitee-user", { invitationId: invitation.id }),
            );
            const pending = storedInvitation().status;
            const { member } = yield* service.acceptInvitation("invitee-user", {
              ...answer(invitation),
              currentSessionId: current.id,
            });

            return { accept, reject, pending, member };
          }),
        ),
      );

      const unverified =
        "Answering an invitation without its emailed token takes a verified email address";
      expect(result.accept).toBe(unverified);
      expect(result.reject).toBe(unverified);
      expect(result.pending).toBe("pending");
      expect(result.member.role).toBe("admin");
      expect(Option.getOrUndefined(inviteeEmail())?.verified).toBe(true);
    }),
  );

  it.effect("refuses a user whose verified email does not match, as if the id did not exist", () =>
    Effect.gen(function* () {
      seedEmail("other-user", "other@example.com", true);
      const result = yield* Effect.promise(() =>
        withInvitation(true, (service, invitation) =>
          Effect.gen(function* () {
            const accept = yield* refusal(
              service.acceptInvitation("other-user", { invitationId: invitation.id }),
            );
            const reject = yield* refusal(
              service.rejectInvitation("other-user", { invitationId: invitation.id }),
            );
            const unknown = yield* refusal(
              service.acceptInvitation("invitee-user", { invitationId: "no-such-invitation" }),
            );

            return { accept, reject, unknown };
          }),
        ),
      );

      expect(result).toEqual({
        accept: "Invitation not found",
        reject: "Invitation not found",
        unknown: "Invitation not found",
      });
      expect(storedInvitation().status).toBe("pending");
    }),
  );
});
describe("OrganizationService - domains", () => {
  beforeEach(resetStores);

  it.effect("claims, lists and releases a domain, minting a DNS token server-side", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addMember("owner-1", organization.id, "member-1", "member");

          const claim = yield* service.addDomain("owner-1", organization.id, {
            domain: "  ACME.test ",
          });
          const listedByMember = yield* service.listDomains("member-1", organization.id);
          const claimedByMember = yield* Effect.result(
            service.addDomain("member-1", organization.id, { domain: "other.test" }),
          );
          const invalid = yield* Effect.result(
            service.addDomain("owner-1", organization.id, { domain: "not-a-domain" }),
          );

          yield* service.removeDomain("owner-1", organization.id, claim.id);
          const afterRemoval = yield* service.listDomains("owner-1", organization.id);
          const removeUnknown = yield* Effect.result(
            service.removeDomain("owner-1", organization.id, claim.id),
          );

          return { claim, listedByMember, claimedByMember, invalid, afterRemoval, removeUnknown };
        }),
      );

      expect(result.claim.domain).toBe("acme.test");
      expect(result.claim.verificationState).toBe("pending");
      expect(result.claim.verificationStrategy).toBe("dns");
      expect(result.claim.verificationToken).toBeTypeOf("string");
      expect(result.claim.verifiedAt).toBeUndefined();
      expect(result.listedByMember.map((domain) => domain.domain)).toEqual(["acme.test"]);
      expect(result.claimedByMember._tag).toBe("Failure");
      expect(result.invalid._tag).toBe("Failure");
      expect(result.afterRemoval).toEqual([]);
      expect(result.removeUnknown._tag).toBe("Failure");
    }),
  );

  it.effect(
    "refuses a second claim by the same organization only, revealing no other tenant's claim",
    () =>
      Effect.gen(function* () {
        const result = yield* runService({}, (service) =>
          Effect.gen(function* () {
            const acme = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            const globex = yield* service.createOrganization("owner-2", {
              name: "Globex",
              slug: "globex",
            });

            const first = yield* service.addDomain("owner-1", acme.id, { domain: "shared.test" });
            const sameOrganization = yield* Effect.result(
              service.addDomain("owner-1", acme.id, { domain: "shared.test" }),
            );
            // Another tenant's pending claim neither blocks this one nor shows.
            const otherOrganization = yield* service.addDomain("owner-2", globex.id, {
              domain: "SHARED.test",
            });
            const acmeDomains = yield* service.listDomains("owner-1", acme.id);
            const globexDomains = yield* service.listDomains("owner-2", globex.id);

            return { first, sameOrganization, otherOrganization, acmeDomains, globexDomains };
          }),
        );

        expect(result.first.verificationState).toBe("pending");
        assert(Result.isFailure(result.sameOrganization));
        expect(result.sameOrganization.failure.message).toBe(
          "This organization has already claimed that domain",
        );
        expect(result.otherOrganization.domain).toBe("shared.test");
        expect(result.otherOrganization.verificationState).toBe("pending");
        // Each claim carries its own token: one tenant's record proves nothing for another.
        expect(result.otherOrganization.verificationToken).not.toBe(result.first.verificationToken);
        expect(result.acmeDomains.map((domain) => domain.id)).toEqual([result.first.id]);
        expect(result.globexDomains.map((domain) => domain.id)).toEqual([
          result.otherOrganization.id,
        ]);
      }),
  );

  it.effect(
    "lets only the organization that proves DNS control verify a domain several claim",
    () =>
      Effect.gen(function* () {
        const claims = yield* runService({}, (service) =>
          Effect.gen(function* () {
            const squatter = yield* service.createOrganization("owner-1", {
              name: "Squatter",
              slug: "squatter",
            });
            const owner = yield* service.createOrganization("owner-2", {
              name: "Owner",
              slug: "owner",
            });
            const squat = yield* service.addDomain("owner-1", squatter.id, {
              domain: "acme.test",
            });
            const real = yield* service.addDomain("owner-2", owner.id, { domain: "acme.test" });

            return { squatter, owner, squat, real };
          }),
        );
        const realToken = claims.real.verificationToken;
        const squatToken = claims.squat.verificationToken;
        assert(realToken !== undefined && squatToken !== undefined);

        // The squatter cannot verify with the real owner's record...
        const squatCheck = yield* runServiceWithVerifier(
          {},
          stubDomainVerifier([{ domain: "acme.test", token: realToken }]),
          (service) => service.verifyDomain("owner-1", claims.squatter.id, claims.squat.id),
        );
        expect(squatCheck.verificationState).toBe("failed");

        // ...and its pending claim does not stop the real owner from verifying.
        const realCheck = yield* runServiceWithVerifier(
          {},
          stubDomainVerifier([{ domain: "acme.test", token: realToken }]),
          (service) => service.verifyDomain("owner-2", claims.owner.id, claims.real.id),
        );
        expect(realCheck.verificationState).toBe("verified");

        // A later DNS proof elsewhere cannot take a second verified claim on the domain.
        const second = yield* runServiceWithVerifier(
          {},
          stubDomainVerifier([{ domain: "acme.test", token: squatToken }]),
          (service) =>
            Effect.result(service.verifyDomain("owner-1", claims.squatter.id, claims.squat.id)),
        );
        assert(Result.isFailure(second));
        expect(second.failure.message).toBe(
          "That domain is already verified for another organization",
        );
        const jit = yield* runService({}, (service) =>
          service.updateOrganization("owner-2", claims.owner.id, { jitProvisioning: true }).pipe(
            Effect.andThen(
              service.updateOrganization("owner-1", claims.squatter.id, {
                jitProvisioning: true,
              }),
            ),
            Effect.andThen(service.provisionJitMembership("user-1", "new@acme.test")),
          ),
        );
        expect(Option.getOrUndefined(jit)?.organizationId).toBe(claims.owner.id);
      }),
  );

  it.effect("removes the organization's SSO and SCIM connections when it is deleted", () =>
    Effect.gen(function* () {
      const ssoRows = MutableHashMap.empty<string, SsoProvider>();
      const ssoStore: typeof SsoProviderStore.Service = {
        create: (provider) =>
          Effect.sync(() => (MutableHashMap.set(ssoRows, provider.id, provider), provider)),
        getById: (id) => Effect.sync(() => MutableHashMap.get(ssoRows, id)),
        getByDomain: () => Effect.succeedNone,
        list: Effect.sync(() => Array.fromIterable(MutableHashMap.values(ssoRows))),
        update: () => Effect.succeedNone,
        delete: (id) => Effect.sync(() => void MutableHashMap.remove(ssoRows, id)),
      };
      const scimRows = MutableHashMap.empty<string, ScimConnection>();

      yield* runServiceIn(
        Context.merge(
          testContext,
          Context.make(SsoProviderStore, ssoStore).pipe(
            Context.add(ScimConnectionStore, memoryScimConnectionStore(scimRows)),
          ),
        ),
        {},
        (service) =>
          Effect.gen(function* () {
            const acme = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            const kept = yield* service.createOrganization("owner-1", {
              name: "Keep",
              slug: "keep",
            });
            yield* ssoStore.create(ssoConnection("acme-sso", acme.id));
            yield* ssoStore.create(ssoConnection("keep-sso", kept.id));
            MutableHashMap.set(scimRows, "acme-scim", {
              id: "acme-scim",
              organizationId: acme.id,
              tokenHash: "a",
              createdAt: DateTime.makeUnsafe(0),
            });
            MutableHashMap.set(scimRows, "keep-scim", {
              id: "keep-scim",
              organizationId: kept.id,
              tokenHash: "k",
              createdAt: DateTime.makeUnsafe(0),
            });

            yield* service.deleteOrganization("owner-1", acme.id);
          }),
      );

      // No IdP keeps a binding to the deleted id; the other tenant's stay.
      expect(Array.fromIterable(MutableHashMap.keys(ssoRows))).toEqual(["keep-sso"]);
      expect(Array.fromIterable(MutableHashMap.keys(scimRows))).toEqual(["keep-scim"]);
    }),
  );

  it.effect("releases the organization's domain claims when it is deleted", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const kept = yield* service.createOrganization("owner-1", {
            name: "Keep",
            slug: "keep",
          });
          yield* service.addDomain("owner-1", acme.id, { domain: "acme.test" });
          yield* service.addDomain("owner-1", kept.id, { domain: "keep.test" });

          yield* service.deleteOrganization("owner-1", acme.id);

          // The domain is free again for whoever claims it next.
          const reclaimed = yield* service.addDomain("owner-1", kept.id, { domain: "acme.test" });
          const keptDomains = yield* service.listDomains("owner-1", kept.id);

          return { reclaimed, keptDomains };
        }),
      );

      expect(result.reclaimed.organizationId).toBeTypeOf("string");
      expect(
        Array.sort(
          result.keptDomains.map((domain) => domain.domain),
          Order.String,
        ),
      ).toEqual(["acme.test", "keep.test"]);
    }),
  );

  it.effect("verifies a DNS claim through the DomainVerifier, and records a failed check", () =>
    Effect.gen(function* () {
      const seen: Array<{ readonly domain: string; readonly token: string }> = [];
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const claim = yield* service.addDomain("owner-1", organization.id, {
            domain: "acme.test",
          });
          // No verifier in context: the DNS strategy is simply unavailable.
          const withoutVerifier = yield* Effect.result(
            service.verifyDomain("owner-1", organization.id, claim.id),
          );

          return { organization, claim, withoutVerifier };
        }),
      );

      expect(result.withoutVerifier._tag).toBe("Failure");
      assert(Result.isFailure(result.withoutVerifier));
      expect(result.withoutVerifier.failure._tag).toBe("OrganizationError");

      // Same claim, now with a verifier that does not find the record yet.
      const failed = yield* runServiceWithVerifier({}, stubDomainVerifier([], seen), (service) =>
        service.verifyDomain("owner-1", result.organization.id, result.claim.id),
      );
      expect(failed.verificationState).toBe("failed");
      expect(failed.verifiedAt).toBeUndefined();
      const token = result.claim.verificationToken;
      assert(token !== undefined, "a DNS claim carries a verification token");
      expect(seen).toEqual([{ domain: "acme.test", token }]);

      // ... and once it does, the retry succeeds.
      const verified = yield* runServiceWithVerifier(
        {},
        stubDomainVerifier([{ domain: "acme.test", token }]),

        (service) =>
          Effect.gen(function* () {
            const first = yield* service.verifyDomain(
              "owner-1",
              result.organization.id,
              result.claim.id,
            );
            // Re-verifying a verified claim is idempotent.
            const again = yield* service.verifyDomain(
              "owner-1",
              result.organization.id,
              result.claim.id,
            );

            return { first, again };
          }),
      );
      expect(verified.first.verificationState).toBe("verified");
      expect(verified.first.verifiedAt).toSatisfy(DateTime.isDateTime);
      expect(verified.again.verifiedAt).toBe(verified.first.verifiedAt);
    }),
  );

  it.effect("a DNS check that ends after the operator attested the claim leaves it verified", () =>
    Effect.gen(function* () {
      const { organization, claim } = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const created = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });

          return {
            organization: created,
            claim: yield* service.addDomain("owner-1", created.id, { domain: "acme.test" }),
          };
        }),
      );
      const attested = runService({}, (service) =>
        service.attestDomain(organization.id, "acme.test", { attestedBy: "admin-1" }),
      );
      const slowVerifier: typeof DomainVerifier.Service = {
        verify: () => attested.pipe(Effect.orDie, Effect.as(false)),
      };
      const answered = yield* runServiceWithVerifier({}, slowVerifier, (service) =>
        service.verifyDomain("owner-1", organization.id, claim.id),
      );
      expect(answered).toMatchObject({ verificationState: "verified", attestedBy: "admin-1" });
      expect(Option.getOrUndefined(MutableHashMap.get(domainRecords, claim.id))).toEqual(answered);
    }),
  );

  it.effect("never lets an organization owner self-attest a domain", () =>
    Effect.gen(function* () {
      // What an untyped caller (or a caller built against the old input) sends.
      const manualRequest = { domain: "victim.test", verificationStrategy: "manual" };
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Attacker",
            slug: "attacker",
          });
          yield* service.updateOrganization("owner-1", organization.id, {
            jitProvisioning: true,
          });

          // The requested strategy is ignored: the claim is a DNS claim.
          const claim = yield* service.addDomain("owner-1", organization.id, manualRequest);
          // `domain:manage` is not the proof: with no DNS check there is no verification.
          const verify = yield* Effect.result(
            service.verifyDomain("owner-1", organization.id, claim.id),
          );
          const stored = yield* service.getDomainById(claim.id);
          const jit = yield* service.provisionJitMembership("victim-1", "ceo@victim.test");

          return { claim, verify, stored, jit };
        }),
      );

      expect(result.claim.verificationStrategy).toBe("dns");
      expect(result.claim.verificationToken).toBeTypeOf("string");
      assert(Result.isFailure(result.verify));
      expect(result.verify.failure.message).toBe(
        "DNS domain verification is not available: provide a DomainVerifier layer",
      );
      expect(Option.getOrUndefined(result.stored)?.verificationState).toBe("pending");
      expect(Option.isNone(result.jit)).toBe(true);
    }),
  );

  it.effect("refuses to verify a manual claim on the organization's own say-so", () =>
    Effect.gen(function* () {
      const result = yield* runServiceWithVerifier({}, stubDomainVerifier([]), (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          // A pending manual claim stored by an earlier release.
          const legacy: OrganizationDomain = {
            id: "dom-legacy",
            organizationId: organization.id,
            domain: "acme.test",
            verificationState: "pending",
            verificationStrategy: "manual",
            createdAt: DateTime.makeUnsafe(1),
          };
          MutableHashMap.set(domainRecords, legacy.id, legacy);

          const verify = yield* Effect.result(
            service.verifyDomain("owner-1", organization.id, legacy.id),
          );
          const stored = yield* service.getDomainById(legacy.id);

          return { verify, stored };
        }),
      );

      assert(Result.isFailure(result.verify));
      expect(result.verify.failure._tag).toBe("OrganizationError");
      expect(Option.getOrUndefined(result.stored)?.verificationState).toBe("pending");
    }),
  );

  it.effect("lets the operator attest a domain server-side, creating or attesting the claim", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const pending = yield* service.addDomain("owner-1", acme.id, { domain: "acme.test" });

          // An existing pending DNS claim is attested in place.
          const attested = yield* service.attestDomain(acme.id, " ACME.test ");
          const again = yield* service.attestDomain(acme.id, "acme.test");
          // With no claim yet, the attestation creates one.
          const created = yield* service.attestDomain(acme.id, "acme-corp.test");
          const listed = yield* service.listDomains("owner-1", acme.id);

          return { pending, attested, again, created, listed };
        }),
      );

      expect(result.attested).toMatchObject({
        id: result.pending.id,
        domain: "acme.test",
        verificationState: "verified",
        verificationStrategy: "manual",
        createdAt: result.pending.createdAt,
      });
      expect(result.attested.verificationToken).toBeUndefined();
      expect(result.attested.verifiedAt).toSatisfy(DateTime.isDateTime);
      // Idempotent: a verified claim is answered unchanged.
      expect(result.again).toStrictEqual(result.attested);
      expect(result.created).toMatchObject({
        domain: "acme-corp.test",
        verificationState: "verified",
        verificationStrategy: "manual",
      });
      expect(result.listed).toHaveLength(2);
    }),
  );

  it.effect(
    "refuses an attestation for an unknown organization, a bad domain or another tenant's verified domain",
    () =>
      Effect.gen(function* () {
        const result = yield* runService({}, (service) =>
          Effect.gen(function* () {
            const acme = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            const globex = yield* service.createOrganization("owner-2", {
              name: "Globex",
              slug: "globex",
            });
            yield* service.attestDomain(acme.id, "acme.test");

            const unknown = yield* Effect.result(service.attestDomain("org-nope", "x.test"));
            const invalid = yield* Effect.result(service.attestDomain(acme.id, "not-a-domain"));
            const taken = yield* Effect.result(service.attestDomain(globex.id, "acme.test"));

            return { unknown, invalid, taken };
          }),
        );

        expect(result.unknown._tag).toBe("Failure");
        expect(result.invalid._tag).toBe("Failure");
        assert(Result.isFailure(result.taken));
        expect(result.taken.failure.message).toBe(
          "That domain is already verified for another organization",
        );
      }),
  );

  it.effect("records who attested a claim, and keeps the first attester on a repeat", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const pending = yield* service.addDomain("owner-1", acme.id, { domain: "acme.test" });
          const attested = yield* service.attestDomain(acme.id, "acme.test", {
            attestedBy: "ops-1",
          });
          const again = yield* service.attestDomain(acme.id, "acme.test", {
            attestedBy: "ops-2",
          });
          const anonymous = yield* service.attestDomain(acme.id, "acme-corp.test");
          const stored = yield* service.getDomainById(pending.id);

          return { pending, attested, again, anonymous, stored };
        }),
      );

      // A tenant's DNS claim never names an attester.
      expect(result.pending.attestedBy).toBeUndefined();
      expect(result.attested).toMatchObject({ id: result.pending.id, attestedBy: "ops-1" });
      expect(result.attested.verifiedAt).toSatisfy(DateTime.isDateTime);
      expect(Option.getOrUndefined(result.stored)?.attestedBy).toBe("ops-1");
      // A claim already verified is answered unchanged: the record of who
      // attested it is not overwritten.
      expect(result.again).toStrictEqual(result.attested);
      expect("attestedBy" in result.anonymous).toBe(false);
    }),
  );

  it.effect("lets the operator release an organization's claim in any state", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const globex = yield* service.createOrganization("owner-2", {
            name: "Globex",
            slug: "globex",
          });
          const pending = yield* service.addDomain("owner-1", acme.id, {
            domain: "pending.test",
          });
          const verified = yield* service.attestDomain(acme.id, "acme.test", {
            attestedBy: "ops-1",
          });
          // Globex holds its own pending claim on the domain Acme holds verified.
          const globexClaim = yield* service.addDomain("owner-2", globex.id, {
            domain: "acme.test",
          });

          const releasedPending = yield* service.releaseDomain(acme.id, " PENDING.test ");
          // The dispute: Acme's verified claim blocks Globex's attestation until
          // the operator releases it.
          const blocked = yield* Effect.result(service.attestDomain(globex.id, "acme.test"));
          const releasedVerified = yield* service.releaseDomain(acme.id, "acme.test");
          const handedOver = yield* service.attestDomain(globex.id, "acme.test", {
            attestedBy: "ops-1",
          });

          const acmeDomains = yield* service.listDomains("owner-1", acme.id);

          return {
            pending,
            verified,
            globexClaim,
            releasedPending,
            blocked,
            releasedVerified,
            handedOver,
            acmeDomains,
          };
        }),
      );

      expect(result.releasedPending).toStrictEqual(result.pending);
      assert(Result.isFailure(result.blocked));
      expect(result.blocked.failure.message).toBe(
        "That domain is already verified for another organization",
      );
      expect(result.releasedVerified).toStrictEqual(result.verified);
      expect(result.acmeDomains).toEqual([]);
      // Globex's own pending claim is the one attested, in place.
      expect(result.handedOver).toMatchObject({
        id: result.globexClaim.id,
        verificationState: "verified",
        attestedBy: "ops-1",
      });
    }),
  );

  it.effect(
    "refuses a release for an unknown organization, a bad domain or a domain it holds no claim on",
    () =>
      Effect.gen(function* () {
        const result = yield* runService({}, (service) =>
          Effect.gen(function* () {
            const acme = yield* service.createOrganization("owner-1", {
              name: "Acme",
              slug: "acme",
            });
            const globex = yield* service.createOrganization("owner-2", {
              name: "Globex",
              slug: "globex",
            });
            yield* service.attestDomain(acme.id, "acme.test");

            const unknown = yield* Effect.result(service.releaseDomain("org-nope", "acme.test"));
            const invalid = yield* Effect.result(service.releaseDomain(acme.id, "not-a-domain"));
            // Another organization's claim is never released through this one.
            const unclaimed = yield* Effect.result(service.releaseDomain(globex.id, "acme.test"));
            const acmeDomains = yield* service.listDomains("owner-1", acme.id);

            return { unknown, invalid, unclaimed, acmeDomains };
          }),
        );

        assert(Result.isFailure(result.unknown));
        expect(result.unknown.failure._tag).toBe("OrganizationError");
        assert(Result.isFailure(result.invalid));
        expect(result.invalid.failure._tag).toBe("OrganizationError");
        assert(Result.isFailure(result.unclaimed));
        expect(result.unclaimed.failure.message).toBe(
          "That organization holds no claim on that domain",
        );
        expect(result.acmeDomains).toHaveLength(1);
      }),
  );

  it.effect("lets the operator look up every organization's claim on a domain", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const globex = yield* service.createOrganization("owner-2", {
            name: "Globex",
            slug: "globex",
          });
          const verified = yield* service.attestDomain(acme.id, "acme.test", {
            attestedBy: "ops-1",
          });
          const pending = yield* service.addDomain("owner-2", globex.id, { domain: "acme.test" });
          yield* service.addDomain("owner-1", acme.id, { domain: "other.test" });

          const claims = yield* service.listDomainClaims(" ACME.test ");
          const none = yield* service.listDomainClaims("unclaimed.test");
          const invalid = yield* Effect.result(service.listDomainClaims("not-a-domain"));

          return { verified, pending, claims, none, invalid };
        }),
      );

      // Every organization's claim, in any state, oldest first.
      expect(result.claims).toStrictEqual([result.verified, result.pending]);
      expect(result.none).toEqual([]);
      assert(Result.isFailure(result.invalid));
      expect(result.invalid.failure.message).toBe("'not-a-domain' is not a valid domain");
    }),
  );

  it.effect("refuses domain operations when no OrganizationDomainStore is wired", () =>
    Effect.gen(function* () {
      const result = yield* runServiceIn(baseContext, {}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const list = yield* Effect.result(service.listDomains("owner-1", organization.id));
          const add = yield* Effect.result(
            service.addDomain("owner-1", organization.id, { domain: "acme.test" }),
          );
          const attest = yield* Effect.result(service.attestDomain(organization.id, "acme.test"));
          const release = yield* Effect.result(service.releaseDomain(organization.id, "acme.test"));
          const lookup = yield* Effect.result(service.listDomainClaims("acme.test"));
          // JIT is a no-op rather than a failure: it runs on a sign-in path.
          const jit = yield* service.provisionJitMembership("user-1", "user@acme.test");

          return { list, add, attest, release, lookup, jit };
        }),
      );

      expect(result.list._tag).toBe("Failure");
      expect(result.add._tag).toBe("Failure");
      expect(result.attest._tag).toBe("Failure");
      expect(result.release._tag).toBe("Failure");
      expect(result.lookup._tag).toBe("Failure");
      expect(Option.isNone(result.jit)).toBe(true);
    }),
  );
});

/** An organization with an operator-attested domain, JIT off until a test turns it on. */
const withVerifiedDomain = (service: OrganizationServices) =>
  Effect.gen(function* () {
    const organization = yield* service.createOrganization("owner-1", {
      name: "Acme",
      slug: "acme",
    });
    yield* service.attestDomain(organization.id, "acme.test");

    return organization;
  });

describe("OrganizationService - JIT provisioning", () => {
  beforeEach(resetStores);

  it.effect("reads no domain from an address with a second @", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* withVerifiedDomain(service);
          yield* service.updateOrganization("owner-1", organization.id, {
            jitProvisioning: true,
          });
          return yield* service.provisionJitMembership("user-1", "x@acme.test@evil.example");
        }),
      );

      expect(Option.isNone(result)).toBe(true);
    }),
  );

  it.effect("adds a member with the organization's default role, once JIT is enabled", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* withVerifiedDomain(service);

          // Opt-out is the default: nothing happens until the org says so.
          const optedOut = yield* service.provisionJitMembership("user-1", "new@acme.test");

          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "contributor",
            permissions: ["team:create"],
          });
          yield* service.setDefaultRole("owner-1", organization.id, "contributor");
          yield* service.updateOrganization("owner-1", organization.id, {
            jitProvisioning: true,
          });

          const provisioned = yield* service.provisionJitMembership("user-1", "NEW@Acme.test");
          const second = yield* service.provisionJitMembership("user-1", "new@acme.test");
          const unrelatedDomain = yield* service.provisionJitMembership("user-2", "x@other.test");
          const full = yield* service.getFullOrganization("owner-1", organization.id);

          return { optedOut, provisioned, second, unrelatedDomain, members: full };
        }),
      );

      expect(Option.isNone(result.optedOut)).toBe(true);
      expect(Option.isNone(result.provisioned)).toBe(false);
      expect(Option.getOrUndefined(result.provisioned)?.role).toBe("contributor");
      expect(Option.getOrUndefined(result.provisioned)?.status).toBe("active");
      // Already a member: no second row, no role churn.
      expect(Option.isNone(result.second)).toBe(true);
      expect(Option.isNone(result.unrelatedDomain)).toBe(true);
      expect(result.members.members).toHaveLength(2);
    }),
  );

  it.effect("ignores a domain claim that is not verified", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.addDomain("owner-1", organization.id, { domain: "acme.test" });
          yield* service.updateOrganization("owner-1", organization.id, {
            jitProvisioning: true,
          });

          const pending = yield* service.provisionJitMembership("user-1", "new@acme.test");
          const full = yield* service.getFullOrganization("owner-1", organization.id);

          return { pending, members: full };
        }),
      );

      expect(Option.isNone(result.pending)).toBe(true);
      expect(result.members.members).toHaveLength(1);
    }),
  );

  it.effect("follows a DNS-verified claim, and not another tenant's pending claim on it", () =>
    Effect.gen(function* () {
      const claims = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const squatter = yield* service.createOrganization("owner-2", {
            name: "Squatter",
            slug: "squatter",
          });
          yield* service.addDomain("owner-2", squatter.id, { domain: "acme.test" });
          yield* service.updateOrganization("owner-2", squatter.id, { jitProvisioning: true });
          const beforeProof = yield* service.provisionJitMembership("user-0", "a@acme.test");

          const acme = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const claim = yield* service.addDomain("owner-1", acme.id, { domain: "acme.test" });
          yield* service.updateOrganization("owner-1", acme.id, { jitProvisioning: true });

          return { acme, claim, beforeProof };
        }),
      );
      expect(Option.isNone(claims.beforeProof)).toBe(true);
      const token = claims.claim.verificationToken;
      assert(token !== undefined);

      const provisioned = yield* runServiceWithVerifier(
        {},
        stubDomainVerifier([{ domain: "acme.test", token }]),
        (service) =>
          service
            .verifyDomain("owner-1", claims.acme.id, claims.claim.id)
            .pipe(Effect.andThen(service.provisionJitMembership("user-1", "new@acme.test"))),
      );
      expect(Option.getOrUndefined(provisioned)?.organizationId).toBe(claims.acme.id);
    }),
  );
});

const pagedStore = (
  slice: (members: ReadonlyArray<Member>, offset: number, limit: number) => ReadonlyArray<Member>,
): OrganizationStoresImplementation => ({
  ...organizationStore,
  listMembersByOrganizationPage: (organizationId, { offset, limit }) =>
    Effect.map(organizationStore.listMembersByOrganization(organizationId), (listed) =>
      slice(
        Array.sort(
          listed,
          Order.mapInput(DateTime.Order, (member: Member) => member.createdAt),
        ),
        offset,
        limit,
      ),
    ),
});

// The membership half of the store contract, `getMemberById` included, over
// this file's in-memory store; and a store that loses the id-keyed lookup,
// which the suite must fail.
describe("OrganizationStore conformance", () => {
  const suite = Testing.organizationStoreConformance();
  it.each(suite.cases)("$name", async ({ run }) => {
    await expect(
      Effect.runPromise(run.pipe(Effect.provideContext(organizationStores(organizationStore)))),
    ).resolves.toBeUndefined();
  });

  const pagedCase = suite.cases.find((testCase) =>
    testCase.name.startsWith("listMembersByOrganizationPage"),
  );

  it("passes a store whose listMembersByOrganizationPage pages oldest first", async () => {
    assert(pagedCase !== undefined, "the suite has a paging case");
    const store = pagedStore((all, offset, limit) => all.slice(offset, offset + limit));
    await expect(
      Effect.runPromise(pagedCase.run.pipe(Effect.provideContext(organizationStores(store)))),
    ).resolves.toBeUndefined();
  });

  it("fails a store whose listMembersByOrganizationPage ignores the offset", async () => {
    assert(pagedCase !== undefined, "the suite has a paging case");
    const store = pagedStore((all, _offset, limit) => all.slice(0, limit));
    await expect(
      Effect.runPromise(pagedCase.run.pipe(Effect.provideContext(organizationStores(store)))),
    ).rejects.toThrow(/listMembersByOrganizationPage/);
  });

  it.each(["getMemberById", "getTeamMemberById", "getOrgRoleById"] as const)(
    "fails a store whose %s misses, in every case that reads it",
    async (lookup) => {
      const forgetful = { ...organizationStore, [lookup]: () => Effect.succeed(null) };
      const reading = suite.cases.filter((testCase) => testCase.name.includes(lookup));
      expect(reading.length).toBeGreaterThan(0);
      const exits = await Promise.all(
        reading.map((testCase) =>
          Effect.runPromiseExit(
            testCase.run.pipe(Effect.provideContext(organizationStores(forgetful))),
          ),
        ),
      );
      expect(exits.filter(Exit.isFailure)).toHaveLength(reading.length);
    },
  );
});

/** The tag of an exit's typed failure, or `None` when it has none. */
const failureTag = (exit: Exit.Exit<unknown, { readonly _tag: string }>): Option.Option<string> =>
  Option.map(Exit.findErrorOption(exit), (error) => error._tag);

describe("OrganizationService - role names that are prototype members", () => {
  beforeEach(resetStores);

  const prototypeNames = ["constructor", "__proto__", "toString", "hasOwnProperty"] as const;

  it.each(prototypeNames)("denies every permission to a member whose role is %s", async (role) => {
    const result = await Effect.runPromise(
      runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const member = yield* service.addMember("owner-1", organization.id, "user-1");
          // A store row written around the service (an import, a hand edit):
          // role strings are unvalidated at rest.
          MutableHashMap.set(members, member.id, { ...member, role });

          return yield* Effect.exit(
            Effect.all(
              [
                service.checkPermission("user-1", organization.id, "member:delete"),
                service.checkPermission("user-1", organization.id, "organization:update"),
              ],
              { concurrency: 1 },
            ),
          );
        }),
      ),
    );

    assert(Exit.isSuccess(result));
    expect(result.value).toEqual([false, false]);
  });

  it.each(prototypeNames)("refuses %s as a default or assigned role", async (role) => {
    const result = await Effect.runPromise(
      runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const asDefault = yield* Effect.exit(
            service.setDefaultRole("owner-1", organization.id, role),
          );
          const asAssigned = yield* Effect.exit(
            service.addMember("owner-1", organization.id, "user-1", role),
          );

          return { asDefault, asAssigned };
        }),
      ),
    );

    expect(failureTag(result.asDefault)).toEqual(Option.some("OrganizationError"));
    expect(failureTag(result.asAssigned)).toEqual(Option.some("OrganizationError"));
  });
});

/** An organization owned by `owner-1`, with `admin-1` as an admin. */
const acme = (service: OrganizationServices) =>
  Effect.gen(function* () {
    const organization = yield* service.createOrganization("owner-1", {
      name: "Acme",
      slug: "acme",
    });
    yield* service.addMember("owner-1", organization.id, "admin-1", "admin");

    return organization;
  });

/** Make a sent invitation's latest email look `ms` older than it is. */
const ageSend = (invitationId: string, ms: number) =>
  Effect.sync(() =>
    Option.map(MutableHashMap.get(invitations, invitationId), (invitation) =>
      MutableHashMap.set(invitations, invitationId, {
        ...invitation,
        sentAt: DateTime.subtract(invitation.sentAt ?? invitation.createdAt, { milliseconds: ms }),
      }),
    ),
  );

describe("OrganizationService membership and invitation limits", () => {
  beforeEach(resetStores);

  it.effect("adds only a user the organization manages, refusing an unknown user alike", () =>
    Effect.gen(function* () {
      MutableHashSet.add(unmanagedUsers, "outsider-1");
      MutableHashSet.add(unmanagedUsers, "domain-user");
      MutableHashSet.add(unknownUsers, "ghost-1");
      // Stamped by another organization: managed, but not by this one.
      MutableHashMap.set(managedBy, "foreign-1", "other-org");
      MutableHashSet.add(unmanagedUsers, "foreign-1");
      seedEmail("domain-user", "dana@acme.test", true);
      const unmanagedRefusal =
        "Only a user this organization manages can be added directly; invite anyone else";

      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* acme(service);
          const refused = yield* Effect.forEach(
            ["outsider-1", "ghost-1", "foreign-1", "domain-user"],
            (userId) => Effect.flip(service.addMember("owner-1", organization.id, userId)),
            { concurrency: 1 },
          );
          // A verified domain claim makes the address's holder managed.
          MutableHashMap.set(domainRecords, "claim-1", {
            id: "claim-1",
            organizationId: organization.id,
            domain: "acme.test",
            verificationState: "verified",
            verificationStrategy: "dns",
            createdAt: DateTime.makeUnsafe(0),
            verifiedAt: DateTime.makeUnsafe(0),
          });
          const byDomain = yield* service.addMember("owner-1", organization.id, "domain-user");
          const stamped = yield* service.addMember("owner-1", organization.id, "managed-1");

          return { refused, byDomain, stamped };
        }),
      );

      expect(result.refused.map(errorSummary)).toEqual(
        result.refused.map(() => ({ tag: "OrganizationError", message: unmanagedRefusal })),
      );
      expect(result.byDomain.userId).toBe("domain-user");
      expect(result.stamped.userId).toBe("managed-1");
    }),
  );

  it.effect("lets a member leave on their own, teams included, but never the last owner", () =>
    Effect.gen(function* () {
      const result = yield* runService({}, (service) =>
        Effect.gen(function* () {
          const organization = yield* acme(service);
          yield* service.addMember("owner-1", organization.id, "member-1", "member");
          const team = yield* service.createTeam("owner-1", organization.id, { name: "Core" });
          yield* service.addTeamMember("owner-1", team.id, "member-1");

          // `member` holds no `member:delete`, and needs none to leave.
          yield* service.leaveOrganization("member-1", organization.id);
          const teamsAfter = yield* service.listTeamsForMember(
            "owner-1",
            organization.id,
            "member-1",
          );
          const leftAgain = yield* Effect.flip(
            service.leaveOrganization("member-1", organization.id),
          );
          const stranger = yield* Effect.flip(
            service.leaveOrganization("stranger-1", organization.id),
          );

          const lastOwner = yield* Effect.flip(
            service.leaveOrganization("owner-1", organization.id),
          );
          yield* service.updateMemberRole("owner-1", organization.id, "admin-1", "owner");
          yield* service.leaveOrganization("owner-1", organization.id);
          const full = yield* service.getFullOrganization("admin-1", organization.id);

          return { teamsAfter, leftAgain, stranger, lastOwner, full };
        }),
      );

      expect(result.teamsAfter).toEqual([]);
      expect(errorSummary(result.leftAgain).message).toBe(
        "You are not a member of this organization",
      );
      expect(errorSummary(result.stranger).message).toBe(
        "You are not a member of this organization",
      );
      expect(errorSummary(result.lastOwner).message).toMatch(/last owner .* cannot leave/);
      expect(result.full.members.map((member) => member.userId)).toEqual(["admin-1"]);
    }),
  );

  it.effect("caps pending invitations per organization, a revived one included", () =>
    Effect.gen(function* () {
      const result = yield* runService(
        { pendingInvitationLimit: 2, invitationResendCooldown: 0 },
        (service) =>
          Effect.gen(function* () {
            const organization = yield* acme(service);
            const invite = (email: string) =>
              service.inviteMember("owner-1", organization.id, { email, role: "member" });
            const first = yield* invite("a@acme.test");
            yield* invite("b@acme.test");
            const third = yield* Effect.flip(invite("c@acme.test"));

            // An expired invitation is no longer pending, so it frees a slot...
            MutableHashMap.set(invitations, first.id, {
              ...first,
              expiresAt: DateTime.makeUnsafe(0),
            });
            yield* invite("c@acme.test");
            // ...and reviving it takes one back.
            const revived = yield* Effect.flip(service.resendInvitation("owner-1", first.id));

            return { third, revived };
          }),
      );

      const capped = "Organization has reached its pending invitation limit";
      expect(errorSummary(result.third).message).toBe(capped);
      expect(errorSummary(result.revived).message).toBe(capped);
    }),
  );

  it.effect("waits out the resend cooldown per address, across a cancel and re-invite", () =>
    Effect.gen(function* () {
      const result = yield* runService({ invitationResendCooldown: 60_000 }, (service) =>
        Effect.gen(function* () {
          const organization = yield* acme(service);
          const other = yield* service.createOrganization("owner-2", {
            name: "Other",
            slug: "other",
          });
          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "new@acme.test",
            role: "member",
          });
          const resend = yield* Effect.flip(service.resendInvitation("owner-1", invitation.id));
          yield* service.cancelInvitation("owner-1", invitation.id);
          const reinvite = yield* Effect.flip(
            service.inviteMember("owner-1", organization.id, {
              email: "new@acme.test",
              role: "member",
            }),
          );
          // Another organization's cooldown is its own.
          yield* service.inviteMember("owner-2", other.id, {
            email: "new@acme.test",
            role: "member",
          });

          yield* ageSend(invitation.id, 60_000);
          const later = yield* service.inviteMember("owner-1", organization.id, {
            email: "new@acme.test",
            role: "member",
          });

          return { resend, reinvite, later };
        }),
      );

      expect(result.resend._tag).toBe("ResendTooSoonError");
      expect(result.reinvite._tag).toBe("ResendTooSoonError");
      expect(result.later.status).toBe("pending");
      expect(sentInvitations).toHaveLength(3);
    }),
  );

  it.effect("re-checks the inviter's permission when the invitation is accepted", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "new@acme.test");
      const result = yield* runService({ invitationResendCooldown: 0 }, (service) =>
        Effect.gen(function* () {
          const organization = yield* acme(service);
          const fromAdmin = yield* service.inviteMember("admin-1", organization.id, {
            email: "new@acme.test",
            role: "admin",
          });
          // Demoted to `member`, the inviter no longer holds `invitation:create`.
          yield* service.updateMemberRole("owner-1", organization.id, "admin-1", "member");
          const demoted = yield* Effect.flip(
            service.acceptInvitation("invitee-user", answer(fromAdmin)),
          );
          // Removed altogether, likewise.
          yield* service.removeMember("owner-1", organization.id, "admin-1");
          const removed = yield* Effect.flip(
            service.acceptInvitation("invitee-user", answer(fromAdmin)),
          );
          // A resend makes the owner the inviter, so it stands again.
          const resent = yield* service.resendInvitation("owner-1", fromAdmin.id);
          const { member } = yield* service.acceptInvitation("invitee-user", answer(fromAdmin));

          return { demoted, removed, resent, member };
        }),
      );

      const stale = "This invitation is no longer valid; ask for a new one";
      expect(errorSummary(result.demoted).message).toBe(stale);
      expect(errorSummary(result.removed).message).toBe(stale);
      expect(result.resent.inviterId).toBe("owner-1");
      expect(result.member.role).toBe("admin");
    }),
  );

  it.effect("refuses a resend by a member who could not grant the invitation's role", () =>
    Effect.gen(function* () {
      const result = yield* runService({ invitationResendCooldown: 0 }, (service) =>
        Effect.gen(function* () {
          const organization = yield* acme(service);
          const invitation = yield* service.inviteMember("owner-1", organization.id, {
            email: "new@acme.test",
            role: "owner",
          });
          return yield* Effect.flip(service.resendInvitation("admin-1", invitation.id));
        }),
      );

      expect(errorSummary(result).message).toMatch(/'owner' role/);
    }),
  );

  it.effect("counts only owned and accepted organizations toward the organization limit", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "new@acme.test", true);
      const result = yield* runService({ organizationLimit: 2 }, (service) =>
        Effect.gen(function* () {
          // Three organizations add the user directly: none of them counts.
          yield* Effect.forEach(
            ["a", "b", "c"],
            (slug) =>
              Effect.flatMap(
                service.createOrganization(`owner-${slug}`, { name: slug, slug }),
                (organization) =>
                  service.addMember(`owner-${slug}`, organization.id, "invitee-user", "member"),
              ),
            { concurrency: 1 },
          );
          yield* service.createOrganization("invitee-user", { name: "Own", slug: "own" });

          // An accepted invitation does.
          const inviting = yield* service.createOrganization("owner-d", { name: "d", slug: "d" });
          const invitation = yield* service.inviteMember("owner-d", inviting.id, {
            email: "new@acme.test",
            role: "member",
          });
          yield* service.acceptInvitation("invitee-user", { invitationId: invitation.id });
          return yield* Effect.flip(
            service.createOrganization("invitee-user", { name: "Two", slug: "two" }),
          );
        }),
      );

      expect(errorSummary(result).message).toBe("You have reached the maximum of 2 organizations");
    }),
  );
});

/** As MySQL's `utf8mb4_0900_ai_ci` compares: no case, no accents, no trailing spaces. */
const loosely = (value: string) =>
  value
    .normalize("NFD")
    .replaceAll(/\p{Diacritic}/gu, "")
    .toLowerCase()
    .trimEnd();

describe("OrganizationService - over a store that compares loosely", () => {
  beforeEach(resetStores);

  const looseContext = Context.merge(
    testContext,
    organizationStores({
      ...organizationStore,
      listInvitationsByEmail: (email: string) =>
        Effect.sync(() =>
          globalThis.Array.from(MutableHashMap.values(invitations)).filter(
            (invitation) => loosely(invitation.email) === loosely(email),
          ),
        ),
      getOrgRole: (organizationId: string, role: string) =>
        Effect.sync(() =>
          Array.findFirst(
            MutableHashMap.values(orgRoles),
            (orgRole) =>
              orgRole.organizationId === organizationId && loosely(orgRole.role) === loosely(role),
          ),
        ),
    }),
  );

  it.effect("never lists another address's invitation that the store matched loosely", () =>
    Effect.gen(function* () {
      seedEmail("invitee-user", "jose@corp.example", true);

      const result = yield* runServiceIn(looseContext, {}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          const theirs = yield* service.inviteMember("owner-1", organization.id, {
            email: "jose@corp.example",
            role: "member",
          });
          // Another person's address, which the store reads as the same one.
          const another = yield* service.inviteMember("owner-1", organization.id, {
            email: "josé@corp.example",
            role: "member",
          });

          return {
            theirs,
            another,
            listed: yield* service.listInvitationsForUser("invitee-user"),
            byAddress: yield* service.listUserInvitations("jose@corp.example"),
          };
        }),
      );

      expect(result.listed.map((invitation) => invitation.id)).toEqual([result.theirs.id]);
      expect(result.byAddress.map((invitation) => invitation.id)).toEqual([result.theirs.id]);
    }),
  );

  it.effect("never reads a custom role named Owner as the owner role", () =>
    Effect.gen(function* () {
      const result = yield* runServiceIn(looseContext, {}, (service) =>
        Effect.gen(function* () {
          const organization = yield* service.createOrganization("owner-1", {
            name: "Acme",
            slug: "acme",
          });
          yield* service.upsertOrgRole("owner-1", organization.id, {
            role: "Owner",
            permissions: ["member:read"],
          });
          return yield* service.checkPermission("owner-1", organization.id, "organization:update");
        }),
      );

      expect(result).toBe(true);
    }),
  );
});

describe("an application without teams, custom roles or invitations", () => {
  beforeEach(resetStores);

  it.effect("runs organizations and members over two stores and the disabled ones", () =>
    Effect.gen(function* () {
      const organizationService = yield* OrganizationService;
      const memberships = yield* MembershipService;
      const organization = yield* organizationService.createOrganization("owner-1", {
        name: "Acme",
        slug: "acme",
      });
      MutableHashMap.set(managedBy, "member-1", organization.id);
      yield* memberships.addMember("owner-1", organization.id, "member-1", "admin");

      expect(yield* memberships.checkPermission("member-1", organization.id, "member:create")).toBe(
        true,
      );
      yield* memberships.removeMember("owner-1", organization.id, "member-1");
      expect(yield* memberships.checkPermission("member-1", organization.id, "member:create")).toBe(
        false,
      );
      expect(yield* organizationService.listOrganizations("member-1")).toEqual([]);
    }).pipe(
      Effect.provide(
        OrganizationService.layer().pipe(
          Layer.provideMerge(MembershipService.layer()),
          Layer.provide([
            Layer.succeed(OrganizationStore, organizationStore),
            Layer.succeed(MemberStore, organizationStore),
            InvitationStore.disabled,
            TeamStore.disabled,
            OrgRoleStore.disabled,
            Layer.succeed(IdentifierStore, memoryIdentifierStore(identifierRecords)),
            Layer.succeed(UserStore, userStore),
          ]),
        ),
      ),
    ),
  );

  it.effect("refuses a write to a disabled store, rather than losing it", () =>
    Effect.gen(function* () {
      const orgRolesStore = yield* OrgRoleStore;
      const error = yield* Effect.flip(
        orgRolesStore.upsertOrgRole({
          id: "role-1",
          organizationId: "org-1",
          role: "auditor",
          permissions: [],
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        }),
      );
      expect(error._tag).toBe("AuthError");
      expect(yield* orgRolesStore.listOrgRoles("org-1")).toEqual([]);
    }).pipe(Effect.provide(OrgRoleStore.disabled)),
  );
});
