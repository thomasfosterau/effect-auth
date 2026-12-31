import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { assert, beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Struct from "effect/Struct";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import { EmailPasswordService, EmailPasswordStore } from "./email/EmailPassword.ts";
import { EmailVerificationService } from "./email/EmailVerification.ts";
import { Hooks } from "./Hooks.ts";
import { type AuthServices } from "./http/HttpServer.ts";
import * as HttpServer from "./http/HttpServer.ts";
import {
  IdentifierRefusedError,
  IdentifierStore,
  memoryIdentifierStore,
  makeIdentifier,
  type Identifier,
} from "./Identifier.ts";
import {
  memoryOrganizationDomainStore,
  OrganizationDomainStore,
  organizationStores,
  type OrganizationStoresImplementation,
  type Member,
  type OrganizationDomain,
  type Organization,
  type Team,
  type TeamMember,
} from "./Organization.ts";
import { PasswordHasher } from "./password/Password.ts";
import { PasswordResetService } from "./password/PasswordReset.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as Scim from "./Scim.ts";
import * as ManagedUser from "./ManagedUser.ts";
import {
  memoryScimConnectionStore,
  ScimConnectionStore,
  ScimError,
  ScimService,
  ScimUserStore,
  SCIM_DEACTIVATED_ATTRIBUTE,
  SCIM_EXTERNAL_ID_ATTRIBUTE,
  type ScimConnection,
  type ScimPatchOperation,
} from "./Scim.ts";
import { SessionService } from "./SessionService.ts";
import { type NewUserIdentifier, UserStore } from "./UserStore.ts";
import { UserService, UserServiceStore } from "./User.ts";
import type * as Types from "./Types.ts";
import { FUZZ_TIMEOUT_MS, failingJsonSeeds, failingSeeds } from "./testing/Fuzz.ts";
import { expectSpecJson } from "./testing/WireFormat.ts";
import { ApiKeyStore, type ApiKey } from "./ApiKey.ts";
import { OidcConsentStore, OidcTokenStore, type OidcToken } from "./OidcProvider.ts";
import {
  memoryApiKeyStore,
  memoryOidcConsentStore,
  memoryOidcTokenStore,
} from "./testing/MemoryStores.ts";
import { definedKeys } from "./DefinedKeys.ts";

const ORG_A = "org-a";
const ORG_B = "org-b";

const unused = () => Effect.die("unused");

/**
 * In-memory stand-ins for everything `ScimService` touches.
 *
 * The organization store implements only the methods SCIM reaches for —
 * members and teams — and dies loudly on the rest, so a test that accidentally
 * exercises an unmapped path fails instead of quietly succeeding.
 */
const makeStores = (
  options: {
    readonly oneEmailPerUser?: boolean;
    /** Give the organization store `listMembersByOrganizationPage`. */
    readonly pagedMembers?: boolean;
    /** Seed organization A's verified acme.test claim. Default `true`. */
    readonly claimAcme?: boolean;
    /** Provide an `EmailPasswordStore`, which lets SCIM adopt an unverified sign-up. */
    readonly passwords?: boolean;
  } = {},
) => {
  const usersById = MutableHashMap.empty<string, Types.User>();
  // How often SCIM read a user row and listed a whole organization.
  const reads = { users: 0, fullMemberLists: 0 };
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const memory = memoryIdentifierStore(identifierRecords);
  // `oneEmailPerUser` refuses a user's second address as a single-table store
  // (effect-auth-drizzle's `SingleTableIdentifierStore`) does.
  const identifiers: typeof IdentifierStore.Service = options.oneEmailPerUser
    ? {
        ...memory,
        create: (identifier) =>
          Effect.flatMap(memory.listByUser(identifier.userId), (held) =>
            held.some((existing) => existing.type === "email")
              ? Effect.fail(
                  new IdentifierRefusedError({
                    message: "this store allows one email identifier per user",
                    identifierType: identifier.type,
                  }),
                )
              : memory.create(identifier),
          ),
      }
    : memory;
  const connectionRecords = MutableHashMap.empty<string, ScimConnection>();
  const organizations = MutableHashMap.empty<string, Organization>();
  const members: Member[] = [];
  const teams = MutableHashMap.empty<string, Team>();
  const teamMembers: TeamMember[] = [];
  const sessions = MutableHashMap.empty<string, Types.Session>();
  let userSeq = 0;
  let teamSeq = 0;
  /** The `identifier` each `create` call was given. */
  const createdWith: Array<Option.Option<NewUserIdentifier>> = [];

  const userStore: typeof ScimUserStore.Service = {
    create: (input) =>
      Effect.sync(() => {
        createdWith.push(Option.fromUndefinedOr(input.identifier));
        const now = DateTime.nowUnsafe();
        const user: Types.User = {
          id: `u${++userSeq}`,
          ...(input.name !== undefined && { name: input.name }),
          ...(input.image !== undefined && { image: input.image }),
          createdAt: now,
          updatedAt: now,
          attributes: input.attributes ?? {},
        };
        MutableHashMap.set(usersById, user.id, user);
        return { user, created: true };
      }),
    get: (userId) =>
      Effect.sync(() => {
        reads.users++;
        return MutableHashMap.get(usersById, userId);
      }),
    ...memoryUserUpdates(usersById),
  };

  const coreUserStore: typeof UserStore.Service = {
    get: (userId) => Effect.sync(() => MutableHashMap.get(usersById, userId)),
  };

  const userServiceStore: typeof UserServiceStore.Service = {
    get: coreUserStore.get,
    // The services write through the targeted updates: a whole-record write
    // from a read would undo a concurrent ban or role change.
    update: (user) => Effect.die(`unexpected whole-record write of ${user.id}`),
    ...memoryUserUpdates(usersById),
    delete: (userId) => Effect.sync(() => void MutableHashMap.remove(usersById, userId)),
  };

  /** A session manager just real enough to observe revocation. */
  const sessionManager: typeof SessionService.Service = {
    createSession: (userId) =>
      Effect.sync(() => {
        const now = DateTime.nowUnsafe();
        const session: Types.Session = {
          id: `s-${userId}-${MutableHashMap.size(sessions)}`,
          userId,
          expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 3600_000 }),
          createdAt: now,
          lastActivityAt: now,
          attributes: {},
        };
        MutableHashMap.set(sessions, session.id, session);
        return { session, token: `token-${session.id}` };
      }),
    validateSession: () => Effect.die("unused"),
    invalidateSession: (sessionId) =>
      Effect.sync(() => void MutableHashMap.remove(sessions, sessionId)),
    invalidateUserSessions: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(sessions, (session, id) => {
          if (session.userId === userId) MutableHashMap.remove(sessions, id);
        });
      }),
    listSessions: (userId) =>
      Effect.sync(() =>
        Array.fromIterable(MutableHashMap.values(sessions)).filter(
          (value) => value.userId === userId,
        ),
      ),
    revokeSessionById: () => Effect.succeed(false),
    revokeOtherSessions: () => Effect.void,
    setSessionAttributes: () => Effect.die("unused"),
  };

  const orgStore: OrganizationStoresImplementation = {
    createMember: (member: Member) => Effect.sync(() => (members.push(member), member)),
    getMember: (organizationId: string, userId: string) =>
      Effect.succeed(
        Array.findFirst(
          members,
          (member) => member.organizationId === organizationId && member.userId === userId,
        ),
      ),
    getMemberById: (memberId: string) =>
      Effect.succeed(Array.findFirst(members, (member) => member.id === memberId)),
    listMembersByOrganization: (organizationId: string) =>
      Effect.sync(() => {
        reads.fullMemberLists++;
        return members.filter((member) => member.organizationId === organizationId);
      }),
    ...(options.pagedMembers === true && {
      listMembersByOrganizationPage: (
        organizationId: string,
        page: { readonly offset: number; readonly limit: number },
      ) =>
        Effect.succeed(
          members
            .filter((member) => member.organizationId === organizationId)
            .slice(page.offset, page.offset + page.limit),
        ),
    }),
    countMembersByOrganization: (organizationId: string) =>
      Effect.succeed(members.filter((member) => member.organizationId === organizationId).length),
    createTeam: (team: Team) => Effect.sync(() => (MutableHashMap.set(teams, team.id, team), team)),
    getTeam: (teamId: string) => Effect.succeed(MutableHashMap.get(teams, teamId)),
    updateTeam: (team: Team) =>
      Effect.sync(() => {
        if (!MutableHashMap.has(teams, team.id)) return Option.none();
        MutableHashMap.set(teams, team.id, team);
        return Option.fromNullishOr(team);
      }),
    deleteTeam: (teamId: string) =>
      Effect.sync(() => {
        MutableHashMap.remove(teams, teamId);
        const kept = teamMembers.filter((teamMember) => teamMember.teamId !== teamId);
        teamMembers.splice(0, teamMembers.length, ...kept);
      }),
    listTeams: (organizationId: string) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(teams)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    addTeamMember: (teamMember: TeamMember) =>
      Effect.sync(() => (teamMembers.push(teamMember), teamMember)),
    removeTeamMember: (teamId: string, userId: string) =>
      Effect.sync(() => {
        const index = teamMembers.findIndex(
          (teamMember) => teamMember.teamId === teamId && teamMember.userId === userId,
        );
        if (index >= 0) teamMembers.splice(index, 1);
      }),
    listTeamMembers: (teamId: string) =>
      Effect.succeed(teamMembers.filter((teamMember) => teamMember.teamId === teamId)),
    // Read when provisioning a member, to pick up the organization's own
    // `defaultRole`; tests that care seed `organizations`.
    getOrganizationById: (organizationId: string) =>
      Effect.succeed(MutableHashMap.get(organizations, organizationId)),
    // Never reached by SCIM.
    createOrganization: unused,
    getOrganizationBySlug: unused,
    updateOrganization: unused,
    deleteOrganization: unused,
    updateMember: (member: Member) =>
      Effect.sync(() => {
        const index = members.findIndex((match) => match.id === member.id);
        if (index >= 0) members[index] = member;
        return member;
      }),
    deleteMember: unused,
    listMembersByUser: unused,
    createInvitation: unused,
    getInvitation: unused,
    updateInvitation: unused,
    listInvitationsByOrganization: unused,
    listInvitationsByEmail: unused,
    listTeamsForMember: unused,
    upsertOrgRole: unused,
    getOrgRole: unused,
    getOrgRoleById: unused,
    getTeamMemberById: unused,
    listOrgRoles: unused,
    deleteOrgRole: unused,
  };

  const passwordHashes = MutableHashMap.empty<string, string>();
  const passwordStore: typeof EmailPasswordStore.Service = {
    createUser: unused,
    getPasswordHash: (userId) => Effect.sync(() => MutableHashMap.get(passwordHashes, userId)),
    setPasswordHash: (userId, hash) =>
      Effect.sync(() => void MutableHashMap.set(passwordHashes, userId, hash)),
    clearPasswordHash: (userId) =>
      Effect.sync(() => void MutableHashMap.remove(passwordHashes, userId)),
  };

  /**
   * Seed a self-service sign-up that never proved its address: a password, a
   * live session and an unverified email identifier, in no organization.
   */
  const seedSignUp = (email: string): string => {
    const now = DateTime.nowUnsafe();
    const user: Types.User = {
      id: `u${++userSeq}`,
      name: "Squatter",
      createdAt: now,
      updatedAt: now,
      attributes: {},
    };
    MutableHashMap.set(usersById, user.id, user);
    const identifier = makeIdentifier({
      userId: user.id,
      type: "email",
      value: email,
      verified: false,
      now,
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
    MutableHashMap.set(passwordHashes, user.id, "squatter-hash");
    MutableHashMap.set(sessions, `s-${user.id}`, {
      id: `s-${user.id}`,
      userId: user.id,
      expiresAt: DateTime.add(DateTime.nowUnsafe(), { hours: 1 }),
      createdAt: now,
      lastActivityAt: now,
      attributes: {},
    });
    return user.id;
  };

  /** Seed a user that SCIM did not create (e.g. someone who signed up directly). */
  const seedUser = (organizationId: string, email: string): string => {
    const now = DateTime.nowUnsafe();
    const user: Types.User = {
      id: `u${++userSeq}`,
      createdAt: now,
      updatedAt: now,
      attributes: {},
    };
    MutableHashMap.set(usersById, user.id, user);
    const identifier = makeIdentifier({
      userId: user.id,
      type: "email",
      value: email,
      verified: true,
      verifiedAt: now,
      now,
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
    members.push({
      id: `m${members.length + 1}`,
      organizationId,
      userId: user.id,
      role: "member",
      createdAt: DateTime.nowUnsafe(),
    });
    return user.id;
  };

  const seedTeam = (organizationId: string, name: string): Team => {
    const now = DateTime.nowUnsafe();
    const team: Team = {
      id: `t${++teamSeq}`,
      organizationId,
      name,
      createdAt: now,
      updatedAt: now,
    };
    MutableHashMap.set(teams, team.id, team);
    return team;
  };

  const domainRecords = MutableHashMap.empty<string, OrganizationDomain>();
  /** Claim `domain` for `organizationId`, in the given verification state. */
  const seedDomain = (
    organizationId: string,
    domain: string,
    verificationState: OrganizationDomain["verificationState"] = "verified",
  ): void => {
    const id = `dom-${MutableHashMap.size(domainRecords) + 1}`;
    MutableHashMap.set(domainRecords, id, {
      id,
      organizationId,
      domain,
      verificationState,
      verificationStrategy: "manual",
      createdAt: DateTime.nowUnsafe(),
    });
  };
  // Organization A holds acme.test, so it manages the addresses the cases use.
  if (options.claimAcme !== false) seedDomain(ORG_A, "acme.test");

  const layer = Layer.mergeAll(
    Layer.succeed(OrganizationDomainStore)(memoryOrganizationDomainStore(domainRecords)),
    Layer.succeed(ScimConnectionStore)(memoryScimConnectionStore(connectionRecords)),
    Layer.succeed(ScimUserStore)(userStore),
    Layer.succeed(IdentifierStore)(identifiers),
    Layer.succeed(UserStore)(coreUserStore),
    Layer.succeed(UserServiceStore)(userServiceStore),
    Layer.succeedContext(organizationStores(orgStore)),
    Layer.succeed(SessionService)(sessionManager),
    options.passwords === true ? Layer.succeed(EmailPasswordStore)(passwordStore) : Layer.empty,
    Hooks.Default,
    PlatformCrypto.layer,
  );

  /** Register an organization row so its `defaultRole` is visible to SCIM. */
  const seedOrganization = (organizationId: string, defaultRole?: string): Organization => {
    const organization: Organization = {
      id: organizationId,
      name: organizationId,
      slug: organizationId,
      metadata: {},
      ...(defaultRole !== undefined && { defaultRole }),
      createdAt: DateTime.nowUnsafe(),
    };
    MutableHashMap.set(organizations, organization.id, organization);
    return organization;
  };
  // A connection authenticates only while its organization exists.
  seedOrganization(ORG_A);
  seedOrganization(ORG_B);

  return {
    layer,
    reads,
    usersById,
    createdWith,
    organizations,
    seedOrganization,
    identifiers,
    identifierRecords,
    members,
    teams,
    teamMembers,
    sessions,
    sessionManager,
    connectionRecords,
    seedUser,
    seedSignUp,
    passwordHashes,
    seedTeam,
    seedDomain,
  };
};

const run = <A, E>(effect: Effect.Effect<A, E>): Promise<A> => Effect.runPromise(effect);

/** Build the service plus a connection for each of two organizations. */
const makeFixture = async (
  config: Scim.ScimConfig = {},
  storeOptions: Parameters<typeof makeStores>[0] = {},
) => {
  const stores = makeStores(storeOptions);
  const service = await Effect.runPromise(Scim.make(config).pipe(Effect.provide(stores.layer)));
  const first = await run(service.createConnection(ORG_A));
  const second = await run(service.createConnection(ORG_B));
  return { ...stores, service, run, a: first, b: second };
};

const ADA = { userName: "ada@acme.test", displayName: "Ada Lovelace", externalId: "okta-1" };

describe("ScimService — connections", () => {
  it.effect("mints a token once, resolves it, and stops resolving it after a revoke", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());

      // The raw token is never persisted — only its digest.
      const stored = Array.fromIterable(MutableHashMap.values(fx.connectionRecords));
      expect(stored.some((scimConnection) => scimConnection.tokenHash === fx.a.token)).toBe(false);
      expect(fx.a.token.length).toBeGreaterThan(20);

      const resolved = yield* Effect.promise(() => fx.run(fx.service.authenticate(fx.a.token)));
      expect(resolved.id).toBe(fx.a.connection.id);
      expect(resolved.organizationId).toBe(ORG_A);

      // Using a connection stamps it, so an operator can spot a dead integration.
      expect(
        Option.getOrUndefined(MutableHashMap.get(fx.connectionRecords, fx.a.connection.id))
          ?.lastUsedAt,
      ).toSatisfy(DateTime.isDateTime);

      yield* Effect.promise(() => fx.run(fx.service.revokeConnection(fx.a.connection.id)));
      const err = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.authenticate(fx.a.token))),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(401);
    }),
  );

  it.effect("a request's activity stamp does not bring back a connection revoked meanwhile", () =>
    Effect.gen(function* () {
      const store = Scim.memoryScimConnectionStore();
      const connection = yield* store.create({
        id: "connection-1",
        organizationId: ORG_A,
        tokenHash: "digest",
        createdAt: DateTime.makeUnsafe(0),
      });
      yield* store.delete(connection.id);
      yield* store.update({ ...connection, lastUsedAt: DateTime.makeUnsafe(1) });
      expect(Option.isNone(yield* store.getByTokenHash("digest"))).toBe(true);
    }),
  );

  it.effect("stops resolving a connection whose organization was deleted", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      MutableHashMap.remove(fx.organizations, ORG_A);
      const err = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.authenticate(fx.a.token))),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(401);
    }),
  );

  it.effect("answers 401 the same way for an empty and an unknown token", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const empty = yield* Effect.promise(() => fx.run(Effect.flip(fx.service.authenticate(""))));
      const unknown = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.authenticate("not-a-token"))),
      );
      assert.instanceOf(empty, ScimError);
      expect(empty.status).toBe(401);
      assert.instanceOf(unknown, ScimError);
      expect(unknown.status).toBe(401);
      expect(empty.message).toBe(unknown.message);
    }),
  );

  it.effect("lists an organization's connections without leaking other tenants'", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const listed = yield* Effect.promise(() => fx.run(fx.service.listConnections(ORG_A)));
      expect(listed.map((scimConnection) => scimConnection.id)).toEqual([fx.a.connection.id]);
    }),
  );
});

describe("ScimService — users", () => {
  it.effect("provisions a user with a verified email and an org membership", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const resource = yield* Effect.promise(() =>
        fx.run(fx.service.createUser(fx.a.connection, ADA)),
      );

      expect(resource.userName).toBe("ada@acme.test");
      expect(resource.displayName).toBe("Ada Lovelace");
      expect(resource.externalId).toBe("okta-1");
      expect(resource.active).toBe(true);
      expect(resource.emails).toEqual([{ value: "ada@acme.test", primary: true, type: "work" }]);

      // The IdP is the system of record for the address, so it lands verified.
      const identifier = yield* Effect.promise(() =>
        fx.run(fx.identifiers.getByValue("email", "ada@acme.test")),
      );
      expect(Option.getOrUndefined(identifier)?.userId).toBe(resource.id);
      expect(Option.getOrUndefined(identifier)?.verified).toBe(true);

      // ...and the user is a member of the connection's organization, no other.
      expect(
        fx.members.map((member) => ({ organizationId: member.organizationId, role: member.role })),
      ).toEqual([{ organizationId: ORG_A, role: "member" }]);
    }),
  );

  it.effect("honours a configured default role", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture({ defaultRole: "guest" }));
      fx.seedOrganization(ORG_A, "contributor");
      yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      // The SCIM config pins the role for every connection, so the
      // organization's own default does not get a say.
      expect(fx.members[0]?.role).toBe("guest");
    }),
  );

  it.effect("falls back to the organization's own default role", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      fx.seedOrganization(ORG_A, "contributor");
      yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      expect(fx.members[0]?.role).toBe("contributor");
    }),
  );

  it.effect("normalizes userName and claims the extra emails alongside it", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const resource = yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, {
            userName: "  Ada@ACME.test ",
            emails: [{ value: "ada@acme.test", primary: true }, { value: "Ada.L@acme.test" }],
          }),
        ),
      );
      expect(resource.userName).toBe("ada@acme.test");
      expect(
        Array.sort(
          resource.emails.map((email) => email.value),
          Order.String,
        ),
      ).toEqual(["ada.l@acme.test", "ada@acme.test"]);
      expect(resource.emails.filter((email) => email.primary === true)).toHaveLength(1);
      // The store was handed the userName, and only it, to create the user
      // with; the extra address is claimed afterwards.
      expect(fx.createdWith).toEqual([
        Option.some({
          type: "email",
          value: "ada@acme.test",
          verified: true,
          verifiedAt: expect.objectContaining({ _tag: "Utc" }),
        }),
      ]);
    }),
  );

  it.effect("reports a taken address as a 409 uniqueness conflict, creating nothing", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      const err = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.createUser(fx.a.connection, ADA))),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(409);
      expect(err.scimType).toBe("uniqueness");
      // The pre-flight check runs before the user row, so no orphan is left.
      expect(MutableHashMap.size(fx.usersById)).toBe(1);
    }),
  );

  it.effect("rejects an empty userName", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const err = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.createUser(fx.a.connection, { userName: " " }))),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(400);
      expect(err.scimType).toBe("invalidValue");
    }),
  );

  it.effect("keeps organizations apart: a connection cannot read another org's user", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      // Org B's connection sees the id as absent — not forbidden, absent — so it
      // cannot use the status code to enumerate the rest of the directory.
      const err = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.getUser(fx.b.connection, ada.id))),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(404);

      const listed = yield* Effect.promise(() => fx.run(fx.service.listUsers(fx.b.connection)));
      expect(listed.totalResults).toBe(0);

      // Nor can it patch or deactivate across the boundary.
      const patchErr = yield* Effect.promise(() =>
        fx.run(
          Effect.flip(
            fx.service.patchUser(fx.b.connection, ada.id, [
              { op: "replace", path: "active", value: false },
            ]),
          ),
        ),
      );
      assert.instanceOf(patchErr, ScimError);
      expect(patchErr.status).toBe(404);
      const deleteErr = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.deactivateUser(fx.b.connection, ada.id))),
      );
      assert.instanceOf(deleteErr, ScimError);
      expect(deleteErr.status).toBe(404);
      const stored = Option.getOrUndefined(MutableHashMap.get(fx.usersById, ada.id));
      assert(stored !== undefined, "ada is still stored");
      expect(Scim.isScimDeactivated(stored)).toBe(false);
    }),
  );

  it.effect("finds a user by the one filter Okta and Entra actually send", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, {
            userName: "grace@acme.test",
            externalId: "okta-2",
          }),
        ),
      );

      const byUserName = yield* Effect.promise(() =>
        fx.run(fx.service.listUsers(fx.a.connection, { filter: 'userName eq "ada@acme.test"' })),
      );
      expect(byUserName.totalResults).toBe(1);
      expect(byUserName.resources[0]?.userName).toBe("ada@acme.test");

      // IdPs are inconsistent about case in the address they filter on.
      const caseInsensitive = yield* Effect.promise(() =>
        fx.run(fx.service.listUsers(fx.a.connection, { filter: 'userName eq "Ada@Acme.test"' })),
      );
      expect(caseInsensitive.totalResults).toBe(1);

      const byExternalId = yield* Effect.promise(() =>
        fx.run(fx.service.listUsers(fx.a.connection, { filter: 'externalId eq "okta-2"' })),
      );
      expect(byExternalId.resources[0]?.userName).toBe("grace@acme.test");

      const miss = yield* Effect.promise(() =>
        fx.run(fx.service.listUsers(fx.a.connection, { filter: 'userName eq "nobody@acme.test"' })),
      );
      expect(miss.totalResults).toBe(0);
      expect(miss.resources).toEqual([]);
    }),
  );

  it("resolves userName eq through the identifier and the membership, reading one user", async () => {
    const fx = await makeFixture();
    await Array.reduce(["a", "b", "c"], Promise.resolve(), async (previous, name) => {
      await previous;
      await fx.run(fx.service.createUser(fx.a.connection, { userName: `${name}@acme.test` }));
    });
    fx.seedDomain(ORG_B, "other.test");
    const outsider = await fx.run(
      fx.service.createUser(fx.b.connection, { userName: "eve@other.test" }),
    );
    fx.reads.users = 0;
    fx.reads.fullMemberLists = 0;

    const found = await fx.run(
      fx.service.listUsers(fx.a.connection, { filter: 'userName eq "b@acme.test"' }),
    );
    expect(found.resources.map((resource) => resource.userName)).toEqual(["b@acme.test"]);
    expect(fx.reads).toEqual({ users: 1, fullMemberLists: 0 });

    // Another organization's user is not found, however the address is spelled.
    const elsewhere = await fx.run(
      fx.service.listUsers(fx.a.connection, { filter: 'userName eq " EVE@other.test "' }),
    );
    expect(elsewhere).toEqual({ totalResults: 0, startIndex: 1, itemsPerPage: 0, resources: [] });
    expect(outsider.userName).toBe("eve@other.test");
  });

  it.effect("does not match userName eq on a user's other address", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      fx.seedDomain(ORG_A, "home.test");
      yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, {
            userName: "ada@acme.test",
            emails: [{ value: "ada@home.test" }],
          }),
        ),
      );
      const byOther = yield* Effect.promise(() =>
        fx.run(fx.service.listUsers(fx.a.connection, { filter: 'userName eq "ada@home.test"' })),
      );
      expect(byOther.totalResults).toBe(0);
    }),
  );

  it("pages an unfiltered list at the store, reading only the page's users", async () => {
    const fx = await makeFixture({ maxPageSize: 2 }, { pagedMembers: true });
    await Array.reduce(["a", "b", "c", "d", "e"], Promise.resolve(), async (previous, name) => {
      await previous;
      await fx.run(fx.service.createUser(fx.a.connection, { userName: `${name}@acme.test` }));
    });
    fx.reads.users = 0;
    fx.reads.fullMemberLists = 0;

    const page = await fx.run(fx.service.listUsers(fx.a.connection, { startIndex: 3, count: 50 }));
    expect(page.totalResults).toBe(5);
    expect(page.startIndex).toBe(3);
    expect(page.resources.map((resource) => resource.userName)).toEqual([
      "c@acme.test",
      "d@acme.test",
    ]);
    expect(fx.reads).toEqual({ users: 2, fullMemberLists: 0 });
  });

  it("refuses a filter it cannot honour rather than returning the directory", async () => {
    const fx = await makeFixture();
    await fx.run(fx.service.createUser(fx.a.connection, ADA));

    await Array.reduce(
      ['displayName eq "Ada"', 'userName co "ada"', "userName pr"],
      Promise.resolve(),
      async (previous, filter) => {
        await previous;
        const err = await fx.run(Effect.flip(fx.service.listUsers(fx.a.connection, { filter })));
        assert.instanceOf(err, ScimError);
        expect(err.status).toBe(400);
        expect(err.scimType).toBe("invalidFilter");
      },
    );
  });

  it("paginates with a 1-based startIndex and a capped count", async () => {
    const fx = await makeFixture({ maxPageSize: 2 });
    await Array.reduce(["a", "b", "c"], Promise.resolve(), async (previous, name) => {
      await previous;
      await fx.run(fx.service.createUser(fx.a.connection, { userName: `${name}@acme.test` }));
    });

    const first = await fx.run(fx.service.listUsers(fx.a.connection, { startIndex: 1, count: 2 }));
    expect(first.totalResults).toBe(3);
    expect(first.startIndex).toBe(1);
    expect(first.itemsPerPage).toBe(2);
    expect(first.resources.map((resource) => resource.userName)).toEqual([
      "a@acme.test",
      "b@acme.test",
    ]);

    const second = await fx.run(fx.service.listUsers(fx.a.connection, { startIndex: 3, count: 2 }));
    expect(second.resources.map((resource) => resource.userName)).toEqual(["c@acme.test"]);
    expect(second.itemsPerPage).toBe(1);

    // A page larger than the maximum is clamped, not honoured.
    const greedy = await fx.run(fx.service.listUsers(fx.a.connection, { count: 100 }));
    expect(greedy.itemsPerPage).toBe(2);
    expect(greedy.totalResults).toBe(3);
  });

  it.effect("deactivates on PATCH active:false, revoking every live session", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      yield* Effect.promise(() => fx.run(fx.sessionManager.createSession(ada.id)));
      yield* Effect.promise(() => fx.run(fx.sessionManager.createSession(ada.id)));
      expect(MutableHashMap.size(fx.sessions)).toBe(2);

      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "replace", path: "active", value: false },
          ]),
        ),
      );
      expect(patched.active).toBe(false);
      expect(
        Option.getOrUndefined(MutableHashMap.get(fx.usersById, ada.id))?.attributes[
          SCIM_DEACTIVATED_ATTRIBUTE
        ],
      ).toBe(true);
      expect(MutableHashMap.size(fx.sessions)).toBe(0);

      // The account survives: reactivation is one write, not a re-provision.
      const reactivated = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "replace", path: "active", value: true },
          ]),
        ),
      );
      expect(reactivated.active).toBe(true);
      expect(
        Option.getOrUndefined(MutableHashMap.get(fx.usersById, ada.id))?.attributes[
          SCIM_DEACTIVATED_ATTRIBUTE
        ],
      ).toBeUndefined();
    }),
  );

  it.effect("accepts Entra ID's path-less patch and its stringly-typed booleans", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "Replace", value: { active: "False" } },
          ]),
        ),
      );
      expect(patched.active).toBe(false);
    }),
  );

  it.effect("replaces displayName, userName and externalId through PATCH", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "replace", path: "displayName", value: "Ada B. Lovelace" },
            { op: "replace", path: "userName", value: "ada.lovelace@acme.test" },
            { op: "replace", path: "externalId", value: "okta-99" },
          ]),
        ),
      );

      expect(patched.displayName).toBe("Ada B. Lovelace");
      expect(patched.externalId).toBe("okta-99");
      // A rename repoints userName and unclaims the address it left behind, so
      // the old handle is free and the new one is the primary.
      expect(patched.userName).toBe("ada.lovelace@acme.test");
      expect(patched.emails.map((email) => email.value)).toEqual(["ada.lovelace@acme.test"]);
      expect(
        Option.isNone(
          yield* Effect.promise(() => fx.run(fx.identifiers.getByValue("email", "ada@acme.test"))),
        ),
      ).toBe(true);
    }),
  );

  it.effect(
    "answers a userName change a one-email store refuses with 409 uniqueness, keeping the old name",
    () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture({}, { oneEmailPerUser: true }));
        const ada = yield* Effect.promise(() =>
          fx.run(fx.service.createUser(fx.a.connection, ADA)),
        );

        const error = yield* Effect.promise(() =>
          fx.run(
            Effect.flip(
              fx.service.patchUser(fx.a.connection, ada.id, [
                { op: "replace", path: "userName", value: "ada.lovelace@acme.test" },
              ]),
            ),
          ),
        );

        expect(error).toBeInstanceOf(ScimError);
        expect(error).toMatchObject({ status: 409, scimType: "uniqueness" });
        const after = yield* Effect.promise(() =>
          fx.run(fx.service.getUser(fx.a.connection, ada.id)),
        );
        expect(after.userName).toBe("ada@acme.test");
        expect(after.emails.map((email) => email.value)).toEqual(["ada@acme.test"]);
      }),
  );

  it.effect("keeps userName pinned when an older secondary email exists", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, {
            userName: "ada@acme.test",
            emails: [{ value: "ada.old@acme.test" }],
          }),
        ),
      );

      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "replace", path: "userName", value: "ada.new@acme.test" },
          ]),
        ),
      );
      // Without the pin, the older `ada.old@` identifier would take over as the
      // "primary" (earliest verified) email and userName would silently regress.
      expect(patched.userName).toBe("ada.new@acme.test");
      expect(
        Array.sort(
          patched.emails.map((email) => email.value),
          Order.String,
        ),
      ).toEqual(["ada.new@acme.test", "ada.old@acme.test"]);
    }),
  );

  it.effect("adds and removes emails, but never the one userName resolves to", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      const added = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "add", path: "emails", value: [{ value: "ada.work@acme.test" }] },
          ]),
        ),
      );
      expect(
        Array.sort(
          added.emails.map((email) => email.value),
          Order.String,
        ),
      ).toEqual(["ada.work@acme.test", "ada@acme.test"]);

      const removed = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "remove", path: "emails", value: [{ value: "ada.work@acme.test" }] },
          ]),
        ),
      );
      expect(removed.emails.map((email) => email.value)).toEqual(["ada@acme.test"]);

      // A blanket remove still cannot strip the handle the resource is keyed by.
      const blanket = yield* Effect.promise(() =>
        fx.run(fx.service.patchUser(fx.a.connection, ada.id, [{ op: "remove", path: "emails" }])),
      );
      expect(blanket.emails.map((email) => email.value)).toEqual(["ada@acme.test"]);
    }),
  );

  it.effect("removes only the address a filtered emails path selects", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, {
            ...ADA,
            emails: [{ value: "old@acme.test" }, { value: "other@acme.test" }],
          }),
        ),
      );
      const emailsAfter = (operation: ScimPatchOperation) =>
        Effect.promise(() =>
          fx.run(
            Effect.map(fx.service.patchUser(fx.a.connection, ada.id, [operation]), (user) =>
              Array.sort(
                user.emails.map((email) => email.value),
                Order.String,
              ),
            ),
          ),
        );

      expect(
        yield* emailsAfter({ op: "remove", path: 'emails[value eq "old@acme.test"]' }),
      ).toEqual(["ada@acme.test", "other@acme.test"]);
      expect(
        yield* emailsAfter({ op: "remove", path: "emails[value eq 'OTHER@acme.test'].value" }),
      ).toEqual(["ada@acme.test"]);
    }),
  );

  it.effect("replaces emails instead of adding to them", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, { ...ADA, emails: [{ value: "old@acme.test" }] }),
        ),
      );
      const emailsAfter = (operation: ScimPatchOperation) =>
        Effect.promise(() =>
          fx.run(
            Effect.map(fx.service.patchUser(fx.a.connection, ada.id, [operation]), (user) =>
              Array.sort(
                user.emails.map((email) => email.value),
                Order.String,
              ),
            ),
          ),
        );

      // Without a filter, the new set is authoritative (userName's address stays).
      expect(
        yield* emailsAfter({ op: "replace", path: "emails", value: [{ value: "new@acme.test" }] }),
      ).toEqual(["ada@acme.test", "new@acme.test"]);
      // Entra's form when a user's work address changes.
      expect(
        yield* emailsAfter({
          op: "replace",
          path: 'emails[type eq "work"].value',
          value: "newer@acme.test",
        }),
      ).toEqual(["ada@acme.test", "newer@acme.test"]);
      // A value filter replaces only the address it selects.
      yield* emailsAfter({ op: "add", path: "emails", value: "kept@acme.test" });
      expect(
        yield* emailsAfter({
          op: "replace",
          path: 'emails[value eq "newer@acme.test"]',
          value: { value: "latest@acme.test" },
        }),
      ).toEqual(["ada@acme.test", "kept@acme.test", "latest@acme.test"]);
    }),
  );

  it.effect("refuses an emails value or path it cannot read, changing nothing", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, { ...ADA, emails: [{ value: "old@acme.test" }] }),
        ),
      );
      const refusal = (operation: ScimPatchOperation) =>
        Effect.promise(() =>
          fx.run(Effect.flip(fx.service.patchUser(fx.a.connection, ada.id, [operation]))),
        );

      const errors = yield* Effect.forEach(
        [
          { op: "remove", path: "emails", value: [] },
          { op: "remove", path: "emails", value: [{ value: 42 }] },
          { op: "remove", path: "emails", value: [{ display: "Ada" }] },
          { op: "replace", path: "emails" },
          { op: "remove", path: 'emails[type eq "home"]' },
          { op: "remove", path: "emails[primary eq true]" },
        ],
        refusal,
        { concurrency: 1 },
      );
      expect(errors.map((err) => err instanceof ScimError && err.scimType)).toEqual([
        "invalidValue",
        "invalidValue",
        "invalidValue",
        "invalidValue",
        "invalidPath",
        "invalidPath",
      ]);
      const read = yield* Effect.promise(() => fx.run(fx.service.getUser(fx.a.connection, ada.id)));
      expect(read.emails).toHaveLength(2);
    }),
  );

  it.effect("refuses an email already claimed by someone else", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      yield* Effect.promise(() =>
        fx.run(fx.service.createUser(fx.a.connection, { userName: "grace@acme.test" })),
      );

      const err = yield* Effect.promise(() =>
        fx.run(
          Effect.flip(
            fx.service.patchUser(fx.a.connection, ada.id, [
              { op: "add", path: "emails", value: [{ value: "grace@acme.test" }] },
            ]),
          ),
        ),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(409);
    }),
  );

  it.effect("rejects an unsupported patch path with 400 invalidPath", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      const err = yield* Effect.promise(() =>
        fx.run(
          Effect.flip(
            fx.service.patchUser(fx.a.connection, ada.id, [
              { op: "replace", path: "name.givenName", value: "Ada" },
            ]),
          ),
        ),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(400);
      expect(err.scimType).toBe("invalidPath");
    }),
  );

  it.effect("replaces a user with PUT, treating emails as authoritative only when sent", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() =>
        fx.run(
          fx.service.createUser(fx.a.connection, {
            ...ADA,
            emails: [{ value: "ada.alt@acme.test" }],
          }),
        ),
      );

      // No `emails`: the profile is reconciled, the address book is left alone.
      const profileOnly = yield* Effect.promise(() =>
        fx.run(
          fx.service.replaceUser(fx.a.connection, ada.id, {
            userName: "ada@acme.test",
            displayName: "Ada L.",
          }),
        ),
      );
      expect(profileOnly.displayName).toBe("Ada L.");
      expect(
        Array.sort(
          profileOnly.emails.map((email) => email.value),
          Order.String,
        ),
      ).toEqual(["ada.alt@acme.test", "ada@acme.test"]);
      // externalId is absent from the PUT body, so it is cleared.
      expect(profileOnly.externalId).toBeUndefined();

      // With `emails`, anything missing from the list is unclaimed.
      const authoritative = yield* Effect.promise(() =>
        fx.run(
          fx.service.replaceUser(fx.a.connection, ada.id, {
            userName: "ada@acme.test",
            emails: [{ value: "ada@acme.test", primary: true }],
            active: false,
          }),
        ),
      );
      expect(authoritative.emails.map((email) => email.value)).toEqual(["ada@acme.test"]);
      expect(authoritative.active).toBe(false);
      expect(
        Option.isNone(
          yield* Effect.promise(() =>
            fx.run(fx.identifiers.getByValue("email", "ada.alt@acme.test")),
          ),
        ),
      ).toBe(true);
    }),
  );

  it.effect("treats DELETE as a soft disable, not a delete", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      yield* Effect.promise(() => fx.run(fx.sessionManager.createSession(ada.id)));

      yield* Effect.promise(() => fx.run(fx.service.deactivateUser(fx.a.connection, ada.id)));

      // The user, its identifiers and its membership all survive.
      expect(MutableHashMap.has(fx.usersById, ada.id)).toBe(true);
      expect(
        Option.isNone(
          yield* Effect.promise(() => fx.run(fx.identifiers.getByValue("email", "ada@acme.test"))),
        ),
      ).toBe(false);
      expect(fx.members).toHaveLength(1);
      expect(MutableHashMap.size(fx.sessions)).toBe(0);

      const resource = yield* Effect.promise(() =>
        fx.run(fx.service.getUser(fx.a.connection, ada.id)),
      );
      expect(resource.active).toBe(false);
    }),
  );

  it.effect("projects a user it did not create, falling back to the primary email", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const userId = fx.seedUser(ORG_A, "signed-up@acme.test");

      const resource = yield* Effect.promise(() =>
        fx.run(fx.service.getUser(fx.a.connection, userId)),
      );
      expect(resource.userName).toBe("signed-up@acme.test");
      expect(resource.active).toBe(true);
      expect(resource.externalId).toBeUndefined();

      // And SCIM can then adopt it — e.g. stamp the IdP's own id on it.
      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, userId, [
            { op: "replace", path: "externalId", value: "okta-7" },
          ]),
        ),
      );
      expect(patched.externalId).toBe("okta-7");
      expect(
        Option.getOrUndefined(MutableHashMap.get(fx.usersById, userId))?.attributes[
          SCIM_EXTERNAL_ID_ATTRIBUTE
        ],
      ).toBe("okta-7");
    }),
  );
});

describe("ScimService — groups", () => {
  it.effect("maps a group onto a team and its members onto team members", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      const grace = yield* Effect.promise(() =>
        fx.run(fx.service.createUser(fx.a.connection, { userName: "grace@acme.test" })),
      );

      const group = yield* Effect.promise(() =>
        fx.run(
          fx.service.createGroup(fx.a.connection, {
            displayName: "Engineering",
            members: [{ value: ada.id }, { value: grace.id }],
          }),
        ),
      );

      expect(group.displayName).toBe("Engineering");
      expect(
        Array.sort(
          group.members.map((member) => member.value),
          Order.String,
        ),
      ).toEqual(Array.sort([ada.id, grace.id], Order.String));
      expect(Option.getOrUndefined(MutableHashMap.get(fx.teams, group.id))?.organizationId).toBe(
        ORG_A,
      );
      expect(fx.teamMembers).toHaveLength(2);
    }),
  );

  it.effect("refuses to add a member from outside the connection's organization", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const outsider = fx.seedUser(ORG_B, "outsider@other.test");

      const err = yield* Effect.promise(() =>
        fx.run(
          Effect.flip(
            fx.service.createGroup(fx.a.connection, {
              displayName: "Engineering",
              members: [{ value: outsider }],
            }),
          ),
        ),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(400);
      expect(err.scimType).toBe("invalidValue");
    }),
  );

  it.effect("cannot see or delete another organization's group", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const group = yield* Effect.promise(() =>
        fx.run(fx.service.createGroup(fx.a.connection, { displayName: "Engineering" })),
      );

      const err = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.getGroup(fx.b.connection, group.id))),
      );
      assert.instanceOf(err, ScimError);
      expect(err.status).toBe(404);
      const deleteErr = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.deleteGroup(fx.b.connection, group.id))),
      );
      assert.instanceOf(deleteErr, ScimError);
      expect(deleteErr.status).toBe(404);
      expect(MutableHashMap.has(fx.teams, group.id)).toBe(true);

      expect(
        (yield* Effect.promise(() => fx.run(fx.service.listGroups(fx.b.connection)))).totalResults,
      ).toBe(0);
    }),
  );

  it.effect("adds and removes members through PATCH, in both dialects", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      const grace = yield* Effect.promise(() =>
        fx.run(fx.service.createUser(fx.a.connection, { userName: "grace@acme.test" })),
      );
      const group = yield* Effect.promise(() =>
        fx.run(fx.service.createGroup(fx.a.connection, { displayName: "Engineering" })),
      );

      const added = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchGroup(fx.a.connection, group.id, [
            { op: "add", path: "members", value: [{ value: ada.id }, { value: grace.id }] },
          ]),
        ),
      );
      expect(added.members).toHaveLength(2);

      // Adding a member twice is idempotent, not a duplicate row.
      const again = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchGroup(fx.a.connection, group.id, [
            { op: "add", path: "members", value: [{ value: ada.id }] },
          ]),
        ),
      );
      expect(again.members).toHaveLength(2);

      // The `members[value eq "..."]` path filter both major IdPs use to remove.
      const removed = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchGroup(fx.a.connection, group.id, [
            { op: "remove", path: `members[value eq "${ada.id}"]` },
          ]),
        ),
      );
      expect(removed.members.map((member) => member.value)).toEqual([grace.id]);
    }),
  );

  it.effect("removes no member for an empty or unreadable members value", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      const group = yield* Effect.promise(() =>
        fx.run(
          fx.service.createGroup(fx.a.connection, {
            displayName: "Engineering",
            members: [{ value: ada.id }],
          }),
        ),
      );

      const errors = yield* Effect.forEach(
        [[], [{ value: 42 }], [{ display: "Ada" }], null],
        (value) =>
          Effect.promise(() =>
            fx.run(
              Effect.flip(
                fx.service.patchGroup(fx.a.connection, group.id, [
                  { op: "remove", path: "members", value },
                ]),
              ),
            ),
          ),
        { concurrency: 1 },
      );
      expect(errors.map((err) => err instanceof ScimError && err.scimType)).toEqual(
        Array.replicate("invalidValue", 4),
      );
      const read = yield* Effect.promise(() =>
        fx.run(fx.service.getGroup(fx.a.connection, group.id)),
      );
      expect(read.members.map((member) => member.value)).toEqual([ada.id]);

      // No value at all still clears the membership.
      const cleared = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchGroup(fx.a.connection, group.id, [{ op: "remove", path: "members" }]),
        ),
      );
      expect(cleared.members).toEqual([]);
    }),
  );

  it.effect("renames a group through PATCH and through PUT", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      const group = yield* Effect.promise(() =>
        fx.run(
          fx.service.createGroup(fx.a.connection, {
            displayName: "Engineering",
            members: [{ value: ada.id }],
          }),
        ),
      );

      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchGroup(fx.a.connection, group.id, [
            { op: "replace", path: "displayName", value: "Platform" },
          ]),
        ),
      );
      expect(patched.displayName).toBe("Platform");
      expect(patched.members.map((member) => member.value)).toEqual([ada.id]);

      // PUT is authoritative about membership too.
      const replaced = yield* Effect.promise(() =>
        fx.run(
          fx.service.replaceGroup(fx.a.connection, group.id, {
            displayName: "Platform Engineering",
            members: [],
          }),
        ),
      );
      expect(replaced.displayName).toBe("Platform Engineering");
      expect(replaced.members).toEqual([]);
    }),
  );

  it.effect("lists and filters groups, and deletes one without touching its members", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      const engineering = yield* Effect.promise(() =>
        fx.run(
          fx.service.createGroup(fx.a.connection, {
            displayName: "Engineering",
            members: [{ value: ada.id }],
          }),
        ),
      );
      yield* Effect.promise(() =>
        fx.run(fx.service.createGroup(fx.a.connection, { displayName: "Design" })),
      );

      const all = yield* Effect.promise(() => fx.run(fx.service.listGroups(fx.a.connection)));
      expect(all.totalResults).toBe(2);

      const filtered = yield* Effect.promise(() =>
        fx.run(fx.service.listGroups(fx.a.connection, { filter: 'displayName eq "Design"' })),
      );
      expect(filtered.totalResults).toBe(1);
      expect(filtered.resources[0]?.displayName).toBe("Design");

      // `displayName` is `caseExact: false`.
      const caseless = yield* Effect.promise(() =>
        fx.run(fx.service.listGroups(fx.a.connection, { filter: 'displayName eq "engineering"' })),
      );
      expect(caseless.resources.map((resource) => resource.id)).toEqual([engineering.id]);

      const page = yield* Effect.promise(() =>
        fx.run(fx.service.listGroups(fx.a.connection, { startIndex: 2, count: 1 })),
      );
      expect(page).toMatchObject({ totalResults: 2, startIndex: 2, itemsPerPage: 1 });
      expect(page.resources.map((resource) => resource.displayName)).toEqual(["Design"]);

      const badFilter = yield* Effect.promise(() =>
        fx.run(Effect.flip(fx.service.listGroups(fx.a.connection, { filter: 'members eq "x"' }))),
      );
      assert.instanceOf(badFilter, ScimError);
      expect(badFilter.scimType).toBe("invalidFilter");

      yield* Effect.promise(() => fx.run(fx.service.deleteGroup(fx.a.connection, engineering.id)));
      expect(MutableHashMap.has(fx.teams, engineering.id)).toBe(false);
      // Deleting a team is not deprovisioning: the user keeps their membership.
      expect(fx.members.some((member) => member.userId === ada.id)).toBe(true);
      expect(MutableHashMap.has(fx.usersById, ada.id)).toBe(true);
    }),
  );

  it.effect("adopts a team created outside SCIM", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const team = fx.seedTeam(ORG_A, "Founders");
      const group = yield* Effect.promise(() =>
        fx.run(fx.service.getGroup(fx.a.connection, team.id)),
      );
      expect(group.displayName).toBe("Founders");
      expect(group.members).toEqual([]);
    }),
  );
});

describe("Scim filter properties", () => {
  let fixture: Option.Option<Awaited<ReturnType<typeof makeFixture>>> = Option.none();

  beforeAll(async () => {
    fixture = Option.some(await makeFixture());
  });

  it.effect.prop(
    "parseFilter answers a value or invalidFilter, never a defect",
    [Schema.String],
    ([filter]) =>
      Effect.gen(function* () {
        const fx = yield* Effect.fromOption(fixture);
        const result = yield* Effect.result(fx.service.listGroups(fx.a.connection, { filter }));

        return Result.match(result, {
          onSuccess: () => true,
          onFailure: (error) => {
            expect(error).toBeInstanceOf(ScimError);
            expect(error instanceof ScimError && error.scimType === "invalidFilter").toBe(true);
            return true;
          },
        });
      }),
  );
});

describe("ScimService — deactivation revokes access", () => {
  it.effect("revokes the user's API keys and OIDC tokens and consents, and no one else's", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const keys = MutableHashMap.empty<string, ApiKey>();
      const tokens = MutableHashMap.empty<string, OidcToken>();
      const consentStore = memoryOidcConsentStore();
      const service = yield* Scim.make({}).pipe(
        Effect.provide(
          Layer.mergeAll(
            stores.layer,
            Layer.succeed(ApiKeyStore)(memoryApiKeyStore(keys)),
            Layer.succeed(OidcTokenStore)(memoryOidcTokenStore(tokens)),
            Layer.succeed(OidcConsentStore)(consentStore),
          ),
        ),
      );
      const connection = (yield* service.createConnection(ORG_A)).connection;
      const ada = yield* service.createUser(connection, ADA);
      const grace = yield* service.createUser(connection, {
        userName: "grace@acme.test",
        externalId: "okta-2",
      });
      const seedGrants = (userId: string) => {
        MutableHashMap.set(keys, `key-${userId}`, {
          id: `key-${userId}`,
          start: "abcdef",
          keyHash: `hash-${userId}`,
          userId,
          enabled: true,
          metadata: {},
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        });
        MutableHashMap.set(tokens, `token-${userId}`, {
          tokenHash: `token-${userId}`,
          kind: "access",
          clientId: "client",
          userId,
          scopes: ["openid"],
          expiresAt: DateTime.makeUnsafe(4_102_444_800_000),
          createdAt: DateTime.makeUnsafe(0),
        });
        return consentStore.upsert({
          userId,
          clientId: "client",
          scopes: ["openid"],
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        });
      };
      yield* seedGrants(ada.id);
      yield* seedGrants(grace.id);

      yield* service.deactivateUser(connection, ada.id);

      expect(Array.fromIterable(MutableHashMap.keys(keys))).toEqual([`key-${grace.id}`]);
      expect(Array.fromIterable(MutableHashMap.keys(tokens))).toEqual([`token-${grace.id}`]);
      expect(Option.isNone(yield* consentStore.get(ada.id, "client"))).toBe(true);
      expect(Option.isNone(yield* consentStore.get(grace.id, "client"))).toBe(false);
    }),
  );
});

// --- HTTP layer --------------------------------------------------------------

/** A web handler wired with the SCIM endpoints over the in-memory stores. */
const makeHttpFixture = async (
  config: Scim.ScimConfig = {},
  storeOptions: Parameters<typeof makeStores>[0] = {},
) => {
  const stores = makeStores(storeOptions);

  // SAFETY: these complete `AuthServices` for `HttpServer.make`, and the SCIM
  // handlers never touch them. `SessionService` and `IdentifierStore` come from
  // `stores.layer` for real.
  const base = Layer.mergeAll(
    Layer.mock(AuthLifecycleService, {}),
    Layer.mock(EmailPasswordService, {}),
    Layer.mock(PasswordHasher, { algorithm: "unused" }),
    Layer.mock(EmailVerificationService, {}),
    Layer.mock(PasswordResetService, {}),
    Layer.mock(UserService, {}),
    Hooks.Default,
  );

  const scimServiceLayer = ScimService.layer(config).pipe(Layer.provide(stores.layer));
  const withScim: Layer.Layer<AuthServices> = Layer.mergeAll(
    stores.layer,
    base,
    scimServiceLayer,
    // The fuzz cases send thousands of requests, each logged.
    Logger.layer([]),
  );
  const withoutScim: Layer.Layer<AuthServices> = Layer.mergeAll(stores.layer, base);

  const service = await Effect.runPromise(Scim.make(config).pipe(Effect.provide(stores.layer)));
  const connection = await Effect.runPromise(service.createConnection(ORG_A));
  const other = await Effect.runPromise(service.createConnection(ORG_B));

  return {
    ...stores,
    token: connection.token,
    otherToken: other.token,
    handler: HttpServer.make({ services: withScim, cookie: { secure: false }, ipRateLimit: false })
      .handler,
    handlerWithoutScim: HttpServer.make({
      services: withoutScim,
      cookie: { secure: false },
      ipRateLimit: false,
    }).handler,
  };
};

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const scimReq = (
  method: string,
  path: string,
  options: { readonly token?: string; readonly body?: unknown } = {},
): Request =>
  new Request(`http://test/scim/v2${path}`, {
    method,
    headers: {
      ...definedKeys({
        "content-type": options.body !== undefined ? "application/scim+json" : undefined,
        authorization: options.token !== undefined ? `Bearer ${options.token}` : undefined,
      }),
    },
    ...definedKeys({ body: options.body !== undefined ? encodeJson(options.body) : undefined }),
  });

/** A JSON response body, decoded against the shape the test reads from it. */
const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

const ScimUserBody = Schema.Struct({
  schemas: Schema.Array(Schema.String),
  id: Schema.String,
  userName: Schema.String,
  displayName: Schema.optional(Schema.String),
  externalId: Schema.optional(Schema.String),
  emails: Schema.Array(
    Schema.Struct({ value: Schema.String, primary: Schema.optional(Schema.Boolean) }),
  ),
  active: Schema.Boolean,
  meta: Schema.Struct({
    resourceType: Schema.String,
    location: Schema.String,
    created: Schema.String,
    lastModified: Schema.String,
  }),
});

/** A SCIM list response whose resources decode as `resource`. */
const ScimListBody = <S extends Schema.Constraint>(resource: S) =>
  Schema.Struct({
    schemas: Schema.Array(Schema.String),
    totalResults: Schema.Finite,
    startIndex: Schema.Finite,
    itemsPerPage: Schema.Finite,
    Resources: Schema.Array(resource),
  });

const ScimErrorBody = Schema.Struct({
  schemas: Schema.Array(Schema.String),
  status: Schema.String,
  scimType: Schema.optional(Schema.String),
  detail: Schema.optional(Schema.String),
});

/** A body's own fields, as the wire carried them. */
const JsonFields = Schema.Record(Schema.String, Schema.Json);

/** A SCIM body carrying `schemas` and each of `members`, never a JSON:API document. */
const scimJson = (response: Response, members: ReadonlyArray<string> = []) =>
  expectSpecJson(response, "application/scim+json", ["schemas", ...members]);

describe("HTTP SCIM endpoints", () => {
  it.effect("gates every route on the provisioning token", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeHttpFixture());

      const anonymous = yield* Effect.promise(() => fx.handler(scimReq("GET", "/Users")));
      expect(anonymous.status).toBe(401);
      const body = yield* Effect.promise(() => jsonBody(anonymous, ScimErrorBody));
      expect(body.schemas).toEqual(["urn:ietf:params:scim:api:messages:2.0:Error"]);
      expect(body.status).toBe("401");
      expect(anonymous.headers.get("content-type")).toContain("application/scim+json");

      const wrongToken = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", "/Users", { token: "nope" })),
      );
      expect(wrongToken.status).toBe(401);

      const authorized = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", "/Users", { token: fx.token })),
      );
      expect(authorized.status).toBe(200);
    }),
  );

  it("speaks application/scim+json on every route, never a JSON:API document", async () => {
    const fx = await makeHttpFixture();
    const { token } = fx;
    const send = (method: string, path: string, body?: Schema.Json) =>
      fx.handler(scimReq(method, path, { token, ...(body !== undefined && { body }) }));

    const user = await scimJson(
      await send("POST", "/Users", {
        userName: "wire@acme.test",
        emails: [{ value: "wire@acme.test" }],
      }),
      ["id", "userName", "meta"],
    );
    const userId = Schema.decodeUnknownSync(Schema.String)(user["id"]);
    const group = await scimJson(await send("POST", "/Groups", { displayName: "Wire" }), ["id"]);
    const groupId = Schema.decodeUnknownSync(Schema.String)(group["id"]);
    const patch = {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
      Operations: [{ op: "replace", path: "displayName", value: "Wire 2" }],
    };

    const answers = await Promise.all([
      send("GET", "/Users"),
      send("GET", `/Users/${userId}`),
      send("PUT", `/Users/${userId}`, { userName: "wire@acme.test", displayName: "Wire" }),
      send("PATCH", `/Users/${userId}`, patch),
      send("GET", "/Groups"),
      send("GET", `/Groups/${groupId}`),
      send("PUT", `/Groups/${groupId}`, { displayName: "Wire 3" }),
      send("PATCH", `/Groups/${groupId}`, patch),
      send("GET", "/ServiceProviderConfig"),
      send("GET", "/ResourceTypes"),
      send("GET", "/Schemas"),
      // Refusals are SCIM error bodies (RFC 7644 §3.12), not JSON:API ones.
      send("GET", "/Users/unknown"),
      fx.handler(scimReq("GET", "/Groups")),
    ]);
    expect(answers.map((response) => response.status)).toEqual([
      200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 404, 401,
    ]);
    await Promise.all(answers.map((response) => scimJson(response)));

    // Deletes answer `204` with no body.
    const deleted = await Promise.all([
      send("DELETE", `/Groups/${groupId}`),
      send("DELETE", `/Users/${userId}`),
    ]);
    expect(deleted.map((response) => response.status)).toEqual([204, 204]);
  });

  it.effect("returns 404 in SCIM's error shape when provisioning is not configured", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeHttpFixture());
      const res = yield* Effect.promise(() =>
        fx.handlerWithoutScim(scimReq("GET", "/Users", { token: fx.token })),
      );
      expect(res.status).toBe(404);
      const body = yield* Effect.promise(() => jsonBody(res, ScimErrorBody));
      expect(body.status).toBe("404");
      expect(body.detail).toMatch(/not enabled/);
    }),
  );

  it.effect("runs an Okta-style provisioning lifecycle end to end", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() =>
        makeHttpFixture({ baseUrl: "https://app.test/api/auth/scim/v2" }),
      );

      // 1. Okta looks the user up before deciding to create them.
      const probe = yield* Effect.promise(() =>
        fx.handler(
          scimReq("GET", `/Users?filter=${encodeURIComponent('userName eq "ada@acme.test"')}`, {
            token: fx.token,
          }),
        ),
      );
      expect(probe.status).toBe(200);
      expect(
        (yield* Effect.promise(() => jsonBody(probe, ScimListBody(ScimUserBody)))).totalResults,
      ).toBe(0);

      // 2. Not found, so it creates them — with `name` but no `displayName`.
      const created = yield* Effect.promise(() =>
        fx.handler(
          scimReq("POST", "/Users", {
            token: fx.token,
            body: {
              schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
              userName: "ada@acme.test",
              externalId: "00u1",
              name: { givenName: "Ada", familyName: "Lovelace" },
              emails: [{ value: "ada@acme.test", primary: true, type: "work" }],
              active: true,
            },
          }),
        ),
      );
      expect(created.status).toBe(201);
      expect(created.headers.get("content-type")).toContain("application/scim+json");
      const user = yield* Effect.promise(() => jsonBody(created, ScimUserBody));
      expect(user.schemas).toEqual(["urn:ietf:params:scim:schemas:core:2.0:User"]);
      expect(user.userName).toBe("ada@acme.test");
      // `name` was folded into a display name.
      expect(user.displayName).toBe("Ada Lovelace");
      expect(user.active).toBe(true);
      expect(user.meta.resourceType).toBe("User");
      expect(user.meta.location).toBe(`https://app.test/api/auth/scim/v2/Users/${user.id}`);

      // 3. Creating the same userName again is a uniqueness conflict.
      const duplicate = yield* Effect.promise(() =>
        fx.handler(
          scimReq("POST", "/Users", { token: fx.token, body: { userName: "ada@acme.test" } }),
        ),
      );
      expect(duplicate.status).toBe(409);
      const conflictJson: unknown = yield* Effect.promise(() => duplicate.json());
      const conflict = yield* Schema.decodeUnknownEffect(ScimErrorBody)(conflictJson);
      expect(conflict.status).toBe("409");
      expect(conflict.scimType).toBe("uniqueness");
      // The body is RFC 7644 §3.12 verbatim — no repo-specific members.
      expect(
        Array.sort(
          Struct.keys(yield* Schema.decodeUnknownEffect(JsonFields)(conflictJson)),
          Order.String,
        ),
      ).toEqual(["detail", "schemas", "scimType", "status"]);

      // 4. The filter now finds them.
      const found = yield* Effect.promise(() =>
        fx.handler(
          scimReq("GET", `/Users?filter=${encodeURIComponent('userName eq "ada@acme.test"')}`, {
            token: fx.token,
          }),
        ),
      );
      const list = yield* Effect.promise(() => jsonBody(found, ScimListBody(ScimUserBody)));
      expect(list.schemas).toEqual(["urn:ietf:params:scim:api:messages:2.0:ListResponse"]);
      expect(list.totalResults).toBe(1);
      expect(list.startIndex).toBe(1);
      expect(list.itemsPerPage).toBe(1);
      expect(list.Resources[0]?.id).toBe(user.id);

      // 5. A single read by id.
      const read = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", `/Users/${user.id}`, { token: fx.token })),
      );
      expect(read.status).toBe(200);
      expect((yield* Effect.promise(() => jsonBody(read, ScimUserBody))).userName).toBe(
        "ada@acme.test",
      );

      // 6. Ada leaves: Okta deactivates rather than deletes.
      const deactivated = yield* Effect.promise(() =>
        fx.handler(
          scimReq("PATCH", `/Users/${user.id}`, {
            token: fx.token,
            body: {
              schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
              Operations: [{ op: "replace", path: "active", value: false }],
            },
          }),
        ),
      );
      expect(deactivated.status).toBe(200);
      expect((yield* Effect.promise(() => jsonBody(deactivated, ScimUserBody))).active).toBe(false);

      // 7. Groups: create one, then push a member into it.
      const group = yield* Effect.promise(() =>
        fx.handler(
          scimReq("POST", "/Groups", {
            token: fx.token,
            body: {
              schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
              displayName: "Engineering",
            },
          }),
        ),
      );
      expect(group.status).toBe(201);
      const groupBody = yield* Effect.promise(() =>
        jsonBody(
          group,
          Schema.Struct({
            id: Schema.String,
            displayName: Schema.String,
            members: Schema.Tuple([]),
          }),
        ),
      );
      expect(groupBody.displayName).toBe("Engineering");
      expect(groupBody.members).toEqual([]);

      const withMember = yield* Effect.promise(() =>
        fx.handler(
          scimReq("PATCH", `/Groups/${groupBody.id}`, {
            token: fx.token,
            body: {
              schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
              Operations: [{ op: "add", path: "members", value: [{ value: user.id }] }],
            },
          }),
        ),
      );
      expect(withMember.status).toBe(200);
      const patchedGroup = yield* Effect.promise(() =>
        jsonBody(
          withMember,
          Schema.Struct({
            members: Schema.Array(Schema.Struct({ value: Schema.String })),
            meta: Schema.Struct({ resourceType: Schema.String }),
          }),
        ),
      );
      expect(patchedGroup.members.map((member) => member.value)).toEqual([user.id]);
      expect(patchedGroup.meta.resourceType).toBe("Group");

      // 8. DELETE is a soft disable; the account is still readable.
      const removed = yield* Effect.promise(() =>
        fx.handler(scimReq("DELETE", `/Users/${user.id}`, { token: fx.token })),
      );
      expect(removed.status).toBe(204);
      const after = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", `/Users/${user.id}`, { token: fx.token })),
      );
      expect(after.status).toBe(200);
      expect((yield* Effect.promise(() => jsonBody(after, ScimUserBody))).active).toBe(false);

      // 9. Deleting the group leaves the user in place.
      const groupGone = yield* Effect.promise(() =>
        fx.handler(scimReq("DELETE", `/Groups/${groupBody.id}`, { token: fx.token })),
      );
      expect(groupGone.status).toBe(204);
      expect(
        (yield* Effect.promise(() =>
          fx.handler(scimReq("GET", `/Groups/${groupBody.id}`, { token: fx.token })),
        )).status,
      ).toBe(404);
    }),
  );

  it.effect("scopes every route to the token's organization", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeHttpFixture());
      const created = yield* Effect.promise(() =>
        fx.handler(
          scimReq("POST", "/Users", { token: fx.token, body: { userName: "ada@acme.test" } }),
        ),
      );
      const user = yield* Schema.decodeUnknownEffect(Schema.Struct({ id: Schema.String }))(
        yield* Effect.promise(() => created.json()),
      );

      // Org B's token is valid, but the resource is not its to see.
      const foreign = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", `/Users/${user.id}`, { token: fx.otherToken })),
      );
      expect(foreign.status).toBe(404);

      const list = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", "/Users", { token: fx.otherToken })),
      );
      expect(
        (yield* Effect.promise(() => jsonBody(list, ScimListBody(ScimUserBody)))).totalResults,
      ).toBe(0);
    }),
  );

  it.effect("rejects an unusable filter and unusable pagination with 400", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeHttpFixture());

      const badFilter = yield* Effect.promise(() =>
        fx.handler(
          scimReq("GET", `/Users?filter=${encodeURIComponent('displayName co "a"')}`, {
            token: fx.token,
          }),
        ),
      );
      expect(badFilter.status).toBe(400);
      expect((yield* Effect.promise(() => jsonBody(badFilter, ScimErrorBody))).scimType).toBe(
        "invalidFilter",
      );

      const badCount = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", "/Users?count=lots", { token: fx.token })),
      );
      expect(badCount.status).toBe(400);
      expect((yield* Effect.promise(() => jsonBody(badCount, ScimErrorBody))).scimType).toBe(
        "invalidValue",
      );
    }),
  );

  it("paginates over the wire", async () => {
    const fx = await makeHttpFixture();
    await Array.reduce(["a", "b", "c"], Promise.resolve(), async (previous, name) => {
      await previous;
      await fx.handler(
        scimReq("POST", "/Users", { token: fx.token, body: { userName: `${name}@acme.test` } }),
      );
    });

    const page = await fx.handler(
      scimReq("GET", "/Users?startIndex=2&count=2", { token: fx.token }),
    );
    const body = await jsonBody(page, ScimListBody(ScimUserBody));
    expect(body.totalResults).toBe(3);
    expect(body.startIndex).toBe(2);
    expect(body.itemsPerPage).toBe(2);
    expect(body.Resources.map((resource) => resource.userName)).toEqual([
      "b@acme.test",
      "c@acme.test",
    ]);
  });

  it.effect("replaces a user with PUT", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeHttpFixture());
      const created = yield* Effect.promise(() =>
        fx.handler(
          scimReq("POST", "/Users", {
            token: fx.token,
            body: { userName: "ada@acme.test", displayName: "Ada" },
          }),
        ),
      );
      const user = yield* Effect.promise(() => jsonBody(created, ScimUserBody));

      const replaced = yield* Effect.promise(() =>
        fx.handler(
          scimReq("PUT", `/Users/${user.id}`, {
            token: fx.token,
            body: {
              schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
              userName: "ada@acme.test",
              displayName: "Ada Lovelace",
              emails: [{ value: "ada@acme.test", primary: true }],
              active: true,
            },
          }),
        ),
      );
      expect(replaced.status).toBe(200);
      expect((yield* Effect.promise(() => jsonBody(replaced, ScimUserBody))).displayName).toBe(
        "Ada Lovelace",
      );
    }),
  );

  it.effect(
    "answers a userName change a one-email store refuses with 409 uniqueness, not 500",
    () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeHttpFixture({}, { oneEmailPerUser: true }));
        const created = yield* Effect.promise(() =>
          fx.handler(
            scimReq("POST", "/Users", { token: fx.token, body: { userName: "ada@acme.test" } }),
          ),
        );
        const user = yield* Schema.decodeUnknownEffect(Schema.Struct({ id: Schema.String }))(
          yield* Effect.promise(() => created.json()),
        );

        const renamed = yield* Effect.promise(() =>
          fx.handler(
            scimReq("PATCH", `/Users/${user.id}`, {
              token: fx.token,
              body: {
                schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                Operations: [{ op: "replace", path: "userName", value: "ada.lovelace@acme.test" }],
              },
            }),
          ),
        );
        expect(renamed.status).toBe(409);
        expect(yield* Effect.promise(() => renamed.json())).toMatchObject({
          status: "409",
          scimType: "uniqueness",
        });
      }),
  );

  it.effect("serves the three discovery documents without a token", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() =>
        makeHttpFixture({ baseUrl: "https://app.test/api/auth/scim/v2" }),
      );

      const config = yield* Effect.promise(() =>
        fx.handler(scimReq("GET", "/ServiceProviderConfig")),
      );
      expect(config.status).toBe(200);
      expect(config.headers.get("content-type")).toContain("application/scim+json");
      const configBody = yield* Effect.promise(() =>
        jsonBody(
          config,
          Schema.Struct({
            schemas: Schema.Array(Schema.String),
            patch: Schema.Struct({ supported: Schema.Boolean }),
            bulk: Schema.Struct({ supported: Schema.Boolean }),
            filter: JsonFields,
            authenticationSchemes: Schema.Array(Schema.Struct({ type: Schema.String })),
          }),
        ),
      );
      expect(configBody.schemas).toEqual([
        "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig",
      ]);
      // What is advertised is what is implemented — no aspirational features.
      expect(configBody.patch.supported).toBe(true);
      expect(configBody.bulk.supported).toBe(false);
      expect(configBody.filter).toEqual({ supported: true, maxResults: 100 });
      expect(configBody.authenticationSchemes[0]?.type).toBe("oauthbearertoken");

      const types = yield* Effect.promise(() => fx.handler(scimReq("GET", "/ResourceTypes")));
      expect(types.status).toBe(200);
      const typesBody = yield* Effect.promise(() =>
        jsonBody(
          types,
          ScimListBody(Schema.Struct({ id: Schema.String, endpoint: Schema.String })),
        ),
      );
      expect(typesBody.schemas).toEqual(["urn:ietf:params:scim:api:messages:2.0:ListResponse"]);
      expect(typesBody.Resources.map((resource) => resource.id)).toEqual(["User", "Group"]);
      expect(typesBody.Resources.map((resource) => resource.endpoint)).toEqual([
        "/Users",
        "/Groups",
      ]);

      const schemas = yield* Effect.promise(() => fx.handler(scimReq("GET", "/Schemas")));
      expect(schemas.status).toBe(200);
      const schemasBody = yield* Effect.promise(() =>
        jsonBody(
          schemas,
          ScimListBody(
            Schema.Struct({
              id: Schema.String,
              attributes: Schema.Array(Schema.Struct({ name: Schema.String })),
            }),
          ),
        ),
      );
      expect(schemasBody.Resources.map((resource) => resource.id)).toEqual([
        "urn:ietf:params:scim:schemas:core:2.0:User",
        "urn:ietf:params:scim:schemas:core:2.0:Group",
      ]);
      expect(schemasBody.Resources[0]?.attributes.map((attribute) => attribute.name)).toContain(
        "userName",
      );
    }),
  );
});

const userOf = (fx: Awaited<ReturnType<typeof makeFixture>>, id: string) =>
  Option.getOrUndefined(MutableHashMap.get(fx.usersById, id));

/** The live sessions of `userId`. */
const sessionsOf = (fx: Awaited<ReturnType<typeof makeFixture>>, userId: string) =>
  Array.fromIterable(MutableHashMap.values(fx.sessions)).filter((value) => value.userId === userId);

const failure = async <A, E>(
  fx: Awaited<ReturnType<typeof makeFixture>>,
  effect: Effect.Effect<A, E>,
) => {
  const err = await fx.run(Effect.flip(effect));
  assert.instanceOf(err, ScimError);
  return err;
};

/** Make a member of organization A one of its owners. */
const promote = (fx: Awaited<ReturnType<typeof makeFixture>>, userId: string) => {
  const index = fx.members.findIndex(
    (match) => match.organizationId === ORG_A && match.userId === userId,
  );
  const [member] = fx.members.slice(index, index + 1);
  assert(member !== undefined);
  fx.members.splice(index, 1, { ...member, role: "owner" });
};

describe("ScimService — managed users", () => {
  it.effect("answers an off-domain address alike whether or not another tenant holds it", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      fx.seedUser(ORG_B, "held@b.test");
      const addEmail = (value: string) =>
        failure(
          fx,
          fx.service.patchUser(fx.a.connection, ada.id, [{ op: "add", path: "emails", value }]),
        );

      const held = yield* Effect.promise(() => addEmail("held@b.test"));
      const free = yield* Effect.promise(() => addEmail("free@b.test"));
      expect(held).toMatchObject({ status: 400, scimType: "invalidValue" });
      expect(free).toMatchObject({ status: 400, scimType: "invalidValue" });
      expect(held.message.replace("held", "free")).toBe(free.message);
    }),
  );

  it.effect("stamps the users it creates with the connection and its organization", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      const user = userOf(fx, ada.id);
      assert(user !== undefined);
      expect(ManagedUser.provisionedBy(user)).toEqual(
        Option.some({
          kind: "scim",
          connectionId: fx.a.connection.id,
          organizationId: ORG_A,
        }),
      );
    }),
  );

  it.effect("creates no user with an address off the organization's verified domains", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const offDomain = yield* Effect.promise(() =>
        failure(fx, fx.service.createUser(fx.a.connection, { userName: "ada@evil.test" })),
      );
      expect(offDomain.status).toBe(400);
      expect(offDomain.scimType).toBe("invalidValue");

      const extra = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.createUser(fx.a.connection, {
            userName: "ada@acme.test",
            emails: [{ value: "x@b.test" }],
          }),
        ),
      );
      expect(extra.scimType).toBe("invalidValue");

      // An address with a second @ reads as no address at all.
      const doubled = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.createUser(fx.a.connection, { userName: "ada@evil.test@acme.test" }),
        ),
      );
      expect(doubled.scimType).toBe("invalidValue");
      expect(doubled.message).toMatch(/not a valid email address/);
      expect(MutableHashMap.size(fx.usersById)).toBe(0);

      // A pending claim is no claim.
      const pending = yield* Effect.promise(() => makeFixture({}, { claimAcme: false }));
      pending.seedDomain(ORG_A, "acme.test", "pending");
      const refused = yield* Effect.promise(() =>
        failure(pending, pending.service.createUser(pending.a.connection, ADA)),
      );
      expect(refused.scimType).toBe("invalidValue");
    }),
  );

  it.effect("refuses to rename, re-address or edit a member it does not manage", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      // Eve signed up on another domain and joined A, which does not manage her.
      const eve = fx.seedUser(ORG_A, "eve@other.test");
      const before = userOf(fx, eve);

      const operations: ReadonlyArray<Scim.ScimPatchOperation> = [
        { op: "replace", path: "userName", value: "attacker@acme.test" },
        { op: "add", path: "emails", value: [{ value: "x@acme.test" }] },
        { op: "remove", path: "emails" },
        { op: "replace", path: "displayName", value: "Mallory" },
        { op: "replace", path: "externalId", value: "okta-9" },
      ];
      const refusals = yield* Effect.promise(() =>
        fx.run(
          Effect.forEach(
            operations,
            (operation) => Effect.flip(fx.service.patchUser(fx.a.connection, eve, [operation])),
            { concurrency: 1 },
          ),
        ),
      );
      expect(
        refusals.map((err) => (err instanceof ScimError ? [err.status, err.scimType] : err)),
      ).toEqual(Array.replicate([400, "mutability"], 5));
      const changed = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.replaceUser(fx.a.connection, eve, { userName: "attacker@acme.test" }),
        ),
      );
      expect(changed.scimType).toBe("mutability");

      expect(userOf(fx, eve)).toEqual(before);
      const held = yield* Effect.promise(() => fx.run(fx.identifiers.listByUser(eve)));
      expect(held.map((identifier) => identifier.value)).toEqual(["eve@other.test"]);
    }),
  );

  it.effect("deactivates only the membership of a member it does not manage", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      // Eve signed up on another domain and joined A, which does not manage her.
      const eve = fx.seedUser(ORG_A, "eve@other.test");
      fx.seedOrganization(ORG_A, "viewer");
      yield* Effect.promise(() => fx.run(fx.sessionManager.createSession(eve)));
      const membership = () =>
        fx.members.find((member) => member.organizationId === ORG_A && member.userId === eve);

      const patched = yield* Effect.promise(() =>
        fx.run(
          fx.service.patchUser(fx.a.connection, eve, [
            { op: "replace", path: "active", value: false },
          ]),
        ),
      );
      expect(patched.active).toBe(false);
      expect(membership()).toMatchObject({
        status: "inactive",
        role: "viewer",
        previousRole: "member",
      });
      // The account and its sessions elsewhere are not this tenant's to touch.
      expect(userOf(fx, eve)?.attributes[SCIM_DEACTIVATED_ATTRIBUTE]).toBeUndefined();
      expect(MutableHashMap.size(fx.sessions)).toBe(1);

      // A PUT that restates the profile may flip `active` back.
      const restored = yield* Effect.promise(() =>
        fx.run(
          fx.service.replaceUser(fx.a.connection, eve, {
            userName: "eve@other.test",
            active: true,
          }),
        ),
      );
      expect(restored.active).toBe(true);
      expect(membership()).toMatchObject({ status: "active", role: "member" });
      expect(membership()?.previousRole).toBeUndefined();

      yield* Effect.promise(() => fx.run(fx.service.deactivateUser(fx.a.connection, eve)));
      expect(membership()?.status).toBe("inactive");
      expect(userOf(fx, eve)?.attributes[SCIM_DEACTIVATED_ATTRIBUTE]).toBeUndefined();
    }),
  );

  describe("an organization's last owner", () => {
    it.effect("is not deactivated when the organization does not manage them", () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture());
        const eve = fx.seedUser(ORG_A, "eve@other.test");
        promote(fx, eve);
        // Ada owns it too, but her account is deactivated: she can't act.
        const ada = yield* Effect.promise(() =>
          fx.run(fx.service.createUser(fx.a.connection, ADA)),
        );
        promote(fx, ada.id);
        yield* Effect.promise(() => fx.run(fx.service.deactivateUser(fx.a.connection, ada.id)));

        const statusOf = () => fx.members.find((member) => member.userId === eve)?.status;
        const refused = yield* Effect.promise(() =>
          failure(fx, fx.service.deactivateUser(fx.a.connection, eve)),
        );
        expect(refused).toMatchObject({ status: 409 });
        expect(refused.scimType).toBeUndefined();
        expect(statusOf()).not.toBe("inactive");

        // With another owner who can act, she may go.
        yield* Effect.promise(() =>
          fx.run(
            fx.service.patchUser(fx.a.connection, ada.id, [
              { op: "replace", path: "active", value: true },
            ]),
          ),
        );
        yield* Effect.promise(() => fx.run(fx.service.deactivateUser(fx.a.connection, eve)));
        expect(statusOf()).toBe("inactive");
      }),
    );

    it.effect("is deactivated when the directory manages them", () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture());
        const ada = yield* Effect.promise(() =>
          fx.run(fx.service.createUser(fx.a.connection, ADA)),
        );
        promote(fx, ada.id);
        yield* Effect.promise(() => fx.run(fx.service.deactivateUser(fx.a.connection, ada.id)));
        expect(userOf(fx, ada.id)?.attributes[SCIM_DEACTIVATED_ATTRIBUTE]).toBe(true);
      }),
    );
  });

  it.effect("refuses another organization's provisioned user even when they are a member", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));
      fx.members.push({
        id: "m-b",
        organizationId: ORG_B,
        userId: ada.id,
        role: "member",
        createdAt: DateTime.makeUnsafe(0),
      });

      const err = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.patchUser(fx.b.connection, ada.id, [
            { op: "replace", path: "userName", value: "attacker@evil.test" },
          ]),
        ),
      );
      expect(err.scimType).toBe("mutability");

      yield* Effect.promise(() => fx.run(fx.service.deactivateUser(fx.b.connection, ada.id)));
      expect(userOf(fx, ada.id)?.attributes[SCIM_DEACTIVATED_ATTRIBUTE]).toBeUndefined();
      expect(fx.members.find((member) => member.id === "m-b")?.status).toBe("inactive");
    }),
  );

  it.effect("claims and unclaims only addresses on the verified domains for a managed user", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => makeFixture());
      const ada = yield* Effect.promise(() => fx.run(fx.service.createUser(fx.a.connection, ADA)));

      const add = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "add", path: "emails", value: [{ value: "ada@evil.test" }] },
          ]),
        ),
      );
      expect(add.scimType).toBe("invalidValue");
      const rename = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "replace", path: "userName", value: "ada@evil.test" },
          ]),
        ),
      );
      expect(rename.scimType).toBe("invalidValue");
      const put = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.replaceUser(fx.a.connection, ada.id, {
            userName: "ada@acme.test",
            emails: [{ value: "ada@evil.test" }],
          }),
        ),
      );
      expect(put.scimType).toBe("invalidValue");
      expect(
        Option.isNone(
          yield* Effect.promise(() => fx.run(fx.identifiers.getByValue("email", "ada@evil.test"))),
        ),
      ).toBe(true);

      // An address the user holds off the domains (proved some other way) is
      // never SCIM's to unclaim, by name or by a remove-all.
      const now = yield* DateTime.now;
      yield* Effect.promise(() =>
        fx.run(
          fx.identifiers.create(
            makeIdentifier({
              userId: ada.id,
              type: "email",
              value: "ada@home.test",
              verified: true,
              verifiedAt: now,
              now,
            }),
          ),
        ),
      );
      const named = yield* Effect.promise(() =>
        failure(
          fx,
          fx.service.patchUser(fx.a.connection, ada.id, [
            { op: "remove", path: "emails", value: [{ value: "ada@home.test" }] },
          ]),
        ),
      );
      expect(named.scimType).toBe("invalidValue");
      yield* Effect.promise(() =>
        fx.run(fx.service.patchUser(fx.a.connection, ada.id, [{ op: "remove", path: "emails" }])),
      );
      yield* Effect.promise(() =>
        fx.run(
          fx.service.replaceUser(fx.a.connection, ada.id, {
            userName: "ada@acme.test",
            emails: [],
          }),
        ),
      );
      expect(
        Option.getOrUndefined(
          yield* Effect.promise(() => fx.run(fx.identifiers.getByValue("email", "ada@home.test"))),
        )?.userId,
      ).toBe(ada.id);
    }),
  );

  describe("adopting an unverified sign-up on a verified domain", () => {
    it.effect("proves the address, clears the account and provisions it in place", () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture({}, { passwords: true }));
        const squatter = fx.seedSignUp("ada@acme.test");

        const ada = yield* Effect.promise(() =>
          fx.run(
            fx.service.createUser(fx.a.connection, {
              ...ADA,
              emails: [{ value: "ada@acme.test", primary: true }, { value: "ada.l@acme.test" }],
            }),
          ),
        );

        // The account is adopted, not duplicated.
        expect(ada.id).toBe(squatter);
        expect(MutableHashMap.size(fx.usersById)).toBe(1);
        expect(ada.active).toBe(true);
        expect(ada.externalId).toBe("okta-1");
        // Whoever signed up keeps no way in: no password, no session.
        expect(MutableHashMap.has(fx.passwordHashes, squatter)).toBe(false);
        expect(sessionsOf(fx, squatter)).toEqual([]);
        const held = yield* Effect.promise(() => fx.run(fx.identifiers.listByUser(squatter)));
        expect(
          Array.sort(
            held.map(({ value, verified }) => `${value}:${verified}`),
            Order.String,
          ),
        ).toEqual(["ada.l@acme.test:true", "ada@acme.test:true"]);
        const user = userOf(fx, squatter);
        assert(user !== undefined);
        expect(user.name).toBe("Ada Lovelace");
        expect(ManagedUser.provisionedBy(user)).toEqual(
          Option.some({ kind: "scim", connectionId: fx.a.connection.id, organizationId: ORG_A }),
        );
        expect(fx.members.filter((member) => member.userId === squatter)).toMatchObject([
          { organizationId: ORG_A, status: "active" },
        ]);
      }),
    );

    it.effect("still answers 409 for an address its holder verified", () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture({}, { passwords: true }));
        const owner = fx.seedUser(ORG_B, "ada@acme.test");
        const err = yield* Effect.promise(() =>
          failure(fx, fx.service.createUser(fx.a.connection, ADA)),
        );
        expect(err).toMatchObject({ status: 409, scimType: "uniqueness" });
        expect(fx.members.filter((member) => member.userId === owner)).toHaveLength(1);
      }),
    );

    it.effect("answers 409 and changes nothing without a password store to clear the account", () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture());
        const squatter = fx.seedSignUp("ada@acme.test");
        const err = yield* Effect.promise(() =>
          failure(fx, fx.service.createUser(fx.a.connection, ADA)),
        );
        expect(err).toMatchObject({ status: 409, scimType: "uniqueness" });
        expect(MutableHashMap.has(fx.passwordHashes, squatter)).toBe(true);
        expect(sessionsOf(fx, squatter)).toHaveLength(1);
        expect(fx.members.filter((member) => member.userId === squatter)).toEqual([]);
      }),
    );

    it.effect("answers 409 and changes nothing when another account holds an extra address", () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeFixture({}, { passwords: true }));
        const squatter = fx.seedSignUp("ada@acme.test");
        fx.seedSignUp("other@acme.test");
        const err = yield* Effect.promise(() =>
          failure(
            fx,
            fx.service.createUser(fx.a.connection, {
              userName: "ada@acme.test",
              emails: [{ value: "other@acme.test" }],
            }),
          ),
        );
        expect(err).toMatchObject({ status: 409, scimType: "uniqueness" });
        expect(err.message).toMatch(/other@acme\.test/);
        expect(MutableHashMap.has(fx.passwordHashes, squatter)).toBe(true);
        expect(sessionsOf(fx, squatter)).toHaveLength(1);
        const held = yield* Effect.promise(() => fx.run(fx.identifiers.listByUser(squatter)));
        expect(held.map((identifier) => identifier.verified)).toEqual([false]);
      }),
    );
  });
});

const CreatedBody = Schema.Struct({ id: Schema.String });

const patchOf = (...Operations: ReadonlyArray<Types.JsonObject>): Types.JsonObject => ({
  schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  Operations,
});
describe("mutated SCIM requests", () => {
  it.live(
    "reach no other organization's users, and never fail the server",
    () =>
      Effect.gen(function* () {
        const fx = yield* Effect.promise(() => makeHttpFixture());
        fx.seedDomain(ORG_B, "bee.test");
        const send = (method: string, path: string, body?: Schema.Json, token = fx.token) =>
          Effect.promise(() =>
            fx.handler(scimReq(method, path, { token, ...definedKeys({ body }) })),
          );
        const createdBy = Effect.fn("createdBy")(function* (token: string, userName: string) {
          const response = yield* send("POST", "/Users", { ...ADA, userName }, token);

          expect(response.status).toBe(201);
          return (yield* Effect.promise(() => jsonBody(response, CreatedBody))).id;
        });
        const ada = yield* createdBy(fx.token, "ada@acme.test");
        const bob = yield* createdBy(fx.otherToken, "bob@bee.test");
        const groupResponse = yield* send("POST", "/Groups", {
          schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
          displayName: "Engineering",
          members: [{ value: ada }],
        });
        const group = yield* Effect.promise(() => jsonBody(groupResponse, CreatedBody));
        const readBob = Effect.flatMap(
          send("GET", `/Users/${bob}`, undefined, fx.otherToken),
          (response) => Effect.promise(() => response.text()),
        );
        const before = yield* readBob;
        const contained = Effect.fn("contained")(function* (response: Response) {
          const text = yield* Effect.promise(() => response.text());

          const disclosed = response.ok && text.includes(bob);
          return response.status < 500 && !disclosed && (yield* readBob) === before;
        });

        const users: readonly [Types.JsonObject, Types.JsonObject] = [
          { ...ADA, userName: "new@acme.test", emails: [{ value: "bob@bee.test" }] },
          { ...ADA, active: true },
        ];
        const userPatches = [
          patchOf({ op: "Add", path: 'emails[type eq "work"].value', value: "a@acme.test" }),
          patchOf({ op: "replace", value: { "name.givenName": "Ada", active: "true" } }),
          patchOf({ op: "replace", path: "userName", value: "bob@bee.test" }),
        ] as const;
        const groupPatches = [
          patchOf({ op: "add", path: "members", value: [{ value: ada }, { value: bob }] }),
          patchOf({ op: "remove", path: `members[value eq "${bob}"]` }),
          patchOf({ op: "replace", path: "displayName", value: "Sales" }),
        ] as const;
        const check = (method: string, path: string) => (mutant: Schema.Json) =>
          Effect.flatMap(send(method, path, mutant), contained);
        expect(yield* failingJsonSeeds(users, check("POST", "/Users"))).toEqual([]);
        expect(yield* failingJsonSeeds(users, check("PUT", `/Users/${ada}`))).toEqual([]);
        expect(yield* failingJsonSeeds(userPatches, check("PATCH", `/Users/${ada}`))).toEqual([]);
        expect(
          yield* failingJsonSeeds(groupPatches, check("PATCH", `/Groups/${group.id}`)),
        ).toEqual([]);
        expect(
          yield* failingSeeds(['userName eq "bob@bee.test"', `id eq "${bob}"`], (filter) =>
            Effect.flatMap(
              send("GET", `/Users?${new URLSearchParams({ filter }).toString()}`),
              contained,
            ),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});
