import { memoryJwtKeyStore, memoryUserUpdates } from "../testing/MemoryStores.ts";
import { sha256Hex } from "../testing/Sha256.ts";
import { testRootSecretLayer } from "../testing/RootSecret.ts";
import { API_KEY_CREATE_SCOPE } from "../DeviceAuthorization.ts";
import { assert, describe, it, expect } from "vite-plus/test";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { testVerifyJws } from "../testing/TestJws.ts";
import { type AuthServices } from "./HttpServer.ts";
import * as HttpServer from "./HttpServer.ts";
import { MAX_ATTRIBUTES_BYTES, MAX_NAME_LENGTH } from "./HttpApiSchema.ts";
import { SessionStore } from "../SessionStore.ts";
import { UserStore } from "../UserStore.ts";
import { SessionService } from "../SessionService.ts";
import { UserServiceStore, UserService } from "../User.ts";
import { Hooks } from "../Hooks.ts";
import { AuthLifecycleService } from "../AuthLifecycle.ts";
import { EmailPasswordService, EmailPasswordStore } from "../email/EmailPassword.ts";
import { PasswordHasher } from "../password/Password.ts";
import { EmailVerificationService } from "../email/EmailVerification.ts";
import { PasswordResetService, PasswordResetUserStore } from "../password/PasswordReset.ts";
import {
  organizationStores,
  type Organization,
  type Member,
  type Invitation,
  type InvitationDelivery,
  type Team,
  type TeamMember,
  type OrgRole,
  MembershipService,
} from "../Organization.ts";
import { AdminUserStore, AdminService, type AdminConfig } from "../Admin.ts";
import { ApiKeyStore, type ApiKey, ApiKeyService } from "../ApiKey.ts";
import { JwtKeyStore, type JwtKeyPair, JwtService } from "../Jwt.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "../Identifier.ts";
import { RateLimiter, RateLimitStore, type RateLimitEntry } from "../RateLimit.ts";
import type * as Types from "../Types.ts";
import { provisionedByAttributes } from "../ManagedUser.ts";
import * as OrganizationModule from "../Organization.ts";
import { memoryApiKeyStore, memoryRateLimitStore } from "../testing/MemoryStores.ts";
import { expectSpecJson } from "../testing/WireFormat.ts";
import { memorySessionStore } from "../testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { asSameOriginBrowser } from "../testing/SameOriginBrowser.ts";

const HOUR = 60 * 60 * 1000;

/**
 * Build a handler wired with real org/admin/api-key/jwt services + in-memory
 * stores; `admin`, when given, replaces the `AdminService`'s config.
 */
const makeFixture = (
  admin?: AdminConfig,
  clientHiddenAttributes?: ReadonlyArray<string>,
  options: {
    readonly invitationResendCooldown?: number;
    readonly apiKeyClientAttributes?: ReadonlyArray<HttpServer.ApiKeyAuthorityAttribute>;
    /** Mount organizations and members alone: no teams, roles or invitations. */
    readonly organizationsOnly?: boolean;
  } = {},
) => {
  const usersById = MutableHashMap.empty<string, Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const sessions = MutableHashMap.empty<string, Types.Session>();
  const orgs = MutableHashMap.empty<string, Organization>();
  const members: Member[] = [];
  const invitations = MutableHashMap.empty<string, Invitation>();
  const teams = MutableHashMap.empty<string, Team>();
  const teamMembers: TeamMember[] = [];
  const removeTeamMembers = (teamId: string): void => {
    const kept = teamMembers.filter((teamMember) => teamMember.teamId !== teamId);
    teamMembers.splice(0, teamMembers.length, ...kept);
  };
  const orgRoles = MutableHashMap.empty<string, OrgRole>();
  const apiKeys = MutableHashMap.empty<string, ApiKey>();
  const jwtKeys: JwtKeyPair[] = [];

  const seedUser = (
    id: string,
    email: string,
    attributes: Types.Attributes = {},
    verified = true,
  ) => {
    const now = DateTime.nowUnsafe();
    const user: Types.User = {
      id,
      createdAt: now,
      updatedAt: now,
      attributes,
    };
    MutableHashMap.set(usersById, id, user);
    // The login handle lives in the identifier store (verified email, unless
    // the test asks otherwise).
    const identifier = makeIdentifier({
      userId: id,
      type: "email",
      value: email,
      verified,
      ...(verified && { verifiedAt: now }),
      now,
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
    return user;
  };

  const makeSession = (
    userId: string,
    attributes: Types.Attributes = {},
    signedInMinutesAgo = 0,
  ): string => {
    const rawToken = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(16))).toString(
      "hex",
    );
    const tokenHash = sha256Hex(rawToken);
    const now = DateTime.nowUnsafe();
    MutableHashMap.set(sessions, tokenHash, {
      id: tokenHash,
      userId,
      expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: HOUR }),
      createdAt: DateTime.subtract(DateTime.nowUnsafe(), { minutes: signedInMinutesAgo }),
      lastActivityAt: now,
      attributes,
    });
    return rawToken;
  };

  const userStore = {
    get: (userId: string) => Effect.sync(() => MutableHashMap.get(usersById, userId)),
  };

  const userServiceStore = {
    get: userStore.get,
    update: (user: Types.User) =>
      Effect.sync(() => {
        MutableHashMap.set(usersById, user.id, user);
        return user;
      }),
    ...memoryUserUpdates(usersById),
    delete: (userId: string) => Effect.sync(() => void MutableHashMap.remove(usersById, userId)),
  };

  const sessionStore: typeof SessionStore.Service = {
    create: (session: Types.Session) =>
      Effect.sync(() => {
        MutableHashMap.set(sessions, session.id, session);
        return session;
      }),
    get: (sessionId: string) => Effect.sync(() => MutableHashMap.get(sessions, sessionId)),
    update: (session: Types.Session) =>
      Effect.sync(() => {
        MutableHashMap.set(sessions, session.id, session);
        return session;
      }),
    setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
      memorySessionStore(sessions).setAttributes(sessionId, update),
    touch: (sessionId: string, touch: SessionTouch) =>
      memorySessionStore(sessions).touch(sessionId, touch),
    delete: (sessionId: string) =>
      Effect.sync(() => void MutableHashMap.remove(sessions, sessionId)),
    deleteByUserId: (userId: string) =>
      Effect.sync(() => {
        MutableHashMap.forEach(sessions, (session, id) => {
          if (session.userId === userId) MutableHashMap.remove(sessions, id);
        });
      }),
    listByUserId: (userId: string) =>
      Effect.sync(() =>
        Array.fromIterable(MutableHashMap.values(sessions)).filter(
          (value) => value.userId === userId,
        ),
      ),
  };

  const orgStore = {
    createOrganization: (organization: Organization) =>
      Effect.sync(() => (MutableHashMap.set(orgs, organization.id, organization), organization)),
    getOrganizationById: (id: string) => Effect.succeed(MutableHashMap.get(orgs, id)),
    getOrganizationBySlug: (slug: string) =>
      Effect.succeed(Array.findFirst(MutableHashMap.values(orgs), (value) => value.slug === slug)),
    updateOrganization: (organization: Organization) =>
      Effect.sync(() => (MutableHashMap.set(orgs, organization.id, organization), organization)),
    deleteOrganization: (id: string) =>
      Effect.sync(() => {
        MutableHashMap.remove(orgs, id);
        MutableHashMap.forEach(orgRoles, (orgRole, key) => {
          if (orgRole.organizationId === id) MutableHashMap.remove(orgRoles, key);
        });
        MutableHashMap.forEach(teams, (team, teamId) => {
          if (team.organizationId !== id) return;
          MutableHashMap.remove(teams, teamId);
          removeTeamMembers(teamId);
        });
      }),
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
    updateMember: (member: Member) =>
      Effect.sync(() => {
        const index = members.findIndex((item) => item.id === member.id);
        if (index >= 0) members[index] = member;
        return member;
      }),
    deleteMember: (memberId: string) =>
      Effect.sync(() => {
        const index = members.findIndex((member) => member.id === memberId);
        if (index >= 0) members.splice(index, 1);
      }),
    listMembersByOrganization: (organizationId: string) =>
      Effect.succeed(members.filter((member) => member.organizationId === organizationId)),
    listMembersByUser: (userId: string) =>
      Effect.succeed(members.filter((member) => member.userId === userId)),
    countMembersByOrganization: (organizationId: string) =>
      Effect.succeed(members.filter((member) => member.organizationId === organizationId).length),
    createInvitation: (inv: Invitation) =>
      Effect.sync(() => (MutableHashMap.set(invitations, inv.id, inv), inv)),
    getInvitation: (id: string) => Effect.succeed(MutableHashMap.get(invitations, id)),
    updateInvitation: (inv: Invitation) =>
      Effect.sync(() => (MutableHashMap.set(invitations, inv.id, inv), inv)),
    listInvitationsByOrganization: (organizationId: string) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(invitations)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    listInvitationsByEmail: (email: string) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(invitations)).filter(
          (value) => value.email === email,
        ),
      ),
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
        removeTeamMembers(teamId);
      }),
    listTeams: (organizationId: string) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(teams)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    addTeamMember: (teamMember: TeamMember) =>
      Effect.sync(() => (teamMembers.push(teamMember), teamMember)),
    getTeamMemberById: (teamMemberId: string) =>
      Effect.succeed(Array.findFirst(teamMembers, (teamMember) => teamMember.id === teamMemberId)),
    removeTeamMember: (teamId: string, userId: string) =>
      Effect.sync(() => {
        const index = teamMembers.findIndex(
          (teamMember) => teamMember.teamId === teamId && teamMember.userId === userId,
        );
        if (index >= 0) teamMembers.splice(index, 1);
      }),
    listTeamMembers: (teamId: string) =>
      Effect.succeed(teamMembers.filter((teamMember) => teamMember.teamId === teamId)),
    listTeamsForMember: (organizationId: string, userId: string) =>
      Effect.succeed(
        teamMembers
          .filter((teamMember) => teamMember.userId === userId)
          .map((teamMember) => Option.getOrUndefined(MutableHashMap.get(teams, teamMember.teamId)))
          .filter(
            (team): team is Team => team !== undefined && team.organizationId === organizationId,
          ),
      ),
    upsertOrgRole: (orgRole: OrgRole) =>
      Effect.sync(
        () => (
          MutableHashMap.set(orgRoles, `${orgRole.organizationId} ${orgRole.role}`, orgRole),
          orgRole
        ),
      ),
    getOrgRole: (organizationId: string, role: string) =>
      Effect.succeed(MutableHashMap.get(orgRoles, `${organizationId} ${role}`)),
    getOrgRoleById: (orgRoleId: string) =>
      Effect.succeed(
        Array.findFirst(MutableHashMap.values(orgRoles), (value) => value.id === orgRoleId),
      ),
    listOrgRoles: (organizationId: string) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(orgRoles)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    deleteOrgRole: (organizationId: string, role: string) =>
      Effect.sync(() => void MutableHashMap.remove(orgRoles, `${organizationId} ${role}`)),
  };

  const adminUserStore = {
    listUsers: (query: { limit?: number; offset?: number; searchEmail?: string }) =>
      Effect.sync(() => {
        let all = Array.fromIterable(MutableHashMap.values(usersById));
        if (query.searchEmail !== undefined) {
          // Emails live in the identifier store now; search resolves through it.
          const needle = query.searchEmail.toLowerCase();
          const matching = MutableHashSet.fromIterable(
            Array.fromIterable(MutableHashMap.values(identifierRecords))
              .filter(
                (value) => value.type === "email" && value.value.toLowerCase().includes(needle),
              )
              .map((item) => item.userId),
          );
          all = all.filter((input) => MutableHashSet.has(matching, input.id));
        }
        const total = all.length;
        const offset = query.offset ?? 0;
        const limit = query.limit ?? all.length;
        return { users: all.slice(offset, offset + limit), total };
      }),

    createUser: (input: { name?: string; image?: string; attributes?: Types.Attributes }) =>
      Effect.sync(() => {
        const id = `created-${DateTime.toEpochMillis(DateTime.nowUnsafe())}`;
        const user: Types.User = {
          id,
          ...(input.name !== undefined && { name: input.name }),
          ...(input.image !== undefined && { image: input.image }),
          createdAt: DateTime.nowUnsafe(),
          updatedAt: DateTime.nowUnsafe(),
          attributes: input.attributes ?? {},
        };
        MutableHashMap.set(usersById, id, user);
        return { user, created: true };
      }),

    setPasswordHash: (_userId: string, _hash: string) => Effect.void,
  };

  const apiKeyStore = memoryApiKeyStore(apiKeys);

  const jwtKeyStore = memoryJwtKeyStore(jwtKeys);

  // In-memory RateLimitStore: ApiKeyService resolves RateLimiter at construction
  // time even though these tests never exercise rate-limited paths.
  const rateLimitEntries = MutableHashMap.empty<string, RateLimitEntry>();
  const rateLimitStore = {
    get: (key: string) => Effect.sync(() => MutableHashMap.get(rateLimitEntries, key)),
    set: (key: string, entry: RateLimitEntry, _ttl: number) =>
      Effect.sync(() => void MutableHashMap.set(rateLimitEntries, key, entry)),
    takeToken: memoryRateLimitStore().takeToken,
    increment: (key: string, ttl: number) =>
      // Starts a new window when there is none or it has expired, as the
      // RateLimitStore contract requires.
      Effect.flatMap(Clock.currentTimeMillis, (now) =>
        Effect.sync(() => {
          const entry = Option.getOrUndefined(MutableHashMap.get(rateLimitEntries, key));
          const next: RateLimitEntry =
            entry === undefined || now >= entry.resetAt
              ? { key, count: 1, resetAt: now + ttl * 1000 }
              : { ...entry, count: entry.count + 1 };
          MutableHashMap.set(rateLimitEntries, key, next);
          return next.count;
        }),
      ),
    delete: (key: string) => Effect.sync(() => void MutableHashMap.remove(rateLimitEntries, key)),
  };

  // Stage 0: raw stores + Hooks + dummy layers for AuthServices members these
  // tests never exercise.
  // SAFETY: the `undefined` services complete `AuthServices` for `HttpServer.make`;
  // the org/admin/api-key/jwt handlers these tests drive never touch them.
  const storesLayer = Layer.mergeAll(
    Layer.succeed(SessionStore)(sessionStore),
    Layer.succeed(UserStore)(userStore),
    Layer.succeed(UserServiceStore)(userServiceStore),
    Layer.succeedContext(organizationStores(orgStore)),
    Layer.succeed(AdminUserStore)(adminUserStore),
    Layer.succeed(ApiKeyStore)(apiKeyStore),
    Layer.succeed(JwtKeyStore)(jwtKeyStore),
    Layer.succeed(RateLimitStore)(rateLimitStore),
    Layer.succeed(IdentifierStore)(memoryIdentifierStore(identifierRecords)),
    Hooks.Default,
    Layer.mock(AuthLifecycleService, {}),
    Layer.mock(EmailPasswordService, {}),
    Layer.mock(EmailPasswordStore, {}),
    Layer.mock(PasswordHasher, { algorithm: "unused" }),
    Layer.mock(EmailVerificationService, {}),
    Layer.mock(PasswordResetService, {}),
    Layer.mock(PasswordResetUserStore, {}),
  );

  // Stage 1: services whose construction-time deps are all raw stores.
  const sessionServiceLayer = SessionService.layer({
    sessionExpiresIn: { activePeriod: HOUR, idlePeriod: HOUR },
  }).pipe(Layer.provide(storesLayer));
  const userServiceLayer = UserService.layer().pipe(Layer.provide(storesLayer));
  const rateLimiterLayer = RateLimiter.layer().pipe(Layer.provide(storesLayer));

  const stage1 = Layer.mergeAll(
    storesLayer,
    testRootSecretLayer,
    sessionServiceLayer,
    userServiceLayer,
    rateLimiterLayer,
  );

  // Stage 2: services that depend on stage-1 services (SessionService, etc.).
  // Invitations the server "emailed", with their secret tokens (newest last).
  const sentInvitations: InvitationDelivery[] = [];
  // `addMember` takes only a user the organization manages, so this fixture's
  // service stamps each user it adds (except the `unmanaged` ids) as
  // provisioned by the organization first.
  const unmanaged = MutableHashSet.empty<string>();
  const stampManaged = (userId: string, organizationId: string) =>
    Effect.sync(() =>
      Option.map(MutableHashMap.get(usersById, userId), (user) =>
        MutableHashSet.has(unmanaged, userId)
          ? undefined
          : MutableHashMap.set(usersById, userId, {
              ...user,
              attributes: {
                ...user.attributes,
                ...provisionedByAttributes({
                  kind: "scim",
                  connectionId: "scim-1",
                  organizationId,
                }),
              },
            }),
      ),
    );
  const organizationConfig: OrganizationModule.OrganizationConfig = {
    sendInvitationEmail: (delivery) => Effect.sync(() => void sentInvitations.push(delivery)),
    invitationResendCooldown: options.invitationResendCooldown ?? 0,
  };
  const mountedOrganizations =
    options.organizationsOnly === true
      ? OrganizationModule.OrganizationService.layer(organizationConfig).pipe(
          Layer.provideMerge(MembershipService.layer(organizationConfig)),
        )
      : OrganizationModule.layer(organizationConfig);
  // `addMember` takes only managed users: stamp whoever it adds as one.
  const organizationServiceLayer = Layer.effect(
    MembershipService,
    Effect.map(MembershipService, (service): typeof MembershipService.Service => ({
      ...service,
      addMember: (actorId, organizationId, userId, role) =>
        Effect.andThen(
          stampManaged(userId, organizationId),
          service.addMember(actorId, organizationId, userId, role),
        ),
    })),
  ).pipe(Layer.provideMerge(mountedOrganizations), Layer.provide(stage1));
  const adminServiceLayer = AdminService.layer({ adminRoles: ["admin"] }).pipe(
    Layer.provide(stage1),
  );
  const apiKeyServiceLayer = ApiKeyService.layer().pipe(Layer.provide(stage1));
  const jwtServiceLayer = JwtService.layer({ issuer: "https://auth.test" }).pipe(
    Layer.provide(stage1),
  );

  const services: Layer.Layer<AuthServices> = Layer.mergeAll(
    stage1,
    organizationServiceLayer,
    admin === undefined ? adminServiceLayer : AdminService.layer(admin).pipe(Layer.provide(stage1)),
    apiKeyServiceLayer,
    jwtServiceLayer,
  );
  const { handler } = HttpServer.make({
    services,
    cookie: { secure: false },
    ipRateLimit: false,
    ...(clientHiddenAttributes !== undefined && { clientHiddenAttributes }),
    ...(options.apiKeyClientAttributes !== undefined && {
      apiKeyClientAttributes: options.apiKeyClientAttributes,
    }),
  });

  /** The token the invitation's latest email carried. */
  const tokenFor = (invitationId: string): string =>
    Option.match(
      Array.findLast(sentInvitations, (sent) => sent.invitation.id === invitationId),
      { onNone: () => assert.fail(`no email for ${invitationId}`), onSome: (sent) => sent.token },
    );

  return {
    handler: asSameOriginBrowser(handler),
    seedUser,
    makeSession,
    sessions,
    members,
    invitations,
    tokenFor,
    unmanaged,
    sentInvitations,
  };
};

/** A JSON request body, as the wire carries it. */
const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** A JSON response body, decoded against the shape the test reads from it. */
const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

// Same raw session token, delivered as `Authorization: Bearer` instead of
// the cookie. The carrier never decides the credential class: the session does.
const apiReqBearer = (path: string, body: Schema.Json, sessionId: string): Request =>
  new Request(`http://test${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/vnd.api+json",
      authorization: `Bearer ${sessionId}`,
    },
    body: toJson(body),
  });

const req = (method: string, path: string, sessionId?: string, body?: Schema.Json): Request =>
  new Request(`http://test${path}`, {
    method,
    headers: {
      ...definedKeys({ "content-type": body !== undefined ? "application/json" : undefined }),
      ...definedKeys({
        cookie: sessionId !== undefined ? `conduit_session=${sessionId}` : undefined,
      }),
    },
    ...definedKeys({ body: body !== undefined ? toJson(body) : undefined }),
  });

/** A JSON:API request (`application/vnd.api+json`), signed in as `sessionId` when given. */
const apiReq = (method: string, path: string, body?: Schema.Json, sessionId?: string): Request =>
  new Request(`http://test${path}`, {
    method,
    headers: {
      ...definedKeys({
        "content-type": body !== undefined ? "application/vnd.api+json" : undefined,
      }),
      ...definedKeys({
        cookie: sessionId !== undefined ? `conduit_session=${sessionId}` : undefined,
      }),
    },
    ...definedKeys({ body: body !== undefined ? toJson(body) : undefined }),
  });

/** One JSON:API resource object, read for its id and the attributes a test names. */
const resourceBody = <F extends Schema.Struct.Fields>(attributes: F) =>
  Schema.Struct({
    data: Schema.Struct({ id: Schema.String, attributes: Schema.Struct(attributes) }),
  });

/** A JSON:API collection, read for each resource's id and the attributes a test names. */
const collectionBody = <F extends Schema.Struct.Fields>(attributes: F) =>
  Schema.Struct({
    data: Schema.Array(Schema.Struct({ id: Schema.String, attributes: Schema.Struct(attributes) })),
  });

/** A response's status and raw body, to compare two refusals byte for byte. */
const statusAndBody = async (res: Response) => ({ status: res.status, body: await res.text() });

/**
 * The `403` body an id that names no record gets, after checking that every
 * other request gets exactly it, status and body.
 */
const sameRefusal = async (
  fx: { readonly handler: (request: Request) => Promise<Response> },
  unknown: Request,
  others: ReadonlyArray<Request>,
) => {
  const expected = await statusAndBody(await fx.handler(unknown));
  expect(expected.status).toBe(403);
  const answers = await Promise.all(
    others.map(async (request) => statusAndBody(await fx.handler(request))),
  );
  expect(answers).toEqual(others.map(() => expected));
  return expected.body;
};

/** `POST /organizations` as `sessionId`; answers the new organization's id. */
const createOrganization = async (
  fx: ReturnType<typeof makeFixture>,
  sessionId: string,
  name = "Acme",
  slug = "acme",
): Promise<{ readonly id: string }> => {
  const created = await fx.handler(
    apiReq(
      "POST",
      "/organizations",
      { data: { type: "organizations", attributes: { name, slug } } },
      sessionId,
    ),
  );
  expect(created.status).toBe(201);
  return (await jsonBody(created, resourceBody({}))).data;
};

/** `POST /organizations/:id/members` as `sessionId`; answers the response. */
const addMemberRequest = (
  organizationId: string,
  userId: string,
  role: string,
  sessionId: string,
) =>
  apiReq(
    "POST",
    `/organizations/${organizationId}/members`,
    {
      data: {
        type: "organization-members",
        attributes: { role },
        relationships: { user: { data: { type: "users", id: userId } } },
      },
    },
    sessionId,
  );

/** `PATCH /organization-members/:id` with `attributes`, as `sessionId`. */
const patchMember = (memberId: string, attributes: Schema.Json, sessionId: string) =>
  apiReq(
    "PATCH",
    `/organization-members/${memberId}`,
    { data: { type: "organization-members", id: memberId, attributes } },
    sessionId,
  );

/** `PATCH /invitations/:id` to `status`, as `sessionId`, presenting `token` when given. */
const transitionInvitation = (
  invitationId: string,
  status: string,
  sessionId: string,
  token?: string,
) =>
  apiReq(
    "PATCH",
    `/invitations/${invitationId}`,
    {
      data: {
        type: "invitations",
        id: invitationId,
        attributes: token === undefined ? { status } : { status, token },
      },
    },
    sessionId,
  );

/** The `status` attributes of an `invitations` resource response. */
const invitationStatus = async (res: Response) =>
  (await jsonBody(res, resourceBody({ status: Schema.String }))).data.attributes;

const MemberBody = resourceBody({
  role: Schema.String,
  status: Schema.String,
  previousRole: Schema.optionalKey(Schema.String),
});

/** A linkage to one resource, as a relationship's `data`. */
const Linkage = Schema.Struct({ data: Schema.Struct({ type: Schema.String, id: Schema.String }) });

/** One resource read for its id alone. */
const IdData = Schema.Struct({ data: Schema.Struct({ id: Schema.String }) });

/** A team, a role or a domain: its attributes, and the organization it belongs to. */
const OwnedBody = Schema.Struct({
  data: Schema.Struct({
    id: Schema.String,
    attributes: Schema.Struct({ name: Schema.optionalKey(Schema.String) }),
    relationships: Schema.Struct({ organization: Linkage }),
  }),
});

/** A `team-members` resource: its team and user. */
const TeamMemberBody = Schema.Struct({
  data: Schema.Struct({
    id: Schema.String,
    relationships: Schema.Struct({ team: Linkage, user: Linkage }),
  }),
});

/** `POST /organizations/:id/teams` as `sessionId`. */
const createTeamRequest = (organizationId: string, name: string, sessionId: string) =>
  apiReq(
    "POST",
    `/organizations/${organizationId}/teams`,
    { data: { type: "teams", attributes: { name } } },
    sessionId,
  );

/** `POST /organizations/:id/roles` as `sessionId`. */
const createRoleRequest = (
  organizationId: string,
  role: string,
  permissions: ReadonlyArray<string>,
  sessionId: string,
) =>
  apiReq(
    "POST",
    `/organizations/${organizationId}/roles`,
    { data: { type: "organization-roles", attributes: { role, permissions: [...permissions] } } },
    sessionId,
  );

/** `PATCH /organization-roles/:id` with `attributes`, as `sessionId`. */
const patchRole = (roleId: string, attributes: Schema.Json, sessionId: string) =>
  apiReq(
    "PATCH",
    `/organization-roles/${roleId}`,
    { data: { type: "organization-roles", id: roleId, attributes } },
    sessionId,
  );

/** The requests by id: each takes the id and the caller's session. */
type ByIdRequest = (id: string, sessionId: string) => Request;

/** `POST /teams/:id/members` adding user `staff`, as `sessionId`. */
const addToTeam: ByIdRequest = (teamId, sessionId) =>
  apiReq(
    "POST",
    `/teams/${teamId}/members`,
    {
      data: {
        type: "team-members",
        relationships: { user: { data: { type: "users", id: "staff" } } },
      },
    },
    sessionId,
  );

/** `DELETE <path>/:id`. */
const removeById =
  (path: string): ByIdRequest =>
  (id, sessionId) =>
    apiReq("DELETE", `${path}/${id}`, undefined, sessionId);

/** `GET` of the path `path` builds from the id. */
const readById =
  (path: (id: string) => string): ByIdRequest =>
  (id, sessionId) =>
    apiReq("GET", path(id), undefined, sessionId);

/** The start of the refusal an operation needing `permission` answers. */
const missing = (permission: string) => `Missing permission '${permission}'`;

const memberPatch: ByIdRequest = (id, sessionId) => patchMember(id, { role: "member" }, sessionId);
const emptyMemberPatch: ByIdRequest = (id, sessionId) => patchMember(id, {}, sessionId);
const rolePatch: ByIdRequest = (id, sessionId) => patchRole(id, { permissions: [] }, sessionId);
const teamPatch: ByIdRequest = (id, sessionId) =>
  apiReq("PATCH", `/teams/${id}`, { data: { type: "teams", id, attributes: {} } }, sessionId);
const cancelInvitation: ByIdRequest = (id, sessionId) =>
  transitionInvitation(id, "canceled", sessionId);
const deliverInvitation: ByIdRequest = (id, sessionId) =>
  apiReq("POST", `/invitations/${id}/deliveries`, undefined, sessionId);

describe("HTTP organization endpoints", () => {
  it("answers 404 for the services an app leaves out, and serves the rest", async () => {
    const fx = makeFixture(undefined, undefined, { organizationsOnly: true });
    fx.seedUser("u1", "owner@test.com");
    const sid = fx.makeSession("u1");
    const org = await createOrganization(fx, sid);
    const statusOf = async (path: string) =>
      (await fx.handler(apiReq("GET", `/organizations/${org.id}${path}`, undefined, sid))).status;

    expect(await statusOf("")).toBe(200);
    expect(await statusOf("/members")).toBe(200);
    expect(await statusOf("/teams")).toBe(404);
    expect(await statusOf("/roles")).toBe(404);
    expect(await statusOf("/invitations")).toBe(404);
    expect(await statusOf("/domains")).toBe(404);
  });

  it("refuses an oversized name or metadata bag with 400 and creates nothing", async () => {
    const fx = makeFixture();
    fx.seedUser("u1", "owner@test.com");
    const sid = fx.makeSession("u1");
    const create = (attributes: Types.Attributes) =>
      fx.handler(
        apiReq("POST", "/organizations", { data: { type: "organizations", attributes } }, sid),
      );

    expect((await create({ name: "x".repeat(MAX_NAME_LENGTH + 1), slug: "a" })).status).toBe(400);
    const metadata = { notes: "m".repeat(MAX_ATTRIBUTES_BYTES) };
    expect((await create({ name: "Acme", slug: "acme", metadata })).status).toBe(400);
    const list = await fx.handler(apiReq("GET", "/organizations", undefined, sid));
    expect((await jsonBody(list, collectionBody({}))).data).toEqual([]);

    const created = await create({ name: "Acme", slug: "acme", metadata: { notes: "small" } });
    expect(created.status).toBe(201);
    const id = (await jsonBody(created, resourceBody({}))).data.id;
    const patched = await fx.handler(
      apiReq(
        "PATCH",
        `/organizations/${id}`,
        { data: { type: "organizations", id, attributes: { metadata } } },
        sid,
      ),
    );
    expect(patched.status).toBe(400);
  });

  it("adds only managed users, lets a member leave, and answers a resend too soon with 429", async () => {
    const fx = makeFixture(undefined, undefined, { invitationResendCooldown: 60_000 });
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("staff", "staff@test.com");
    fx.seedUser("outsider", "outsider@test.com");
    MutableHashSet.add(fx.unmanaged, "outsider");
    const ownerSid = fx.makeSession("owner");
    const staffSid = fx.makeSession("staff");
    const org = await createOrganization(fx, ownerSid);

    const outsider = await fx.handler(addMemberRequest(org.id, "outsider", "member", ownerSid));
    expect(outsider.status).toBe(403);
    const ghost = await fx.handler(addMemberRequest(org.id, "ghost", "member", ownerSid));
    expect(await statusAndBody(ghost)).toEqual(
      await statusAndBody(
        await fx.handler(addMemberRequest(org.id, "outsider", "member", ownerSid)),
      ),
    );

    // `member` holds no `member:delete`; deleting your own membership is leaving.
    const added = await fx.handler(addMemberRequest(org.id, "staff", "member", ownerSid));
    const member = (await jsonBody(added, MemberBody)).data;
    const left = await fx.handler(
      apiReq("DELETE", `/organization-members/${member.id}`, undefined, staffSid),
    );
    expect(left.status).toBe(204);
    expect(fx.members.map((match) => match.userId)).toEqual(["owner"]);
    const ownerMember = fx.members.find((match) => match.userId === "owner");
    assert(ownerMember !== undefined, "the owner is a member");
    const lastOwner = await fx.handler(
      apiReq("DELETE", `/organization-members/${ownerMember.id}`, undefined, ownerSid),
    );
    expect(lastOwner.status).toBe(403);

    const invited = await fx.handler(
      apiReq(
        "POST",
        `/organizations/${org.id}/invitations`,
        { data: { type: "invitations", attributes: { email: "new@test.com", role: "member" } } },
        ownerSid,
      ),
    );
    const invitationId = (await jsonBody(invited, resourceBody({ status: Schema.String }))).data.id;
    const tooSoon = await fx.handler(deliverInvitation(invitationId, ownerSid));
    expect(tooSoon.status).toBe(429);
    expect(fx.sentInvitations).toHaveLength(1);
  });

  it("runs a full organization lifecycle", async () => {
    const fx = makeFixture();
    fx.seedUser("u1", "owner@test.com");
    const sid = fx.makeSession("u1");

    // Create.
    const created = await fx.handler(
      apiReq(
        "POST",
        "/organizations",
        { data: { type: "organizations", attributes: { name: "Acme", slug: "acme" } } },
        sid,
      ),
    );
    expect(created.status).toBe(201);
    expect(created.headers.get("content-type")).toContain("application/vnd.api+json");
    const org = (
      await jsonBody(
        created,
        resourceBody({
          slug: Schema.String,
          defaultRole: Schema.String,
          jitProvisioning: Schema.Boolean,
        }),
      )
    ).data;
    expect(org.attributes).toEqual({ slug: "acme", defaultRole: "member", jitProvisioning: false });

    // Read it back, and its members: the creator, as an owner.
    const read = await fx.handler(apiReq("GET", `/organizations/${org.id}`, undefined, sid));
    expect((await jsonBody(read, resourceBody({ name: Schema.String }))).data.attributes.name).toBe(
      "Acme",
    );
    const members = await fx.handler(
      apiReq("GET", `/organizations/${org.id}/members`, undefined, sid),
    );
    const memberList = await jsonBody(
      members,
      Schema.Struct({
        data: Schema.Array(
          Schema.Struct({
            id: Schema.String,
            attributes: Schema.Struct({ role: Schema.String }),
            relationships: Schema.Struct({
              user: Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
            }),
          }),
        ),
      }),
    );
    expect(
      memberList.data.map((datum) => [datum.relationships.user.data.id, datum.attributes.role]),
    ).toEqual([["u1", "owner"]]);
    // The member id is the stored one.
    expect(memberList.data[0]?.id).toBe(fx.members[0]?.id);

    // An unknown organization answers 403, as a stranger's read does.
    expect((await fx.handler(apiReq("GET", "/organizations/nope", undefined, sid))).status).toBe(
      403,
    );

    // List shows the org.
    const list = await fx.handler(apiReq("GET", "/organizations", undefined, sid));
    expect((await jsonBody(list, collectionBody({}))).data.map((datum) => datum.id)).toEqual([
      org.id,
    ]);

    // Invite a member.
    const invited = await fx.handler(
      apiReq(
        "POST",
        `/organizations/${org.id}/invitations`,
        { data: { type: "invitations", attributes: { email: "new@test.com", role: "member" } } },
        sid,
      ),
    );
    expect(invited.status).toBe(201);
    const listInv = await fx.handler(
      apiReq("GET", `/organizations/${org.id}/invitations`, undefined, sid),
    );
    expect((await jsonBody(listInv, collectionBody({ status: Schema.String }))).data).toHaveLength(
      1,
    );

    // Update, and the default role (owner-only) in the same document.
    const updated = await fx.handler(
      apiReq(
        "PATCH",
        `/organizations/${org.id}`,
        {
          data: {
            type: "organizations",
            id: org.id,
            attributes: { name: "Acme Inc", jitProvisioning: true, defaultRole: "admin" },
          },
        },
        sid,
      ),
    );
    expect(
      (
        await jsonBody(
          updated,
          resourceBody({
            name: Schema.String,
            jitProvisioning: Schema.Boolean,
            defaultRole: Schema.String,
          }),
        )
      ).data.attributes,
    ).toEqual({ name: "Acme Inc", jitProvisioning: true, defaultRole: "admin" });

    // Set the active organization (stored on the session), then clear it.
    const active = await fx.handler(
      apiReq(
        "PATCH",
        "/organizations/active",
        { data: { type: "organizations", id: org.id } },
        sid,
      ),
    );
    expect(active.status).toBe(204);
    const activeOrganization = () =>
      Option.getOrUndefined(MutableHashMap.get(fx.sessions, sha256Hex(sid)))?.attributes[
        "activeOrganizationId"
      ];
    expect(activeOrganization()).toBe(org.id);
    const cleared = await fx.handler(apiReq("PATCH", "/organizations/active", { data: null }, sid));
    expect(cleared.status).toBe(204);
    expect(activeOrganization()).toBeNull();

    // Delete.
    const deleted = await fx.handler(apiReq("DELETE", `/organizations/${org.id}`, undefined, sid));
    expect(deleted.status).toBe(204);
  });

  it("returns 403 when a non-member tries to update", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const strangerSid = fx.makeSession("stranger");

    const org = await createOrganization(fx, ownerSid);

    const res = await fx.handler(
      apiReq(
        "PATCH",
        `/organizations/${org.id}`,
        { data: { type: "organizations", id: org.id, attributes: { name: "Hijack" } } },
        strangerSid,
      ),
    );
    expect(res.status).toBe(403);
    expect(res.headers.get("content-type")).toContain("application/vnd.api+json");
  });

  it("reads an organization and its members only as an active member", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("member", "member@test.com");
    fx.seedUser("former", "former@test.com");
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const memberSid = fx.makeSession("member");
    const formerSid = fx.makeSession("former");
    const strangerSid = fx.makeSession("stranger");
    const org = await createOrganization(fx, ownerSid);
    await createOrganization(fx, strangerSid, "Other", "other");
    expect((await fx.handler(addMemberRequest(org.id, "member", "member", ownerSid))).status).toBe(
      201,
    );
    const former = await fx.handler(addMemberRequest(org.id, "former", "member", ownerSid));
    const formerId = (await jsonBody(former, MemberBody)).data.id;
    expect((await fx.handler(patchMember(formerId, { status: "inactive" }, ownerSid))).status).toBe(
      200,
    );

    const read = (path: string, sessionId: string) =>
      fx.handler(apiReq("GET", path, undefined, sessionId));
    const organizationPath = `/organizations/${org.id}`;
    const membersPath = `/organizations/${org.id}/members`;

    // Any active member reads both, whatever the role carries.
    const ownerRead = await read(organizationPath, ownerSid);
    expect(ownerRead.status).toBe(200);
    const memberRead = await read(organizationPath, memberSid);
    expect((await jsonBody(memberRead, resourceBody({}))).data.id).toBe(org.id);
    const ownerMembers = await read(membersPath, ownerSid);
    expect((await jsonBody(ownerMembers, collectionBody({}))).data).toHaveLength(3);
    const memberMembers = await read(membersPath, memberSid);
    expect((await jsonBody(memberMembers, collectionBody({}))).data).toHaveLength(3);

    // A stranger and a deactivated member get exactly what an unknown id
    // gets, so neither the organization, its members nor the id leak.
    const unknown = await statusAndBody(
      await read("/organizations/no-such-organization", ownerSid),
    );
    expect(unknown.status).toBe(403);
    expect(await statusAndBody(await read(organizationPath, strangerSid))).toEqual(unknown);
    expect(await statusAndBody(await read(organizationPath, formerSid))).toEqual(unknown);

    const unknownMembers = await statusAndBody(
      await read("/organizations/no-such-organization/members", ownerSid),
    );
    expect(unknownMembers).toEqual(unknown);
    expect(unknownMembers.body).not.toContain("owner");
    expect(await statusAndBody(await read(membersPath, strangerSid))).toEqual(unknown);
    expect(await statusAndBody(await read(membersPath, formerSid))).toEqual(unknown);

    // Nor does a deactivated member's own listing show the organization.
    const formerList = await read("/organizations", formerSid);
    expect((await jsonBody(formerList, collectionBody({}))).data).toEqual([]);
    const memberList = await read("/organizations", memberSid);
    expect((await jsonBody(memberList, collectionBody({}))).data.map((datum) => datum.id)).toEqual([
      org.id,
    ]);
  });

  it("sets the active organization only to one the caller is an active member of", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("former", "former@test.com");
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const formerSid = fx.makeSession("former");
    const strangerSid = fx.makeSession("stranger");
    const org = await createOrganization(fx, ownerSid);
    const former = await fx.handler(addMemberRequest(org.id, "former", "member", ownerSid));
    const formerId = (await jsonBody(former, MemberBody)).data.id;
    expect((await fx.handler(patchMember(formerId, { status: "inactive" }, ownerSid))).status).toBe(
      200,
    );

    const setActive = (organizationId: Option.Option<string>, sessionId: string) =>
      fx.handler(
        apiReq(
          "PATCH",
          "/organizations/active",
          {
            data: Option.match(organizationId, {
              onNone: () => null,
              onSome: (id) => ({ type: "organizations", id }),
            }),
          },
          sessionId,
        ),
      );
    const activeOf = (sessionId: string) =>
      Option.getOrUndefined(MutableHashMap.get(fx.sessions, sha256Hex(sessionId)))?.attributes[
        "activeOrganizationId"
      ];

    // A stranger, a deactivated member and an unknown id get the same `403`,
    // and the session keeps no attribute.
    const unknown = await statusAndBody(
      await setActive(Option.some("no-such-organization"), ownerSid),
    );
    expect(unknown.status).toBe(403);
    expect(await statusAndBody(await setActive(Option.some(org.id), strangerSid))).toEqual(unknown);
    expect(await statusAndBody(await setActive(Option.some(org.id), formerSid))).toEqual(unknown);
    expect(activeOf(ownerSid)).toBeUndefined();
    expect(activeOf(strangerSid)).toBeUndefined();
    expect(activeOf(formerSid)).toBeUndefined();

    // An active member sets it; clearing it needs no membership.
    expect((await setActive(Option.some(org.id), ownerSid)).status).toBe(204);
    expect(activeOf(ownerSid)).toBe(org.id);
    expect((await setActive(Option.none(), strangerSid)).status).toBe(204);
    expect(activeOf(strangerSid)).toBeNull();
  });

  it("requires authentication", async () => {
    const fx = makeFixture();
    const res = await fx.handler(
      apiReq("POST", "/organizations", {
        data: { type: "organizations", attributes: { name: "A", slug: "a" } },
      }),
    );
    expect(res.status).toBe(401);
  });

  it("manages a membership by its id: role, deactivation, reactivation, removal", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("staff", "staff@test.com");
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const strangerSid = fx.makeSession("stranger");
    const org = await createOrganization(fx, ownerSid);

    const added = await fx.handler(addMemberRequest(org.id, "staff", "admin", ownerSid));
    expect(added.status).toBe(201);
    const member = (await jsonBody(added, MemberBody)).data;
    expect(member.attributes).toMatchObject({ role: "admin", status: "active" });

    // A role change.
    const demoted = await fx.handler(patchMember(member.id, { role: "member" }, ownerSid));
    expect((await jsonBody(demoted, MemberBody)).data.attributes.role).toBe("member");

    // Deactivation keeps the role to restore; reactivation restores it.
    const deactivated = await fx.handler(patchMember(member.id, { status: "inactive" }, ownerSid));
    expect((await jsonBody(deactivated, MemberBody)).data.attributes).toMatchObject({
      status: "inactive",
      previousRole: "member",
    });
    const reactivated = await fx.handler(
      patchMember(member.id, { status: "active", role: "admin" }, ownerSid),
    );
    expect((await jsonBody(reactivated, MemberBody)).data.attributes).toMatchObject({
      status: "active",
      role: "admin",
    });

    // A stranger may neither change nor read back a membership, even by a
    // no-op patch; an unknown id is refused alike.
    expect((await fx.handler(patchMember(member.id, {}, strangerSid))).status).toBe(403);
    expect((await fx.handler(patchMember(member.id, { role: "owner" }, strangerSid))).status).toBe(
      403,
    );
    expect((await fx.handler(patchMember("unknown", { role: "member" }, ownerSid))).status).toBe(
      403,
    );
    expect(
      (
        await fx.handler(
          apiReq("DELETE", `/organization-members/${member.id}`, undefined, strangerSid),
        )
      ).status,
    ).toBe(403);

    // The last owner can be neither deactivated nor removed.
    const ownerMember = fx.members.find((match) => match.userId === "owner");
    assert(ownerMember !== undefined, "the owner is a member");
    expect(
      (await fx.handler(patchMember(ownerMember.id, { status: "inactive" }, ownerSid))).status,
    ).toBe(403);

    const removed = await fx.handler(
      apiReq("DELETE", `/organization-members/${member.id}`, undefined, ownerSid),
    );
    expect(removed.status).toBe(204);
    expect(fx.members.map((match) => match.userId)).toEqual(["owner"]);
  });

  it("moves invitations through their statuses and re-delivers them", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("invitee", "invitee@test.com");
    const ownerSid = fx.makeSession("owner");
    const inviteeSid = fx.makeSession("invitee");
    const org = await createOrganization(fx, ownerSid);

    const invite = async (email: string) => {
      const res = await fx.handler(
        apiReq(
          "POST",
          `/organizations/${org.id}/invitations`,
          { data: { type: "invitations", attributes: { email, role: "member" } } },
          ownerSid,
        ),
      );
      expect(res.status).toBe(201);
      return (await jsonBody(res, resourceBody({ status: Schema.String }))).data.id;
    };

    // Re-delivery: 202, the same invitation.
    const first = await invite("invitee@test.com");
    const delivered = await fx.handler(
      apiReq("POST", `/invitations/${first}/deliveries`, undefined, ownerSid),
    );
    expect(delivered.status).toBe(202);
    expect((await jsonBody(delivered, resourceBody({ status: Schema.String }))).data).toEqual({
      id: first,
      attributes: { status: "pending" },
    });

    // Only the invitee may accept, and a wrong token accepts nothing;
    // the answer carries the new membership.
    const token = fx.tokenFor(first);
    expect(
      (await fx.handler(transitionInvitation(first, "accepted", ownerSid, token))).status,
    ).toBe(400);
    expect(
      (await fx.handler(transitionInvitation(first, "accepted", inviteeSid, "forged"))).status,
    ).toBe(400);
    expect(fx.members.some((member) => member.userId === "invitee")).toBe(false);
    const accepted = await fx.handler(transitionInvitation(first, "accepted", inviteeSid, token));
    expect(accepted.status).toBe(200);
    const acceptedBody = await jsonBody(
      accepted,
      Schema.Struct({
        data: Schema.Struct({ attributes: Schema.Struct({ status: Schema.String }) }),
        meta: Schema.Struct({
          membership: Schema.Struct({
            type: Schema.Literal("organization-members"),
            id: Schema.String,
            attributes: Schema.Struct({ role: Schema.String }),
          }),
        }),
      }),
    );
    expect(acceptedBody.data.attributes.status).toBe("accepted");
    expect(acceptedBody.meta.membership.attributes.role).toBe("member");
    expect(fx.members.find((member) => member.userId === "invitee")?.id).toBe(
      acceptedBody.meta.membership.id,
    );

    // Rejection by the invitee, cancellation by the owner.
    const second = await invite("invitee2@test.com");
    expect((await fx.handler(transitionInvitation(second, "canceled", inviteeSid))).status).toBe(
      403,
    );
    const canceled = await fx.handler(transitionInvitation(second, "canceled", ownerSid));
    expect(
      (await jsonBody(canceled, resourceBody({ status: Schema.String }))).data.attributes,
    ).toEqual({
      status: "canceled",
    });
    const third = await invite("invitee@test.com");
    expect(
      (await fx.handler(transitionInvitation(third, "rejected", inviteeSid, "forged"))).status,
    ).toBe(400);
    const rejected = await fx.handler(
      transitionInvitation(third, "rejected", inviteeSid, fx.tokenFor(third)),
    );
    expect(
      (await jsonBody(rejected, resourceBody({ status: Schema.String }))).data.attributes,
    ).toEqual({
      status: "rejected",
    });

    // `pending` is not a transition.
    const fourth = await invite("invitee3@test.com");
    expect((await fx.handler(transitionInvitation(fourth, "pending", ownerSid))).status).toBe(400);
  });

  it("lists an organization's invitations only to a member holding invitation:create", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("member", "member@test.com");
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const memberSid = fx.makeSession("member");
    const strangerSid = fx.makeSession("stranger");
    const org = await createOrganization(fx, ownerSid);
    expect((await fx.handler(addMemberRequest(org.id, "member", "member", ownerSid))).status).toBe(
      201,
    );
    const invited = await fx.handler(
      apiReq(
        "POST",
        `/organizations/${org.id}/invitations`,
        { data: { type: "invitations", attributes: { email: "new@test.com", role: "member" } } },
        ownerSid,
      ),
    );
    expect(invited.status).toBe(201);
    const invitationId = (await jsonBody(invited, resourceBody({}))).data.id;

    const list = (organizationId: string, sessionId: string) =>
      fx.handler(
        apiReq("GET", `/organizations/${organizationId}/invitations`, undefined, sessionId),
      );

    const permitted = await list(org.id, ownerSid);
    expect(permitted.status).toBe(200);
    expect((await jsonBody(permitted, collectionBody({}))).data.map((datum) => datum.id)).toEqual([
      invitationId,
    ]);

    // A stranger and a member without the permission get exactly what an
    // unknown organization id gets, so the answer reveals no ids.
    const unknown = await statusAndBody(await list("no-such-organization", ownerSid));
    expect(unknown.status).toBe(403);
    expect(unknown.body).not.toContain("new@test.com");
    expect(await statusAndBody(await list(org.id, strangerSid))).toEqual(unknown);
    expect(await statusAndBody(await list(org.id, memberSid))).toEqual(unknown);
  });

  it("answers an invitation by id from a verified address, and only from one", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("verified", "verified@test.com");
    fx.seedUser("unverified", "unverified@test.com", {}, false);
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const verifiedSid = fx.makeSession("verified");
    const unverifiedSid = fx.makeSession("unverified");
    const strangerSid = fx.makeSession("stranger");
    const org = await createOrganization(fx, ownerSid);

    const invite = async (email: string) => {
      const res = await fx.handler(
        apiReq(
          "POST",
          `/organizations/${org.id}/invitations`,
          { data: { type: "invitations", attributes: { email, role: "member" } } },
          ownerSid,
        ),
      );
      expect(res.status).toBe(201);
      return (await jsonBody(res, resourceBody({ status: Schema.String }))).data.id;
    };
    // A verified addressee accepts and rejects with no token; a stranger cannot.
    const accept = await invite("verified@test.com");
    expect((await fx.handler(transitionInvitation(accept, "accepted", strangerSid))).status).toBe(
      400,
    );
    const accepted = await fx.handler(transitionInvitation(accept, "accepted", verifiedSid));
    expect(accepted.status).toBe(200);
    expect(await invitationStatus(accepted)).toEqual({ status: "accepted" });
    expect(fx.members.some((member) => member.userId === "verified")).toBe(true);
    const reject = await invite("verified@test.com");
    expect(
      await invitationStatus(
        await fx.handler(transitionInvitation(reject, "rejected", verifiedSid)),
      ),
    ).toEqual({ status: "rejected" });

    // An unverified addressee still needs the emailed token (the token path,
    // a first proof of the address, is covered by the client suite).
    const pending = await invite("unverified@test.com");
    expect(
      (await fx.handler(transitionInvitation(pending, "accepted", unverifiedSid))).status,
    ).toBe(400);
    expect(
      (await fx.handler(transitionInvitation(pending, "rejected", unverifiedSid))).status,
    ).toBe(400);
    expect(fx.members.some((member) => member.userId === "unverified")).toBe(false);
  });

  it("lists the caller's own pending invitations, never another user's or a digest", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("invitee", "invitee@test.com");
    fx.seedUser("unverified", "unverified@test.com", {}, false);
    const ownerSid = fx.makeSession("owner");
    const inviteeSid = fx.makeSession("invitee");
    const unverifiedSid = fx.makeSession("unverified");
    const org = await createOrganization(fx, ownerSid);
    const other = await createOrganization(fx, ownerSid, "Globex", "globex");

    const invite = async (organizationId: string, email: string) => {
      const res = await fx.handler(
        apiReq(
          "POST",
          `/organizations/${organizationId}/invitations`,
          { data: { type: "invitations", attributes: { email, role: "member" } } },
          ownerSid,
        ),
      );
      expect(res.status).toBe(201);
      return (await jsonBody(res, resourceBody({}))).data.id;
    };
    const listMine = (sessionId?: string) =>
      fx.handler(apiReq("GET", "/invitations", undefined, sessionId));

    // An answered invitation leaves the list (one organization holds one
    // pending invitation per address, so it is answered before the next).
    const answered = await invite(org.id, "invitee@test.com");
    expect((await fx.handler(transitionInvitation(answered, "rejected", inviteeSid))).status).toBe(
      200,
    );
    const mine = await invite(org.id, "invitee@test.com");
    const expiring = await invite(other.id, "invitee@test.com");
    const theirs = await invite(org.id, "unverified@test.com");
    await invite(org.id, "nobody@test.com");
    const stored = (invitationId: string) => {
      const invitation = Option.getOrUndefined(MutableHashMap.get(fx.invitations, invitationId));
      assert(invitation !== undefined, "the invitation is stored");
      return invitation;
    };
    MutableHashMap.set(fx.invitations, expiring, {
      ...stored(expiring),
      expiresAt: DateTime.makeUnsafe(0),
    });

    const res = await listMine(inviteeSid);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("application/vnd.api+json");
    const text = await res.text();
    const body = Schema.decodeSync(
      Schema.fromJsonString(
        Schema.Struct({
          data: Schema.Array(
            Schema.Struct({
              type: Schema.Literal("invitations"),
              id: Schema.String,
              attributes: Schema.Record(Schema.String, Schema.Json),
              relationships: Schema.Struct({ organization: Linkage, inviter: Linkage }),
            }),
          ),
        }),
      ),
    )(text);
    expect(body.data.map((invitation) => invitation.id)).toEqual([mine]);
    const [listed] = body.data;
    assert(listed !== undefined, "the pending invitation is listed");
    // Exactly the public attributes: no `tokenHash`, no `token`.
    expect(listed.attributes).toEqual({
      email: "invitee@test.com",
      role: "member",
      status: "pending",
      expiresAt: DateTime.toEpochMillis(stored(mine).expiresAt),
      createdAt: DateTime.toEpochMillis(stored(mine).createdAt),
    });
    expect(listed.relationships.organization.data.id).toBe(org.id);
    // Neither the digest nor the emailed token reaches the wire.
    expect(text).not.toContain("tokenHash");
    expect(text).not.toContain(stored(mine).tokenHash);
    expect(text).not.toContain(fx.tokenFor(mine));

    // An unverified address's invitation is reachable only through its emailed link.
    const unverified = await jsonBody(await listMine(unverifiedSid), collectionBody({}));
    expect(unverified.data.map((invitation) => invitation.id)).not.toContain(theirs);
    expect(unverified.data).toEqual([]);
    // The owner was invited to nothing.
    expect((await jsonBody(await listMine(ownerSid), collectionBody({}))).data).toEqual([]);
    expect((await listMine()).status).toBe(401);
  });

  it("runs a full team lifecycle", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("member", "member@test.com");
    const ownerSid = fx.makeSession("owner");
    const memberSid = fx.makeSession("member");

    const org = await createOrganization(fx, ownerSid);
    const membership = (
      await jsonBody(
        await fx.handler(addMemberRequest(org.id, "member", "member", ownerSid)),
        MemberBody,
      )
    ).data;

    // Create.
    const teamRes = await fx.handler(createTeamRequest(org.id, "Engineering", ownerSid));
    expect(teamRes.status).toBe(201);
    expect(teamRes.headers.get("content-type")).toContain("application/vnd.api+json");
    const team = (await jsonBody(teamRes, OwnedBody)).data;
    expect(team.attributes.name).toBe("Engineering");
    expect(team.relationships.organization.data.id).toBe(org.id);

    // Any organization member may list.
    const listed = await fx.handler(
      apiReq("GET", `/organizations/${org.id}/teams`, undefined, memberSid),
    );
    expect((await jsonBody(listed, collectionBody({}))).data.map((datum) => datum.id)).toEqual([
      team.id,
    ]);

    // Add + list team members: each membership has its own id.
    const added = await fx.handler(
      apiReq(
        "POST",
        `/teams/${team.id}/members`,
        {
          data: {
            type: "team-members",
            relationships: { user: { data: { type: "users", id: "member" } } },
          },
        },
        ownerSid,
      ),
    );
    expect(added.status).toBe(201);
    const teamMember = (await jsonBody(added, TeamMemberBody)).data;
    expect(teamMember.relationships).toEqual({
      team: { data: { type: "teams", id: team.id } },
      user: { data: { type: "users", id: "member" } },
    });

    const teamMembersRes = await fx.handler(
      apiReq("GET", `/teams/${team.id}/members`, undefined, memberSid),
    );
    expect(
      (await jsonBody(teamMembersRes, collectionBody({}))).data.map((datum) => datum.id),
    ).toEqual([teamMember.id]);

    // The member's teams, by the membership's id.
    const forMember = await fx.handler(
      apiReq("GET", `/organization-members/${membership.id}/teams`, undefined, memberSid),
    );
    expect((await jsonBody(forMember, collectionBody({}))).data.map((datum) => datum.id)).toEqual([
      team.id,
    ]);
    expect(
      (await fx.handler(apiReq("GET", "/organization-members/nope/teams", undefined, memberSid)))
        .status,
    ).toBe(403);

    // Rename.
    const renamed = await fx.handler(
      apiReq(
        "PATCH",
        `/teams/${team.id}`,
        { data: { type: "teams", id: team.id, attributes: { name: "Platform" } } },
        ownerSid,
      ),
    );
    expect(
      (await jsonBody(renamed, resourceBody({ name: Schema.String }))).data.attributes,
    ).toEqual({ name: "Platform" });

    // Remove the team member by its id, then the team.
    expect(
      (await fx.handler(apiReq("DELETE", "/team-members/nope", undefined, ownerSid))).status,
    ).toBe(403);
    const removed = await fx.handler(
      apiReq("DELETE", `/team-members/${teamMember.id}`, undefined, ownerSid),
    );
    expect(removed.status).toBe(204);
    const emptied = await fx.handler(
      apiReq("GET", `/teams/${team.id}/members`, undefined, ownerSid),
    );
    expect((await jsonBody(emptied, collectionBody({}))).data).toHaveLength(0);

    const deleted = await fx.handler(apiReq("DELETE", `/teams/${team.id}`, undefined, ownerSid));
    expect(deleted.status).toBe(204);
    const afterDelete = await fx.handler(
      apiReq("GET", `/organizations/${org.id}/teams`, undefined, ownerSid),
    );
    expect((await jsonBody(afterDelete, collectionBody({}))).data).toHaveLength(0);
  });

  it("manages custom organization roles", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("member", "member@test.com");
    const ownerSid = fx.makeSession("owner");
    const memberSid = fx.makeSession("member");

    const org = await createOrganization(fx, ownerSid);
    await fx.handler(addMemberRequest(org.id, "member", "member", ownerSid));

    // Define a custom `member` role that may create teams.
    const created = await fx.handler(
      createRoleRequest(org.id, "member", ["team:create"], ownerSid),
    );
    expect(created.status).toBe(201);
    const role = (await jsonBody(created, OwnedBody)).data;
    expect(role.relationships.organization.data.id).toBe(org.id);
    expect(
      (
        await jsonBody(
          await fx.handler(createRoleRequest(org.id, "member", ["*:*"], ownerSid)),
          Schema.Struct({ errors: Schema.Array(Schema.Struct({ status: Schema.String })) }),
        )
      ).errors[0]?.status,
    ).toBe("409");

    // Any member may list the definitions...
    const listed = await fx.handler(
      apiReq("GET", `/organizations/${org.id}/roles`, undefined, memberSid),
    );
    expect(listed.status).toBe(200);
    expect(
      (await jsonBody(listed, collectionBody({ role: Schema.String }))).data.map((datum) => [
        datum.id,
        datum.attributes.role,
      ]),
    ).toEqual([[role.id, "member"]]);

    // ...and the new permission is live for that member.
    expect((await fx.handler(createTeamRequest(org.id, "Engineering", memberSid))).status).toBe(
      201,
    );

    // Changing the permissions keeps the definition's id.
    const updated = await fx.handler(patchRole(role.id, { permissions: [] }, ownerSid));
    expect(
      (await jsonBody(updated, resourceBody({ permissions: Schema.Array(Schema.String) }))).data,
    ).toEqual({ id: role.id, attributes: { permissions: [] } });
    expect((await fx.handler(createTeamRequest(org.id, "Design", memberSid))).status).toBe(403);

    // Deleting the definition restores the static (permission-less) role.
    const deleted = await fx.handler(
      apiReq("DELETE", `/organization-roles/${role.id}`, undefined, ownerSid),
    );
    expect(deleted.status).toBe(204);
    expect(
      (await fx.handler(apiReq("DELETE", `/organization-roles/${role.id}`, undefined, ownerSid)))
        .status,
    ).toBe(403);
    expect((await fx.handler(createTeamRequest(org.id, "Rogue", memberSid))).status).toBe(403);
  });

  it("returns 403 for role management without role:manage and for the owner role", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("admin", "admin@test.com");
    const ownerSid = fx.makeSession("owner");
    const adminSid = fx.makeSession("admin");

    const org = await createOrganization(fx, ownerSid);
    await fx.handler(addMemberRequest(org.id, "admin", "admin", ownerSid));

    // `role:manage` is owner-only by default.
    expect(
      (await fx.handler(createRoleRequest(org.id, "auditor", ["team:create"], adminSid))).status,
    ).toBe(403);
    const auditor = (
      await jsonBody(
        await fx.handler(createRoleRequest(org.id, "auditor", [], ownerSid)),
        OwnedBody,
      )
    ).data;
    expect(
      (await fx.handler(patchRole(auditor.id, { permissions: ["*:*"] }, adminSid))).status,
    ).toBe(403);
    expect((await fx.handler(patchRole(auditor.id, {}, adminSid))).status).toBe(403);
    expect(
      (await fx.handler(apiReq("DELETE", `/organization-roles/${auditor.id}`, undefined, adminSid)))
        .status,
    ).toBe(403);

    // The owner role is protected even for the owner.
    expect((await fx.handler(createRoleRequest(org.id, "owner", ["*:*"], ownerSid))).status).toBe(
      403,
    );

    // Non-members cannot even list.
    fx.seedUser("stranger", "stranger@test.com");
    const strangerSid = fx.makeSession("stranger");
    const strangerList = await fx.handler(
      apiReq("GET", `/organizations/${org.id}/roles`, undefined, strangerSid),
    );
    expect(strangerList.status).toBe(403);
  });

  it("returns 403 when a plain member tries to manage teams", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("member", "member@test.com");
    const ownerSid = fx.makeSession("owner");
    const memberSid = fx.makeSession("member");

    const org = await createOrganization(fx, ownerSid);
    await fx.handler(addMemberRequest(org.id, "member", "member", ownerSid));

    expect((await fx.handler(createTeamRequest(org.id, "Rogue", memberSid))).status).toBe(403);

    const team = (
      await jsonBody(await fx.handler(createTeamRequest(org.id, "Engineering", ownerSid)), IdData)
    ).data;

    const deniedAdd = await fx.handler(
      apiReq(
        "POST",
        `/teams/${team.id}/members`,
        {
          data: {
            type: "team-members",
            relationships: { user: { data: { type: "users", id: "member" } } },
          },
        },
        memberSid,
      ),
    );
    expect(deniedAdd.status).toBe(403);

    const deniedDelete = await fx.handler(
      apiReq("DELETE", `/teams/${team.id}`, undefined, memberSid),
    );
    expect(deniedDelete.status).toBe(403);
  });

  it("refuses an unknown id exactly as another tenant's record and a member without the permission", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    fx.seedUser("member", "member@test.com");
    fx.seedUser("staff", "staff@test.com");
    fx.seedUser("stranger", "stranger@test.com");
    const ownerSid = fx.makeSession("owner");
    const memberSid = fx.makeSession("member");
    const strangerSid = fx.makeSession("stranger");
    const org = await createOrganization(fx, ownerSid);
    // The stranger owns another tenant, so holds every permission there.
    await createOrganization(fx, strangerSid, "Other", "other");
    expect((await fx.handler(addMemberRequest(org.id, "member", "member", ownerSid))).status).toBe(
      201,
    );
    const staff = await fx.handler(addMemberRequest(org.id, "staff", "member", ownerSid));
    const staffId = (await jsonBody(staff, MemberBody)).data.id;
    const team = (
      await jsonBody(await fx.handler(createTeamRequest(org.id, "Engineering", ownerSid)), IdData)
    ).data;
    const teamMember = await fx.handler(addToTeam(team.id, ownerSid));
    const teamMemberId = (await jsonBody(teamMember, IdData)).data.id;
    const role = (
      await jsonBody(
        await fx.handler(createRoleRequest(org.id, "auditor", [], ownerSid)),
        OwnedBody,
      )
    ).data;
    const invite = async (email: string) => {
      const res = await fx.handler(
        apiReq(
          "POST",
          `/organizations/${org.id}/invitations`,
          { data: { type: "invitations", attributes: { email, role: "member" } } },
          ownerSid,
        ),
      );
      return (await jsonBody(res, IdData)).data.id;
    };
    const invitationId = await invite("invitee@test.com");
    const canceledId = await invite("gone@test.com");
    expect((await fx.handler(transitionInvitation(canceledId, "canceled", ownerSid))).status).toBe(
      200,
    );

    const unknownId = "no-such-id";
    /** The unknown id (as the owner), the stranger and the plain member, alike. */
    const alike = (request: ByIdRequest, id: string) =>
      sameRefusal(fx, request(unknownId, ownerSid), [
        request(id, strangerSid),
        request(id, memberSid),
      ]);

    // Memberships.
    expect(await alike(memberPatch, staffId)).toContain(missing("member:update"));
    expect(await alike(emptyMemberPatch, staffId)).toContain(missing("member:update"));
    expect(await alike(removeById("/organization-members"), staffId)).toContain(
      missing("member:delete"),
    );
    // Any member reads a membership's teams, so only the stranger is refused.
    const memberTeams = readById((id) => `/organization-members/${id}/teams`);
    expect(
      await sameRefusal(fx, memberTeams(unknownId, memberSid), [memberTeams(staffId, strangerSid)]),
    ).toContain("You are not a member of this organization");
    expect((await fx.handler(memberTeams(staffId, memberSid))).status).toBe(200);

    // Custom role definitions.
    expect(await alike(rolePatch, role.id)).toContain(missing("role:manage"));
    expect(await alike(removeById("/organization-roles"), role.id)).toContain(
      missing("role:manage"),
    );

    // Teams and team memberships.
    expect(await alike(teamPatch, team.id)).toContain(missing("team:update"));
    expect(await alike(removeById("/teams"), team.id)).toContain(missing("team:delete"));
    expect(await alike(addToTeam, team.id)).toContain(missing("team:manage-members"));
    expect(await alike(removeById("/team-members"), teamMemberId)).toContain(
      missing("team:manage-members"),
    );
    const teamMembers = readById((id) => `/teams/${id}/members`);
    expect(
      await sameRefusal(fx, teamMembers(unknownId, memberSid), [teamMembers(team.id, strangerSid)]),
    ).toContain("You are not a member of this organization");
    expect((await fx.handler(teamMembers(team.id, memberSid))).status).toBe(200);

    // Invitations: neither a pending nor a canceled one tells a stranger or a
    // plain member anything an unknown id does not.
    expect(await alike(cancelInvitation, invitationId)).toContain(missing("invitation:cancel"));
    expect(await alike(cancelInvitation, canceledId)).toContain(missing("invitation:cancel"));
    expect(await alike(deliverInvitation, invitationId)).toContain(missing("invitation:create"));
    expect(await alike(deliverInvitation, canceledId)).toContain(missing("invitation:create"));
    // A permitted member still learns that an invitation is no longer pending.
    const recancel = await statusAndBody(await fx.handler(cancelInvitation(canceledId, ownerSid)));
    expect(recancel.status).toBe(403);
    expect(recancel.body).toContain("no longer pending");
    const redeliver = await statusAndBody(
      await fx.handler(deliverInvitation(canceledId, ownerSid)),
    );
    expect(redeliver.status).toBe(403);
    expect(redeliver.body).toContain("no longer pending");

    // Nothing was changed, and a permitted member still succeeds.
    expect(fx.members.find((member) => member.id === staffId)?.role).toBe("member");
    expect((await fx.handler(deliverInvitation(invitationId, ownerSid))).status).toBe(202);
    expect((await fx.handler(cancelInvitation(invitationId, ownerSid))).status).toBe(200);
    expect((await fx.handler(rolePatch(role.id, ownerSid))).status).toBe(200);
    expect((await fx.handler(removeById("/organization-roles")(role.id, ownerSid))).status).toBe(
      204,
    );
    expect((await fx.handler(teamPatch(team.id, ownerSid))).status).toBe(200);
    expect((await fx.handler(removeById("/team-members")(teamMemberId, ownerSid))).status).toBe(
      204,
    );
    expect((await fx.handler(removeById("/teams")(team.id, ownerSid))).status).toBe(204);
    expect((await fx.handler(patchMember(staffId, { role: "admin" }, ownerSid))).status).toBe(200);
    expect((await fx.handler(removeById("/organization-members")(staffId, ownerSid))).status).toBe(
      204,
    );
  });

  it("refuses domain requests when no OrganizationDomainStore is wired", async () => {
    const fx = makeFixture();
    fx.seedUser("owner", "owner@test.com");
    const ownerSid = fx.makeSession("owner");
    const org = await createOrganization(fx, ownerSid);

    // This fixture wires no OrganizationDomainStore: every domain request is
    // refused like any other, and an id cannot be resolved either.
    const claim = await fx.handler(
      apiReq(
        "POST",
        `/organizations/${org.id}/domains`,
        { data: { type: "organization-domains", attributes: { domain: "acme.test" } } },
        ownerSid,
      ),
    );
    expect(claim.status).toBe(403);
    expect(
      (
        await fx.handler(
          apiReq("POST", "/organization-domains/nope/verifications", undefined, ownerSid),
        )
      ).status,
    ).toBe(403);
    expect(
      (await fx.handler(apiReq("DELETE", "/organization-domains/nope", undefined, ownerSid)))
        .status,
    ).toBe(403);
  });
});

/** A `users` resource, read for its id and its `attributes` bag. */
const UserResource = Schema.Struct({
  id: Schema.String,
  attributes: Schema.Struct({ attributes: Schema.Record(Schema.String, Schema.Json) }),
});

/** The session token a response's `Set-Cookie` carries, if any. */
const sessionCookieOf = (response: Response): Option.Option<string> =>
  Option.fromNullishOr(
    /conduit_session=([^;]*)/.exec(response.headers.get("set-cookie") ?? "")?.[1],
  );

/** The non-empty session token a response's `Set-Cookie` carries. */
const requireSessionCookie = (response: Response, message?: string): string => {
  const token = Option.filter(sessionCookieOf(response), (value) => value !== "");
  assert(Option.isSome(token), message ?? "the response sets a session cookie");
  return token.value;
};

/** A fixture with an admin and a plain user, each signed in. */
const adminFixture = () => {
  const fx = makeFixture();
  fx.seedUser("admin", "admin@test.com", { role: "admin" });
  fx.seedUser("u", "u@test.com");
  return { fx, adminSid: fx.makeSession("admin"), userSid: fx.makeSession("u") };
};

/** A to-one relationship naming user `userId`, as a write document carries it. */
const userLink = (userId: string) => ({ user: { data: { type: "users", id: userId } } });

describe("client-hidden attributes", () => {
  const serverState = {
    role: "member",
    banned: false,
    banReason: "spam",
    banExpires: 1,
    scimUserName: "ada",
    scimExternalId: "ext-1",
    scimDeactivated: false,
    internalNote: "vip",
  };
  const CurrentUser = Schema.Struct({ included: Schema.Tuple([UserResource]) });

  it("leaves the ban and SCIM keys out of the user a client reads", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com", serverState);
    const res = await fx.handler(
      apiReq("GET", "/sessions/current?include=user", undefined, fx.makeSession("u")),
    );
    expect(res.status).toBe(200);
    const [user] = (await jsonBody(res, CurrentUser)).included;
    expect(user.attributes.attributes).toStrictEqual({ role: "member", internalNote: "vip" });
  });

  it("shows the whole bag on the admin endpoints", async () => {
    const fx = makeFixture();
    fx.seedUser("admin", "admin@test.com", { role: "admin" });
    fx.seedUser("u", "u@test.com", serverState);
    const res = await fx.handler(apiReq("GET", "/admin/users", undefined, fx.makeSession("admin")));
    expect(res.status).toBe(200);
    const listed = await jsonBody(res, Schema.Struct({ data: Schema.Array(UserResource) }));
    expect(listed.data.find((user) => user.id === "u")?.attributes.attributes).toStrictEqual(
      serverState,
    );
  });

  it("hides exactly the configured keys", async () => {
    const fx = makeFixture(undefined, ["internalNote"]);
    fx.seedUser("u", "u@test.com", serverState);
    const res = await fx.handler(
      apiReq("GET", "/sessions/current?include=user", undefined, fx.makeSession("u")),
    );
    const [user] = (await jsonBody(res, CurrentUser)).included;
    const { internalNote: _hidden, ...visible } = serverState;
    expect(user.attributes.attributes).toStrictEqual(visible);
  });
});

describe("HTTP admin endpoints", () => {
  it("lists users, filtered by email and paged, and refuses non-admins", async () => {
    const { fx, adminSid, userSid } = adminFixture();
    fx.seedUser("v", "v@other.test");

    const all = await fx.handler(apiReq("GET", "/admin/users", undefined, adminSid));
    expect(all.status).toBe(200);
    const listed = await jsonBody(
      all,
      Schema.Struct({
        data: Schema.Array(UserResource),
        meta: Schema.Struct({ total: Schema.Finite }),
      }),
    );
    expect(listed.meta.total).toBe(3);

    const page = await fx.handler(
      apiReq(
        "GET",
        "/admin/users?filter%5Bemail%5D=test.com&page%5Boffset%5D=1&page%5Blimit%5D=1",
        undefined,
        adminSid,
      ),
    );
    expect(page.status).toBe(200);
    const paged = await jsonBody(
      page,
      Schema.Struct({
        data: Schema.Array(UserResource),
        meta: Schema.Struct({ total: Schema.Finite }),
      }),
    );
    // Two addresses match; the page holds the second.
    expect(paged.meta.total).toBe(2);
    expect(paged.data.length).toBe(1);

    expect((await fx.handler(apiReq("GET", "/admin/users", undefined, userSid))).status).toBe(403);
    expect((await fx.handler(apiReq("GET", "/admin/users"))).status).toBe(401);
    // The old command endpoint is gone.
    expect((await fx.handler(apiReq("POST", "/admin/users/list", {}, adminSid))).status).toBe(404);
  });

  it("sets a user's role, and answers 400 for an unknown user", async () => {
    const { fx, adminSid } = adminFixture();
    const setRole = (userId: string) =>
      fx.handler(
        apiReq(
          "PATCH",
          `/admin/users/${userId}`,
          { data: { type: "users", id: userId, attributes: { role: "moderator" } } },
          adminSid,
        ),
      );
    const res = await setRole("u");
    expect(res.status).toBe(200);
    const { data } = await jsonBody(res, Schema.Struct({ data: UserResource }));
    expect(data.attributes.attributes["role"]).toBe("moderator");
    expect((await setRole("nobody")).status).toBe(400);
  });

  it("bans a user (revoking their sessions) and lifts the ban", async () => {
    const { fx, adminSid, userSid } = adminFixture();
    const ban = (userId: string, sessionId: string) =>
      fx.handler(
        apiReq(
          "POST",
          "/user-bans",
          {
            data: {
              type: "user-bans",
              attributes: { reason: "spam", expiresIn: HOUR },
              relationships: userLink(userId),
            },
          },
          sessionId,
        ),
      );

    // A non-admin cannot ban, and nobody can ban an administrator.
    expect((await ban("admin", userSid)).status).toBe(403);
    expect((await ban("admin", adminSid)).status).toBe(403);

    const banned = await ban("u", adminSid);
    expect(banned.status).toBe(201);
    const document = await jsonBody(
      banned,
      Schema.Struct({
        data: Schema.Struct({
          id: Schema.String,
          attributes: Schema.Struct({ reason: Schema.String, expiresAt: Schema.Finite }),
        }),
        included: Schema.Array(UserResource),
      }),
    );
    expect(document.data.id).toBe("u");
    expect(document.data.attributes.reason).toBe("spam");
    expect(document.included[0]?.attributes.attributes["banned"]).toBe(true);

    // The banned user's session was revoked.
    expect((await fx.handler(req("GET", "/sessions/current", userSid))).status).toBe(401);

    const lifted = await fx.handler(apiReq("DELETE", "/user-bans/u", undefined, adminSid));
    expect(lifted.status).toBe(204);
    const after = await fx.handler(
      apiReq("GET", "/admin/users?filter%5Bemail%5D=u%40test.com", undefined, adminSid),
    );
    const { data } = await jsonBody(after, Schema.Struct({ data: Schema.Array(UserResource) }));
    expect(data[0]?.attributes.attributes["banned"]).toBe(false);
  });

  it("revokes a user's sessions and removes the user", async () => {
    const { fx, adminSid, userSid } = adminFixture();
    const revoked = await fx.handler(
      apiReq("DELETE", "/admin/users/u/sessions", undefined, adminSid),
    );
    expect(revoked.status).toBe(204);
    expect((await fx.handler(req("GET", "/sessions/current", userSid))).status).toBe(401);

    // An administrator cannot remove themselves.
    expect(
      (await fx.handler(apiReq("DELETE", "/admin/users/admin", undefined, adminSid))).status,
    ).toBe(403);
    const removed = await fx.handler(apiReq("DELETE", "/admin/users/u", undefined, adminSid));
    expect(removed.status).toBe(204);
    const left = await fx.handler(apiReq("GET", "/admin/users", undefined, adminSid));
    expect(
      (await jsonBody(left, Schema.Struct({ meta: Schema.Struct({ total: Schema.Finite }) }))).meta
        .total,
    ).toBe(1);
  });
});

/** A fixture whose admin role is `operator`, with one operator and one `admin`-role user. */
const customAdminFixture = () => {
  const fx = makeFixture({ adminRoles: ["operator"], adminUserIds: ["root"] });
  fx.seedUser("ops", "ops@test.com", { role: "operator" });
  fx.seedUser("root", "root@test.com");
  fx.seedUser("legacy", "legacy@test.com", { role: "admin" });
  return {
    fx,
    opsSid: fx.makeSession("ops"),
    rootSid: fx.makeSession("root"),
    legacySid: fx.makeSession("legacy"),
  };
};

const attestation = {
  data: {
    type: "organization-domains",
    attributes: { domain: "acme.test" },
    relationships: { organization: { data: { type: "organizations", id: "org-1" } } },
  },
};
const ssoRegistration = {
  data: {
    type: "sso-providers",
    attributes: {
      domain: "acme.test",
      issuer: "https://idp.acme.test",
      clientId: "client",
      clientSecret: "secret",
      redirectUri: "https://app.test/sso/callback",
    },
  },
};

/**
 * The statuses of `GET /oauth-clients`, `POST /sso-providers`,
 * `PATCH /sso-providers/nope`, `DELETE /sso-providers/nope`, `POST /admin/organization-domains`, `DELETE /admin/organization-domains/nope`
 * and `GET /admin/users`, as `sid`'s user.
 */
const gateStatuses = (fx: ReturnType<typeof makeFixture>, sid: string) =>
  Promise.all(
    [
      apiReq("GET", "/oauth-clients", undefined, sid),
      apiReq("POST", "/sso-providers", ssoRegistration, sid),
      apiReq(
        "PATCH",
        "/sso-providers/nope",
        { data: { type: "sso-providers", id: "nope", attributes: { clientSecret: "rotated" } } },
        sid,
      ),
      apiReq("DELETE", "/sso-providers/nope", undefined, sid),
      apiReq("POST", "/admin/organization-domains", attestation, sid),
      apiReq("DELETE", "/admin/organization-domains/nope", undefined, sid),
      apiReq("GET", "/admin/users", undefined, sid),
    ].map(async (request) => (await fx.handler(request)).status),
  );

describe("HTTP platform-admin endpoints under a custom AdminConfig", () => {
  it("lets the configured admins through the SSO-provider, OAuth-client and domain gates", async () => {
    const { fx, opsSid, rootSid } = customAdminFixture();
    // Past the gate, each endpoint answers for its own module: this fixture
    // mounts neither the OIDC provider nor SSO (404), nor a domain store (the
    // organization service's refusal, 400); `/admin/users` applies the same
    // rule through the AdminService itself.
    expect(await gateStatuses(fx, opsSid)).toEqual([404, 404, 404, 404, 400, 400, 200]);
    expect(await gateStatuses(fx, rootSid)).toEqual([404, 404, 404, 404, 400, 400, 200]);
  });

  it("refuses a role-`admin` user the custom configuration does not name", async () => {
    const { fx, legacySid } = customAdminFixture();
    expect(await gateStatuses(fx, legacySid)).toEqual([403, 403, 403, 403, 403, 403, 403]);
  });
});

describe("HTTP platform-admin endpoints under requireSecondFactor", () => {
  it("refuses an administrator with no second factor at every gate, with its code", async () => {
    const fx = makeFixture({
      requireSecondFactor: true,
      hasSecondFactor: (user) => Effect.succeed(user.id === "enrolled"),
    });
    fx.seedUser("enrolled", "enrolled@test.com", { role: "admin" });
    fx.seedUser("bare", "bare@test.com", { role: "admin" });
    const bareSid = fx.makeSession("bare");

    expect(await gateStatuses(fx, fx.makeSession("enrolled"))).toEqual([
      404, 404, 404, 404, 400, 400, 200,
    ]);
    expect(await gateStatuses(fx, bareSid)).toEqual([403, 403, 403, 403, 403, 403, 403]);
    const codes = await Promise.all(
      [
        apiReq("POST", "/sso-providers", ssoRegistration, bareSid),
        apiReq("GET", "/admin/users", undefined, bareSid),
      ].map(async (request) => {
        const { errors } = await jsonBody(
          await fx.handler(request),
          Schema.Struct({
            errors: Schema.Array(Schema.Struct({ meta: Schema.Struct({ code: Schema.String }) })),
          }),
        );
        return errors[0]?.meta.code;
      }),
    );
    expect(codes).toEqual(["SECOND_FACTOR_REQUIRED", "SECOND_FACTOR_REQUIRED"]);
  });
});

describe("HTTP machine sessions", () => {
  it("refuses an administrator's device session everywhere but the routes that admit one", async () => {
    const fx = makeFixture();
    fx.seedUser("admin", "admin@test.com", { role: "admin" });
    fx.seedUser("u", "u@test.com");
    const machine = fx.makeSession("admin", {
      credentialClass: "machine",
      deviceGrant: { clientId: "cli", scopes: ["read"] },
    });
    const statuses = await Promise.all(
      [
        apiReq("GET", "/admin/users", undefined, machine),
        apiReq(
          "POST",
          "/impersonations",
          { data: { type: "impersonations", relationships: userLink("u") } },
          machine,
        ),
        apiReq("GET", "/oauth-clients", undefined, machine),
        apiReq("POST", "/tokens", undefined, machine),
        apiReq("GET", "/organizations", undefined, machine),
        apiReq("GET", "/api-keys", undefined, machine),
        apiReq("GET", "/sessions", undefined, machine),
        apiReq("DELETE", "/sessions?filter%5Bcurrent%5D=false", undefined, machine),
        apiReq("GET", "/identifiers", undefined, machine),
      ].map(async (request) => (await fx.handler(request)).status),
    );
    expect(statuses).toEqual([403, 403, 403, 403, 403, 403, 403, 403, 403]);
    // The allow-list: the session reads itself and signs itself out.
    expect((await fx.handler(apiReq("GET", "/sessions/current", undefined, machine))).status).toBe(
      200,
    );
    expect(
      (await fx.handler(apiReq("DELETE", "/sessions/current", undefined, machine))).status,
    ).toBe(204);
  });
});

describe("HTTP impersonation endpoints", () => {
  it("ends an impersonation when the administrator signs out", async () => {
    const { fx, adminSid } = adminFixture();
    const started = await fx.handler(
      apiReq(
        "POST",
        "/impersonations",
        { data: { type: "impersonations", relationships: userLink("u") } },
        adminSid,
      ),
    );
    const token = requireSessionCookie(started, "the impersonation's session is the cookie");
    const current = () => fx.handler(apiReq("GET", "/sessions/current", undefined, token));
    expect((await current()).status).toBe(200);
    expect(
      (await fx.handler(apiReq("DELETE", "/sessions/current", undefined, adminSid))).status,
    ).toBe(204);
    expect((await current()).status).toBe(401);
  });

  it("starts an impersonation as a session cookie and ends it", async () => {
    const { fx, adminSid, userSid } = adminFixture();
    const impersonate = (sessionId: string) =>
      fx.handler(
        apiReq(
          "POST",
          "/impersonations",
          { data: { type: "impersonations", relationships: userLink("u") } },
          sessionId,
        ),
      );
    expect((await impersonate(userSid)).status).toBe(403);

    const started = await impersonate(adminSid);
    expect(started.status).toBe(201);
    const token = requireSessionCookie(started, "the impersonation's session is the cookie");
    // The token reaches the browser in the cookie only, never the body.
    expect(await started.clone().text()).not.toContain(token);
    const document = await jsonBody(
      started,
      Schema.Struct({
        data: Schema.Struct({
          id: Schema.String,
          relationships: Schema.Struct({
            user: Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
            impersonator: Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
          }),
        }),
        included: Schema.Array(UserResource),
      }),
    );
    // Named by the stored id, never the token itself.
    expect(document.data.id).toBe(sha256Hex(token));
    expect(document.data.relationships.user.data.id).toBe("u");
    expect(document.data.relationships.impersonator.data.id).toBe("admin");
    expect(document.included[0]?.id).toBe("u");

    // A session that is not an impersonation has none to end, and only
    // `current` names one.
    expect(
      (await fx.handler(apiReq("DELETE", "/impersonations/current", undefined, adminSid))).status,
    ).toBe(404);
    expect(
      (await fx.handler(apiReq("DELETE", `/impersonations/${document.data.id}`, undefined, token)))
        .status,
    ).toBe(404);

    // A JWT cannot be revoked, so an impersonation cannot mint one.
    expect((await fx.handler(apiReq("POST", "/tokens", undefined, token))).status).toBe(403);

    const ended = await fx.handler(apiReq("DELETE", "/impersonations/current", undefined, token));
    expect(ended.status).toBe(204);
    expect(sessionCookieOf(ended)).toEqual(Option.some(""));
    expect((await fx.handler(req("GET", "/sessions/current", token))).status).toBe(401);
    // The administrator's own session is untouched.
    expect((await fx.handler(req("GET", "/sessions/current", adminSid))).status).toBe(200);
  });

  it("refuses to impersonate another administrator", async () => {
    const { fx, adminSid } = adminFixture();
    fx.seedUser("admin-2", "admin2@test.com", { role: "admin" });
    const refused = await fx.handler(
      apiReq(
        "POST",
        "/impersonations",
        { data: { type: "impersonations", relationships: userLink("admin-2") } },
        adminSid,
      ),
    );
    expect(refused.status).toBe(403);
    expect(sessionCookieOf(refused)).toEqual(Option.none());
  });

  it("refuses credential and identity changes from the impersonation session", async () => {
    const { fx, adminSid, userSid } = adminFixture();
    const started = await fx.handler(
      apiReq(
        "POST",
        "/impersonations",
        { data: { type: "impersonations", relationships: userLink("u") } },
        adminSid,
      ),
    );
    const token = requireSessionCookie(started);

    const changes = (sessionId: string) =>
      Promise.all(
        [
          apiReq(
            "POST",
            "/api-keys",
            { data: { type: "api-keys", attributes: { name: "x" } } },
            sessionId,
          ),
          apiReq(
            "PATCH",
            "/users/me/password",
            {
              data: {
                type: "user-passwords",
                id: "me",
                attributes: { currentPassword: "old-password", newPassword: "new-password-1" },
              },
            },
            sessionId,
          ),
          apiReq("DELETE", "/identifiers/any", undefined, sessionId),
        ].map(async (request) => (await fx.handler(request)).status),
      );
    expect(await changes(token)).toEqual([403, 403, 403]);
    // The user's own session gets past the guard to each endpoint's own answer.
    const own = await changes(userSid);
    expect(own[0]).toBe(201);
    expect(own[2]).toBe(404);
  });
});

/** An `api-keys` resource, read for what the API-key tests check. */
const ApiKeyResource = Schema.Struct({
  id: Schema.String,
  attributes: Schema.Struct({ name: Schema.String, enabled: Schema.Boolean }),
  relationships: Schema.Struct({
    user: Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
  }),
});

/** A `POST /api-keys` body named `CI`, with `attributes` beside the name. */
const keyWith = (attributes: Readonly<Record<string, Schema.Json>>) => ({
  data: { type: "api-keys", attributes: { name: "CI", ...attributes } },
});

describe("HTTP api-key endpoints", () => {
  const createKey = { data: { type: "api-keys", attributes: { name: "CI" } } };

  it("reads the credential class from the session, never from the header that carried it", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    const sid = fx.makeSession("u");

    // An interactive session's token stays interactive as a bearer token.
    const overBearer = await fx.handler(apiReqBearer("/api-keys", createKey, sid));
    expect(overBearer.status).toBe(201);
    const overCookie = await fx.handler(apiReq("POST", "/api-keys", createKey, sid));
    expect(overCookie.status).toBe(201);
    // The answer carries the raw key: never stored by a cache.
    expect(overCookie.headers.get("cache-control")).toBe("no-store");
  });

  it("refuses a key to an account that holds no verified identifier", async () => {
    const fx = makeFixture();
    fx.seedUser("squat", "squat@test.com", {}, false);
    const sid = fx.makeSession("squat");

    const refused = await fx.handler(apiReq("POST", "/api-keys", createKey, sid));
    expect(refused.status).toBe(403);
    const body = await jsonBody(
      refused,
      Schema.Struct({ errors: Schema.Array(Schema.Struct({ detail: Schema.String })) }),
    );
    expect(body.errors[0]?.detail).toBe("Verify your email address before adding a sign-in method");
  });

  it("refuses minting or widening a key from a machine-issued session, over either carrier", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    const sid = fx.makeSession("u");
    const machine = fx.makeSession("u", { credentialClass: "machine" });

    const created = await fx.handler(apiReq("POST", "/api-keys", createKey, sid));
    const keyId = (await jsonBody(created, Schema.Struct({ data: ApiKeyResource }))).data.id;

    // Authenticated, but not with a class allowed to mint: 403, not 401.
    expect((await fx.handler(apiReq("POST", "/api-keys", createKey, machine))).status).toBe(403);
    expect((await fx.handler(apiReqBearer("/api-keys", createKey, machine))).status).toBe(403);

    const widen = {
      data: { type: "api-keys", id: keyId, attributes: { permissions: { admin: ["*"] } } },
    };
    const update = await fx.handler(apiReq("PATCH", `/api-keys/${keyId}`, widen, machine));
    expect(update.status).toBe(403);
    // The interactive session may still edit its own key.
    const allowed = await fx.handler(
      apiReq(
        "PATCH",
        `/api-keys/${keyId}`,
        { data: { type: "api-keys", id: keyId, attributes: { name: "CI 2" } } },
        sid,
      ),
    );
    expect(allowed.status).toBe(200);
  });

  it("mints a key only within minutes of the session's sign-in", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    const stale = fx.makeSession("u", {}, 30);

    const refused = await fx.handler(apiReq("POST", "/api-keys", createKey, stale));
    expect(refused.status).toBe(403);
    expect(
      (await fx.handler(apiReq("POST", "/api-keys", createKey, fx.makeSession("u")))).status,
    ).toBe(201);
  });

  it("removes an identifier only within minutes of the session's sign-in", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    const stale = fx.makeSession("u", {}, 30);

    expect((await fx.handler(apiReq("DELETE", "/identifiers/any", undefined, stale))).status).toBe(
      403,
    );
    // A fresh session gets past the check, to the lookup.
    expect(
      (await fx.handler(apiReq("DELETE", "/identifiers/any", undefined, fx.makeSession("u"))))
        .status,
    ).toBe(404);
  });

  it("lets a device session whose grant carries the API-key scope create a key, never widen one", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    const machine = (scopes: ReadonlyArray<string>) =>
      fx.makeSession("u", {
        credentialClass: "machine",
        deviceGrant: { clientId: "cli", scopes: [...scopes] },
      });
    const minting = machine(["read", API_KEY_CREATE_SCOPE]);

    expect(
      (await fx.handler(apiReq("POST", "/api-keys", createKey, machine(["read"])))).status,
    ).toBe(403);
    const created = await fx.handler(apiReqBearer("/api-keys", createKey, minting));
    expect(created.status).toBe(201);
    const keyId = (await jsonBody(created, Schema.Struct({ data: ApiKeyResource }))).data.id;

    const widen = {
      data: { type: "api-keys", id: keyId, attributes: { permissions: { admin: ["*"] } } },
    };
    expect((await fx.handler(apiReq("PATCH", `/api-keys/${keyId}`, widen, minting))).status).toBe(
      403,
    );
  });

  describe("authority attributes are the operator's by default", () => {
    const authority = [
      ["permissions", { permissions: { billing: ["write"] } }],
      ["remaining", { remaining: 1_000_000 }],
      ["rateLimit", { rateLimit: { maxRequests: 1_000_000, windowMs: 1000 } }],
    ] as const;

    it.each(authority)("an owner may not set %s on create or update", async (_name, attrs) => {
      const fx = makeFixture();
      fx.seedUser("u", "u@test.com");
      const sid = fx.makeSession("u");

      const refused = await fx.handler(apiReq("POST", "/api-keys", keyWith(attrs), sid));
      expect(refused.status).toBe(403);
      const created = await fx.handler(apiReq("POST", "/api-keys", createKey, sid));
      expect(created.status).toBe(201);
      const keyId = (await jsonBody(created, Schema.Struct({ data: ApiKeyResource }))).data.id;
      const patch = { data: { type: "api-keys", id: keyId, attributes: attrs } };
      const update = await fx.handler(apiReq("PATCH", `/api-keys/${keyId}`, patch, sid));
      expect(update.status).toBe(403);
    });

    it.each(authority)("apiKeyClientAttributes lets the owner set %s", async (name, attrs) => {
      const fx = makeFixture(undefined, undefined, { apiKeyClientAttributes: [name] });
      fx.seedUser("u", "u@test.com");
      const sid = fx.makeSession("u");

      const created = await fx.handler(apiReq("POST", "/api-keys", keyWith(attrs), sid));
      expect(created.status).toBe(201);
      // The other two stay the operator's.
      const others = authority.filter(([other]) => other !== name);
      const statuses = await Promise.all(
        others.map(
          async ([, other]) =>
            (await fx.handler(apiReq("POST", "/api-keys", keyWith(other), sid))).status,
        ),
      );
      expect(statuses).toEqual([403, 403]);
    });

    it("refuses a permissions map over the request bound with 400", async () => {
      const fx = makeFixture(undefined, undefined, { apiKeyClientAttributes: ["permissions"] });
      fx.seedUser("u", "u@test.com");
      const sid = fx.makeSession("u");
      const huge = { permissions: { billing: Array.makeBy(2000, (index) => `action-${index}`) } };

      const refused = await fx.handler(apiReq("POST", "/api-keys", keyWith(huge), sid));
      expect(refused.status).toBe(400);
    });

    it("refuses an expiry outside the range of a date with 400, and takes one within it", async () => {
      const fx = makeFixture();
      fx.seedUser("u", "u@test.com");
      const sid = fx.makeSession("u");
      const created = await fx.handler(apiReq("POST", "/api-keys", createKey, sid));
      const keyId = (await jsonBody(created, Schema.Struct({ data: ApiKeyResource }))).data.id;
      const expiring = (expiresAt: number) => ({
        data: { type: "api-keys", id: keyId, attributes: { expiresAt } },
      });

      const refused = await fx.handler(apiReq("PATCH", `/api-keys/${keyId}`, expiring(1e16), sid));
      expect(refused.status).toBe(400);
      const later = DateTime.toEpochMillis(DateTime.nowUnsafe()) + 60_000;
      const updated = await fx.handler(apiReq("PATCH", `/api-keys/${keyId}`, expiring(later), sid));
      expect(updated.status).toBe(200);
    });

    it("the list of the owner's keys is no-store", async () => {
      const fx = makeFixture();
      fx.seedUser("u", "u@test.com");
      const sid = fx.makeSession("u");
      const list = await fx.handler(apiReq("GET", "/api-keys", undefined, sid));
      expect(list.status).toBe(200);
      expect(list.headers.get("cache-control")).toBe("no-store");
    });
  });

  it("creates, lists, updates, and deletes keys, the plaintext only at creation", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    fx.seedUser("other", "other@test.com");
    const sid = fx.makeSession("u");
    const otherSid = fx.makeSession("other");

    const created = await fx.handler(apiReq("POST", "/api-keys", createKey, sid));
    expect(created.status).toBe(201);
    const body = await jsonBody(
      created,
      Schema.Struct({ data: ApiKeyResource, meta: Schema.Struct({ key: Schema.String }) }),
    );
    expect(body.meta.key.length).toBeGreaterThan(0);
    expect(body.data.attributes.name).toBe("CI");
    expect(body.data.relationships.user.data.id).toBe("u");
    const keyId = body.data.id;

    const list = await fx.handler(apiReq("GET", "/api-keys", undefined, sid));
    const listed = await list.text();
    // The plaintext never comes back after creation.
    expect(listed).not.toContain(body.meta.key);
    expect(
      Schema.decodeSync(
        Schema.fromJsonString(Schema.Struct({ data: Schema.Array(ApiKeyResource) })),
      )(listed).data.length,
    ).toBe(1);

    const patch = (sessionId: string) =>
      fx.handler(
        apiReq(
          "PATCH",
          `/api-keys/${keyId}`,
          { data: { type: "api-keys", id: keyId, attributes: { enabled: false } } },
          sessionId,
        ),
      );
    // Another user's key is refused like an unknown one.
    expect((await patch(otherSid)).status).toBe(400);
    const updated = await patch(sid);
    expect(
      (await jsonBody(updated, Schema.Struct({ data: ApiKeyResource }))).data.attributes.enabled,
    ).toBe(false);

    const deleted = await fx.handler(apiReq("DELETE", `/api-keys/${keyId}`, undefined, sid));
    expect(deleted.status).toBe(204);
    const empty = await fx.handler(apiReq("GET", "/api-keys", undefined, sid));
    expect((await jsonBody(empty, collectionBody({}))).data.length).toBe(0);
  });
});

/** The parts of the JWKS, a JWS header and the JWT claims the JWT test reads. */
const Jwks = Schema.Struct({ keys: Schema.Array(Schema.Record(Schema.String, Schema.Json)) });
const JwsHeader = Schema.fromJsonString(Schema.Struct({ kid: Schema.String, alg: Schema.String }));
/** A compact JWS: header, payload and signature. */
const JwsSegments = Schema.Tuple([Schema.String, Schema.String, Schema.String]);
const JwtClaims = Schema.fromJsonString(Schema.Struct({ sub: Schema.String, iss: Schema.String }));

describe("HTTP JWT endpoints", () => {
  it("issues a token that verifies against the JWKS", async () => {
    const fx = makeFixture();
    fx.seedUser("u", "u@test.com");
    const sid = fx.makeSession("u");

    // Minting a JWT is a write: `GET /token` is gone.
    expect((await fx.handler(req("GET", "/token", sid))).status).toBe(404);
    expect((await fx.handler(apiReq("POST", "/tokens"))).status).toBe(401);

    const tokenRes = await fx.handler(apiReq("POST", "/tokens", undefined, sid));
    expect(tokenRes.status).toBe(201);
    expect(tokenRes.headers.get("cache-control")).toBe("no-store");
    const document = await jsonBody(
      tokenRes,
      resourceBody({ token: Schema.String, expiresAt: Schema.Finite }),
    );
    const { token } = document.data.attributes;
    // The resource is named by the token's digest, never the token.
    expect(document.data.id).toBe(sha256Hex(token));
    expect(document.data.attributes.expiresAt).toBeGreaterThan(0);

    const jwksRes = await fx.handler(req("GET", "/jwks"));
    expect(jwksRes.status).toBe(200);
    // RFC 7517 JSON, served as `application/json`, never a JSON:API document.
    const { keys } = Schema.decodeUnknownSync(Jwks)(
      await expectSpecJson(jwksRes, "application/json", ["keys"]),
    );
    expect(keys.length).toBe(1);

    // Verify the ES256 signature against the published JWK.
    const [headerSeg, payloadSeg, sigSeg] = Schema.decodeUnknownSync(JwsSegments)(token.split("."));
    const header = Schema.decodeSync(JwsHeader)(
      Buffer.from(headerSeg, "base64url").toString("utf8"),
    );
    expect(header.alg).toBe("ES256");
    const jwk = keys.find((key) => key["kid"] === header.kid);
    assert(jwk !== undefined, "the token's kid is published");
    const valid = testVerifyJws(
      "ES256",
      Buffer.from(`${headerSeg}.${payloadSeg}`),
      Buffer.from(sigSeg, "base64url"),
      jwk,
    );
    expect(valid).toBe(true);

    const payload = Schema.decodeSync(JwtClaims)(
      Buffer.from(payloadSeg, "base64url").toString("utf8"),
    );
    expect(payload.sub).toBe("u");
    expect(payload.iss).toBe("https://auth.test");
  });
});
