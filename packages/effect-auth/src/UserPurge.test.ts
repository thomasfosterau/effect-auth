/**
 * Deleting a user deletes what they hold, end to end: every API and
 * HTTP route that deletes a user, over the in-memory stores holding one
 * credential of every kind (and a pending magic link and one-time codes for
 * its addresses) for the user being deleted and for a bystander.
 */
import { sha256Hex } from "./testing/Sha256.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { AccountDeletion } from "./AccountDeletion.ts";
import {
  accountDeletionLayer,
  AccountManagementService,
  AccountManagementStore,
} from "./AccountManagement.ts";
import { AdminService, AdminUserStore } from "./Admin.ts";
import { AnonymousService, AnonymousUserStore } from "./Anonymous.ts";
import { ApiKeyService, ApiKeyStore } from "./ApiKey.ts";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import { EmailOtpService, EmailOtpStore, EmailOtpUserStore } from "./email/EmailOtp.ts";
import { EmailPasswordService, EmailPasswordStore } from "./email/EmailPassword.ts";
import { EmailVerificationService, EmailVerificationStore } from "./email/EmailVerification.ts";
import { AuthError, LastOrganizationOwnerError } from "./Errors.ts";
import { Hooks } from "./Hooks.ts";
import * as HttpServer from "./http/HttpServer.ts";
import { IdentifierStore, lookupIdentifier, makeIdentifier } from "./Identifier.ts";
import { MagicLinkService, MagicLinkStore, MagicLinkUserStore } from "./MagicLink.ts";
import { MultiFactorStore } from "./multifactor/MultiFactor.ts";
import { CredentialStore } from "./multifactor/WebAuthn.ts";
import { ClientCertificateStore } from "./ClientCertificateStore.ts";
import { OAuthAccountStore } from "./oauth/OAuthAccount.ts";
import { DeviceAuthorizationStore } from "./DeviceAuthorization.ts";
import { OidcCodeStore, OidcConsentStore, OidcTokenStore } from "./OidcProvider.ts";
import {
  type Member,
  type Organization,
  MemberStore,
  organizationStores,
  type OrganizationStoresImplementation,
  OrganizationStore,
  TeamStore,
  type Team,
  type TeamMember,
} from "./Organization.ts";
import { PasswordHasher } from "./password/Password.ts";
import {
  PasswordResetService,
  PasswordResetStore,
  PasswordResetUserStore,
} from "./password/PasswordReset.ts";
import { PhoneOtpStore } from "./PhoneOtp.ts";
import { RateLimiter } from "./RateLimit.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { TrustedDeviceStore } from "./TrustedDevice.ts";
import { AccountActivityStore } from "./AccountActivityStore.ts";
import { memorySsoSessionStore, SsoSessionStore } from "./SsoSession.ts";
import { SsfStreamStore } from "./sharedsignals/StreamStore.ts";
import type * as Types from "./Types.ts";
import { UserService, UserServiceStore } from "./User.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";
import * as Testing from "./testing/index.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { asSameOriginBrowser } from "./testing/SameOriginBrowser.ts";

const notUsed = () => Effect.fail(new AuthError({ message: "not used by these tests" }));

/**
 * An `OrganizationStore` over plain arrays, with the organization, membership
 * and team calls the purge makes; the rest are not used here.
 */
const memoryOrganizations = (): OrganizationStoresImplementation => {
  const organizations = MutableHashMap.empty<string, Organization>();
  let members: ReadonlyArray<Member> = [];
  const teams = MutableHashMap.empty<string, Team>();
  let teamMembers: ReadonlyArray<TeamMember> = [];
  return {
    createOrganization: (organization) =>
      Effect.sync(
        () => (MutableHashMap.set(organizations, organization.id, organization), organization),
      ),
    getOrganizationById: (id) => Effect.sync(() => MutableHashMap.get(organizations, id)),
    getOrganizationBySlug: notUsed,
    updateOrganization: notUsed,
    deleteOrganization: notUsed,
    createMember: (member) => Effect.sync(() => ((members = [...members, member]), member)),
    getMember: (organizationId, userId) =>
      Effect.sync(() =>
        Array.findFirst(
          members,
          (member) => member.organizationId === organizationId && member.userId === userId,
        ),
      ),
    getMemberById: notUsed,
    updateMember: notUsed,
    deleteMember: (id) =>
      Effect.sync(() => void (members = members.filter((member) => member.id !== id))),
    listMembersByOrganization: (organizationId) =>
      Effect.sync(() => members.filter((member) => member.organizationId === organizationId)),
    listMembersByUser: (userId) =>
      Effect.sync(() => members.filter((member) => member.userId === userId)),
    countMembersByOrganization: notUsed,
    createInvitation: notUsed,
    getInvitation: notUsed,
    updateInvitation: notUsed,
    listInvitationsByOrganization: notUsed,
    listInvitationsByEmail: notUsed,
    createTeam: (team) => Effect.sync(() => (MutableHashMap.set(teams, team.id, team), team)),
    getTeam: notUsed,
    updateTeam: notUsed,
    deleteTeam: notUsed,
    listTeams: notUsed,
    addTeamMember: (teamMember) =>
      Effect.sync(() => ((teamMembers = [...teamMembers, teamMember]), teamMember)),
    getTeamMemberById: notUsed,
    removeTeamMember: (teamId, userId) =>
      Effect.sync(
        () =>
          void (teamMembers = teamMembers.filter(
            (teamMember) => !(teamMember.teamId === teamId && teamMember.userId === userId),
          )),
      ),
    listTeamMembers: notUsed,
    listTeamsForMember: (organizationId, userId) =>
      Effect.sync(() =>
        Array.filterMap(teamMembers, (teamMember) => {
          const team = Option.getOrUndefined(MutableHashMap.get(teams, teamMember.teamId));
          return teamMember.userId === userId && team?.organizationId === organizationId
            ? Result.succeed(team)
            : Result.failVoid;
        }),
      ),
    upsertOrgRole: notUsed,
    getOrgRole: notUsed,
    getOrgRoleById: notUsed,
    listOrgRoles: notUsed,
    deleteOrgRole: notUsed,
  };
};

/** The messages the services sent: the latest token or code per address (or user). */
interface Outbox {
  readonly magicLinks: MutableHashMap.MutableHashMap<string, string>;
  readonly emailOtps: MutableHashMap.MutableHashMap<string, string>;
  readonly resets: MutableHashMap.MutableHashMap<string, string>;
  readonly deletions: MutableHashMap.MutableHashMap<string, string>;
}

const makeOutbox = (): Outbox => ({
  magicLinks: MutableHashMap.empty(),
  emailOtps: MutableHashMap.empty(),
  resets: MutableHashMap.empty(),
  deletions: MutableHashMap.empty(),
});

const sent = (box: MutableHashMap.MutableHashMap<string, string>, key: string): string =>
  Option.getOrElse(MutableHashMap.get(box, key), () => `nothing sent to ${key}`);

/** `AnonymousUserStore` over the memory `UserServiceStore`. */
const anonymousUsers = Layer.effect(
  AnonymousUserStore,
  Effect.map(UserServiceStore, (users) => ({
    createAnonymousUser: Effect.flatMap(DateTime.now, (now) =>
      users.update({
        id: globalThis.crypto.randomUUID(),
        createdAt: now,
        updatedAt: now,
        attributes: { isAnonymous: true },
      }),
    ),
    deleteUser: users.delete,
  })),
);

/** The passwordless and reset flows' user stores, over the memory `EmailPasswordStore`. */
const flowUserStores = Layer.mergeAll(
  Layer.effect(
    MagicLinkUserStore,
    Effect.map(EmailPasswordStore, (store) => ({ createUser: store.createUser })),
  ),
  Layer.effect(
    EmailOtpUserStore,
    Effect.map(EmailPasswordStore, (store) => ({ createUser: store.createUser })),
  ),
  Layer.effect(
    PasswordResetUserStore,
    Effect.map(EmailPasswordStore, (store) => ({ setPasswordHash: store.setPasswordHash })),
  ),
);

const stores = Layer.mergeAll(
  Testing.memoryStores,
  Hooks.Default,
  PasswordHasher.layer({ iterations: 1 }),
  inlineDeliveryScheduler,
  Layer.succeed(PhoneOtpStore, Testing.memoryPhoneOtpStore()),
  Layer.succeed(DeviceAuthorizationStore, Testing.memoryDeviceAuthorizationStore()),
  Layer.succeed(ClientCertificateStore, Testing.memoryClientCertificateStore()),
  Layer.succeed(
    AccountActivityStore,
    Testing.memoryAccountActivityStore(Testing.memoryUserTable()),
  ),
  Layer.succeed(SsoSessionStore, memorySsoSessionStore()),
  SsfStreamStore.layerMemory,
  Layer.effectContext(Effect.sync(() => organizationStores(memoryOrganizations()))),
  Layer.succeed(AdminUserStore, {
    listUsers: notUsed,
    createUser: notUsed,
    setPasswordHash: notUsed,
  }),
);

const sessions = SessionService.layer(Testing.defaultSessionConfig).pipe(
  Layer.provideMerge(Layer.merge(stores, flowUserStores.pipe(Layer.provide(stores)))),
);

/**
 * `UserServiceStore` over the memory one, whose `delete` fails while
 * `failing()` holds.
 */
const failingUserDelete = (failing: () => boolean) =>
  Layer.effect(
    UserServiceStore,
    Effect.map(UserServiceStore, (inner) => ({
      ...inner,
      delete: (userId: string) =>
        failing()
          ? Effect.fail(new AuthError({ message: "user delete failed" }))
          : inner.delete(userId),
    })),
  ).pipe(Layer.provide(sessions));

/**
 * Every deleting service, and the sign-in flows whose tokens a deletion must
 * void, over one set of memory stores; each build starts empty. With
 * `failing`, the user row's delete fails while it holds.
 */
const world = (outbox: Outbox, failing?: () => boolean) =>
  Layer.mergeAll(
    AdminService.layer(),
    AccountManagementService.layer({
      sendChangeEmailVerification: () => Effect.void,
      sendEmailChangeNotice: () => Effect.void,
      sendDeleteAccountVerification: ({ user, token }) =>
        Effect.sync(() => void MutableHashMap.set(outbox.deletions, user.id, token)),
    }),
    ApiKeyService.layer().pipe(Layer.provideMerge(RateLimiter.layer())),
    AnonymousService.layer().pipe(Layer.provideMerge(anonymousUsers)),
    MagicLinkService.layer({
      sendMagicLink: (email, token) =>
        Effect.sync(() => void MutableHashMap.set(outbox.magicLinks, email, token)),
    }),
    EmailOtpService.layer({
      sendVerificationOtp: (email, otp) =>
        Effect.sync(() => void MutableHashMap.set(outbox.emailOtps, email, otp)),
    }),
    PasswordResetService.layer({
      sendResetPassword: (email, token) =>
        Effect.sync(() => void MutableHashMap.set(outbox.resets, email, token)),
    }),
    AuthLifecycleService.layer().pipe(
      Layer.provideMerge(
        Layer.mergeAll(
          EmailPasswordService.layer(),
          EmailVerificationService.layer({ sendEmail: () => Effect.void }),
          UserService.layer(),
        ),
      ),
    ),
  ).pipe(
    Layer.provideMerge(accountDeletionLayer),
    Layer.provideMerge(
      failing === undefined ? sessions : Layer.merge(sessions, failingUserDelete(failing)),
    ),
  );

type World = Layer.Success<ReturnType<typeof world>>;

/**
 * One built world, shared by the test's own effects and the HTTP handler
 * mounted over it, with the messages it sent.
 */
const harness = async (failing?: () => boolean) => {
  const outbox = makeOutbox();
  const context = await Effect.runPromise(Effect.scoped(Layer.build(world(outbox, failing))));
  const handler = asSameOriginBrowser(
    HttpServer.make({
      services: Layer.succeedContext(context),
      cookie: { secure: false },
      ipRateLimit: false,
    }).handler,
  );
  const run = <A, E>(effect: Effect.Effect<A, E, World>): Promise<A> =>
    Effect.runPromise(Effect.provide(effect, context));
  return { run, handler, outbox };
};

/** A new organization with no members; answers its id. */
const createOrganization = (name: string) =>
  Effect.gen(function* () {
    const id = globalThis.crypto.randomUUID();
    yield* (yield* OrganizationStore).createOrganization({
      id,
      name,
      slug: id,
      metadata: {},
      createdAt: yield* DateTime.now,
    });

    return id;
  });

const addMember = (
  organizationId: string,
  userId: string,
  role: string,
  status?: Member["status"],
) =>
  Effect.gen(function* () {
    return yield* (yield* MemberStore).createMember({
      id: globalThis.crypto.randomUUID(),
      organizationId,
      userId,
      role,
      ...definedKeys({ status }),
      createdAt: yield* DateTime.now,
    });
  });

/** One credential of every kind for `user`, and how to find each again. */
const seed = (user: Types.User, email: string, outbox: Outbox) =>
  Effect.gen(function* () {
    const now = yield* DateTime.now;
    const at = DateTime.toEpochMillis(now);
    const phone = `+1555${String(at).slice(-7)}${email.length}`;
    yield* (yield* UserServiceStore).update(user);
    const identifiers = yield* IdentifierStore;
    yield* identifiers.create(
      makeIdentifier({ userId: user.id, type: "email", value: email, verified: true, now }),
    );
    yield* identifiers.create(
      makeIdentifier({ userId: user.id, type: "phone", value: phone, now }),
    );
    const { token: sessionToken } = yield* (yield* SessionService).createSession(user.id);
    const apiKey = yield* (yield* ApiKeyService).create(user.id, { name: "CI" });
    yield* (yield* OAuthAccountStore).create({
      id: globalThis.crypto.randomUUID(),
      userId: user.id,
      provider: "github",
      providerId: globalThis.crypto.randomUUID(),
      accessToken: "provider-access-token",
      refreshToken: "provider-refresh-token",
      createdAt: DateTime.makeUnsafe(at),
      updatedAt: DateTime.makeUnsafe(at),
    });
    yield* (yield* CredentialStore).create({
      id: globalThis.crypto.randomUUID(),
      userId: user.id,
      publicKey: new Uint8Array([1, 2, 3]),
      algorithm: -7,
      counter: 0,
      createdAt: DateTime.makeUnsafe(at),
    });
    yield* (yield* ClientCertificateStore).create({
      id: globalThis.crypto.randomUUID(),
      userId: user.id,
      kind: "fingerprint",
      value: `fingerprint-${user.id}`,
      createdAt: now,
    });
    yield* (yield* MultiFactorStore).upsert({
      userId: user.id,
      secret: "JBSWY3DPEHPK3PXP",
      backupCodes: ["backup-code-hash"],
      verified: true,
      createdAt: DateTime.makeUnsafe(at),
    });
    yield* (yield* AccountActivityStore).recordSignIn(user.id, DateTime.makeUnsafe(at));
    yield* (yield* SsoSessionStore).record({
      id: `sso-session-${user.id}`,
      providerId: "sso-1",
      userId: user.id,
      subject: user.id,
      createdAt: DateTime.makeUnsafe(at),
      expiresAt: DateTime.makeUnsafe(at + 60_000),
    });
    yield* (yield* SsfStreamStore).putSubject({
      streamId: "stream-1",
      userId: user.id,
      subject: { format: "email", email },
      included: true,
    });
    const deviceHash = `device-${user.id}`;
    yield* (yield* TrustedDeviceStore).upsert({
      tokenHash: deviceHash,
      userId: user.id,
      createdAt: DateTime.makeUnsafe(at),
      expiresAt: DateTime.makeUnsafe(at + 60_000),
    });
    const oidcTokenHash = `oidc-${user.id}`;
    yield* (yield* OidcTokenStore).create({
      tokenHash: oidcTokenHash,
      kind: "refresh",
      clientId: "client",
      userId: user.id,
      scopes: ["openid"],
      expiresAt: DateTime.makeUnsafe(at + 60_000),
      createdAt: DateTime.makeUnsafe(at),
    });
    yield* (yield* OidcConsentStore).upsert({
      userId: user.id,
      clientId: "client",
      scopes: ["openid"],
      createdAt: DateTime.makeUnsafe(at),
      updatedAt: DateTime.makeUnsafe(at),
    });
    const oidcCodeHash = `oidc-code-${user.id}`;
    yield* (yield* OidcCodeStore).create({
      codeHash: oidcCodeHash,
      kind: "authorization_code",
      clientId: "client",
      userId: user.id,
      scopes: ["openid"],
      redirectUri: "https://client.example.com/callback",
      expiresAt: DateTime.makeUnsafe(at + 60_000),
      createdAt: DateTime.makeUnsafe(at),
    });
    const deviceCode = `device-code-${user.id}`;
    yield* (yield* DeviceAuthorizationStore).create({
      deviceCode,
      userCode: `user-code-${user.id}`,
      clientId: "client",
      scopes: [],
      status: "approved",
      userId: user.id,
      createdAt: DateTime.makeUnsafe(at),
      expiresAt: DateTime.makeUnsafe(at + 60_000),
      lastPolledAt: DateTime.makeUnsafe(at),
      interval: 5,
    });
    yield* (yield* AccountManagementStore).create({
      token: `change-email-${user.id}`,
      userId: user.id,
      purpose: "change-email",
      newEmail: `new-${email}`,
      createdAt: DateTime.makeUnsafe(at),
      expiresAt: DateTime.makeUnsafe(at + 60_000),
    });
    // The pending proofs the flows themselves issue, by user and by address.
    const verification = yield* (yield* EmailVerificationService).createVerification(
      user.id,
      email,
    );
    yield* (yield* PasswordResetService).requestPasswordReset(email);
    yield* (yield* MagicLinkService).send(email);
    yield* (yield* EmailOtpService).send(email, "sign-in");
    yield* (yield* PhoneOtpStore).upsert({
      phoneNumber: phone,
      otpHash: "otp-hash",
      purpose: "sign-in",
      attempts: 0,
      createdAt: DateTime.makeUnsafe(at),
      expiresAt: DateTime.makeUnsafe(at + 60_000),
    });
    // An organization of their own, with a team: the only member, so the
    // purge removes the membership without refusing.
    const organizationId = yield* createOrganization(`${email}'s organization`);
    yield* addMember(organizationId, user.id, "owner");
    const teamId = globalThis.crypto.randomUUID();
    const teams = yield* TeamStore;
    yield* teams.createTeam({
      id: teamId,
      organizationId,
      name: "Team",
      createdAt: DateTime.makeUnsafe(at),
      updatedAt: DateTime.makeUnsafe(at),
    });
    yield* teams.addTeamMember({
      id: globalThis.crypto.randomUUID(),
      teamId,
      userId: user.id,
      createdAt: DateTime.makeUnsafe(at),
    });

    return {
      organizationId,
      user,
      email,
      phone,
      sessionToken,
      apiKey: apiKey.key,
      deviceHash,
      oidcTokenHash,
      oidcCodeHash,
      deviceCode,
      verificationToken: verification.token,
      resetToken: sent(outbox.resets, email),
      magicLink: sent(outbox.magicLinks, email),
      emailOtp: sent(outbox.emailOtps, email),
    };
  });

type Seeded = Effect.Success<ReturnType<typeof seed>>;

const count = (found: Option.Option<unknown>) => (Option.isSome(found) ? 1 : 0);

/** How many of each credential kind `seeded.user` still holds. */
const inventory = (seeded: Seeded) =>
  Effect.gen(function* () {
    const id = seeded.user.id;
    return {
      user: count(yield* (yield* UserServiceStore).get(id)),
      identifiers: (yield* (yield* IdentifierStore).listByUser(id)).length,
      email: count(yield* lookupIdentifier(yield* IdentifierStore, "email", seeded.email)),
      sessions: (yield* (yield* SessionStore).listByUserId(id)).length,
      apiKeys: (yield* (yield* ApiKeyStore).listByUserId(id)).length,
      oauthAccounts: (yield* (yield* OAuthAccountStore).getByUserId(id)).length,
      passkeys: (yield* (yield* CredentialStore).listByUserId(id)).length,
      clientCertificates: (yield* (yield* ClientCertificateStore).listByUserId(id)).length,
      multiFactor: count(yield* (yield* MultiFactorStore).get(id)),
      trustedDevices: count(yield* (yield* TrustedDeviceStore).getByTokenHash(seeded.deviceHash)),
      accountActivity: count(yield* (yield* AccountActivityStore).lastSignIn(id)),
      ssoSessions: (yield* (yield* SsoSessionStore).find("sso-1", { subject: id })).length,
      ssfSubjects: count(yield* (yield* SsfStreamStore).getSubject("stream-1", id)),
      oidcTokens: count(yield* (yield* OidcTokenStore).get(seeded.oidcTokenHash)),
      oidcConsents: count(yield* (yield* OidcConsentStore).get(id, "client")),
      oidcCodes: count(yield* (yield* OidcCodeStore).get(seeded.oidcCodeHash)),
      deviceGrants: count(
        yield* (yield* DeviceAuthorizationStore).getByDeviceCode(seeded.deviceCode),
      ),
      passwordResets: count(yield* (yield* PasswordResetStore).get(sha256Hex(seeded.resetToken))),
      emailVerifications: count(yield* (yield* EmailVerificationStore).getLatestByUserId(id)),
      accountTokens: count(yield* (yield* AccountManagementStore).get(`change-email-${id}`)),
      magicLinks: count(yield* (yield* MagicLinkStore).getByEmail(seeded.email)),
      emailOtps: count(yield* (yield* EmailOtpStore).get(seeded.email, "sign-in")),
      phoneOtps: count(yield* (yield* PhoneOtpStore).get(seeded.phone, "sign-in")),
      memberships: (yield* (yield* MemberStore).listMembersByUser(id)).length,
      teamMemberships: (yield* (yield* TeamStore).listTeamsForMember(seeded.organizationId, id))
        .length,
      apiKeyValid: (yield* (yield* ApiKeyService).verify(seeded.apiKey)).valid,
    };
  });

const held = {
  user: 1,
  identifiers: 2,
  email: 1,
  sessions: 1,
  apiKeys: 1,
  oauthAccounts: 1,
  passkeys: 1,
  clientCertificates: 1,
  multiFactor: 1,
  trustedDevices: 1,
  accountActivity: 1,
  ssoSessions: 1,
  ssfSubjects: 1,
  oidcTokens: 1,
  oidcConsents: 1,
  oidcCodes: 1,
  deviceGrants: 1,
  passwordResets: 1,
  emailVerifications: 1,
  accountTokens: 1,
  magicLinks: 1,
  emailOtps: 1,
  phoneOtps: 1,
  memberships: 1,
  teamMemberships: 1,
  apiKeyValid: true,
};

const nothing = {
  user: 0,
  identifiers: 0,
  email: 0,
  sessions: 0,
  apiKeys: 0,
  oauthAccounts: 0,
  passkeys: 0,
  clientCertificates: 0,
  multiFactor: 0,
  trustedDevices: 0,
  accountActivity: 0,
  ssoSessions: 0,
  ssfSubjects: 0,
  oidcTokens: 0,
  oidcConsents: 0,
  oidcCodes: 0,
  deviceGrants: 0,
  passwordResets: 0,
  emailVerifications: 0,
  accountTokens: 0,
  magicLinks: 0,
  emailOtps: 0,
  phoneOtps: 0,
  memberships: 0,
  teamMemberships: 0,
  apiKeyValid: false,
};

const fixtureUser = (attributes: Types.Attributes = {}): Types.User => ({
  ...Testing.fixtureUser(),
  id: globalThis.crypto.randomUUID(),
  attributes,
});

/** The doomed account and a bystander, both holding one of everything. */
const seedAccounts = Effect.fn("seedAccounts")(function* (outbox: Outbox) {
  const doomed = yield* seed(fixtureUser(), "doomed@example.com", outbox);
  const bystander = yield* seed(fixtureUser(), "bystander@example.com", outbox);

  return { doomed, bystander, before: yield* inventory(doomed) };
});

/** A platform administrator with a session, for the admin routes. */
const seedAdmin = Effect.fn("seedAdmin")(function* () {
  const admin = fixtureUser({ role: "admin" });
  yield* (yield* UserServiceStore).update(admin);
  const { token } = yield* (yield* SessionService).createSession(admin.id);

  return { admin, token };
});

/** A JSON request body, as the wire carries it. */
const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const request = (method: string, path: string, sessionToken: string, body?: Schema.Json) =>
  new Request(`http://test${path}`, {
    method,
    headers: {
      cookie: `conduit_session=${sessionToken}`,
      ...definedKeys({
        "content-type": body !== undefined ? "application/vnd.api+json" : undefined,
      }),
    },
    ...definedKeys({ body: body !== undefined ? toJson(body) : undefined }),
  });

describe("every path that deletes a user deletes everything the account holds", () => {
  it.effect("AdminService.removeUser", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { doomed, bystander, before } = yield* seedAccounts(outbox);
            expect(before).toEqual(held);
            const { admin } = yield* seedAdmin();
            yield* (yield* AdminService).removeUser(admin, doomed.user.id);
            expect(yield* inventory(doomed)).toEqual(nothing);
            expect(yield* inventory(bystander)).toEqual(held);
          }),
        ),
      );
    }),
  );

  it.effect("HTTP DELETE /admin/users/:id", () =>
    Effect.gen(function* () {
      const { run, handler, outbox } = yield* Effect.promise(() => harness());
      const { doomed, bystander, before, adminToken } = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const seeded = yield* seedAccounts(outbox);
            const { token } = yield* seedAdmin();

            return { ...seeded, adminToken: token };
          }),
        ),
      );
      expect(before).toEqual(held);
      const response = yield* Effect.promise(() =>
        handler(request("DELETE", `/admin/users/${doomed.user.id}`, adminToken)),
      );
      expect(response.status).toBe(204);
      expect(yield* Effect.promise(() => run(inventory(doomed)))).toEqual(nothing);
      expect(yield* Effect.promise(() => run(inventory(bystander)))).toEqual(held);
    }),
  );

  it.effect("AccountManagementService.confirmAccountDeletion", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { doomed, bystander, before } = yield* seedAccounts(outbox);
            expect(before).toEqual(held);
            const accounts = yield* AccountManagementService;
            const { token } = yield* accounts.requestAccountDeletion(doomed.user.id);
            expect(yield* accounts.confirmAccountDeletion(token)).toEqual({
              userId: doomed.user.id,
            });
            expect(yield* inventory(doomed)).toEqual(nothing);
            expect(yield* inventory(bystander)).toEqual(held);
            // The token was spent with the rest.
            expect(Option.isNone(yield* (yield* AccountManagementStore).get(token))).toBe(true);
          }),
        ),
      );
    }),
  );

  it.effect("HTTP POST /account-deletions, then POST /account-deletions/redemptions", () =>
    Effect.gen(function* () {
      const { run, handler, outbox } = yield* Effect.promise(() => harness());
      const { doomed, bystander, before } = yield* Effect.promise(() => run(seedAccounts(outbox)));
      expect(before).toEqual(held);
      const requested = yield* Effect.promise(() =>
        handler(
          request("POST", "/account-deletions", doomed.sessionToken, {
            data: { type: "account-deletions" },
          }),
        ),
      );
      expect(requested.status).toBe(202);
      const redeemed = yield* Effect.promise(() =>
        handler(
          request("POST", "/account-deletions/redemptions", doomed.sessionToken, {
            data: {
              type: "account-deletion-redemptions",
              attributes: { token: sent(outbox.deletions, doomed.user.id) },
            },
          }),
        ),
      );
      expect(redeemed.status).toBe(204);
      expect(yield* Effect.promise(() => run(inventory(doomed)))).toEqual(nothing);
      expect(yield* Effect.promise(() => run(inventory(bystander)))).toEqual(held);
    }),
  );

  it.effect("AnonymousService.linkAccount deletes the anonymous user and what it holds", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { bystander } = yield* seedAccounts(outbox);
            const anonymous = yield* AnonymousService;
            const { user } = yield* anonymous.signInAnonymous();
            const guest = yield* seed(user, "guest@example.com", outbox);
            yield* anonymous.linkAccount(user, bystander.user);
            expect(yield* inventory(guest)).toEqual(nothing);
            expect(yield* inventory(bystander)).toEqual(held);
          }),
        ),
      );
    }),
  );

  it.effect("UserService.deleteUser, through AccountDeletion", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { doomed, bystander, before } = yield* seedAccounts(outbox);
            expect(before).toEqual(held);
            yield* (yield* UserService).deleteUser(doomed.user.id);
            expect(yield* inventory(doomed)).toEqual(nothing);
            expect(yield* inventory(bystander)).toEqual(held);
          }),
        ),
      );
    }),
  );

  it.effect("AccountDeletion.deleteUser", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { doomed, bystander, before } = yield* seedAccounts(outbox);
            expect(before).toEqual(held);
            yield* (yield* AccountDeletion).deleteUser(doomed.user.id);
            expect(yield* inventory(doomed)).toEqual(nothing);
            expect(yield* inventory(bystander)).toEqual(held);
          }),
        ),
      );
    }),
  );

  it.effect("the user row goes last: a failing delete leaves the user, and a retry finishes", () =>
    Effect.gen(function* () {
      let failDelete = true;
      const { run, outbox } = yield* Effect.promise(() => harness(() => failDelete));
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { doomed, before } = yield* seedAccounts(outbox);
            expect(before).toEqual(held);
            const { admin } = yield* seedAdmin();
            const removal = (yield* AdminService).removeUser(admin, doomed.user.id);
            const failure = yield* Effect.flip(removal);
            expect(failure.message).toBe("user delete failed");
            // Everything but the row is gone; no row names a missing user.
            expect(yield* inventory(doomed)).toEqual({ ...nothing, user: 1 });
            failDelete = false;
            yield* removal;
            expect(yield* inventory(doomed)).toEqual(nothing);
          }),
        ),
      );
    }),
  );
});

describe("a deleted user's address can be claimed again, and nothing sent before reaches the new account", () => {
  it.effect(
    "the email signs up again; the old reset, verification, magic link and code all fail",
    () =>
      Effect.gen(function* () {
        const { run, outbox } = yield* Effect.promise(() => harness());
        yield* Effect.promise(() =>
          run(
            Effect.gen(function* () {
              const { doomed } = yield* seedAccounts(outbox);
              const { admin } = yield* seedAdmin();
              yield* (yield* AdminService).removeUser(admin, doomed.user.id);

              // A new account claims the address.
              const signedUp = yield* (yield* EmailPasswordService).signUp({
                email: doomed.email,
                password: "a new and different passphrase",
              });
              expect(signedUp.user.id).not.toBe(doomed.user.id);
              const holder = yield* lookupIdentifier(yield* IdentifierStore, "email", doomed.email);
              expect(Option.getOrUndefined(holder)?.userId).toBe(signedUp.user.id);

              // Nothing sent to the old account works, for it or for the new one.
              const reset = yield* Effect.flip(
                (yield* PasswordResetService).resetPassword(
                  doomed.resetToken,
                  "taken over at last",
                ),
              );
              expect(reset._tag).toBe("PasswordResetError");
              const verified = yield* Effect.flip(
                (yield* EmailVerificationService).verifyToken(doomed.verificationToken),
              );
              expect(verified._tag).toBe("EmailVerificationError");
              const link = yield* Effect.flip((yield* MagicLinkService).verify(doomed.magicLink));
              expect(link._tag).toBe("MagicLinkError");
              const code = yield* Effect.flip(
                (yield* EmailOtpService).signIn(doomed.email, doomed.emailOtp),
              );
              expect(code._tag).toBe("EmailOtpError");

              // No session was minted for the new account by any of them.
              expect(yield* (yield* SessionStore).listByUserId(signedUp.user.id)).toHaveLength(
                signedUp.session === undefined ? 0 : 1,
              );
            }),
          ),
        );
      }),
  );
});

const expectLastOwner = (error: { readonly _tag: string }, acme: string) => {
  expect(error).toBeInstanceOf(LastOrganizationOwnerError);
  expect(error).toMatchObject({
    organizationId: acme,
    message: expect.stringContaining("'Acme'"),
  });
};

describe("the last owner of an organization that has other members is not deleted", () => {
  /** The doomed user owns "Acme" alone; the bystander is a plain member of it. */
  const seedSharedOrganization = Effect.fn("seedSharedOrganization")(function* (outbox: Outbox) {
    const seeded = yield* seedAccounts(outbox);
    const acme = yield* createOrganization("Acme");
    yield* addMember(acme, seeded.doomed.user.id, "owner");
    yield* addMember(acme, seeded.bystander.user.id, "member");

    return { ...seeded, acme, before: yield* inventory(seeded.doomed) };
  });

  /** The doomed account still holds everything, and Acme keeps both members. */
  const untouched = (shared: Effect.Success<ReturnType<typeof seedSharedOrganization>>) =>
    Effect.gen(function* () {
      expect(yield* inventory(shared.doomed)).toEqual(shared.before);
      expect(shared.before).toEqual({ ...held, memberships: 2 });
      expect((yield* (yield* MemberStore).listMembersByOrganization(shared.acme)).length).toBe(2);
    });

  const servicePaths: ReadonlyArray<
    readonly [string, (userId: string) => Effect.Effect<unknown, { readonly _tag: string }, World>]
  > = [
    [
      "AdminService.removeUser",
      (userId) =>
        Effect.gen(function* () {
          const { admin } = yield* seedAdmin();
          return yield* (yield* AdminService).removeUser(admin, userId);
        }),
    ],
    [
      "AccountManagementService.confirmAccountDeletion",
      (userId) =>
        Effect.gen(function* () {
          const accounts = yield* AccountManagementService;
          const { token } = yield* accounts.requestAccountDeletion(userId);
          return yield* accounts.confirmAccountDeletion(token).pipe(
            // The token is kept, so the user can confirm once ownership moves.
            Effect.tapError(() =>
              Effect.gen(function* () {
                const kept = yield* (yield* AccountManagementStore).get(sha256Hex(token));
                expect(Option.isSome(kept)).toBe(true);
              }),
            ),
          );
        }),
    ],
    [
      "UserService.deleteUser",
      (userId) => Effect.flatMap(UserService, (state) => state.deleteUser(userId)),
    ],
    [
      "AccountDeletion.deleteUser",
      (userId) => Effect.flatMap(AccountDeletion, (state) => state.deleteUser(userId)),
    ],
  ];

  it.each(servicePaths)("%s refuses with an error naming the organization", async (_, remove) => {
    const { run, outbox } = await harness();
    await run(
      Effect.gen(function* () {
        const seeded = yield* seedSharedOrganization(outbox);
        expectLastOwner(
          yield* Effect.flip(Effect.asVoid(remove(seeded.doomed.user.id))),
          seeded.acme,
        );
        yield* untouched(seeded);
      }),
    );
  });

  it.effect("AnonymousService.linkAccount refuses before its callback, and keeps the guest", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { bystander } = yield* seedAccounts(outbox);
            const anonymous = yield* AnonymousService;
            const { user } = yield* anonymous.signInAnonymous();
            const guest = yield* seed(user, "guest@example.com", outbox);
            const acme = yield* createOrganization("Acme");
            yield* addMember(acme, user.id, "owner");
            yield* addMember(acme, bystander.user.id, "member");
            const before = yield* inventory(guest);
            expectLastOwner(yield* Effect.flip(anonymous.linkAccount(user, bystander.user)), acme);
            expect(yield* inventory(guest)).toEqual(before);
          }),
        ),
      );
    }),
  );

  it.effect("HTTP DELETE /admin/users/:id answers 409", () =>
    Effect.gen(function* () {
      const { run, handler, outbox } = yield* Effect.promise(() => harness());
      const { seeded, adminToken } = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const shared = yield* seedSharedOrganization(outbox);
            const { token } = yield* seedAdmin();

            return { seeded: shared, adminToken: token };
          }),
        ),
      );
      const response = yield* Effect.promise(() =>
        handler(request("DELETE", `/admin/users/${seeded.doomed.user.id}`, adminToken)),
      );
      expect(response.status).toBe(409);
      expect(yield* Effect.promise(() => response.text())).toContain("Acme");
      yield* Effect.promise(() => run(untouched(seeded)));
    }),
  );

  it.effect("HTTP POST /account-deletions/redemptions answers 409", () =>
    Effect.gen(function* () {
      const { run, handler, outbox } = yield* Effect.promise(() => harness());
      const seeded = yield* Effect.promise(() => run(seedSharedOrganization(outbox)));
      yield* Effect.promise(() =>
        handler(
          request("POST", "/account-deletions", seeded.doomed.sessionToken, {
            data: { type: "account-deletions" },
          }),
        ),
      );
      const redeemed = yield* Effect.promise(() =>
        handler(
          request("POST", "/account-deletions/redemptions", seeded.doomed.sessionToken, {
            data: {
              type: "account-deletion-redemptions",
              attributes: { token: sent(outbox.deletions, seeded.doomed.user.id) },
            },
          }),
        ),
      );
      expect(redeemed.status).toBe(409);
      yield* Effect.promise(() => run(untouched(seeded)));
    }),
  );

  it.effect("another active owner lets the user go, and the organization keeps its members", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const seeded = yield* seedSharedOrganization(outbox);
            yield* addMember(seeded.acme, globalThis.crypto.randomUUID(), "owner");
            yield* (yield* AccountDeletion).deleteUser(seeded.doomed.user.id);
            expect(yield* inventory(seeded.doomed)).toEqual(nothing);
            const left = yield* (yield* MemberStore).listMembersByOrganization(seeded.acme);
            expect(left.map((member) => member.role).toSorted()).toEqual(["member", "owner"]);
          }),
        ),
      );
    }),
  );

  it.effect("a deactivated owner does not count as another owner", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const seeded = yield* seedSharedOrganization(outbox);
            yield* addMember(seeded.acme, globalThis.crypto.randomUUID(), "owner", "inactive");
            expectLastOwner(
              yield* Effect.flip((yield* AccountDeletion).deleteUser(seeded.doomed.user.id)),
              seeded.acme,
            );
          }),
        ),
      );
    }),
  );

  it.effect("a deactivated owner's own membership does not hold the deletion back", () =>
    Effect.gen(function* () {
      const { run, outbox } = yield* Effect.promise(() => harness());
      yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const { doomed, bystander } = yield* seedAccounts(outbox);
            const acme = yield* createOrganization("Acme");
            yield* addMember(acme, doomed.user.id, "owner", "inactive");
            yield* addMember(acme, bystander.user.id, "member");
            yield* (yield* AccountDeletion).deleteUser(doomed.user.id);
            expect(yield* inventory(doomed)).toEqual(nothing);
          }),
        ),
      );
    }),
  );
});
