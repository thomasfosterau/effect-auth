import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";
import {
  CA_CERTIFICATE,
  GOOD_CERTIFICATE,
  KEY_ENCIPHERMENT_CERTIFICATE,
  WEAK_RSA_CERTIFICATE,
} from "./testing/IdpCertificates.ts";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import {
  memoryApiKeyStore,
  memoryEmailPasswordStore,
  memoryOAuthAccountStore,
} from "./testing/MemoryStores.ts";
import { OAuthAccountStore } from "./oauth/OAuthAccount.ts";
import type * as OAuth from "./oauth/OAuth.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import { HttpClient } from "effect/http";

import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Struct from "effect/Struct";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { AuthError, UserNotFoundError } from "./Errors.ts";
import { Hooks } from "./Hooks.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { UserServiceStore, UserService } from "./User.ts";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import {
  EmailPasswordService,
  EmailPasswordStore,
  exemptFromSecondFactor,
  type SecondFactorGate,
} from "./email/EmailPassword.ts";
import { PasswordHasher } from "./password/Password.ts";
import { EmailVerificationService } from "./email/EmailVerification.ts";
import { PasswordResetService } from "./password/PasswordReset.ts";
import { type AuthServices } from "./http/HttpServer.ts";
import * as HttpServer from "./http/HttpServer.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import {
  memoryOrganizationDomainStore,
  OrganizationDomainStore,
  layer as organizationLayer,
  MemberStore,
  OrganizationStore,
  organizationStores,
  type OrganizationStoresImplementation,
  type Member,
  type Organization,
  type OrganizationDomain,
} from "./Organization.ts";
import { type SsoProvider } from "./Sso.ts";
import { type OAuthCreateUserInput, OAuthStateStore, OAuthUserStore } from "./oauth/OAuth.ts";
import { oauthStateStoreKV } from "./KeyValueStores.ts";
import { KeyValueStore } from "effect/persistence";
import { SsoProviderStore, SsoError, SsoService, SsoUpstreamError } from "./Sso.ts";
import * as Sso from "./Sso.ts";
import * as ManagedUser from "./ManagedUser.ts";
import {
  memorySamlReplayStore,
  SamlReplayStore,
  samlReplayKey,
  SamlVerifier,
  type SamlAssertion,
  type SamlAuthnRequestInput,
  type SamlReplayRecord,
} from "./Saml.ts";
import type * as Types from "./Types.ts";
import { expectSpecJson, mediaTypeOf } from "./testing/WireFormat.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { globalFetchHttpClient, runPromiseHttp } from "./testing/HttpClient.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { asSameOriginBrowser } from "./testing/SameOriginBrowser.ts";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

/** A JSON response body, decoded against the shape the test reads from it. */
const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

// The response bodies several tests read.
/** An `sso-providers` resource: its id, and its attributes field by field. */
const ProviderDocument = Schema.Struct({
  data: Schema.Struct({ id: Schema.String, attributes: Schema.JsonObject }),
});

/** The `organization` relationship of a registered connection: its linkage, or `null`. */
const providerOrganization = async (response: Response) =>
  (
    await jsonBody(
      response,
      Schema.Struct({
        data: Schema.Struct({
          relationships: Schema.Struct({
            organization: Schema.Struct({
              data: Schema.NullOr(Schema.Struct({ type: Schema.String, id: Schema.String })),
            }),
          }),
        }),
      }),
    )
  ).data.relationships.organization.data;

/** A registered connection's attributes. */
const providerAttributes = async (response: Response) =>
  (await jsonBody(response, ProviderDocument)).data.attributes;

/** A registered connection's id. */
const providerIdOf = async (response: Response) =>
  (await jsonBody(response, ProviderDocument)).data.id;

/** The IdP URL and round-trip state a started sign-in (`sso-authorizations`) answers. */
const signInUrl = async (response: Response) => {
  const { data } = await jsonBody(
    response,
    Schema.Struct({
      data: Schema.Struct({ id: Schema.String, attributes: Schema.Struct({ url: Schema.String }) }),
    }),
  );
  return { url: data.attributes.url, state: data.id };
};

const UserEmailBody = Schema.Struct({ user: Schema.Struct({ email: Schema.String }) });

/** Swap `globalThis.fetch` for a route handler while `thunk` runs. */
const withFetch = <A>(
  routes: Readonly<Record<string, Schema.Json>>,
  thunk: () => Promise<A>,
): Promise<A> => {
  const original = globalThis.fetch;
  globalThis.fetch = (input) => {
    const url = Predicate.isString(input) ? input : input instanceof URL ? input.href : input.url;
    const key = Struct.keys(routes).find((text) => url.startsWith(text));
    const body = key ? routes[key] : { error: "no route" };
    return Promise.resolve(
      new Response(encodeJson(body), { headers: { "content-type": "application/json" } }),
    );
  };
  return new Promise<A>((resolve) => resolve(thunk())).finally(() => {
    globalThis.fetch = original;
  });
};

/**
 * The real `KeyValueStore`-backed state store over its own in-memory map,
 * built once so every run of a test's layer shares it.
 */
const kvStateStore = (): typeof OAuthStateStore.Service =>
  Effect.runSync(oauthStateStoreKV.pipe(Effect.provide(KeyValueStore.layerMemory)));

const makeStores = (
  overrides: {
    readonly domainStore?: typeof OrganizationDomainStore.Service;
    /** Seed org-1's verified acme.test claim. Default `true`. */
    readonly claimAcme?: boolean;
  } = {},
) => {
  const providers = MutableHashMap.empty<string, SsoProvider>();
  const users = MutableHashMap.empty<string, Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const identifiers = memoryIdentifierStore(identifierRecords);
  const members: Member[] = [];
  const organizations = MutableHashMap.empty<string, Organization>();
  const domainRecords = MutableHashMap.empty<string, OrganizationDomain>();
  const domainStore = overrides.domainStore ?? memoryOrganizationDomainStore(domainRecords);
  let userSeq = 0;
  /** The `identifier` each `createUser` call was given. */
  const createdWith: Array<OAuthCreateUserInput["identifier"]> = [];

  const ssoStore: typeof SsoProviderStore.Service = {
    create: (ssoProvider) =>
      Effect.sync(() => (MutableHashMap.set(providers, ssoProvider.id, ssoProvider), ssoProvider)),
    getById: (id) => Effect.succeed(MutableHashMap.get(providers, id)),
    getByDomain: (domain) =>
      Effect.succeed(
        Array.findFirst(MutableHashMap.values(providers), (value) => value.domain === domain),
      ),
    list: Effect.sync(() => Array.fromIterable(MutableHashMap.values(providers))),
    update: (ssoProvider) =>
      Effect.sync(() =>
        MutableHashMap.has(providers, ssoProvider.id)
          ? (MutableHashMap.set(providers, ssoProvider.id, ssoProvider), Option.some(ssoProvider))
          : Option.none(),
      ),
    delete: (id) => Effect.sync(() => void MutableHashMap.remove(providers, id)),
  };

  const userStore = {
    getUser: (userId: string) => {
      const orUndefined = Option.getOrUndefined(MutableHashMap.get(users, userId));
      return orUndefined
        ? Effect.succeed(orUndefined)
        : Effect.fail(new UserNotFoundError({ message: "nf", userId }));
    },
    createUser: (input: OAuthCreateUserInput) =>
      Effect.sync(() => {
        createdWith.push(input.identifier);
        const now = DateTime.nowUnsafe();
        const user: Types.User = {
          id: `u${++userSeq}`,
          ...(input.name !== undefined && { name: input.name }),
          ...(input.image !== undefined && { image: input.image }),
          createdAt: now,
          updatedAt: now,
          attributes: input.attributes ?? {},
        };
        MutableHashMap.set(users, user.id, user);
        return { user, created: true };
      }),
  };

  const coreUserStore: typeof UserStore.Service = {
    get: (userId) => Effect.sync(() => MutableHashMap.get(users, userId)),
  };

  const stateStore = kvStateStore();

  const passwordHashes = MutableHashMap.empty<string, string>();
  const sessionsCleared: Array<string> = [];
  const sessionManager: typeof SessionService.Service = {
    createSession: (userId) =>
      Effect.succeed({
        session: {
          id: `s-${userId}`,
          userId,
          expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 3600_000 }),
          createdAt: DateTime.nowUnsafe(),
          lastActivityAt: DateTime.nowUnsafe(),
          attributes: {},
        },
        token: `token-${userId}`,
      }),
    validateSession: () => Effect.die("unused"),
    invalidateSession: () => Effect.die("unused"),
    invalidateUserSessions: (userId) => Effect.sync(() => void sessionsCleared.push(userId)),
    listSessions: () => Effect.succeed([]),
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
    // Read for the organization's `defaultRole`, and by JIT provisioning:
    getOrganizationById: (organizationId: string) =>
      Effect.succeed(MutableHashMap.get(organizations, organizationId)),
    countMembersByOrganization: (organizationId: string) =>
      Effect.succeed(members.filter((member) => member.organizationId === organizationId).length),
    // Unused by SSO:
    createOrganization: () => Effect.die("unused"),
    getOrganizationBySlug: () => Effect.die("unused"),
    updateOrganization: () => Effect.die("unused"),
    deleteOrganization: () => Effect.die("unused"),
    updateMember: () => Effect.die("unused"),
    deleteMember: () => Effect.die("unused"),
    listMembersByOrganization: () => Effect.die("unused"),
    listMembersByUser: () => Effect.die("unused"),
    createInvitation: () => Effect.die("unused"),
    getInvitation: () => Effect.die("unused"),
    updateInvitation: () => Effect.die("unused"),
    listInvitationsByOrganization: () => Effect.die("unused"),
    listInvitationsByEmail: () => Effect.die("unused"),
    createTeam: () => Effect.die("unused"),
    getTeam: () => Effect.die("unused"),
    updateTeam: () => Effect.die("unused"),
    deleteTeam: () => Effect.die("unused"),
    listTeams: () => Effect.die("unused"),
    addTeamMember: () => Effect.die("unused"),
    getTeamMemberById: () => Effect.die("unused"),
    removeTeamMember: () => Effect.die("unused"),
    listTeamMembers: () => Effect.die("unused"),
    listTeamsForMember: () => Effect.die("unused"),
    upsertOrgRole: () => Effect.die("unused"),
    getOrgRole: () => Effect.die("unused"),
    getOrgRoleById: () => Effect.die("unused"),
    listOrgRoles: () => Effect.die("unused"),
    deleteOrgRole: () => Effect.die("unused"),
  };

  const emailPasswords = memoryEmailPasswordStore({
    users: MutableHashMap.empty(),
    passwordHashes,
  });

  const layer = Layer.mergeAll(
    Layer.succeed(SsoProviderStore)(ssoStore),
    Layer.succeed(OAuthStateStore)(stateStore),
    Layer.succeed(OAuthUserStore)(userStore),
    Layer.succeed(IdentifierStore)(identifiers),
    Layer.succeed(UserStore)(coreUserStore),
    Layer.succeed(SessionService)(sessionManager),
    Layer.succeed(EmailPasswordStore)(emailPasswords),
    Layer.succeedContext(organizationStores(orgStore)),
    Layer.succeed(OrganizationDomainStore)(domainStore),
    // The organization service is what SSO asks for JIT membership; wiring it
    // here means every sign-in test walks that path (and finds nothing to do
    // unless the test claimed a domain).
    organizationLayer().pipe(
      Layer.provide(
        Layer.mergeAll(
          Layer.succeedContext(organizationStores(orgStore)),
          Layer.succeed(IdentifierStore)(identifiers),
          Layer.succeed(OrganizationDomainStore)(domainStore),
          Layer.succeed(SessionService)(sessionManager),
          Layer.succeed(EmailPasswordStore)(emailPasswords),
          Layer.succeed(UserStore)(coreUserStore),
        ),
      ),
    ),
    Hooks.Default,
    testCryptoLayer,
  );

  /** Register an organization row, with whatever JIT settings a test needs. */
  const seedOrganization = (
    organizationId: string,
    organizationOverrides: Partial<Organization> = {},
  ): Organization => {
    const organization: Organization = {
      id: organizationId,
      name: organizationId,
      slug: organizationId,
      metadata: {},
      createdAt: DateTime.nowUnsafe(),
      ...organizationOverrides,
    };
    MutableHashMap.set(organizations, organization.id, organization);
    return organization;
  };

  /** Claim `domain` for `organizationId`, in the given verification state. */
  const seedDomain = (
    organizationId: string,
    domain: string,
    verificationState: OrganizationDomain["verificationState"] = "verified",
  ): OrganizationDomain => {
    const record: OrganizationDomain = {
      id: `dom-${MutableHashMap.size(domainRecords) + 1}`,
      organizationId,
      domain,
      verificationState,
      verificationStrategy: "manual",
      createdAt: DateTime.nowUnsafe(),
      ...(verificationState === "verified" && {
        verifiedAt: DateTime.nowUnsafe(),
      }),
    };
    MutableHashMap.set(domainRecords, record.id, record);
    return record;
  };

  // The ACME connections' organization holds acme.test, so they manage its
  // addresses; the managed-user cases below claim nothing else.
  if (overrides.claimAcme !== false) seedDomain("org-1", "acme.test");

  return {
    layer,
    providers,
    users,
    identifiers,
    createdWith,
    members,
    organizations,
    seedOrganization,
    seedDomain,
    passwordHashes,
    sessionsCleared,
  };
};

const ACME = {
  issuer: "https://idp.acme.test",
  domain: "acme.test",
  clientId: "client-1",
  clientSecret: "secret-1",
  redirectUri: "https://app/api/auth/sso/callback",
  authorizationEndpoint: "https://idp.acme.test/authorize",
  tokenEndpoint: "https://idp.acme.test/token",
  userInfoEndpoint: "https://idp.acme.test/userinfo",
  organizationId: "org-1",
};

/**
 * The same IdP round trip as above, but with the connection carrying no
 * organization: any membership that appears came from JIT provisioning.
 */
const jitFixture = (
  overrides: { readonly domainStore?: typeof OrganizationDomainStore.Service } = {},
) => {
  const { organizationId: _connectionOrganization, ...withoutOrganization } = ACME;
  // An organization-less connection is bound to its own domain, so no claim.
  const stores = makeStores({ ...overrides, claimAcme: false });
  const idpRoutes = {
    "https://idp.acme.test/token": { access_token: "at", token_type: "bearer" },
    "https://idp.acme.test/userinfo": {
      sub: "idp-user-42",
      email: "worker@acme.test",
      email_verified: true,
    },
  };
  /** Sign in through the IdP; `extra` adds stores beside the fixture's. */
  const signIn = async <ROut = never>(extra?: Layer.Layer<ROut>) => {
    const layer = extra === undefined ? stores.layer : Layer.merge(stores.layer, extra);
    const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(layer)));
    await Effect.runPromise(
      sso.registerProvider("admin", withoutOrganization).pipe(Effect.provide(layer)),
    );
    return withFetch(idpRoutes, () =>
      Effect.runPromise(
        Effect.gen(function* () {
          const start = yield* sso.signIn({ email: "worker@acme.test" });
          return yield* sso.handleCallback(start.state, "auth-code");
        }).pipe(Effect.provide(layer)),
      ),
    );
  };
  return { ...stores, signIn };
};

describe("SsoService", () => {
  it.effect("registers a provider and routes sign-in by email domain", () =>
    Effect.gen(function* () {
      const { layer } = makeStores();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(layer))),
      );

      const result = yield* Effect.gen(function* () {
        const provider = yield* sso.registerProvider("admin", ACME);
        const resolved = yield* sso.resolveProviderForEmail("worker@ACME.test");
        const start = yield* sso.signIn({ email: "worker@acme.test" });

        return { provider, resolved, start };
      }).pipe(Effect.provide(layer));

      expect(result.provider.domain).toBe("acme.test");
      expect(Option.getOrUndefined(result.resolved)?.id).toBe(result.provider.id);
      const url = new URL(result.start.url);
      expect(url.origin + url.pathname).toBe("https://idp.acme.test/authorize");
      expect(url.searchParams.get("client_id")).toBe("client-1");
      expect(url.searchParams.get("state")).toBe(result.start.state);
    }),
  );

  it("provisions a user + org membership on first login and reuses on the second", async () => {
    const { layer, users, identifiers, createdWith, members } = makeStores();
    const sso = await runPromiseHttp(
      Sso.make({ defaultRole: "member" }).pipe(Effect.provide(layer)),
    );

    const idpRoutes = {
      "https://idp.acme.test/token": { access_token: "at", token_type: "bearer" },
      "https://idp.acme.test/userinfo": {
        sub: "idp-user-9",
        email: "worker@acme.test",
        email_verified: true,
        name: "Worker Bee",
      },
    };

    const signInFlow = () =>
      Effect.gen(function* () {
        const start = yield* sso.signIn({ email: "worker@acme.test" });
        return yield* sso.handleCallback(start.state, "auth-code");
      }).pipe(Effect.provide(layer));

    // Register once.
    await Effect.runPromise(sso.registerProvider("admin", ACME).pipe(Effect.provide(layer)));

    // First login: creates the user and the org membership.
    const first = await withFetch(idpRoutes, () => Effect.runPromise(signInFlow()));
    expect(first.isNewUser).toBe(true);
    const emailIdentifier = await Effect.runPromise(
      identifiers.getByValue("email", "worker@acme.test"),
    );
    expect(Option.getOrUndefined(emailIdentifier)?.userId).toBe(first.user.id);
    expect(Option.getOrUndefined(emailIdentifier)?.verified).toBe(true);
    // The store was handed the address to create the user with.
    expect(createdWith).toEqual([
      {
        type: "email",
        value: "worker@acme.test",
        verified: true,
        verifiedAt: expect.objectContaining({ _tag: "Utc" }),
      },
    ]);
    expect(first.session?.userId).toBe(first.user.id);
    expect(members).toEqual([
      { ...members[0], organizationId: "org-1", userId: first.user.id, role: "member" },
    ]);
    expect(MutableHashMap.size(users)).toBe(1);

    // Second login: reuses the same user, no duplicate membership.
    const second = await withFetch(idpRoutes, () => Effect.runPromise(signInFlow()));
    expect(second.isNewUser).toBe(false);
    expect(second.user.id).toBe(first.user.id);
    expect(MutableHashMap.size(users)).toBe(1);
    expect(members.length).toBe(1);
  });

  it.effect(
    "clears a squatter's password, sessions and credentials when the IdP proves the address",
    () =>
      Effect.gen(function* () {
        const fx = jitFixture();
        // A squatter signed up with the address and a password they know; it was
        // never verified.
        const now = yield* DateTime.now;
        MutableHashMap.set(fx.users, "user-squat", {
          id: "user-squat",
          createdAt: now,
          updatedAt: now,
          attributes: {},
        });
        yield* fx.identifiers.create(
          makeIdentifier({
            userId: "user-squat",
            type: "email",
            value: "worker@acme.test",
            now: yield* DateTime.now,
          }),
        );
        MutableHashMap.set(fx.passwordHashes, "user-squat", "squatter-hash");

        // The squatter also minted an API key, which the first proof removes.
        const apiKeys = memoryApiKeyStore();
        yield* apiKeys.create({
          id: "squatter-key",
          start: "abcdef",
          keyHash: "squatter-key-hash",
          userId: "user-squat",
          enabled: true,
          metadata: {},
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        });

        const result = yield* Effect.promise(() => fx.signIn(Layer.succeed(ApiKeyStore, apiKeys)));

        expect(result.isNewUser).toBe(false);
        expect(result.user.id).toBe("user-squat");
        expect(MutableHashMap.has(fx.passwordHashes, "user-squat")).toBe(false);
        expect(fx.sessionsCleared).toEqual(["user-squat"]);
        const identifier = yield* fx.identifiers.getByValue("email", "worker@acme.test");
        expect(yield* apiKeys.listByUserId("user-squat")).toEqual([]);
        expect(Option.getOrUndefined(identifier)?.verified).toBe(true);
      }),
  );

  it.effect("provisions JIT membership from a verified domain when the organization opts in", () =>
    Effect.gen(function* () {
      const fx = jitFixture();
      fx.seedOrganization("org-jit", { jitProvisioning: true, defaultRole: "admin" });
      fx.seedDomain("org-jit", "acme.test");

      const result = yield* Effect.promise(() => fx.signIn());

      expect(result.isNewUser).toBe(true);
      expect(fx.members).toEqual([
        {
          ...fx.members[0],
          organizationId: "org-jit",
          userId: result.user.id,
          role: "admin",
          status: "active",
        },
      ]);
    }),
  );

  it.effect("leaves JIT alone by default, and for an unverified domain claim", () =>
    Effect.gen(function* () {
      const optedOut = jitFixture();
      optedOut.seedOrganization("org-jit", {});
      optedOut.seedDomain("org-jit", "acme.test");
      yield* Effect.promise(() => optedOut.signIn());
      expect(optedOut.members).toEqual([]);

      const unverified = jitFixture();
      unverified.seedOrganization("org-jit", { jitProvisioning: true });
      unverified.seedDomain("org-jit", "acme.test", "pending");
      yield* Effect.promise(() => unverified.signIn());
      expect(unverified.members).toEqual([]);
    }),
  );

  it.effect("still signs the user in when JIT provisioning fails", () =>
    Effect.gen(function* () {
      const fx = jitFixture({
        domainStore: {
          ...memoryOrganizationDomainStore(),
          getVerifiedByDomain: () =>
            Effect.fail(new AuthError({ message: "domain store is down" })),
        },
      });
      fx.seedOrganization("org-jit", { jitProvisioning: true });

      const result = yield* Effect.promise(() => fx.signIn());

      expect(result.user.id).toBeTypeOf("string");
      expect(result.session?.userId).toBe(result.user.id);
      expect(fx.members).toEqual([]);
    }),
  );

  it.effect("answers a second-factor challenge, and no session, when the gate requires one", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const fx = jitFixture();

      const gated = yield* Effect.promise(() => fx.signIn(enrolledGate(challenged)));

      expect(gated.secondFactor).toEqual(testChallenge);
      expect(gated.session).toBeUndefined();
      expect(challenged).toEqual([gated.user.id]);
    }),
  );

  it.effect("issues a session past the gate when SSO is exempt from it", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const fx = jitFixture();

      const exempt = yield* Effect.promise(() =>
        fx.signIn(Layer.merge(enrolledGate(challenged), exemptFromSecondFactor("sso"))),
      );

      expect(exempt.secondFactor).toBeUndefined();
      expect(exempt.session?.userId).toBe(exempt.user.id);
      expect(challenged).toEqual([]);
    }),
  );

  it("populates endpoints from OIDC discovery", async () => {
    const { layer, providers } = makeStores();
    const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(layer)));

    const discovered = await withFetch(
      {
        "https://idp.acme.test/.well-known/openid-configuration": {
          issuer: "https://idp.acme.test",
          authorization_endpoint: "https://idp.acme.test/auth",
          token_endpoint: "https://idp.acme.test/tok",
          userinfo_endpoint: "https://idp.acme.test/ui",
          jwks_uri: "https://idp.acme.test/jwks",
        },
      },
      () =>
        Effect.runPromise(
          sso
            .registerProvider("admin", {
              issuer: "https://idp.acme.test",
              domain: "acme.test",
              clientId: "c",
              clientSecret: "s",
              redirectUri: "https://app/cb",
              discover: true,
            })
            .pipe(Effect.provide(layer)),
        ),
    );

    expect(discovered.authorizationEndpoint).toBe("https://idp.acme.test/auth");
    expect(discovered.tokenEndpoint).toBe("https://idp.acme.test/tok");
    expect(discovered.userInfoEndpoint).toBe("https://idp.acme.test/ui");
    expect(MutableHashMap.size(providers)).toBe(1);
  });

  it.effect(
    "refuses to register a connection whose endpoints name a private or plain-http host",
    () =>
      Effect.gen(function* () {
        const { layer, providers } = makeStores();
        const sso = yield* Effect.promise(() =>
          runPromiseHttp(Sso.make().pipe(Effect.provide(layer))),
        );
        const register = (overrides: {
          readonly tokenEndpoint?: string;
          readonly jwksEndpoint?: string;
        }) =>
          sso.registerProvider("admin", { ...ACME, ...overrides }).pipe(
            Effect.flip,
            Effect.map((error) => error.message),
            Effect.provide(layer),
          );

        const refused = yield* Effect.forEach(
          [
            "http://idp.acme.test/token",
            "https://127.0.0.1/token",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/token",
            "https://10.0.0.5/token",
            "https://localhost/token",
            "https://idp.internal/token",
            "https://intranet/token",
            "https://user:pw@idp.acme.test/token",
          ],
          (tokenEndpoint) => register({ tokenEndpoint }),
          { concurrency: "unbounded" },
        );
        expect(refused).toHaveLength(9);
        expect(refused.filter((message) => !message.startsWith("IdP URL"))).toEqual([]);
        expect(yield* register({ jwksEndpoint: "https://192.168.1.1/jwks" })).toMatch(/^IdP URL/);
        expect(MutableHashMap.size(providers)).toBe(0);
      }),
  );

  it.effect("checks discovery and the URLs it names before fetching them", () =>
    Effect.gen(function* () {
      const { layer, providers } = makeStores();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(layer))),
      );
      const requested: Array<string> = [];
      const original = globalThis.fetch;
      globalThis.fetch = (input) => {
        requested.push(
          Predicate.isString(input) ? input : input instanceof URL ? input.href : input.url,
        );
        return Promise.resolve(
          Response.json({
            issuer: "https://idp.acme.test",
            authorization_endpoint: "https://idp.acme.test/auth",
            token_endpoint: "https://10.1.2.3/token",
          }),
        );
      };
      yield* Effect.gen(function* () {
        const privateIssuer = yield* Effect.exit(
          sso
            .registerProvider("admin", { ...ACME, issuer: "https://10.0.0.1", discover: true })
            .pipe(Effect.provide(layer)),
        );
        // The IdP URL policy refuses it before anything is sent.
        expect(expectFailTag(privateIssuer, "SsoError").cause).toMatchObject({
          cause: { _tag: "OutboundHttpError", reason: "refused-url" },
        });
        expect(requested).toEqual([]);

        const privateToken = yield* Effect.exit(
          sso
            .registerProvider("admin", {
              issuer: ACME.issuer,
              domain: ACME.domain,
              clientId: ACME.clientId,
              clientSecret: ACME.clientSecret,
              redirectUri: ACME.redirectUri,
              discover: true,
            })
            .pipe(Effect.provide(layer)),
        );
        expectFailTag(privateToken, "SsoError");
        expect(MutableHashMap.size(providers)).toBe(0);
      }).pipe(
        Effect.ensuring(
          Effect.sync(() => {
            globalThis.fetch = original;
          }),
        ),
      );
    }),
  );

  it.effect("accepts a private IdP with allowPrivateIdpUrls", () =>
    Effect.gen(function* () {
      const { layer, providers } = makeStores();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make({ allowPrivateIdpUrls: true }).pipe(Effect.provide(layer))),
      );
      yield* sso
        .registerProvider("admin", {
          ...ACME,
          tokenEndpoint: "http://10.0.0.5:8080/token",
          userInfoEndpoint: "http://localhost:8080/userinfo",
        })
        .pipe(Effect.provide(layer));
      expect(MutableHashMap.size(providers)).toBe(1);
    }),
  );

  it.effect("fails sign-in for an unknown domain", () =>
    Effect.gen(function* () {
      const { layer } = makeStores();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(layer))),
      );
      const err = yield* Effect.flip(sso.signIn({ email: "nobody@unknown.test" })).pipe(
        Effect.provide(layer),
      );
      expect(err).toBeInstanceOf(SsoError);
    }),
  );

  it.effect("refuses a callback from another connection before exchanging its code", () =>
    Effect.gen(function* () {
      const { layer } = makeStores();
      const fetched: Array<string> = [];
      const outbound = Layer.succeed(
        HttpClient.HttpClient,
        HttpClient.make((_request, url) => {
          fetched.push(url.href);
          return Effect.die("the code must not leave");
        }),
      );
      yield* Effect.gen(function* () {
        const sso = yield* Sso.make();
        const hostile = yield* sso.registerProvider("admin", ACME);
        const refused = (binding: Sso.SsoCallbackBinding) =>
          Effect.gen(function* () {
            const { state } = yield* sso.signIn({ providerId: hostile.id });
            const error = yield* Effect.flip(sso.handleCallback(state, "victims-code", binding));
            expect(error).toMatchObject({ code: "SSO_STATE_INVALID" });
          });
        yield* refused({ providerId: "another-connection" });
        yield* refused({ iss: "https://honest-idp.test" });
        yield* refused({ providerId: hostile.id, iss: "https://honest-idp.test" });
      }).pipe(Effect.provide(Layer.provideMerge(layer, outbound)));
      expect(fetched).toEqual([]);
    }),
  );

  it("rejects a callback whose profile email is unverified", async () => {
    const { layer } = makeStores();
    const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(layer)));
    await Effect.runPromise(sso.registerProvider("admin", ACME).pipe(Effect.provide(layer)));

    const err = await withFetch(
      {
        "https://idp.acme.test/token": { access_token: "at", token_type: "bearer" },
        "https://idp.acme.test/userinfo": {
          sub: "x",
          email: "worker@acme.test",
          email_verified: false,
        },
      },
      () =>
        Effect.runPromise(
          Effect.gen(function* () {
            const start = yield* sso.signIn({ email: "worker@acme.test" });
            return yield* Effect.flip(sso.handleCallback(start.state, "code"));
          }).pipe(Effect.provide(layer)),
        ),
    );
    expect(err).toBeInstanceOf(SsoError);
  });
});

// --- SAML --------------------------------------------------------------------
//
// The crypto lives in `@thomasfosterau/effect-auth/saml` and is exercised
// there, against hand-built XML fixtures. These tests are about the half core
// owns: protocol routing, one-time use of the AuthnRequest and the assertion,
// issuer pinning, and the fact that both protocols end in the *same*
// provisioning tail. So the verifier is stubbed, and the stub's "SAMLResponse"
// is just a JSON assertion — which lets each test state the exact assertion an
// IdP is pretending to send.

const SAML_IDP = "https://idp.acme.test/metadata";
const SAML_SP = "https://app.test/saml/metadata";
const SAML_ACS = "https://app.test/api/auth/sso/saml/acs";

const ACME_SAML = {
  protocol: "saml",
  domain: "acme.test",
  entityId: SAML_IDP,
  ssoUrl: "https://idp.acme.test/sso",
  idpCertificates: [GOOD_CERTIFICATE],
  spEntityId: SAML_SP,
  acsUrl: SAML_ACS,
  organizationId: "org-1",
} as const satisfies Sso.RegisterSamlProviderInput;

/** Encode the assertion the stub verifier should "find" in this response. */
const samlResponse = (assertion: Partial<SamlAssertion>): string =>
  Buffer.from(encodeJson(assertion), "utf8").toString("base64");

/** The {@link SamlAssertion} fields a test overrides, read back out of the body. */
const decodeAssertionOverrides = Schema.decodeUnknownSync(
  Schema.fromJsonString(
    Schema.Struct({
      id: Schema.optionalKey(Schema.String),
      issuer: Schema.optionalKey(Schema.String),
      nameId: Schema.optionalKey(Schema.String),
      nameIdFormat: Schema.optionalKey(Schema.String),
      email: Schema.optionalKey(Schema.String),
      displayName: Schema.optionalKey(Schema.String),
      attributes: Schema.optionalKey(
        Schema.Record(Schema.String, Schema.Union([Schema.String, Schema.Array(Schema.String)])),
      ),
      sessionIndex: Schema.optionalKey(Schema.String),
      inResponseTo: Schema.optionalKey(Schema.String),
      notOnOrAfter: Schema.optionalKey(Schema.Finite),
      relayState: Schema.optionalKey(Schema.String),
    }),
  ),
);

/**
 * A stub {@link SamlVerifier} standing in for the XML/crypto implementation:
 * it "signs" nothing and reads the assertion straight out of the base64 body,
 * recording every `AuthnRequest` it is asked to build so a test can find the
 * request id core minted.
 */
const stubSamlVerifier = (requests: SamlAuthnRequestInput[]): typeof SamlVerifier.Service => ({
  buildAuthnRequest: (input) => {
    requests.push(input);
    const url = new URL(input.ssoUrl);
    url.searchParams.set("SAMLRequest", `stub:${input.requestId}`);
    if (input.relayState !== undefined) url.searchParams.set("RelayState", input.relayState);
    return Effect.succeed({ url: url.toString(), requestId: input.requestId });
  },
  verify: (input) =>
    Effect.sync(() => {
      const decoded = Buffer.from(input.samlResponse, "base64").toString("utf8");
      const overrides = decodeAssertionOverrides(decoded);
      return {
        id: "_assertion-1",
        issuer: input.idpEntityId,
        nameId: "worker@acme.test",
        nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        email: "worker@acme.test",
        displayName: "Worker Bee",
        attributes: {},
        ...overrides,
      } satisfies SamlAssertion;
    }),
  spMetadataXml: (input) => Effect.succeed(`<EntityDescriptor entityID="${input.spEntityId}"/>`),
  // Single logout runs over the real verifier in `SsoLogout.test.ts`.
  verifyLogoutRequest: () => Effect.die("not stubbed"),
  buildLogoutResponse: () => Effect.die("not stubbed"),
  buildLogoutRequest: () => Effect.die("not stubbed"),
});

const makeSamlFixture = () => {
  const base = makeStores();
  const replayRecords = MutableHashMap.empty<string, SamlReplayRecord>();
  const replay = memorySamlReplayStore(replayRecords);
  const requests: SamlAuthnRequestInput[] = [];

  const layer = Layer.mergeAll(
    base.layer,
    Layer.succeed(SamlVerifier)(stubSamlVerifier(requests)),
    Layer.succeed(SamlReplayStore)(replay),
  );

  return { ...base, layer, replay, replayRecords, requests };
};

describe("SsoService — SAML", () => {
  it.effect("starts a SAML sign-in and records the request id one-time", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const { provider, start } = yield* Effect.gen(function* () {
        const registered = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const started = yield* sso.signIn({ email: "worker@ACME.test" });

        return { provider: registered, start: started };
      }).pipe(Effect.provide(fx.layer));

      expect(provider.protocol).toBe("saml");
      expect(provider.idpCertificates).toEqual(ACME_SAML.idpCertificates);

      const url = new URL(start.url);
      expect(url.origin + url.pathname).toBe("https://idp.acme.test/sso");
      expect(url.searchParams.get("RelayState")).toBe(start.state);

      // The request id was minted by core and handed to the verifier, then
      // banked so the response can be matched against it exactly once.
      const requestId = fx.requests[0]?.requestId ?? "";
      expect(requestId).toMatch(/^_[0-9a-f]{32}$/);
      const key = samlReplayKey("authn-request", provider.id, requestId);
      const banked = yield* fx.replay.consume(key);
      expect(Option.getOrUndefined(banked)?.kind).toBe("authn-request");
      expect(Option.getOrUndefined(banked)?.relayState).toBe(start.state);
      expect(Option.isNone(yield* fx.replay.consume(key))).toBe(true);
    }),
  );

  it.effect("provisions through the same tail as OIDC, then reuses the user", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const signIn = (assertionId: string) =>
        Effect.gen(function* () {
          const start = yield* sso.signIn({ email: "worker@acme.test" });
          const requestId = fx.requests[fx.requests.length - 1]?.requestId ?? "";
          return yield* sso.handleSamlCallback(
            providerId,
            samlResponse({ id: assertionId, inResponseTo: requestId }),
            start.state,
          );
        }).pipe(Effect.provide(fx.layer));

      const providerId = (yield* sso
        .registerSamlProvider("admin", ACME_SAML)
        .pipe(Effect.provide(fx.layer))).id;

      const first = yield* signIn("_a1");
      expect(first.isNewUser).toBe(true);
      expect(first.provider.protocol).toBe("saml");
      expect(first.session?.userId).toBe(first.user.id);
      const identifier = yield* fx.identifiers.getByValue("email", "worker@acme.test");
      expect(Option.getOrUndefined(identifier)?.userId).toBe(first.user.id);
      // The IdP attested the address inside a signed assertion, exactly as an
      // OIDC `email_verified` claim would.
      expect(Option.getOrUndefined(identifier)?.verified).toBe(true);
      expect(fx.members).toEqual([
        { ...fx.members[0], organizationId: "org-1", userId: first.user.id, role: "member" },
      ]);

      const second = yield* signIn("_a2");
      expect(second.isNewUser).toBe(false);
      expect(second.user.id).toBe(first.user.id);
      expect(MutableHashMap.size(fx.users)).toBe(1);
      expect(fx.members.length).toBe(1);
    }),
  );

  it.effect("refuses to spend the same assertion twice", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const outcome = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const first = yield* sso.signIn({ email: "worker@acme.test" });
        const firstId = fx.requests[0]?.requestId ?? "";
        const response = samlResponse({ id: "_replayed", inResponseTo: firstId });
        const ok = yield* sso.handleSamlCallback(provider.id, response, first.state);

        // A captured response, replayed against a *fresh* request so the
        // AuthnRequest check cannot be what stops it.
        const second = yield* sso.signIn({ email: "worker@acme.test" });
        const secondId = fx.requests[1]?.requestId ?? "";
        const replayed = samlResponse({ id: "_replayed", inResponseTo: secondId });
        const err = yield* Effect.flip(sso.handleSamlCallback(provider.id, replayed, second.state));

        return { ok, err };
      }).pipe(Effect.provide(fx.layer));

      expect(outcome.ok.isNewUser).toBe(true);
      assert.instanceOf(outcome.err, SsoError);
      expect(outcome.err.message).toMatch(/already been used/);
      expect(outcome.err.code).toBe("SSO_ASSERTION_REPLAYED");
    }),
  );

  it.effect("remembers a spent assertion for as long as the clock skew still admits it", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const skew = 3 * 60 * 1000;
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make({ samlClockSkew: skew }).pipe(Effect.provide(fx.layer))),
      );

      // `NotOnOrAfter` has just passed, but within the skew the verifier still
      // accepts the assertion, so its record must outlive it by the skew too.
      const notOnOrAfter = DateTime.toEpochMillis(yield* DateTime.now) - 1000;
      const outcome = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const answer = (index: number) =>
          Effect.gen(function* () {
            const start = yield* sso.signIn({ email: "worker@acme.test" });
            const requestId = fx.requests[index]?.requestId ?? "";
            return yield* sso.handleSamlCallback(
              provider.id,
              samlResponse({ id: "_skewed", inResponseTo: requestId, notOnOrAfter }),
              start.state,
            );
          });
        const first = yield* answer(0);
        // The captured response, replayed against a fresh request inside the skew.
        const replayed = yield* Effect.flip(answer(1));

        return { first, replayed };
      }).pipe(Effect.provide(fx.layer));

      expect(outcome.first.isNewUser).toBe(true);
      assert.instanceOf(outcome.replayed, SsoError);
      expect(outcome.replayed.message).toMatch(/already been used/);
      const record = Option.getOrUndefined(
        MutableHashMap.get(fx.replayRecords, samlReplayKey("assertion", SAML_IDP, "_skewed")),
      );
      expect(record?.expiresAt).toEqual(DateTime.makeUnsafe(notOnOrAfter + skew));
    }),
  );

  it.effect("never lets a response name a spent assertion's id as its request", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make({ allowIdpInitiated: true }).pipe(Effect.provide(fx.layer))),
      );

      const outcome = yield* Effect.gen(function* () {
        const victim = yield* sso.registerSamlProvider("admin", ACME_SAML);
        // A tenant with an IdP of their own, on another connection.
        const attacker = yield* sso.registerSamlProvider("admin", {
          ...ACME_SAML,
          domain: "evil.test",
          entityId: "https://idp.evil.test/metadata",
          organizationId: "org-2",
        });
        const captured = samlResponse({ id: "_victim" });
        yield* sso.handleSamlCallback(victim.id, captured);
        // The attacker's own signed response, naming the spent assertion's id
        // as the request it answers: before keys were namespaced, spending it
        // deleted the assertion's record.
        const probe = yield* Effect.flip(
          sso.handleSamlCallback(
            attacker.id,
            samlResponse({
              id: "_attacker",
              issuer: "https://idp.evil.test/metadata",
              inResponseTo: "_victim",
            }),
          ),
        );
        const replayed = yield* Effect.flip(sso.handleSamlCallback(victim.id, captured));

        return { probe, replayed };
      }).pipe(Effect.provide(fx.layer));

      assert.instanceOf(outcome.probe, SsoError);
      expect(outcome.probe.message).toMatch(/unknown, expired, or already-used/);
      expect(outcome.probe.code).toBe("SSO_STATE_INVALID");
      assert.instanceOf(outcome.replayed, SsoError);
      expect(outcome.replayed.message).toMatch(/already been used/);
    }),
  );

  it.effect("refuses a request issued for another connection without spending it", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const outcome = yield* Effect.gen(function* () {
        const victim = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const other = yield* sso.registerSamlProvider("admin", {
          ...ACME_SAML,
          domain: "evil.test",
          entityId: "https://idp.evil.test/metadata",
          organizationId: "org-2",
        });
        const start = yield* sso.signIn({ email: "worker@acme.test" });
        const requestId = fx.requests[0]?.requestId ?? "";
        const crossed = yield* Effect.flip(
          sso.handleSamlCallback(
            other.id,
            samlResponse({ issuer: "https://idp.evil.test/metadata", inResponseTo: requestId }),
            start.state,
          ),
        );
        const answered = yield* sso.handleSamlCallback(
          victim.id,
          samlResponse({ inResponseTo: requestId }),
          start.state,
        );

        return { crossed, answered };
      }).pipe(Effect.provide(fx.layer));

      assert.instanceOf(outcome.crossed, SsoError);
      expect(outcome.answered.isNewUser).toBe(true);
    }),
  );

  it.effect("rejects a response answering an unknown or already-spent request", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const err = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const start = yield* sso.signIn({ email: "worker@acme.test" });
        return yield* Effect.flip(
          sso.handleSamlCallback(
            provider.id,
            samlResponse({ inResponseTo: "_never-issued" }),
            start.state,
          ),
        );
      }).pipe(Effect.provide(fx.layer));
      assert.instanceOf(err, SsoError);
      expect(err.message).toMatch(/unknown, expired, or already-used/);
    }),
  );

  it.effect("rejects an assertion from a foreign issuer", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const err = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const start = yield* sso.signIn({ email: "worker@acme.test" });
        const requestId = fx.requests[0]?.requestId ?? "";
        return yield* Effect.flip(
          sso.handleSamlCallback(
            provider.id,
            samlResponse({ issuer: "https://evil.test/metadata", inResponseTo: requestId }),
            start.state,
          ),
        );
      }).pipe(Effect.provide(fx.layer));
      assert.instanceOf(err, SsoError);
      expect(err.message).toMatch(/does not match this connection/);
      expect(err.code).toBe("SSO_ASSERTION_INVALID");
    }),
  );

  it.effect("rejects a RelayState that does not match the one it minted", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const err = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        yield* sso.signIn({ email: "worker@acme.test" });
        const requestId = fx.requests[0]?.requestId ?? "";
        return yield* Effect.flip(
          sso.handleSamlCallback(
            provider.id,
            samlResponse({ inResponseTo: requestId }),
            "not-the-relay-state",
          ),
        );
      }).pipe(Effect.provide(fx.layer));
      assert.instanceOf(err, SsoError);
      expect(err.message).toMatch(/RelayState/);
      expect(err.code).toBe("SSO_STATE_INVALID");
    }),
  );

  it.effect("refuses an unsolicited (IdP-initiated) response unless configured for it", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const strict = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );
      const permissive = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make({ allowIdpInitiated: true }).pipe(Effect.provide(fx.layer))),
      );

      const providerId = (yield* strict
        .registerSamlProvider("admin", ACME_SAML)
        .pipe(Effect.provide(fx.layer))).id;

      const err = yield* Effect.flip(
        strict.handleSamlCallback(providerId, samlResponse({ id: "_u1" })),
      ).pipe(Effect.provide(fx.layer));
      assert.instanceOf(err, SsoError);
      expect(err.message).toMatch(/IdP-initiated/);
      expect(err.code).toBe("SSO_ASSERTION_INVALID");

      const ok = yield* permissive
        .handleSamlCallback(providerId, samlResponse({ id: "_u2" }))
        .pipe(Effect.provide(fx.layer));
      expect(ok.isNewUser).toBe(true);
    }),
  );

  it.effect("binds an SP-initiated response to the browser that started it", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make({ allowIdpInitiated: true }).pipe(Effect.provide(fx.layer))),
      );
      const providerId = (yield* sso
        .registerSamlProvider("admin", ACME_SAML)
        .pipe(Effect.provide(fx.layer))).id;

      /** Start a sign-in, then post its response from a browser holding `browserState`. */
      const answer = (
        assertionId: string,
        browserState: (state: string) => Option.Option<string>,
      ) =>
        Effect.gen(function* () {
          const start = yield* sso.signIn({ email: "worker@acme.test" });
          const requestId = fx.requests[fx.requests.length - 1]?.requestId ?? "";
          return yield* sso.handleSamlCallback(
            providerId,
            samlResponse({ id: assertionId, inResponseTo: requestId }),
            start.state,
            { browserState: browserState(start.state) },
          );
        }).pipe(Effect.provide(fx.layer));

      // The attacker started the sign-in; the victim's browser holds no state,
      // or the state of a sign-in of its own.
      const none = yield* Effect.flip(answer("_b1", () => Option.none()));
      assert.instanceOf(none, SsoError);
      expect(none.message).toMatch(/did not start/);
      expect(none.code).toBe("SSO_STATE_INVALID");
      const other = yield* Effect.flip(answer("_b2", () => Option.some("another-state")));
      assert.instanceOf(other, SsoError);
      expect(other.message).toMatch(/did not start/);

      const ok = yield* answer("_b3", (state) => Option.some(state));
      expect(ok.user.id).toBeDefined();

      // An IdP-initiated response answers no request, so no browser holds a
      // state for it: `allowIdpInitiated` alone decides.
      const unsolicited = yield* sso
        .handleSamlCallback(providerId, samlResponse({ id: "_b4" }), undefined, {
          browserState: Option.none(),
        })
        .pipe(Effect.provide(fx.layer));
      expect(unsolicited.user.id).toBe(ok.user.id);
    }),
  );

  it.effect("keeps the two protocols' callbacks apart", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const errors = yield* Effect.gen(function* () {
        const oidc = yield* sso.registerProvider("admin", { ...ACME, domain: "oidc.test" });
        const wrongProtocol = yield* Effect.flip(sso.handleSamlCallback(oidc.id, samlResponse({})));
        const unknown = yield* Effect.flip(sso.handleSamlCallback("nope", samlResponse({})));

        return { wrongProtocol, unknown };
      }).pipe(Effect.provide(fx.layer));

      assert.instanceOf(errors.wrongProtocol, SsoError);
      expect(errors.wrongProtocol.message).toMatch(/is an OIDC connection/);
      expect(errors.wrongProtocol.code).toBe("SSO_PROTOCOL_MISMATCH");
      assert.instanceOf(errors.unknown, SsoError);
      expect(errors.unknown.message).toMatch(/not found/);
      expect(errors.unknown.code).toBe("SSO_PROVIDER_NOT_FOUND");
    }),
  );

  it.effect("reports missing SAML support instead of half-working", () =>
    Effect.gen(function* () {
      // No SamlVerifier / SamlReplayStore in context: the OIDC half still works,
      // and the SAML half says exactly what is missing.
      const { layer } = makeStores();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(layer))),
      );

      const err = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        return yield* Effect.flip(sso.signIn({ providerId: provider.id }));
      }).pipe(Effect.provide(layer));
      assert.instanceOf(err, SsoError);
      expect(err.message).toMatch(/SAML support is not installed/);
      expect(err.code).toBe("SSO_NOT_SUPPORTED");
    }),
  );

  it.effect("validates a SAML registration before storing it", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const errors = yield* Effect.gen(function* () {
        const noCerts = yield* Effect.flip(
          sso.registerSamlProvider("admin", { ...ACME_SAML, idpCertificates: [] }),
        );
        const badUrl = yield* Effect.flip(
          sso.registerSamlProvider("admin", { ...ACME_SAML, acsUrl: "/relative" }),
        );

        return { noCerts, badUrl };
      }).pipe(Effect.provide(fx.layer));

      assert.instanceOf(errors.noCerts, SsoError);
      expect(errors.noCerts.message).toMatch(/idpCertificates must not be empty/);
      expect(errors.noCerts.code).toBe("SSO_CONFIGURATION_INVALID");
      assert.instanceOf(errors.badUrl, SsoError);
      expect(errors.badUrl.message).toMatch(/acsUrl must be an absolute URL/);
      expect(MutableHashMap.size(fx.providers)).toBe(0);
    }),
  );

  it.effect("refuses a weak or CA pinned certificate at registration and at rotation", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const errors = yield* Effect.gen(function* () {
        const weak = yield* Effect.flip(
          sso.registerSamlProvider("admin", {
            ...ACME_SAML,
            idpCertificates: [GOOD_CERTIFICATE, WEAK_RSA_CERTIFICATE],
          }),
        );
        const garbage = yield* Effect.flip(
          sso.registerSamlProvider("admin", { ...ACME_SAML, idpCertificates: ["PEM"] }),
        );
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        const ca = yield* Effect.flip(
          sso.updateProvider(provider.id, { idpCertificates: [GOOD_CERTIFICATE, CA_CERTIFICATE] }),
        );

        return { weak, garbage, ca };
      }).pipe(Effect.provide(fx.layer));

      assert.instanceOf(errors.weak, SsoError);
      expect(errors.weak.message).toMatch(/idpCertificates\[1\] holds an RSA 1024-bit key/);
      assert.instanceOf(errors.garbage, SsoError);
      expect(errors.garbage.message).toMatch(/idpCertificates\[0\]/);
      assert.instanceOf(errors.ca, SsoError);
      expect(errors.ca.message).toMatch(/idpCertificates\[1\] is a CA certificate/);
      // Only the good registration was stored, and the rotation left it alone.
      const stored = Array.fromIterable(MutableHashMap.values(fx.providers));
      expect(
        stored.map((ssoProvider) => ssoProvider.protocol === "saml" && ssoProvider.idpCertificates),
      ).toStrictEqual([[GOOD_CERTIFICATE]]);
    }),
  );

  it.effect("renders SP metadata for a connection", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(fx.layer))),
      );

      const xml = yield* Effect.gen(function* () {
        const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
        return yield* sso.samlMetadata(provider.id);
      }).pipe(Effect.provide(fx.layer));
      expect(xml).toContain(SAML_SP);
    }),
  );
});

const record = (id: string, expiresInMs: number): Effect.Effect<SamlReplayRecord> =>
  Effect.map(DateTime.now, (now) => ({
    id,
    kind: "assertion",
    providerId: "p1",
    createdAt: now,
    expiresAt: DateTime.add(now, { milliseconds: expiresInMs }),
  }));

describe("memorySamlReplayStore", () => {
  it.effect("inserts if absent and reports a duplicate as null", () =>
    Effect.gen(function* () {
      const store = memorySamlReplayStore();
      expect(Option.isNone(yield* store.create(yield* record("a", 60_000)))).toBe(false);
      expect(Option.isNone(yield* store.create(yield* record("a", 60_000)))).toBe(true);
    }),
  );

  it.effect("lets an expired id be re-used, since the window it guarded has passed", () =>
    Effect.gen(function* () {
      const store = memorySamlReplayStore();
      yield* store.create(yield* record("a", -1));
      expect(Option.isNone(yield* store.create(yield* record("a", 60_000)))).toBe(false);
    }),
  );

  it.effect("consumes exactly once, and treats an expired record as absent", () =>
    Effect.gen(function* () {
      const store = memorySamlReplayStore();
      yield* store.create(yield* record("a", 60_000));
      expect(Option.isNone(yield* store.consume("a"))).toBe(false);
      expect(Option.isNone(yield* store.consume("a"))).toBe(true);

      yield* store.create(yield* record("b", -1));
      expect(Option.isNone(yield* store.consume("b"))).toBe(true);
      expect(Option.isNone(yield* store.consume("missing"))).toBe(true);
    }),
  );
});

// --- HTTP layer --------------------------------------------------------------

/** A web handler wired with the SSO endpoints over in-memory stores. */
const makeHttpFixture = (
  options: {
    readonly sso?: HttpServer.SsoRedirectConfig;
    readonly gate?: Layer.Layer<SecondFactorGate>;
  } = {},
) => {
  const usersById = MutableHashMap.empty<string, Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Identifier>();
  const identifierStore = memoryIdentifierStore(identifierRecords);
  const sessions = MutableHashMap.empty<string, Types.Session>();
  const providers = MutableHashMap.empty<string, SsoProvider>();
  const members: Member[] = [];
  let userSeq = 0;

  const seedUser = (email: string, attributes: Types.Attributes = {}): string => {
    const id = `u${++userSeq}`;
    const now = DateTime.nowUnsafe();
    const user: Types.User = {
      id,
      createdAt: now,
      updatedAt: now,
      attributes,
    };
    MutableHashMap.set(usersById, id, user);
    const identifier = makeIdentifier({
      userId: id,
      type: "email",
      value: email,
      verified: true,
      verifiedAt: now,
      now,
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
    return id;
  };
  const makeSession = (userId: string): string => {
    const rawToken = Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(12))).toString(
      "hex",
    );
    const tokenHash = sha256Hex(rawToken);
    const now = DateTime.nowUnsafe();
    MutableHashMap.set(sessions, tokenHash, {
      id: tokenHash,
      userId,
      expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 3600_000 }),
      createdAt: now,
      lastActivityAt: now,
      attributes: {},
    });
    return rawToken;
  };

  const userStore = {
    get: (userId: string) => Effect.sync(() => MutableHashMap.get(usersById, userId)),
  };
  const userServiceStore = {
    get: userStore.get,
    update: (user: Types.User) =>
      Effect.sync(() => (MutableHashMap.set(usersById, user.id, user), user)),
    ...memoryUserUpdates(usersById),
    delete: () => Effect.void,
  };
  const sessionStore: typeof SessionStore.Service = {
    create: (state: Types.Session) =>
      Effect.sync(() => (MutableHashMap.set(sessions, state.id, state), state)),
    get: (id: string) => Effect.sync(() => MutableHashMap.get(sessions, id)),
    update: (state: Types.Session) =>
      Effect.sync(() => (MutableHashMap.set(sessions, state.id, state), state)),
    setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
      memorySessionStore(sessions).setAttributes(sessionId, update),
    touch: (sessionId: string, touch: SessionTouch) =>
      memorySessionStore(sessions).touch(sessionId, touch),
    delete: (id: string) => Effect.sync(() => void MutableHashMap.remove(sessions, id)),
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
  const oauthUserStore = {
    getUser: (userId: string) => {
      const orUndefined = Option.getOrUndefined(MutableHashMap.get(usersById, userId));
      return orUndefined
        ? Effect.succeed(orUndefined)
        : Effect.fail(new UserNotFoundError({ message: "nf", userId }));
    },
    createUser: (input: { name?: string; image?: string }) =>
      Effect.sync(() => {
        const id = `u${++userSeq}`;
        const now = DateTime.nowUnsafe();
        const user: Types.User = {
          id,
          ...(input.name !== undefined && { name: input.name }),
          ...(input.image !== undefined && { image: input.image }),
          createdAt: now,
          updatedAt: now,
          attributes: {},
        };
        MutableHashMap.set(usersById, id, user);
        return { user, created: true };
      }),
  };
  const ssoStore: typeof SsoProviderStore.Service = {
    create: (ssoProvider) =>
      Effect.sync(() => (MutableHashMap.set(providers, ssoProvider.id, ssoProvider), ssoProvider)),
    getById: (id) => Effect.succeed(MutableHashMap.get(providers, id)),
    getByDomain: (domain) =>
      Effect.succeed(
        Array.findFirst(MutableHashMap.values(providers), (value) => value.domain === domain),
      ),
    list: Effect.sync(() => Array.fromIterable(MutableHashMap.values(providers))),
    update: (ssoProvider) =>
      Effect.sync(() =>
        MutableHashMap.has(providers, ssoProvider.id)
          ? (MutableHashMap.set(providers, ssoProvider.id, ssoProvider), Option.some(ssoProvider))
          : Option.none(),
      ),
    delete: (id) => Effect.sync(() => void MutableHashMap.remove(providers, id)),
  };
  const stateStore = kvStateStore();
  // SSO only ever calls getMember/createMember plus the organization read that
  // resolves the default role.
  const memberStore = {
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
    getOrganizationById: () => Effect.succeedNone,
  };

  const coreStoreLayer = Layer.mergeAll(
    Layer.succeed(SessionStore)(sessionStore),
    Layer.succeed(UserStore)(userStore),
  );

  const sessionServiceLayer = SessionService.layer({
    sessionExpiresIn: { activePeriod: 3600_000, idlePeriod: 3600_000 },
  }).pipe(Layer.provide(Layer.mergeAll(coreStoreLayer, Hooks.Default)));

  // SAFETY: the `undefined` services below complete `AuthServices` for
  // `HttpServer.make`; no SSO route these tests drive calls them.
  const base = Layer.mergeAll(
    sessionServiceLayer,
    UserService.layer().pipe(Layer.provide(Layer.succeed(UserServiceStore)(userServiceStore))),
    Layer.succeed(UserServiceStore)(userServiceStore),
    Layer.succeed(IdentifierStore)(identifierStore),
    Layer.succeed(EmailPasswordStore)(memoryEmailPasswordStore()),
    Hooks.Default,
    Layer.mock(AuthLifecycleService, {}),
    Layer.mock(EmailPasswordService, {}),
    Layer.mock(PasswordHasher, { algorithm: "unused" }),
    Layer.mock(EmailVerificationService, {}),
    Layer.mock(PasswordResetService, {}),
  );

  // `SsoService` resolves its stores, `SessionService` and the crypto services
  // when it is built; the organization stores are resolved optionally at call time.
  // SAML is resolved optionally by `SsoService`, so the HTTP fixture installs
  // the same stub verifier the service-level tests use plus an in-memory
  // replay store — that is exactly what an app installing
  // `@thomasfosterau/effect-auth/saml` would provide.
  const samlRequests: SamlAuthnRequestInput[] = [];
  const ssoDeps = Layer.mergeAll(
    Layer.succeed(SsoProviderStore)(ssoStore),
    Layer.succeed(OAuthStateStore)(stateStore),
    Layer.succeed(OAuthUserStore)(oauthUserStore),
    Layer.succeed(IdentifierStore)(identifierStore),
    Layer.succeed(UserStore)(userStore),
    Layer.mock(MemberStore, memberStore),
    Layer.mock(OrganizationStore, { getOrganizationById: () => Effect.succeedNone }),
    Layer.succeed(SamlVerifier)(stubSamlVerifier(samlRequests)),
    Layer.succeed(SamlReplayStore)(memorySamlReplayStore()),
    testCryptoLayer,
    options.gate ?? Layer.empty,
  );

  const ssoServiceLayer = SsoService.layer().pipe(
    Layer.provide([ssoDeps, base, globalFetchHttpClient]),
  );

  const ssoLayer = Layer.mergeAll(ssoDeps, ssoServiceLayer);

  const withSso: Layer.Layer<AuthServices> = Layer.mergeAll(base, ssoLayer);
  const withoutSso: Layer.Layer<AuthServices> = base;

  return {
    seedUser,
    makeSession,
    handler: asSameOriginBrowser(
      HttpServer.make({
        services: withSso,
        cookie: { secure: false },
        ipRateLimit: false,
        ...(options.sso !== undefined && { sso: options.sso }),
      }).handler,
    ),
    handlerWithoutSso: HttpServer.make({
      services: withoutSso,
      cookie: { secure: false },
      ipRateLimit: false,
    }).handler,
    providers,
    identifierRecords,
    samlRequests,
  };
};

/** Run `step` over `items` one after another. */
const inSequence = <A>(items: ReadonlyArray<A>, step: (item: A) => Promise<void>): Promise<void> =>
  Array.reduce(items, Promise.resolve(), async (previous, item) => {
    await previous;
    await step(item);
  });

/** The pre-login cookie a started sign-in (`sso-authorizations`) sets, as a `Cookie` header. */
const ssoStateCookie = (response: Response): string => {
  const set = response.headers
    .getSetCookie()
    .find((cookie) => cookie.startsWith("conduit_session_sso_state="));
  return set?.split(";")[0] ?? "";
};

/** `POST /sso/callback` from a browser that holds `cookie`. */
const callbackPost = (body: Schema.Json, cookie: string): Request =>
  new Request("http://test/sso/callback", {
    method: "POST",
    headers: { "content-type": "application/json", cookie },
    body: encodeJson(body),
  });

/** A JSON:API create of a `type` resource with `attributes`, at `path`. */
const create =
  (path: string, type: string) =>
  (attributes: Schema.Json, sessionId?: string, relationships?: Schema.Json): Request =>
    new Request(`http://test${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/vnd.api+json",
        ...definedKeys({
          cookie: sessionId !== undefined ? `conduit_session=${sessionId}` : undefined,
        }),
      },
      body: encodeJson({
        data: { type, attributes, ...(relationships !== undefined && { relationships }) },
      }),
    });

/** `POST /sso-providers`: register a connection. */
const registerProvider = create("/sso-providers", "sso-providers");

/** `POST /sso-authorizations`: start an SSO sign-in. */
const startSignIn = create("/sso-authorizations", "sso-authorizations");

const REGISTER_BODY = {
  issuer: "https://idp.acme.test",
  domain: "acme.test",
  clientId: "client-1",
  clientSecret: "secret-1",
  redirectUri: "https://app/api/auth/sso/callback",
  authorizationEndpoint: "https://idp.acme.test/authorize",
  tokenEndpoint: "https://idp.acme.test/token",
  userInfoEndpoint: "https://idp.acme.test/userinfo",
};

describe("HTTP SSO endpoints", () => {
  it.effect("registers (admin only), signs in, and completes the callback", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

      // Non-admin cannot register.
      const nonAdminSid = fx.makeSession(fx.seedUser("user@acme.test"));
      const denied = yield* Effect.promise(() =>
        fx.handler(registerProvider(REGISTER_BODY, nonAdminSid)),
      );
      expect(denied.status).toBe(403);

      // Admin registers the connection (secret is never echoed back).
      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(REGISTER_BODY, adminSid)),
      );
      expect(registered.status).toBe(201);
      const provider = yield* Effect.promise(() => providerAttributes(registered));
      expect(provider["domain"]).toBe("acme.test");
      expect(provider).not.toHaveProperty("clientSecret");

      // Anonymous sign-in resolves the IdP URL by email domain.
      const signIn = yield* Effect.promise(() =>
        fx.handler(startSignIn({ email: "worker@acme.test" })),
      );
      expect(signIn.status).toBe(201);
      // The single-use state is this caller's alone.
      expect(signIn.headers.get("cache-control")).toBe("no-store");
      const { url, state } = yield* Effect.promise(() => signInUrl(signIn));
      expect(new URL(url).origin).toBe("https://idp.acme.test");
      // The pre-login cookie binds the flow to this browser. The SAML ACS is a
      // cross-site POST, so it is `SameSite=None`, hence `Secure` even here.
      const preLogin = signIn.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("conduit_session_sso_state="));
      expect(preLogin).toContain(`conduit_session_sso_state=${state}`);
      expect(preLogin).toMatch(/HttpOnly/i);
      expect(preLogin).toMatch(/SameSite=None/i);
      expect(preLogin).toMatch(/Secure/i);

      // Callback provisions the user and sets a session cookie.
      const callback = yield* Effect.promise(() =>
        withFetch(
          {
            "https://idp.acme.test/token": { access_token: "at", token_type: "bearer" },
            "https://idp.acme.test/userinfo": {
              sub: "idp-1",
              email: "worker@acme.test",
              email_verified: true,
              name: "Worker",
            },
          },
          () =>
            fx.handler(
              callbackPost(
                { state, code: "auth-code", iss: REGISTER_BODY.issuer },
                ssoStateCookie(signIn),
              ),
            ),
        ),
      );
      expect(callback.status).toBe(200);
      expect(callback.headers.get("set-cookie")).toContain("conduit_session=");
      // A finished sign-in clears the pre-login cookie.
      expect(callback.headers.getSetCookie()).toContainEqual(
        expect.stringMatching(/^conduit_session_sso_state=;.*Max-Age=0/i),
      );
      // The callback keeps its own JSON answer, never a JSON:API document.
      const callbackBody = yield* Effect.promise(() =>
        expectSpecJson(callback, "application/json", ["user"]),
      );
      expect((yield* Schema.decodeUnknownEffect(UserEmailBody)(callbackBody)).user.email).toBe(
        "worker@acme.test",
      );
    }),
  );

  it("rotates a connection's credentials over PATCH, for an admin only", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
    const userSid = fx.makeSession(fx.seedUser("user@acme.test"));
    const id = await providerIdOf(await fx.handler(registerProvider(REGISTER_BODY, adminSid)));
    const patch = (attributes: Schema.Json, sessionId: string) =>
      fx.handler(
        new Request(`http://test/sso-providers/${id}`, {
          method: "PATCH",
          headers: {
            "content-type": "application/vnd.api+json",
            cookie: `conduit_session=${sessionId}`,
          },
          body: encodeJson({ data: { type: "sso-providers", id, attributes } }),
        }),
      );

    expect((await patch({ clientSecret: "secret-2" }, userSid)).status).toBe(403);
    const rotated = await patch({ clientSecret: "secret-2" }, adminSid);
    expect(rotated.status).toBe(200);
    expect(await providerAttributes(rotated)).not.toHaveProperty("clientSecret");
    // An OIDC connection pins no certificates.
    expect((await patch({ idpCertificates: ["PEM"] }, adminSid)).status).toBe(400);
  });

  it("refuses a callback from a browser that did not start the sign-in", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
    await fx.handler(registerProvider(REGISTER_BODY, adminSid));

    // The attacker starts a sign-in and completes the IdP leg as themselves;
    // the victim's browser holds no pre-login cookie, or one of its own.
    const attacker = await fx.handler(startSignIn({ email: "worker@acme.test" }));
    const { state } = await signInUrl(attacker);
    const victim = await fx.handler(startSignIn({ email: "worker@acme.test" }));

    await inSequence(["", ssoStateCookie(victim)], async (cookie) => {
      const res = await withFetch(ACME_IDP_ROUTES, () =>
        fx.handler(callbackPost({ state, code: "auth-code" }, cookie)),
      );
      expect(res.status).toBe(400);
      expect(res.headers.get("set-cookie")).toBeNull();
    });

    // The state was not spent by the refusals: its own browser still finishes.
    const own = await withFetch(ACME_IDP_ROUTES, () =>
      fx.handler(callbackPost({ state, code: "auth-code" }, ssoStateCookie(attacker))),
    );
    expect(own.status).toBe(200);
  });

  it.effect("takes the organization as the relationship, and answers it the same way", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

      const linked = yield* Effect.promise(() =>
        fx.handler(
          registerProvider(REGISTER_BODY, adminSid, {
            organization: { data: { type: "organizations", id: "org-1" } },
          }),
        ),
      );
      expect(linked.status).toBe(201);
      expect(yield* Effect.promise(() => providerOrganization(linked))).toEqual({
        type: "organizations",
        id: "org-1",
      });
      expect(
        Array.fromIterable(MutableHashMap.values(fx.providers)).map(
          (value) => value.organizationId,
        ),
      ).toEqual(["org-1"]);

      // `data: null` and an absent relationship both mean no organization.
      const none = yield* Effect.promise(() =>
        fx.handler(
          registerProvider({ ...REGISTER_BODY, domain: "b.test" }, adminSid, {
            organization: { data: null },
          }),
        ),
      );
      expect(none.status).toBe(201);
      expect(yield* Effect.promise(() => providerOrganization(none))).toBeNull();

      // `organizationId` is no longer an attribute: sent as one, it is ignored.
      const attribute = yield* Effect.promise(() =>
        fx.handler(
          registerProvider(
            { ...REGISTER_BODY, domain: "c.test", organizationId: "org-1" },
            adminSid,
          ),
        ),
      );
      expect(attribute.status).toBe(201);
      expect(yield* Effect.promise(() => providerOrganization(attribute))).toBeNull();
    }),
  );

  it.effect("returns 404 when SSO is not configured", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const res = yield* Effect.promise(() =>
        fx.handlerWithoutSso(startSignIn({ email: "a@b.test" })),
      );
      expect(res.status).toBe(404);
    }),
  );
});

// --- HTTP: the SAML half -----------------------------------------------------

const SAML_REGISTER_BODY = {
  protocol: "saml",
  domain: "acme.test",
  entityId: SAML_IDP,
  ssoUrl: "https://idp.acme.test/sso",
  idpCertificates: [GOOD_CERTIFICATE],
  spEntityId: SAML_SP,
  acsUrl: SAML_ACS,
};

/**
 * The IdP's ACS POST: an `application/x-www-form-urlencoded` browser form,
 * posted from the IdP's page (so `Origin` is the IdP's) by a browser holding
 * `cookie`.
 */
const acsPost = (providerId: string, fields: Record<string, string>, cookie = ""): Request =>
  new Request(`http://test/sso/saml/acs/${providerId}`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: "https://idp.acme.test",
      ...(cookie !== "" && { cookie }),
    },
    body: new URLSearchParams(fields).toString(),
  });

describe("HTTP SSO endpoints — SAML", () => {
  it.effect("registers a SAML connection through the same admin-gated endpoint", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
      );
      expect(registered.status).toBe(201);
      const provider = yield* Effect.promise(() => providerAttributes(registered));
      expect(provider["protocol"]).toBe("saml");
      expect(provider["entityId"]).toBe(SAML_IDP);
      expect(provider["idpCertificates"]).toEqual(SAML_REGISTER_BODY.idpCertificates);
      // The SAML arm has no client secret to leak, and neither arm echoes the
      // registrar's user id.
      expect(provider).not.toHaveProperty("clientSecret");
      expect(provider).not.toHaveProperty("userId");
      expect(MutableHashMap.size(fx.providers)).toBe(1);
    }),
  );

  it("answers what a pinned certificate warns of beside the connection", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

    const clean = await providerAttributes(
      await fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
    );
    expect(clean["certificateWarnings"]).toStrictEqual([]);

    const registered = await fx.handler(
      registerProvider(
        {
          ...SAML_REGISTER_BODY,
          domain: "beta.test",
          idpCertificates: [GOOD_CERTIFICATE, KEY_ENCIPHERMENT_CERTIFICATE],
        },
        adminSid,
      ),
    );
    expect(registered.status).toBe(201);
    expect((await providerAttributes(registered))["certificateWarnings"]).toStrictEqual([
      {
        index: 1,
        code: "no-digital-signature",
        message: expect.stringContaining("digitalSignature"),
      },
    ]);
  });

  it.effect("still registers an OIDC connection when the body carries no protocol", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(REGISTER_BODY, adminSid)),
      );
      expect(registered.status).toBe(201);
      const provider = yield* Effect.promise(() => providerAttributes(registered));
      expect(provider["protocol"]).toBe("oidc");
      expect(provider["issuer"]).toBe("https://idp.acme.test");
      expect(provider).not.toHaveProperty("clientSecret");
      // The OIDC arm of the view carries no SAML fields.
      expect(provider).not.toHaveProperty("idpCertificates");
    }),
  );

  it.effect("rejects an invalid SAML registration with 400", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

      const res = yield* Effect.promise(() =>
        fx.handler(registerProvider({ ...SAML_REGISTER_BODY, idpCertificates: [] }, adminSid)),
      );
      expect(res.status).toBe(400);
      const { errors } = yield* Effect.promise(() =>
        jsonBody(
          res,
          Schema.Struct({ errors: Schema.Array(Schema.Struct({ detail: Schema.String })) }),
        ),
      );
      expect(errors[0]?.detail).toMatch(/idpCertificates/);
    }),
  );

  it.effect("completes the cross-origin ACS form POST with a redirect and a session cookie", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));

      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
      );
      const providerId = yield* Effect.promise(() => providerIdOf(registered));

      // Start the flow so the AuthnRequest id is banked, exactly as a browser
      // redirect would.
      const signIn = yield* Effect.promise(() =>
        fx.handler(startSignIn({ email: "worker@acme.test" })),
      );
      expect(signIn.status).toBe(201);
      const { state } = yield* Effect.promise(() => signInUrl(signIn));
      const requestId = fx.samlRequests[fx.samlRequests.length - 1]?.requestId ?? "";

      // The IdP's origin is in no `trustedOrigins`: the ACS is exempt from the
      // Origin gate and checks the pre-login cookie instead.
      const acs = yield* Effect.promise(() =>
        fx.handler(
          acsPost(
            providerId,
            {
              SAMLResponse: samlResponse({ id: "_http-a1", inResponseTo: requestId }),
              RelayState: state,
            },
            ssoStateCookie(signIn),
          ),
        ),
      );
      // A top-level form POST is answered with a redirect, never a body.
      expect(acs.status).toBe(303);
      expect(acs.headers.get("location")).toBe("/");
      expect(yield* Effect.promise(() => acs.text())).toBe("");
      expect(acs.headers.get("cache-control")).toBe("no-store");
      const cookies = acs.headers.getSetCookie();
      expect(cookies).toContainEqual(expect.stringMatching(/^conduit_session=/));
      expect(cookies).toContainEqual(
        expect.stringMatching(/^conduit_session_sso_state=;.*Max-Age=0/i),
      );
    }),
  );

  it.effect("redirects to the error page when the ACS response cannot be trusted", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
      );
      const providerId = yield* Effect.promise(() => providerIdOf(registered));

      // No AuthnRequest was ever issued, so there is nothing to spend.
      const res = yield* Effect.promise(() =>
        fx.handler(
          acsPost(providerId, { SAMLResponse: samlResponse({ inResponseTo: "_never-issued" }) }),
        ),
      );
      expect(res.status).toBe(303);
      expect(res.headers.get("location")).toBe("/?error=access_denied");
      expect(res.headers.get("set-cookie")).toBeNull();
    }),
  );

  it("refuses an ACS POST from a browser that did not start the sign-in", async () => {
    const fx = makeHttpFixture({
      sso: { redirectTo: "https://app.test/home", errorRedirectTo: "/sign-in?next=%2Fhome" },
    });
    const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
    const providerId = await providerIdOf(
      await fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
    );

    // The attacker starts the sign-in and has the IdP sign a response for
    // themselves; the victim's browser posts it holding no pre-login cookie,
    // or one of its own.
    const victim = await fx.handler(startSignIn({ email: "worker@acme.test" }));
    await inSequence(
      [
        ["_csrf-1", ""],
        ["_csrf-2", ssoStateCookie(victim)],
      ] as const,
      async ([id, cookie]) => {
        const { state } = await signInUrl(
          await fx.handler(startSignIn({ email: "worker@acme.test" })),
        );
        const requestId = fx.samlRequests[fx.samlRequests.length - 1]?.requestId ?? "";
        const res = await fx.handler(
          acsPost(
            providerId,
            { SAMLResponse: samlResponse({ id, inResponseTo: requestId }), RelayState: state },
            cookie,
          ),
        );
        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/sign-in?next=%2Fhome&error=access_denied");
        expect(res.headers.get("set-cookie")).toBeNull();
      },
    );

    // The configured success target, for the browser that started it.
    const { state } = await signInUrl(victim);
    const requestId = fx.samlRequests[0]?.requestId ?? "";
    const own = await fx.handler(
      acsPost(
        providerId,
        { SAMLResponse: samlResponse({ id: "_own", inResponseTo: requestId }), RelayState: state },
        ssoStateCookie(victim),
      ),
    );
    expect(own.status).toBe(303);
    expect(own.headers.get("location")).toBe("https://app.test/home");
  });

  it.effect("serves SP metadata as XML", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
      );
      const providerId = yield* Effect.promise(() => providerIdOf(registered));

      const res = yield* Effect.promise(() =>
        fx.handler(new Request(`http://test/sso/saml/metadata/${providerId}`, { method: "GET" })),
      );
      expect(res.status).toBe(200);
      expect(mediaTypeOf(res)).toEqual(Option.some("application/samlmetadata+xml"));
      const xml = yield* Effect.promise(() => res.text());
      expect(xml.trimStart().startsWith("<")).toBe(true);
      expect(xml).toContain(SAML_SP);
    }),
  );

  it.effect("answers 400 for metadata on an OIDC connection", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
      const registered = yield* Effect.promise(() =>
        fx.handler(registerProvider(REGISTER_BODY, adminSid)),
      );
      const providerId = yield* Effect.promise(() => providerIdOf(registered));

      const res = yield* Effect.promise(() =>
        fx.handler(new Request(`http://test/sso/saml/metadata/${providerId}`, { method: "GET" })),
      );
      expect(res.status).toBe(400);
    }),
  );

  it.effect("returns 404 on the SAML routes when SSO is not configured", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const res = yield* Effect.promise(() =>
        fx.handlerWithoutSso(
          new Request("http://test/sso/saml/metadata/anything", { method: "GET" }),
        ),
      );
      expect(res.status).toBe(404);
    }),
  );
});

// --- Single-use callback state ----------------------------------------

/** The IdP answers every request (the token endpoint included) with `400`. */
const withFailingIdp = <A>(thunk: () => Promise<A>): Promise<A> => {
  const original = globalThis.fetch;
  globalThis.fetch = () =>
    Promise.resolve(
      new Response(encodeJson({ error: "invalid_grant" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      }),
    );
  return new Promise<A>((resolve) => resolve(thunk())).finally(() => {
    globalThis.fetch = original;
  });
};

const ACME_IDP_ROUTES = {
  "https://idp.acme.test/token": { access_token: "at", token_type: "bearer" },
  "https://idp.acme.test/userinfo": {
    sub: "idp-user-9",
    email: "worker@acme.test",
    email_verified: true,
  },
};

/** A registered OIDC connection, and the callback of a started sign-in. */
const started = async () => {
  const stores = makeStores();
  const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(stores.layer)));
  const { state } = await Effect.runPromise(
    Effect.gen(function* () {
      yield* sso.registerProvider("admin", ACME);
      return yield* sso.signIn({ email: "worker@acme.test" });
    }).pipe(Effect.provide(stores.layer)),
  );
  return (code: string) => sso.handleCallback(state, code).pipe(Effect.provide(stores.layer));
};

describe("SSO callback state is single-use", () => {
  it.effect("reports a state store that failed as a fault, not as a bad state", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const down = new AuthError({ message: "state store is down" });
      const refused = yield* Effect.gen(function* () {
        const sso = yield* Sso.make();
        return yield* Effect.flip(sso.handleCallback("state", "code"));
      }).pipe(
        Effect.provideService(OAuthStateStore, {
          create: () => Effect.fail(down),
          consume: () => Effect.fail(down),
        }),
        Effect.provide(Layer.merge(stores.layer, globalFetchHttpClient)),
      );
      expect(refused).toBeInstanceOf(AuthError);
    }),
  );

  it("refuses a callback replayed after it signed the user in", async () => {
    const callback = await started();
    const first = await withFetch(ACME_IDP_ROUTES, () => Effect.runPromise(callback("code-1")));
    expect(first.session?.userId).toBe(first.user.id);

    const replay = await withFetch(ACME_IDP_ROUTES, () =>
      Effect.runPromise(Effect.flip(callback("code-1"))),
    );
    expect(replay).toBeInstanceOf(SsoError);
    expect(replay.message).toMatch(/already used/);
  });

  it("refuses a callback replayed after the first use failed at the IdP", async () => {
    const callback = await started();
    const failed = await withFailingIdp(() => Effect.runPromise(Effect.flip(callback("code-1"))));
    // The IdP's failure is upstream, never the caller's refusal.
    expect(failed).toBeInstanceOf(SsoUpstreamError);
    expect(failed.code).toBe("SSO_UPSTREAM_FAILED");

    // The failed attempt spent the state: a retry with a code the IdP would
    // accept is still refused.
    const replay = await withFetch(ACME_IDP_ROUTES, () =>
      Effect.runPromise(Effect.flip(callback("code-2"))),
    );
    expect(replay).toBeInstanceOf(SsoError);
    expect(replay.message).toMatch(/already used/);
    expect(replay.code).toBe("SSO_STATE_INVALID");
  });

  it("admits only one of two concurrent callbacks carrying the same state", async () => {
    const callback = await started();
    const results = await withFetch(ACME_IDP_ROUTES, () =>
      Effect.runPromise(
        Effect.all([Effect.result(callback("code-1")), Effect.result(callback("code-1"))], {
          concurrency: "unbounded",
        }),
      ),
    );
    const refusals = Array.filter(results, Result.isFailure).map((result) => result.failure);
    expect(Array.filter(results, Result.isSuccess)).toHaveLength(1);
    expect(refusals).toHaveLength(1);
    expect(refusals[0]?.message).toMatch(/already used/);
  });

  it.effect("answers a failed exchange with a generic 500, and its replay with 400", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
      yield* Effect.promise(() => fx.handler(registerProvider(REGISTER_BODY, adminSid)));
      const signIn = yield* Effect.promise(() =>
        fx.handler(startSignIn({ email: "worker@acme.test" })),
      );
      const { state } = yield* Effect.promise(() => signInUrl(signIn));
      const cookie = ssoStateCookie(signIn);

      const failed = yield* Effect.promise(() =>
        withFailingIdp(() => fx.handler(callbackPost({ state, code: "code-1" }, cookie))),
      );
      // The IdP failed, not the caller: a logged 500 that shows none of its answer.
      expect(failed.status).toBe(500);
      expect(yield* Effect.promise(() => failed.text())).not.toMatch(/invalid_grant|status 400/);

      const replay = yield* Effect.promise(() =>
        withFetch(ACME_IDP_ROUTES, () =>
          fx.handler(callbackPost({ state, code: "code-2" }, cookie)),
        ),
      );
      expect(replay.status).toBe(400);
      expect(replay.headers.get("set-cookie")).toBeNull();
      const body = yield* Effect.promise(() => replay.json());
      expect(body).toMatchObject({ code: "SSO_STATE_INVALID" });
    }),
  );

  it("answers 400 to a replayed SAML ACS POST, and to a fresh assertion for its RelayState", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
    const providerId = await providerIdOf(
      await fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
    );
    const signIn = await fx.handler(startSignIn({ email: "worker@acme.test" }));
    const { state } = await signInUrl(signIn);
    const cookie = ssoStateCookie(signIn);
    const requestId = fx.samlRequests[fx.samlRequests.length - 1]?.requestId ?? "";
    const form = {
      SAMLResponse: samlResponse({ id: "_replayed", inResponseTo: requestId }),
      RelayState: state,
    };

    expect((await fx.handler(acsPost(providerId, form, cookie))).headers.get("location")).toBe("/");
    const replay = await fx.handler(acsPost(providerId, form, cookie));
    expect(replay.headers.get("location")).toBe("/?error=access_denied");
    expect(replay.headers.get("set-cookie")).toBeNull();

    // A new assertion answering the same, spent request with the same
    // RelayState is refused too: the RelayState lives and dies with it.
    const fresh = await fx.handler(
      acsPost(
        providerId,
        {
          SAMLResponse: samlResponse({ id: "_fresh", inResponseTo: requestId }),
          RelayState: state,
        },
        cookie,
      ),
    );
    expect(fresh.headers.get("location")).toBe("/?error=access_denied");
  });

  it("sends a browser that owes a second factor on with the challenge in the fragment", async () => {
    const challenged: Array<string> = [];
    const fx = makeHttpFixture({
      gate: enrolledGate(challenged),
      sso: { secondFactorRedirectTo: "/two-factor#stale" },
    });
    const adminSid = fx.makeSession(fx.seedUser("admin@acme.test", { role: "admin" }));
    const providerId = await providerIdOf(
      await fx.handler(registerProvider(SAML_REGISTER_BODY, adminSid)),
    );
    const signIn = await fx.handler(startSignIn({ email: "worker@acme.test" }));
    const { state } = await signInUrl(signIn);
    const requestId = fx.samlRequests[fx.samlRequests.length - 1]?.requestId ?? "";

    const res = await fx.handler(
      acsPost(
        providerId,
        { SAMLResponse: samlResponse({ inResponseTo: requestId }), RelayState: state },
        ssoStateCookie(signIn),
      ),
    );

    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe(
      `/two-factor#second_factor=${testChallenge.token}&expires_at=${DateTime.toEpochMillis(testChallenge.expiresAt)}`,
    );
    expect(res.headers.get("cache-control")).toContain("no-store");
    // No session: only the pre-login cookie is cleared.
    const setCookie = res.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("_sso_state=;");
    expect(setCookie).not.toMatch(/(^|, )[a-z_]+_session=/);
    expect(challenged).toHaveLength(1);
  });
});

const userinfo = (claims: Record<string, Schema.Json>) => ({
  "https://idp.acme.test/token": { access_token: "at", token_type: "bearer" },
  "https://idp.acme.test/userinfo": { sub: "idp-user-1", ...claims },
});

/** Seed a user holding `email`, unverified, with a password. */
const seedUser = async (
  stores: ReturnType<typeof makeStores>,
  id: string,
  email: string,
  attributes: Types.Attributes = {},
) => {
  const now = DateTime.nowUnsafe();
  MutableHashMap.set(stores.users, id, { id, createdAt: now, updatedAt: now, attributes });
  MutableHashMap.set(stores.passwordHashes, id, "their-hash");
  await Effect.runPromise(
    stores.identifiers.create(makeIdentifier({ userId: id, type: "email", value: email, now })),
  );
};

const failureOf = <A, E>(result: Result.Result<A, E>): E => {
  assert(Result.isFailure(result));
  return result.failure;
};

/** Register `provider` and run one OIDC round trip whose profile is `claims`. */
const signInAs = async (
  stores: ReturnType<typeof makeStores>,
  claims: Record<string, Schema.Json>,
  provider: Sso.RegisterProviderInput = ACME,
) => {
  const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(stores.layer)));
  await Effect.runPromise(
    sso.registerProvider("admin", provider).pipe(Effect.provide(stores.layer)),
  );
  return withFetch(userinfo(claims), () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const start = yield* sso.signIn({ email: "worker@acme.test" });
        return yield* Effect.result(sso.handleCallback(start.state, "code"));
      }).pipe(Effect.provide(stores.layer)),
    ),
  );
};

/** Build the service over `stores` and register `input` through it. */
const registerWith = async (stores: ReturnType<typeof makeStores>, input = ACME) => {
  const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(stores.layer)));
  const provider = await Effect.runPromise(
    sso.registerProvider("admin", input).pipe(Effect.provide(stores.layer)),
  );
  return { sso, provider };
};

/** The value `option` holds, failing the test when it holds none. */
const present = <A>(option: Option.Option<A>): A => {
  assert(Option.isSome(option), "expected a value");
  return option.value;
};

describe("SSO connection secrets and lifecycle", () => {
  it.effect("hands the store only a sealed client secret, and opens it again", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const { sso, provider } = yield* Effect.promise(() => registerWith(stores));

      const stored = present(MutableHashMap.get(stores.providers, provider.id));
      assert(stored.protocol === "oidc");
      expect(stored.clientSecret.startsWith("v2.")).toBe(true);
      expect(stored.clientSecret).not.toContain(ACME.clientSecret);
      expect(provider.clientSecret).toBe(ACME.clientSecret);
      const read = yield* sso
        .resolveProviderForEmail("worker@acme.test")
        .pipe(Effect.provide(stores.layer));
      expect(present(read)).toMatchObject({ clientSecret: ACME.clientSecret });

      // Sealed for this row: moved to another connection, it no longer opens.
      MutableHashMap.set(stores.providers, "moved", { ...stored, id: "moved" });
      const moved = yield* Effect.exit(
        sso.signIn({ providerId: "moved" }).pipe(Effect.provide(stores.layer)),
      );
      expectFailTag(moved, "AuthError");
    }),
  );

  it.effect("reads a plaintext secret a deployment stored before sealing", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const { sso, provider } = yield* Effect.promise(() => registerWith(stores));
      MutableHashMap.set(stores.providers, provider.id, provider);

      const read = yield* sso
        .resolveProviderForEmail("worker@acme.test")
        .pipe(Effect.provide(stores.layer));
      expect(present(read)).toMatchObject({ clientSecret: ACME.clientSecret });
    }),
  );

  it.effect(
    "rotates a client secret, refuses the other protocol's field, and deletes a connection",
    () =>
      Effect.gen(function* () {
        const stores = makeStores();
        const { sso, provider } = yield* Effect.promise(() => registerWith(stores));

        const rotated = yield* sso.updateProvider(provider.id, { clientSecret: "secret-2" });
        expect(rotated).toMatchObject({ clientSecret: "secret-2" });
        const wrongField = yield* Effect.exit(
          sso.updateProvider(provider.id, { idpCertificates: ["pem"] }),
        );
        expectFailTag(wrongField, "SsoError");

        yield* sso.deleteProvider(provider.id);
        expect(MutableHashMap.size(stores.providers)).toBe(0);
        const signIn = yield* Effect.exit(sso.signIn({ providerId: provider.id }));
        expectFailTag(signIn, "SsoError");
        const again = yield* Effect.exit(sso.deleteProvider(provider.id));
        expectFailTag(again, "SsoError");
      }),
  );

  it.effect("refuses a browser-facing authorization endpoint the IdP URL policy refuses", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const sso = yield* Effect.promise(() =>
        runPromiseHttp(Sso.make().pipe(Effect.provide(stores.layer))),
      );
      const refused = yield* sso
        .registerProvider("admin", {
          ...ACME,
          authorizationEndpoint: "http://idp.acme.test/authorize",
        })
        .pipe(Effect.flip, Effect.provide(stores.layer));
      expect(refused.message).toMatch(/^IdP URL must be https/);
      expect(refused.code).toBe("SSO_CONFIGURATION_INVALID");

      // A record written around registration is held to it at sign-in.
      const { provider } = yield* Effect.promise(() => registerWith(stores));
      assert(provider.protocol === "oidc");
      const stored = present(MutableHashMap.get(stores.providers, provider.id));
      assert(stored.protocol === "oidc");
      MutableHashMap.set(stores.providers, provider.id, {
        ...stored,
        authorizationEndpoint: "https://169.254.169.254/authorize",
      });
      const signIn = yield* sso
        .signIn({ providerId: provider.id })
        .pipe(Effect.flip, Effect.provide(stores.layer));
      expect(signIn.message).toMatch(/^IdP URL names/);
    }),
  );

  it("refuses a discovery document that names another issuer", async () => {
    const stores = makeStores();
    const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(stores.layer)));
    const refused = await withFetch(
      {
        "https://idp.acme.test/.well-known/openid-configuration": {
          issuer: "https://idp.other.test",
          authorization_endpoint: "https://idp.acme.test/auth",
          token_endpoint: "https://idp.acme.test/tok",
        },
      },
      () =>
        Effect.runPromise(
          sso
            .registerProvider("admin", {
              issuer: "https://idp.acme.test/",
              domain: "acme.test",
              clientId: "c",
              clientSecret: "s",
              redirectUri: "https://app/cb",
              discover: true,
            })
            .pipe(Effect.flip, Effect.provide(stores.layer)),
        ),
    );
    expect(refused.message).toMatch(/names another issuer/);
    expect(refused.code).toBe("SSO_DISCOVERY_FAILED");
    expect(MutableHashMap.size(stores.providers)).toBe(0);
  });
});

describe("SSO signs in only managed users", () => {
  it.effect(
    "refuses an asserted address off the organization's verified domains, touching nothing",
    () =>
      Effect.gen(function* () {
        const stores = makeStores();
        yield* Effect.promise(() => seedUser(stores, "victim", "ceo@b.test"));

        const result = yield* Effect.promise(() =>
          signInAs(stores, { email: "ceo@b.test", email_verified: true }),
        );

        expect(failureOf(result).message).toMatch(/does not manage/);
        expect(failureOf(result).code).toBe("SSO_EMAIL_NOT_MANAGED");
        // The victim's unverified address was not proved: password and sessions stand.
        expect(MutableHashMap.get(stores.passwordHashes, "victim")).toEqual(
          Option.some("their-hash"),
        );
        expect(stores.sessionsCleared).toEqual([]);
        // Nor was a user created for an unclaimed address.
        const fresh = yield* Effect.promise(() =>
          signInAs(makeStores(), { email: "new@b.test", email_verified: true }),
        );
        expect(failureOf(fresh).message).toMatch(/does not manage/);
      }),
  );

  it.effect("refuses an address whose domain claim is still pending", () =>
    Effect.gen(function* () {
      const stores = makeStores({ claimAcme: false });
      stores.seedDomain("org-1", "acme.test", "pending");

      const result = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@acme.test", email_verified: true }),
      );

      expect(failureOf(result).message).toMatch(/does not manage/);
      expect(MutableHashMap.size(stores.users)).toBe(0);
    }),
  );

  it.effect("refuses another organization's verified domain", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      stores.seedDomain("org-2", "b.test");

      const result = yield* Effect.promise(() =>
        signInAs(stores, { email: "ceo@b.test", email_verified: true }),
      );

      expect(failureOf(result).message).toMatch(/does not manage/);
    }),
  );

  it.effect("stamps a user it creates, and signs that user in off the verified domains", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const first = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@acme.test", email_verified: true }),
      );
      assert(Result.isSuccess(first));
      expect(ManagedUser.provisionedBy(first.success.user)).toEqual(
        Option.some({
          kind: "sso",
          connectionId: first.success.provider.id,
          organizationId: "org-1",
        }),
      );

      // A user the organization provisioned keeps signing in under an address
      // it holds outside the claimed domains.
      yield* stores.identifiers.create(
        makeIdentifier({
          userId: first.success.user.id,
          type: "email",
          value: "worker@personal.test",
          verified: true,
          now: yield* DateTime.now,
        }),
      );
      const again = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@personal.test", email_verified: true }),
      );
      assert(Result.isSuccess(again));
      expect(again.success.user.id).toBe(first.success.user.id);
    }),
  );

  it.effect("stops honouring its stamp once the user's membership is gone", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      const first = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@acme.test", email_verified: true }),
      );
      assert(Result.isSuccess(first));
      yield* stores.identifiers.create(
        makeIdentifier({
          userId: first.success.user.id,
          type: "email",
          value: "worker@personal.test",
          verified: true,
          now: yield* DateTime.now,
        }),
      );
      // The user leaves the organization (or it is deleted with its members).
      stores.members.splice(0, stores.members.length);

      const after = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@personal.test", email_verified: true }),
      );
      expect(failureOf(after).message).toMatch(/does not manage/);
    }),
  );

  it.effect("signs in a user another organization provisioned only on this one's domains", () =>
    Effect.gen(function* () {
      const stores = makeStores();
      yield* Effect.promise(() =>
        seedUser(
          stores,
          "elsewhere",
          "worker@b.test",
          ManagedUser.provisionedByAttributes({
            kind: "scim",
            connectionId: "scim-2",
            organizationId: "org-2",
          }),
        ),
      );

      const result = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@b.test", email_verified: true }),
      );

      expect(failureOf(result).message).toMatch(/does not manage/);
    }),
  );

  it.effect("binds a connection without an organization to its own domain and users", () =>
    Effect.gen(function* () {
      const { organizationId: _organizationId, ...withoutOrganization } = ACME;
      const stores = makeStores({ claimAcme: false });

      const offDomain = yield* Effect.promise(() =>
        signInAs(stores, { email: "ceo@b.test", email_verified: true }, withoutOrganization),
      );
      expect(failureOf(offDomain).message).toMatch(/does not manage/);

      const onDomain = yield* Effect.promise(() =>
        signInAs(stores, { email: "worker@acme.test", email_verified: true }, withoutOrganization),
      );
      assert(Result.isSuccess(onDomain));
      expect(ManagedUser.provisionedBy(onDomain.success.user)).toEqual(
        Option.some({
          kind: "sso",
          connectionId: onDomain.success.provider.id,
        }),
      );
    }),
  );

  it.effect("requires email_verified to be true unless the connection opts out", () =>
    Effect.gen(function* () {
      const missing = yield* Effect.promise(() =>
        signInAs(makeStores(), { email: "worker@acme.test" }),
      );
      expect(failureOf(missing).message).toMatch(/verified email/);
      expect(failureOf(missing).code).toBe("SSO_EMAIL_INVALID");

      const optedOut = yield* Effect.promise(() =>
        signInAs(
          makeStores(),
          { email: "worker@acme.test" },
          { ...ACME, requireEmailVerified: false },
        ),
      );
      assert(Result.isSuccess(optedOut));

      // Opting out never accepts an explicit `false`.
      const refused = yield* Effect.promise(() =>
        signInAs(
          makeStores(),
          { email: "worker@acme.test", email_verified: false },
          { ...ACME, requireEmailVerified: false },
        ),
      );
      expect(failureOf(refused).message).toMatch(/verified email/);
    }),
  );

  it("refuses an address with a second @, creating nothing and joining no organization", async () => {
    // A tenant's own IdP, bound to its own domain, asserts an address whose
    // first-@ domain is the victim organization's verified, JIT-enabled one.
    const { organizationId: _organizationId, ...withoutOrganization } = ACME;
    const stores = makeStores({ claimAcme: false });
    stores.seedOrganization("org-victim", { jitProvisioning: true, defaultRole: "admin" });
    stores.seedDomain("org-victim", "acme.test");

    const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(stores.layer)));
    const provider = await Effect.runPromise(
      sso
        .registerProvider("admin", { ...withoutOrganization, domain: "evil.example" })
        .pipe(Effect.provide(stores.layer)),
    );
    const result = await withFetch(
      userinfo({ email: "x@acme.test@evil.example", email_verified: true }),
      () =>
        Effect.runPromise(
          Effect.gen(function* () {
            const start = yield* sso.signIn({ providerId: provider.id });
            return yield* Effect.result(sso.handleCallback(start.state, "code"));
          }).pipe(Effect.provide(stores.layer)),
        ),
    );

    expect(failureOf(result).message).toMatch(/invalid email/);
    expect(failureOf(result).code).toBe("SSO_EMAIL_INVALID");
    expect(MutableHashMap.size(stores.users)).toBe(0);
    expect(stores.members).toEqual([]);
  });

  it.effect("refuses a SAML assertion off the organization's verified domains", () =>
    Effect.gen(function* () {
      const fx = makeSamlFixture();
      const result = yield* Effect.promise(() =>
        runPromiseHttp(
          Effect.gen(function* () {
            const sso = yield* Sso.make();
            const provider = yield* sso.registerSamlProvider("admin", ACME_SAML);
            const start = yield* sso.signIn({ providerId: provider.id });
            const requestId = fx.requests[fx.requests.length - 1]?.requestId ?? "";
            return yield* Effect.result(
              sso.handleSamlCallback(
                provider.id,
                samlResponse({ email: "ceo@b.test", inResponseTo: requestId }),
                start.state,
              ),
            );
          }).pipe(Effect.provide(fx.layer)),
        ),
      );
      expect(failureOf(result).message).toMatch(/does not manage/);
    }),
  );
});

/** An ES256 key pair for an IdP that signs its id_tokens, and its JWKS. */
const idpSigningKey = async () => {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  return {
    privateKey: keyPair.privateKey,
    jwks: {
      keys: [
        {
          kty: jwk.kty ?? "EC",
          crv: jwk.crv ?? "P-256",
          x: jwk.x ?? "",
          y: jwk.y ?? "",
          kid: "idp-kid",
          alg: "ES256",
          use: "sig",
        },
      ],
    },
  };
};

const base64UrlJson = (value: Schema.Json): string =>
  Buffer.from(encodeJson(value), "utf8").toString("base64url");

/** A compact ES256 id_token over `claims`, as the IdP would sign it. */
const signedIdToken = async (key: CryptoKey, claims: Schema.JsonObject): Promise<string> => {
  const signingInput = `${base64UrlJson({ alg: "ES256", kid: "idp-kid", typ: "JWT" })}.${base64UrlJson(claims)}`;
  const signature = await globalThis.crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
};

const ACME_WITH_KEYS = { ...ACME, jwksEndpoint: "https://idp.acme.test/jwks" };

/**
 * An IdP with a userinfo endpoint and a key set, over stores that keep
 * subject links. `signIn` runs one round trip whose userinfo answers
 * `profile` and whose token response carries the id_token `claims` builds
 * from the sent nonce (none when it is omitted).
 */
const subjectFixture = async () => {
  const stores = makeStores();
  const links = MutableHashMap.empty<string, OAuth.OAuthAccount>();
  const key = await idpSigningKey();
  const layer = Layer.merge(
    stores.layer,
    Layer.succeed(OAuthAccountStore)(memoryOAuthAccountStore(undefined, links)),
  );
  const sso = await runPromiseHttp(Sso.make().pipe(Effect.provide(layer)));
  await Effect.runPromise(
    sso.registerProvider("admin", ACME_WITH_KEYS).pipe(Effect.provide(layer)),
  );
  const signIn = async (
    profile: Record<string, Schema.Json>,
    claims?: (nonce: string) => Schema.JsonObject,
  ) => {
    const start = await Effect.runPromise(
      sso.signIn({ email: "worker@acme.test" }).pipe(Effect.provide(layer)),
    );
    const nonce = new URL(start.url).searchParams.get("nonce");
    assert(nonce !== null, "the authorization URL carries a nonce");
    const idToken =
      claims === undefined ? undefined : await signedIdToken(key.privateKey, claims(nonce));
    return withFetch(
      {
        "https://idp.acme.test/token": {
          access_token: "at",
          token_type: "bearer",
          ...(idToken !== undefined && { id_token: idToken }),
        },
        "https://idp.acme.test/userinfo": profile,
        "https://idp.acme.test/jwks": key.jwks,
      },
      () =>
        Effect.runPromise(
          Effect.result(sso.handleCallback(start.state, "code")).pipe(Effect.provide(layer)),
        ),
    );
  };
  return { ...stores, links, signIn };
};

/** The claims of a well-formed id_token for `sub`, bound to `nonce`, for ACME's client. */
const idClaims = (
  sub: string,
  nonce: string,
  audience: string = ACME.clientId,
): Schema.JsonObject => {
  const now = Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000);
  return { iss: ACME.issuer, aud: audience, sub, nonce, exp: now + 600, iat: now };
};

const WORKER = { sub: "idp-sub-1", email: "worker@acme.test", email_verified: true };

describe("OIDC SSO checks a returned id_token and identifies by subject", () => {
  it.effect("signs in when the id_token verifies and names the userinfo subject", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const result = yield* Effect.promise(() =>
        fx.signIn(WORKER, (nonce) => idClaims("idp-sub-1", nonce)),
      );
      assert(Result.isSuccess(result));
      expect(result.success.isNewUser).toBe(true);
    }),
  );

  it.effect("refuses an id_token bound to another nonce, creating no user", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const result = yield* Effect.promise(() =>
        fx.signIn(WORKER, () => idClaims("idp-sub-1", "someone-elses")),
      );
      expect(failureOf(result).message).toMatch(/nonce/);
      expect(MutableHashMap.size(fx.users)).toBe(0);
    }),
  );

  it.effect("refuses an id_token for another audience", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const result = yield* Effect.promise(() =>
        fx.signIn(WORKER, (nonce) => idClaims("idp-sub-1", nonce, "another-client")),
      );
      assert(Result.isFailure(result));
      expect(MutableHashMap.size(fx.users)).toBe(0);
    }),
  );

  it.effect("refuses userinfo that names another subject than the id_token", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const result = yield* Effect.promise(() =>
        fx.signIn(WORKER, (nonce) => idClaims("idp-sub-2", nonce)),
      );
      expect(failureOf(result).message).toMatch(/another subject/);
      expect(MutableHashMap.size(fx.users)).toBe(0);
    }),
  );

  it.effect("reads userinfo alone when the IdP returns no id_token", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const result = yield* Effect.promise(() => fx.signIn(WORKER));
      assert(Result.isSuccess(result));
      expect(result.success.user.id).toBe("u1");
    }),
  );

  it.effect("signs a linked subject in as its user after the IdP changes its address", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const first = yield* Effect.promise(() => fx.signIn(WORKER));
      assert(Result.isSuccess(first));
      expect(
        Array.fromIterable(MutableHashMap.values(fx.links)).map(
          ({ provider, providerId, userId }) => ({
            provider,
            providerId,
            userId,
          }),
        ),
      ).toEqual([
        {
          provider: `sso:${first.success.provider.id}`,
          providerId: "idp-sub-1",
          userId: first.success.user.id,
        },
      ]);

      const renamed = yield* Effect.promise(() =>
        fx.signIn({ ...WORKER, email: "renamed@acme.test" }),
      );
      assert(Result.isSuccess(renamed));
      expect(renamed.success.user.id).toBe(first.success.user.id);
      expect(renamed.success.isNewUser).toBe(false);
    }),
  );

  it.effect("refuses a new subject asserting an address another subject's user holds", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      const first = yield* Effect.promise(() => fx.signIn(WORKER));
      assert(Result.isSuccess(first));

      // The IdP gave worker@acme.test to someone new.
      const reassigned = yield* Effect.promise(() => fx.signIn({ ...WORKER, sub: "idp-sub-2" }));
      expect(failureOf(reassigned).message).toMatch(/linked to another identity/);
      expect(failureOf(reassigned).code).toBe("SSO_ACCOUNT_CONFLICT");
      expect(MutableHashMap.size(fx.links)).toBe(1);
    }),
  );

  it.effect("links an existing user it signs in by address on first use", () =>
    Effect.gen(function* () {
      const fx = yield* Effect.promise(() => subjectFixture());
      yield* Effect.promise(() => seedUser(fx, "earlier", "worker@acme.test"));
      const result = yield* Effect.promise(() => fx.signIn(WORKER));
      assert(Result.isSuccess(result));
      expect(result.success.user.id).toBe("earlier");
      expect(
        Array.fromIterable(MutableHashMap.values(fx.links)).map((link) => link.userId),
      ).toEqual(["earlier"]);
    }),
  );
});
