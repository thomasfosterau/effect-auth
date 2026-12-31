import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Path from "effect/Path";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { Etag, FetchHttpClient, HttpPlatform, HttpRouter } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import { Hooks } from "./Hooks.ts";
import { CurrentSession } from "./SessionContext.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { expectFailTagResult } from "./testing/ResultAssertions.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { SessionService } from "./SessionService.ts";
import { UserServiceStore, UserService } from "./User.ts";
import { AuthLifecycleService } from "./AuthLifecycle.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import { EmailPasswordService } from "./email/EmailPassword.ts";
import { EmailVerificationService, EmailVerificationStore } from "./email/EmailVerification.ts";
import {
  PasswordResetService,
  PasswordResetStore,
  PasswordResetUserStore,
} from "./password/PasswordReset.ts";
import { type AuthServices } from "./http/HttpServer.ts";
import * as HttpServer from "./http/HttpServer.ts";
import * as ResourceServer from "./http/ResourceServer.ts";
import { AuthApi } from "./http/HttpApi.ts";
import { ClientIP, type TrustedProxyConfig } from "./ClientIP.ts";
import { RateLimiter, RateLimitStore, type RateLimitEntry } from "./RateLimit.ts";
import { JwtKeyStore, type JwtKeyPair, JwtService } from "./Jwt.ts";
import { generatePKCE, verifyIdToken } from "./oauth/OAuth.ts";
import {
  OidcClientStore,
  OidcCodeStore,
  OidcTokenStore,
  OidcConsentStore,
  OidcJwtReplayStore,
  memoryOidcJwtReplayStore,
  OidcProviderError,
  OidcRegistrationError,
  mcpProviderPreset,
  type OidcAuthorizationCode,
  type OidcClient,
  type OidcConsent,
  type OidcDynamicRegistrationConfig,
  type OidcIntrospectionConfig,
  type TrustedOidcClient,
  type OidcProviderConfig,
  type OidcToken,
  OidcProviderService,
} from "./OidcProvider.ts";
import * as OidcProvider from "./OidcProvider.ts";
import { ClientAddressConfigError, RateLimiterConfigError } from "./Errors.ts";
import type * as Types from "./Types.ts";
import { expectSpecJson, JSON_API_MEDIA_TYPE, mediaTypeOf } from "./testing/WireFormat.ts";
import {
  memoryJwtKeyStore,
  memorySessionStore,
  memoryRateLimitStore,
} from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { runPromiseHttp } from "./testing/HttpClient.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { testJwsKeyPair, testSignJws } from "./testing/TestJws.ts";
import { Base64Url } from "effect/encoding";
import { Digest } from "effect/crypto";
import { asSameOriginBrowser } from "./testing/SameOriginBrowser.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

const ISSUER = "http://idp.test/api/auth";

// -----------------------------------------------------------------------------
// In-memory stores
// -----------------------------------------------------------------------------

const makeOidcStores = () => {
  const clients = MutableHashMap.empty<string, OidcClient>();
  const codes = MutableHashMap.empty<string, OidcAuthorizationCode>();
  const tokens = MutableHashMap.empty<string, OidcToken>();
  const consents = MutableHashMap.empty<string, OidcConsent>();
  const jwtKeys: JwtKeyPair[] = [];

  const clientStore: typeof OidcClientStore.Service = {
    create: (oidcClient) =>
      Effect.sync(() => (MutableHashMap.set(clients, oidcClient.clientId, oidcClient), oidcClient)),
    getByClientId: (id) => Effect.succeed(MutableHashMap.get(clients, id)),
    update: (oidcClient) =>
      Effect.sync(() => (MutableHashMap.set(clients, oidcClient.clientId, oidcClient), oidcClient)),
    delete: (id) => Effect.sync(() => void MutableHashMap.remove(clients, id)),
    list: Effect.sync(() => Array.fromIterable(MutableHashMap.values(clients))),
  };
  const codeStore: typeof OidcCodeStore.Service = {
    create: (oidcAuthorizationCode) =>
      Effect.sync(
        () => (
          MutableHashMap.set(codes, oidcAuthorizationCode.codeHash, oidcAuthorizationCode),
          oidcAuthorizationCode
        ),
      ),
    // Reads yield the fiber, as a database round trip would, so concurrent
    // redemptions interleave between a read and the spend.
    get: (hash) =>
      Effect.tap(Effect.succeed(MutableHashMap.get(codes, hash)), () => Effect.yieldNow),
    consume: (hash) =>
      Effect.sync(() => {
        const found = Option.getOrNull(MutableHashMap.get(codes, hash));
        MutableHashMap.remove(codes, hash);
        return Option.fromNullishOr(found);
      }),
    delete: (hash) => Effect.sync(() => void MutableHashMap.remove(codes, hash)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(codes, (code, hash) => {
          if (code.userId === userId) MutableHashMap.remove(codes, hash);
        });
      }),
  };
  const tokenStore: typeof OidcTokenStore.Service = {
    create: (oidcToken) =>
      Effect.sync(() => (MutableHashMap.set(tokens, oidcToken.tokenHash, oidcToken), oidcToken)),
    get: (hash) =>
      Effect.tap(Effect.succeed(MutableHashMap.get(tokens, hash)), () => Effect.yieldNow),
    consume: (hash) =>
      Effect.sync(() => {
        const found = Option.getOrNull(MutableHashMap.get(tokens, hash));
        MutableHashMap.remove(tokens, hash);
        return Option.fromNullishOr(found);
      }),
    delete: (hash) => Effect.sync(() => void MutableHashMap.remove(tokens, hash)),
    deleteByUserId: (userId) =>
      Effect.sync(() =>
        Array.fromIterable(MutableHashMap.keys(tokens)).forEach((hash) => {
          if (Option.getOrUndefined(MutableHashMap.get(tokens, hash))?.userId === userId) {
            MutableHashMap.remove(tokens, hash);
          }
        }),
      ),
    deleteByFamily: (familyId) =>
      Effect.sync(() =>
        Array.fromIterable(MutableHashMap.values(tokens))
          .filter((value) => value.familyId === familyId)
          .forEach((oidcToken) => MutableHashMap.remove(tokens, oidcToken.tokenHash)),
      ),
    deleteByClientId: (clientId) =>
      Effect.sync(() =>
        Array.fromIterable(MutableHashMap.values(tokens))
          .filter((value) => value.clientId === clientId)
          .forEach((oidcToken) => MutableHashMap.remove(tokens, oidcToken.tokenHash)),
      ),
  };
  const consentStore: typeof OidcConsentStore.Service = {
    get: (userId, clientId) =>
      Effect.succeed(MutableHashMap.get(consents, `${userId}:${clientId}`)),
    upsert: (oidcConsent) =>
      Effect.sync(
        () => (
          MutableHashMap.set(
            consents,
            `${oidcConsent.userId}:${oidcConsent.clientId}`,
            oidcConsent,
          ),
          oidcConsent
        ),
      ),
    delete: (userId, clientId) =>
      Effect.sync(() => void MutableHashMap.remove(consents, `${userId}:${clientId}`)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        Array.forEach(
          Array.filter(
            Array.fromIterable(MutableHashMap.values(consents)),
            (value) => value.userId === userId,
          ),
          (value) => void MutableHashMap.remove(consents, `${value.userId}:${value.clientId}`),
        );
      }),
  };
  const jwtKeyStore = memoryJwtKeyStore(jwtKeys);

  return { clientStore, codeStore, tokenStore, consentStore, jwtKeyStore, clients, codes, tokens };
};

// -----------------------------------------------------------------------------
// Service-level tests
// -----------------------------------------------------------------------------

const makeUser = (id: string): Types.User => {
  const now = DateTime.nowUnsafe();
  return {
    id,
    name: "Test User",
    createdAt: now,
    updatedAt: now,
    attributes: {},
  };
};

describe("OidcProviderService", () => {
  const config = {
    issuer: ISSUER,
    loginPage: "http://idp.test/login",
    consentPage: "http://idp.test/consent",
    // These cases are not about PKCE; its default is pinned on its own.
    requirePKCE: false,
  };

  const setup = () => {
    const stores = makeOidcStores();
    // `OidcProvider.make` also resolves `UserStore` and `JwtService` at
    // construction time (even though these service-level tests never exercise
    // the userinfo/token-signing paths), so both must be satisfiable here too.
    const userStore: typeof UserStore.Service = {
      get: () => Effect.succeedNone,
    };
    const jwtServiceLayer = JwtService.layer({ issuer: ISSUER }).pipe(
      Layer.provide(Layer.merge(Layer.succeed(JwtKeyStore)(stores.jwtKeyStore), testCryptoLayer)),
    );
    const layer = Layer.mergeAll(
      Layer.succeed(OidcClientStore)(stores.clientStore),
      Layer.succeed(OidcCodeStore)(stores.codeStore),
      Layer.succeed(OidcTokenStore)(stores.tokenStore),
      Layer.succeed(OidcConsentStore)(stores.consentStore),
      Layer.succeed(UserStore)(userStore),
      Layer.succeed(IdentifierStore)(memoryIdentifierStore()),
      jwtServiceLayer,
      testCryptoLayer,
    );
    return { stores, layer };
  };

  it.effect("registers web clients with a secret and native clients without", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));

      yield* Effect.gen(function* () {
        const web = yield* service.registerClient({
          name: "Web App",
          redirectUris: ["https://rp.test/callback"],
        });
        const native = yield* service.registerClient({
          name: "CLI",
          redirectUris: ["http://127.0.0.1:8123/callback"],
          type: "native",
        });

        assert(web.clientSecret !== undefined, "a web client gets a secret");
        expect(web.client.type).toBe("web");
        expect(web.client.clientSecretHash).toBe(sha256Hex(web.clientSecret));
        expect(native.clientSecret).toBeUndefined();
        expect(native.client.type).toBe("native");
      }).pipe(Effect.provide(layer));
    }),
  );

  it.effect("rejects registration without redirect URIs", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const err = yield* Effect.flip(service.registerClient({ name: "x", redirectUris: [] })).pipe(
        Effect.provide(layer),
      );
      expect(err).toBeInstanceOf(OidcProviderError);
    }),
  );

  it.effect("refuses to redirect for unknown clients or unregistered redirect URIs", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const user = makeUser("u1");

      yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "App",
          redirectUris: ["https://rp.test/callback"],
        });
        const unknownClient = yield* Effect.flip(
          service.authorize(user, {
            responseType: "code",
            clientId: "nope",
            redirectUri: "https://rp.test/callback",
            scope: "openid",
          }),
        );
        const badRedirect = yield* Effect.flip(
          service.authorize(user, {
            responseType: "code",
            clientId: client.clientId,
            redirectUri: "https://evil.test/callback",
            scope: "openid",
          }),
        );

        expect(unknownClient).toBeInstanceOf(OidcProviderError);
        expect(badRedirect).toBeInstanceOf(OidcProviderError);
      }).pipe(Effect.provide(layer));
    }),
  );

  it.effect("refuses to authorize or answer consent for an impersonation session in context", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const user = makeUser("u1");
      const now = yield* DateTime.now;
      const impersonation = {
        id: "digest",
        userId: user.id,
        expiresAt: now,
        createdAt: now,
        lastActivityAt: now,
        attributes: { impersonatedBy: "admin-1" },
      };

      const refused = yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "App",
          redirectUris: ["https://rp.test/callback"],
          skipConsent: true,
        });
        const authorize = yield* Effect.flip(
          service.authorize(user, {
            responseType: "code",
            clientId: client.clientId,
            redirectUri: "https://rp.test/callback",
            scope: "openid",
          }),
        );
        const consent = yield* Effect.flip(service.consent(user.id, "any-code", true));

        return [authorize._tag, consent._tag];
      }).pipe(Effect.provideService(CurrentSession, impersonation), Effect.provide(layer));
      expect(refused).toEqual(["ImpersonationForbiddenError", "ImpersonationForbiddenError"]);
    }),
  );

  it.effect("redirects spec-level errors back to the client", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const user = makeUser("u1");

      const results = yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "App",
          redirectUris: ["https://rp.test/callback"],
          skipConsent: true,
        });
        const base = {
          clientId: client.clientId,
          redirectUri: "https://rp.test/callback",
          state: "s1",
        };
        const badResponseType = yield* service.authorize(user, {
          ...base,
          responseType: "token",
          scope: "openid",
        });
        const badScope = yield* service.authorize(user, {
          ...base,
          responseType: "code",
          scope: "openid admin:everything",
        });
        const emptyScope = yield* service.authorize(user, {
          ...base,
          responseType: "code",
          scope: "",
        });
        const plainPkce = yield* service.authorize(user, {
          ...base,
          responseType: "code",
          scope: "openid",
          codeChallenge: "challenge",
          codeChallengeMethod: "plain",
        });
        const pkceWithoutMethod = yield* service.authorize(user, {
          ...base,
          responseType: "code",
          scope: "openid",
          codeChallenge: "challenge",
        });

        return { badResponseType, badScope, emptyScope, plainPkce, pkceWithoutMethod };
      }).pipe(Effect.provide(layer));

      Array.forEach(
        [
          [results.badResponseType, "unsupported_response_type"],
          [results.badScope, "invalid_scope"],
          [results.emptyScope, "invalid_scope"],
          [results.plainPkce, "invalid_request"],
          [results.pkceWithoutMethod, "invalid_request"],
        ] as const,
        ([result, error]) => {
          expect(result.type).toBe("error");
          const url = new URL(result.redirectTo);
          expect(url.origin + url.pathname).toBe("https://rp.test/callback");
          expect(url.searchParams.get("error")).toBe(error);
          expect(url.searchParams.get("state")).toBe("s1");
          // RFC 9207: error responses name the issuer too.
          expect(url.searchParams.get("iss")).toBe(ISSUER);
        },
      );
    }),
  );

  it.effect("requires PKCE from native (public) clients", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const user = makeUser("u1");

      const result = yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "CLI",
          redirectUris: ["http://127.0.0.1:8123/callback"],
          type: "native",
          skipConsent: true,
        });
        return yield* service.authorize(user, {
          responseType: "code",
          clientId: client.clientId,
          redirectUri: "http://127.0.0.1:8123/callback",
          scope: "openid",
        });
      }).pipe(Effect.provide(layer));

      expect(result.type).toBe("error");
      expect(new URL(result.redirectTo).searchParams.get("error")).toBe("invalid_request");
    }),
  );

  it("rejects redirect URIs that are not https or loopback http", async () => {
    const { layer } = setup();
    const service = await Effect.runPromise(OidcProvider.make(config).pipe(Effect.provide(layer)));

    const bad = [
      "javascript:alert(1)",
      "data:text/html,hi",
      "http://evil.example.com/cb",
      "http://192.168.1.1/cb",
      "ftp://example.com/cb",
    ];
    await Array.reduce(bad, Promise.resolve(), async (previous, uri) => {
      await previous;
      const err = await Effect.runPromise(
        Effect.flip(service.registerClient({ name: "x", redirectUris: [uri] })).pipe(
          Effect.provide(layer),
        ),
      );
      assert.instanceOf(err, OidcProviderError);
      expect(err.message).toContain("https or loopback http");
    });

    const good = [
      "https://app.example.com/cb",
      "http://127.0.0.1:8080/cb",
      "http://[::1]/cb",
      "http://localhost/cb",
    ];
    await Array.reduce(good, Promise.resolve(), async (previous, uri) => {
      await previous;
      const result = await Effect.runPromise(
        service.registerClient({ name: "x", redirectUris: [uri] }).pipe(Effect.provide(layer)),
      );
      expect(result.client.redirectUris).toContain(uri);
    });
  });

  it.effect("returns interaction_required for prompt=none when consent is needed", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const user = makeUser("u1");

      const result = yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "App",
          redirectUris: ["https://rp.test/callback"],
          skipConsent: false,
        });
        return yield* service.authorize(user, {
          responseType: "code",
          clientId: client.clientId,
          redirectUri: "https://rp.test/callback",
          scope: "openid",
          prompt: "none",
          state: "s1",
        });
      }).pipe(Effect.provide(layer));

      expect(result.type).toBe("error");
      const url = new URL(result.redirectTo);
      expect(url.searchParams.get("error")).toBe("interaction_required");
      expect(url.searchParams.get("state")).toBe("s1");
    }),
  );

  it.effect("prompt=none succeeds when consent has already been granted", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
      const user = makeUser("u1");

      const result = yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "App",
          redirectUris: ["https://rp.test/callback"],
          skipConsent: false,
        });
        // Grant consent first.
        const consentStore = yield* OidcConsentStore;
        yield* consentStore.upsert({
          userId: user.id,
          clientId: client.clientId,
          scopes: ["openid"],
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
        });
        return yield* service.authorize(user, {
          responseType: "code",
          clientId: client.clientId,
          redirectUri: "https://rp.test/callback",
          scope: "openid",
          prompt: "none",
        });
      }).pipe(Effect.provide(layer));

      expect(result.type).toBe("code");
    }),
  );

  it.effect("asks for consent again at a resource the user has not approved (RFC 8707)", () =>
    Effect.gen(function* () {
      const [mcp, other] = ["https://mcp.test/mcp", "https://other.test/api"];
      const { layer } = setup();
      yield* Effect.gen(function* () {
        const service = yield* OidcProvider.make({
          ...config,
          resources: Array.map([mcp, other], (uri) => ({ uri, scopes: ["read", "write"] })),
        });
        const user = makeUser("u1");
        const { client } = yield* service.registerClient({
          name: "App",
          redirectUris: ["https://rp.test/callback"],
          skipConsent: false,
        });
        const ask = (scope: string, resource?: string) =>
          service.authorize(user, {
            responseType: "code",
            clientId: client.clientId,
            redirectUri: "https://rp.test/callback",
            scope,
            ...definedKeys({ resource }),
          });
        const approve = (scope: string, resource?: string) =>
          Effect.gen(function* () {
            const asked = yield* ask(scope, resource);
            assert(asked.type === "consent");
            yield* service.consent(user.id, asked.consentCode, true);

            return new URL(asked.redirectTo).searchParams.get("resource");
          });
        const typeOf = (scope: string, resource?: string) =>
          Effect.map(ask(scope, resource), (result) => result.type);

        // A record from before resources were kept covers no request that names one.
        const now = yield* DateTime.now;
        yield* (yield* OidcConsentStore).upsert({
          userId: user.id,
          clientId: client.clientId,
          scopes: ["openid", "read"],
          createdAt: now,
          updatedAt: now,
        });
        expect(yield* typeOf("openid")).toBe("code");
        expect(yield* approve("openid read", mcp)).toBe(mcp);
        expect(yield* typeOf("openid read", mcp)).toBe("code");
        expect(yield* typeOf("openid read", other)).toBe("consent");

        // What one resource was granted is not granted at another.
        yield* approve("openid write", other);
        expect(yield* typeOf("openid write", other)).toBe("code");
        expect(yield* typeOf("openid read", other)).toBe("consent");
        expect(yield* typeOf("openid write", mcp)).toBe("consent");
        yield* approve("write", mcp);
        expect(yield* typeOf("openid read write", mcp)).toBe("code");
        expect(yield* approve("openid email")).toBeNull();
        expect(yield* typeOf("openid read write", mcp)).toBe("code");
      }).pipe(Effect.provide(layer));
    }),
  );

  it.effect("resolves trusted config clients without touching the store", () =>
    Effect.gen(function* () {
      const { layer } = setup();
      const service = yield* OidcProvider.make({
        ...config,
        trustedClients: [
          {
            clientId: "first-party",
            clientSecret: Redacted.make("shh"),
            name: "First Party",
            redirectUris: ["https://fp.test/cb"],
          },
        ],
      }).pipe(Effect.provide(layer));
      const user = makeUser("u1");

      const result = yield* service
        .authorize(user, {
          responseType: "code",
          clientId: "first-party",
          redirectUri: "https://fp.test/cb",
          scope: "openid",
        })
        .pipe(Effect.provide(layer));

      // Trusted clients skip consent by default.
      expect(result.type).toBe("code");
      expect(new URL(result.redirectTo).searchParams.get("code")).toBeTruthy();
      expect(new URL(result.redirectTo).searchParams.get("iss")).toBe(ISSUER);
    }),
  );

  it.effect(
    "signs id_tokens that JwtService.verify refuses and that carry no definePayload claims",
    () =>
      Effect.gen(function* () {
        const stores = makeOidcStores();
        const user = makeUser("u1");
        const layer = Layer.mergeAll(
          Layer.succeed(OidcClientStore)(stores.clientStore),
          Layer.succeed(OidcCodeStore)(stores.codeStore),
          Layer.succeed(OidcTokenStore)(stores.tokenStore),
          Layer.succeed(OidcConsentStore)(stores.consentStore),
          Layer.succeed(UserStore)({ get: () => Effect.succeed(Option.fromNullishOr(user)) }),
          Layer.succeed(IdentifierStore)(memoryIdentifierStore()),
          JwtService.layer({ issuer: ISSUER, definePayload: () => ({ roles: ["admin"] }) }).pipe(
            Layer.provide(
              Layer.merge(Layer.succeed(JwtKeyStore)(stores.jwtKeyStore), testCryptoLayer),
            ),
          ),
          testCryptoLayer,
        );
        const service = yield* OidcProvider.make({
          ...config,
          trustedClients: [
            {
              clientId: "first-party",
              clientSecret: Redacted.make("shh"),
              name: "First Party",
              redirectUris: ["https://fp.test/cb"],
            },
          ],
        }).pipe(Effect.provide(layer));

        const { claims, verified } = yield* Effect.gen(function* () {
          const authorized = yield* service.authorize(user, {
            responseType: "code",
            clientId: "first-party",
            redirectUri: "https://fp.test/cb",
            scope: "openid",
          });
          const code = new URL(authorized.redirectTo).searchParams.get("code") ?? "";
          const tokens = yield* service.token({
            grantType: "authorization_code",
            code,
            redirectUri: "https://fp.test/cb",
            clientId: "first-party",
            clientSecret: "shh",
          });
          const idToken = tokens.idToken ?? "";
          const jwt = yield* JwtService;

          return {
            claims: yield* Effect.orDie(
              Schema.decodeEffect(
                Schema.fromJsonString(Schema.Record(Schema.String, Schema.Unknown)),
              )(Buffer.from(idToken.split(".")[1] ?? "", "base64url").toString("utf8")),
            ),
            verified: yield* Effect.result(jwt.verify(idToken)),
          };
        }).pipe(Effect.provide(layer));

        expect(claims["sub"]).toBe("u1");
        expect(claims["aud"]).toBe("first-party");
        expect(claims["roles"]).toBeUndefined();
        expectFailTagResult(verified, "JwtError");
      }),
  );

  describe("updateClient", () => {
    it.effect("applies every supplied field and keeps the rest", () =>
      Effect.gen(function* () {
        const { layer, stores } = setup();
        const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));

        const { before, updated } = yield* Effect.gen(function* () {
          const { client } = yield* service.registerClient({
            name: "App",
            redirectUris: ["https://rp.test/callback"],
          });
          const updatedClient = yield* service.updateClient(client.clientId, {
            name: "Renamed",
            redirectUris: ["https://rp.test/other"],
            skipConsent: true,
            disabled: true,
            metadata: { team: "core" },
          });

          return { before: client, updated: updatedClient };
        }).pipe(Effect.provide(layer));

        expect(updated.clientId).toBe(before.clientId);
        expect(updated.name).toBe("Renamed");
        expect(updated.redirectUris).toEqual(["https://rp.test/other"]);
        expect(updated.skipConsent).toBe(true);
        expect(updated.disabled).toBe(true);
        expect(updated.metadata).toEqual({ team: "core" });
        expect(updated.clientSecretHash).toBe(before.clientSecretHash);
        expect(Option.getOrUndefined(MutableHashMap.get(stores.clients, before.clientId))).toEqual(
          updated,
        );
      }),
    );

    it.effect("leaves the client unchanged, bar updatedAt, when no field is supplied", () =>
      Effect.gen(function* () {
        const { layer } = setup();
        const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));

        const { before, updated } = yield* Effect.gen(function* () {
          const { client } = yield* service.registerClient({
            name: "App",
            redirectUris: ["https://rp.test/callback"],
          });
          const updatedClient = yield* service.updateClient(client.clientId, {});

          return { before: client, updated: updatedClient };
        }).pipe(Effect.provide(layer));

        const { updatedAt: _beforeAt, ...beforeRest } = before;
        const { updatedAt: _updatedAt, ...updatedRest } = updated;
        expect(updatedRest).toEqual(beforeRest);
      }),
    );

    it.effect("fails for an unknown client", () =>
      Effect.gen(function* () {
        const { layer } = setup();
        const service = yield* OidcProvider.make(config).pipe(Effect.provide(layer));
        const err = yield* Effect.flip(service.updateClient("nope", { name: "x" })).pipe(
          Effect.provide(layer),
        );
        expect(err).toBeInstanceOf(OidcProviderError);
        expect(err.message).toBe("Client not found");
      }),
    );

    it.effect("refuses to update a trusted config client", () =>
      Effect.gen(function* () {
        const { layer } = setup();
        const service = yield* OidcProvider.make({
          ...config,
          trustedClients: [
            {
              clientId: "first-party",
              clientSecret: Redacted.make("shh"),
              name: "First Party",
              redirectUris: ["https://fp.test/cb"],
            },
          ],
        }).pipe(Effect.provide(layer));
        const err = yield* Effect.flip(service.updateClient("first-party", { name: "x" })).pipe(
          Effect.provide(layer),
        );
        expect(err).toBeInstanceOf(OidcProviderError);
        expect(err.message).toBe("Trusted clients are configured statically and cannot be updated");
      }),
    );
  });
});

/** Register a confidential client and run a code grant for `u1`. */
const grant = (service: typeof OidcProviderService.Service, scope: string) =>
  Effect.gen(function* () {
    const { client, clientSecret } = yield* service.registerClient({
      name: "RP",
      redirectUris: ["https://rp.test/cb"],
      skipConsent: true,
    });
    const authorized = yield* service.authorize(makeUser("u1"), {
      responseType: "code",
      clientId: client.clientId,
      redirectUri: "https://rp.test/cb",
      scope,
    });
    const code = new URL(authorized.redirectTo).searchParams.get("code") ?? "";
    const credentials = { clientId: client.clientId, clientSecret: clientSecret ?? "" };
    const tokens = yield* Effect.result(
      service.token({
        grantType: "authorization_code",
        code,
        redirectUri: "https://rp.test/cb",
        ...credentials,
      }),
    );

    return { credentials, tokens };
  });

const refresh = (
  service: typeof OidcProviderService.Service,
  credentials: { readonly clientId: string; readonly clientSecret: string },
  refreshToken: string,
  scope?: string,
) =>
  Effect.result(
    service.token({
      grantType: "refresh_token",
      refreshToken,
      ...credentials,
      ...(scope !== undefined && { scope }),
    }),
  );

/** Whether each token still works: a refresh token refreshes, an access token reads userinfo. */
const stillValid = (
  service: typeof OidcProviderService.Service,
  credentials: { readonly clientId: string; readonly clientSecret: string },
  tokens: { readonly accessToken: string; readonly refreshToken?: string },
) =>
  Effect.all(
    [
      Effect.map(service.userinfo(tokens.accessToken).pipe(Effect.result), Result.isSuccess),
      Effect.map(refresh(service, credentials, tokens.refreshToken ?? ""), Result.isSuccess),
    ],
    { concurrency: 1 },
  );

// -----------------------------------------------------------------------------
// Token state: rotation records, families, user standing, client lifecycle
// -----------------------------------------------------------------------------

describe("OidcProviderService token state", () => {
  const config = {
    issuer: ISSUER,
    loginPage: "http://idp.test/login",
    consentPage: "http://idp.test/consent",
    // These cases are not about PKCE; its default is pinned on its own.
    requirePKCE: false,
  };

  const setup = (
    wrapTokenStore: (store: typeof OidcTokenStore.Service) => typeof OidcTokenStore.Service = (
      store,
    ) => store,
  ) => {
    const stores = makeOidcStores();
    const users = MutableHashMap.make(["u1", makeUser("u1")] as const);
    const layer = Layer.mergeAll(
      Layer.succeed(OidcClientStore)(stores.clientStore),
      Layer.succeed(OidcCodeStore)(stores.codeStore),
      Layer.succeed(OidcTokenStore)(wrapTokenStore(stores.tokenStore)),
      Layer.succeed(OidcConsentStore)(stores.consentStore),
      Layer.succeed(UserStore)({
        get: (id) => Effect.sync(() => MutableHashMap.get(users, id)),
      }),
      Layer.succeed(IdentifierStore)(memoryIdentifierStore()),
      JwtService.layer({ issuer: ISSUER }).pipe(
        Layer.provide(Layer.merge(Layer.succeed(JwtKeyStore)(stores.jwtKeyStore), testCryptoLayer)),
      ),
      testCryptoLayer,
    );
    // Each call is a fresh provider instance over the same stores, as after a
    // restart or on another instance.
    const provider = (options: Omit<typeof config, "requirePKCE"> = config) =>
      Effect.runSync(OidcProvider.make(options).pipe(Effect.provide(layer)));
    return { stores, users, provider };
  };

  it.each(["refresh", "access"] as const)(
    "revokes the whole family when the client revokes its %s token (RFC 7009)",
    async (kind) => {
      const { provider } = setup();
      const service = provider();
      const { credentials, tokens } = await Effect.runPromise(
        grant(service, "openid offline_access"),
      );
      assert(Result.isSuccess(tokens));
      const issued = tokens.success;
      const token = kind === "refresh" ? (issued.refreshToken ?? "") : issued.accessToken;

      await Effect.runPromise(service.revoke({ token, ...credentials }));
      expect(await Effect.runPromise(stillValid(service, credentials, issued))).toEqual([
        false,
        false,
      ]);
      // Revoking it again is still a success.
      await Effect.runPromise(service.revoke({ token, tokenTypeHint: kind, ...credentials }));
    },
  );

  it.effect(
    "answers a revocation of another client's or an unknown token as done, and revokes nothing",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const { provider } = setup();
        const service = provider();
        const owner = yield* grant(service, "openid offline_access");
        const other = yield* grant(service, "openid offline_access");
        assert(Result.isSuccess(owner.tokens));
        const issued = owner.tokens.success;

        yield* Effect.forEach(
          [issued.refreshToken ?? "", issued.accessToken, "not-a-token"],
          (token) => service.revoke({ token, ...other.credentials }),
          { concurrency: 1, discard: true },
        );
        expect(yield* stillValid(service, owner.credentials, issued)).toEqual([true, true]);
      }),
  );

  it.effect("refuses a revocation without valid client credentials, and keeps the token", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const { provider } = setup();
      const service = provider();
      const { credentials, tokens } = yield* grant(service, "openid offline_access");
      assert(Result.isSuccess(tokens));
      const issued = tokens.success;

      const refusals = yield* Effect.forEach(
        [
          { token: issued.accessToken },
          { token: issued.accessToken, clientId: "unknown-client", clientSecret: "x" },
          { token: issued.accessToken, clientId: credentials.clientId, clientSecret: "wrong" },
          { token: issued.accessToken, clientId: credentials.clientId },
        ],
        (request) => Effect.flip(service.revoke(request)),
        { concurrency: 1 },
      );
      expect(
        refusals.map((refusal) =>
          Predicate.isTagged(refusal, "OidcTokenError") ? refusal.error : refusal._tag,
        ),
      ).toEqual(Array.replicate("invalid_client", 4));
      expect(yield* stillValid(service, credentials, issued)).toEqual([true, true]);
    }),
  );

  it.effect(
    "detects a replayed refresh token on another instance and revokes the family's access tokens",
    () =>
      Effect.gen(function* () {
        const { provider } = setup();
        const first = provider();
        const { credentials, tokens } = yield* grant(first, "openid offline_access");
        assert(Result.isSuccess(tokens));
        const original = tokens.success;

        const rotated = yield* refresh(first, credentials, original.refreshToken ?? "");
        assert(Result.isSuccess(rotated));

        // A second instance knows nothing in memory of the rotation.
        const second = provider();
        const replay = yield* refresh(second, credentials, original.refreshToken ?? "");
        assert(Result.isFailure(replay));
        expect(replay.failure).toMatchObject({ error: "invalid_grant" });

        // The whole family is gone: the rotated refresh token and every access token.
        const afterReplay = yield* refresh(second, credentials, rotated.success.refreshToken ?? "");
        assert(Result.isFailure(afterReplay));
        const infos = yield* Effect.forEach(
          [original.accessToken, rotated.success.accessToken],
          (accessToken) => Effect.result(second.userinfo(accessToken)),
          { concurrency: 1 },
        );
        expect(infos.map(Result.isFailure)).toEqual([true, true]);
      }),
  );

  it.effect("revokes the family when two refreshes race with one token", () =>
    Effect.gen(function* () {
      // Once armed, a read that finds a refresh token waits until two have, so
      // both requests hold the record before either spends it, however the
      // scheduler orders them.
      let armed = false;
      let arrived = 0;
      const bothRead = Deferred.makeUnsafe<void>();
      const { provider } = setup((store) => ({
        ...store,
        get: (hash) =>
          Effect.tap(store.get(hash), (record) =>
            armed && Option.getOrUndefined(record)?.kind === "refresh"
              ? Effect.suspend(() => {
                  arrived += 1;
                  return arrived >= 2
                    ? Deferred.succeed(bothRead, undefined)
                    : Deferred.await(bothRead);
                })
              : Effect.void,
          ),
      }));
      const service = provider();
      const { credentials, tokens } = yield* grant(service, "openid offline_access");
      assert(Result.isSuccess(tokens));
      const original = tokens.success;

      armed = true;
      const raced = yield* Effect.all(
        [
          refresh(service, credentials, original.refreshToken ?? ""),
          refresh(service, credentials, original.refreshToken ?? ""),
        ],
        { concurrency: "unbounded" },
      );
      armed = false;

      // The loser is refused. The winner either finds the family revoked and is
      // refused too, or answered first; either way none of its tokens survive.
      const failures = raced.filter(Result.isFailure);
      expect(failures.length).toBeGreaterThanOrEqual(1);
      expect(failures.map((result) => result.failure)).toEqual(
        failures.map(() => expect.objectContaining({ error: "invalid_grant" })),
      );
      const issued = raced.filter(Result.isSuccess).map((result) => result.success);
      const refreshes = yield* Effect.forEach(
        issued,
        (winner) => refresh(service, credentials, winner.refreshToken ?? ""),
        {
          concurrency: 1,
        },
      );
      expect(refreshes.map(Result.isFailure)).toEqual(issued.map(() => true));
      const infos = yield* Effect.forEach(
        [original.accessToken, ...issued.map((winner) => winner.accessToken)],
        (accessToken) => Effect.result(service.userinfo(accessToken)),
        { concurrency: 1 },
      );
      expect(infos.map(Result.isFailure)).toEqual(infos.map(() => true));
    }),
  );

  // A refresh down-scoped to drop openid signs no id_token, and is refused all the same.
  it.each([
    { attributes: { banned: true }, scope: undefined },
    { attributes: { banned: true }, scope: "offline_access" },
    { attributes: { scimDeactivated: true }, scope: undefined },
    { attributes: { scimDeactivated: true }, scope: "offline_access" },
  ])(
    "refuses and revokes the tokens of a user with $attributes (refresh scope $scope)",
    async ({ attributes, scope }) => {
      const { provider, users, stores } = setup();
      const service = provider();
      const { credentials, tokens } = await Effect.runPromise(
        grant(service, "openid offline_access"),
      );
      assert(Result.isSuccess(tokens));

      MutableHashMap.set(users, "u1", { ...makeUser("u1"), attributes });
      const info = await Effect.runPromise(
        Effect.result(service.userinfo(tokens.success.accessToken)),
      );
      expectFailTagResult(info, "OidcProviderError");
      const refreshed = await Effect.runPromise(
        refresh(service, credentials, tokens.success.refreshToken ?? "", scope),
      );
      assert(Result.isFailure(refreshed));
      expect(refreshed.failure).toMatchObject({ error: "invalid_grant" });
      // Lifting the ban restores nothing: the tokens were deleted.
      expect(MutableHashMap.size(stores.tokens)).toBe(0);
    },
  );

  it.effect(
    "issues nothing for a user deleted after the code or refresh token was issued, with or without openid",
    () =>
      Effect.gen(function* () {
        // The code grant: the user is gone by the time the code is redeemed.
        {
          const { provider, users } = setup();
          const service = provider();
          const result = yield* Effect.gen(function* () {
            const { client, clientSecret } = yield* service.registerClient({
              name: "RP",
              redirectUris: ["https://rp.test/cb"],
              skipConsent: true,
            });
            const authorized = yield* service.authorize(makeUser("u1"), {
              responseType: "code",
              clientId: client.clientId,
              redirectUri: "https://rp.test/cb",
              scope: "openid",
            });
            const code = new URL(authorized.redirectTo).searchParams.get("code");
            assert(code !== null);
            MutableHashMap.remove(users, "u1");
            return yield* Effect.result(
              service.token({
                grantType: "authorization_code",
                code,
                redirectUri: "https://rp.test/cb",
                clientId: client.clientId,
                clientSecret: clientSecret ?? "",
              }),
            );
          });
          assert(Result.isFailure(result));
          expect(result.failure).toMatchObject({
            error: "invalid_grant",
            description: "Unknown user",
          });
        }
        // The refresh grant, down-scoped to drop openid, so no id_token is signed.
        {
          const { provider, users } = setup();
          const service = provider();
          const { credentials, tokens } = yield* grant(service, "openid offline_access");
          assert(Result.isSuccess(tokens));
          MutableHashMap.remove(users, "u1");
          const refreshed = yield* refresh(
            service,
            credentials,
            tokens.success.refreshToken ?? "",
            "offline_access",
          );
          assert(Result.isFailure(refreshed));
          expect(refreshed.failure).toMatchObject({ error: "invalid_grant" });
        }
      }),
  );

  it.effect("refuses a disabled client's access tokens and deletes a deleted client's", () =>
    Effect.gen(function* () {
      const { provider, stores } = setup();
      const service = provider();
      const { credentials, tokens } = yield* grant(service, "openid offline_access");
      assert(Result.isSuccess(tokens));

      yield* service.updateClient(credentials.clientId, { disabled: true });
      const disabled = yield* Effect.result(service.userinfo(tokens.success.accessToken));
      expectFailTagResult(disabled, "OidcProviderError");

      yield* service.updateClient(credentials.clientId, { disabled: false });
      yield* service.userinfo(tokens.success.accessToken);

      yield* service.deleteClient(credentials.clientId);
      expect(MutableHashMap.size(stores.tokens)).toBe(0);
    }),
  );

  it.effect("puts the family id on access tokens and advertises no logout endpoint", () =>
    Effect.gen(function* () {
      const { provider, stores } = setup();
      const service = provider();
      const { tokens } = yield* grant(service, "openid offline_access");
      assert(Result.isSuccess(tokens));
      const records = Array.fromIterable(MutableHashMap.values(stores.tokens));
      const access = records.find((record) => record.kind === "access");
      const refreshRecord = records.find((record) => record.kind === "refresh");
      expect(access?.familyId).toBeDefined();
      expect(access?.familyId).toBe(refreshRecord?.familyId);
      expect(service.getMetadata()["end_session_endpoint"]).toBeUndefined();
    }),
  );

  it.effect("requires PKCE from every client by default", () =>
    Effect.gen(function* () {
      const { provider } = setup();
      const { requirePKCE: _, ...defaults } = config;
      const service = provider(defaults);
      const result = yield* Effect.gen(function* () {
        const { client } = yield* service.registerClient({
          name: "RP",
          redirectUris: ["https://rp.test/cb"],
          skipConsent: true,
        });
        return yield* service.authorize(makeUser("u1"), {
          responseType: "code",
          clientId: client.clientId,
          redirectUri: "https://rp.test/cb",
          scope: "openid",
        });
      });
      expect(result.type).toBe("error");
      expect(new URL(result.redirectTo).searchParams.get("error")).toBe("invalid_request");
    }),
  );

  it.effect("refuses a code_verifier for a code issued without a challenge", () =>
    Effect.gen(function* () {
      const { provider } = setup();
      const service = provider();
      const refused = yield* Effect.gen(function* () {
        const { client, clientSecret } = yield* service.registerClient({
          name: "RP",
          redirectUris: ["https://rp.test/cb"],
          skipConsent: true,
        });
        const authorized = yield* service.authorize(makeUser("u1"), {
          responseType: "code",
          clientId: client.clientId,
          redirectUri: "https://rp.test/cb",
          scope: "openid",
        });
        return yield* Effect.flip(
          service.token({
            grantType: "authorization_code",
            code: new URL(authorized.redirectTo).searchParams.get("code") ?? "",
            redirectUri: "https://rp.test/cb",
            codeVerifier: "a".repeat(43),
            clientId: client.clientId,
            clientSecret: clientSecret ?? "",
          }),
        );
      });
      expect(refused).toMatchObject({ error: "invalid_grant" });
    }),
  );

  it.effect("revokes the tokens a code issued when the code is replayed", () =>
    Effect.gen(function* () {
      const { provider } = setup();
      const service = provider();
      const outcome = yield* Effect.gen(function* () {
        const { client, clientSecret } = yield* service.registerClient({
          name: "RP",
          redirectUris: ["https://rp.test/cb"],
          skipConsent: true,
        });
        const authorized = yield* service.authorize(makeUser("u1"), {
          responseType: "code",
          clientId: client.clientId,
          redirectUri: "https://rp.test/cb",
          scope: "openid offline_access",
        });
        const exchange = service.token({
          grantType: "authorization_code",
          code: new URL(authorized.redirectTo).searchParams.get("code") ?? "",
          redirectUri: "https://rp.test/cb",
          clientId: client.clientId,
          clientSecret: clientSecret ?? "",
        });
        const issued = yield* exchange;
        const replay = yield* Effect.flip(exchange);
        const info = yield* Effect.result(service.userinfo(issued.accessToken));
        const refreshed = yield* refresh(
          service,
          { clientId: client.clientId, clientSecret: clientSecret ?? "" },
          issued.refreshToken ?? "",
        );

        return { replay, info, refreshed };
      });
      expect(outcome.replay).toMatchObject({ error: "invalid_grant" });
      expectFailTagResult(outcome.info, "OidcProviderError");
      expectFailTagResult(outcome.refreshed, "OidcTokenError");
    }),
  );

  it.effect("refuses redirect URIs with a fragment, and an empty list on update", () =>
    Effect.gen(function* () {
      const { provider } = setup();
      const service = provider();
      const errors = yield* Effect.gen(function* () {
        const registered = yield* Effect.flip(
          service.registerClient({ name: "RP", redirectUris: ["https://rp.test/cb#x"] }),
        );
        const { client } = yield* service.registerClient({
          name: "RP",
          redirectUris: ["https://rp.test/cb"],
        });
        const updates = yield* Effect.forEach(
          [[], ["https://rp.test/cb#x"], ["http://evil.example.com/cb"], ["javascript:alert(1)"]],
          (redirectUris) => Effect.flip(service.updateClient(client.clientId, { redirectUris })),
          { concurrency: 1 },
        );

        return [registered, ...updates];
      });
      expect(errors.map((error) => error instanceof OidcProviderError)).toEqual(
        Array.replicate(true, 5),
      );
    }),
  );
});

// Caller overrides win, and merge into (rather than replace) the defaults.
const policy = () => Effect.succeed(true);

// -----------------------------------------------------------------------------
// RFC 7591 dynamic client registration / RFC 7592 management (service level)
// -----------------------------------------------------------------------------

describe("OidcProviderService dynamic client registration", () => {
  const baseConfig = {
    issuer: ISSUER,
    loginPage: "http://idp.test/login",
    consentPage: "http://idp.test/consent",
    // These cases are not about PKCE; its default is pinned on its own.
    requirePKCE: false,
  };

  const setup = (dynamicRegistration?: OidcDynamicRegistrationConfig) => {
    const stores = makeOidcStores();
    const userStore: typeof UserStore.Service = {
      get: () => Effect.succeedNone,
    };
    const jwtServiceLayer = JwtService.layer({ issuer: ISSUER }).pipe(
      Layer.provide(Layer.merge(Layer.succeed(JwtKeyStore)(stores.jwtKeyStore), testCryptoLayer)),
    );
    const layer = Layer.mergeAll(
      Layer.succeed(OidcClientStore)(stores.clientStore),
      Layer.succeed(OidcCodeStore)(stores.codeStore),
      Layer.succeed(OidcTokenStore)(stores.tokenStore),
      Layer.succeed(OidcConsentStore)(stores.consentStore),
      Layer.succeed(UserStore)(userStore),
      Layer.succeed(IdentifierStore)(memoryIdentifierStore()),
      jwtServiceLayer,
      testCryptoLayer,
    );
    const config = {
      ...baseConfig,
      ...(dynamicRegistration !== undefined && { dynamicRegistration }),
    };
    const service = Effect.runSync(OidcProvider.make(config).pipe(Effect.provide(layer)));
    return { stores, layer, service };
  };

  const publicMetadata = {
    redirectUris: ["http://127.0.0.1:9876/callback"],
    tokenEndpointAuthMethod: "none",
    clientName: "MCP Client",
    scope: "openid profile email",
  };

  it.effect(
    "sends the consent page the redirect URI, and flags a dynamically registered client",
    () =>
      Effect.gen(function* () {
        const { service } = setup({});
        const consentParams = (clientId: string, redirectUri: string) =>
          Effect.map(
            service.authorize(makeUser("u1"), {
              responseType: "code",
              clientId,
              redirectUri,
              scope: "openid",
            }),
            (result) => {
              expect(result.type).toBe("consent");
              return new URL(result.redirectTo).searchParams;
            },
          );
        const { dynamic, registered } = yield* Effect.gen(function* () {
          const dynamicClient = yield* service.registerDynamicClient({
            redirectUris: ["https://rp.test/cb"],
          });
          const { client } = yield* service.registerClient({
            name: "RP",
            redirectUris: ["https://rp.test/other"],
          });

          return {
            dynamic: yield* consentParams(dynamicClient.client.clientId, "https://rp.test/cb"),
            registered: yield* consentParams(client.clientId, "https://rp.test/other"),
          };
        });
        expect(dynamic.get("redirect_uri")).toBe("https://rp.test/cb");
        expect(dynamic.get("dynamic_client")).toBe("true");
        expect(registered.get("redirect_uri")).toBe("https://rp.test/other");
        expect(registered.get("dynamic_client")).toBeNull();
      }),
  );

  it.effect("issues a public client without a secret and a confidential one with a secret", () =>
    Effect.gen(function* () {
      const { service } = setup({});

      const publicClient = yield* service.registerDynamicClient(publicMetadata);
      expect(publicClient.clientSecret).toBeUndefined();
      expect(publicClient.client.type).toBe("native");
      expect(publicClient.client.tokenEndpointAuthMethod).toBe("none");
      expect(publicClient.client.dynamicallyRegistered).toBe(true);
      expect(publicClient.client.grantTypes).toEqual(["authorization_code"]);
      expect(publicClient.client.responseTypes).toEqual(["code"]);
      expect(publicClient.registrationAccessToken).toBeTruthy();
      // Both one-time secrets are stored only as digests.
      expect(publicClient.client.registrationAccessTokenHash).toBe(
        sha256Hex(publicClient.registrationAccessToken),
      );

      // RFC 7591 §2: an omitted token_endpoint_auth_method means client_secret_basic.
      const confidential = yield* service.registerDynamicClient({
        redirectUris: ["https://rp.test/cb"],
      });
      expect(confidential.clientSecret).toBeTruthy();
      assert(confidential.clientSecret !== undefined);
      expect(confidential.client.type).toBe("web");
      expect(confidential.client.tokenEndpointAuthMethod).toBe("client_secret_basic");
      expect(confidential.client.clientSecretHash).toBe(sha256Hex(confidential.clientSecret));
      // The default scope is the provider's full allowed set.
      expect(confidential.client.scope).toBe("openid profile email offline_access");
    }),
  );

  // The OIDC layer built over the same stores, as an app builds it.
  const buildProvider = (dynamicRegistration?: OidcDynamicRegistrationConfig) => {
    const { layer } = setup();
    const config = {
      ...baseConfig,
      ...(dynamicRegistration !== undefined && { dynamicRegistration }),
    };
    return Effect.scoped(Layer.build(OidcProviderService.layer(config).pipe(Layer.provide(layer))));
  };

  it("builds with dynamic registration and no address source of its own", async () => {
    // The registration limit reads the address from the ClientIP that Http.make
    // provides, which checks the address source itself.
    await expect(Effect.runPromise(buildProvider({}))).resolves.toBeDefined();
  });

  it("builds without dynamic registration, which needs no address source", async () => {
    await expect(Effect.runPromise(buildProvider())).resolves.toBeDefined();
  });

  it.effect("fails with access_denied when dynamic registration is not configured", () =>
    Effect.gen(function* () {
      const { service } = setup();
      expect(service.dynamicRegistration.enabled).toBe(false);
      const err = yield* Effect.flip(service.registerDynamicClient(publicMetadata));
      assert.instanceOf(err, OidcRegistrationError);
      expect(err.error).toBe("access_denied");
    }),
  );

  it("rejects redirect URIs that are not https, loopback, or a registered scheme", async () => {
    const { service } = setup({});
    const cases = [
      [],
      ["http://evil.test/cb"],
      ["javascript:alert(1)"],
      ["myapp://callback"],
      ["https://rp.test/cb#fragment"],
      ["not a url"],
    ];
    await Array.reduce(cases, Promise.resolve(), async (previous, redirectUris) => {
      await previous;
      const err = await Effect.runPromise(
        Effect.flip(service.registerDynamicClient({ ...publicMetadata, redirectUris })),
      );
      assert.instanceOf(err, OidcRegistrationError);
      expect(err.error).toBe("invalid_redirect_uri");
    });

    // Private-use URI schemes (RFC 8252 §7.1) are opt-in per deployment.
    const withScheme = setup({ allowedRedirectUriSchemes: ["myapp"] });
    const ok = await Effect.runPromise(
      withScheme.service.registerDynamicClient({
        ...publicMetadata,
        redirectUris: ["myapp://callback"],
      }),
    );
    expect(ok.client.redirectUris).toEqual(["myapp://callback"]);
  });

  it.effect("applies the web or native redirect rules a client declares", () =>
    Effect.gen(function* () {
      const { service } = setup({ allowedRedirectUriSchemes: ["myapp"] });
      const register = (applicationType: string, redirectUris: readonly string[]) =>
        service.registerDynamicClient({ ...publicMetadata, applicationType, redirectUris });
      const refusal = (applicationType: string, redirectUri: string) =>
        Effect.map(Effect.flip(register(applicationType, [redirectUri])), (err) => {
          assert.instanceOf(err, OidcRegistrationError);
          return err.error;
        });

      // Web: https on a host that is not this device.
      const web = yield* register("web", ["https://rp.test/cb"]);
      expect(web.client.applicationType).toBe("web");
      const webRefused = yield* Effect.forEach(
        [
          "http://127.0.0.1:8080/cb",
          "https://localhost/cb",
          "https://127.0.0.1/cb",
          "com.example.app:/cb",
          "myapp://cb",
        ],
        (uri) => refusal("web", uri),
        { concurrency: 1 },
      );
      expect(webRefused).toEqual(webRefused.map(() => "invalid_redirect_uri"));

      // Native: loopback http on any port, claimed https, a reverse-domain scheme.
      const native = yield* register("native", [
        "http://127.0.0.1:51004/callback",
        "http://[::1]/callback",
        "https://app.example.com/callback",
        "com.example.app:/oauth2redirect",
        "com.1example.app:/oauth2redirect",
        "myapp://callback",
      ]);
      expect(native.client.applicationType).toBe("native");
      const nativeRefused = yield* Effect.forEach(
        [
          "http://rp.test/cb",
          "javascript:alert(1)",
          "data:text/html,x",
          "file:///etc/passwd",
          "otherapp://callback",
          "com.example.app:/cb#fragment",
        ],
        (uri) => refusal("native", uri),
        { concurrency: 1 },
      );
      expect(nativeRefused).toEqual(nativeRefused.map(() => "invalid_redirect_uri"));

      expect(yield* refusal("desktop", "https://rp.test/cb")).toBe("invalid_client_metadata");
      // Without a declared type, the provider's default rule stands.
      const untyped = yield* service.registerDynamicClient({
        ...publicMetadata,
        redirectUris: ["http://localhost:3000/cb"],
      });
      expect(untyped.client.applicationType).toBeUndefined();
    }),
  );

  it("rejects metadata the provider cannot honour with invalid_client_metadata", async () => {
    const { service } = setup({});
    const cases: ReadonlyArray<Partial<OidcProvider.OidcClientMetadata>> = [
      { tokenEndpointAuthMethod: "private_key_jwt" },
      { grantTypes: ["client_credentials"] },
      { grantTypes: ["refresh_token"] },
      { responseTypes: ["token"] },
      { scope: "openid admin:everything" },
      { scope: " " },
      // refresh_token without offline_access can never mint a refresh token.
      { grantTypes: ["authorization_code", "refresh_token"], scope: "openid" },
    ];
    await Array.reduce(cases, Promise.resolve(), async (previous, overrides) => {
      await previous;
      const err = await Effect.runPromise(
        Effect.flip(service.registerDynamicClient({ ...publicMetadata, ...overrides })),
      );
      assert.instanceOf(err, OidcRegistrationError);
      expect(err.error).toBe("invalid_client_metadata");
    });
  });

  it.effect("honours the registration policy for denial, error code, and consent", () =>
    Effect.gen(function* () {
      const denyAll = setup({ policy: () => Effect.succeed(false) });
      const denied = yield* Effect.flip(denyAll.service.registerDynamicClient(publicMetadata));
      assert.instanceOf(denied, OidcRegistrationError);
      expect(denied.error).toBe("invalid_client_metadata");

      const forbid = setup({
        policy: () =>
          Effect.succeed({ allow: false, error: "access_denied", errorDescription: "Closed" }),
      });
      const forbidden = yield* Effect.flip(forbid.service.registerDynamicClient(publicMetadata));
      assert.instanceOf(forbidden, OidcRegistrationError);
      expect(forbidden.error).toBe("access_denied");
      expect(forbidden.description).toBe("Closed");

      // The policy sees the NORMALIZED metadata and may opt the client into
      // skipping the consent screen.
      let seen = Option.none<string>();
      const allow = setup({
        policy: (metadata) => {
          seen = Option.fromUndefinedOr(metadata.tokenEndpointAuthMethod);
          return Effect.succeed({ allow: true, skipConsent: true });
        },
      });
      const registered = yield* allow.service.registerDynamicClient(publicMetadata);
      expect(seen).toEqual(Option.some("none"));
      expect(registered.client.skipConsent).toBe(true);
    }),
  );

  it.effect("requires the initial access token when one is configured", () =>
    Effect.gen(function* () {
      const secret = setup({ initialAccessToken: Redacted.make("s3cret-iat") });

      const missing = yield* Effect.flip(secret.service.registerDynamicClient(publicMetadata));
      assert.instanceOf(missing, OidcRegistrationError);
      expect(missing.error).toBe("invalid_token");

      const wrong = yield* Effect.flip(
        secret.service.registerDynamicClient(publicMetadata, { initialAccessToken: "nope" }),
      );
      assert.instanceOf(wrong, OidcRegistrationError);
      expect(wrong.error).toBe("invalid_token");

      const ok = yield* secret.service.registerDynamicClient(publicMetadata, {
        initialAccessToken: "s3cret-iat",
      });
      expect(ok.client.clientId).toBeTruthy();

      // The verifier-hook form receives the presented token.
      const seen: string[] = [];
      const hook = setup({
        initialAccessToken: (token) => {
          seen.push(token);
          return Effect.succeed(token.startsWith("tenant-"));
        },
      });
      const viaHook = yield* hook.service.registerDynamicClient(publicMetadata, {
        initialAccessToken: "tenant-42",
      });
      expect(viaHook.client.clientId).toBeTruthy();
      expect(seen).toEqual(["tenant-42"]);
      const rejected = yield* Effect.flip(
        hook.service.registerDynamicClient(publicMetadata, { initialAccessToken: "other" }),
      );
      assert.instanceOf(rejected, OidcRegistrationError);
      expect(rejected.error).toBe("invalid_token");
    }),
  );

  it("gates RFC 7592 management on the registration access token", async () => {
    const { service, stores } = setup({});
    const registered = await Effect.runPromise(service.registerDynamicClient(publicMetadata));
    const { clientId } = registered.client;
    const rat = registered.registrationAccessToken;

    const read = await Effect.runPromise(service.readDynamicClient(clientId, rat));
    expect(read.name).toBe("MCP Client");

    await Array.reduce(
      [
        [clientId, "wrong-token"],
        ["unknown-client", rat],
      ] as const,
      Promise.resolve(),
      async (previous, [id, token]) => {
        await previous;
        const err = await Effect.runPromise(Effect.flip(service.readDynamicClient(id, token)));
        assert.instanceOf(err, OidcRegistrationError);
        expect(err.error).toBe("invalid_token");
      },
    );

    const updated = await Effect.runPromise(
      service.updateDynamicClient(clientId, rat, {
        ...publicMetadata,
        clientName: "Renamed",
        redirectUris: ["http://127.0.0.1:9876/callback", "https://rp.test/cb"],
      }),
    );
    expect(updated.name).toBe("Renamed");
    expect(updated.redirectUris).toEqual(["http://127.0.0.1:9876/callback", "https://rp.test/cb"]);
    // The secret and registration access token survive an update untouched.
    expect(updated.registrationAccessTokenHash).toBe(sha256Hex(rat));

    // A client cannot promote itself from public to confidential.
    const promote = await Effect.runPromise(
      Effect.flip(
        service.updateDynamicClient(clientId, rat, {
          ...publicMetadata,
          tokenEndpointAuthMethod: "client_secret_basic",
        }),
      ),
    );
    assert.instanceOf(promote, OidcRegistrationError);
    expect(promote.error).toBe("invalid_client_metadata");

    await Effect.runPromise(service.deleteDynamicClient(clientId, rat));
    expect(MutableHashMap.has(stores.clients, clientId)).toBe(false);
  });

  it.effect(
    "keeps an operator's disable, or delete, that lands while a client updates itself",
    () =>
      Effect.gen(function* () {
        let during: Effect.Effect<unknown> = Effect.void;
        const { service, stores } = setup({
          policy: () =>
            Effect.as(
              Effect.suspend(() => during),
              true,
            ),
        });
        const registered = yield* service.registerDynamicClient(publicMetadata);
        const { clientId } = registered.client;
        const rename = service.updateDynamicClient(clientId, registered.registrationAccessToken, {
          ...publicMetadata,
          clientName: "Renamed",
        });

        during = Effect.orDie(service.updateClient(clientId, { disabled: true }));
        expect(yield* rename).toMatchObject({ name: "Renamed", disabled: true });

        during = Effect.sync(() => MutableHashMap.remove(stores.clients, clientId));
        const refused = yield* Effect.flip(rename);
        assert.instanceOf(refused, OidcRegistrationError);
        expect(refused.error).toBe("invalid_token");
        expect(MutableHashMap.has(stores.clients, clientId)).toBe(false);
      }),
  );

  it.effect("holds a dynamic client to the scopes and grants it registered for", () =>
    Effect.gen(function* () {
      const { service } = setup({ skipConsent: true });
      const registered = yield* service.registerDynamicClient({
        redirectUris: ["https://rp.test/cb"],
        tokenEndpointAuthMethod: "none",
        scope: "openid profile",
      });
      const user = makeUser("u1");

      const tooWide = yield* service.authorize(user, {
        responseType: "code",
        clientId: registered.client.clientId,
        redirectUri: "https://rp.test/cb",
        scope: "openid profile email",
        codeChallenge: "challenge",
      });
      expect(tooWide.type).toBe("error");
      expect(new URL(tooWide.redirectTo).searchParams.get("error")).toBe("invalid_scope");

      // The refresh_token grant was never registered for.
      const err = yield* Effect.flip(
        service.token({
          grantType: "refresh_token",
          clientId: registered.client.clientId,
          refreshToken: "whatever",
        }),
      );
      expect(err).toMatchObject({ error: "unauthorized_client" });
    }),
  );

  it("mcpProviderPreset turns on PKCE and dynamic registration", () => {
    const { requirePKCE: _, ...withoutPkce } = baseConfig;
    const preset = mcpProviderPreset(withoutPkce);
    expect(preset.requirePKCE).toBe(true);
    expect(preset.dynamicRegistration?.management).toBe(true);
    expect(preset.dynamicRegistration?.skipConsent).toBe(false);
    const custom = mcpProviderPreset({
      ...baseConfig,
      requirePKCE: false,
      dynamicRegistration: { policy, skipConsent: true },
    });
    expect(custom.requirePKCE).toBe(false);
    expect(custom.dynamicRegistration?.policy).toBe(policy);
    expect(custom.dynamicRegistration?.skipConsent).toBe(true);
    expect(custom.dynamicRegistration?.management).toBe(true);
  });

  it("mcpProviderPreset builds with no address source of its own", async () => {
    const { layer } = setup();
    const build = (config: OidcProviderConfig) =>
      Effect.scoped(Layer.build(OidcProviderService.layer(config).pipe(Layer.provide(layer))));

    await expect(Effect.runPromise(build(mcpProviderPreset(baseConfig)))).resolves.toBeDefined();
  });
});

// -----------------------------------------------------------------------------
// HTTP layer: full end-to-end flow
// -----------------------------------------------------------------------------

/** `Http.make`'s startup error for registration with no address source. */
const REGISTRATION_ADDRESS_ERROR =
  /Dynamic client registration \(POST \/register\) is rate limited per client address/;

/**
 * The handler options of {@link makeHttpFixture}: the registration limit is the
 * one under test, and `Http.make`'s per-endpoint IP limit (on by default)
 * is not.
 */
const WITHOUT_IP_LIMIT = { cookie: { secure: false }, ipRateLimit: false } as const;

/**
 * A web handler wired with the OIDC provider endpoints over in-memory stores.
 * Pass `dynamicRegistration` to mount the RFC 7591/7592 endpoints.
 */
const makeHttpFixture = (
  options: {
    readonly dynamicRegistration?: OidcDynamicRegistrationConfig;
    /** Provide `RateLimiter`, so the per-IP registration limit runs. */
    readonly rateLimit?: boolean;
    readonly trustedProxy?: TrustedProxyConfig;
    /**
     * `false` passes `Http.make` no `trustedProxy`, so a registration-enabled
     * handler fails its startup check.
     */
    readonly declareRegistrationAddress?: boolean;
    /**
     * Add a build step that waits on a promise, as a database connection does,
     * so the services finish building only after `Http.make` returns.
     */
    readonly connectAsynchronously?: boolean;
    /** Provide an `OidcJwtReplayStore`, turning `private_key_jwt` on. */
    readonly clientAssertions?: boolean;
    /** `OidcProviderConfig.resources`: the RFC 8707 resources tokens may be for. */
    readonly resources?: readonly string[];
    readonly trustedClients?: readonly TrustedOidcClient[];
    readonly introspection?: OidcIntrospectionConfig;
  } = {},
) => {
  const usersById = MutableHashMap.empty<string, Types.User>();
  const identifiers = MutableHashMap.empty<string, Identifier>();
  const identifierStore = memoryIdentifierStore(identifiers);
  const sessions = MutableHashMap.empty<string, Types.Session>();
  const oidc = makeOidcStores();
  let userSeq = 0;

  const seedUser = (email: string, attributes: Types.User["attributes"] = {}): string => {
    const id = `u${++userSeq}`;
    const now = DateTime.nowUnsafe();
    MutableHashMap.set(usersById, id, {
      id,
      name: `User ${id}`,
      createdAt: now,
      updatedAt: now,
      attributes,
    });
    const identifier = makeIdentifier({
      userId: id,
      type: "email",
      value: email,
      verified: true,
      verifiedAt: now,
      now,
    });
    MutableHashMap.set(identifiers, identifier.id, identifier);
    return id;
  };
  const makeSession = (userId: string, attributes: Types.Attributes = {}): string => {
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
      attributes,
    });
    return rawToken;
  };

  const userStore: typeof UserStore.Service = {
    get: (userId) => Effect.sync(() => MutableHashMap.get(usersById, userId)),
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

  const coreStoreLayer = Layer.mergeAll(
    Layer.succeed(SessionStore)(sessionStore),
    Layer.succeed(UserStore)(userStore),
  );

  const sessionServiceLayer = SessionService.layer({
    sessionExpiresIn: { activePeriod: 3600_000, idlePeriod: 3600_000 },
  }).pipe(Layer.provide(Layer.mergeAll(coreStoreLayer, Hooks.Default)));

  // SAFETY: the `undefined` services below complete `AuthServices` for
  // `HttpServer.make`; no OIDC route or flow these tests drive calls them.
  const base = Layer.mergeAll(
    sessionServiceLayer,
    UserService.layer().pipe(Layer.provide(Layer.succeed(UserServiceStore)(userServiceStore))),
    Layer.succeed(UserServiceStore)(userServiceStore),
    Hooks.Default,
    Layer.mock(AuthLifecycleService, {}),
    Layer.succeed(IdentifierStore)(identifierStore),
    Layer.mock(PasswordHasher, { algorithm: "unused" }),
    Layer.mock(EmailPasswordService, {}),
    Layer.mock(EmailVerificationService, {}),
    Layer.mock(EmailVerificationStore, {}),
    Layer.mock(PasswordResetService, {}),
    Layer.mock(PasswordResetStore, {}),
    Layer.mock(PasswordResetUserStore, {}),
  );

  const jwtKeyStoreLayer = Layer.succeed(JwtKeyStore)(oidc.jwtKeyStore);
  const jwtServiceLayer = JwtService.layer({ issuer: ISSUER }).pipe(
    Layer.provide(Layer.merge(jwtKeyStoreLayer, testCryptoLayer)),
  );

  // `OidcProviderService` resolves the OIDC stores, the core `UserStore`, and
  // `JwtService` at construction time, so all of them must already be built.
  const oidcDeps = Layer.mergeAll(
    Layer.succeed(OidcClientStore)(oidc.clientStore),
    Layer.succeed(OidcCodeStore)(oidc.codeStore),
    Layer.succeed(OidcTokenStore)(oidc.tokenStore),
    Layer.succeed(OidcConsentStore)(oidc.consentStore),
    jwtKeyStoreLayer,
    jwtServiceLayer,
    // resolveOidcProvider needs the core user store in the ambient context.
    Layer.succeed(UserStore)(userStore),
    Layer.succeed(IdentifierStore)(identifierStore),
    options.clientAssertions === true
      ? Layer.succeed(OidcJwtReplayStore)(memoryOidcJwtReplayStore())
      : Layer.empty,
  );

  // Registration is rate limited per client address and needs a RateLimiter,
  // so a registration-enabled fixture gets Cloudflare's address source and a limiter
  // unless it says otherwise. The source is Http.make's own.
  const registrationEnabled = options.dynamicRegistration !== undefined;
  const addressSource: Option.Option<TrustedProxyConfig> =
    options.declareRegistrationAddress === false
      ? Option.none()
      : Option.orElse(Option.fromUndefinedOr(options.trustedProxy), () =>
          registrationEnabled ? Option.some(ClientIP.cloudflare) : Option.none(),
        );
  const oidcServiceLayer = OidcProviderService.layer({
    issuer: ISSUER,
    loginPage: "http://idp.test/login",
    consentPage: "http://idp.test/consent",
    // These cases are not about PKCE; its default is pinned on its own.
    requirePKCE: false,
    ...(options.dynamicRegistration !== undefined && {
      dynamicRegistration: options.dynamicRegistration,
    }),
    ...(options.resources !== undefined && { resources: options.resources }),
    ...(options.trustedClients !== undefined && { trustedClients: options.trustedClients }),
    ...(options.introspection !== undefined && { introspection: options.introspection }),
  }).pipe(Layer.provide(oidcDeps));

  const oidcLayer = Layer.mergeAll(oidcDeps, oidcServiceLayer);

  // Every key the per-IP limiter touches, so a test can see its bucket (if any).
  const rateLimitKeys = MutableHashSet.empty<string>();
  const rateLimitEntries = MutableHashMap.empty<string, RateLimitEntry>();
  const rateLimitStore = {
    get: (key: string) =>
      Effect.sync(() => {
        MutableHashSet.add(rateLimitKeys, key);
        return MutableHashMap.get(rateLimitEntries, key);
      }),
    set: (key: string, entry: RateLimitEntry, _ttl: number) =>
      Effect.sync(() => {
        MutableHashSet.add(rateLimitKeys, key);
        MutableHashMap.set(rateLimitEntries, key, entry);
      }),
    takeToken: memoryRateLimitStore().takeToken,
    increment: (key: string, ttl: number) =>
      // Starts a new window when there is none or it has expired, as the
      // RateLimitStore contract requires.
      Effect.flatMap(Clock.currentTimeMillis, (now) =>
        Effect.sync(() => {
          MutableHashSet.add(rateLimitKeys, key);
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
  const limiterLayer = RateLimiter.layer().pipe(
    Layer.provide(Layer.succeed(RateLimitStore, rateLimitStore)),
  );

  const connection =
    options.connectAsynchronously === true
      ? Layer.effectDiscard(
          Effect.tryPromise({ try: () => Promise.resolve(), catch: () => "unreachable" }).pipe(
            Effect.orDie,
          ),
        )
      : Layer.empty;
  // The connection is built first, so the OIDC layer builds after it returns.
  const withOidc: Layer.Layer<AuthServices> = Layer.mergeAll(base, oidcLayer).pipe(
    Layer.provide(connection),
  );
  const withOidcLimiter: Layer.Layer<AuthServices> = Layer.merge(withOidc, limiterLayer);
  const limited =
    options.rateLimit === true || (registrationEnabled && options.rateLimit !== false);
  const withoutOidc: Layer.Layer<AuthServices> = base;

  return {
    seedUser,
    makeSession,
    oidcTokenStore: oidc.tokens,
    rateLimitKeys,
    /** The fixture's services with OIDC and no `RateLimiter`. */
    servicesWithoutRateLimiter: withOidc,
    /** The fixture's services with OIDC and its `RateLimiter`. */
    servicesWithRateLimiter: withOidcLimiter,
    handler: asSameOriginBrowser(
      HttpServer.make({
        services: limited ? withOidcLimiter : withOidc,
        ...WITHOUT_IP_LIMIT,
        ...(Option.isSome(addressSource) && { trustedProxy: addressSource.value }),
      }).handler,
    ),
    handlerWithoutOidc: HttpServer.make({ services: withoutOidc, ...WITHOUT_IP_LIMIT }).handler,
  };
};

/**
 * The auth API composed by hand from the exported group layers, outside
 * `Http.make`: no startup check and no `ClientIP` middleware.
 */
const handBuiltHandler = (services: Layer.Layer<AuthServices>) => {
  const platform = Layer.mergeAll(Etag.layer, Path.layer, HttpPlatform.layer).pipe(
    Layer.provideMerge(FileSystem.layerNoop({})),
  );
  const api = HttpApiBuilder.layer(AuthApi).pipe(
    Layer.provide(HttpServer.groupLayers({ cookie: { secure: false } })),
    Layer.provide(platform),
  );
  return HttpRouter.toWebHandler(api.pipe(Layer.provideMerge(services)), {
    disableLogger: true,
  }).handler;
};

/**
 * The address the fixture's Cloudflare source resolves, sent on every POST so the
 * registration limit has a key. Ignored where no source is declared.
 */
const FIXTURE_CLIENT_HEADERS = { "cf-connecting-ip": "203.0.113.10" };

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** A JSON response body, decoded against the shape the test reads from it. */
const jsonBody = async <S extends Schema.ConstraintDecoder<unknown>>(
  response: Response,
  schema: S,
): Promise<S["Type"]> => Schema.decodeUnknownSync(schema)(await response.json());

// The response bodies several tests read.
/** A JSON object's own fields, read one by one. */
const JsonFields = Schema.Record(Schema.String, Schema.Json);
/** An RFC 6749 §5.2 token-endpoint error response. */
const OAuthErrorBody = Schema.Struct({
  error: Schema.String,
  error_description: Schema.optional(Schema.String),
});
/** What `POST /oauth-clients` answers: the client, its secret (if any) in `meta`. */
const CreatedClientBody = Schema.Struct({
  data: Schema.Struct({ id: Schema.String }),
  meta: Schema.optionalKey(Schema.Struct({ clientSecret: Schema.optionalKey(Schema.String) })),
});

/** The client id and (for a confidential client) the secret a registration answered. */
const registeredClient = async (
  response: Response,
): Promise<{ readonly client: { readonly clientId: string }; readonly clientSecret: string }> => {
  const { data, meta } = await jsonBody(response, CreatedClientBody);
  return { client: { clientId: data.id }, clientSecret: meta?.clientSecret ?? "" };
};

/** A JSON:API request to `path` with `body`, as `sessionId` when given. */
const apiRequest = (
  method: string,
  path: string,
  body: Option.Option<Schema.Json>,
  sessionId?: string,
): Request =>
  new Request(`http://idp.test${path}`, {
    method,
    headers: {
      ...FIXTURE_CLIENT_HEADERS,
      ...(Option.isSome(body) && { "content-type": "application/vnd.api+json" }),
      ...definedKeys({
        cookie: sessionId !== undefined ? `conduit_session=${sessionId}` : undefined,
      }),
    },
    ...(Option.isSome(body) && { body: encodeJson(body.value) }),
  });

/** `POST /oauth-clients` with the client's `attributes`, as `sessionId` when given. */
const registerClientRequest = (attributes: Schema.Json, sessionId?: string): Request =>
  apiRequest(
    "POST",
    "/oauth-clients",
    Option.some({ data: { type: "oauth-clients", attributes } }),
    sessionId,
  );

const RefreshTokenBody = Schema.Struct({ refresh_token: Schema.String });

const post = (path: string, body: Schema.Json, sessionId?: string): Request =>
  new Request(`http://idp.test${path}`, {
    method: "POST",
    headers: {
      ...FIXTURE_CLIENT_HEADERS,
      "content-type": "application/json",
      ...definedKeys({
        cookie: sessionId !== undefined ? `conduit_session=${sessionId}` : undefined,
      }),
    },
    body: encodeJson(body),
  });

/** JSON request with an optional `Authorization: Bearer` (registration tokens). */
const jsonRequest = (
  method: string,
  path: string,
  body: Option.Option<Schema.Json>,
  bearer?: string,
): Request =>
  new Request(`http://idp.test${path}`, {
    method,
    headers: {
      ...FIXTURE_CLIENT_HEADERS,
      "content-type": "application/json",
      ...definedKeys({ authorization: bearer !== undefined ? `Bearer ${bearer}` : undefined }),
    },
    ...(Option.isSome(body) && { body: encodeJson(body.value) }),
  });

const get = (
  path: string,
  query: Record<string, string> = {},
  options: { sessionId?: string; bearer?: string } = {},
): Request => {
  const url = new URL(`http://idp.test${path}`);
  Array.forEach(Record.toEntries(query), ([key, value]) => {
    url.searchParams.set(key, value);
  });
  return new Request(url, {
    headers: {
      ...definedKeys({
        cookie:
          options.sessionId !== undefined ? `conduit_session=${options.sessionId}` : undefined,
        authorization: options.bearer !== undefined ? `Bearer ${options.bearer}` : undefined,
      }),
    },
  });
};

/** Swap `globalThis.fetch` for a canned JWKS response while `thunk` runs. */
// The redirect a response carries; a response without one fails the test.
const locationOf = (res: Response): URL => {
  const location = res.headers.get("location");
  assert(location !== null, `expected a redirect, got ${res.status}`);
  return new URL(location);
};

// A query parameter the redirect must carry.
const searchParam = (url: URL, name: string): string => {
  const value = url.searchParams.get(name);
  assert(value !== null, `the redirect carries no ${name}`);
  return value;
};

const withJwksFetch = async <A>(jwks: Schema.Json, thunk: () => Promise<A>): Promise<A> => {
  const original = globalThis.fetch;
  globalThis.fetch = () =>
    Promise.resolve(
      new Response(encodeJson(jwks), { headers: { "content-type": "application/json" } }),
    );
  return Promise.resolve()
    .then(thunk)
    .finally(() => {
      globalThis.fetch = original;
    });
};

describe("HTTP OIDC provider endpoints", () => {
  it.effect(
    "runs the full flow: register -> authorize -> token (PKCE) -> id_token/JWKS -> userinfo -> refresh",
    () =>
      Effect.gen(function* () {
        const fx = makeHttpFixture();
        const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
        const userId = fx.seedUser("alice@idp.test");
        const userSid = fx.makeSession(userId);

        // 1. Register a client (admin-gated; non-admins are rejected).
        const denied = yield* Effect.promise(() =>
          fx.handler(
            registerClientRequest(
              { name: "RP", redirectUris: ["https://rp.test/cb"] },
              fx.makeSession(fx.seedUser("pleb@idp.test")),
            ),
          ),
        );
        expect(denied.status).toBe(403);

        const registered = yield* Effect.promise(() =>
          fx.handler(
            registerClientRequest(
              { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
              adminSid,
            ),
          ),
        );
        expect(registered.status).toBe(201);
        // The answer carries the client secret.
        expect(registered.headers.get("cache-control")).toBe("no-store");
        const { client, clientSecret } = yield* Effect.promise(() => registeredClient(registered));
        expect(clientSecret).toBeTruthy();

        // 2. Authorize with the user's session cookie (+ PKCE + nonce).
        const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
        const authorize = yield* Effect.promise(() =>
          fx.handler(
            get(
              "/oauth2/authorize",
              {
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: "https://rp.test/cb",
                scope: "openid profile email offline_access",
                state: "st-1",
                code_challenge: pkce.codeChallenge,
                code_challenge_method: "S256",
                nonce: "n-1",
              },
              { sessionId: userSid },
            ),
          ),
        );
        expect(authorize.status).toBe(302);
        const location = locationOf(authorize);
        expect(location.origin + location.pathname).toBe("https://rp.test/cb");
        expect(location.searchParams.get("state")).toBe("st-1");
        const code = searchParam(location, "code");
        expect(code).toBeTruthy();

        // 3. Exchange the code (PKCE verifier + client secret).
        const tokenRes = yield* Effect.promise(() =>
          fx.handler(
            post("/oauth2/token", {
              grant_type: "authorization_code",
              code,
              redirect_uri: "https://rp.test/cb",
              code_verifier: pkce.codeVerifier,
              client_id: client.clientId,
              client_secret: clientSecret,
            }),
          ),
        );
        expect(tokenRes.status).toBe(200);
        // RFC 6749 §5.1: a token response is never stored by a cache.
        expect(tokenRes.headers.get("cache-control")).toBe("no-store");
        const tokens = yield* Effect.promise(() =>
          jsonBody(
            tokenRes,
            Schema.Struct({
              access_token: Schema.String,
              token_type: Schema.String,
              expires_in: Schema.Finite,
              refresh_token: Schema.String,
              id_token: Schema.String,
              scope: Schema.String,
            }),
          ),
        );
        expect(tokens.token_type).toBe("Bearer");
        expect(tokens.refresh_token).toBeTruthy();
        expect(tokens.scope).toBe("openid profile email offline_access");

        const wrongClient = yield* Effect.promise(() =>
          fx.handler(
            post("/oauth2/token", {
              grant_type: "authorization_code",
              code,
              redirect_uri: "https://rp.test/cb",
              client_id: client.clientId,
              client_secret: "not-the-secret",
            }),
          ),
        );
        expect(wrongClient.status).toBe(401);
        expect(wrongClient.headers.get("cache-control")).toBe("no-store");
        const malformed = yield* Effect.promise(() => fx.handler(post("/oauth2/token", { code })));
        expect(malformed.status).toBe(400);
        expect((yield* Effect.promise(() => jsonBody(malformed, OAuthErrorBody))).error).toBe(
          "invalid_request",
        );
        const wrongType = yield* Effect.promise(() =>
          fx.handler(post("/oauth2/token", { grant_type: 42 })),
        );
        expect(wrongType.status).toBe(400);
        expect((yield* Effect.promise(() => jsonBody(wrongType, OAuthErrorBody))).error).toBe(
          "invalid_request",
        );
        expect(malformed.headers.get("cache-control")).toBe("no-store");

        // 4. Verify the id_token against the published JWKS.
        const jwksRes = yield* Effect.promise(() => fx.handler(get("/.well-known/jwks.json")));
        expect(jwksRes.status).toBe(200);
        // The public key set stays cacheable.
        expect(jwksRes.headers.get("cache-control")).toBeNull();
        const jwks = yield* Effect.promise(() =>
          jsonBody(jwksRes, Schema.Struct({ keys: Schema.Array(Schema.Json) })),
        );
        expect(jwks.keys.length).toBeGreaterThan(0);

        const claims = yield* Effect.promise(() =>
          withJwksFetch(jwks, () =>
            runPromiseHttp(
              verifyIdToken(tokens.id_token, {
                provider: "test",
                jwksEndpoint: "http://idp.test/api/auth/.well-known/jwks.json",
                issuer: ISSUER,
                audience: client.clientId,
                nonce: "n-1",
              }),
            ),
          ),
        );
        expect(claims["sub"]).toBe(userId);
        // The access token reads the scopes' claims from userinfo.
        expect(claims["email"]).toBeUndefined();

        // 5. UserInfo with the bearer access token.
        const userinfo = yield* Effect.promise(() =>
          fx.handler(get("/oauth2/userinfo", {}, { bearer: tokens.access_token })),
        );
        expect(userinfo.status).toBe(200);
        expect(userinfo.headers.get("cache-control")).toBe("no-store");
        const info = yield* Effect.promise(() => jsonBody(userinfo, JsonFields));
        expect(info["sub"]).toBe(userId);
        expect(info["email"]).toBe("alice@idp.test");
        expect(info["name"]).toBe(`User ${userId}`);

        const noToken = yield* Effect.promise(() => fx.handler(get("/oauth2/userinfo")));
        expect(noToken.status).toBe(401);

        // 6. Refresh grant rotates tokens (client auth via Basic header).
        const basic = Buffer.from(`${client.clientId}:${clientSecret}`).toString("base64");
        const refreshRes = yield* Effect.promise(() =>
          fx.handler(
            new Request("http://idp.test/oauth2/token", {
              method: "POST",
              headers: { "content-type": "application/json", authorization: `Basic ${basic}` },
              body: encodeJson({
                grant_type: "refresh_token",
                refresh_token: tokens.refresh_token,
              }),
            }),
          ),
        );
        expect(refreshRes.status).toBe(200);
        const rotated = yield* Effect.promise(() =>
          jsonBody(
            refreshRes,
            Schema.Struct({
              access_token: Schema.String,
              refresh_token: Schema.String,
              id_token: Schema.String,
            }),
          ),
        );
        expect(rotated.access_token).not.toBe(tokens.access_token);
        expect(rotated.refresh_token).not.toBe(tokens.refresh_token);
        expect(rotated.id_token).toBeTruthy();

        // The old refresh token is burned; the rotated one still works.
        const reuse = yield* Effect.promise(() =>
          fx.handler(
            post("/oauth2/token", {
              grant_type: "refresh_token",
              refresh_token: tokens.refresh_token,
              client_id: client.clientId,
              client_secret: clientSecret,
            }),
          ),
        );
        expect(reuse.status).toBe(400);
        expect((yield* Effect.promise(() => jsonBody(reuse, OAuthErrorBody))).error).toBe(
          "invalid_grant",
        );

        // Replaying it revoked the family, the rotated access token with it.
        const userinfo2 = yield* Effect.promise(() =>
          fx.handler(get("/oauth2/userinfo", {}, { bearer: rotated.access_token })),
        );
        expect(userinfo2.status).toBe(401);

        // A code is single use. (Its replay would revoke the family it was
        // exchanged for, so it comes after the steps that use the tokens.)
        const replay = yield* Effect.promise(() =>
          fx.handler(
            post("/oauth2/token", {
              grant_type: "authorization_code",
              code,
              redirect_uri: "https://rp.test/cb",
              code_verifier: pkce.codeVerifier,
              client_id: client.clientId,
              client_secret: clientSecret,
            }),
          ),
        );
        expect(replay.status).toBe(400);
        // RFC 6749 §5.2: an error response is no-store too, not only a 200.
        expect(replay.headers.get("cache-control")).toBe("no-store");

        // Basic credentials with a malformed percent-escape are a bad client, not a 500.
        const malformedBasic = yield* Effect.promise(() =>
          fx.handler(
            new Request("http://idp.test/oauth2/token", {
              method: "POST",
              headers: {
                "content-type": "application/json",
                authorization: `Basic ${Buffer.from(`${client.clientId}:%E0%A4%A`).toString("base64")}`,
              },
              body: encodeJson({
                grant_type: "refresh_token",
                refresh_token: rotated.refresh_token,
              }),
            }),
          ),
        );
        expect(malformedBasic.status).toBe(401);
        expect((yield* Effect.promise(() => jsonBody(malformedBasic, OAuthErrorBody))).error).toBe(
          "invalid_client",
        );
        expect(malformedBasic.headers.get("www-authenticate")).toBe('Basic realm="oauth"');
      }),
  );

  it.effect("refuses an impersonation session at authorize and consent", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const userId = fx.seedUser("bob@idp.test");
      const userSid = fx.makeSession(userId);
      const impersonationSid = fx.makeSession(userId, { impersonatedBy: "admin" });
      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest({ name: "RP", redirectUris: ["https://rp.test/cb"] }, adminSid),
        ),
      );
      const { client } = yield* Effect.promise(() => registeredClient(registered));
      const authorizeQuery = {
        response_type: "code",
        client_id: client.clientId,
        redirect_uri: "https://rp.test/cb",
        scope: "openid email",
        state: "st-i",
      };

      const authorize = yield* Effect.promise(() =>
        fx.handler(get("/oauth2/authorize", authorizeQuery, { sessionId: impersonationSid })),
      );
      expect(authorize.status).toBe(403);
      // The user's own session gets the consent page; the impersonation cannot answer it.
      const consentUrl = locationOf(
        yield* Effect.promise(() =>
          fx.handler(get("/oauth2/authorize", authorizeQuery, { sessionId: userSid })),
        ),
      );
      const consentCode = searchParam(consentUrl, "consent_code");
      const consent = yield* Effect.promise(() =>
        fx.handler(post("/oauth2/consent", { consentCode, accept: true }, impersonationSid)),
      );
      expect(consent.status).toBe(403);
    }),
  );

  it.effect(
    "walks unauthenticated users through the login page and consent through the consent page",
    () =>
      Effect.gen(function* () {
        const fx = makeHttpFixture();
        const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
        const userSid = fx.makeSession(fx.seedUser("bob@idp.test"));

        const registered = yield* Effect.promise(() =>
          fx.handler(
            registerClientRequest({ name: "RP", redirectUris: ["https://rp.test/cb"] }, adminSid),
          ),
        );
        const { client, clientSecret } = yield* Effect.promise(() => registeredClient(registered));

        const authorizeQuery = {
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: "https://rp.test/cb",
          scope: "openid email",
          state: "st-2",
        };

        // No session: 302 to the login page with the original URL attached.
        const anonymous = yield* Effect.promise(() =>
          fx.handler(get("/oauth2/authorize", authorizeQuery)),
        );
        expect(anonymous.status).toBe(302);
        const loginUrl = locationOf(anonymous);
        expect(loginUrl.origin + loginUrl.pathname).toBe("http://idp.test/login");
        expect(loginUrl.searchParams.get("redirect_to")).toContain("/oauth2/authorize");

        // Signed in, consent not yet granted: 302 to the consent page.
        const needsConsent = yield* Effect.promise(() =>
          fx.handler(get("/oauth2/authorize", authorizeQuery, { sessionId: userSid })),
        );
        expect(needsConsent.status).toBe(302);
        const consentUrl = locationOf(needsConsent);
        expect(consentUrl.origin + consentUrl.pathname).toBe("http://idp.test/consent");
        expect(consentUrl.searchParams.get("client_id")).toBe(client.clientId);
        expect(consentUrl.searchParams.get("scope")).toBe("openid email");
        const consentCode = searchParam(consentUrl, "consent_code");

        // Denying redirects back with access_denied.
        const deniedConsent = yield* Effect.promise(() =>
          fx.handler(post("/oauth2/consent", { consentCode, accept: false }, userSid)),
        );
        expect(deniedConsent.status).toBe(200);
        expect(deniedConsent.headers.get("cache-control")).toBe("no-store");
        const deniedRedirect = new URL(
          (yield* Effect.promise(() =>
            jsonBody(deniedConsent, Schema.Struct({ redirectTo: Schema.String })),
          )).redirectTo,
        );
        expect(deniedRedirect.searchParams.get("error")).toBe("access_denied");
        expect(deniedRedirect.searchParams.get("state")).toBe("st-2");
        expect(deniedRedirect.searchParams.get("iss")).toBe(ISSUER);

        // A consent code is single use.
        const reused = yield* Effect.promise(() =>
          fx.handler(post("/oauth2/consent", { consentCode, accept: true }, userSid)),
        );
        expect(reused.status).toBe(400);

        // Run authorize again and accept this time.
        const again = yield* Effect.promise(() =>
          fx.handler(get("/oauth2/authorize", authorizeQuery, { sessionId: userSid })),
        );
        const consentCode2 = searchParam(locationOf(again), "consent_code");
        const accepted = yield* Effect.promise(() =>
          fx.handler(post("/oauth2/consent", { consentCode: consentCode2, accept: true }, userSid)),
        );
        expect(accepted.status).toBe(200);
        // The redirect carries the authorization code.
        expect(accepted.headers.get("cache-control")).toBe("no-store");
        const acceptedRedirect = new URL(
          (yield* Effect.promise(() =>
            jsonBody(accepted, Schema.Struct({ redirectTo: Schema.String })),
          )).redirectTo,
        );
        const code = searchParam(acceptedRedirect, "code");
        expect(code).toBeTruthy();
        expect(acceptedRedirect.searchParams.get("state")).toBe("st-2");
        expect(acceptedRedirect.searchParams.get("iss")).toBe(ISSUER);

        // The consent-issued code exchanges normally.
        const tokenRes = yield* Effect.promise(() =>
          fx.handler(
            post("/oauth2/token", {
              grant_type: "authorization_code",
              code,
              redirect_uri: "https://rp.test/cb",
              client_id: client.clientId,
              client_secret: clientSecret,
            }),
          ),
        );
        expect(tokenRes.status).toBe(200);

        // Consent is remembered: the next authorize goes straight to the client.
        const remembered = yield* Effect.promise(() =>
          fx.handler(get("/oauth2/authorize", authorizeQuery, { sessionId: userSid })),
        );
        const rememberedUrl = locationOf(remembered);
        expect(rememberedUrl.origin + rememberedUrl.pathname).toBe("https://rp.test/cb");
        expect(rememberedUrl.searchParams.get("code")).toBeTruthy();
      }),
  );

  it("rejects a token exchange with a wrong PKCE verifier or wrong secret", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
    const userSid = fx.makeSession(fx.seedUser("carol@idp.test"));

    const registered = await fx.handler(
      registerClientRequest(
        { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
        adminSid,
      ),
    );
    const { client, clientSecret } = await registeredClient(registered);

    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorizeOnce = async () => {
      const res = await fx.handler(
        get(
          "/oauth2/authorize",
          {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: "https://rp.test/cb",
            scope: "openid",
            code_challenge: pkce.codeChallenge,
            code_challenge_method: "S256",
          },
          { sessionId: userSid },
        ),
      );
      return searchParam(locationOf(res), "code");
    };

    // Wrong PKCE verifier -> invalid_grant.
    const badVerifier = await fx.handler(
      post("/oauth2/token", {
        grant_type: "authorization_code",
        code: await authorizeOnce(),
        redirect_uri: "https://rp.test/cb",
        code_verifier: "wrong-verifier",
        client_id: client.clientId,
        client_secret: clientSecret,
      }),
    );
    expect(badVerifier.status).toBe(400);
    expect(badVerifier.headers.get("www-authenticate")).toBeNull();
    const invalidGrant = await jsonBody(badVerifier, OAuthErrorBody);
    expect(invalidGrant.error).toBe("invalid_grant");
    expect(invalidGrant.error_description).toBe("PKCE verification failed");

    // Wrong client secret -> 401 invalid_client.
    const badSecret = await fx.handler(
      post("/oauth2/token", {
        grant_type: "authorization_code",
        code: await authorizeOnce(),
        redirect_uri: "https://rp.test/cb",
        code_verifier: pkce.codeVerifier,
        client_id: client.clientId,
        client_secret: "wrong-secret",
      }),
    );
    expect(badSecret.status).toBe(401);
    expect(badSecret.headers.get("www-authenticate")).toBe('Basic realm="oauth"');
    expect(badSecret.headers.get("cache-control")).toBe("no-store");
    const invalidClient = await expectSpecJson(badSecret, "application/json", ["error"]);
    expect(invalidClient["error"]).toBe("invalid_client");
    expect(invalidClient["message"]).toBeUndefined();

    // Unsupported grant type -> 400.
    const badGrant = await fx.handler(
      post("/oauth2/token", {
        grant_type: "password",
        client_id: client.clientId,
        client_secret: clientSecret,
      }),
    );
    expect(badGrant.status).toBe(400);
    expect((await jsonBody(badGrant, OAuthErrorBody)).error).toBe("unsupported_grant_type");
  });

  it.effect("accepts a form-urlencoded token request", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const userSid = fx.makeSession(fx.seedUser("dave@idp.test"));

      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
            adminSid,
          ),
        ),
      );
      const { client, clientSecret } = yield* Effect.promise(() => registeredClient(registered));

      const authorize = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: client.clientId,
              redirect_uri: "https://rp.test/cb",
              scope: "openid",
            },
            { sessionId: userSid },
          ),
        ),
      );
      const code = searchParam(locationOf(authorize), "code");

      const tokenRes = yield* Effect.promise(() =>
        fx.handler(
          new Request("http://idp.test/oauth2/token", {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              code,
              redirect_uri: "https://rp.test/cb",
              client_id: client.clientId,
              client_secret: clientSecret,
            }).toString(),
          }),
        ),
      );
      expect(tokenRes.status).toBe(200);
      expect(
        (yield* Effect.promise(() =>
          jsonBody(tokenRes, Schema.Struct({ access_token: Schema.String })),
        )).access_token,
      ).toBeTruthy();
    }),
  );

  it.effect("serves the discovery document", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const res = yield* Effect.promise(() => fx.handler(get("/.well-known/openid-configuration")));
      expect(res.status).toBe(200);
      const doc = yield* Effect.promise(() => jsonBody(res, JsonFields));
      expect(doc["issuer"]).toBe(ISSUER);
      expect(doc["authorization_endpoint"]).toBe(`${ISSUER}/oauth2/authorize`);
      expect(doc["token_endpoint"]).toBe(`${ISSUER}/oauth2/token`);
      expect(doc["userinfo_endpoint"]).toBe(`${ISSUER}/oauth2/userinfo`);
      expect(doc["jwks_uri"]).toBe(`${ISSUER}/.well-known/jwks.json`);
      expect(doc["registration_endpoint"]).toBeUndefined();
      // No RP-initiated logout endpoint is served, so none is advertised.
      expect(doc["end_session_endpoint"]).toBeUndefined();
      expect(doc["code_challenge_methods_supported"]).toEqual(["S256"]);
      expect(doc["id_token_signing_alg_values_supported"]).toEqual(["ES256"]);
      expect(doc["request_uri_parameter_supported"]).toBe(false);
    }),
  );

  it("revokes a token at /oauth2/revoke, form-encoded with Basic credentials (RFC 7009)", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
    const userSid = fx.makeSession(fx.seedUser("revoke@idp.test"));
    const { client, clientSecret } = await registeredClient(
      await fx.handler(
        registerClientRequest(
          { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
          adminSid,
        ),
      ),
    );
    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorize = await fx.handler(
      get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: "https://rp.test/cb",
          scope: "openid offline_access",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "S256",
        },
        { sessionId: userSid },
      ),
    );
    const tokens = await jsonBody(
      await fx.handler(
        post("/oauth2/token", {
          grant_type: "authorization_code",
          code: searchParam(locationOf(authorize), "code"),
          redirect_uri: "https://rp.test/cb",
          code_verifier: pkce.codeVerifier,
          client_id: client.clientId,
          client_secret: clientSecret,
        }),
      ),
      Schema.Struct({ access_token: Schema.String, refresh_token: Schema.String }),
    );

    const revoke = (form: Record<string, string>, secret = clientSecret) =>
      fx.handler(
        new Request("http://idp.test/oauth2/revoke", {
          method: "POST",
          headers: {
            ...FIXTURE_CLIENT_HEADERS,
            "content-type": "application/x-www-form-urlencoded",
            authorization: `Basic ${Buffer.from(`${client.clientId}:${secret}`).toString("base64")}`,
          },
          body: new URLSearchParams(form).toString(),
        }),
      );

    const wrongSecret = await revoke({ token: tokens.refresh_token }, "not-the-secret");
    expect(wrongSecret.status).toBe(401);
    expect((await jsonBody(wrongSecret, OAuthErrorBody)).error).toBe("invalid_client");
    const missing = await revoke({ token_type_hint: "refresh_token" });
    expect(missing.status).toBe(400);
    expect((await jsonBody(missing, OAuthErrorBody)).error).toBe("invalid_request");
    expect(missing.headers.get("cache-control")).toBe("no-store");

    const revoked = await revoke({ token: tokens.refresh_token, token_type_hint: "refresh_token" });
    expect(revoked.status).toBe(200);
    expect(await revoked.text()).toBe("");
    expect(revoked.headers.get("cache-control")).toBe("no-store");
    // The family went with it: the access token no longer reads userinfo.
    const userinfo = await fx.handler(get("/oauth2/userinfo", {}, { bearer: tokens.access_token }));
    expect(userinfo.status).toBe(401);
    // An unknown or already revoked token answers the same 200.
    expect((await revoke({ token: tokens.refresh_token })).status).toBe(200);
    expect((await revoke({ token: "never-issued" })).status).toBe(200);

    // Both metadata documents advertise the endpoint.
    const documents = await Promise.all(
      ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"].map(
        async (path) => jsonBody(await fx.handler(get(path)), JsonFields),
      ),
    );
    expect(documents.map((doc) => doc["revocation_endpoint"])).toEqual([
      `${ISSUER}/oauth2/revoke`,
      `${ISSUER}/oauth2/revoke`,
    ]);
    expect(documents[0]?.["revocation_endpoint_auth_methods_supported"]).toEqual([
      "client_secret_basic",
      "client_secret_post",
      "none",
    ]);
  });

  it.effect("returns 404 when the OIDC provider is not configured", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const discovery = yield* Effect.promise(() =>
        fx.handlerWithoutOidc(get("/.well-known/openid-configuration")),
      );
      expect(discovery.status).toBe(404);
      const token = yield* Effect.promise(() =>
        fx.handlerWithoutOidc(post("/oauth2/token", { grant_type: "authorization_code" })),
      );
      expect(token.status).toBe(404);
      const revoke = yield* Effect.promise(() =>
        fx.handlerWithoutOidc(post("/oauth2/revoke", { token: "t" })),
      );
      expect(revoke.status).toBe(404);
    }),
  );

  it.effect("detects refresh-token reuse and rejects the replayed token", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const userSid = fx.makeSession(fx.seedUser("reuse@idp.test"));

      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
            adminSid,
          ),
        ),
      );
      const { client, clientSecret } = yield* Effect.promise(() => registeredClient(registered));

      const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
      const authorize = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: client.clientId,
              redirect_uri: "https://rp.test/cb",
              scope: "openid offline_access",
              code_challenge: pkce.codeChallenge,
              code_challenge_method: "S256",
            },
            { sessionId: userSid },
          ),
        ),
      );
      const code = searchParam(locationOf(authorize), "code");

      const tokenRes = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "authorization_code",
            code,
            redirect_uri: "https://rp.test/cb",
            code_verifier: pkce.codeVerifier,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      const { refresh_token: rt1 } = yield* Effect.promise(() =>
        jsonBody(tokenRes, RefreshTokenBody),
      );

      // First rotation — consumes rt1, issues rt2.
      const rot1 = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt1,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      expect(rot1.status).toBe(200);
      const { refresh_token: rt2 } = yield* Effect.promise(() => jsonBody(rot1, RefreshTokenBody));

      // Second rotation — consumes rt2, issues rt3.
      const rot2 = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt2,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      expect(rot2.status).toBe(200);
      const { refresh_token: rt3 } = yield* Effect.promise(() => jsonBody(rot2, RefreshTokenBody));

      // Replay rt1 — already consumed → reuse detection fires, revokes family (rt3 should be gone).
      const replay = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt1,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      expect(replay.status).toBe(400);

      // rt3 must now be revoked too.
      const afterRevoke = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt3,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      expect(afterRevoke.status).toBe(400);
    }),
  );

  it("redeems an authorization code once and revokes the family on concurrent refreshes", async () => {
    const fx = makeHttpFixture();
    const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
    const userSid = fx.makeSession(fx.seedUser("race@idp.test"));

    const registered = await fx.handler(
      registerClientRequest(
        { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
        adminSid,
      ),
    );
    const { client, clientSecret } = await registeredClient(registered);

    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorizeRequest = () =>
      get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: "https://rp.test/cb",
          scope: "openid offline_access",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "S256",
        },
        { sessionId: userSid },
      );
    const newCode = async () =>
      searchParam(locationOf(await fx.handler(authorizeRequest())), "code");
    const exchange = (code: string) =>
      fx.handler(
        post("/oauth2/token", {
          grant_type: "authorization_code",
          code,
          redirect_uri: "https://rp.test/cb",
          code_verifier: pkce.codeVerifier,
          client_id: client.clientId,
          client_secret: clientSecret,
        }),
      );
    const rotate = (token: string) =>
      fx.handler(
        post("/oauth2/token", {
          grant_type: "refresh_token",
          refresh_token: token,
          client_id: client.clientId,
          client_secret: clientSecret,
        }),
      );

    // RFC 6749 §4.1.2: a code presented twice is denied, and the tokens it
    // earned revoked, so whichever exchange answered first holds dead tokens.
    const raced = await newCode();
    const exchanges = await Promise.all(Array.makeBy(3, () => exchange(raced)));
    const earned = exchanges.filter((response) => response.status === 200);
    expect(earned.length).toBeLessThanOrEqual(1);
    const survivors = await Promise.all(
      earned.map(async (response) => {
        const { refresh_token: token } = await jsonBody(response, RefreshTokenBody);
        return (await rotate(token)).status;
      }),
    );
    expect(survivors).toEqual(earned.map(() => 400));

    const issued = await exchange(await newCode());
    expect(issued.status).toBe(200);
    const { refresh_token: refreshToken } = await jsonBody(issued, RefreshTokenBody);

    // Concurrent refreshes of one token are reuse: the family is revoked,
    // never forked.
    const rotations = await Promise.all(Array.makeBy(3, () => rotate(refreshToken)));
    // At most one answered first, and its refresh token is dead too.
    const statuses = rotations.map((response) => response.status);
    expect(statuses.filter((status) => status === 400).length).toBeGreaterThanOrEqual(2);
    expect(statuses.every((status) => status === 200 || status === 400)).toBe(true);
    const winners = rotations.filter((response) => response.status === 200);
    const after = await Promise.all(
      winners.map(async (winner) => {
        const { refresh_token: rotated } = await jsonBody(winner, RefreshTokenBody);
        return (await rotate(rotated)).status;
      }),
    );
    expect(after).toEqual(winners.map(() => 400));
  });

  it.effect("enforces absolute (non-sliding) refresh token lifetime", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const userSid = fx.makeSession(fx.seedUser("expire@idp.test"));

      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
            adminSid,
          ),
        ),
      );
      const { client, clientSecret } = yield* Effect.promise(() => registeredClient(registered));

      const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
      const authorize = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: client.clientId,
              redirect_uri: "https://rp.test/cb",
              scope: "openid offline_access",
              code_challenge: pkce.codeChallenge,
              code_challenge_method: "S256",
            },
            { sessionId: userSid },
          ),
        ),
      );
      const code = searchParam(locationOf(authorize), "code");

      const tokenRes = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "authorization_code",
            code,
            redirect_uri: "https://rp.test/cb",
            code_verifier: pkce.codeVerifier,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      const { refresh_token: rt } = yield* Effect.promise(() =>
        jsonBody(tokenRes, RefreshTokenBody),
      );

      // Expire the token by mutating absoluteExpiresAt to the past.
      const hash = sha256Hex(rt);
      const stored = Option.getOrUndefined(MutableHashMap.get(fx.oidcTokenStore, hash));
      assert(stored !== undefined, "the refresh token is stored");
      MutableHashMap.set(fx.oidcTokenStore, hash, {
        ...stored,
        absoluteExpiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1000 }),
        expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1000 }),
      });

      const expired = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      expect(expired.status).toBe(400);
      expect((yield* Effect.promise(() => jsonBody(expired, OAuthErrorBody))).error).toBe(
        "invalid_grant",
      );
    }),
  );

  it.effect("allows scope down-scoping on refresh token grant", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const userSid = fx.makeSession(fx.seedUser("scope@idp.test"));

      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
            adminSid,
          ),
        ),
      );
      const { client, clientSecret } = yield* Effect.promise(() => registeredClient(registered));

      const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
      const authorize = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: client.clientId,
              redirect_uri: "https://rp.test/cb",
              scope: "openid profile email offline_access",
              code_challenge: pkce.codeChallenge,
              code_challenge_method: "S256",
            },
            { sessionId: userSid },
          ),
        ),
      );
      const code = searchParam(locationOf(authorize), "code");

      const tokenRes = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "authorization_code",
            code,
            redirect_uri: "https://rp.test/cb",
            code_verifier: pkce.codeVerifier,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      const { refresh_token: rt } = yield* Effect.promise(() =>
        jsonBody(tokenRes, RefreshTokenBody),
      );

      // Down-scope to a subset (keep offline_access for rotation) — should succeed.
      const downScoped = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt,
            client_id: client.clientId,
            client_secret: clientSecret,
            scope: "openid email offline_access",
          }),
        ),
      );
      expect(downScoped.status).toBe(200);
      const downScopedBody = yield* Effect.promise(() =>
        jsonBody(downScoped, Schema.Struct({ scope: Schema.String, refresh_token: Schema.String })),
      );
      expect(downScopedBody.scope).toBe("openid email offline_access");

      // Up-scope is forbidden: original grant had "profile"; re-requesting it via the narrower token fails.
      const rt2 = downScopedBody.refresh_token;
      const upScoped = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt2,
            client_id: client.clientId,
            client_secret: clientSecret,
            scope: "openid email profile offline_access",
          }),
        ),
      );
      expect(upScoped.status).toBe(400);
      expect((yield* Effect.promise(() => jsonBody(upScoped, OAuthErrorBody))).error).toBe(
        "invalid_scope",
      );

      // The refused request spent nothing: the same refresh token still rotates,
      // and is not read as reuse.
      const retried = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: rt2,
            client_id: client.clientId,
            client_secret: clientSecret,
          }),
        ),
      );
      expect(retried.status).toBe(200);
    }),
  );

  it.effect("prompt=none on authorize returns login_required for unauthenticated users", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));

      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
            adminSid,
          ),
        ),
      );
      const { client } = yield* Effect.promise(() => registeredClient(registered));

      const res = yield* Effect.promise(() =>
        fx.handler(
          get("/oauth2/authorize", {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: "https://rp.test/cb",
            scope: "openid",
            prompt: "none",
            state: "s1",
          }),
        ),
      );
      expect(res.status).toBe(302);
      const loc = locationOf(res);
      expect(loc.origin + loc.pathname).toBe("https://rp.test/cb");
      expect(loc.searchParams.get("error")).toBe("login_required");
      expect(loc.searchParams.get("state")).toBe("s1");
      expect(loc.searchParams.get("iss")).toBe(ISSUER);
    }),
  );

  it.effect("prompt=login asks a signed-in user to sign in once, then completes", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const userId = fx.seedUser("login@idp.test");
      const oldSid = fx.makeSession(userId);

      const registered = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "RP", redirectUris: ["https://rp.test/cb"], skipConsent: true },
            adminSid,
          ),
        ),
      );
      const { client } = yield* Effect.promise(() => registeredClient(registered));

      const oldRequest = get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: "https://rp.test/cb",
          scope: "openid",
          prompt: "login",
          login_hint: "login@idp.test",
          state: "a b&c",
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
        },
        { sessionId: oldSid },
      );
      const first = yield* Effect.promise(() => fx.handler(oldRequest));
      expect(first.status).toBe(302);
      const login = locationOf(first);
      expect(login.origin + login.pathname).toBe("http://idp.test/login");
      expect(login.searchParams.get("prompt")).toBe("login");
      expect(login.searchParams.get("login_hint")).toBe("login@idp.test");

      const resume = new URL(searchParam(login, "redirect_to"), "http://idp.test");
      const resumed = (sessionId: string) =>
        Effect.promise(() =>
          fx.handler(get(resume.pathname, Record.fromEntries(resume.searchParams), { sessionId })),
        );
      const second = locationOf(yield* resumed(fx.makeSession(userId)));
      expect(second.origin + second.pathname).toBe("https://rp.test/cb");
      expect(second.searchParams.get("code")).not.toBeNull();
      expect(second.searchParams.get("state")).toBe("a b&c");

      // The interaction is spent: the same URL asks for a sign-in again.
      const replayed = locationOf(yield* resumed(fx.makeSession(userId)));
      expect(replayed.pathname).toBe("/login");
    }),
  );

  it.effect("answers a cross-site POST to the authorization endpoint with its GET", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({
        trustedClients: [
          {
            clientId: "rp",
            name: "RP",
            redirectUris: ["https://rp.test/cb"],
            clientSecret: Redacted.make("rp-secret"),
            skipConsent: true,
          },
        ],
      });
      const sessionId = fx.makeSession(fx.seedUser("post@idp.test"));
      const crossSite = (path: string, form: Record<string, string>) =>
        Effect.promise(() =>
          fx.handler(
            new Request(`http://idp.test${path}`, {
              method: "POST",
              headers: { origin: "https://rp.test", "sec-fetch-site": "cross-site" },
              body: new URLSearchParams(form),
            }),
          ),
        );
      const posted = yield* crossSite("/oauth2/authorize", {
        response_type: "code",
        client_id: "rp",
        redirect_uri: "https://rp.test/cb",
        scope: "openid",
        state: "a b&c",
      });
      expect(posted.status).toBe(303);
      const next = new URL(posted.headers.get("location") ?? "", "http://idp.test");
      expect(next.origin + next.pathname).toBe("http://idp.test/oauth2/authorize");
      const callback = locationOf(
        yield* Effect.promise(() =>
          fx.handler(get(next.pathname, Record.fromEntries(next.searchParams), { sessionId })),
        ),
      );
      expect(callback.searchParams.get("state")).toBe("a b&c");

      const issued = yield* crossSite("/oauth2/token", {
        grant_type: "authorization_code",
        client_id: "rp",
        client_secret: "rp-secret",
        redirect_uri: "https://rp.test/cb",
        code: searchParam(callback, "code"),
      });
      const { access_token: accessToken } = yield* Effect.promise(() =>
        jsonBody(issued, Schema.Struct({ access_token: Schema.String })),
      );
      // RFC 6750 §2.2: userinfo takes the token as a form parameter too.
      expect((yield* crossSite("/oauth2/userinfo", { access_token: accessToken })).status).toBe(
        200,
      );
      expect((yield* crossSite("/oauth2/userinfo", {})).status).toBe(401);
      const bearer = yield* Effect.promise(() =>
        fx.handler(
          new Request("http://idp.test/oauth2/userinfo", {
            method: "POST",
            headers: { authorization: `Bearer ${accessToken}` },
          }),
        ),
      );
      expect(bearer.status).toBe(200);
    }),
  );

  it.effect("refuses a request object rather than ignore it", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({
        trustedClients: [
          { clientId: "rp", name: "RP", type: "native", redirectUris: ["https://rp.test/cb"] },
        ],
      });
      const sessionId = fx.makeSession(fx.seedUser("object@idp.test"));
      const errorFor = (extra: Record<string, string>) =>
        Effect.map(
          Effect.promise(() =>
            fx.handler(
              get(
                "/oauth2/authorize",
                {
                  response_type: "code",
                  client_id: "rp",
                  redirect_uri: "https://rp.test/cb",
                  ...extra,
                },
                { sessionId },
              ),
            ),
          ),
          (res) => locationOf(res).searchParams.get("error"),
        );
      expect(yield* errorFor({ request: "e30.e30." })).toBe("request_not_supported");
      expect(yield* errorFor({ request_uri: "https://rp.test/r" })).toBe(
        "request_uri_not_supported",
      );
    }),
  );

  it.effect("refuses a max_age that is not whole seconds", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({
        trustedClients: [
          { clientId: "rp", name: "RP", type: "native", redirectUris: ["https://rp.test/cb"] },
        ],
      });
      const sessionId = fx.makeSession(fx.seedUser("age@idp.test"));
      const res = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: "rp",
              redirect_uri: "https://rp.test/cb",
              scope: "openid",
              max_age: "-1",
              code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
              code_challenge_method: "S256",
            },
            { sessionId },
          ),
        ),
      );
      expect(locationOf(res).searchParams.get("error")).toBe("invalid_request");
    }),
  );
});

// -----------------------------------------------------------------------------
// HTTP layer: RFC 7591 dynamic client registration + RFC 8414 metadata
// -----------------------------------------------------------------------------

const RegistrationResponse = Schema.Struct({
  client_id: Schema.String,
  client_id_issued_at: Schema.Finite,
  client_secret: Schema.optional(Schema.String),
  client_secret_expires_at: Schema.optional(Schema.Finite),
  client_name: Schema.String,
  redirect_uris: Schema.Array(Schema.String),
  grant_types: Schema.Array(Schema.String),
  response_types: Schema.Array(Schema.String),
  token_endpoint_auth_method: Schema.String,
  scope: Schema.String,
  registration_access_token: Schema.optional(Schema.String),
  registration_client_uri: Schema.optional(Schema.String),
});

const jwsSegment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

/** A compact ES256 JWS over `claims`, for a `client_assertion`. */
const es256Assertion = (privateKeyPem: string, claims: Schema.Json): string => {
  const input = `${jwsSegment({ alg: "ES256", kid: "rp-1" })}.${jwsSegment(claims)}`;
  const signature = testSignJws("ES256", new TextEncoder().encode(input), privateKeyPem);
  return `${input}.${Base64Url.encode(signature)}`;
};

describe("HTTP dynamic client registration (RFC 7591 / 7592)", () => {
  const MCP_REDIRECT = "http://127.0.0.1:33418/callback";

  it("registers a private_key_jwt client with its jwks and takes its form-encoded assertion (RFC 7523)", async () => {
    const fx = makeHttpFixture({
      dynamicRegistration: { skipConsent: true },
      clientAssertions: true,
    });
    const userSid = fx.makeSession(fx.seedUser("pkjwt@idp.test"));
    const key = testJwsKeyPair("ES256");
    const jwks = { keys: [{ ...key.publicKeyJwk, kid: "rp-1" }] };

    const registered = await fx.handler(
      post("/register", {
        redirect_uris: ["https://rp.test/cb"],
        token_endpoint_auth_method: "private_key_jwt",
        jwks,
        scope: "openid",
      }),
    );
    expect(registered.status).toBe(201);
    const client = await jsonBody(
      registered,
      Schema.Struct({ ...RegistrationResponse.fields, jwks: Schema.optional(JsonFields) }),
    );
    expect(client.client_secret).toBeUndefined();
    expect(client.token_endpoint_auth_method).toBe("private_key_jwt");
    expect(client.jwks).toEqual(jwks);

    const metadata = await jsonBody(
      await fx.handler(get("/.well-known/oauth-authorization-server")),
      JsonFields,
    );
    expect(metadata["token_endpoint_auth_methods_supported"]).toContain("private_key_jwt");
    expect(metadata["token_endpoint_auth_signing_alg_values_supported"]).toContain("ES256");

    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorize = await fx.handler(
      get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.client_id,
          redirect_uri: "https://rp.test/cb",
          scope: "openid",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "S256",
        },
        { sessionId: userSid },
      ),
    );
    const now = Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000);
    const assertion = es256Assertion(key.privateKeyPem, {
      iss: client.client_id,
      sub: client.client_id,
      aud: `${ISSUER}/oauth2/token`,
      exp: now + 60,
      jti: "assertion-1",
    });
    const token = (form: Record<string, string>) =>
      fx.handler(
        new Request("http://idp.test/oauth2/token", {
          method: "POST",
          headers: {
            ...FIXTURE_CLIENT_HEADERS,
            "content-type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams(form).toString(),
        }),
      );
    const form = {
      grant_type: "authorization_code",
      code: searchParam(locationOf(authorize), "code"),
      redirect_uri: "https://rp.test/cb",
      code_verifier: pkce.codeVerifier,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: assertion,
    };
    // Without the assertion the key-holding client is not let in as public.
    const { client_assertion_type: _type, client_assertion: _assertion, ...bareForm } = form;
    const bare = await token({ ...bareForm, client_id: client.client_id });
    expect(bare.status).toBe(401);
    expect((await jsonBody(bare, OAuthErrorBody)).error).toBe("invalid_client");
    const issued = await token(form);
    expect(issued.status).toBe(200);
    expect(issued.headers.get("cache-control")).toBe("no-store");
    const replayed = await token(form);
    expect(replayed.status).toBe(401);
    expect((await jsonBody(replayed, OAuthErrorBody)).error).toBe("invalid_client");
  });

  it("binds a client's tokens to the key of its DPoP header and takes them only under that scheme (RFC 9449)", async () => {
    const fx = makeHttpFixture({
      dynamicRegistration: { skipConsent: true },
      clientAssertions: true,
    });
    const userSid = fx.makeSession(fx.seedUser("dpop@idp.test"));
    const registered = await fx.handler(
      post("/register", {
        redirect_uris: ["https://rp.test/cb"],
        token_endpoint_auth_method: "none",
        dpop_bound_access_tokens: true,
        scope: "openid",
      }),
    );
    expect(registered.status).toBe(201);
    const client = await jsonBody(
      registered,
      Schema.Struct({
        ...RegistrationResponse.fields,
        dpop_bound_access_tokens: Schema.optional(Schema.Boolean),
      }),
    );
    expect(client.dpop_bound_access_tokens).toBe(true);
    const metadata = await jsonBody(
      await fx.handler(get("/.well-known/oauth-authorization-server")),
      JsonFields,
    );
    expect(metadata["dpop_signing_alg_values_supported"]).toContain("ES256");

    const key = testJwsKeyPair("ES256");
    let proofs = 0;
    const dpopProof = (claims: Types.JsonObject) => {
      proofs += 1;
      const input = `${jwsSegment({ typ: "dpop+jwt", alg: "ES256", jwk: key.publicKeyJwk })}.${jwsSegment(
        {
          jti: `proof-${proofs}`,
          iat: Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000),
          ...claims,
        },
      )}`;
      const signature = testSignJws("ES256", new TextEncoder().encode(input), key.privateKeyPem);
      return `${input}.${Base64Url.encode(signature)}`;
    };
    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorize = await fx.handler(
      get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.client_id,
          redirect_uri: "https://rp.test/cb",
          scope: "openid",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "S256",
        },
        { sessionId: userSid },
      ),
    );
    const token = (dpop?: string) =>
      fx.handler(
        new Request("http://idp.test/oauth2/token", {
          method: "POST",
          headers: {
            ...FIXTURE_CLIENT_HEADERS,
            "content-type": "application/x-www-form-urlencoded",
            ...definedKeys({ dpop }),
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code: searchParam(locationOf(authorize), "code"),
            redirect_uri: "https://rp.test/cb",
            code_verifier: pkce.codeVerifier,
            client_id: client.client_id,
          }).toString(),
        }),
      );
    const tokenProof = () => dpopProof({ htm: "POST", htu: `${ISSUER}/oauth2/token` });
    // No proof, and two proofs, are refused before the code is spent.
    const refusals = [await token(), await token(`${tokenProof()}, ${tokenProof()}`)];
    expect(refusals.map((res) => res.status)).toEqual([400, 400]);
    const errors = await Promise.all(refusals.map((res) => jsonBody(res, OAuthErrorBody)));
    expect(errors.map((body) => body.error)).toEqual(["invalid_dpop_proof", "invalid_dpop_proof"]);
    const issued = await token(tokenProof());
    expect(issued.status).toBe(200);
    const tokens = await jsonBody(
      issued,
      Schema.Struct({ access_token: Schema.String, token_type: Schema.String }),
    );
    expect(tokens.token_type).toBe("DPoP");

    const ath = Base64Url.encode(
      await Effect.runPromise(
        Effect.flatMap(Digest.Digest, (digest) =>
          digest.digest(Digest.sha256, new TextEncoder().encode(tokens.access_token)),
        ).pipe(Effect.provide(testCryptoLayer)),
      ),
    );
    const userinfo = (authorization: string, dpop?: string) =>
      fx.handler(
        new Request("http://idp.test/oauth2/userinfo", {
          headers: { authorization, ...definedKeys({ dpop }) },
        }),
      );
    expect((await userinfo(`Bearer ${tokens.access_token}`)).status).toBe(401);
    const claims = await userinfo(
      `DPoP ${tokens.access_token}`,
      dpopProof({ htm: "GET", htu: `${ISSUER}/oauth2/userinfo`, ath }),
    );
    expect(claims.status).toBe(200);
    expect(claims.headers.get("cache-control")).toBe("no-store");
  });

  it("restricts a token to the resource its authorization named (RFC 8707)", async () => {
    const mcp = "https://mcp.test/mcp";
    const fx = makeHttpFixture({
      dynamicRegistration: { skipConsent: true },
      resources: [mcp, "https://other.test/api"],
    });
    const userSid = fx.makeSession(fx.seedUser("resource@idp.test"));
    const client = await jsonBody(
      await fx.handler(
        post("/register", {
          redirect_uris: ["https://rp.test/cb"],
          token_endpoint_auth_method: "none",
          scope: "openid",
        }),
      ),
      RegistrationResponse,
    );
    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorize = (resource: string) =>
      fx.handler(
        get(
          "/oauth2/authorize",
          {
            response_type: "code",
            client_id: client.client_id,
            redirect_uri: "https://rp.test/cb",
            scope: "openid",
            code_challenge: pkce.codeChallenge,
            code_challenge_method: "S256",
            resource,
          },
          { sessionId: userSid },
        ),
      );
    expect(searchParam(locationOf(await authorize("https://unknown.test/")), "error")).toBe(
      "invalid_target",
    );
    const code = searchParam(locationOf(await authorize(mcp)), "code");
    const token = (resource?: string) =>
      fx.handler(
        new Request("http://idp.test/oauth2/token", {
          method: "POST",
          headers: {
            ...FIXTURE_CLIENT_HEADERS,
            "content-type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({
            grant_type: "authorization_code",
            code,
            redirect_uri: "https://rp.test/cb",
            code_verifier: pkce.codeVerifier,
            client_id: client.client_id,
            ...definedKeys({ resource }),
          }).toString(),
        }),
      );
    const moved = await token("https://other.test/api");
    expect(moved.status).toBe(400);
    expect((await jsonBody(moved, OAuthErrorBody)).error).toBe("invalid_target");
    const issued = await token();
    expect(issued.status).toBe(200);
    const tokens = await jsonBody(issued, Schema.Struct({ access_token: Schema.String }));
    expect(
      (await fx.handler(get("/oauth2/userinfo", {}, { bearer: tokens.access_token }))).status,
    ).toBe(401);
  });

  it("introspects a token for a protected resource in another process (RFC 7662)", async () => {
    const mcp = "https://mcp.test/mcp";
    const rs = { clientId: "mcp-rs", secret: "mcp-resource-server-secret-0123" };
    const fx = makeHttpFixture({
      dynamicRegistration: { skipConsent: true },
      resources: [mcp],
      trustedClients: [
        {
          clientId: rs.clientId,
          clientSecret: Redacted.make(rs.secret),
          name: "MCP",
          redirectUris: ["https://mcp.test/unused"],
        },
      ],
      introspection: { clients: [rs.clientId] },
    });
    const userId = fx.seedUser("introspect@idp.test");
    const userSid = fx.makeSession(userId);
    const client = await jsonBody(
      await fx.handler(
        post("/register", {
          redirect_uris: ["https://rp.test/cb"],
          token_endpoint_auth_method: "none",
          scope: "openid",
        }),
      ),
      RegistrationResponse,
    );
    const pkce = await Effect.runPromise(generatePKCE.pipe(Effect.provide(testCryptoLayer)));
    const authorize = await fx.handler(
      get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.client_id,
          redirect_uri: "https://rp.test/cb",
          scope: "openid",
          code_challenge: pkce.codeChallenge,
          code_challenge_method: "S256",
          resource: mcp,
        },
        { sessionId: userSid },
      ),
    );
    const tokens = await jsonBody(
      await fx.handler(
        post("/oauth2/token", {
          grant_type: "authorization_code",
          code: searchParam(locationOf(authorize), "code"),
          redirect_uri: "https://rp.test/cb",
          code_verifier: pkce.codeVerifier,
          client_id: client.client_id,
        }),
      ),
      Schema.Struct({ access_token: Schema.String }),
    );

    const introspect = (form: Record<string, string>) =>
      fx.handler(post("/oauth2/introspect", form));
    const Answer = Schema.Struct({
      active: Schema.Boolean,
      sub: Schema.optional(Schema.String),
      aud: Schema.optional(Schema.String),
      token_type: Schema.optional(Schema.String),
    });
    const caller = { client_id: rs.clientId, client_secret: rs.secret };
    const answered = await introspect({ token: tokens.access_token, ...caller });
    expect(answered.status).toBe(200);
    expect(answered.headers.get("cache-control")).toBe("no-store");
    expect(await jsonBody(answered, Answer)).toEqual({
      active: true,
      sub: userId,
      aud: mcp,
      token_type: "Bearer",
    });
    // The token's own client is not a listed caller.
    const refused = await introspect({ token: tokens.access_token, client_id: client.client_id });
    expect(refused.status).toBe(401);
    expect((await jsonBody(refused, OAuthErrorBody)).error).toBe("invalid_client");
    // `resource` without the request it answers is malformed.
    const partial = await introspect({ token: tokens.access_token, ...caller, resource: mcp });
    expect((await jsonBody(partial, OAuthErrorBody)).error).toBe("invalid_request");

    // The remote verifier: over the handler, as over a service binding.
    const verifier = ResourceServer.AccessTokenVerifier.layerIntrospection({
      endpoint: "http://idp.test/oauth2/introspect",
      clientId: rs.clientId,
      clientSecret: Redacted.make(rs.secret),
    }).pipe(
      Layer.provide(FetchHttpClient.layer),
      Layer.provide(
        // A service binding sets no client address.
        Layer.succeed(FetchHttpClient.Fetch, (input, init) => fx.handler(new Request(input, init))),
      ),
    );
    const verify = (resource: string) =>
      Effect.runPromise(
        Effect.flatMap(ResourceServer.AccessTokenVerifier, (value) =>
          value.verify(tokens.access_token, { resource, method: "POST", url: resource }),
        ).pipe(
          Effect.match({
            onSuccess: (accepted) => Option.getOrElse(accepted.userId, () => "no user"),
            onFailure: (entry) => entry._tag,
          }),
          Effect.provide(verifier),
        ),
      );
    expect(await verify(mcp)).toBe(userId);

    // Revoked at the authorization server: refused by the next request at once.
    const revoked = await fx.handler(
      post("/oauth2/revoke", { token: tokens.access_token, client_id: client.client_id }),
    );
    expect(revoked.status).toBe(200);
    expect(await verify(mcp)).toBe("InvalidAccessToken");
    expect(
      await jsonBody(await introspect({ token: tokens.access_token, ...caller }), Answer),
    ).toEqual({ active: false });
  });

  it("limits only the introspection calls with wrong credentials, by address", async () => {
    const rs = { clientId: "mcp-rs", secret: "mcp-resource-server-secret-0123" };
    const fx = makeHttpFixture({
      trustedClients: [
        {
          clientId: rs.clientId,
          clientSecret: Redacted.make(rs.secret),
          name: "MCP",
          redirectUris: ["https://mcp.test/unused"],
        },
      ],
      introspection: { clients: [rs.clientId] },
    });
    // The default rules.
    const { handler } = HttpServer.make({
      services: fx.servicesWithRateLimiter,
      trustedProxy: ClientIP.cloudflare,
    });
    const statuses = async (count: number, secret: string, headers: Record<string, string> = {}) =>
      Array.dedupe(
        await Promise.all(
          Array.makeBy(count, async () => {
            const request = new Request("http://idp.test/oauth2/introspect", {
              method: "POST",
              headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
              body: new URLSearchParams({
                token: "unknown",
                client_id: rs.clientId,
                client_secret: secret,
              }).toString(),
            });
            return (await handler(request)).status;
          }),
        ),
      );
    const address = { "cf-connecting-ip": "203.0.113.60" };
    expect(await statuses(70, rs.secret, address)).toEqual([200]);
    expect(await statuses(60, "wrong", address)).toEqual([401]);
    expect(await statuses(1, "wrong", address)).toEqual([429]);
    // Over a service binding there is no address to count by.
    expect(await statuses(70, rs.secret)).toEqual([200]);
  });

  it.effect("registers an MCP client and runs authorization_code + PKCE S256 to a token", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({ dynamicRegistration: { skipConsent: true } });
      const userId = fx.seedUser("mcp-user@idp.test");
      const userSid = fx.makeSession(userId);

      // 1. Dynamic registration: a public client, no credentials of any kind.
      //    Unknown members (client_uri, logo_uri, ...) are ignored, not rejected.
      const registered = yield* Effect.promise(() =>
        fx.handler(
          post("/register", {
            redirect_uris: [MCP_REDIRECT],
            token_endpoint_auth_method: "none",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            client_name: "Example MCP Client",
            scope: "openid profile email offline_access",
            client_uri: "https://mcp.example.com",
            logo_uri: "https://mcp.example.com/logo.png",
          }),
        ),
      );
      expect(registered.status).toBe(201);
      expect(registered.headers.get("cache-control")).toBe("no-store");
      const client = yield* Effect.promise(() => jsonBody(registered, RegistrationResponse));
      expect(client.client_id).toBeTruthy();
      expect(client.client_secret).toBeUndefined();
      expect(client.token_endpoint_auth_method).toBe("none");
      expect(client.client_name).toBe("Example MCP Client");
      expect(client.redirect_uris).toEqual([MCP_REDIRECT]);
      expect(client.grant_types).toEqual(["authorization_code", "refresh_token"]);
      expect(client.registration_access_token).toBeTruthy();
      expect(client.registration_client_uri).toBe(`${ISSUER}/register/${client.client_id}`);
      expect(client.client_id_issued_at).toBeGreaterThan(0);

      // 2. Authorization code with PKCE S256 — no client secret anywhere.
      const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
      const authorize = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: client.client_id,
              redirect_uri: MCP_REDIRECT,
              scope: "openid profile email offline_access",
              state: "mcp-state",
              code_challenge: pkce.codeChallenge,
              code_challenge_method: "S256",
            },
            { sessionId: userSid },
          ),
        ),
      );
      expect(authorize.status).toBe(302);
      const location = locationOf(authorize);
      expect(location.origin + location.pathname).toBe(MCP_REDIRECT);
      expect(location.searchParams.get("state")).toBe("mcp-state");
      const code = searchParam(location, "code");

      // 3. Token exchange: public client authenticates with the PKCE verifier.
      const tokenRes = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "authorization_code",
            code,
            redirect_uri: MCP_REDIRECT,
            code_verifier: pkce.codeVerifier,
            client_id: client.client_id,
          }),
        ),
      );
      expect(tokenRes.status).toBe(200);
      // RFC 6749 §5.1: a token response is never stored by a cache.
      expect(tokenRes.headers.get("cache-control")).toBe("no-store");
      const tokens = yield* Effect.promise(() =>
        jsonBody(
          tokenRes,
          Schema.Struct({
            access_token: Schema.String,
            token_type: Schema.String,
            refresh_token: Schema.String,
            id_token: Schema.String,
            scope: Schema.String,
          }),
        ),
      );
      expect(tokens.token_type).toBe("Bearer");
      expect(tokens.id_token).toBeTruthy();
      expect(tokens.scope).toBe("openid profile email offline_access");

      // The access token resolves the user's claims.
      const userinfo = yield* Effect.promise(() =>
        fx.handler(get("/oauth2/userinfo", {}, { bearer: tokens.access_token })),
      );
      expect(userinfo.status).toBe(200);
      expect((yield* Effect.promise(() => jsonBody(userinfo, JsonFields)))["sub"]).toBe(userId);

      // 4. The registered refresh_token grant works too.
      const refreshed = yield* Effect.promise(() =>
        fx.handler(
          post("/oauth2/token", {
            grant_type: "refresh_token",
            refresh_token: tokens.refresh_token,
            client_id: client.client_id,
          }),
        ),
      );
      expect(refreshed.status).toBe(200);
    }),
  );

  it.effect("refuses a public client that omits PKCE", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({ dynamicRegistration: { skipConsent: true } });
      const userSid = fx.makeSession(fx.seedUser("nopkce@idp.test"));

      const registered = yield* Effect.promise(() =>
        fx.handler(
          post("/register", {
            redirect_uris: [MCP_REDIRECT],
            token_endpoint_auth_method: "none",
          }),
        ),
      );
      const client = yield* Effect.promise(() => jsonBody(registered, RegistrationResponse));

      const authorize = yield* Effect.promise(() =>
        fx.handler(
          get(
            "/oauth2/authorize",
            {
              response_type: "code",
              client_id: client.client_id,
              redirect_uri: MCP_REDIRECT,
              scope: "openid",
            },
            { sessionId: userSid },
          ),
        ),
      );
      expect(authorize.status).toBe(302);
      expect(locationOf(authorize).searchParams.get("error")).toBe("invalid_request");
    }),
  );

  it.effect("answers metadata failures with an RFC 7591 error body", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({ dynamicRegistration: {} });

      const badRedirect = yield* Effect.promise(() =>
        fx.handler(post("/register", { redirect_uris: ["http://evil.test/cb"] })),
      );
      expect(badRedirect.status).toBe(400);
      const body = yield* Effect.promise(() =>
        jsonBody(
          badRedirect,
          Schema.Struct({ error: Schema.String, error_description: Schema.String }),
        ),
      );
      expect(body.error).toBe("invalid_redirect_uri");
      expect(body.error_description).toContain("http://evil.test/cb");

      const badGrant = yield* Effect.promise(() =>
        fx.handler(
          post("/register", {
            redirect_uris: ["https://rp.test/cb"],
            grant_types: ["client_credentials"],
          }),
        ),
      );
      expect(badGrant.status).toBe(400);
      expect(
        (yield* Effect.promise(() => jsonBody(badGrant, Schema.Struct({ error: Schema.String }))))
          .error,
      ).toBe("invalid_client_metadata");
    }),
  );

  it.effect("requires the initial access token as a bearer credential when configured", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({
        dynamicRegistration: { initialAccessToken: Redacted.make("iat-secret") },
      });
      const body = { redirect_uris: ["https://rp.test/cb"], token_endpoint_auth_method: "none" };

      const anonymous = yield* Effect.promise(() => fx.handler(post("/register", body)));
      expect(anonymous.status).toBe(401);
      expect(
        (yield* Effect.promise(() => jsonBody(anonymous, Schema.Struct({ code: Schema.String }))))
          .code,
      ).toBe("invalid_token");

      const wrong = yield* Effect.promise(() =>
        fx.handler(jsonRequest("POST", "/register", Option.some(body), "nope")),
      );
      expect(wrong.status).toBe(401);

      const ok = yield* Effect.promise(() =>
        fx.handler(jsonRequest("POST", "/register", Option.some(body), "iat-secret")),
      );
      expect(ok.status).toBe(201);
    }),
  );

  it.effect("answers 403 when the registration policy refuses the caller", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({
        dynamicRegistration: {
          policy: (metadata) =>
            Effect.succeed(
              metadata.clientName === "Allowed"
                ? true
                : {
                    allow: false,
                    error: "access_denied",
                    errorDescription: "Not on the allowlist",
                  },
            ),
        },
      });

      const denied = yield* Effect.promise(() =>
        fx.handler(
          post("/register", { redirect_uris: ["https://rp.test/cb"], client_name: "Other" }),
        ),
      );
      expect(denied.status).toBe(403);
      expect(
        (yield* Effect.promise(() => jsonBody(denied, Schema.Struct({ code: Schema.String }))))
          .code,
      ).toBe("access_denied");

      const allowed = yield* Effect.promise(() =>
        fx.handler(
          post("/register", { redirect_uris: ["https://rp.test/cb"], client_name: "Allowed" }),
        ),
      );
      expect(allowed.status).toBe(201);
    }),
  );

  it.effect("serves the RFC 7592 management endpoints behind the registration access token", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({ dynamicRegistration: {} });
      const registered = yield* Effect.promise(() =>
        fx.handler(
          post("/register", {
            redirect_uris: [MCP_REDIRECT],
            token_endpoint_auth_method: "none",
            client_name: "Managed",
          }),
        ),
      );
      const client = yield* Effect.promise(() => jsonBody(registered, RegistrationResponse));
      const rat = client.registration_access_token;
      assert(rat !== undefined, "registration returns an access token");
      const path = `/register/${client.client_id}`;

      // Read.
      const read = yield* Effect.promise(() => fx.handler(get(path, {}, { bearer: rat })));
      expect(read.status).toBe(200);
      const readBody = yield* Effect.promise(() => jsonBody(read, RegistrationResponse));
      expect(readBody.client_name).toBe("Managed");
      // Neither one-time credential is recoverable after registration.
      expect(readBody.client_secret).toBeUndefined();
      expect(readBody.registration_access_token).toBeUndefined();

      // No token at all, and a wrong token.
      expect((yield* Effect.promise(() => fx.handler(get(path)))).status).toBe(401);
      expect(
        (yield* Effect.promise(() => fx.handler(get(path, {}, { bearer: "wrong" })))).status,
      ).toBe(401);
      // An unknown client is indistinguishable from a bad token.
      expect(
        (yield* Effect.promise(() => fx.handler(get("/register/nope", {}, { bearer: rat }))))
          .status,
      ).toBe(401);

      // Update.
      const updated = yield* Effect.promise(() =>
        fx.handler(
          jsonRequest(
            "PUT",
            path,
            Option.some({
              redirect_uris: [MCP_REDIRECT, "https://rp.test/cb"],
              token_endpoint_auth_method: "none",
              client_name: "Managed v2",
            }),
            rat,
          ),
        ),
      );
      expect(updated.status).toBe(200);
      const updatedBody = yield* Effect.promise(() => jsonBody(updated, RegistrationResponse));
      expect(updatedBody.client_name).toBe("Managed v2");
      expect(updatedBody.redirect_uris).toEqual([MCP_REDIRECT, "https://rp.test/cb"]);

      // A rejected update keeps the RFC error shape.
      const badUpdate = yield* Effect.promise(() =>
        fx.handler(
          jsonRequest("PUT", path, Option.some({ redirect_uris: ["http://evil.test/cb"] }), rat),
        ),
      );
      expect(badUpdate.status).toBe(400);
      expect(
        (yield* Effect.promise(() => jsonBody(badUpdate, Schema.Struct({ error: Schema.String }))))
          .error,
      ).toBe("invalid_redirect_uri");

      // Delete, after which the registration is gone.
      const deleted = yield* Effect.promise(() =>
        fx.handler(jsonRequest("DELETE", path, Option.none(), rat)),
      );
      expect(deleted.status).toBe(204);
      expect((yield* Effect.promise(() => fx.handler(get(path, {}, { bearer: rat })))).status).toBe(
        401,
      );
    }),
  );

  it.effect("404s the registration endpoints until dynamic registration is configured", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const register = yield* Effect.promise(() =>
        fx.handler(post("/register", { redirect_uris: ["https://rp.test/cb"] })),
      );
      expect(register.status).toBe(404);

      // Management can be switched off on its own.
      const noManagement = makeHttpFixture({ dynamicRegistration: { management: false } });
      const registered = yield* Effect.promise(() =>
        noManagement.handler(post("/register", { redirect_uris: ["https://rp.test/cb"] })),
      );
      expect(registered.status).toBe(201);
      const client = yield* Effect.promise(() => jsonBody(registered, RegistrationResponse));
      const rat = client.registration_access_token;
      assert(rat !== undefined, "registration returns an access token");
      const read = yield* Effect.promise(() =>
        noManagement.handler(get(`/register/${client.client_id}`, {}, { bearer: rat })),
      );
      expect(read.status).toBe(404);
    }),
  );

  it("serves RFC 8414 authorization server metadata pointing at the registration endpoint", async () => {
    const withoutDCR = makeHttpFixture();
    const base = await withoutDCR.handler(get("/.well-known/oauth-authorization-server"));
    expect(base.status).toBe(200);
    const baseDoc = await jsonBody(base, JsonFields);
    expect(baseDoc["issuer"]).toBe(ISSUER);
    expect(baseDoc["authorization_endpoint"]).toBe(`${ISSUER}/oauth2/authorize`);
    expect(baseDoc["token_endpoint"]).toBe(`${ISSUER}/oauth2/token`);
    expect(baseDoc["jwks_uri"]).toBe(`${ISSUER}/.well-known/jwks.json`);
    expect(baseDoc["code_challenge_methods_supported"]).toEqual(["S256"]);
    expect(baseDoc["authorization_response_iss_parameter_supported"]).toBe(true);
    expect(baseDoc["grant_types_supported"]).toEqual([
      "authorization_code",
      "refresh_token",
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange",
    ]);
    expect(baseDoc["response_types_supported"]).toEqual(["code"]);
    expect(baseDoc["token_endpoint_auth_methods_supported"]).toEqual([
      "client_secret_basic",
      "client_secret_post",
      "none",
    ]);
    // The OAuth document carries no OIDC-only members.
    expect(baseDoc["claims_supported"]).toBeUndefined();
    expect(baseDoc["registration_endpoint"]).toBeUndefined();

    // With DCR on, both documents advertise the RFC 7591 endpoint.
    const withDCR = makeHttpFixture({ dynamicRegistration: {} });
    const doc = await jsonBody(
      await withDCR.handler(get("/.well-known/oauth-authorization-server")),
      JsonFields,
    );
    expect(doc["registration_endpoint"]).toBe(`${ISSUER}/register`);
    const oidcDoc = await jsonBody(
      await withDCR.handler(get("/.well-known/openid-configuration")),
      JsonFields,
    );
    expect(oidcDoc["registration_endpoint"]).toBe(`${ISSUER}/register`);
    expect(oidcDoc["userinfo_endpoint"]).toBe(`${ISSUER}/oauth2/userinfo`);
    expect(oidcDoc["claims_supported"]).toBeDefined();

    // 404 while the provider itself is absent.
    expect(
      (await withoutDCR.handlerWithoutOidc(get("/.well-known/oauth-authorization-server"))).status,
    ).toBe(404);
  });
});

describe("HTTP OIDC provider: the RFC tier keeps its wire format", () => {
  const REDIRECT = "https://rp.test/cb";

  it("answers OAuth 2.0 / OIDC, RFC 7591 / 7592 and RFC 8414 as their specifications fix", async () => {
    const fx = makeHttpFixture({ dynamicRegistration: {} });
    const userId = fx.seedUser("wire@idp.test");
    const userSid = fx.makeSession(userId);

    // RFC 8414 and OIDC discovery: plain JSON metadata, naming the RFC 7591
    // endpoint (registration is on) and never the JSON:API client registry.
    const documents = await Promise.all(
      ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"].map(
        async (path) =>
          expectSpecJson(await fx.handler(get(path)), "application/json", [
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
            "registration_endpoint",
          ]),
      ),
    );
    expect(documents.map((metadata) => metadata["registration_endpoint"])).toEqual([
      `${ISSUER}/register`,
      `${ISSUER}/register`,
    ]);
    expect(
      documents
        .map((metadata) => encodeJson(metadata))
        .filter((text) => text.includes("oauth-clients")),
    ).toEqual([]);

    // RFC 7517: the key set.
    await expectSpecJson(await fx.handler(get("/.well-known/jwks.json")), "application/json", [
      "keys",
    ]);

    // RFC 7591: a plain JSON request answered by plain JSON metadata (`201`).
    const registered = await fx.handler(
      post("/register", { redirect_uris: [REDIRECT], client_name: "Wire RP" }),
    );
    expect(registered.status).toBe(201);
    const client = Schema.decodeUnknownSync(RegistrationResponse)(
      await expectSpecJson(registered, "application/json", ["client_id", "redirect_uris"]),
    );
    const rat = client.registration_access_token;
    assert(rat !== undefined, "registration returns an access token");
    // Its refusals are RFC 7591 `{ error, error_description }` bodies.
    const refused = await fx.handler(post("/register", { redirect_uris: ["not a url"] }));
    expect(refused.status).toBe(400);
    await expectSpecJson(refused, "application/json", ["error", "error_description"]);

    // RFC 7592: read, replace and delete the registration with its token.
    const read = await fx.handler(get(`/register/${client.client_id}`, {}, { bearer: rat }));
    expect(read.status).toBe(200);
    await expectSpecJson(read, "application/json", ["client_id"]);
    const replaced = await fx.handler(
      jsonRequest(
        "PUT",
        `/register/${client.client_id}`,
        Option.some({
          client_id: client.client_id,
          redirect_uris: [REDIRECT],
          client_name: "Wire RP 2",
        }),
        rat,
      ),
    );
    expect(replaced.status).toBe(200);
    await expectSpecJson(replaced, "application/json", ["client_id", "client_name"]);

    // OAuth 2.0: the authorization endpoint answers a redirect, no document.
    const authorize = await fx.handler(
      get(
        "/oauth2/authorize",
        {
          response_type: "code",
          client_id: client.client_id,
          redirect_uri: REDIRECT,
          scope: "openid",
          state: "s",
        },
        { sessionId: userSid },
      ),
    );
    expect(authorize.status).toBe(302);
    expect(mediaTypeOf(authorize)).not.toEqual(Option.some(JSON_API_MEDIA_TYPE));
    // Registered without skipConsent, so the consent page decides; its decision
    // answers plain JSON naming where to send the browser.
    const consentCode = searchParam(locationOf(authorize), "consent_code");
    const consent = await fx.handler(
      post("/oauth2/consent", { consentCode, accept: true }, userSid),
    );
    expect(consent.status).toBe(200);
    const { redirectTo } = Schema.decodeUnknownSync(Schema.Struct({ redirectTo: Schema.String }))(
      await expectSpecJson(consent, "application/json", ["redirectTo"]),
    );
    const code = searchParam(new URL(redirectTo), "code");

    // The token endpoint takes RFC 6749's form encoding and answers plain JSON.
    const token = await fx.handler(
      new Request("http://idp.test/oauth2/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT,
          client_id: client.client_id,
          ...(client.client_secret !== undefined && { client_secret: client.client_secret }),
        }).toString(),
      }),
    );
    expect(token.status).toBe(200);
    const tokens = await expectSpecJson(token, "application/json", ["access_token", "token_type"]);
    const accessToken = Schema.decodeUnknownSync(Schema.String)(tokens["access_token"]);

    // UserInfo: the claims as a plain JSON object.
    const userinfo = await expectSpecJson(
      await fx.handler(get("/oauth2/userinfo", {}, { bearer: accessToken })),
      "application/json",
      ["sub"],
    );
    expect(userinfo["sub"]).toBe(userId);

    // RFC 7592 delete answers `204` with no body at all.
    const deleted = await fx.handler(
      jsonRequest("DELETE", `/register/${client.client_id}`, Option.none(), rat),
    );
    expect(deleted.status).toBe(204);
    expect(await deleted.text()).toBe("");
  });
});

// An anonymous RFC 7591 registration: POST /register, no initial access token.
const register = (headers: Record<string, string> = {}): Request =>
  new Request("http://idp.test/register", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: encodeJson({
      redirect_uris: ["http://127.0.0.1:9876/callback"],
      token_endpoint_auth_method: "none",
      client_name: "MCP Client",
    }),
  });

// The registration limit keys on the ClientIP that Http.make resolves from
// its trustedProxy, so Http.make checks that source, and the app fails to
// start rather than refuse every registration.
const make = () => makeHttpFixture({ dynamicRegistration: {}, declareRegistrationAddress: false });

describe("HTTP dynamic registration and the per-IP limit", () => {
  it("throws from Http.make when registration is enabled with no RateLimiter in services", () => {
    // Registration needs its limit to run, so the app fails to start rather than
    // serve registrations with the limit silently off.
    expect(() => makeHttpFixture({ dynamicRegistration: {}, rateLimit: false })).toThrow(
      RateLimiterConfigError,
    );
    expect(() => makeHttpFixture({ dynamicRegistration: {}, rateLimit: false })).toThrow(
      /the dynamic client registration limit \(POST \/register\) configured with no RateLimiter/,
    );
  });

  it("throws ClientAddressConfigError from Http.make when registration has no address source", () => {
    expect(make).toThrow(ClientAddressConfigError);
    expect(make).toThrow(REGISTRATION_ADDRESS_ERROR);
  });

  it.effect(
    "rejects Http.makeAsync with ClientAddressConfigError when registration has no address source and services build asynchronously",
    () =>
      Effect.gen(function* () {
        // With an asynchronous build step, the check runs only after Http.make
        // returns, so make cannot throw it: every request rejects with it.
        const fx = makeHttpFixture({
          dynamicRegistration: {},
          declareRegistrationAddress: false,
          connectAsynchronously: true,
        });
        yield* Effect.promise(() =>
          expect(fx.handler(new Request("http://localhost/session"))).rejects.toThrow(
            ClientAddressConfigError,
          ),
        );
        // makeAsync waits for the build, so the app fails to start instead.
        const constructed = HttpServer.makeAsync({
          services: fx.servicesWithRateLimiter,
          cookie: { secure: false },
          ipRateLimit: false,
        });
        yield* Effect.promise(() => expect(constructed).rejects.toThrow(ClientAddressConfigError));
        yield* Effect.promise(() =>
          expect(constructed).rejects.toThrow(REGISTRATION_ADDRESS_ERROR),
        );
      }),
  );

  it.effect(
    "refuses registrations with 429 outside Http.make when no RateLimiter is in scope",
    () =>
      Effect.gen(function* () {
        const fx = makeHttpFixture({ dynamicRegistration: {}, rateLimit: true });
        const handler = handBuiltHandler(fx.servicesWithoutRateLimiter);

        const res = yield* Effect.promise(() =>
          handler(register({ "cf-connecting-ip": "203.0.113.9" })),
        );

        expect(res.status).toBe(429);
        expect(yield* Effect.promise(() => res.json())).toMatchObject({
          message: "No RateLimiter in services; this request cannot be rate limited",
        });
      }),
  );

  it.effect("refuses registrations with 429 outside Http.make when no ClientIP is in scope", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({ dynamicRegistration: {}, rateLimit: true });
      const handler = handBuiltHandler(fx.servicesWithRateLimiter);

      const res = yield* Effect.promise(() =>
        handler(register({ "cf-connecting-ip": "203.0.113.9" })),
      );

      expect(res.status).toBe(429);
      expect(yield* Effect.promise(() => res.json())).toMatchObject({
        message: "Client address unavailable; this request cannot be rate limited",
      });
      expect([...fx.rateLimitKeys]).toEqual([]);
    }),
  );

  it.effect(
    "refuses a registration with no client address and never keys it under a shared bucket",
    () =>
      Effect.gen(function* () {
        const fx = makeHttpFixture({ dynamicRegistration: {}, rateLimit: true });

        const res = yield* Effect.promise(() => fx.handler(register()));

        expect(res.status).toBe(429);
        expect([...fx.rateLimitKeys]).toEqual([]);
      }),
  );

  it.effect("keys the registration limit by the resolved client address", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture({
        dynamicRegistration: {},
        rateLimit: true,
        trustedProxy: ClientIP.cloudflare,
      });

      const res = yield* Effect.promise(() =>
        fx.handler(register({ "cf-connecting-ip": "203.0.113.9" })),
      );

      expect(res.status).toBe(201);
      expect(MutableHashSet.has(fx.rateLimitKeys, "oidc-register:203.0.113.9")).toBe(true);
      expect([...fx.rateLimitKeys].some((key) => key.includes("unknown"))).toBe(false);
    }),
  );

  it.effect(
    "refuses a registration whose forwarded address is unusable, without a shared bucket",
    () =>
      Effect.gen(function* () {
        const fx = makeHttpFixture({
          dynamicRegistration: {},
          rateLimit: true,
          trustedProxy: ClientIP.cloudflare,
        });

        const res = yield* Effect.promise(() =>
          fx.handler(register({ "cf-connecting-ip": "203.0.113.9, 198.51.100.1" })),
        );

        expect(res.status).toBe(429);
        expect([...fx.rateLimitKeys]).toEqual([]);
      }),
  );
});

/** `PATCH /oauth-clients/:id` with `attributes`. */
const patch = (clientId: string, attributes: Schema.Json, sessionId?: string): Request =>
  apiRequest(
    "PATCH",
    `/oauth-clients/${clientId}`,
    Option.some({ data: { type: "oauth-clients", id: clientId, attributes } }),
    sessionId,
  );

const registerClient = async (fx: ReturnType<typeof makeHttpFixture>, adminSid: string) => {
  const registered = await fx.handler(
    registerClientRequest({ name: "RP", redirectUris: ["https://rp.test/cb"] }, adminSid),
  );
  expect(registered.status).toBe(201);
  const { client } = await registeredClient(registered);
  return client.clientId;
};

describe("HTTP OIDC client administration: /oauth-clients", () => {
  /** One `oauth-clients` resource, read for what these tests check. */
  const ClientResource = Schema.Struct({
    id: Schema.String,
    attributes: Schema.Struct({
      name: Schema.String,
      redirectUris: Schema.Array(Schema.String),
      clientType: Schema.Literals(["web", "native"]),
      skipConsent: Schema.Boolean,
      disabled: Schema.Boolean,
    }),
  });

  const ClientDocument = Schema.Struct({ data: ClientResource });

  it.effect("lets an admin update every field of a registered client", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const clientId = yield* Effect.promise(() => registerClient(fx, adminSid));

      const res = yield* Effect.promise(() =>
        fx.handler(
          patch(
            clientId,
            {
              name: "Renamed RP",
              redirectUris: ["https://rp.test/other"],
              skipConsent: true,
              disabled: true,
              metadata: { team: "core" },
            },
            adminSid,
          ),
        ),
      );
      expect(res.status).toBe(200);
      const { data } = yield* Effect.promise(() => jsonBody(res, ClientDocument));
      expect(data).toMatchObject({
        id: clientId,
        attributes: {
          name: "Renamed RP",
          redirectUris: ["https://rp.test/other"],
          clientType: "web",
          skipConsent: true,
          disabled: true,
        },
      });
    }),
  );

  it.effect("keeps the client's fields when the update names none", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const clientId = yield* Effect.promise(() => registerClient(fx, adminSid));

      const res = yield* Effect.promise(() => fx.handler(patch(clientId, {}, adminSid)));
      expect(res.status).toBe(200);
      const { data } = yield* Effect.promise(() => jsonBody(res, ClientDocument));
      expect(data.attributes).toMatchObject({ name: "RP", redirectUris: ["https://rp.test/cb"] });
    }),
  );

  it.effect("answers 400 for an unknown client", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      expect(
        (yield* Effect.promise(() => fx.handler(patch("nope", { name: "x" }, adminSid)))).status,
      ).toBe(400);
      const deleted = yield* Effect.promise(() =>
        fx.handler(apiRequest("DELETE", "/oauth-clients/nope", Option.none(), adminSid)),
      );
      expect(deleted.status).toBe(400);
    }),
  );

  it.effect("refuses a non-admin with 403 and an anonymous caller with 401", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const clientId = yield* Effect.promise(() => registerClient(fx, adminSid));
      const userSid = fx.makeSession(fx.seedUser("pleb@idp.test"));

      expect(
        (yield* Effect.promise(() => fx.handler(patch(clientId, { name: "x" }, userSid)))).status,
      ).toBe(403);
      expect((yield* Effect.promise(() => fx.handler(patch(clientId, { name: "x" })))).status).toBe(
        401,
      );
      const listed = yield* Effect.promise(() =>
        fx.handler(apiRequest("GET", "/oauth-clients", Option.none(), userSid)),
      );
      expect(listed.status).toBe(403);
    }),
  );

  it.effect("lists and deletes clients, a public client registering without a secret", () =>
    Effect.gen(function* () {
      const fx = makeHttpFixture();
      const adminSid = fx.makeSession(fx.seedUser("admin@idp.test", { role: "admin" }));
      const native = yield* Effect.promise(() =>
        fx.handler(
          registerClientRequest(
            { name: "CLI", redirectUris: ["http://127.0.0.1/cb"], clientType: "native" },
            adminSid,
          ),
        ),
      );
      expect(native.status).toBe(201);
      const created = yield* Effect.promise(() =>
        jsonBody(
          native,
          Schema.Struct({
            data: ClientResource,
            meta: Schema.optionalKey(
              Schema.Struct({ clientSecret: Schema.optionalKey(Schema.String) }),
            ),
          }),
        ),
      );
      expect(created.data.attributes.clientType).toBe("native");
      expect(created.meta?.clientSecret).toBeUndefined();

      const listed = yield* Effect.promise(() =>
        fx.handler(apiRequest("GET", "/oauth-clients", Option.none(), adminSid)),
      );
      expect(listed.status).toBe(200);
      const list = yield* Effect.promise(() =>
        jsonBody(listed, Schema.Struct({ data: Schema.Array(ClientResource) })),
      );
      expect(list.data.map((client) => client.id)).toContain(created.data.id);

      const deleted = yield* Effect.promise(() =>
        fx.handler(
          apiRequest("DELETE", `/oauth-clients/${created.data.id}`, Option.none(), adminSid),
        ),
      );
      expect(deleted.status).toBe(204);
    }),
  );
});
