import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http";
import { CurrentCredential, CurrentPrincipal } from "../Authorizer.ts";
import * as Entity from "../Entity.ts";
import { OidcProviderService } from "../OidcProvider.ts";
import {
  exchange,
  makeOidcProvider,
  oidcProvider,
  registerClient,
  type Service,
  TOKEN_ENDPOINT,
  user,
} from "../testing/OidcProviderFixture.ts";
import { dpopKey, dpopProof } from "../testing/TestDpop.ts";
import * as ResourceServer from "./ResourceServer.ts";

const MCP = "https://site.test/mcp";
const OTHER = "https://other.test/api";

const config: ResourceServer.ResourceServerConfig = {
  resource: MCP,
  authorizationServers: ["https://idp.test/api/auth"],
  scopesSupported: ["site:read", "site:write"],
  scopeImplications: { "site:write": ["site:read"] },
};

const route = HttpRouter.add(
  "POST",
  "/mcp",
  Effect.gen(function* () {
    const grant = yield* ResourceServer.CurrentAccessGrant;

    return HttpServerResponse.jsonUnsafe({
      userId: Option.getOrUndefined(grant.userId),
      scopes: grant.scopes,
      principal: Entity.formatRef(yield* CurrentPrincipal),
      credentialClass: yield* CurrentCredential,
    });
  }),
);

const app = (
  verifier: Layer.Layer<ResourceServer.AccessTokenVerifier>,
  options: { readonly scopes?: ReadonlyArray<string> } = {},
  settings: ResourceServer.ResourceServerConfig = config,
) =>
  Layer.mergeAll(
    route.pipe(Layer.provide(ResourceServer.middleware(settings, options).layer)),
    ResourceServer.metadataRoutes(settings),
  ).pipe(Layer.provide(verifier));

const call = (
  layer: Layer.Layer<never, never, HttpRouter.HttpRouter>,
  request: Request,
): Effect.Effect<Response> =>
  Effect.acquireUseRelease(
    Effect.sync(() => HttpRouter.toWebHandler(layer, { disableLogger: true })),
    ({ handler }) => Effect.promise(() => handler(request)),
    ({ dispose }) => Effect.promise(dispose),
  );

const post = (headers: Record<string, string> = {}, url = MCP) =>
  new Request(url, { method: "POST", headers });

const grantWith = (scopes: ReadonlyArray<string>) => ({
  userId: Option.some("user-1"),
  act: Option.none(),
  clientId: "client-1",
  scopes,
  audience: MCP,
  expiresAt: DateTime.makeUnsafe("2100-01-01T00:00:00Z"),
});

/** A verifier that accepts `good` with `scopes` and calls anything else expired. */
const stubVerifier = (scopes: ReadonlyArray<string>) =>
  Layer.succeed(ResourceServer.AccessTokenVerifier, {
    verify: (token) =>
      token === "good"
        ? Effect.succeed(grantWith(scopes))
        : Effect.fail(new ResourceServer.InvalidAccessToken({ message: "The token has expired" })),
  });

const providerVerifier = (service: Service) =>
  ResourceServer.AccessTokenVerifier.layerFromProvider.pipe(
    Layer.provide(Layer.succeed(OidcProviderService, service)),
  );

const challengeOf = (response: Response) => response.headers.get("www-authenticate") ?? "";

describe("ResourceServer", () => {
  it.effect("answers a request without a token with a challenge naming the metadata", () =>
    Effect.gen(function* () {
      const response = yield* call(app(stubVerifier([])), post());
      expect(response.status).toBe(401);
      expect(challengeOf(response)).toBe(
        'Bearer resource_metadata="https://site.test/.well-known/oauth-protected-resource/mcp"',
      );
      expect(response.headers.get("cache-control")).toBe("no-store");
    }),
  );

  it.effect("refuses an expired token with invalid_token", () =>
    Effect.gen(function* () {
      const response = yield* call(app(stubVerifier([])), post({ authorization: "Bearer stale" }));
      expect(response.status).toBe(401);
      expect(challengeOf(response)).toContain('error="invalid_token"');
      expect(challengeOf(response)).toContain("resource_metadata=");
    }),
  );

  it.effect("ignores a token in the query string", () =>
    Effect.gen(function* () {
      const response = yield* call(app(stubVerifier([])), post({}, `${MCP}?access_token=good`));
      expect(response.status).toBe(401);
      expect(challengeOf(response)).not.toContain("error=");
    }),
  );

  it.effect("refuses a missing scope with 403 naming every scope needed", () =>
    Effect.gen(function* () {
      const response = yield* call(
        app(stubVerifier(["site:read"]), { scopes: ["site:read", "site:write"] }),
        post({ authorization: "Bearer good" }),
      );
      expect(response.status).toBe(403);
      expect(challengeOf(response)).toContain('error="insufficient_scope"');
      expect(challengeOf(response)).toContain('scope="site:read site:write"');
    }),
  );

  it.effect("passes a scope another scope implies, and provides the grant", () =>
    Effect.gen(function* () {
      const response = yield* call(
        app(stubVerifier(["site:write"]), { scopes: ["site:read"] }),
        post({ authorization: "Bearer good" }),
      );
      expect(response.status).toBe(200);
      expect(yield* Effect.promise(() => response.json())).toEqual({
        userId: "user-1",
        scopes: ["site:write"],
        principal: 'User::"user-1"',
        credentialClass: "machine",
      });
      expect(response.headers.get("cache-control")).toContain("no-store");
    }),
  );

  it.effect("requires DPoP when configured", () =>
    Effect.gen(function* () {
      const response = yield* call(
        app(stubVerifier([]), {}, { ...config, requireDpop: true }),
        post({ authorization: "Bearer good" }),
      );
      expect(response.status).toBe(401);
      expect(challengeOf(response)).toMatch(/^DPoP /);
    }),
  );

  it.effect("takes the host of a proof's URL from the resource, never from the path", () =>
    Effect.gen(function* () {
      const seen: Array<string> = [];
      const recording = Layer.succeed(ResourceServer.AccessTokenVerifier, {
        verify: (_token, { url }) => {
          seen.push(url);
          return Effect.fail(new ResourceServer.InvalidAccessToken({ message: "no" }));
        },
      });
      const request = HttpServerRequest.fromWeb(
        new Request("https://site.test//evil.test/mcp", {
          headers: { authorization: "DPoP good" },
        }),
      );
      yield* Effect.exit(ResourceServer.authenticate(config, request)).pipe(
        Effect.provide(recording),
      );
      expect(seen).toEqual(["https://site.test//evil.test/mcp"]);
    }),
  );

  it.effect("answers a verifier fault with 500, not a challenge", () =>
    Effect.gen(function* () {
      const faulty = Layer.succeed(ResourceServer.AccessTokenVerifier, {
        verify: () => Effect.die("down"),
      });
      const exit = yield* Effect.exit(call(app(faulty), post({ authorization: "Bearer good" })));
      expect(Exit.isSuccess(exit) ? exit.value.status : 500).toBe(500);
    }),
  );

  it.live("accepts the provider's token for this resource and refuses one for another", () =>
    Effect.gen(function* () {
      const service = oidcProvider({ config: { resources: [MCP, OTHER] } });
      const { client } = yield* Effect.promise(() => registerClient(service));
      const mine = yield* exchange(service, client.clientId, {}, { resource: MCP });
      const theirs = yield* exchange(service, client.clientId, {}, { resource: OTHER });
      const layer = app(providerVerifier(service));

      const ok = yield* call(layer, post({ authorization: `Bearer ${mine.accessToken}` }));
      expect(ok.status).toBe(200);
      expect(yield* Effect.promise(() => ok.json())).toMatchObject({ userId: user.id });

      const other = yield* call(layer, post({ authorization: `Bearer ${theirs.accessToken}` }));
      expect(other.status).toBe(401);
      expect(challengeOf(other)).toContain('error="invalid_token"');
    }),
  );

  it.live("accepts a DPoP proof on a request with a query, still checking its path", () =>
    Effect.gen(function* () {
      const service = oidcProvider({ config: { resources: [MCP] }, replayStore: true });
      const { client } = yield* Effect.promise(() => registerClient(service));
      const key = dpopKey();
      const { accessToken } = yield* exchange(
        service,
        client.clientId,
        { dpopProof: dpopProof(key, { htm: "POST", htu: TOKEN_ENDPOINT }) },
        { resource: MCP },
      );
      const layer = app(providerVerifier(service));
      const status = (url: string, htu: string) =>
        call(
          layer,
          post(
            {
              authorization: `DPoP ${accessToken}`,
              dpop: dpopProof(key, { htm: "POST", htu, accessToken }),
            },
            url,
          ),
        ).pipe(Effect.map((response) => response.status));

      expect(yield* status(MCP, MCP)).toBe(200);
      expect(yield* status(`${MCP}?page[limit]=1`, MCP)).toBe(200);
      expect(yield* status(`${MCP}?page[limit]=1`, `${OTHER}?page[limit]=1`)).toBe(401);
      expect(yield* status(`${MCP}?page[limit]=1`, `${MCP}/other`)).toBe(401);
    }),
  );

  it.live("gives a client's own token a machine principal and no user", () =>
    Effect.gen(function* () {
      const service = yield* makeOidcProvider({
        config: {
          resources: [{ uri: MCP, scopes: ["site:read"] }],
          trustedClients: [
            {
              clientId: "nightly-job",
              clientSecret: Redacted.make("nightly-secret"),
              name: "Nightly job",
              redirectUris: [],
              grantTypes: ["client_credentials"],
            },
          ],
        },
      });
      const token = yield* service.token({
        grantType: "client_credentials",
        clientId: "nightly-job",
        clientSecret: "nightly-secret",
        resource: MCP,
        scope: "site:read",
      });
      const response = yield* call(
        app(providerVerifier(service), { scopes: ["site:read"] }),
        post({ authorization: `Bearer ${token.accessToken}` }),
      );
      expect(response.status).toBe(200);
      expect(yield* Effect.promise(() => response.json())).toEqual({
        scopes: ["site:read"],
        principal: 'OidcClient::"nightly-job"',
        credentialClass: "machine",
      });
    }),
  );

  it.effect("serves the metadata at the path-inserted and the bare well-known URL", () =>
    Effect.gen(function* () {
      const layer = app(stubVerifier([]));
      yield* Effect.forEach(
        ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"],
        (path) =>
          Effect.gen(function* () {
            const response = yield* call(layer, new Request(`https://site.test${path}`));
            expect(response.status).toBe(200);
            expect(yield* Effect.promise(() => response.json())).toEqual({
              resource: MCP,
              authorization_servers: ["https://idp.test/api/auth"],
              bearer_methods_supported: ["header"],
              scopes_supported: ["site:read", "site:write"],
            });
          }),
        { concurrency: 1 },
      );
    }),
  );

  it.effect("refuses a resource URI that is not canonical", () =>
    Effect.gen(function* () {
      const exits = yield* Effect.forEach(
        [`${MCP}/`, "http://site.test/mcp", `${MCP}#x`, `${MCP}?a=1`],
        (resource) => Effect.exit(ResourceServer.validateConfig({ ...config, resource })),
        { concurrency: 1 },
      );
      expect(exits.every(Exit.isFailure)).toBe(true);
      expect(Exit.isSuccess(yield* Effect.exit(ResourceServer.validateConfig(config)))).toBe(true);
      expect(ResourceServer.metadataPath("https://site.test")).toBe(
        "/.well-known/oauth-protected-resource",
      );
    }),
  );

  it("follows scope implications transitively", () => {
    const implications = { admin: ["site:write"], "site:write": ["site:read"] };
    expect(ResourceServer.hasScopes(["admin"], ["site:read"], implications)).toBe(true);
    expect(ResourceServer.hasScopes(["site:read"], ["site:write"], implications)).toBe(false);
  });
});
