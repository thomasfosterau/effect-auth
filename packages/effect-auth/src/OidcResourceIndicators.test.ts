import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Exit from "effect/Exit";
import {
  exchange,
  exchangeCode,
  oidcProvider,
  outcome,
  registerClient,
  type Service,
  user,
} from "./testing/OidcProviderFixture.ts";
import { expectDieTag } from "./testing/ResultAssertions.ts";

const MCP = "https://mcp.test/mcp";
const OTHER = "https://other.test/api";

const mcpProvider = (): Service =>
  oidcProvider({
    config: { resources: [{ uri: MCP, scopes: ["site:read", "site:write"] }, OTHER] },
  });
const mcpClient = (service: Service) => registerClient(service, { scope: "site:read site:write" });
const resourceRequest = (resource: string) => ({
  resource,
  method: "POST",
  url: resource,
});

const build = (resource: string) =>
  Effect.runSyncExit(Effect.sync(() => oidcProvider({ config: { resources: [resource] } })));

const provider = (): Service => oidcProvider({ config: { resources: [MCP, OTHER] } });

describe("resource indicators (RFC 8707)", () => {
  it("refuses a configured resource that is not an absolute URI", () => {
    expectDieTag(build("/relative"), "OidcProviderConfigError");
    expectDieTag(build("https://mcp.test/#fragment"), "OidcProviderConfigError");
    expect(Exit.isSuccess(build(MCP))).toBe(true);
  });

  it.effect("tells the consent page which resource the token is for", () =>
    Effect.gen(function* () {
      const service = oidcProvider({
        config: {
          resources: [MCP],
          consentPage: "https://idp.test/consent",
          dynamicRegistration: { skipConsent: false },
        },
      });
      const { client } = yield* Effect.promise(() => registerClient(service));
      const { redirect } = yield* exchangeCode(service, client.clientId, {}, { resource: MCP });
      expect(redirect.origin + redirect.pathname).toBe("https://idp.test/consent");
      expect(redirect.searchParams.get("resource")).toBe(MCP);
    }),
  );

  it.live("ignores resource when none is configured", () =>
    Effect.gen(function* () {
      const service = oidcProvider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const tokens = yield* exchange(
        service,
        client.clientId,
        { resource: MCP },
        { resource: MCP },
      );
      expect(yield* Effect.promise(() => outcome(service.userinfo(tokens.accessToken)))).toBe(
        "succeeded",
      );
      expect(
        yield* Effect.promise(() =>
          outcome(service.verifyAccessToken(tokens.accessToken, resourceRequest(MCP))),
        ),
      ).toBe("Unknown resource");
    }),
  );

  it.live("restricts a token to the resource it was asked for", () =>
    Effect.gen(function* () {
      const service = provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const tokens = yield* exchange(service, client.clientId, {}, { resource: MCP });
      const accepted = yield* service.verifyAccessToken(tokens.accessToken, resourceRequest(MCP));
      expect(accepted).toMatchObject({
        userId: Option.some(user.id),
        clientId: client.clientId,
        audience: MCP,
      });
      expect(
        yield* Effect.promise(() =>
          outcome(service.verifyAccessToken(tokens.accessToken, resourceRequest(OTHER))),
        ),
      ).toBe("The access token is for another resource");
      // Userinfo is a resource of its own: it takes only unrestricted tokens.
      expect(yield* Effect.promise(() => outcome(service.userinfo(tokens.accessToken)))).toBe(
        "The access token is for another resource",
      );

      // The refresh keeps the audience, and cannot move it to another resource.
      const refreshToken = tokens.refreshToken;
      assert(refreshToken !== undefined);
      expect(
        yield* Effect.promise(() =>
          outcome(
            service.token({
              grantType: "refresh_token",
              refreshToken,
              clientId: client.clientId,
              resource: OTHER,
            }),
          ),
        ),
      ).toBe("invalid_target");
      const refreshed = yield* service.token({
        grantType: "refresh_token",
        refreshToken,
        clientId: client.clientId,
      });
      expect(
        yield* Effect.promise(() =>
          outcome(service.verifyAccessToken(refreshed.accessToken, resourceRequest(MCP))),
        ),
      ).toBe("succeeded");
    }),
  );

  it.live("takes the resource at the token endpoint, held to the one authorized", () =>
    Effect.gen(function* () {
      const service = provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const named = yield* exchange(service, client.clientId, { resource: OTHER });
      expect(
        yield* Effect.promise(() =>
          outcome(service.verifyAccessToken(named.accessToken, resourceRequest(OTHER))),
        ),
      ).toBe("succeeded");

      // Another resource than the code's is refused before the code is spent.
      const flow = yield* exchangeCode(service, client.clientId, {}, { resource: MCP });
      expect(yield* Effect.promise(() => outcome(flow.token({ resource: OTHER })))).toBe(
        "invalid_target",
      );
      expect(
        yield* Effect.promise(() => outcome(flow.token({ resource: "https://unknown.test/" }))),
      ).toBe("invalid_target");
      expect(yield* Effect.promise(() => outcome(flow.token({ resource: MCP })))).toBe("succeeded");

      // A token asked for no resource is for none.
      const plain = yield* exchange(service, client.clientId, {});
      expect(yield* Effect.promise(() => outcome(service.userinfo(plain.accessToken)))).toBe(
        "succeeded",
      );
      expect(
        yield* Effect.promise(() =>
          outcome(service.verifyAccessToken(plain.accessToken, resourceRequest(MCP))),
        ),
      ).toBe("The access token is for another resource");
    }),
  );

  it.effect("answers an unknown resource at authorization with invalid_target", () =>
    Effect.gen(function* () {
      const service = provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const flow = yield* exchangeCode(
        service,
        client.clientId,
        {},
        { resource: "https://unknown.test/" },
      );
      expect(flow.redirect.searchParams.get("error")).toBe("invalid_target");
    }),
  );

  describe("plain OAuth requests for a resource's scopes", () => {
    it.live("issues a resource token without openid, with no ID token", () =>
      Effect.gen(function* () {
        const service = mcpProvider();
        const { client } = yield* Effect.promise(() => mcpClient(service));
        const tokens = yield* exchange(
          service,
          client.clientId,
          {},
          { scope: "site:read", resource: MCP },
        );
        expect(tokens.idToken).toBeUndefined();
        expect(tokens.scope).toBe("site:read");
        const accepted = yield* service.verifyAccessToken(tokens.accessToken, resourceRequest(MCP));
        expect(accepted).toMatchObject({ audience: MCP, scopes: ["site:read"] });

        // Refreshable without offline_access: the client registered the grant.
        const refreshToken = tokens.refreshToken;
        assert(refreshToken !== undefined);
        const refreshed = yield* service.token({
          grantType: "refresh_token",
          refreshToken,
          clientId: client.clientId,
        });
        expect(refreshed.idToken).toBeUndefined();
        expect(
          yield* Effect.promise(() =>
            outcome(service.verifyAccessToken(refreshed.accessToken, resourceRequest(MCP))),
          ),
        ).toBe("succeeded");
      }),
    );

    it.effect("refuses a resource's scope without that resource", () =>
      Effect.gen(function* () {
        const service = mcpProvider();
        const { client } = yield* Effect.promise(() => mcpClient(service));
        const error = (resource?: string) =>
          exchangeCode(
            service,
            client.clientId,
            {},
            { scope: "site:read", ...(resource !== undefined && { resource }) },
          ).pipe(Effect.map((flow) => flow.redirect.searchParams.get("error")));
        expect(yield* error()).toBe("invalid_scope");
        expect(yield* error(OTHER)).toBe("invalid_scope");
        expect(yield* error(MCP)).toBeNull();
      }),
    );

    it.live("refuses userinfo to a token granted no openid", () =>
      Effect.gen(function* () {
        const service = oidcProvider();
        const { client } = yield* Effect.promise(() =>
          registerClient(service, { scope: "openid profile offline_access" }),
        );
        const tokens = yield* exchange(service, client.clientId, {}, { scope: "profile" });
        expect(tokens.idToken).toBeUndefined();
        expect(yield* Effect.promise(() => outcome(service.userinfo(tokens.accessToken)))).toBe(
          "Invalid or expired access token",
        );
      }),
    );

    it("refuses a resource scope that is also a provider scope", () => {
      const clash = Effect.runSyncExit(
        Effect.sync(() =>
          oidcProvider({ config: { resources: [{ uri: MCP, scopes: ["profile"] }] } }),
        ),
      );
      expectDieTag(clash, "OidcProviderConfigError");
    });

    it("registers a client for a resource's scopes alone", async () => {
      const service = mcpProvider();
      const { client } = await mcpClient(service);
      expect(client.scope).toBe("site:read site:write");
      expect(
        await outcome(
          service.registerDynamicClient({
            redirectUris: ["https://rp.test/cb"],
            tokenEndpointAuthMethod: "none",
            scope: "site:admin",
          }),
        ),
      ).toBe("invalid_client_metadata");
      expect(service.getAuthorizationServerMetadata()["scopes_supported"]).toEqual([
        "openid",
        "profile",
        "email",
        "offline_access",
        "site:read",
        "site:write",
      ]);
    });
  });
});
