import { assert, describe, expect, it } from "vite-plus/test";
import * as Effect from "effect/Effect";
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

const MCP = "https://mcp.test/mcp";
const OTHER = "https://other.test/api";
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
    expect(Exit.isFailure(build("/relative"))).toBe(true);
    expect(Exit.isFailure(build("https://mcp.test/#fragment"))).toBe(true);
    expect(Exit.isSuccess(build(MCP))).toBe(true);
  });

  it("ignores resource when none is configured", async () => {
    const service = oidcProvider();
    const { client } = await registerClient(service);
    const tokens = await Effect.runPromise(
      exchange(service, client.clientId, { resource: MCP }, { resource: MCP }),
    );
    expect(await outcome(service.userinfo(tokens.accessToken))).toBe("succeeded");
    expect(await outcome(service.verifyAccessToken(tokens.accessToken, resourceRequest(MCP)))).toBe(
      "Unknown resource",
    );
  });

  it("restricts a token to the resource it was asked for", async () => {
    const service = provider();
    const { client } = await registerClient(service);
    const tokens = await Effect.runPromise(
      exchange(service, client.clientId, {}, { resource: MCP }),
    );
    const accepted = await Effect.runPromise(
      service.verifyAccessToken(tokens.accessToken, resourceRequest(MCP)),
    );
    expect(accepted).toMatchObject({ userId: user.id, clientId: client.clientId, audience: MCP });
    expect(
      await outcome(service.verifyAccessToken(tokens.accessToken, resourceRequest(OTHER))),
    ).toBe("The access token is for another resource");
    // Userinfo is a resource of its own: it takes only unrestricted tokens.
    expect(await outcome(service.userinfo(tokens.accessToken))).toBe(
      "The access token is for another resource",
    );

    // The refresh keeps the audience, and cannot move it to another resource.
    assert(tokens.refreshToken !== undefined);
    expect(
      await outcome(
        service.token({
          grantType: "refresh_token",
          refreshToken: tokens.refreshToken,
          clientId: client.clientId,
          resource: OTHER,
        }),
      ),
    ).toBe("invalid_target");
    const refreshed = await Effect.runPromise(
      service.token({
        grantType: "refresh_token",
        refreshToken: tokens.refreshToken,
        clientId: client.clientId,
      }),
    );
    expect(
      await outcome(service.verifyAccessToken(refreshed.accessToken, resourceRequest(MCP))),
    ).toBe("succeeded");
  });

  it("takes the resource at the token endpoint, held to the one authorized", async () => {
    const service = provider();
    const { client } = await registerClient(service);
    const named = await Effect.runPromise(exchange(service, client.clientId, { resource: OTHER }));
    expect(
      await outcome(service.verifyAccessToken(named.accessToken, resourceRequest(OTHER))),
    ).toBe("succeeded");

    // Another resource than the code's is refused before the code is spent.
    const flow = await Effect.runPromise(
      exchangeCode(service, client.clientId, {}, { resource: MCP }),
    );
    expect(await outcome(flow.token({ resource: OTHER }))).toBe("invalid_target");
    expect(await outcome(flow.token({ resource: "https://unknown.test/" }))).toBe("invalid_target");
    expect(await outcome(flow.token({ resource: MCP }))).toBe("succeeded");

    // A token asked for no resource is for none.
    const plain = await Effect.runPromise(exchange(service, client.clientId, {}));
    expect(await outcome(service.userinfo(plain.accessToken))).toBe("succeeded");
    expect(await outcome(service.verifyAccessToken(plain.accessToken, resourceRequest(MCP)))).toBe(
      "The access token is for another resource",
    );
  });

  it("answers an unknown resource at authorization with invalid_target", async () => {
    const service = provider();
    const { client } = await registerClient(service);
    const flow = await Effect.runPromise(
      exchangeCode(service, client.clientId, {}, { resource: "https://unknown.test/" }),
    );
    expect(flow.redirect.searchParams.get("error")).toBe("invalid_target");
  });
});
