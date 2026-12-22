import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import {
  exchange,
  makeOidcProvider,
  outcome,
  registerClient,
  type Service,
  user,
} from "./testing/OidcProviderFixture.ts";

const MCP = "https://mcp.test/mcp";
const OTHER = "https://other.test/api";
const RS_ID = "mcp-resource-server";
const RS_SECRET = "resource-server-secret-0123456789";

const resourceServer = {
  clientId: RS_ID,
  clientSecret: Redacted.make(RS_SECRET),
  name: "MCP resource server",
  redirectUris: ["https://mcp.test/unused"],
};

const provider = (introspection = true): Effect.Effect<Service> =>
  makeOidcProvider({
    config: {
      resources: [MCP, OTHER],
      trustedClients: [resourceServer],
      ...(introspection && { introspection: { clients: [RS_ID] } }),
    },
  });

const asResourceServer = { clientId: RS_ID, clientSecret: RS_SECRET };

const atResource = (resource: string) => ({
  resourceRequest: { resource, method: "POST", url: resource },
});

describe("token introspection (RFC 7662)", () => {
  it.live("reports an active token and, once revoked, an inactive one at once", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const tokens = yield* exchange(service, client.clientId, {}, { resource: MCP });

      const active = yield* service.introspect({ token: tokens.accessToken, ...asResourceServer });
      assert(Option.isSome(active));
      expect(active.value).toMatchObject({
        userId: Option.some(user.id),
        clientId: client.clientId,
        tokenType: "Bearer",
      });
      expect(Option.getOrUndefined(active.value.audience)).toBe(MCP);

      yield* service.revoke({ token: tokens.accessToken, clientId: client.clientId });
      const revoked = yield* service.introspect({ token: tokens.accessToken, ...asResourceServer });
      expect(Option.isNone(revoked)).toBe(true);
    }),
  );

  it.live("answers a refresh token or an unknown one as inactive", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const tokens = yield* exchange(service, client.clientId, {}, { resource: MCP });
      const refreshToken = tokens.refreshToken;
      assert(refreshToken !== undefined);
      const answers = yield* Effect.forEach(
        [refreshToken, "not-a-token"],
        (token) => service.introspect({ token, ...asResourceServer }),
        { concurrency: 1 },
      );
      expect(answers.every(Option.isNone)).toBe(true);
    }),
  );

  it.live("runs the resource's own check when asked for one", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const tokens = yield* exchange(service, client.clientId, {}, { resource: MCP });
      const at = (resource: string) =>
        service.introspect({
          token: tokens.accessToken,
          ...asResourceServer,
          ...atResource(resource),
        });
      expect(Option.isSome(yield* at(MCP))).toBe(true);
      expect(Option.isNone(yield* at(OTHER))).toBe(true);
      expect(Option.isNone(yield* at("https://unknown.test/"))).toBe(true);
    }),
  );

  it.live("refuses a caller the configuration does not list, or a wrong secret", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { client } = yield* Effect.promise(() => registerClient(service));
      const tokens = yield* exchange(service, client.clientId, {});
      const token = tokens.accessToken;
      // The token's own (public) client may not introspect.
      expect(
        yield* Effect.promise(() =>
          outcome(service.introspect({ token, clientId: client.clientId })),
        ),
      ).toBe("invalid_client");
      expect(
        yield* Effect.promise(() =>
          outcome(service.introspect({ token, clientId: RS_ID, clientSecret: "wrong" })),
        ),
      ).toBe("invalid_client");
      // Without `introspection`, no caller may.
      const closed = yield* provider(false);
      expect(
        yield* Effect.promise(() => outcome(closed.introspect({ token, ...asResourceServer }))),
      ).toBe("invalid_client");
    }),
  );

  it.live("advertises the endpoint only when introspection is on", () =>
    Effect.gen(function* () {
      expect((yield* provider()).getAuthorizationServerMetadata()["introspection_endpoint"]).toBe(
        "https://idp.test/api/auth/oauth2/introspect",
      );
      expect((yield* provider(false)).getAuthorizationServerMetadata()).not.toHaveProperty(
        "introspection_endpoint",
      );
    }),
  );
});
