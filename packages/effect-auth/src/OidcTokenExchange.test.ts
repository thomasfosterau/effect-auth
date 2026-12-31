/** The token endpoint's machine grants: `client_credentials` and RFC 8693 token exchange. */
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import { TestClock } from "effect/testing";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import {
  accessTokenPrincipal,
  type OidcTokenRequest,
  type TrustedOidcClient,
} from "./OidcProvider.ts";
import * as Policy from "./Policy.ts";
import {
  exchange,
  makeOidcProvider,
  REDIRECT_URI,
  type Service,
  TOKEN_ENDPOINT,
  user,
} from "./testing/OidcProviderFixture.ts";
import { dpopProof, dpopKey } from "./testing/TestDpop.ts";

const MCP = "https://mcp.test/mcp";
const API = "https://api.test";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";

const trusted = (clientId: string, more: Partial<TrustedOidcClient> = {}) => ({
  clientId,
  clientSecret: Redacted.make(`${clientId}-secret`),
  name: clientId,
  redirectUris: [REDIRECT_URI],
  ...more,
});
const as = (clientId: string) => ({ clientId, clientSecret: `${clientId}-secret` });

const anyExchange = Policy.permit({ id: "any-exchange" });

const provider = (config: Parameters<typeof makeOidcProvider>[0] = {}) =>
  makeOidcProvider({
    ...config,
    config: {
      allowedScopes: ["openid", "offline_access", "read", "write"],
      resources: [
        { uri: MCP, scopes: ["mcp"] },
        { uri: API, scopes: ["api"] },
      ],
      introspection: { clients: ["gateway"] },
      tokenExchangePolicy: anyExchange,
      trustedClients: [
        trusted("web"),
        trusted("job", { grantTypes: ["client_credentials"], scope: "openid read api" }),
        trusted("gateway", { grantTypes: ["client_credentials", EXCHANGE] }),
        trusted("backend", { grantTypes: ["client_credentials", EXCHANGE] }),
        trusted("bound", { grantTypes: ["client_credentials"], dpopBoundAccessTokens: true }),
        {
          clientId: "public",
          name: "public",
          redirectUris: [REDIRECT_URI],
          type: "native" as const,
          grantTypes: ["authorization_code", "client_credentials", EXCHANGE] as const,
        },
      ],
      ...config.config,
    },
  });

/** The OAuth error a refused token request answers. */
const refusal = (service: Service, request: OidcTokenRequest) =>
  service.token(request).pipe(
    Effect.flip,
    Effect.map((error) => ("error" in error ? error.error : error.message)),
  );

/** A user's token at the MCP server, held by the `web` client. */
const userToken = (service: Service) =>
  exchange(service, "web", as("web"), { resource: MCP, scope: "openid offline_access read write" });

const exchangeRequest = (
  clientId: string,
  subjectToken: string,
  more: Partial<OidcTokenRequest> = {},
): OidcTokenRequest => ({
  grantType: EXCHANGE,
  ...as(clientId),
  subjectToken,
  subjectTokenType: ACCESS_TOKEN,
  resource: API,
  ...more,
});

const at = (service: Service, accessToken: string, resource = API) =>
  service.verifyAccessToken(accessToken, { resource, method: "GET", url: resource });

const accepted = (service: Service, accessToken: string, resource = API) =>
  at(service, accessToken, resource).pipe(Effect.isSuccess);

const clientToken = (service: Service, clientId: string) =>
  Effect.map(
    service.token({ grantType: "client_credentials", ...as(clientId), resource: MCP }),
    (issued) => issued.accessToken,
  );

describe("client_credentials", () => {
  it.effect("issues a token for the client itself, with no refresh or ID token", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const issued = yield* service.token({
        grantType: "client_credentials",
        ...as("job"),
        resource: API,
        scope: "read api",
      });
      expect(issued).toMatchObject({ tokenType: "Bearer", scope: "read api", expiresIn: 3600 });
      expect(issued).not.toHaveProperty("refreshToken");
      expect(issued).not.toHaveProperty("idToken");

      const info = yield* at(service, issued.accessToken);
      expect(Option.isNone(info.userId)).toBe(true);
      expect(accessTokenPrincipal(info)).toEqual(Entity.ref("OidcClient", "job"));

      const seen = yield* service.introspect({ token: issued.accessToken, ...as("gateway") });
      assert(Option.isSome(seen));
      expect(seen.value).toMatchObject({ subject: "job", clientId: "job" });
      expect(yield* accepted(service, issued.accessToken, MCP)).toBe(false);
    }),
  );

  it.effect("defaults to the client's own scopes, less those about a user", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const issued = yield* service.token({
        grantType: "client_credentials",
        ...as("job"),
        resource: MCP,
      });
      // `api` belongs to the other resource.
      expect(issued.scope).toBe("read");
    }),
  );

  it.effect("refuses a client that is public, or not registered for it", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const request = { grantType: "client_credentials", resource: API };
      expect(yield* refusal(service, { ...request, clientId: "public" })).toBe(
        "unauthorized_client",
      );
      expect(yield* refusal(service, { ...request, ...as("web") })).toBe("unauthorized_client");
      expect(yield* refusal(service, { ...request, clientId: "job" })).toBe("invalid_client");
    }),
  );

  it.effect("needs a known resource, and scopes the client and resource allow", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const ask = (more: Partial<OidcTokenRequest>) =>
        refusal(service, { grantType: "client_credentials", ...as("job"), ...more });
      expect(yield* ask({})).toBe("invalid_target");
      expect(yield* ask({ resource: "https://unknown.test" })).toBe("invalid_target");
      expect(yield* ask({ resource: API, scope: "write" })).toBe("invalid_scope");
      expect(yield* ask({ resource: MCP, scope: "api" })).toBe("invalid_scope");
      expect(yield* ask({ resource: API, scope: "openid" })).toBe("invalid_scope");
    }),
  );

  it.live("binds the token to a DPoP key when the client must", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const request = { grantType: "client_credentials", ...as("bound"), resource: API };
      expect(yield* refusal(service, request)).toBe("invalid_dpop_proof");
      const proof = dpopProof(dpopKey(), { htm: "POST", htu: TOKEN_ENDPOINT });
      const issued = yield* service.token({ ...request, dpopProof: proof });
      expect(issued.tokenType).toBe("DPoP");
      expect(yield* accepted(service, issued.accessToken)).toBe(false);
    }),
  );

  it.effect("ends the token when the client revokes it or is deleted", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const revoked = yield* clientToken(service, "job");
      yield* service.revoke({ token: revoked, ...as("job") });
      expect(yield* accepted(service, revoked, MCP)).toBe(false);

      const { client, clientSecret } = yield* service.registerClient({
        name: "Temporary",
        redirectUris: [],
        grantTypes: ["client_credentials"],
      });
      assert(clientSecret !== undefined);
      const { accessToken } = yield* service.token({
        grantType: "client_credentials",
        clientId: client.clientId,
        clientSecret,
        resource: MCP,
      });
      expect(yield* accepted(service, accessToken, MCP)).toBe(true);
      yield* service.updateClient(client.clientId, { disabled: true });
      expect(yield* accepted(service, accessToken, MCP)).toBe(false);
    }),
  );

  it.effect("is never userinfo's to answer", () =>
    Effect.gen(function* () {
      const service = yield* provider({ config: { resources: [] } });
      const { accessToken } = yield* service.token({
        grantType: "client_credentials",
        ...as("gateway"),
        scope: "read",
      });
      expect(yield* service.userinfo(accessToken).pipe(Effect.isSuccess)).toBe(false);
    }),
  );
});

describe("token exchange (RFC 8693)", () => {
  it.effect("trades a user's token for a narrower one at another resource", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const subject = yield* userToken(service);
      const issued = yield* service.token(
        exchangeRequest("gateway", subject.accessToken, { scope: "read" }),
      );
      expect(issued).toMatchObject({ issuedTokenType: ACCESS_TOKEN, scope: "read" });
      expect(issued).not.toHaveProperty("refreshToken");
      const info = yield* at(service, issued.accessToken);
      expect(info).toMatchObject({ clientId: "gateway", audience: API });
      expect(accessTokenPrincipal(info)).toEqual(Entity.ref("User", user.id));
      expect(Option.isNone(info.act)).toBe(true);
    }),
  );

  it.effect("refuses a wider scope, another resource's scope or an unknown audience", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { accessToken } = yield* exchange(service, "web", as("web"), {
        resource: MCP,
        scope: "openid read mcp",
      });
      const ask = (more: Partial<OidcTokenRequest>) =>
        refusal(service, exchangeRequest("gateway", accessToken, more));
      expect(yield* ask({ scope: "read write" })).toBe("invalid_grant");
      expect(yield* ask({ scope: "mcp" })).toBe("invalid_scope");
      expect(yield* ask({ resource: "https://unknown.test" })).toBe("invalid_target");
      expect(yield* ask({ audience: MCP })).toBe("invalid_target");
    }),
  );

  it.effect("takes only an active access token of its own as the subject", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { accessToken, idToken, refreshToken } = yield* userToken(service);
      assert(idToken !== undefined && refreshToken !== undefined);
      const ask = (token: string, more: Partial<OidcTokenRequest> = {}) =>
        refusal(service, exchangeRequest("gateway", token, more));
      expect(yield* ask("unknown")).toBe("invalid_grant");
      expect(yield* ask(refreshToken)).toBe("invalid_grant");
      expect(
        yield* ask(idToken, {
          subjectTokenType: "urn:ietf:params:oauth:token-type:id_token",
        }),
      ).toBe("invalid_request");
      yield* service.revoke({ token: accessToken, ...as("web") });
      expect(yield* ask(accessToken)).toBe("invalid_grant");
    }),
  );

  it.effect("refuses a malformed request", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { accessToken } = yield* userToken(service);
      const { resource: _resource, ...untargeted } = exchangeRequest("gateway", accessToken);
      const { subjectToken: _subject, ...subjectless } = exchangeRequest("gateway", accessToken);
      const malformed = [
        untargeted,
        subjectless,
        exchangeRequest("gateway", accessToken, {
          requestedTokenType: "urn:ietf:params:oauth:token-type:refresh_token",
        }),
        exchangeRequest("gateway", accessToken, { actorTokenType: ACCESS_TOKEN }),
        exchangeRequest("gateway", accessToken, { actorToken: accessToken }),
      ];
      const answers = yield* Effect.forEach(malformed, (request) => refusal(service, request), {
        concurrency: 1,
      });
      expect(Array.dedupe(answers)).toEqual(["invalid_request"]);
    }),
  );

  it.effect("refuses every exchange without a policy, and any client that may not make one", () =>
    Effect.gen(function* () {
      const closed = yield* makeOidcProvider({
        config: {
          allowedScopes: ["openid", "offline_access", "read", "write"],
          resources: [MCP, API],
          trustedClients: [trusted("web"), trusted("gateway", { grantTypes: [EXCHANGE] })],
        },
      });
      const subject = yield* userToken(closed);
      expect(yield* refusal(closed, exchangeRequest("gateway", subject.accessToken))).toBe(
        "invalid_target",
      );

      const open = yield* provider();
      const { accessToken } = yield* userToken(open);
      expect(yield* refusal(open, exchangeRequest("web", accessToken))).toBe("unauthorized_client");
      const { clientSecret: _secret, ...unauthenticated } = exchangeRequest("public", accessToken);
      expect(yield* refusal(open, unauthenticated)).toBe("unauthorized_client");
    }),
  );

  it.live("tells the policy whether the subject token is bound, and its key proved", () =>
    Effect.gen(function* () {
      const service = yield* provider({
        config: {
          tokenExchangePolicy: Policy.permit({
            id: "bound-tokens-need-their-key",
            when: Condition.or(
              Condition.eq(Condition.attr("context", "subjectBound"), Condition.lit(false)),
              Condition.eq(Condition.attr("context", "subjectKeyProved"), Condition.lit(true)),
            ),
          }),
        },
      });
      const key = dpopKey();
      const proved = (by: typeof key) => ({
        dpopProof: dpopProof(by, { htm: "POST", htu: TOKEN_ENDPOINT }),
      });
      const bound = yield* service.token({
        grantType: "client_credentials",
        ...as("bound"),
        resource: MCP,
        ...proved(key),
      });
      const request = exchangeRequest("gateway", bound.accessToken);
      expect(yield* refusal(service, request)).toBe("invalid_target");
      expect(yield* refusal(service, { ...request, ...proved(dpopKey()) })).toBe("invalid_target");
      expect((yield* service.token({ ...request, ...proved(key) })).tokenType).toBe("DPoP");

      const { accessToken } = yield* userToken(service);
      expect((yield* service.token(exchangeRequest("gateway", accessToken))).tokenType).toBe(
        "Bearer",
      );
    }),
  );

  it.effect("lets a declarative policy decide by client, audience, scope and subject token", () =>
    Effect.gen(function* () {
      const service = yield* provider({
        config: {
          tokenExchangePolicy: Policy.permit({
            id: "gateway-reads-the-api",
            principal: Policy.eq(Entity.ref("OidcClient", "gateway")),
            action: Policy.eq(Entity.ref("Action", "oauth:token-exchange")),
            resource: Policy.eq(Entity.ref("OidcResource", API)),
            when: Condition.and(
              Condition.eq(Condition.attr("context", "subjectAudience"), Condition.lit(MCP)),
              Condition.not(
                Condition.contains(Condition.attr("context", "scopes"), Condition.lit("write")),
              ),
            ),
          }),
        },
      });
      const { accessToken } = yield* userToken(service);
      const issued = yield* service.token(
        exchangeRequest("gateway", accessToken, { scope: "read" }),
      );
      expect(yield* accepted(service, issued.accessToken)).toBe(true);
      const refusals = [
        exchangeRequest("gateway", accessToken, { scope: "write" }),
        exchangeRequest("backend", accessToken, { scope: "read" }),
        exchangeRequest("gateway", accessToken, { scope: "read", resource: MCP }),
        // The subject token is now the API's, not the MCP server's.
        exchangeRequest("gateway", issued.accessToken, { scope: "read" }),
      ];
      const answers = yield* Effect.forEach(refusals, (request) => refusal(service, request), {
        concurrency: 1,
      });
      expect(Array.dedupe(answers)).toEqual(["invalid_target"]);
    }),
  );

  it.effect("names the actor, and nests the one before it", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const subject = yield* userToken(service);
      const exchangedBy = (clientId: string, token: string) =>
        Effect.gen(function* () {
          const issued = yield* service.token(
            exchangeRequest(clientId, token, {
              actorToken: yield* clientToken(service, clientId),
              actorTokenType: ACCESS_TOKEN,
            }),
          );

          return issued.accessToken;
        });
      const first = yield* exchangedBy("gateway", subject.accessToken);
      expect(Option.getOrUndefined((yield* at(service, first)).act)).toEqual({ sub: "gateway" });
      const second = yield* exchangedBy("backend", first);
      const nested = { sub: "backend", act: { sub: "gateway" } };
      expect(Option.getOrUndefined((yield* at(service, second)).act)).toEqual(nested);
      const seen = yield* service.introspect({ token: second, ...as("gateway") });
      expect(Option.getOrUndefined(Option.flatMap(seen, (token) => token.act))).toEqual(nested);

      // Exchanged on without an actor, the chain stays on the record.
      const third = yield* service.token(exchangeRequest("gateway", second));
      expect(Option.getOrUndefined((yield* at(service, third.accessToken)).act)).toEqual(nested);
    }),
  );

  it.effect("refuses an actor token issued to another client", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { accessToken } = yield* userToken(service);
      const request = exchangeRequest("gateway", accessToken, {
        actorToken: yield* clientToken(service, "backend"),
        actorTokenType: ACCESS_TOKEN,
      });
      expect(yield* refusal(service, request)).toBe("invalid_grant");
    }),
  );

  it.effect("ends with the grant it came from, through every exchange", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const subject = yield* userToken(service);
      const first = yield* service.token(exchangeRequest("gateway", subject.accessToken));
      const second = yield* service.token(exchangeRequest("backend", first.accessToken));
      expect(yield* accepted(service, second.accessToken)).toBe(true);
      assert(subject.refreshToken !== undefined);
      yield* service.revoke({ token: subject.refreshToken, ...as("web") });
      expect(yield* accepted(service, first.accessToken)).toBe(false);
      expect(yield* accepted(service, second.accessToken)).toBe(false);
      const seen = yield* service.introspect({ token: second.accessToken, ...as("gateway") });
      expect(Option.isNone(seen)).toBe(true);
    }),
  );

  it.effect("revoking an exchanged token leaves the user's grant, and ends what came from it", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const subject = yield* userToken(service);
      const first = yield* service.token(exchangeRequest("gateway", subject.accessToken));
      const second = yield* service.token(exchangeRequest("backend", first.accessToken));
      yield* service.revoke({ token: first.accessToken, ...as("gateway") });
      expect(yield* accepted(service, first.accessToken)).toBe(false);
      expect(yield* accepted(service, second.accessToken)).toBe(false);
      expect(yield* accepted(service, subject.accessToken, MCP)).toBe(true);
    }),
  );

  it.effect("never outlives the subject token", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const subject = yield* userToken(service);
      yield* TestClock.adjust("50 minutes");
      const issued = yield* service.token(exchangeRequest("gateway", subject.accessToken));
      expect(issued.expiresIn).toBe(600);
      yield* TestClock.adjust("11 minutes");
      expect(yield* accepted(service, issued.accessToken)).toBe(false);
    }),
  );

  it.effect("stops after eight exchanges", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const subject = yield* userToken(service);
      const exchangedTimes = (
        token: string,
        times: number,
      ): Effect.Effect<string, Effect.Error<ReturnType<Service["token"]>>> =>
        times === 0
          ? Effect.succeed(token)
          : Effect.flatMap(service.token(exchangeRequest("gateway", token)), (issued) =>
              exchangedTimes(issued.accessToken, times - 1),
            );
      const last = yield* exchangedTimes(subject.accessToken, 8);
      expect(yield* accepted(service, last)).toBe(true);
      expect(yield* refusal(service, exchangeRequest("gateway", last))).toBe("invalid_grant");
    }),
  );
});

describe("discovery", () => {
  it.effect("lists both grants", () =>
    Effect.gen(function* () {
      const metadata = (yield* provider()).getAuthorizationServerMetadata();
      expect(metadata["grant_types_supported"]).toEqual([
        "authorization_code",
        "refresh_token",
        "client_credentials",
        EXCHANGE,
      ]);
    }),
  );
});
