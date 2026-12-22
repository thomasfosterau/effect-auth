/**
 * The `claims` request parameter (OIDC Core §5.5) and pairwise subjects (§8.1)
 * through `OidcProviderService`, over the in-memory stores.
 */
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { HttpClient, HttpClientResponse } from "effect/http";
import { TestClock } from "effect/testing";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import type { OidcAuthorizeRequest, OidcClientMetadata } from "./OidcProvider.ts";
import { sectorOf } from "./OidcClaims.ts";
import * as Fixture from "./testing/OidcProviderFixture.ts";
import { user } from "./testing/OidcProviderFixture.ts";

const PAIRWISE = { pairwiseSubjects: { secret: Redacted.make("p".repeat(32)) } };
const PROFILE_SCOPE = { scope: "openid profile" };
const encode = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const claimsOf = (idToken = "") =>
  Schema.decodeSync(Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json)))(
    Buffer.from(idToken.split(".")[1] ?? "", "base64url").toString("utf8"),
  );

const register = (service: Fixture.Service, metadata: Partial<OidcClientMetadata> = {}) =>
  Effect.map(
    Effect.promise(() =>
      Fixture.registerClient(service, { scope: "openid profile offline_access", ...metadata }),
    ),
    ({ client }) => client.clientId,
  );

const grant = (
  service: Fixture.Service,
  clientId: string,
  authorize: Partial<OidcAuthorizeRequest> = {},
) => Fixture.exchange(service, clientId, {}, authorize);

const sector = (clientId: string, ...redirectUris: ReadonlyArray<string>) =>
  sectorOf({ clientId, redirectUris });

const errorOf = (redirectTo: string) => new URL(redirectTo).searchParams.get("error");

describe("the claims parameter", () => {
  it.effect("adds a requested claim to the token it was asked for, and keeps it on refresh", () =>
    Effect.gen(function* () {
      const service = Fixture.oidcProvider();
      const clientId = yield* register(service);
      const inIdToken = yield* grant(service, clientId, {
        claims: encode({ id_token: { name: { essential: true }, unknown_claim: null } }),
      });
      expect(claimsOf(inIdToken.idToken)).toMatchObject({ name: "Ada" });
      expect(claimsOf(inIdToken.idToken)).not.toHaveProperty("updated_at");
      expect(yield* service.userinfo(inIdToken.accessToken)).toEqual({ sub: user.id });
      const refreshed = yield* service.token({
        grantType: "refresh_token",
        clientId,
        refreshToken: inIdToken.refreshToken ?? "",
      });
      expect(claimsOf(refreshed.idToken)).toMatchObject({ name: "Ada" });

      const inUserinfo = yield* grant(service, clientId, {
        claims: encode({ userinfo: { name: null } }),
      });
      expect(claimsOf(inUserinfo.idToken)).not.toHaveProperty("name");
      expect(yield* service.userinfo(inUserinfo.accessToken)).toEqual({ sub: "u1", name: "Ada" });
    }),
  );

  it.effect("is how an ID token gets a scope's claims, unless idTokenScopeClaims is on", () =>
    Effect.gen(function* () {
      const standard = Fixture.oidcProvider();
      const tokens = yield* grant(standard, yield* register(standard), PROFILE_SCOPE);
      expect(claimsOf(tokens.idToken)).not.toHaveProperty("name");
      expect(yield* standard.userinfo(tokens.accessToken)).toMatchObject({ name: "Ada" });
      const inclusive = Fixture.oidcProvider({ config: { idTokenScopeClaims: true } });
      const { idToken } = yield* grant(inclusive, yield* register(inclusive), PROFILE_SCOPE);
      expect(claimsOf(idToken)).toMatchObject({ name: "Ada", updated_at: 0 });
    }),
  );

  it.effect("releases mapped profile claims by scope or by name, and nothing else mapped", () =>
    Effect.gen(function* () {
      const mapped = { name: "Ada Lovelace", given_name: "Ada", locale: "en-GB" };
      const service = Fixture.oidcProvider({
        // A mapping that spreads more than it should.
        config: { profileClaims: () => ({ ...mapped, sub: "someone-else", email: "x@y.test" }) },
      });
      expect(service.getMetadata().claims_supported).toContain("given_name");
      const clientId = yield* register(service);
      const byScope = yield* grant(service, clientId, PROFILE_SCOPE);
      expect(yield* service.userinfo(byScope.accessToken)).toEqual({
        ...mapped,
        sub: user.id,
        updated_at: 0,
      });
      const byName = yield* grant(service, clientId, {
        claims: encode({ id_token: { given_name: null } }),
      });
      const claims = claimsOf(byName.idToken);
      expect(claims).toMatchObject({ sub: user.id, given_name: "Ada" });
      expect(claims).not.toHaveProperty("locale");
    }),
  );

  it.effect("releases nothing the client could not ask for as a scope", () =>
    Effect.gen(function* () {
      const service = Fixture.oidcProvider();
      const clientId = yield* register(service, { scope: "openid offline_access" });
      const tokens = yield* grant(service, clientId, {
        claims: encode({ id_token: { name: { essential: true } }, userinfo: { name: null } }),
      });
      expect(claimsOf(tokens.idToken)).not.toHaveProperty("name");
      expect(yield* service.userinfo(tokens.accessToken)).toEqual({ sub: user.id });
    }),
  );

  it.effect("asks for consent to a claim as to the scope covering it", () =>
    Effect.gen(function* () {
      const service = Fixture.oidcProvider({
        config: {
          consentPage: "https://idp.test/consent",
          dynamicRegistration: { skipConsent: false },
        },
      });
      const clientId = yield* register(service);
      const authorize = (claims: Partial<OidcAuthorizeRequest>) =>
        service.authorize(user, {
          responseType: "code",
          clientId,
          redirectUri: Fixture.REDIRECT_URI,
          scope: "openid",
          codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          codeChallengeMethod: "S256",
          ...claims,
        });
      const consentTo = (redirectTo: string) =>
        service.consent(user.id, new URL(redirectTo).searchParams.get("consent_code") ?? "", true);

      yield* consentTo((yield* authorize({})).redirectTo);
      expect((yield* authorize({})).type).toBe("code");

      const claims = encode({ userinfo: { name: null } });
      const asked = yield* authorize({ claims });
      expect(asked.type).toBe("consent");
      expect(new URL(asked.redirectTo).searchParams.get("scope")).toBe("openid profile");
      yield* consentTo(asked.redirectTo);
      expect((yield* authorize({ claims })).type).toBe("code");
    }),
  );

  it.effect("refuses malformed claims", () =>
    Effect.gen(function* () {
      const service = Fixture.oidcProvider();
      const clientId = yield* register(service);
      const { redirect } = yield* Fixture.exchangeCode(service, clientId, {}, { claims: "{" });
      expect(errorOf(redirect.href)).toBe("invalid_request");
    }),
  );

  it.effect("holds a requested sub and an essential acr", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(1_000_000);
      const service = Fixture.oidcProvider({
        config: {
          assurance: (methods) => ({ amr: [], acr: methods.includes("passkey") ? "phr" : "low" }),
        },
      });
      const clientId = yield* register(service);
      const authorize = (request: Partial<OidcAuthorizeRequest>, method = "password") =>
        Effect.map(
          Fixture.exchangeCode(
            service,
            clientId,
            {},
            { authentication: { at: 1_000_000, methods: [method] }, ...request },
          ),
          ({ redirect }) => redirect,
        );
      const sub = (value: string) => encode({ id_token: { sub: { value } } });
      expect((yield* authorize({ claims: sub("u1") })).searchParams.has("code")).toBe(true);
      const other = yield* authorize({ claims: sub("u2"), prompt: "none" });
      expect(errorOf(other.href)).toBe("login_required");

      const claims = encode({ id_token: { acr: { essential: true, values: ["phr"] } } });
      const stepUp = yield* authorize({ claims });
      expect(stepUp.pathname).toBe("/login");
      expect(stepUp.searchParams.get("acr_values")).toBe("phr");
      const interaction =
        new URL(stepUp.searchParams.get("redirect_to") ?? "").searchParams.get("interaction") ?? "";
      const again = yield* authorize({ claims, interaction });
      expect(errorOf(again.href)).toBe("unmet_authentication_requirements");
      expect((yield* authorize({ claims }, "passkey")).searchParams.has("code")).toBe(true);
    }),
  );
});

describe("pairwise subjects", () => {
  it.effect("differ between sectors, and agree across a client's tokens", () =>
    Effect.gen(function* () {
      const service = yield* Fixture.makeOidcProvider({
        config: {
          ...PAIRWISE,
          introspection: { clients: ["rs"] },
          trustedClients: [
            {
              clientId: "rs",
              name: "RS",
              redirectUris: [],
              clientSecret: Redacted.make("rs-secret"),
            },
          ],
        },
      });
      expect(service.getMetadata()).toMatchObject({ subject_types_supported: ["pairwise"] });
      const first = yield* register(service);
      const sameHost = yield* register(service);
      const tokens = yield* grant(service, first);
      const sub = claimsOf(tokens.idToken)["sub"];
      expect(sub).not.toBe(user.id);
      expect(claimsOf((yield* grant(service, sameHost)).idToken)["sub"]).toBe(sub);
      expect(yield* service.userinfo(tokens.accessToken)).toMatchObject({ sub });
      const introspected = yield* service.introspect({
        token: tokens.accessToken,
        clientId: "rs",
        clientSecret: "rs-secret",
      });
      expect(introspected).toMatchObject(
        Option.some({ userId: Option.some(user.id), subject: sub }),
      );

      const otherHost = yield* register(service, {
        redirectUris: [Fixture.REDIRECT_URI, "https://other.test/cb"],
      });
      expect(claimsOf((yield* grant(service, otherHost)).idToken)["sub"]).not.toBe(sub);

      // A hint carries the pairwise subject back.
      const hinted = yield* Fixture.exchangeCode(
        service,
        first,
        {},
        { idTokenHint: tokens.idToken ?? "", prompt: "none" },
      );
      expect(hinted.redirect.searchParams.has("code")).toBe(true);
    }),
  );

  it("puts only clients that share an https host in one sector", () => {
    expect(sector("a", "https://rp.test/1", "https://rp.test/2")).toBe(
      sector("b", "https://rp.test/cb"),
    );
    expect(sector("a", "http://127.0.0.1:1/cb")).not.toBe(sector("b", "http://127.0.0.1:1/cb"));
    expect(sector("a", "https://localhost/cb")).not.toBe(sector("b", "https://localhost/cb"));
    expect(sector("a", "com.example.app:/cb")).not.toBe(sector("b", "com.example.app:/cb"));
    // One client can't borrow another's sector by listing its host too.
    expect(sector("a", "https://rp.test/cb", "https://evil.test/cb")).not.toBe(
      sector("b", "https://rp.test/cb"),
    );
  });

  it.effect("accept a sector_identifier_uri only when it lists every redirect URI", () =>
    Effect.gen(function* () {
      const http = Layer.succeed(
        HttpClient.HttpClient,
        HttpClient.make((request) =>
          Effect.succeed(
            HttpClientResponse.fromWeb(
              request,
              new Response(encode([Fixture.REDIRECT_URI, "https://other.test/cb"])),
            ),
          ),
        ),
      );
      const service = Fixture.oidcProvider({ config: PAIRWISE, http });
      const sectorIdentifierUri = "https://sector.example.com/uris.json";
      const [one, two] = yield* Effect.all(
        [
          register(service, { sectorIdentifierUri }),
          register(service, { sectorIdentifierUri, redirectUris: ["https://other.test/cb"] }),
        ],
        { concurrency: 1 },
      );
      const subject = (clientId: string, redirectUri: string) =>
        Effect.map(
          Fixture.exchange(service, clientId, { redirectUri }, { redirectUri }),
          ({ idToken }) => claimsOf(idToken)["sub"],
        );
      expect(yield* subject(one, Fixture.REDIRECT_URI)).toBe(
        yield* subject(two, "https://other.test/cb"),
      );
      const refused = yield* Effect.promise(() =>
        Fixture.outcome(
          service.registerDynamicClient({
            sectorIdentifierUri,
            redirectUris: ["https://evil.test/cb"],
            tokenEndpointAuthMethod: "none",
          }),
        ),
      );
      expect(refused).toBe("invalid_client_metadata");
    }),
  );

  it("refuse a short secret when built", () => {
    expect(() =>
      Fixture.oidcProvider({
        config: { pairwiseSubjects: { secret: Redacted.make("short") } },
      }),
    ).toThrow("at least 32 bytes");
  });
});
