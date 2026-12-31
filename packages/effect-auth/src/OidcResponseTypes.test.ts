/**
 * The implicit and hybrid response types and the response modes, against the
 * provider service.
 */
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { assert, describe, expect } from "vite-plus/test";
import type { JwtAlgorithm } from "./Jwt.ts";
import { generatePKCE } from "./oauth/OAuth.ts";
import type * as OidcProvider from "./OidcProvider.ts";
import { OIDC_RESPONSE_TYPES, parseResponseType } from "./OidcResponseTypes.ts";
import {
  ISSUER,
  makeOidcProvider,
  REDIRECT_URI,
  type Service,
  user,
} from "./testing/OidcProviderFixture.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

const SECRET = "rp-secret";
const NONCE = "n-0S6_WzA2Mj";

const rp: OidcProvider.TrustedOidcClient = {
  clientId: "rp",
  clientSecret: Redacted.make(SECRET),
  name: "RP",
  redirectUris: [REDIRECT_URI],
  responseTypes: OIDC_RESPONSE_TYPES,
};

const LEGACY = { legacyResponseTypes: true, formPostResponseMode: true } as const;

/** The provider with every type and mode on, and `rp` registered for them all. */
const provider = (
  config: Partial<OidcProvider.OidcProviderConfig> = {},
  jwtAlgorithm: JwtAlgorithm = "ES256",
) =>
  Effect.andThen(
    atTestEpoch,
    makeOidcProvider({ jwtAlgorithm, config: { ...LEGACY, trustedClients: [rp], ...config } }),
  );

const pkce = generatePKCE.pipe(Effect.provide(testCryptoLayer));

const ask = (service: Service, more: Partial<OidcProvider.OidcAuthorizeRequest> = {}) =>
  Effect.flatMap(pkce, ({ codeChallenge }) =>
    service.authorize(user, {
      responseType: "code",
      clientId: "rp",
      redirectUri: REDIRECT_URI,
      scope: "openid",
      state: "s 1&",
      nonce: NONCE,
      codeChallenge,
      codeChallengeMethod: "S256",
      ...more,
    }),
  );

/** The parameters of a response in the fragment. */
const fragmentOf = ({ redirectTo }: { readonly redirectTo: string }) =>
  Record.fromEntries(new URLSearchParams(new URL(redirectTo).hash.slice(1)));

/** The `error` of a refusal, wherever it was put. */
const errorOf = (result: OidcProvider.OidcAuthorizeResult) =>
  result.type === "error" ? result.error : result.type;

const Claims = Schema.fromJsonString(Schema.Record(Schema.String, Schema.Json));

const claimsOf = (idToken = "") =>
  Schema.decodeSync(Claims)(
    Result.getOrElse(Base64Url.decodeString(idToken.split(".")[1] ?? ""), () => "{}"),
  );

const halfHash = (algorithm: Digest.Algorithm, value = "") =>
  Effect.flatMap(Digest.Digest, (digest) =>
    digest.digest(algorithm, new TextEncoder().encode(value)),
  ).pipe(
    Effect.map((bytes) => Base64Url.encode(bytes.subarray(0, bytes.length / 2))),
    Effect.provide(testCryptoLayer),
  );

const buildFailure = <A, E, Req>(build: Effect.Effect<A, E, Req>) =>
  Effect.map(Effect.exit(build), (exit) =>
    Exit.isFailure(exit) ? Cause.pretty(exit.cause) : "built",
  );

describe("the implicit and hybrid response types", () => {
  it.effect.each([
    { responseType: "id_token", issues: ["id_token"], hashes: [] },
    {
      responseType: "id_token token",
      issues: ["access_token", "expires_in", "id_token", "token_type"],
      hashes: ["at_hash"],
    },
    { responseType: "code id_token", issues: ["code", "id_token"], hashes: ["c_hash"] },
    {
      responseType: "code id_token token",
      issues: ["access_token", "code", "expires_in", "id_token", "token_type"],
      hashes: ["at_hash", "c_hash"],
    },
  ])(
    "$responseType answers in the fragment with what it names",
    ({ hashes, issues, responseType }) =>
      Effect.gen(function* () {
        const answer = yield* ask(yield* provider(), { responseType });
        expect(new URL(answer.redirectTo).search).toBe("");
        const { iss, scope: _, state, ...issued } = fragmentOf(answer);
        expect({ iss, state }).toEqual({ iss: ISSUER, state: "s 1&" });
        expect(Record.keys(issued).toSorted()).toEqual(issues);
        const claims = claimsOf(issued["id_token"]);
        expect(claims).toMatchObject({ aud: "rp", nonce: NONCE });
        expect(Array.filter(["at_hash", "c_hash"], (name) => name in claims)).toEqual(hashes);
      }),
  );

  it.effect("only an ID token issued alone carries the scopes' claims", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const nameFor = (responseType: string) =>
        Effect.map(
          ask(service, { responseType, scope: "openid profile" }),
          (answer) => claimsOf(fragmentOf(answer)["id_token"])["name"],
        );
      expect(yield* nameFor("id_token")).toBe(user.name);
      expect(yield* nameFor("id_token token")).toBeUndefined();
      expect(yield* nameFor("code id_token")).toBeUndefined();
    }),
  );

  it.effect("code token hands over a working access token and no ID token", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const params = fragmentOf(yield* ask(service, { responseType: "code token" }));
      expect(params).toMatchObject({ expires_in: "3600", token_type: "Bearer" });
      expect(params).toHaveProperty("code");
      expect(params).not.toHaveProperty("id_token");
      expect((yield* service.userinfo(params["access_token"] ?? ""))["sub"]).toBe(user.id);
    }),
  );

  it.effect.each([
    { jwtAlgorithm: "RS256", digest: Digest.sha256 },
    { jwtAlgorithm: "ES384", digest: Digest.sha384 },
    { jwtAlgorithm: "EdDSA", digest: Digest.sha512 },
  ] as const)("binds the ID token with $jwtAlgorithm's hash", ({ digest, jwtAlgorithm }) =>
    Effect.gen(function* () {
      const service = yield* provider({}, jwtAlgorithm);
      const params = fragmentOf(yield* ask(service, { responseType: "code id_token token" }));
      const claims = claimsOf(params["id_token"]);
      expect(claims["at_hash"]).toBe(yield* halfHash(digest, params["access_token"]));
      expect(claims["c_hash"]).toBe(yield* halfHash(digest, params["code"]));
    }),
  );

  it.effect("exchanges a hybrid code as any other", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { codeChallenge, codeVerifier } = yield* pkce;
      const answer = yield* ask(service, { responseType: "code id_token", codeChallenge });
      const tokens = yield* service.token({
        grantType: "authorization_code",
        code: fragmentOf(answer)["code"] ?? "",
        redirectUri: REDIRECT_URI,
        codeVerifier,
        clientId: "rp",
        clientSecret: SECRET,
      });
      expect(claimsOf(tokens.idToken)["nonce"]).toBe(NONCE);
    }),
  );

  it.effect("needs PKCE only where there is a code", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const bare = (responseType: string) =>
        service.authorize(user, {
          responseType,
          clientId: "rp",
          redirectUri: REDIRECT_URI,
          scope: "openid",
          nonce: NONCE,
        });
      expect(errorOf(yield* bare("id_token token"))).toBe("code");
      expect(errorOf(yield* bare("code id_token"))).toBe("invalid_request");
    }),
  );

  it.effect("ignores offline_access where there is no code", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const scope = "openid offline_access";
      const implicit = yield* ask(service, { responseType: "id_token token", scope });
      expect(fragmentOf(implicit)["scope"]).toBe("openid");
      const hybrid = yield* ask(service, { responseType: "code token", scope });
      expect(fragmentOf(hybrid)["scope"]).toBe(scope);
    }),
  );

  it.effect("refuses an ID token without a nonce or openid, in the fragment", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const refused = (more: Partial<OidcProvider.OidcAuthorizeRequest>) =>
        Effect.map(ask(service, more), (answer) => fragmentOf(answer)["error"]);
      expect(yield* refused({ responseType: "id_token", nonce: "" })).toBe("invalid_request");
      expect(yield* refused({ responseType: "code id_token", nonce: "" })).toBe("invalid_request");
      expect(yield* refused({ responseType: "id_token", scope: "profile" })).toBe("invalid_scope");
      expect(errorOf(yield* ask(service, { responseType: "code token", nonce: "" }))).toBe("code");
    }),
  );

  it.effect("are refused for a client not registered for them", () =>
    Effect.gen(function* () {
      const codeOnly = { ...rp, clientId: "code-only", responseTypes: ["code"] as const };
      const { responseTypes: _, ...unnamed } = { ...rp, clientId: "unnamed" };
      const bound = { ...rp, clientId: "bound", dpopBoundAccessTokens: true };
      const service = yield* provider({ trustedClients: [codeOnly, unnamed, bound] });
      const refused = (clientId: string, responseType: string) =>
        Effect.map(ask(service, { clientId, responseType }), errorOf);
      const UNSUPPORTED = "unsupported_response_type";
      expect(yield* refused("code-only", "id_token")).toBe(UNSUPPORTED);
      expect(yield* refused("unnamed", "id_token")).toBe(UNSUPPORTED);
      expect(yield* refused("unnamed", "code")).toBe("code");
      // No proof reaches the authorization endpoint, so no token leaves it unbound.
      expect(yield* refused("bound", "id_token token")).toBe(UNSUPPORTED);
      expect(yield* refused("bound", "code id_token")).toBe("code");
    }),
  );

  it("are read in any order, and nothing else is", () => {
    const words = [
      "token id_token code",
      "",
      "token",
      "none",
      "code code",
      "code  token",
      "code x",
    ];
    expect(Array.getSomes(Array.map(words, parseResponseType))).toEqual(["code id_token token"]);
  });
});

describe("response modes", () => {
  it.effect("form_post hands over a form for code and hybrid types, errors included", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const posted = (more: Partial<OidcProvider.OidcAuthorizeRequest>) =>
        Effect.map(ask(service, { responseMode: "form_post", ...more }), (answer) => {
          expect(answer.redirectTo).toBe(REDIRECT_URI);
          return "formPost" in answer ? answer.formPost : undefined;
        });
      const code = yield* posted({});
      expect(code?.action).toBe(REDIRECT_URI);
      expect(Record.keys(code?.fields ?? {})).toEqual(["code", "state", "iss"]);
      const hybrid = yield* posted({ responseType: "code id_token" });
      expect(Record.keys(hybrid?.fields ?? {})).toEqual(["code", "id_token", "state", "iss"]);
      const refused = yield* posted({ scope: "nope" });
      expect(refused?.fields).toEqual({ error: "invalid_scope", state: "s 1&", iss: ISSUER });
    }),
  );

  it.effect("puts no token in a query, and refuses a mode that is unknown or off", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const query = yield* ask(service, { responseType: "id_token", responseMode: "query" });
      expect(fragmentOf(query)["error"]).toBe("invalid_request");
      expect(errorOf(yield* ask(service, { responseMode: "jwt" }))).toBe("invalid_request");
      const plain = yield* provider({
        legacyResponseTypes: false,
        formPostResponseMode: false,
        trustedClients: [{ ...rp, responseTypes: ["code"] }],
      });
      const refusal = (responseMode: string) =>
        Effect.map(ask(plain, { responseMode }), ({ redirectTo }) =>
          new URL(redirectTo).searchParams.get("error"),
        );
      expect(yield* refusal("fragment")).toBe("invalid_request");
      expect(yield* refusal("form_post")).toBe("invalid_request");
      expect(errorOf(yield* ask(plain, { responseMode: "query" }))).toBe("code");
    }),
  );

  it.effect("refuses a request object in the mode only the object names", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const refuse = (payload: string, more: Partial<OidcProvider.OidcAuthorizeRequest> = {}) =>
        ask(service, { request: `e30.${payload}.`, ...more });
      const named = Base64Url.encode(`{"response_mode":"form_post"}`);
      expect(yield* refuse(named)).toMatchObject({
        formPost: { fields: { error: "request_not_supported" } },
      });
      // The request's own wins, and an object that names none or can't be read gets the default.
      const inQuery = yield* Effect.forEach(
        [
          refuse(named, { responseMode: "query" }),
          refuse(Base64Url.encode("{}")),
          refuse(Base64Url.encode("not json")),
          refuse("%%"),
        ],
        Effect.map(({ redirectTo }) => new URL(redirectTo).searchParams.get("error")),
        { concurrency: 1 },
      );
      expect(inQuery).toEqual(Array.replicate("request_not_supported", 4));
    }),
  );

  it.effect("form_post works without the legacy types", () =>
    Effect.gen(function* () {
      const service = yield* provider({
        legacyResponseTypes: false,
        trustedClients: [{ ...rp, responseTypes: ["code"] }],
      });
      expect(yield* ask(service, { responseMode: "form_post" })).toHaveProperty("formPost");
      expect(errorOf(yield* ask(service, { responseType: "id_token" }))).toBe(
        "unsupported_response_type",
      );
    }),
  );
});

const consenting = () =>
  provider({
    consentPage: "https://idp.test/consent",
    trustedClients: [{ ...rp, skipConsent: false }],
  });

const register = (service: Service, metadata: Partial<OidcProvider.OidcClientMetadata>) =>
  service.registerDynamicClient({ redirectUris: [REDIRECT_URI], ...metadata }).pipe(
    Effect.map(({ client }) => client.responseTypes?.join(", ")),
    Effect.catchTag("OidcRegistrationError", ({ description }) => Effect.succeed(description)),
  );

describe("consent", () => {
  it.effect("answers with the type and mode the request asked for", () =>
    Effect.gen(function* () {
      const service = yield* consenting();
      const asked = yield* ask(service, {
        responseType: "code id_token",
        responseMode: "form_post",
      });
      assert(asked.type === "consent");
      const answer = yield* service.consent(user.id, asked.consentCode, true);
      expect(answer.redirectTo).toBe(REDIRECT_URI);
      expect(claimsOf(answer.formPost?.fields["id_token"])).toHaveProperty("c_hash");
    }),
  );

  it.effect("refuses in the fragment too", () =>
    Effect.gen(function* () {
      const service = yield* consenting();
      const asked = yield* ask(service, { responseType: "id_token token" });
      assert(asked.type === "consent");
      const answer = yield* service.consent(user.id, asked.consentCode, false);
      expect(fragmentOf(answer)).toEqual({ error: "access_denied", state: "s 1&", iss: ISSUER });
    }),
  );
});

describe("configuration and registration", () => {
  it.effect("discovery lists what is on", () =>
    Effect.gen(function* () {
      const on = (yield* provider()).getMetadata();
      expect(on["response_types_supported"]).toEqual(OIDC_RESPONSE_TYPES);
      expect(on["response_modes_supported"]).toEqual(["query", "fragment", "form_post"]);
      expect(on["grant_types_supported"]).toContain("implicit");
      const off = (yield* provider({
        legacyResponseTypes: false,
        formPostResponseMode: false,
        trustedClients: [],
      })).getMetadata();
      expect(off["response_types_supported"]).toEqual(["code"]);
      expect(off["response_modes_supported"]).toEqual(["query"]);
      expect(off["grant_types_supported"]).not.toContain("implicit");
    }),
  );

  it.effect("a trusted client can't name a type that is off, nor fapi2 have them on", () =>
    Effect.gen(function* () {
      expect(yield* buildFailure(provider({ legacyResponseTypes: false }))).toContain(
        "legacyResponseTypes",
      );
      expect(yield* buildFailure(provider({ profile: "fapi2", trustedClients: [] }))).toContain(
        "legacyResponseTypes: true",
      );
    }),
  );

  it.effect("a dynamic client's grant and response types agree", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const implicit = { grantTypes: ["implicit"], responseTypes: ["token id_token"] };
      expect(yield* register(service, implicit)).toBe("id_token token");
      expect(yield* register(service, { responseTypes: ["code id_token"] })).toBe(
        "grant_types must include implicit",
      );
      expect(yield* register(service, { ...implicit, responseTypes: ["code token"] })).toBe(
        "grant_types must include authorization_code",
      );
      expect(yield* register(service, { ...implicit, dpopBoundAccessTokens: true })).toBe(
        "dpop_bound_access_tokens excludes the token response types",
      );
      // A web client, the default, is sent tokens only over https.
      expect(
        yield* register(service, { ...implicit, redirectUris: ["http://localhost:3000/cb"] }),
      ).toContain("http://localhost:3000/cb");
      const off = yield* provider({ legacyResponseTypes: false, trustedClients: [] });
      expect(yield* register(off, implicit)).toBe("Unsupported grant_type: implicit");
      expect(yield* register(off, { responseTypes: ["id_token"] })).toBe(
        "Unsupported response_type: id_token",
      );
    }),
  );
});
