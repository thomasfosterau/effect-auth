import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import { HttpClient, HttpClientResponse } from "effect/http";
import { IdentifierStore, memoryIdentifierStore } from "./Identifier.ts";
import { JwtKeyStore, JwtService } from "./Jwt.ts";
import {
  memoryOidcJwtReplayStore,
  OidcJwtReplayStore,
  OidcClientStore,
  OidcCodeStore,
  OidcConsentStore,
  OidcTokenStore,
  type OidcProviderConfig,
  type OidcProviderService,
} from "./OidcProvider.ts";
import * as OidcProvider from "./OidcProvider.ts";
import { CLIENT_ASSERTION_TYPE } from "./OidcClientAssertion.ts";
import {
  memoryJwtKeyStore,
  memoryOidcClientStore,
  memoryOidcCodeStore,
  memoryOidcConsentStore,
  memoryOidcTokenStore,
} from "./testing/MemoryStores.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { testJwsKeyPair, testSignJws, type TestJwsAlgorithm } from "./testing/TestJws.ts";
import { UserStore } from "./UserStore.ts";
import type * as Types from "./Types.ts";

const ISSUER = "https://idp.test/api/auth";
const TOKEN_ENDPOINT = `${ISSUER}/oauth2/token`;
const REDIRECT_URI = "https://rp.test/cb";
const JWKS_URI = "https://rp.test/jwks.json";

const config: OidcProviderConfig = {
  issuer: ISSUER,
  loginPage: "https://idp.test/login",
  dynamicRegistration: { skipConsent: true },
  // These cases are not about PKCE.
  requirePKCE: false,
};

const user: Types.User = {
  id: "u1",
  name: "Ada",
  createdAt: DateTime.makeUnsafe(0),
  updatedAt: DateTime.makeUnsafe(0),
  attributes: {},
};

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

/** A client key pair, its public JWK named `kid`. */
const clientKey = (alg: TestJwsAlgorithm, kid = "k1") => {
  const pair = testJwsKeyPair(alg);
  return { alg, kid, pem: pair.privateKeyPem, jwk: { ...pair.publicKeyJwk, kid } };
};

/** A compact JWS over `claims`, signed with `key` (or the header it is told to claim). */
const signAssertion = (
  key: ReturnType<typeof clientKey>,
  claims: Types.JsonObject,
  header: Types.JsonObject = { alg: key.alg, kid: key.kid, typ: "JWT" },
) => {
  const input = `${segment(header)}.${segment(claims)}`;
  const signature = testSignJws(key.alg, new TextEncoder().encode(input), key.pem);
  return `${input}.${Base64Url.encode(signature)}`;
};

const nowSeconds = () => Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000);

let jti = 0;
/** RFC 7523 §3 claims for `clientId`, valid for a minute. */
const claimsFor = (clientId: string, overrides: Types.JsonObject = {}): Types.JsonObject => {
  const now = nowSeconds();
  jti += 1;
  return {
    iss: clientId,
    sub: clientId,
    aud: TOKEN_ENDPOINT,
    exp: now + 60,
    iat: now,
    jti: `assertion-${jti}`,
    ...overrides,
  };
};

/** A client answering {@link JWKS_URI} with `jwks`, counting the fetches. */
const jwksClient = (jwks: { keys: ReadonlyArray<Types.JsonObject> }) => {
  const fetched: string[] = [];
  const client = HttpClient.make((request) =>
    Effect.sync(() => {
      fetched.push(request.url);
      return HttpClientResponse.fromWeb(
        request,
        new Response(encodeJson(jwks), {
          status: request.url === JWKS_URI ? 200 : 404,
          headers: { "content-type": "application/json" },
        }),
      );
    }),
  );
  return { fetched, layer: Layer.succeed(HttpClient.HttpClient, client) };
};

const provider = (
  options: {
    readonly assertions?: boolean;
    readonly http?: Layer.Layer<HttpClient.HttpClient>;
    readonly config?: OidcProviderConfig;
  } = {},
) => {
  const stores = Layer.mergeAll(
    Layer.succeed(OidcClientStore, memoryOidcClientStore()),
    Layer.succeed(OidcCodeStore, memoryOidcCodeStore()),
    Layer.succeed(OidcTokenStore, memoryOidcTokenStore()),
    Layer.succeed(OidcConsentStore, memoryOidcConsentStore()),
    Layer.succeed(UserStore, {
      get: (id) => Effect.succeed(Option.liftPredicate(user, () => id === user.id)),
    }),
    Layer.succeed(IdentifierStore, memoryIdentifierStore()),
    JwtService.layer({ issuer: ISSUER }).pipe(
      Layer.provide(Layer.merge(Layer.succeed(JwtKeyStore, memoryJwtKeyStore()), testCryptoLayer)),
    ),
    testCryptoLayer,
    options.assertions === false
      ? Layer.empty
      : Layer.succeed(OidcJwtReplayStore, memoryOidcJwtReplayStore()),
    options.http ?? Layer.empty,
  );
  return Effect.runSync(OidcProvider.make(options.config ?? config).pipe(Effect.provide(stores)));
};

/** Register a `private_key_jwt` client holding `jwks` (or naming `jwksUri`). */
const registerKeyClient = (
  service: typeof OidcProviderService.Service,
  keys: { readonly jwks?: Types.JsonObject; readonly jwksUri?: string },
) =>
  service.registerDynamicClient({
    redirectUris: [REDIRECT_URI],
    tokenEndpointAuthMethod: "private_key_jwt",
    grantTypes: ["authorization_code", "refresh_token"],
    scope: "openid offline_access",
    ...keys,
  });

/** An authorization code for `clientId`, without PKCE (a confidential client). */
const codeFor = (service: typeof OidcProviderService.Service, clientId: string) =>
  Effect.map(
    service.authorize(user, {
      responseType: "code",
      clientId,
      redirectUri: REDIRECT_URI,
      scope: "openid offline_access",
    }),
    (result) => new URL(result.redirectTo).searchParams.get("code") ?? "",
  );

const exchange = (
  service: typeof OidcProviderService.Service,
  clientId: string,
  credentials: Partial<OidcProvider.OidcTokenRequest>,
) =>
  Effect.flatMap(codeFor(service, clientId), (code) =>
    service.token({
      grantType: "authorization_code",
      code,
      redirectUri: REDIRECT_URI,
      ...credentials,
    }),
  );

const assertionOf = (clientAssertion: string) => ({
  clientAssertionType: CLIENT_ASSERTION_TYPE,
  clientAssertion,
});

/** The OAuth error code a refused request fails with, or `succeeded`. */
const outcome = <A, E>(effect: Effect.Effect<A, E>) =>
  Effect.match(effect, {
    onSuccess: () => "succeeded",
    onFailure: (error) =>
      Predicate.hasProperty(error, "error") && Predicate.isString(error.error)
        ? error.error
        : "other",
  });

const refusal = <A, E>(effect: Effect.Effect<A, E>) => outcome(effect);

/** Each effect's {@link outcome}, run one after another. */
const outcomes = <A, E>(effects: ReadonlyArray<Effect.Effect<A, E>>) =>
  Effect.forEach(effects, outcome, { concurrency: 1 });

describe("private_key_jwt client authentication (RFC 7523)", () => {
  it.effect("is advertised only when an OidcJwtReplayStore is provided", () =>
    Effect.gen(function* () {
      const enabled = provider().getMetadata();
      expect(enabled["token_endpoint_auth_methods_supported"]).toContain("private_key_jwt");
      expect(enabled["revocation_endpoint_auth_methods_supported"]).toContain("private_key_jwt");
      expect(enabled["token_endpoint_auth_signing_alg_values_supported"]).toEqual([
        "RS256",
        "ES256",
        "EdDSA",
      ]);

      const disabled = provider({ assertions: false });
      const metadata = disabled.getMetadata();
      expect(metadata["token_endpoint_auth_methods_supported"]).not.toContain("private_key_jwt");
      expect(metadata["token_endpoint_auth_signing_alg_values_supported"]).toBeUndefined();
      const key = clientKey("ES256");
      expect(yield* refusal(registerKeyClient(disabled, { jwks: { keys: [key.jwk] } }))).toBe(
        "invalid_client_metadata",
      );
    }),
  );

  it.each(["RS256", "ES256", "EdDSA"] as const)(
    "issues tokens to a client signing its assertion with %s, and spends each assertion once",
    async (alg) => {
      const service = provider();
      const key = clientKey(alg);
      const registered = await Effect.runPromise(
        registerKeyClient(service, { jwks: { keys: [key.jwk] } }),
      );
      expect(registered.clientSecret).toBeUndefined();
      expect(registered.client.type).toBe("web");
      expect(registered.client.clientSecretHash).toBeUndefined();
      const clientId = registered.client.clientId;

      const assertion = signAssertion(key, claimsFor(clientId));
      const tokens = await Effect.runPromise(exchange(service, clientId, assertionOf(assertion)));
      assert(tokens.refreshToken !== undefined);

      // The same assertion again is a replay, whatever it is sent with.
      expect(
        await Effect.runPromise(refusal(exchange(service, clientId, assertionOf(assertion)))),
      ).toBe("invalid_client");
      // The refresh grant takes a fresh one, found by its `sub` alone.
      const refreshed = service.token({
        grantType: "refresh_token",
        refreshToken: tokens.refreshToken,
        ...assertionOf(signAssertion(key, claimsFor(clientId))),
      });
      expect(await Effect.runPromise(refusal(refreshed))).toBe("succeeded");
    },
  );

  it.effect("refuses an assertion that fails any check", () =>
    Effect.gen(function* () {
      const service = provider();
      const key = clientKey("ES256");
      const stranger = clientKey("ES256");
      const { client } = yield* registerKeyClient(service, { jwks: { keys: [key.jwk] } });
      const id = client.clientId;
      const now = nowSeconds();
      const cases: ReadonlyArray<readonly [string, string]> = [
        ["another key", signAssertion(stranger, claimsFor(id))],
        ["an unknown kid", signAssertion(key, claimsFor(id), { alg: "ES256", kid: "k2" })],
        ["alg none", `${segment({ alg: "none" })}.${segment(claimsFor(id))}.`],
        ["HS256", signAssertion(key, claimsFor(id), { alg: "HS256", kid: "k1" })],
        ["another audience", signAssertion(key, claimsFor(id, { aud: "https://other.test" }))],
        ["another issuer", signAssertion(key, claimsFor(id, { iss: "someone-else" }))],
        ["an expired one", signAssertion(key, claimsFor(id, { exp: now - 120 }))],
        ["one living too long", signAssertion(key, claimsFor(id, { exp: now + 3600 }))],
        ["one not yet valid", signAssertion(key, claimsFor(id, { nbf: now + 600 }))],
        ["one issued in the future", signAssertion(key, claimsFor(id, { iat: now + 61 }))],
        ["no exp", signAssertion(key, Record.remove(claimsFor(id), "exp"))],
        ["no jti", signAssertion(key, Record.remove(claimsFor(id), "jti"))],
        ["not a JWS", "not.a-jws"],
      ];
      const results = yield* outcomes(
        cases.map(([, assertion]) => exchange(service, id, assertionOf(assertion))),
      );
      expect(
        Array.zip(
          cases.map(([label]) => label),
          results,
        ),
      ).toEqual(cases.map(([label]) => [label, "invalid_client"]));
      // A `client_id` naming another client than the assertion's subject.
      const other = yield* registerKeyClient(service, { jwks: { keys: [key.jwk] } });
      expect(
        yield* refusal(
          exchange(service, id, {
            clientId: other.client.clientId,
            ...assertionOf(signAssertion(key, claimsFor(id))),
          }),
        ),
      ).toBe("invalid_client");
    }),
  );

  it.effect("never lets a key-holding client in as public, nor with two methods at once", () =>
    Effect.gen(function* () {
      const service = provider();
      const key = clientKey("ES256");
      const { client } = yield* registerKeyClient(service, { jwks: { keys: [key.jwk] } });
      const id = client.clientId;
      expect(yield* refusal(exchange(service, id, { clientId: id }))).toBe("invalid_client");
      expect(yield* refusal(exchange(service, id, { clientId: id, clientSecret: "guess" }))).toBe(
        "invalid_client",
      );
      expect(
        yield* refusal(
          exchange(service, id, {
            clientSecret: "guess",
            ...assertionOf(signAssertion(key, claimsFor(id))),
          }),
        ),
      ).toBe("invalid_request");
      expect(
        yield* refusal(
          exchange(service, id, {
            clientAssertionType: "urn:example:other",
            clientAssertion: signAssertion(key, claimsFor(id)),
          }),
        ),
      ).toBe("invalid_request");
      // A secret client cannot use an assertion either.
      const secretClient = yield* service.registerDynamicClient({
        redirectUris: [REDIRECT_URI],
        scope: "openid",
      });
      const secretId = secretClient.client.clientId;
      expect(
        yield* refusal(
          exchange(service, secretId, assertionOf(signAssertion(key, claimsFor(secretId)))),
        ),
      ).toBe("invalid_client");
    }),
  );

  it.effect("refuses registration metadata that names no usable public keys", () =>
    Effect.gen(function* () {
      const service = provider();
      const key = clientKey("ES256");
      const rsa = testJwsKeyPair("RS256");
      const cases: ReadonlyArray<{ readonly jwks?: Types.JsonObject; readonly jwksUri?: string }> =
        [
          {},
          { jwks: { keys: [key.jwk] }, jwksUri: JWKS_URI },
          { jwks: { keys: [] } },
          { jwks: { keys: [{ ...key.jwk, d: "private" }] } },
          { jwks: { keys: [{ kty: "oct", k: "c2VjcmV0" }] } },
          { jwks: { keys: globalThis.Array.from({ length: 11 }, () => key.jwk) } },
          { jwks: { keys: [{ ...rsa.publicKeyJwk, alg: "PS256" }] } },
          // Without an HttpClient there is nothing to fetch a jwks_uri with.
          { jwksUri: JWKS_URI },
        ];
      expect(yield* outcomes(cases.map((keys) => registerKeyClient(service, keys)))).toEqual(
        cases.map(() => "invalid_client_metadata"),
      );
    }),
  );

  it.live("reads a jwks_uri through the outbound client and keeps the keys it fetched", () =>
    Effect.gen(function* () {
      const key = clientKey("EdDSA");
      const jwks = jwksClient({ keys: [key.jwk] });
      const service = provider({ http: jwks.layer });
      expect(
        yield* refusal(registerKeyClient(service, { jwksUri: "http://127.0.0.1/jwks.json" })),
      ).toBe("invalid_client_metadata");
      const { client } = yield* registerKeyClient(service, { jwksUri: JWKS_URI });
      expect(client.jwksUri).toBe(JWKS_URI);
      expect(jwks.fetched).toEqual([]);

      const twice = [1, 2].map(() =>
        exchange(
          service,
          client.clientId,
          assertionOf(signAssertion(key, claimsFor(client.clientId))),
        ),
      );
      expect(yield* outcomes(twice)).toEqual(["succeeded", "succeeded"]);
      expect(jwks.fetched).toEqual([JWKS_URI]);
    }),
  );

  it.live(
    "revokes a token for a client authenticating with an assertion addressed to the revocation endpoint",
    () =>
      Effect.gen(function* () {
        const service = provider();
        const key = clientKey("ES256");
        const { client } = yield* registerKeyClient(service, { jwks: { keys: [key.jwk] } });
        const id = client.clientId;
        const tokens = yield* exchange(service, id, assertionOf(signAssertion(key, claimsFor(id))));
        yield* service.revoke({
          token: tokens.accessToken,
          ...assertionOf(signAssertion(key, claimsFor(id, { aud: `${ISSUER}/oauth2/revoke` }))),
        });
        expect(yield* refusal(service.userinfo(tokens.accessToken))).not.toBe("succeeded");
      }),
  );

  it.live("authenticates a trusted client configured with jwks", () =>
    Effect.gen(function* () {
      const key = clientKey("RS256");
      const service = provider({
        config: {
          ...config,
          trustedClients: [
            {
              clientId: "first-party",
              name: "App",
              redirectUris: [REDIRECT_URI],
              jwks: { keys: [key.jwk] },
            },
          ],
        },
      });
      const assertion = signAssertion(key, claimsFor("first-party", { aud: ISSUER }));
      expect(yield* refusal(exchange(service, "first-party", assertionOf(assertion)))).toBe(
        "succeeded",
      );
      expect(yield* refusal(exchange(service, "first-party", { clientId: "first-party" }))).toBe(
        "invalid_client",
      );
    }),
  );
});
