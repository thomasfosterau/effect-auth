import { assert, describe, expect, it } from "vite-plus/test";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { IdentifierStore, memoryIdentifierStore } from "./Identifier.ts";
import { JwtKeyStore, JwtService } from "./Jwt.ts";
import { generatePKCE } from "./oauth/OAuth.ts";
import {
  memoryOidcJwtReplayStore,
  OidcClientStore,
  OidcCodeStore,
  OidcConsentStore,
  OidcJwtReplayStore,
  OidcTokenStore,
  type OidcProviderConfig,
  type OidcProviderService,
  type OidcTokenRequest,
} from "./OidcProvider.ts";
import * as OidcProvider from "./OidcProvider.ts";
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
const USERINFO_ENDPOINT = `${ISSUER}/oauth2/userinfo`;
const REDIRECT_URI = "https://rp.test/cb";

const config: OidcProviderConfig = {
  issuer: ISSUER,
  loginPage: "https://idp.test/login",
  dynamicRegistration: { skipConsent: true },
};

const user: Types.User = {
  id: "u1",
  name: "Ada",
  createdAt: DateTime.toDateUtc(DateTime.makeUnsafe(0)),
  updatedAt: DateTime.toDateUtc(DateTime.makeUnsafe(0)),
  attributes: {},
};

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

const proofKey = (alg: TestJwsAlgorithm = "ES256") => {
  const pair = testJwsKeyPair(alg);
  return { alg, pem: pair.privateKeyPem, jwk: pair.publicKeyJwk };
};
type ProofKey = ReturnType<typeof proofKey>;

const nowSeconds = () => Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000);

const accessTokenHash = (token: string) =>
  Effect.runPromise(
    Effect.flatMap(Digest.Digest, (digest) =>
      digest.digest(Digest.sha256, new TextEncoder().encode(token)),
    ).pipe(Effect.map(Base64Url.encode), Effect.provide(testCryptoLayer)),
  );

let jti = 0;
/**
 * An RFC 9449 §4.2 proof signed by `key`, for the token endpoint unless the
 * claims say otherwise; `signer` signs it in place of `key`.
 */
const proof = (
  key: ProofKey,
  claims: Types.JsonObject = {},
  header: Types.JsonObject = {},
  signer: ProofKey = key,
) => {
  jti += 1;
  const input = `${segment({ typ: "dpop+jwt", alg: key.alg, jwk: key.jwk, ...header })}.${segment({
    jti: `proof-${jti}`,
    htm: "POST",
    htu: TOKEN_ENDPOINT,
    iat: nowSeconds(),
    ...claims,
  })}`;
  const signature = testSignJws(signer.alg, new TextEncoder().encode(input), signer.pem);
  return `${input}.${Base64Url.encode(signature)}`;
};

/** A proof presenting `accessToken` at the userinfo endpoint. */
const userinfoProof = async (key: ProofKey, accessToken: string, claims: Types.JsonObject = {}) =>
  proof(key, {
    htm: "GET",
    htu: USERINFO_ENDPOINT,
    ath: await accessTokenHash(accessToken),
    ...claims,
  });

const provider = (options: { readonly dpop?: boolean } = {}) => {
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
    options.dpop === false
      ? Layer.empty
      : Layer.succeed(OidcJwtReplayStore, memoryOidcJwtReplayStore()),
  );
  return Effect.runSync(OidcProvider.make(config).pipe(Effect.provide(stores)));
};

type Service = typeof OidcProviderService.Service;

const register = (service: Service, metadata: Partial<OidcProvider.OidcClientMetadata> = {}) =>
  Effect.runPromise(
    service.registerDynamicClient({
      redirectUris: [REDIRECT_URI],
      tokenEndpointAuthMethod: "none",
      grantTypes: ["authorization_code", "refresh_token"],
      scope: "openid offline_access",
      ...metadata,
    }),
  );

/** Exchange a fresh PKCE-protected code for `clientId`'s tokens. */
const exchange = (service: Service, clientId: string, request: Partial<OidcTokenRequest>) =>
  Effect.gen(function* () {
    const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
    const authorized = yield* service.authorize(user, {
      responseType: "code",
      clientId,
      redirectUri: REDIRECT_URI,
      scope: "openid offline_access",
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: "S256",
    });
    return yield* service.token({
      grantType: "authorization_code",
      code: new URL(authorized.redirectTo).searchParams.get("code") ?? "",
      redirectUri: REDIRECT_URI,
      codeVerifier: pkce.codeVerifier,
      clientId,
      ...request,
    });
  });

/** The OAuth error code (or provider message) a refused call fails with, or `succeeded`. */
const outcome = <A, E>(effect: Effect.Effect<A, E>) =>
  Effect.runPromise(
    Effect.match(effect, {
      onSuccess: () => "succeeded",
      onFailure: (error) =>
        P.hasProperty(error, "error") && P.isString(error.error)
          ? error.error
          : P.hasProperty(error, "message") && P.isString(error.message)
            ? error.message
            : "other",
    }),
  );

describe("DPoP-bound tokens (RFC 9449)", () => {
  it("is advertised, and registrable, only with an OidcJwtReplayStore", async () => {
    expect(
      provider().getAuthorizationServerMetadata()["dpop_signing_alg_values_supported"],
    ).toEqual(["ES256", "RS256", "EdDSA"]);
    const without = provider({ dpop: false });
    expect(without.getMetadata()["dpop_signing_alg_values_supported"]).toBeUndefined();
    expect(
      await outcome(
        without.registerDynamicClient({
          redirectUris: [REDIRECT_URI],
          tokenEndpointAuthMethod: "none",
          dpopBoundAccessTokens: true,
        }),
      ),
    ).toBe("invalid_client_metadata");

    // Without support a proof is ignored and the token is a bearer token.
    const { client } = await register(without);
    const key = proofKey();
    const tokens = await Effect.runPromise(
      exchange(without, client.clientId, { dpopProof: proof(key) }),
    );
    expect(tokens.tokenType).toBe("Bearer");
    expect(await outcome(without.userinfo(tokens.accessToken))).toBe("succeeded");
  });

  it.each(["ES256", "RS256", "EdDSA"] as const)(
    "binds a public client's tokens to its %s key and accepts them only with a proof by it",
    async (alg) => {
      const service = provider();
      const { client } = await register(service);
      const key = proofKey(alg);
      const tokens = await Effect.runPromise(
        exchange(service, client.clientId, { dpopProof: proof(key) }),
      );
      expect(tokens.tokenType).toBe("DPoP");
      assert(tokens.refreshToken !== undefined);
      const access = tokens.accessToken;

      const presented = await userinfoProof(key, access);
      expect(
        await outcome(service.userinfo(access, { scheme: "DPoP", dpopProof: presented })),
      ).toBe("succeeded");
      // Each proof is spent once.
      expect(
        await outcome(service.userinfo(access, { scheme: "DPoP", dpopProof: presented })),
      ).toBe("DPoP proof was already used");
      // A bound token is no bearer token, and a proof by another key is no use.
      expect(await outcome(service.userinfo(access))).toBe(
        "A DPoP-bound access token must be presented with a DPoP proof",
      );
      expect(
        await outcome(
          service.userinfo(access, {
            scheme: "DPoP",
            dpopProof: await userinfoProof(proofKey(alg), access),
          }),
        ),
      ).toBe("DPoP proof is signed by another key than the token is bound to");

      // The public client's refresh token is bound too: another key is refused
      // before the rotation, so the family survives for the key's holder.
      expect(
        await outcome(
          service.token({
            grantType: "refresh_token",
            refreshToken: tokens.refreshToken,
            clientId: client.clientId,
            dpopProof: proof(proofKey(alg)),
          }),
        ),
      ).toBe("invalid_dpop_proof");
      expect(
        await outcome(
          service.token({
            grantType: "refresh_token",
            refreshToken: tokens.refreshToken,
            clientId: client.clientId,
          }),
        ),
      ).toBe("invalid_dpop_proof");
      const refreshed = await Effect.runPromise(
        service.token({
          grantType: "refresh_token",
          refreshToken: tokens.refreshToken,
          clientId: client.clientId,
          dpopProof: proof(key),
        }),
      );
      expect(refreshed.tokenType).toBe("DPoP");
    },
  );

  it("leaves a confidential client's refresh token unbound", async () => {
    const service = provider();
    const { client, clientSecret } = await register(service, {
      tokenEndpointAuthMethod: "client_secret_post",
    });
    assert(clientSecret !== undefined);
    const tokens = await Effect.runPromise(
      exchange(service, client.clientId, { clientSecret, dpopProof: proof(proofKey()) }),
    );
    expect(tokens.tokenType).toBe("DPoP");
    assert(tokens.refreshToken !== undefined);
    const refreshed = await Effect.runPromise(
      service.token({
        grantType: "refresh_token",
        refreshToken: tokens.refreshToken,
        clientId: client.clientId,
        clientSecret,
      }),
    );
    expect(refreshed.tokenType).toBe("Bearer");
    expect(await outcome(service.userinfo(refreshed.accessToken))).toBe("succeeded");
    // An unbound token is not presented under the DPoP scheme.
    expect(
      await outcome(
        service.userinfo(refreshed.accessToken, {
          scheme: "DPoP",
          dpopProof: await userinfoProof(proofKey(), refreshed.accessToken),
        }),
      ),
    ).toBe("The access token is not DPoP-bound");
  });

  it("refuses a client registered for bound tokens that sends no proof", async () => {
    const service = provider();
    const { client } = await register(service, { dpopBoundAccessTokens: true });
    expect(client.dpopBoundAccessTokens).toBe(true);
    expect(await outcome(exchange(service, client.clientId, {}))).toBe("invalid_dpop_proof");
    expect(
      await outcome(exchange(service, client.clientId, { dpopProof: proof(proofKey()) })),
    ).toBe("succeeded");
  });

  it("refuses a proof that fails any check, leaving the code unspent", async () => {
    const service = provider();
    const { client } = await register(service);
    const key = proofKey();
    const old = nowSeconds() - 10 * 60;
    const refused = [
      proof(key, {}, { typ: "JWT" }),
      proof(key, {}, { alg: "none" }),
      proof(key, {}, { jwk: { ...key.jwk, d: "private" } }),
      proof(key, {}, {}, proofKey()),
      proof(key, { htm: "GET" }),
      proof(key, { htu: `${ISSUER}/oauth2/revoke` }),
      proof(key, { iat: old }),
      proof(key, { iat: nowSeconds() + 5 * 60 }),
      proof(key, { jti: "" }),
      "not.a.proof",
    ];
    const results = await Effect.runPromise(
      Effect.forEach(
        refused,
        (dpopProof) =>
          Effect.match(exchange(service, client.clientId, { dpopProof }), {
            onSuccess: () => "succeeded",
            onFailure: (error) => (P.hasProperty(error, "error") ? error.error : "other"),
          }),
        { concurrency: 1 },
      ),
    );
    expect(results).toEqual(refused.map(() => "invalid_dpop_proof"));
    // `htu` is compared without its query.
    expect(
      await outcome(
        exchange(service, client.clientId, {
          dpopProof: proof(key, { htu: `${TOKEN_ENDPOINT}?x=1` }),
        }),
      ),
    ).toBe("succeeded");
  });

  it("refuses a userinfo proof without the token's hash", async () => {
    const service = provider();
    const { client } = await register(service);
    const key = proofKey();
    const tokens = await Effect.runPromise(
      exchange(service, client.clientId, { dpopProof: proof(key) }),
    );
    const presentations = [
      await userinfoProof(key, tokens.accessToken, { ath: await accessTokenHash("another") }),
      proof(key, { htm: "GET", htu: USERINFO_ENDPOINT }),
      await userinfoProof(key, tokens.accessToken, { htm: "POST" }),
    ];
    const results = await Effect.runPromise(
      Effect.forEach(
        presentations,
        (dpopProof) =>
          Effect.match(service.userinfo(tokens.accessToken, { scheme: "DPoP", dpopProof }), {
            onSuccess: () => "succeeded",
            onFailure: () => "refused",
          }),
        { concurrency: 1 },
      ),
    );
    expect(results).toEqual(["refused", "refused", "refused"]);
  });
});
