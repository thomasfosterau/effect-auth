/**
 * Pushed authorization requests (RFC 9126), the DPoP binding of a code (RFC
 * 9449 §10) and the FAPI 2.0 profile, against the provider service.
 */
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Predicate from "effect/Predicate";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import * as TestClock from "effect/testing/TestClock";
import { describe, expect } from "vite-plus/test";
import type { JwtAlgorithm } from "./Jwt.ts";
import { generatePKCE } from "./oauth/OAuth.ts";
import { CLIENT_ASSERTION_TYPE } from "./OidcClientAssertion.ts";
import type * as OidcProvider from "./OidcProvider.ts";
import {
  ISSUER,
  makeOidcProvider,
  REDIRECT_URI,
  type Service,
  TOKEN_ENDPOINT,
  USERINFO_ENDPOINT,
  user,
} from "./testing/OidcProviderFixture.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";
import { testJwsKeyPair, testSignJws, type TestJwsAlgorithm } from "./testing/TestJws.ts";
import type * as Types from "./Types.ts";

const PAR_ENDPOINT = `${ISSUER}/oauth2/par`;
const SECRET = "rp-secret";
const HOUR = 60 * 60 * 1000;

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

const keyPair = (alg: TestJwsAlgorithm) => {
  const pair = testJwsKeyPair(alg);
  return { alg, pem: pair.privateKeyPem, jwk: pair.publicKeyJwk };
};
type KeyPair = ReturnType<typeof keyPair>;

const sign = (key: KeyPair, header: Types.JsonObject, claims: Types.JsonObject) => {
  const input = `${segment(header)}.${segment(claims)}`;
  return `${input}.${Base64Url.encode(testSignJws(key.alg, new TextEncoder().encode(input), key.pem))}`;
};

let jti = 0;
/** The claims every signed JWT here carries, at the test clock's time. */
const stamped = (claims: Types.JsonObject) =>
  Effect.map(DateTime.now, (now) => {
    jti += 1;
    const iat = Math.floor(DateTime.toEpochMillis(now) / 1000);
    return { iat, jti: `jti-${jti}`, ...claims };
  });

/** A DPoP proof by `key` for a `POST` to `htu`. */
const proof = (key: KeyPair, htu: string, more: Types.JsonObject = {}) =>
  Effect.map(stamped({ htm: "POST", htu, ...more }), (claims) =>
    sign(key, { typ: "dpop+jwt", alg: key.alg, jwk: key.jwk }, claims),
  );

const accessTokenHash = (token: string) =>
  Effect.flatMap(Digest.Digest, (digest) =>
    digest.digest(Digest.sha256, new TextEncoder().encode(token)),
  ).pipe(Effect.map(Base64Url.encode), Effect.provide(testCryptoLayer));

/** `private_key_jwt` credentials of the client `rp`, for `aud`. */
const assertion = (key: KeyPair, aud: Schema.Json = ISSUER) =>
  Effect.gen(function* () {
    const claims = yield* stamped({ iss: "rp", sub: "rp", aud });

    return {
      clientAssertionType: CLIENT_ASSERTION_TYPE,
      clientAssertion: sign(key, { alg: key.alg, typ: "JWT" }, { ...claims, exp: claims.iat + 60 }),
    };
  });

const rp = {
  clientId: "rp",
  name: "RP",
  redirectUris: [REDIRECT_URI],
  grantTypes: ["authorization_code", "refresh_token"],
  skipConsent: true,
} as const;

/** The provider with the confidential client `rp` and PAR on, at the test epoch. */
const provider = (
  config: Partial<OidcProvider.OidcProviderConfig> = {},
  options: { readonly replayStore?: boolean; readonly pushedRequests?: boolean } = {},
) =>
  Effect.andThen(
    atTestEpoch,
    makeOidcProvider({
      ...options,
      config: {
        par: {},
        trustedClients: [{ ...rp, clientSecret: Redacted.make(SECRET) }],
        ...config,
      },
    }),
  );

const secret = { clientId: "rp", clientSecret: SECRET };

/** Push a well-formed request with `parameters` added, and give the verifier of its code. */
const push = (
  service: Service,
  parameters: Partial<OidcProvider.OidcAuthorizationParameters> = {},
  request: Partial<OidcProvider.OidcPushRequest> = secret,
) =>
  Effect.gen(function* () {
    const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
    const pushed = yield* service.pushAuthorizationRequest({
      parameters: {
        responseType: "code",
        redirectUri: REDIRECT_URI,
        scope: "openid offline_access",
        state: "s1",
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: "S256",
        ...parameters,
      },
      ...request,
    });

    return { ...pushed, codeVerifier: pkce.codeVerifier };
  });

type Pushed = Effect.Success<ReturnType<typeof push>>;

const authorize = (
  service: Service,
  requestUri: string,
  more: Partial<OidcProvider.OidcPushedAuthorizeRequest> = {},
) =>
  Effect.map(
    service.authorize(user, { clientId: "rp", requestUri, ...more }),
    ({ redirectTo }) => new URL(redirectTo),
  );

const errorOf = (url: URL) => url.searchParams.get("error");

/** The code of a pushed request, and a token request for it. */
const redeem = (
  service: Service,
  pushed: Pushed,
  request: Partial<OidcProvider.OidcTokenRequest>,
) =>
  Effect.map(authorize(service, pushed.requestUri), (redirect) => ({
    grantType: "authorization_code",
    code: redirect.searchParams.get("code") ?? "",
    redirectUri: REDIRECT_URI,
    codeVerifier: pushed.codeVerifier,
    ...request,
  }));

/** The code a refused call fails with, or `succeeded`. */
const outcome = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.match(effect, {
    onSuccess: () => "succeeded",
    onFailure: (error) => {
      if (Predicate.hasProperty(error, "error")) return error.error;
      return Predicate.hasProperty(error, "code") ? error.code : "other";
    },
  });

/** Why a provider's build died. */
const buildFailure = <A, E, R>(build: Effect.Effect<A, E, R>) =>
  Effect.map(Effect.exit(build), (exit) =>
    Exit.isFailure(exit) ? Cause.pretty(exit.cause) : "built",
  );

describe("pushed authorization requests (RFC 9126)", () => {
  it.effect("answers a request_uri that stands for the request, once", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const pushed = yield* push(service);
      expect(pushed.requestUri).toMatch(/^urn:ietf:params:oauth:request_uri:.{43}$/);
      expect(pushed.expiresIn).toBe(60);

      const request = yield* redeem(service, pushed, secret);
      expect((yield* service.token(request)).scope).toBe("openid offline_access");
      expect(yield* outcome(authorize(service, pushed.requestUri))).toBe(
        "OIDC_REQUEST_URI_INVALID",
      );
    }),
  );

  it.effect("gives one of two concurrent uses a code", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { requestUri } = yield* push(service);
      const answers = yield* Effect.all(
        [outcomeOf(service, requestUri), outcomeOf(service, requestUri)],
        { concurrency: "unbounded" },
      );
      expect(answers.filter((answer) => answer === "code")).toHaveLength(1);
    }),
  );

  it.effect("refuses a request_uri that expired, is unknown or is another client's", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { requestUri } = yield* push(service);
      expect(yield* outcome(authorize(service, requestUri, { clientId: "other" }))).toBe(
        "OIDC_REQUEST_URI_INVALID",
      );
      expect(yield* outcome(authorize(service, `${requestUri}x`))).toBe("OIDC_REQUEST_URI_INVALID");
      yield* TestClock.adjust("61 seconds");
      expect(yield* outcome(authorize(service, requestUri))).toBe("OIDC_REQUEST_URI_INVALID");
      expect(yield* outcome(service.authorizeAnonymous({ clientId: "rp", requestUri }))).toBe(
        "OIDC_REQUEST_URI_INVALID",
      );
    }),
  );

  it.effect("survives a sign-in longer than its own lifetime", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { requestUri } = yield* push(service);
      const login = new URL(
        (yield* service.authorizeAnonymous({ clientId: "rp", requestUri })).redirectTo,
      );
      const resume = new URL(login.searchParams.get("redirect_to") ?? "", ISSUER).searchParams;
      expect(resume.get("request_uri")).toBe(requestUri);
      const interaction = resume.get("interaction") ?? "";

      yield* TestClock.adjust("20 minutes");
      const at = DateTime.toEpochMillis(yield* DateTime.now);
      const signedIn = { authentication: { at, methods: ["password"] } };
      // Without the interaction, or with a made-up one, the lifetime holds.
      expect(yield* outcome(authorize(service, requestUri, signedIn))).toBe(
        "OIDC_REQUEST_URI_INVALID",
      );
      expect(
        yield* outcome(authorize(service, requestUri, { ...signedIn, interaction: "guess" })),
      ).toBe("OIDC_REQUEST_URI_INVALID");
      const answer = yield* authorize(service, requestUri, { ...signedIn, interaction });
      expect(answer.searchParams.get("state")).toBe("s1");
      expect(answer.searchParams.has("code")).toBe(true);
    }),
  );

  it.effect("refuses a parameter beside the request_uri that says otherwise", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const { requestUri } = yield* push(service);
      expect(errorOf(yield* authorize(service, requestUri, { scope: "openid email" }))).toBe(
        "invalid_request",
      );
      expect(errorOf(yield* authorize(service, requestUri, { nonce: "injected" }))).toBe(
        "invalid_request",
      );
      const repeated = yield* authorize(service, requestUri, {
        responseType: "code",
        scope: "openid offline_access",
      });
      expect(repeated.searchParams.has("code")).toBe(true);
    }),
  );

  it.effect("is spent by the consent answer, a refusal included", () =>
    Effect.gen(function* () {
      const service = yield* provider({
        consentPage: "https://idp.test/consent",
        trustedClients: [{ ...rp, skipConsent: false, clientSecret: Redacted.make(SECRET) }],
      });
      const { requestUri } = yield* push(service);
      const ask = Effect.map(
        authorize(service, requestUri),
        (page) => page.searchParams.get("consent_code") ?? "",
      );
      // Reloading asks again; the first answer spends the request for both.
      const [first, second] = [yield* ask, yield* ask];
      const denied = yield* service.consent(user.id, first, false);
      expect(errorOf(new URL(denied.redirectTo))).toBe("access_denied");
      expect(yield* outcome(service.consent(user.id, second, true))).toBe("OIDC_CONSENT_INVALID");
      expect(yield* outcome(authorize(service, requestUri))).toBe("OIDC_REQUEST_URI_INVALID");
    }),
  );

  it.effect("authenticates the client and validates the request when it is pushed", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const refused = (
        parameters: Partial<OidcProvider.OidcAuthorizationParameters>,
        request: Partial<OidcProvider.OidcPushRequest> = {},
      ) => outcome(push(service, parameters, { ...secret, ...request }));
      expect(yield* refused({}, { clientSecret: "wrong" })).toBe("invalid_client");
      expect(yield* refused({}, { requestUri: "urn:x" })).toBe("invalid_request");
      expect(yield* refused({}, { request: "e30." })).toBe("request_not_supported");
      expect(yield* refused({ redirectUri: "https://evil.test/cb" })).toBe("invalid_request");
      expect(yield* refused({ responseType: "token" })).toBe("unsupported_response_type");
      expect(yield* refused({ scope: "openid admin" })).toBe("invalid_scope");
      expect(yield* refused({ codeChallengeMethod: "plain" })).toBe("invalid_request");
      expect(yield* refused({ prompt: "none login" })).toBe("invalid_request");
      expect(yield* refused({ maxAge: Number.NaN })).toBe("invalid_request");
      expect(yield* refused({ dpopJkt: "short" })).toBe("invalid_request");
    }),
  );

  it.effect("refuses a request that was not pushed when required", () =>
    Effect.gen(function* () {
      const service = yield* provider({ par: { required: true } });
      const plain = {
        clientId: "rp",
        responseType: "code",
        redirectUri: REDIRECT_URI,
        scope: "openid",
      };
      expect(errorOf(new URL((yield* service.authorize(user, plain)).redirectTo))).toBe(
        "invalid_request",
      );
      const anonymous = yield* service.authorizeAnonymous(plain);
      expect(errorOf(new URL(anonymous.redirectTo))).toBe("invalid_request");
      const { requestUri } = yield* push(service);
      expect((yield* authorize(service, requestUri)).searchParams.has("code")).toBe(true);
      expect(service.getMetadata()).toMatchObject({
        pushed_authorization_request_endpoint: PAR_ENDPOINT,
        require_pushed_authorization_requests: true,
      });
    }),
  );

  it.effect("is off without config.par", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const service = yield* makeOidcProvider();
      expect(service.parEnabled).toBe(false);
      expect(service.getMetadata()).not.toHaveProperty("pushed_authorization_request_endpoint");
      expect(yield* outcome(push(service))).toBe("invalid_request");
    }),
  );

  it.effect("dies at build without its store, or with a lifetime of 10 minutes", () =>
    Effect.gen(function* () {
      expect(yield* buildFailure(provider({}, { pushedRequests: false }))).toContain(
        "OidcPushedRequestStore",
      );
      expect(
        yield* buildFailure(provider({ par: { requestUriLifetime: "10 minutes" } })),
      ).toContain("requestUriLifetime");
    }),
  );
});

/** `code` for an answer with one, else the error. */
const outcomeOf = (service: Service, requestUri: string) =>
  outcome(authorize(service, requestUri)).pipe(
    Effect.map((answer) => (answer === "succeeded" ? "code" : answer)),
  );

describe("a code bound to a DPoP key (RFC 9449 §10)", () => {
  it.effect("is redeemed only with a proof by the key that pushed it, and survives another's", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const [key, thief] = [keyPair("ES256"), keyPair("ES256")];
      const pushed = yield* push(
        service,
        {},
        { ...secret, dpopProof: yield* proof(key, PAR_ENDPOINT) },
      );
      const request = yield* redeem(service, pushed, secret);
      expect(yield* outcome(service.token(request))).toBe("invalid_dpop_proof");
      const stolen = { ...request, dpopProof: yield* proof(thief, TOKEN_ENDPOINT) };
      expect(yield* outcome(service.token(stolen))).toBe("invalid_dpop_proof");
      const tokens = yield* service.token({
        ...request,
        dpopProof: yield* proof(key, TOKEN_ENDPOINT),
      });
      expect(tokens.tokenType).toBe("DPoP");
    }),
  );

  it.effect("refuses a dpop_jkt that is not the proof's key, or a proof for another endpoint", () =>
    Effect.gen(function* () {
      const service = yield* provider();
      const key = keyPair("ES256");
      const pushWith = (htu: string, dpopJkt?: string) =>
        Effect.flatMap(proof(key, htu), (dpopProof) =>
          outcome(
            push(service, dpopJkt === undefined ? {} : { dpopJkt }, { ...secret, dpopProof }),
          ),
        );
      expect(yield* pushWith(PAR_ENDPOINT, "A".repeat(43))).toBe("invalid_dpop_proof");
      expect(yield* pushWith(TOKEN_ENDPOINT)).toBe("invalid_dpop_proof");
      expect(yield* pushWith(PAR_ENDPOINT)).toBe("succeeded");
    }),
  );
});

/** The FAPI 2.0 provider whose client `rp` holds `key`. */
const fapi = (key: KeyPair, config: Partial<OidcProvider.OidcProviderConfig> = {}) => {
  const { par: _, ...base }: Partial<OidcProvider.OidcProviderConfig> = config;
  return Effect.andThen(
    atTestEpoch,
    makeOidcProvider({
      config: {
        profile: "fapi2",
        trustedClients: [{ ...rp, jwks: { keys: [key.jwk] } }],
        ...base,
      },
    }),
  );
};

describe('profile: "fapi2"', () => {
  it.effect("runs the whole flow, and leaves the refresh token in use", () =>
    Effect.gen(function* () {
      const [key, dpop] = [keyPair("ES256"), keyPair("EdDSA")];
      const service = yield* fapi(key);
      const pushed = yield* push(service, {}, yield* assertion(key));
      const request = yield* redeem(service, pushed, yield* assertion(key));
      const tokens = yield* service.token({
        ...request,
        dpopProof: yield* proof(dpop, TOKEN_ENDPOINT),
      });
      expect(tokens.tokenType).toBe("DPoP");
      const refreshToken = tokens.refreshToken ?? "";
      const refresh = Effect.fn(function* () {
        return yield* service.token({
          grantType: "refresh_token",
          refreshToken,
          ...(yield* assertion(key)),
          dpopProof: yield* proof(dpop, TOKEN_ENDPOINT),
        });
      });
      const [first, second] = [yield* refresh(), yield* refresh()];
      expect(first.refreshToken).toBeUndefined();
      const present = Effect.fn(function* () {
        const { accessToken } = second;
        const ath = yield* accessTokenHash(accessToken);
        const dpopProof = yield* proof(dpop, USERINFO_ENDPOINT, { htm: "GET", ath });
        return yield* service.userinfo(accessToken, { scheme: "DPoP", dpopProof });
      });
      expect(yield* outcome(present())).toBe("succeeded");

      yield* service.revoke({ token: refreshToken, ...(yield* assertion(key)) });
      expect(yield* outcome(refresh())).toBe("invalid_grant");
      expect(yield* outcome(present())).toBe("OIDC_ACCESS_TOKEN_INVALID");
    }),
  );

  it.effect("ends a refresh token at its expiry", () =>
    Effect.gen(function* () {
      const [key, dpop] = [keyPair("ES256"), keyPair("ES256")];
      const service = yield* fapi(key, { refreshTokenExpiresIn: "1 hour" });
      const pushed = yield* push(service, {}, yield* assertion(key));
      const request = yield* redeem(service, pushed, yield* assertion(key));
      const tokens = yield* service.token({
        ...request,
        dpopProof: yield* proof(dpop, TOKEN_ENDPOINT),
      });
      yield* TestClock.adjust(HOUR + 1000);
      expect(
        yield* outcome(
          service.token({
            grantType: "refresh_token",
            refreshToken: tokens.refreshToken ?? "",
            ...(yield* assertion(key)),
            dpopProof: yield* proof(dpop, TOKEN_ENDPOINT),
          }),
        ),
      ).toBe("invalid_grant");
    }),
  );

  it.effect("refuses other client authentication, unbound tokens and other algorithms", () =>
    Effect.gen(function* () {
      const [key, rsa] = [keyPair("ES256"), keyPair("RS256")];
      const service = yield* fapi(key, {
        trustedClients: [{ ...rp, jwks: { keys: [key.jwk, rsa.jwk] } }],
      });
      expect(yield* outcome(push(service))).toBe("invalid_client");
      const audiences: ReadonlyArray<Schema.Json> = [TOKEN_ENDPOINT, PAR_ENDPOINT, [ISSUER]];
      const refused = yield* Effect.forEach(
        audiences,
        (aud) =>
          Effect.flatMap(assertion(key, aud), (credentials) =>
            outcome(push(service, {}, credentials)),
          ),
        { concurrency: 1 },
      );
      expect(refused).toEqual(["invalid_client", "invalid_client", "invalid_client"]);
      expect(yield* outcome(push(service, {}, yield* assertion(rsa)))).toBe("invalid_client");

      const pushed = yield* push(service, {}, yield* assertion(key));
      const request = yield* redeem(service, pushed, {});
      expect(yield* outcome(service.token({ ...request, ...(yield* assertion(key)) }))).toBe(
        "invalid_dpop_proof",
      );
      expect(
        yield* outcome(
          service.token({
            ...request,
            ...(yield* assertion(key)),
            dpopProof: yield* proof(rsa, TOKEN_ENDPOINT),
          }),
        ),
      ).toBe("invalid_dpop_proof");
      expect(
        yield* outcome(service.registerClient({ name: "App", redirectUris: [REDIRECT_URI] })),
      ).toBe("OIDC_CLIENT_STATIC");
      expect(
        yield* outcome(
          service.registerDynamicClient({
            redirectUris: [REDIRECT_URI],
            tokenEndpointAuthMethod: "none",
          }),
        ),
      ).toBe("invalid_client_metadata");
    }),
  );

  it.effect("advertises what it holds to", () =>
    Effect.gen(function* () {
      const service = yield* fapi(keyPair("ES256"));
      expect(service.getMetadata()).toMatchObject({
        require_pushed_authorization_requests: true,
        token_endpoint_auth_methods_supported: ["private_key_jwt"],
        token_endpoint_auth_signing_alg_values_supported: ["ES256", "EdDSA"],
        dpop_signing_alg_values_supported: ["ES256", "EdDSA"],
      });
    }),
  );

  it.effect("gives a code 60 seconds", () =>
    Effect.gen(function* () {
      const [key, dpop] = [keyPair("ES256"), keyPair("ES256")];
      const service = yield* fapi(key);
      const pushed = yield* push(service, {}, yield* assertion(key));
      const request = yield* redeem(service, pushed, {});
      yield* TestClock.adjust("61 seconds");
      expect(
        yield* outcome(
          service.token({
            ...request,
            ...(yield* assertion(key)),
            dpopProof: yield* proof(dpop, TOKEN_ENDPOINT),
          }),
        ),
      ).toBe("invalid_grant");
    }),
  );

  const key = keyPair("ES256");
  const trustedClients = [{ ...rp, jwks: { keys: [key.jwk] } }];
  it.effect.each<{
    readonly problem: string;
    readonly config?: Partial<OidcProvider.OidcProviderConfig>;
    readonly replayStore?: boolean;
    readonly jwtAlgorithm?: JwtAlgorithm;
  }>([
    {
      problem: "clients without jwks (only private_key_jwt is allowed): rp",
      config: { trustedClients: [{ ...rp, clientSecret: Redacted.make(SECRET) }] },
    },
    {
      problem: "an http redirect URI",
      config: {
        trustedClients: [
          {
            ...rp,
            jwks: { keys: [key.jwk] },
            redirectUris: ["http://127.0.0.1:8080/cb", "http://127.0.0.1.evil.test/cb"],
          },
        ],
      },
    },
    { problem: "no OidcJwtReplayStore", replayStore: false },
    { problem: "codeExpiresIn over 60 seconds", config: { codeExpiresIn: "2 minutes" } },
    { problem: "requirePKCE: false", config: { requirePKCE: false } },
    { problem: "par.required: false", config: { par: { required: false } } },
    { problem: "signs with none of PS256, ES256 and EdDSA", jwtAlgorithm: "RS256" },
  ])("dies at build with $problem", ({ config, problem, ...options }) =>
    Effect.gen(function* () {
      const died = yield* buildFailure(
        makeOidcProvider({
          ...options,
          config: {
            profile: "fapi2",
            ...(options.replayStore !== false && { trustedClients }),
            ...config,
          },
        }),
      );
      expect(died).toContain(problem);
    }),
  );
});
