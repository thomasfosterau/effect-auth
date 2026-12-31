/** Mutated requests to the OIDC provider, with proofs and assertions signed by the right key. */
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Base64Url from "effect/encoding/Base64Url";
import { describe, expect } from "vite-plus/test";
import { CLIENT_ASSERTION_TYPE } from "./OidcClientAssertion.ts";
import type * as OidcProvider from "./OidcProvider.ts";
import { FUZZ_TIMEOUT_MS, failingJsonSeeds, jsonMembers } from "./testing/Fuzz.ts";
import {
  exchange,
  ISSUER,
  makeOidcProvider,
  REDIRECT_URI,
  registerClient,
  TOKEN_ENDPOINT,
  user,
} from "./testing/OidcProviderFixture.ts";
import { dpopKey } from "./testing/TestDpop.ts";
import { atTestEpoch, TEST_EPOCH } from "./testing/TestEpoch.ts";
import { testJwsKeyPair, testSignJws } from "./testing/TestJws.ts";

const NOW_S = TEST_EPOCH / 1000;
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

/** A JWT over `parts`' header and claims, whatever they became, with its own `jti`. */
const signed = (parts: Schema.Json, privateKeyPem: string, jti: string): string => {
  const { header = null, claims = null } = jsonMembers(parts);
  const fresh = jsonMembers(claims)["jti"] === "jti" ? { ...jsonMembers(claims), jti } : claims;
  const input = `${segment(header)}.${segment(fresh)}`;
  const signature = testSignJws("ES256", new TextEncoder().encode(input), privateKeyPem);
  return `${input}.${Base64Url.encode(signature)}`;
};

/** `value`'s members as the strings a query or form carries. */
const parameters = (value: Schema.Json) =>
  Record.map(jsonMembers(value), (member) =>
    Predicate.isString(member) ? member : encodeJson(member),
  );

const provider = Effect.fn("provider")(function* () {
  yield* atTestEpoch;
  return yield* makeOidcProvider({ config: { par: {} } });
});

const requestOf = (value: Schema.Json): OidcProvider.OidcAuthorizeRequest => ({
  clientId: "",
  redirectUri: "",
  responseType: "",
  ...parameters(value),
});
const staysHome = ({ redirectTo }: { readonly redirectTo: string }) =>
  [new URL(ISSUER).origin, new URL(REDIRECT_URI).origin].includes(new URL(redirectTo).origin);

describe("mutated OIDC requests", () => {
  it.effect(
    "a DPoP proof is accepted only for its key, method and endpoint",
    () =>
      Effect.gen(function* () {
        const service = yield* provider();
        const { client } = yield* Effect.promise(() => registerClient(service));
        const key = dpopKey();
        const proof = {
          header: { typ: "dpop+jwt", alg: "ES256", jwk: key.jwk },
          claims: { jti: "jti", htm: "POST", htu: TOKEN_ENDPOINT, iat: NOW_S },
        };
        let count = 0;
        const present = (parts: Schema.Json) => {
          count += 1;
          return exchange(service, client.clientId, {
            dpopProof: signed(parts, key.pem, `jti-${count}`),
          });
        };
        yield* present(proof);
        expect(
          yield* failingJsonSeeds([proof], (mutant) =>
            Effect.map(present(mutant), () => {
              const { header = null, claims = null } = jsonMembers(mutant);
              const { htm, htu } = jsonMembers(claims);
              return (
                jsonMembers(header)["typ"] === "dpop+jwt" &&
                htm === "POST" &&
                Predicate.isString(htu) &&
                new URL(htu).href.startsWith(TOKEN_ENDPOINT)
              );
            }),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );

  it.effect(
    "a client assertion is accepted only from its client, for this issuer",
    () =>
      Effect.gen(function* () {
        const service = yield* provider();
        const pair = testJwsKeyPair("ES256");
        const { client } = yield* Effect.promise(() =>
          registerClient(service, {
            tokenEndpointAuthMethod: "private_key_jwt",
            jwks: { keys: [{ ...pair.publicKeyJwk, kid: "k1", alg: "ES256" }] },
          }),
        );
        const { clientId } = client;
        const assertion = {
          header: { alg: "ES256", kid: "k1" },
          claims: { iss: clientId, sub: clientId, aud: ISSUER, jti: "jti", exp: NOW_S + 60 },
        };
        let count = 0;
        const present = (parts: Schema.Json) => {
          count += 1;
          return exchange(service, clientId, {
            clientAssertionType: CLIENT_ASSERTION_TYPE,
            clientAssertion: signed(parts, pair.privateKeyPem, `jti-${count}`),
          });
        };
        yield* present(assertion);
        expect(
          yield* failingJsonSeeds([assertion], (mutant) =>
            Effect.map(present(mutant), () => {
              const { iss, sub, aud, exp } = jsonMembers(jsonMembers(mutant)["claims"] ?? null);
              return (
                iss === clientId &&
                sub === clientId &&
                aud === ISSUER &&
                Predicate.isNumber(exp) &&
                exp > NOW_S
              );
            }),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );

  it.effect(
    "an authorization request redirects only to the provider and the client",
    () =>
      Effect.gen(function* () {
        const service = yield* provider();
        const { client } = yield* Effect.promise(() => registerClient(service));
        const request = {
          responseType: "code",
          responseMode: "query",
          clientId: client.clientId,
          redirectUri: REDIRECT_URI,
          scope: "openid offline_access",
          state: "s",
          nonce: "n",
          codeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          codeChallengeMethod: "S256",
          maxAge: "10",
          claims: `{"id_token":{"email":null}}`,
          acrValues: "a",
        };
        const samples = [
          request,
          { ...request, prompt: "none" },
          { ...request, prompt: "consent" },
        ];
        expect(
          yield* failingJsonSeeds([request, ...samples], (mutant) =>
            Effect.map(service.authorize(user, requestOf(mutant)), staysHome),
          ),
        ).toEqual([]);
        expect(
          yield* failingJsonSeeds([request, ...samples], (mutant) =>
            Effect.map(service.authorizeAnonymous(requestOf(mutant)), staysHome),
          ),
        ).toEqual([]);
        expect(
          yield* failingJsonSeeds([request], (mutant) =>
            Effect.as(
              service.pushAuthorizationRequest({
                clientId: client.clientId,
                parameters: parameters(mutant),
              }),
              true,
            ),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});
