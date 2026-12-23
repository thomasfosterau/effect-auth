import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import * as DateTime from "effect/DateTime";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import * as Cipher from "../Cipher.ts";
import { memoryOidcJwtReplayStore, OidcJwtReplayStore } from "../OidcProvider.ts";
import { testCryptoLayer, testKey } from "../testing/TestCrypto.ts";
import {
  WALLET_ISSUER_JWK,
  WALLET_ISSUER_ROOT,
  WALLET_REQUEST,
  WALLET_RESPONSES,
} from "../testing/WalletResponses.ts";
import * as DigitalCredentials from "./index.ts";

const NS = DigitalCredentials.MDL_NAMESPACE;

/** The four responses answer one request, so each test has a replay store of its own. */
const verifier = DigitalCredentials.DigitalCredentialVerifier.layer({
  origins: [WALLET_REQUEST.origin],
  formats: [
    DigitalCredentials.mdoc({
      issuers: [{ id: "utopia", certificates: [WALLET_ISSUER_ROOT] }],
      revocation: "none",
    }),
    DigitalCredentials.sdJwtVc({
      issuers: [
        { id: "utopia", certificates: [WALLET_ISSUER_ROOT] },
        { id: "example", issuer: "https://issuer.example", jwks: [WALLET_ISSUER_JWK] },
      ],
      revocation: "none",
    }),
  ],
  requests: {
    identity: {
      credentials: [
        DigitalCredentials.mdocCredential({
          id: "mdl",
          doctype: DigitalCredentials.MDL_DOCTYPE,
          claims: [
            [NS, "family_name"],
            [NS, "birth_date"],
            [NS, "document_number"],
            { path: [NS, "age_over_18"], values: [true] },
          ],
        }),
        DigitalCredentials.sdJwtVcCredential({
          id: "pid",
          types: ["https://credentials.example/pid"],
          claims: [
            ["given_name"],
            ["address", "country"],
            ["nationalities", 0],
            ["document_number"],
          ],
        }),
      ],
    },
  },
}).pipe(
  Layer.provide(Layer.sync(OidcJwtReplayStore, memoryOidcJwtReplayStore)),
  Layer.provideMerge(testCryptoLayer),
);

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.JsonObject));

/** The state the verifier would have sealed for the request the wallets answered. */
const fixtureState = Effect.fn("fixtureState")(function* () {
  const at = DateTime.toEpochMillis(DateTime.makeUnsafe(WALLET_REQUEST.at));
  yield* TestClock.setTime(at);
  const sealer = yield* Cipher.secretSealer({
    key: Effect.succeed(testKey("digital-credential-request")),
    purpose: "digital-credential-request",
  });
  return yield* sealer.seal(
    encodeJson({
      nonce: WALLET_REQUEST.nonce,
      key: WALLET_REQUEST.key,
      request: "identity",
      origin: WALLET_REQUEST.origin,
      purpose: "test",
      expiresAt: at + 60_000,
    }),
    "state",
  );
});

const present = (protocol: string, response: string) =>
  Effect.gen(function* () {
    const service = yield* DigitalCredentials.DigitalCredentialVerifier;
    return yield* service.complete(
      yield* fixtureState(),
      { protocol, data: { response } },
      { purpose: "test" },
    );
  });

const licence = {
  id: "mdl",
  format: "mso_mdoc",
  type: DigitalCredentials.MDL_DOCTYPE,
  issuerId: "utopia",
  claims: [
    { path: [NS, "family_name"], value: "Lovelace" },
    { path: [NS, "birth_date"], value: "1990-12-10" },
    { path: [NS, "document_number"], value: "DL-1815" },
    { path: [NS, "age_over_18"], value: true },
  ],
};

const identityCard = {
  id: "pid",
  format: "dc+sd-jwt",
  type: "https://credentials.example/pid",
  claims: [
    { path: ["given_name"], value: "Ada" },
    { path: ["address", "country"], value: "UT" },
    { path: ["nationalities", 0], value: "UT" },
    { path: ["document_number"], value: "PID-1815" },
  ],
};

describe("presentations made by other libraries", () => {
  it.effect.each([
    ["an mDL over ISO 18013-7", "org-iso-mdoc", WALLET_RESPONSES.isoMdoc, licence],
    ["an mDL over OpenID4VP", "openid4vp-v1-unsigned", WALLET_RESPONSES.mdoc, licence],
    [
      "an SD-JWT VC signed by a listed key",
      "openid4vp-v1-unsigned",
      WALLET_RESPONSES.sdJwtByKey,
      { ...identityCard, issuerId: "example" },
    ],
    [
      "an SD-JWT VC under a listed certificate",
      "openid4vp-v1-unsigned",
      WALLET_RESPONSES.sdJwtByCertificate,
      { ...identityCard, issuerId: "utopia" },
    ],
  ] as const)("verifies %s", ([, protocol, response, expected]) =>
    Effect.gen(function* () {
      const { credential } = yield* present(protocol, response);
      expect(credential).toMatchObject(expected);
      expect(credential.claims).toEqual(expected.claims);
    }).pipe(Effect.provide(verifier)),
  );
});
