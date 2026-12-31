import { it } from "@effect/vitest";
import type * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Hex from "effect/encoding/Hex";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import { describe, expect } from "vite-plus/test";
import * as Der from "./Der.ts";
import * as DigitalCredentials from "./digitalcredentials/index.ts";
import * as Mdoc from "./digitalcredentials/Mdoc.ts";
import * as WebAuthnCodec from "./multifactor/WebAuthnCodec.ts";
import { normalizeEmail } from "./Normalize.ts";
import { confusableEmailReason, restrictionLevel, skeleton } from "./plugins/Confusables.ts";
import { decodePunycode } from "./plugins/Punycode.ts";
import { wellFormedProblem } from "./saml/WellFormed.ts";
import { failingByteSeeds, failingSeeds } from "./testing/Fuzz.ts";
import {
  deviceResponse,
  issueMdoc,
  issueSdJwt,
  makeTestIssuer,
  presentSdJwt,
} from "./testing/TestWallet.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { atTestEpoch, TEST_EPOCH } from "./testing/TestEpoch.ts";
import { ISO_ANNEX_D_RESPONSE } from "./testing/WalletResponses.ts";
import { EC_P256_CERTIFICATE, GOOD_CERTIFICATE } from "./testing/IdpCertificates.ts";
import * as X509 from "./X509.ts";

const pem = (text: string): Uint8Array =>
  Result.getOrElse(
    Der.decodeBase64(text.replaceAll(/-----[^-]+-----/g, "")),
    () => new Uint8Array(),
  );
const hex = (text: string): Uint8Array =>
  Result.getOrElse(Hex.decode(text), () => new Uint8Array());

const CERTIFICATES = [pem(GOOD_CERTIFICATE), pem(EC_P256_CERTIFICATE)] as const;

const COSE_KEY = `a5010203262001215820${"01".repeat(32)}225820${"02".repeat(32)}`;
const AUTHENTICATOR_DATA = `${"03".repeat(32)}4500000001${"04".repeat(16)}000401020304${COSE_KEY}`;
const ATTESTATION = `a363666d74646e6f6e656761747453746d74a068617574684461746158${(AUTHENTICATOR_DATA.length / 2).toString(16)}${AUTHENTICATOR_DATA}`;

const RESPONSES: Array.NonEmptyReadonlyArray<string> = [
  `<samlp:Response xmlns:samlp="p" xmlns:saml="a" ID="_1" Destination='x'><saml:Issuer>i&amp;j</saml:Issuer><!-- c --><saml:Assertion><![CDATA[x]]></saml:Assertion></samlp:Response>`,
  `<?xml version="1.0"?><a b="1"/>`,
];

/** Whether a pure decoder answers with a `Result`, rather than throwing. */
const answers =
  <A, E>(decode: (bytes: Uint8Array) => Result.Result<A, E>) =>
  (bytes: Uint8Array) =>
    Effect.suspend(() => Effect.as(Effect.fromResult(decode(bytes)), true));

describe("mutated credentials and certificates", () => {
  it("starts from samples that decode", () => {
    expect(Result.isSuccess(X509.readCertificate(CERTIFICATES[0]))).toBe(true);
    expect(Result.isSuccess(WebAuthnCodec.parseAttestationObject(hex(ATTESTATION)))).toBe(true);
  });

  it.effect("X.509 certificates", () =>
    Effect.gen(function* () {
      expect(yield* failingByteSeeds(CERTIFICATES, answers(X509.readCertificate))).toEqual([]);
      expect(yield* failingByteSeeds(CERTIFICATES, answers(X509.readCrl))).toEqual([]);
    }),
  );

  it.effect("WebAuthn attestation objects and authenticator data", () =>
    Effect.gen(function* () {
      expect(
        yield* failingByteSeeds([hex(ATTESTATION)], answers(WebAuthnCodec.parseAttestationObject)),
      ).toEqual([]);
      expect(
        yield* failingByteSeeds(
          [hex(AUTHENTICATOR_DATA)],
          answers(WebAuthnCodec.parseAuthenticatorData),
        ),
      ).toEqual([]);
    }),
  );

  it.effect("CBOR reads no further than the bytes it was given", () =>
    Effect.gen(function* () {
      expect(
        yield* failingByteSeeds([hex(ATTESTATION), hex(COSE_KEY)], (bytes: Uint8Array) =>
          Effect.map(
            Effect.suspend(() => Effect.fromResult(WebAuthnCodec.decodeCBOR(bytes))),
            ([, size]) => size <= bytes.length,
          ),
        ),
      ).toEqual([]);
    }),
  );
});

describe("mutated text", () => {
  it.effect("SAML responses", () =>
    Effect.gen(function* () {
      expect(
        yield* failingSeeds(RESPONSES, (text: string) =>
          Effect.sync(() => Option.isOption(wellFormedProblem(text))),
        ),
      ).toEqual([]);
    }),
  );

  it.effect("email addresses and punycode", () =>
    Effect.gen(function* () {
      expect(
        yield* failingSeeds(
          ["Ada@Exämple.com", "a@[1.2.3.4]", "x@xn--bcher-kva.de", "x@\u10C2.com"],
          (text: string) =>
            Effect.sync(() => {
              decodePunycode(text);
              const email = normalizeEmail(text);
              return (
                normalizeEmail(email) === email && (email.isWellFormed() || !text.isWellFormed())
              );
            }),
        ),
      ).toEqual([]);
    }),
  );
});

describe("mutated look-alike names", () => {
  it.effect("skeletons are stable, and composing a name changes no answer about it", () =>
    Effect.gen(function* () {
      expect(
        yield* failingSeeds(
          [
            "pаypal@example.com",
            "ра́ypal@例え.jp",
            "josé@xn--bcher-kva.de",
            "ﬁ𝟎l@x\u200d.com",
            "각@e\u0301.com",
          ],
          (text: string) =>
            Effect.sync(() => {
              const once = skeleton(text);
              const [composed, decomposed] = [text.normalize("NFC"), text.normalize("NFD")];
              return (
                skeleton(once) === once &&
                skeleton(composed) === skeleton(decomposed) &&
                restrictionLevel(composed) === restrictionLevel(text) &&
                Option.getOrUndefined(confusableEmailReason(composed)) ===
                  Option.getOrUndefined(confusableEmailReason(decomposed))
              );
            }),
        ),
      ).toEqual([]);
    }),
  );
});

const ORIGIN = "https://app.example";
const CLAIMS = { family_name: "Lovelace" };

/** Whether what was verified is what was issued: a mutation may go unnoticed, never change a claim. */
const asIssued = (credential: DigitalCredentials.VerifiedCredential) =>
  credential.claims.every(({ value }) => value === CLAIMS.family_name);

describe("mutated wallet presentations", () => {
  it.effect("mdoc device responses", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const issuer = yield* makeTestIssuer(TEST_EPOCH);
      const format = yield* DigitalCredentials.mdoc({
        issuers: [{ id: "utopia", certificates: [issuer.root] }],
        revocation: "none",
      });
      const request = DigitalCredentials.mdocCredential({
        id: "mdl",
        doctype: DigitalCredentials.MDL_DOCTYPE,
        claims: [[DigitalCredentials.MDL_NAMESPACE, "family_name"]],
      });
      const presented = deviceResponse(
        yield* issueMdoc(issuer, { elements: CLAIMS }),
        { protocol: "org-iso-mdoc", data: { encryptionInfo: "info" } },
        { origin: ORIGIN },
      );
      const verify = (bytes: Uint8Array) =>
        Effect.suspend(() => {
          Mdoc.presentedDocType(bytes);
          return format.verify(Base64Url.encode(bytes), request, {
            protocol: "iso-mdoc",
            origin: ORIGIN,
            encryptionInfo: "info",
          });
        });
      expect(asIssued(yield* verify(presented))).toBe(true);
      expect(
        yield* failingByteSeeds([presented, hex(ISO_ANNEX_D_RESPONSE)], (bytes) =>
          Effect.map(verify(bytes), asIssued),
        ),
      ).toEqual([]);
    }).pipe(Effect.provide(testCryptoLayer)),
  );

  it.effect("SD-JWT VCs", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const issuer = yield* makeTestIssuer(TEST_EPOCH);
      const format = yield* DigitalCredentials.sdJwtVc({
        issuers: [{ id: "example", issuer: "https://issuer.example", jwks: [issuer.jwk] }],
        revocation: "none",
      });
      const request = DigitalCredentials.sdJwtVcCredential({
        id: "pid",
        types: ["https://credentials.example/pid"],
        claims: [["family_name"]],
      });
      const presented = presentSdJwt(
        yield* issueSdJwt(issuer, { claims: CLAIMS }),
        { protocol: "openid4vp-v1-unsigned", data: { nonce: "nonce" } },
        { origin: ORIGIN, now: TEST_EPOCH },
      );
      const verify = (text: string) =>
        format.verify(text, request, {
          protocol: "openid4vp",
          origin: ORIGIN,
          nonce: "nonce",
          keyThumbprint: new Uint8Array(32),
        });
      expect(asIssued(yield* verify(presented))).toBe(true);
      expect(
        yield* failingSeeds([presented], (text) => Effect.map(verify(text), asIssued)),
      ).toEqual([]);
    }).pipe(Effect.provide(testCryptoLayer)),
  );
});
