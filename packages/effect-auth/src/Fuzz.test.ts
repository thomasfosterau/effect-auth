import { it } from "@effect/vitest";
import type * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Hex from "effect/encoding/Hex";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import { describe, expect } from "vite-plus/test";
import * as Der from "./Der.ts";
import * as WebAuthnCodec from "./multifactor/WebAuthnCodec.ts";
import { normalizeEmail } from "./Normalize.ts";
import { decodePunycode } from "./plugins/Punycode.ts";
import { wellFormedProblem } from "./saml/WellFormed.ts";
import { failingByteSeeds, failingSeeds } from "./testing/Fuzz.ts";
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

const RESPONSES: Arr.NonEmptyReadonlyArray<string> = [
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
