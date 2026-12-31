import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { failureOf, successOf } from "../testing/ResultAssertions.ts";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import {
  AttestationObjectParseError,
  AuthenticatorDataParseError,
  CBORParseError,
  ClientDataParseError,
  ClientDataType,
  COSEPublicKey,
  coseAlgorithmES256,
  decodeCBOR,
  decodeCBORNoLeftoverBytes,
  decodeCOSEPublicKey,
  parseAttestationObject,
  parseAuthenticatorData,
  parseClientDataJSON,
  type CBORMap,
} from "./WebAuthnCodec.ts";

import { createHash } from "node:crypto";
import * as Effect from "effect/Effect";
import * as Cipher from "../Cipher.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";

const decodeWhole = (encoded: number[]) =>
  decodeCBORNoLeftoverBytes(new Uint8Array(encoded)).pipe(successOf);

// --- Minimal deterministic CBOR encoder, for building fixtures --------------

const cborHead = (major: number, count: number): number[] => {
  const type = major << 5;
  if (count < 24) return [type | count];
  if (count < 256) return [type | 24, count];
  if (count < 65536) return [type | 25, (count >> 8) & 0xff, count & 0xff];
  return [
    type | 26,
    (count >>> 24) & 0xff,
    (count >>> 16) & 0xff,
    (count >>> 8) & 0xff,
    count & 0xff,
  ];
};
const cborUint = (count: number): number[] => cborHead(0, count);
const cborNegInt = (count: number): number[] => cborHead(1, -1 - count);
const cborBytes = (right: Uint8Array): number[] => [...cborHead(2, right.length), ...right];
const cborText = (text: string): number[] => {
  const buffer = Buffer.from(text, "utf8");
  return [...cborHead(3, buffer.length), ...buffer];
};
const cborArray = (elements: ReadonlyArray<number[]>): number[] => {
  return [...cborHead(4, elements.length), ...Array.flatten(elements)];
};
const cborMap = (entries: ReadonlyArray<readonly [number[], number[]]>): number[] => {
  return [
    ...cborHead(5, entries.length),
    ...Array.flatMap(entries, ([key, value]) => [...key, ...value]),
  ];
};

const bytes = (...values: number[]): Uint8Array => new Uint8Array(values);

const concatBytes = (...arrays: Uint8Array[]): Uint8Array => {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const out = new Uint8Array(total);
  Array.reduce(arrays, 0, (offset, array) => {
    out.set(array, offset);
    return offset + array.length;
  });
  return out;
};

// --- CBOR --------------------------------------------------------------------

/** Decode `data`, which the test built as a CBOR map. */
const decodeMap = (data: Uint8Array): CBORMap => {
  const decoded = decodeCBORNoLeftoverBytes(data).pipe(successOf);
  assert(decoded instanceof Map, "the bytes decode to a CBOR map");
  return decoded;
};

describe("CBOR decoding", () => {
  it("decodes integers, byte strings, text strings, arrays, and maps", () => {
    const encoded = new Uint8Array(
      cborMap([
        [cborText("fmt"), cborText("none")],
        [cborUint(1), cborUint(2)],
        [cborNegInt(-1), cborBytes(bytes(1, 2, 3))],
        [cborText("list"), cborArray([cborUint(1), cborNegInt(-7), cborText("x")])],
      ]),
    );
    const decoded = decodeMap(encoded);
    expect(decoded).toBeInstanceOf(Map);
    expect(decoded.get("fmt")).toBe("none");
    // Integer keys are stringified, matching the COSE label convention.
    expect(decoded.get("1")).toBe(2);
    expect(decoded.get("-1")).toEqual(bytes(1, 2, 3));
    expect(decoded.get("list")).toEqual([1, -7, "x"]);
  });

  it("decodes multi-byte lengths and 64-bit integers", () => {
    const big = new Uint8Array(300).fill(7);
    const [decoded] = decodeCBOR(new Uint8Array(cborBytes(big))).pipe(successOf);
    expect(decoded).toEqual(big);

    // 0x1b = uint64 argument, larger than Number.MAX_SAFE_INTEGER.
    const [huge] = decodeCBOR(bytes(0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)).pipe(
      successOf,
    );
    expect(huge).toBe(18446744073709551615n);
  });

  it.prop(
    "answers any byte string with a value or a CBORParseError, never a throw",
    [Schema.Uint8Array],
    ([data]) => {
      const failure = Result.getFailure(decodeCBOR(data));
      expect(Option.exists(failure, (error) => !(error instanceof CBORParseError))).toBe(false);
    },
  );

  it.prop(
    "decodes what the fixture encoder writes",
    {
      uint: Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 0xffffffff })),
      negative: Schema.Int.check(Schema.isBetween({ minimum: -0x100000000, maximum: -1 })),
      text: Schema.String,
      bytes: Schema.Uint8Array,
    },
    ({ uint, negative, text, bytes: raw }) => {
      expect(decodeWhole(cborUint(uint))).toBe(uint);
      expect(decodeWhole(cborNegInt(negative))).toBe(negative);
      // UTF-8 carries no lone surrogate: the encoder writes U+FFFD for one.
      expect(decodeWhole(cborText(text))).toBe(Buffer.from(text, "utf8").toString("utf8"));
      expect(decodeWhole(cborBytes(raw))).toEqual(raw);
    },
  );

  it("reports how many bytes an item consumed and tolerates trailing bytes", () => {
    const encoded = concatBytes(new Uint8Array(cborUint(1)), bytes(0xaa, 0xbb));
    const [value, size] = decodeCBOR(encoded).pipe(successOf);
    expect(value).toBe(1);
    expect(size).toBe(1);
  });

  it("rejects leftover bytes when they are not allowed", () => {
    const encoded = concatBytes(new Uint8Array(cborUint(1)), bytes(0xaa));
    expect(failureOf(decodeCBORNoLeftoverBytes(encoded))).toBeInstanceOf(CBORParseError);
  });

  it("rejects empty input", () => {
    expect(failureOf(decodeCBOR(new Uint8Array(0)))).toBeInstanceOf(CBORParseError);
  });

  it("rejects truncated byte strings", () => {
    // Claims 10 bytes, supplies 2.
    expect(failureOf(decodeCBOR(bytes(0x4a, 0x01, 0x02)))).toBeInstanceOf(CBORParseError);
  });

  it("rejects a truncated map (missing value)", () => {
    expect(failureOf(decodeCBOR(bytes(0xa1, 0x01)))).toBeInstanceOf(CBORParseError);
  });

  it("rejects indefinite-length items", () => {
    expect(failureOf(decodeCBOR(bytes(0x5f, 0x41, 0x01, 0xff)))).toBeInstanceOf(CBORParseError); // bytes
    expect(failureOf(decodeCBOR(bytes(0x9f, 0x01, 0xff)))).toBeInstanceOf(CBORParseError); // array
    expect(failureOf(decodeCBOR(bytes(0xbf, 0x01, 0x01, 0xff)))).toBeInstanceOf(CBORParseError); // map
  });

  it("rejects reserved additional information and floats", () => {
    expect(failureOf(decodeCBOR(bytes(0x1c)))).toBeInstanceOf(CBORParseError); // reserved
    expect(failureOf(decodeCBOR(bytes(0xf9, 0x3c, 0x00)))).toBeInstanceOf(CBORParseError); // float16
    expect(failureOf(decodeCBOR(bytes(0xfb, 0, 0, 0, 0, 0, 0, 0, 0)))).toBeInstanceOf(
      CBORParseError,
    ); // float64
  });

  it("decodes the simple values WebAuthn payloads can contain", () => {
    expect(decodeCBORNoLeftoverBytes(bytes(0xf4)).pipe(successOf)).toBe(false);
    expect(decodeCBORNoLeftoverBytes(bytes(0xf5)).pipe(successOf)).toBe(true);
    expect(decodeCBORNoLeftoverBytes(bytes(0xf6)).pipe(successOf)).toBe(null);
    expect(decodeCBORNoLeftoverBytes(bytes(0xf7)).pipe(successOf)).toBe(undefined);
  });

  it("rejects duplicate map keys", () => {
    const encoded = new Uint8Array(
      cborMap([
        [cborUint(1), cborUint(2)],
        [cborUint(1), cborUint(3)],
      ]),
    );
    expect(failureOf(decodeCBOR(encoded))).toBeInstanceOf(CBORParseError);
  });

  it("rejects non-scalar map keys", () => {
    const encoded = new Uint8Array(cborMap([[cborArray([cborUint(1)]), cborUint(2)]]));
    expect(failureOf(decodeCBOR(encoded))).toBeInstanceOf(CBORParseError);
  });

  it("rejects invalid UTF-8 in text strings", () => {
    expect(failureOf(decodeCBOR(bytes(0x62, 0xff, 0xfe)))).toBeInstanceOf(CBORParseError);
  });

  it("bounds nesting depth", () => {
    const nest = (depth: number): number[] =>
      depth === 0 ? cborUint(0) : cborArray([nest(depth - 1)]);
    expect(decodeCBORNoLeftoverBytes(new Uint8Array(nest(4))).pipe(successOf)).toEqual([[[[0]]]]);
    expect(failureOf(decodeCBOR(new Uint8Array(nest(5))))).toBeInstanceOf(CBORParseError);
  });

  it("unwraps tagged values", () => {
    // Tag 1 (epoch time) wrapping the integer 5.
    expect(decodeCBORNoLeftoverBytes(bytes(0xc1, 0x05)).pipe(successOf)).toBe(5);
  });

  it("fails, without exhausting the stack, on a huge count with an item missing", () => {
    // An array head claiming 200,000 items (0x9a + uint32), then one item fewer.
    const count = 200_000;
    const encoded = concatBytes(
      bytes(0x9a, (count >>> 24) & 0xff, (count >>> 16) & 0xff, (count >>> 8) & 0xff, count & 0xff),
      new Uint8Array(count - 1),
    );
    expect(failureOf(decodeCBOR(encoded)).message).toContain("Insufficient bytes");
  });
});

// --- COSE public keys --------------------------------------------------------

type Alg = -7 | -257 | -8;

const keyGenParams = (alg: Alg) =>
  alg === -7
    ? { name: "ECDSA", namedCurve: "P-256" }
    : alg === -257
      ? {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        }
      : { name: "Ed25519" };

// The public JWK members each key type exports.
const Ec2Jwk = Schema.Struct({ x: Schema.String, y: Schema.String });
const RsaJwk = Schema.Struct({ n: Schema.String, e: Schema.String });
const OkpJwk = Schema.Struct({ x: Schema.String });

/** Generate a keypair and the CBOR bytes of its COSE_Key representation. */
const buildKey = async (
  alg: Alg,
  algorithmLabel: number = alg,
): Promise<{ privateKey: CryptoKey; cose: number[] }> => {
  const keyPair = await globalThis.crypto.subtle.generateKey(keyGenParams(alg), true, [
    "sign",
    "verify",
  ]);
  // Every algorithm `keyGenParams` names is asymmetric, so the result is a pair.
  assert("privateKey" in keyPair, `${alg} generates a key pair`);
  const { publicKey, privateKey } = keyPair;

  if (alg === -7) {
    const jwk = Schema.decodeUnknownSync(Ec2Jwk)(
      await globalThis.crypto.subtle.exportKey("jwk", publicKey),
    );
    return {
      privateKey,
      cose: cborMap([
        [cborUint(1), cborUint(2)],
        [cborUint(3), cborNegInt(algorithmLabel)],
        [cborNegInt(-1), cborUint(1)],
        [cborNegInt(-2), cborBytes(new Uint8Array(Buffer.from(jwk.x, "base64url")))],
        [cborNegInt(-3), cborBytes(new Uint8Array(Buffer.from(jwk.y, "base64url")))],
      ]),
    };
  }
  if (alg === -257) {
    const jwk = Schema.decodeUnknownSync(RsaJwk)(
      await globalThis.crypto.subtle.exportKey("jwk", publicKey),
    );
    return {
      privateKey,
      cose: cborMap([
        [cborUint(1), cborUint(3)],
        [cborUint(3), cborNegInt(algorithmLabel)],
        [cborNegInt(-1), cborBytes(new Uint8Array(Buffer.from(jwk.n, "base64url")))],
        [cborNegInt(-2), cborBytes(new Uint8Array(Buffer.from(jwk.e, "base64url")))],
      ]),
    };
  }
  const jwk = Schema.decodeUnknownSync(OkpJwk)(
    await globalThis.crypto.subtle.exportKey("jwk", publicKey),
  );
  return {
    privateKey,
    cose: cborMap([
      [cborUint(1), cborUint(1)],
      [cborUint(3), cborNegInt(algorithmLabel)],
      [cborNegInt(-1), cborUint(6)],
      [cborNegInt(-2), cborBytes(new Uint8Array(Buffer.from(jwk.x, "base64url")))],
    ]),
  };
};

describe("COSE public keys", () => {
  it.effect("decodes an ES256 key and exposes its parameters", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const [key, size] = decodeCOSEPublicKey(new Uint8Array(cose)).pipe(successOf);
      expect(size).toBe(cose.length);
      expect(key.algorithm().pipe(successOf)).toBe(coseAlgorithmES256);
      expect(key.isAlgorithmDefined().pipe(successOf)).toBe(true);
      const ec2 = key.ec2().pipe(successOf);
      expect(ec2.curve).toBe(1);
      expect(ec2.x).toBeTypeOf("bigint");
      expect(ec2.y).toBeTypeOf("bigint");
      expect(failureOf(key.rsa()).message).toContain("Expected an RSA public key");
      expect(failureOf(key.okp()).message).toContain("Expected an octet key pair public key");
    }),
  );

  it.effect("decodes RS256 and EdDSA keys", () =>
    Effect.gen(function* () {
      const rsa = decodeCOSEPublicKey(
        new Uint8Array((yield* Effect.promise(() => buildKey(-257))).cose),
      )
        .pipe(successOf)[0]
        .rsa()
        .pipe(successOf);
      expect(rsa.e).toBe(65537n);
      expect(rsa.n).toBeTypeOf("bigint");

      const okp = decodeCOSEPublicKey(
        new Uint8Array((yield* Effect.promise(() => buildKey(-8))).cose),
      )
        .pipe(successOf)[0]
        .okp()
        .pipe(successOf);
      expect(okp.curve).toBe(6);
      expect(okp.x.byteLength).toBe(32);
    }),
  );

  it.effect("stops at the end of the key, ignoring trailing extension bytes", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const withTrailer = concatBytes(new Uint8Array(cose), bytes(0xaa, 0xbb, 0xcc));
      const [key, size] = decodeCOSEPublicKey(withTrailer).pipe(successOf);
      expect(size).toBe(cose.length);
      expect(key.algorithm().pipe(successOf)).toBe(coseAlgorithmES256);
    }),
  );

  it.effect("surfaces an unsupported algorithm label rather than guessing", () =>
    Effect.gen(function* () {
      // -35 is ES384, which effect-auth does not support.
      const { cose } = yield* Effect.promise(() => buildKey(-7, -35));
      const [key] = decodeCOSEPublicKey(new Uint8Array(cose)).pipe(successOf);
      expect(key.algorithm().pipe(successOf)).toBe(-35);
    }),
  );

  it("rejects malformed CBOR and non-map keys", () => {
    expect(failureOf(decodeCOSEPublicKey(bytes(0x5f))).message).toContain("Failed to decode CBOR");
    expect(failureOf(decodeCOSEPublicKey(new Uint8Array(cborUint(1)))).message).toContain(
      "Invalid CBOR map",
    );
  });

  it("rejects keys missing or misdeclaring required parameters", () => {
    const missingAlg = new COSEPublicKey(
      decodeMap(new Uint8Array(cborMap([[cborUint(1), cborUint(2)]]))),
    );
    expect(failureOf(missingAlg.algorithm()).message).toContain(
      "Invalid or missing parameter 'alg'",
    );
    expect(missingAlg.isAlgorithmDefined().pipe(successOf)).toBe(false);

    const unknownKty = new COSEPublicKey(
      decodeMap(new Uint8Array(cborMap([[cborUint(1), cborUint(9)]]))),
    );
    expect(failureOf(unknownKty.type()).message).toContain("Unknown 'kty' value");

    // EC2 key with a 31-byte x coordinate.
    const shortX = new COSEPublicKey(
      decodeMap(
        new Uint8Array(
          cborMap([
            [cborUint(1), cborUint(2)],
            [cborUint(3), cborNegInt(-7)],
            [cborNegInt(-1), cborUint(1)],
            [cborNegInt(-2), cborBytes(new Uint8Array(31))],
            [cborNegInt(-3), cborBytes(new Uint8Array(32))],
          ]),
        ),
      ),
    );
    expect(failureOf(shortX.ec2()).message).toContain("Invalid or missing parameter 'x'");
  });
});

// --- clientDataJSON ----------------------------------------------------------

const encodeJsonString = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const encodeJson = (value: Schema.Json): Uint8Array =>
  new Uint8Array(Buffer.from(encodeJsonString(value), "utf8"));

describe("parseClientDataJSON", () => {
  it("parses a registration client data blob", () => {
    const challenge = new Uint8Array([1, 2, 3, 4, 5]);
    const parsed = parseClientDataJSON(
      encodeJson({
        type: "webauthn.create",
        challenge: Buffer.from(challenge).toString("base64url"),
        origin: "https://example.com",
        crossOrigin: false,
      }),
    ).pipe(successOf);
    expect(parsed.type).toBe(ClientDataType.Create);
    expect(parsed.challenge).toEqual(challenge);
    expect(parsed.origin).toBe("https://example.com");
    expect(parsed.crossOrigin).toBe(false);
    expect(parsed.tokenBinding).toEqual(Option.none());
  });

  it("parses an authentication client data blob and its token binding", () => {
    const parsed = parseClientDataJSON(
      encodeJson({
        type: "webauthn.get",
        challenge: "AQIDBA",
        origin: "https://example.com",
        tokenBinding: { id: "AQID", status: "present" },
      }),
    ).pipe(successOf);
    expect(parsed.type).toBe(ClientDataType.Get);
    expect(parsed.challenge).toEqual(new Uint8Array([1, 2, 3, 4]));
    expect(Option.map(parsed.tokenBinding, (binding) => binding.status)).toEqual(Option.some(1));
    expect(Option.map(parsed.tokenBinding, (binding) => binding.id)).toEqual(
      Option.some(new Uint8Array([1, 2, 3])),
    );
  });

  it("accepts padded base64url challenges", () => {
    const parsed = parseClientDataJSON(
      encodeJson({
        type: "webauthn.get",
        challenge: "AQIDBA==",
        origin: "https://example.com",
      }),
    ).pipe(successOf);
    expect(parsed.challenge).toEqual(new Uint8Array([1, 2, 3, 4]));
  });

  it("decodes challenges of every length as Node's base64url does", () => {
    Array.forEach(Array.range(0, 66), (size) => {
      const challenge = Uint8Array.from({ length: size }, (_, index) => (index * 37 + size) & 0xff);
      const parsed = parseClientDataJSON(
        encodeJson({
          type: "webauthn.get",
          challenge: Buffer.from(challenge).toString("base64url"),
          origin: "https://example.com",
        }),
      ).pipe(successOf);
      expect(parsed.challenge).toEqual(challenge);
    });
  });

  it("rejects a challenge whose trailing bits are not zero", () => {
    // "AQ" is 0x01 with four zero bits; "AR" sets one of them.
    expect(
      failureOf(
        parseClientDataJSON(
          encodeJson({ type: "webauthn.get", challenge: "AR", origin: "https://example.com" }),
        ),
      ),
    ).toBeInstanceOf(ClientDataParseError);
  });

  it("rejects invalid JSON", () => {
    expect(failureOf(parseClientDataJSON(bytes(0x7b, 0x7b)))).toBeInstanceOf(ClientDataParseError);
    expect(failureOf(parseClientDataJSON(new Uint8Array(0))).message).toContain(
      "Failed to parse client data: Invalid client data JSON",
    );
  });

  it("rejects a non-object payload", () => {
    expect(failureOf(parseClientDataJSON(encodeJson(null)))).toBeInstanceOf(ClientDataParseError);
    expect(failureOf(parseClientDataJSON(encodeJson("string")))).toBeInstanceOf(
      ClientDataParseError,
    );
  });

  it("rejects an unknown or missing type", () => {
    expect(
      failureOf(
        parseClientDataJSON(encodeJson({ challenge: "AQID", origin: "https://example.com" })),
      ).message,
    ).toContain("Missing or invalid property 'type'");
    expect(
      failureOf(
        parseClientDataJSON(
          encodeJson({ type: "webauthn.other", challenge: "AQID", origin: "https://example.com" }),
        ),
      ).message,
    ).toContain("Missing or invalid property 'type'");
  });

  it("rejects a challenge that is not valid base64url", () => {
    expect(
      failureOf(
        parseClientDataJSON(
          encodeJson({ type: "webauthn.get", challenge: "not+base64url/", origin: "https://x" }),
        ),
      ).message,
    ).toContain("Missing or invalid property 'challenge'");
    expect(
      failureOf(
        parseClientDataJSON(
          encodeJson({ type: "webauthn.get", challenge: 1, origin: "https://x" }),
        ),
      ).message,
    ).toContain("Missing or invalid property 'challenge'");
  });

  it("rejects a missing origin and a non-boolean crossOrigin", () => {
    expect(
      failureOf(parseClientDataJSON(encodeJson({ type: "webauthn.get", challenge: "AQID" })))
        .message,
    ).toContain("Missing or invalid property 'origin'");
    expect(
      failureOf(
        parseClientDataJSON(
          encodeJson({
            type: "webauthn.get",
            challenge: "AQID",
            origin: "https://x",
            crossOrigin: "yes",
          }),
        ),
      ).message,
    ).toContain("Invalid property 'crossOrigin'");
  });

  it("rejects a malformed token binding", () => {
    expect(
      failureOf(
        parseClientDataJSON(
          encodeJson({
            type: "webauthn.get",
            challenge: "AQID",
            origin: "https://x",
            tokenBinding: { id: "AQID", status: "bogus" },
          }),
        ),
      ).message,
    ).toContain("Missing or invalid property 'tokenBinding.status'");
  });
});

// --- Authenticator data ------------------------------------------------------

const RP_ID = "example.com";
/** SHA-256, synchronously, for building fixtures. */
const sha256 = (data: Uint8Array | string): Uint8Array =>
  new Uint8Array(createHash("sha256").update(data).digest());

const rpIdHash = sha256(RP_ID);

const signCounter = (counter: number): Uint8Array =>
  new Uint8Array([
    (counter >>> 24) & 0xff,
    (counter >>> 16) & 0xff,
    (counter >>> 8) & 0xff,
    counter & 0xff,
  ]);

/** Assemble authenticator data with optional attested credential data. */
const authData = (
  flags: number,
  counter: number,
  attested?: { credentialId: Uint8Array; cose: number[] },
): Uint8Array =>
  concatBytes(
    rpIdHash,
    new Uint8Array([flags]),
    signCounter(counter),
    ...(attested
      ? [
          new Uint8Array(16),
          new Uint8Array([
            (attested.credentialId.length >> 8) & 0xff,
            attested.credentialId.length & 0xff,
          ]),
          attested.credentialId,
          new Uint8Array(attested.cose),
        ]
      : []),
  );

describe("parseAuthenticatorData", () => {
  it("parses flags, counter, and relying-party ID hash", () => {
    const parsed = parseAuthenticatorData(authData(0x05, 42)).pipe(successOf);
    expect(parsed.userPresent).toBe(true);
    expect(parsed.userVerified).toBe(true);
    expect(parsed.signatureCounter).toBe(42);
    expect(parsed.credential).toEqual(Option.none());
    expect(parsed.relyingPartyIdHash).toEqual(rpIdHash);
    expect(parsed.verifyRelyingPartyIdHash(sha256(RP_ID))).toBe(true);
    expect(parsed.verifyRelyingPartyIdHash(sha256("evil.example"))).toBe(false);
  });

  it("reads user-presence and user-verification flags independently", () => {
    expect(parseAuthenticatorData(authData(0x00, 0)).pipe(successOf).userPresent).toBe(false);
    expect(parseAuthenticatorData(authData(0x01, 0)).pipe(successOf).userVerified).toBe(false);
    expect(parseAuthenticatorData(authData(0x04, 0)).pipe(successOf).userPresent).toBe(false);
    expect(parseAuthenticatorData(authData(0x04, 0)).pipe(successOf).userVerified).toBe(true);
  });

  it("reads the backup-eligibility and backup-state flags independently", () => {
    const none = parseAuthenticatorData(authData(0x01, 0)).pipe(successOf);
    expect([none.backupEligible, none.backupState]).toEqual([false, false]);
    const eligible = parseAuthenticatorData(authData(0x09, 0)).pipe(successOf);
    expect([eligible.backupEligible, eligible.backupState]).toEqual([true, false]);
    const backedUp = parseAuthenticatorData(authData(0x19, 0)).pipe(successOf);
    expect([backedUp.backupEligible, backedUp.backupState]).toEqual([true, true]);
    const stateOnly = parseAuthenticatorData(authData(0x11, 0)).pipe(successOf);
    expect([stateOnly.backupEligible, stateOnly.backupState]).toEqual([false, true]);
  });

  it("decodes large counters without sign overflow", () => {
    expect(
      parseAuthenticatorData(authData(0x01, 0xffffffff)).pipe(successOf).signatureCounter,
    ).toBe(4294967295);
  });

  it.effect("parses attested credential data", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = new Uint8Array([9, 8, 7, 6, 5]);
      const parsed = parseAuthenticatorData(authData(0x45, 0, { credentialId, cose })).pipe(
        successOf,
      );
      assert(Option.isSome(parsed.credential), "the authenticator data attests a credential");
      const credential = parsed.credential.value;
      expect(credential.id).toEqual(credentialId);
      expect(credential.authenticatorAAGUID).toEqual(new Uint8Array(16));
      expect(credential.publicKey.algorithm().pipe(successOf)).toBe(coseAlgorithmES256);
    }),
  );

  it.effect("parses the extension outputs the ED flag announces", () =>
    Effect.gen(function* () {
      const extensions = new Uint8Array(cborMap([[cborText("credProtect"), cborUint(2)]]));
      const plain = parseAuthenticatorData(concatBytes(authData(0x81, 1), extensions)).pipe(
        successOf,
      );
      expect(Option.map(plain.extensions, (outputs) => outputs.get("credProtect"))).toEqual(
        Option.some(2),
      );

      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = new Uint8Array([1, 2, 3]);
      const attested = parseAuthenticatorData(
        concatBytes(authData(0xc5, 0, { credentialId, cose }), extensions),
      ).pipe(successOf);
      expect(Option.map(attested.credential, (credential) => credential.id)).toEqual(
        Option.some(credentialId),
      );
      expect(Option.map(attested.extensions, (outputs) => [...outputs.keys()])).toEqual(
        Option.some(["credProtect"]),
      );
      expect(parseAuthenticatorData(authData(0x01, 1)).pipe(successOf).extensions).toEqual(
        Option.none(),
      );
    }),
  );

  it.for([
    ["bytes the flags do not announce", concatBytes(authData(0x01, 1), new Uint8Array([0xa0]))],
    ["an ED flag with no extension data", authData(0x81, 1)],
    ["extension data that is not a map", concatBytes(authData(0x81, 1), new Uint8Array([0x01]))],
    ["bytes after the extension map", concatBytes(authData(0x81, 1), new Uint8Array([0xa0, 0x00]))],
  ] as const)("rejects %s", ([, encoded]) => {
    expect(failureOf(parseAuthenticatorData(encoded))).toBeInstanceOf(AuthenticatorDataParseError);
  });

  it("rejects truncated authenticator data", () => {
    expect(failureOf(parseAuthenticatorData(new Uint8Array(36)))).toBeInstanceOf(
      AuthenticatorDataParseError,
    );
    expect(failureOf(parseAuthenticatorData(new Uint8Array(36))).message).toContain(
      "Failed to parse authenticator data: Insufficient bytes",
    );
    expect(failureOf(parseAuthenticatorData(new Uint8Array(0)))).toBeInstanceOf(
      AuthenticatorDataParseError,
    );
  });

  it("rejects an attested-credential-data flag with no credential data", () => {
    expect(failureOf(parseAuthenticatorData(authData(0x45, 0))).message).toContain(
      "Invalid credential data",
    );
  });

  it.effect("rejects a credential ID longer than the remaining bytes", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const full = authData(0x45, 0, { credentialId: new Uint8Array([1, 2, 3]), cose });
      // Overstate the credential ID length (bytes 53–54).
      full[53] = 0xff;
      full[54] = 0xff;
      expect(failureOf(parseAuthenticatorData(full)).message).toContain(
        "Failed to parse authenticator data: Insufficient bytes",
      );
    }),
  );

  it("rejects attested credential data whose public key is not valid CBOR", () => {
    const broken = authData(0x45, 0, {
      credentialId: new Uint8Array([1, 2, 3]),
      // 0x5f is an indefinite-length byte string, which the decoder rejects.
      cose: [0x5f],
    });
    expect(failureOf(parseAuthenticatorData(broken)).message).toContain(
      "Failed to parse authenticator data: Failed to parse public key",
    );
  });
});

// --- Attestation objects -----------------------------------------------------

const attestationObject = (fmt: string, data: Uint8Array): Uint8Array =>
  new Uint8Array(
    cborMap([
      [cborText("fmt"), cborText(fmt)],
      [cborText("attStmt"), cborMap([])],
      [cborText("authData"), cborBytes(data)],
    ]),
  );

describe("parseAttestationObject", () => {
  it.effect("answers every truncation of a valid object with a failure, never a throw", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const encoded = attestationObject(
        "none",
        authData(0x45, 0, { credentialId: new Uint8Array([4, 3, 2, 1]), cose }),
      );
      const failures = Array.filter(
        Array.makeBy(encoded.byteLength, (length) =>
          parseAttestationObject(encoded.slice(0, length)),
        ),
        Result.isFailure,
      );
      expect(failures).toHaveLength(encoded.byteLength);
    }),
  );

  it.effect("parses a none-format attestation object", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = new Uint8Array([4, 3, 2, 1]);
      const parsed = parseAttestationObject(
        attestationObject("none", authData(0x45, 0, { credentialId, cose })),
      ).pipe(successOf);
      expect(parsed.format).toBe(6); // AttestationStatementFormat.None
      expect(parsed.attestationStatement.size).toBe(0);
      expect(
        Option.map(parsed.authenticatorData.credential, (credential) => credential.id),
      ).toEqual(Option.some(credentialId));
    }),
  );

  it.effect("parses a packed attestation statement, leaving it undecoded", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const encoded = new Uint8Array(
        cborMap([
          [cborText("fmt"), cborText("packed")],
          [
            cborText("attStmt"),
            cborMap([
              [cborText("alg"), cborNegInt(-7)],
              [cborText("sig"), cborBytes(bytes(1, 2, 3))],
              [cborText("x5c"), cborArray([cborBytes(bytes(4, 5, 6))])],
            ]),
          ],
          [
            cborText("authData"),
            cborBytes(authData(0x45, 0, { credentialId: new Uint8Array([1]), cose })),
          ],
        ]),
      );
      const parsed = parseAttestationObject(encoded).pipe(successOf);
      expect(parsed.format).toBe(0); // Packed
      expect(parsed.attestationStatement.get("alg")).toBe(-7);
      expect(parsed.attestationStatement.get("sig")).toEqual(bytes(1, 2, 3));
      expect(parsed.attestationStatement.get("x5c")).toEqual([bytes(4, 5, 6)]);
    }),
  );

  it("rejects malformed CBOR", () => {
    expect(failureOf(parseAttestationObject(bytes(0xff, 0xff, 0xff)))).toBeInstanceOf(
      AttestationObjectParseError,
    );
    expect(failureOf(parseAttestationObject(bytes(0xff, 0xff, 0xff))).message).toContain(
      "Failed to parse attestation object: Invalid CBOR data",
    );
    expect(failureOf(parseAttestationObject(new Uint8Array(0)))).toBeInstanceOf(
      AttestationObjectParseError,
    );
  });

  it("rejects trailing bytes after the attestation object", () => {
    const encoded = concatBytes(attestationObject("none", authData(0x05, 0)), bytes(0x00));
    expect(failureOf(parseAttestationObject(encoded)).message).toContain("Invalid CBOR data");
  });

  it("rejects a non-map payload", () => {
    expect(failureOf(parseAttestationObject(new Uint8Array(cborUint(1)))).message).toContain(
      "Invalid CBOR data",
    );
  });

  it("rejects an unsupported attestation statement format", () => {
    expect(
      failureOf(parseAttestationObject(attestationObject("bogus", authData(0x05, 0)))).message,
    ).toContain("Unsupported attestation statement format 'bogus'");
  });

  it("rejects missing fmt, attStmt, and authData members", () => {
    const noAuthData = new Uint8Array(
      cborMap([
        [cborText("fmt"), cborText("none")],
        [cborText("attStmt"), cborMap([])],
      ]),
    );
    expect(failureOf(parseAttestationObject(noAuthData)).message).toContain(
      "Invalid or missing property 'authData'",
    );

    const noAttStmt = new Uint8Array(
      cborMap([
        [cborText("fmt"), cborText("none")],
        [cborText("authData"), cborBytes(authData(0x05, 0))],
      ]),
    );
    expect(failureOf(parseAttestationObject(noAttStmt)).message).toContain(
      "Invalid or missing property 'attStmt'",
    );

    const noFmt = new Uint8Array(
      cborMap([
        [cborText("attStmt"), cborMap([])],
        [cborText("authData"), cborBytes(authData(0x05, 0))],
      ]),
    );
    expect(failureOf(parseAttestationObject(noFmt)).message).toContain(
      "Invalid or missing property 'fmt'",
    );
  });

  it("propagates authenticator-data errors", () => {
    expect(
      failureOf(parseAttestationObject(attestationObject("none", new Uint8Array(10)))),
    ).toBeInstanceOf(AuthenticatorDataParseError);
  });
});

const toBytes = (value: bigint, length: number): Uint8Array => {
  const hex = value.toString(16).padStart(length * 2, "0");
  return new Uint8Array(
    Array.makeBy(length, (index) => parseInt(hex.slice(index * 2, index * 2 + 2), 16)),
  );
};

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  PlatformCrypto.provide(effect);

// --- Signature verification --------------------------------------------------

describe("assertion signature verification", () => {
  it.effect("rejects a corrupted ES256 signature over the assertion message", () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(-7));
      const [key] = decodeCOSEPublicKey(new Uint8Array(cose)).pipe(successOf);
      const ec2 = key.ec2().pipe(successOf);
      const spki = yield* run(
        Cipher.jwkToSpkiDer("ES256", {
          kty: "EC",
          crv: "P-256",
          x: Buffer.from(toBytes(ec2.x, 32)).toString("base64url"),
          y: Buffer.from(toBytes(ec2.y, 32)).toString("base64url"),
        }),
      );

      const message = concatBytes(authData(0x05, 1), sha256(bytes(1, 2, 3)));
      const raw = new Uint8Array(
        yield* Effect.promise(() =>
          globalThis.crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            privateKey,
            new Uint8Array(message),
          ),
        ),
      );
      // Authenticators emit DER; Web Crypto emits raw r||s.
      const derInteger = (value: Uint8Array): Uint8Array => {
        const firstNonZero = value.findIndex((bound) => bound !== 0);
        const start = Math.max(0, firstNonZero === -1 ? value.length - 1 : firstNonZero);
        const trimmed = value.subarray(start);
        const content =
          ((trimmed[0] ?? 0) & 0x80) !== 0
            ? concatBytes(bytes(0), trimmed)
            : new Uint8Array(trimmed);
        return concatBytes(bytes(0x02, content.length), content);
      };
      const body = concatBytes(derInteger(raw.subarray(0, 32)), derInteger(raw.subarray(32, 64)));
      const der = concatBytes(bytes(0x30, body.length), body);

      expect(yield* run(Cipher.verifySpkiSignature("ES256", spki, message, der))).toBe(true);
      // The raw r || s form is not what an authenticator sends.
      expect(yield* run(Cipher.verifySpkiSignature("ES256", spki, message, raw))).toBe(false);

      // Flip a bit in the message: the same signature must no longer verify.
      const tampered = new Uint8Array(message);
      tampered[0] = (tampered[0] ?? 0) ^ 0x01;
      expect(yield* run(Cipher.verifySpkiSignature("ES256", spki, tampered, der))).toBe(false);
    }),
  );
});
