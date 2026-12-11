/**
 * Compact JWS signing and verification through `node:crypto`, independent of
 * `effect/jose`, so tests can play an identity provider and check what the
 * library signs. Internal test support: not exported from `./testing`.
 */
import * as crypto from "node:crypto";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";

/** The algorithms the test signer supports. */
export type TestJwsAlgorithm = "ES256" | "ES384" | "EdDSA" | "RS256" | "PS256";

const decodeJwk = Schema.decodeUnknownSync(Schema.Record(Schema.String, Schema.Json));

const rsa = () => crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

const generators: Record<
  TestJwsAlgorithm,
  () => { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject }
> = {
  ES256: () => crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }),
  ES384: () => crypto.generateKeyPairSync("ec", { namedCurve: "P-384" }),
  EdDSA: () => crypto.generateKeyPairSync("ed25519"),
  RS256: rsa,
  PS256: rsa,
};

const generate = (algorithm: TestJwsAlgorithm) => generators[algorithm]();

/** A fresh key pair: the public key as a JWK, the private key as PKCS#8 PEM. */
export const testJwsKeyPair = (algorithm: TestJwsAlgorithm) => {
  const { publicKey, privateKey } = generate(algorithm);
  return {
    publicKeyJwk: decodeJwk(publicKey.export({ format: "jwk" })),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
  };
};

/** The digest Node's `crypto.sign` takes for `algorithm`; Ed25519 names none. */
const digest = (algorithm: TestJwsAlgorithm): Option.Option<string> =>
  algorithm === "EdDSA" ? Option.none() : Option.some(algorithm === "ES384" ? "sha384" : "sha256");

/** RSASSA-PSS with a salt as long as the SHA-256 digest (RFC 7518 §3.5). */
const pss = (algorithm: TestJwsAlgorithm) =>
  algorithm === "PS256" ? { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : {};

/** Sign `data` with a PKCS#8 PEM key; ECDSA in the JOSE `r || s` form. */
export const testSignJws = (
  algorithm: TestJwsAlgorithm,
  data: Uint8Array,
  privateKeyPem: string,
): Uint8Array =>
  new Uint8Array(
    crypto.sign(Option.getOrNull(digest(algorithm)), data, {
      key: privateKeyPem,
      dsaEncoding: "ieee-p1363",
      ...pss(algorithm),
    }),
  );

/** Verify `signature` over `data` against a public JWK. */
export const testVerifyJws = (
  algorithm: TestJwsAlgorithm,
  data: Uint8Array,
  signature: Uint8Array,
  jwk: Schema.JsonObject,
): boolean =>
  crypto.verify(
    Option.getOrNull(digest(algorithm)),
    data,
    { key: jwk, format: "jwk", dsaEncoding: "ieee-p1363", ...pss(algorithm) },
    signature,
  );
