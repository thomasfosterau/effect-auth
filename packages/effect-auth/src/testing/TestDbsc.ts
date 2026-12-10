/**
 * Device Bound Session Credentials proofs signed through `node:crypto`, for
 * tests that play a browser holding a key. Internal test support: not
 * exported from `./testing`.
 */
import * as DateTime from "effect/DateTime";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import { testJwsKeyPair, testSignJws } from "./TestJws.ts";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

/** A fresh ES256 device key. */
export const dbscKey = () => {
  const pair = testJwsKeyPair("ES256");
  return { pem: pair.privateKeyPem, jwk: pair.publicKeyJwk };
};
export type DbscKey = ReturnType<typeof dbscKey>;

/**
 * A `dbsc+jwt` by `key` over `challenge`, carrying the public key in its
 * header (a registration, as the specification's summary has it), its claims
 * (as its example has it), or not at all (a refresh).
 */
export const dbscProof = (
  key: DbscKey,
  challenge: string,
  jwkIn: "header" | "claims" | "none",
): string => {
  const input = `${segment({
    typ: "dbsc+jwt",
    alg: "ES256",
    ...(jwkIn === "header" && { jwk: key.jwk }),
  })}.${segment({
    jti: challenge,
    iat: Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000),
    ...(jwkIn === "claims" && { jwk: key.jwk }),
  })}`;
  const signature = testSignJws("ES256", new TextEncoder().encode(input), key.pem);
  return `${input}.${Base64Url.encode(signature)}`;
};
