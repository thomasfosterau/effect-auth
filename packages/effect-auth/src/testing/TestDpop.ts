/**
 * RFC 9449 DPoP proofs signed through `node:crypto`, for tests that play a
 * client holding a key. Internal test support: not exported from `./testing`.
 */
import { createHash } from "node:crypto";
import * as DateTime from "effect/DateTime";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import { testJwsKeyPair, testSignJws } from "./TestJws.ts";
import type * as Types from "../Types.ts";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const segment = (value: Schema.Json) =>
  Base64Url.encode(new TextEncoder().encode(encodeJson(value)));

/** A fresh ES256 proof key. */
export const dpopKey = () => {
  const pair = testJwsKeyPair("ES256");
  return { pem: pair.privateKeyPem, jwk: pair.publicKeyJwk };
};
export type DpopKey = ReturnType<typeof dpopKey>;

/** RFC 9449 §6.1's `ath`: the base64url SHA-256 of the access token. */
const accessTokenHash = (token: string): string =>
  Base64Url.encode(createHash("sha256").update(token).digest());

let sequence = 0;

/**
 * A proof by `key` for `htm` `htu`, binding `accessToken` (as `ath`) when
 * given; `claims` override or add claims.
 */
export const dpopProof = (
  key: DpopKey,
  request: { readonly htm: string; readonly htu: string; readonly accessToken?: string },
  claims: Types.JsonObject = {},
): string => {
  sequence += 1;
  const input = `${segment({ typ: "dpop+jwt", alg: "ES256", jwk: key.jwk })}.${segment({
    jti: `session-proof-${sequence}`,
    htm: request.htm,
    htu: request.htu,
    iat: Math.floor(DateTime.toEpochMillis(DateTime.nowUnsafe()) / 1000),
    ...(request.accessToken !== undefined && { ath: accessTokenHash(request.accessToken) }),
    ...claims,
  })}`;
  const signature = testSignJws("ES256", new TextEncoder().encode(input), key.pem);
  return `${input}.${Base64Url.encode(signature)}`;
};
