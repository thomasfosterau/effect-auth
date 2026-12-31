/**
 * Compact JWS signatures through `effect/jose`, for the flows that keep their
 * own key selection and claim checks (OIDC `id_token`s, Cloudflare Access
 * tokens, the Apple client secret). Internal.
 */
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import type { Signature } from "effect/crypto";
import { JoseError, Jwk, Jws } from "effect/jose";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import type * as Types from "./Types.ts";

const decodePublicJwk = Schema.decodeUnknownEffect(Jwk.PublicJwk);

/** The JWS algorithms an `id_token` from a third-party issuer may be signed with. */
const ID_TOKEN_ALGORITHMS = ["RS256", "PS256", "ES256", "ES384", "EdDSA"] as const;

/** One of {@link ID_TOKEN_ALGORITHMS}. */
export type IdTokenAlgorithm = (typeof ID_TOKEN_ALGORITHMS)[number];

/** Whether `alg`, read from a token header, is one of {@link ID_TOKEN_ALGORITHMS}. */
export const isIdTokenAlgorithm = (alg: unknown): alg is IdTokenAlgorithm =>
  ID_TOKEN_ALGORITHMS.some((known) => known === alg);

/** The `kty` (and `crv`, for curve keys) a key for each algorithm has. */
const KEY_TYPES: Record<IdTokenAlgorithm, { readonly kty: string; readonly crv?: string }> = {
  RS256: { kty: "RSA" },
  PS256: { kty: "RSA" },
  ES256: { kty: "EC", crv: "P-256" },
  ES384: { kty: "EC", crv: "P-384" },
  EdDSA: { kty: "OKP", crv: "Ed25519" },
};

/**
 * Whether `jwk` is a key for `algorithm`: `kty` `RSA` for RS256 and PS256,
 * `EC` on `P-256` for ES256 and on `P-384` for ES384, `OKP` on `Ed25519` for
 * EdDSA, and a declared `alg`, when present, equal to it. A key of another
 * type must never verify a token whose header names this algorithm; callers
 * that take a key from a set check this first.
 */
export const jwkSuitsAlgorithm = (algorithm: IdTokenAlgorithm, jwk: Types.JsonObject): boolean => {
  const declared = jwk["alg"];
  if (declared !== undefined && declared !== algorithm) return false;
  const keyType = KEY_TYPES[algorithm];
  return jwk["kty"] === keyType.kty && (keyType.crv === undefined || jwk["crv"] === keyType.crv);
};

/** Imported keys kept by {@link importPublicCached}; past it the cache starts again. */
const IMPORTED_KEY_LIMIT = 256;

/** Keyed by the algorithm and the JWK, compared structurally. */
const importedKeys = MutableHashMap.empty<
  readonly [Jwk.AsymmetricAlgorithm, Types.JsonObject],
  Jwk.PublicKey
>();

/**
 * `jwk` imported as a public key for `algorithm`, reused while the same key
 * (by content) keeps arriving: a verifier with a cached key set, or a DPoP
 * client proving with one key, would otherwise re-import identical bytes on
 * every request. Only a successful import is kept, and every signature and
 * claim is still checked per token.
 */
const importPublicCached = (
  jwk: Types.JsonObject,
  algorithm: Jwk.AsymmetricAlgorithm,
): Effect.Effect<Jwk.PublicKey, JoseError.JoseError | Schema.SchemaError> =>
  Effect.suspend(() => {
    const id = [algorithm, jwk] as const;
    return Option.match(MutableHashMap.get(importedKeys, id), {
      onSome: Effect.succeed,
      onNone: () =>
        Effect.flatMap(decodePublicJwk(jwk), (decoded) =>
          Jwk.importPublic(decoded, algorithm),
        ).pipe(
          Effect.tap((key) =>
            Effect.sync(() => {
              if (MutableHashMap.size(importedKeys) >= IMPORTED_KEY_LIMIT) {
                MutableHashMap.clear(importedKeys);
              }
              MutableHashMap.set(importedKeys, id, key);
            }),
          ),
        ),
    });
  });

/**
 * Whether `token`'s signature verifies under the public JWK `jwk` for
 * `algorithm`. A signature that does not verify, or a header naming another
 * algorithm, is `false`; a JWK that is not a usable public key, or a token
 * that is not a compact JWS, fails with the `JoseError` or `SchemaError`.
 */
export const verifiesWithJwk = (
  token: string,
  jwk: Types.JsonObject,
  algorithm: Jwk.AsymmetricAlgorithm,
): Effect.Effect<boolean, JoseError.JoseError | Schema.SchemaError> =>
  Effect.gen(function* () {
    const key = yield* importPublicCached(jwk, algorithm);
    return yield* Jws.verify(token, key).pipe(
      Effect.as(true),
      Effect.catchIf(
        (error) =>
          error.reason._tag === "SignatureVerificationFailed" ||
          error.reason._tag === "AlgorithmNotAllowed",
        () => Effect.succeed(false),
      ),
    );
  }).pipe(PlatformCrypto.provide);

/** Sign `payload` (the JWS payload bytes) with a PKCS#8 PEM private key. */
export const signWithPkcs8 = (
  payload: Uint8Array,
  privateKeyPem: Redacted.Redacted,
  algorithm: Jwk.AsymmetricAlgorithm,
  header: Jws.Header,
): Effect.Effect<string, JoseError.JoseError, Signature.Signature> =>
  Effect.gen(function* () {
    const key = yield* Jwk.importPkcs8(privateKeyPem, algorithm);

    return Redacted.value(yield* Jws.sign(payload, key, header));
  });
