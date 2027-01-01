/**
 * RFC 9449 DPoP proofs for the OIDC provider: a proof's header, signature,
 * claims and key thumbprint. The provider spends the `jti`. Internal.
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { Jwk } from "effect/jose";
import { jwkSuitsAlgorithm, verifiesWithJwk } from "./JwsSignature.ts";
import { readAssertion } from "./OidcClientAssertion.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import type * as Types from "./Types.ts";

/** The algorithms a DPoP proof may be signed with. */
export const DPOP_ALGORITHMS = ["ES256", "RS256", "EdDSA"] as const;
type DpopAlgorithm = (typeof DPOP_ALGORITHMS)[number];

/** How old a proof's `iat` may be. */
const MAX_PROOF_AGE_MS = 5 * 60_000;
/** Clock skew tolerated on `iat`. */
const CLOCK_SKEW_MS = 30_000;

const isAlgorithm = (alg: unknown): alg is DpopAlgorithm =>
  DPOP_ALGORITHMS.some((supported) => supported === alg);

const decodePublicJwk = Schema.decodeUnknownEffect(Jwk.PublicJwk);

/** What a proof must carry for the request it came with. */
export interface ProofExpectations {
  /** The request's method, upper case. */
  readonly method: string;
  /** The URL the request was made to; its query and fragment are ignored, like those of `htu`. */
  readonly url: string;
  /** Epoch milliseconds. */
  readonly now: number;
  /** The access token the proof presents, whose hash `ath` must carry (§4.2). */
  readonly accessToken?: string;
  /** Narrows {@link DPOP_ALGORITHMS}, as FAPI 2.0 does. */
  readonly algorithms?: ReadonlyArray<string>;
}

/** A checked proof: the key it binds to and the `jti` to spend. */
export interface CheckedProof {
  /** The RFC 7638 SHA-256 thumbprint of the proof's key, base64url. */
  readonly jkt: string;
  readonly jti: string;
  /** Epoch milliseconds after which the proof is too old to accept. */
  readonly expiresAt: number;
}

/** `url` without its query or fragment, or `None` when it is not a URL. */
const withoutQuery = (url: string): Option.Option<string> =>
  URL.canParse(url)
    ? Option.some(((parsed) => `${parsed.origin}${parsed.pathname}`)(new URL(url)))
    : Option.none();

const sha256Base64Url = (text: string): Effect.Effect<string> =>
  Effect.flatMap(Digest.Digest, (digest) =>
    digest.digest(Digest.sha256, new TextEncoder().encode(text)),
  ).pipe(Effect.map(Base64Url.encode), PlatformCrypto.provide);

/** The claims checks of RFC 9449 §4.3 beyond the signature, or the reason one fails. */
const claimsFailure = (
  claims: Types.JsonObject,
  expected: ProofExpectations,
  ath: Option.Option<string>,
): string | { readonly jti: string; readonly issuedAt: number } => {
  const jti = claims["jti"];
  if (!Predicate.isString(jti) || jti === "") return "DPoP proof has no jti";
  if (claims["htm"] !== expected.method) return "DPoP proof htm does not match the request";
  const htu = claims["htu"];
  const target = withoutQuery(expected.url);
  if (
    !Predicate.isString(htu) ||
    Option.isNone(target) ||
    !Option.exists(withoutQuery(htu), (url) => url === target.value)
  ) {
    return "DPoP proof htu does not match the request";
  }
  const iat = claims["iat"];
  if (!Predicate.isNumber(iat)) return "DPoP proof has no iat";
  const issuedAt = iat * 1000;
  if (issuedAt > expected.now + CLOCK_SKEW_MS || issuedAt < expected.now - MAX_PROOF_AGE_MS) {
    return "DPoP proof iat is out of range";
  }
  if (Option.isSome(ath) && claims["ath"] !== ath.value) {
    return "DPoP proof ath does not match the access token";
  }
  return { jti, issuedAt };
};

/**
 * Check a DPoP proof (RFC 9449 §4.3): a compact JWS of `typ` `dpop+jwt`,
 * signed with an allowed algorithm by the public key in its own `jwk` header,
 * whose `htm`, `htu`, `iat` and (presenting a token) `ath` match the request.
 * Answers the reason it fails, or the key's thumbprint and the `jti` to spend.
 */
export const checkProof = (
  proof: string,
  expected: ProofExpectations,
): Effect.Effect<{ readonly failure: string } | CheckedProof> =>
  Effect.gen(function* () {
    const read = readAssertion(proof);
    if (Option.isNone(read)) return { failure: "Malformed DPoP proof" };
    const { header, claims } = read.value;
    const alg = header["alg"];
    const jwk = header["jwk"];
    if (
      header["typ"] !== "dpop+jwt" ||
      !isAlgorithm(alg) ||
      !(expected.algorithms ?? DPOP_ALGORITHMS).some((allowed) => allowed === alg)
    ) {
      return { failure: "DPoP proof must be a dpop+jwt signed with an allowed algorithm" };
    }
    if (!Predicate.isObject(jwk) || Array.isArray(jwk) || jwk["d"] !== undefined) {
      return { failure: "DPoP proof must carry a public jwk" };
    }
    const key: Types.JsonObject = jwk;
    if (!jwkSuitsAlgorithm(alg, key)) return { failure: "DPoP proof jwk does not suit its alg" };
    const verified = yield* verifiesWithJwk(proof, key, alg).pipe(
      Effect.orElseSucceed(() => false),
    );
    if (!verified) return { failure: "DPoP proof signature does not verify" };
    const ath =
      expected.accessToken === undefined
        ? Option.none<string>()
        : Option.some(yield* sha256Base64Url(expected.accessToken));
    const checked = claimsFailure(claims, expected, ath);
    if (Predicate.isString(checked)) return { failure: checked };
    const jkt = yield* decodePublicJwk(key).pipe(
      Effect.flatMap((publicJwk) => Jwk.thumbprint(publicJwk)),
      PlatformCrypto.provide,
      Effect.option,
    );

    if (Option.isNone(jkt)) return { failure: "DPoP proof jwk is not a usable key" };
    return {
      jkt: jkt.value,
      jti: checked.jti,
      expiresAt: checked.issuedAt + MAX_PROOF_AGE_MS + CLOCK_SKEW_MS,
    };
  });
