/**
 * SD-JWT VC presentations (RFC 9901, SD-JWT-based Verifiable Credentials):
 * the issuer's signature, the selectively disclosed claims rebuilt from their
 * digests, and the holder's key-binding JWT over this request.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { Digest, KeyFormat, Signature } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import * as CryptoProfile from "../CryptoProfile.ts";
import { decodeBase64 } from "../Der.ts";
import type { AuthError } from "../Errors.ts";
import {
  type IdTokenAlgorithm,
  isIdTokenAlgorithm,
  jwkSuitsAlgorithm,
  verifiesWithJwk,
} from "../JwsSignature.ts";
import { lifetime } from "../Lifetime.ts";
import { readAssertion } from "../OidcClientAssertion.ts";
import type * as Types from "../Types.ts";
import type { Certificate } from "../X509.ts";
import {
  type CertificateInput,
  chainVerifier,
  checkStatus,
  checkValidity,
  type CredentialFormat,
  type CredentialRevocation,
  readTrustList,
  requestedClaims,
  type VerifiedCredential,
} from "./CredentialFormat.ts";
import { type ClaimPath, SD_JWT_VC } from "./CredentialRequest.ts";
import { type DigitalCredentialError, fail } from "./DigitalCredentialError.ts";

/**
 * An issuer whose SD-JWT VCs are accepted: by the certificates its `x5c`
 * chains end in, by its public keys, or either.
 *
 * @since 0.21.0
 * @category models
 */
export interface SdJwtVcIssuer {
  /**
   * Your own stable name for it. Account links are kept under it, so changing
   * it orphans them.
   */
  readonly id: string;
  /** The `iss` its credentials carry. Required with `jwks`; with `certificates`, checked when set. */
  readonly issuer?: string;
  /** Trust anchors for an `x5c` chain. Every issuer an anchor certifies counts as this one. */
  readonly certificates?: ReadonlyArray<CertificateInput>;
  /** Its public keys, for a credential with no `x5c`. */
  readonly jwks?: ReadonlyArray<Types.JsonObject>;
}

/**
 * Configuration for {@link sdJwtVc}.
 *
 * @since 0.21.0
 * @category models
 */
export interface SdJwtVcConfig {
  readonly issuers: Array.NonEmptyReadonlyArray<SdJwtVcIssuer>;
  readonly revocation: CredentialRevocation;
  /** The oldest key-binding JWT accepted. Default 5 minutes. */
  readonly maxProofAge?: Duration.Input;
  /** Clock skew tolerated on every time check. Default 1 minute. */
  readonly clockTolerance?: Duration.Input;
}

/** The most disclosures one presentation may carry. */
const MAX_DISCLOSURES = 512;
/** The deepest a credential's claims may nest. */
const MAX_DEPTH = 16;

const HASHES: Record.ReadonlyRecord<string, Digest.Algorithm> = {
  "sha-256": Digest.sha256,
  "sha-384": Digest.sha384,
  "sha-512": Digest.sha512,
};

/** Claims an issuer must sign in the clear (SD-JWT VC §2.2.2.2). */
const NEVER_DISCLOSED = [
  "iss",
  "nbf",
  "exp",
  "cnf",
  "vct",
  "vct#integrity",
  "aka_vcts",
  "status",
] as const;

const encoder = new TextEncoder();

/** The parts of `<issuer JWT>~<disclosure>~…~<key-binding JWT>`. */
interface Presentation {
  readonly issuerJwt: string;
  readonly disclosures: ReadonlyArray<string>;
  readonly keyBindingJwt: string;
  /** What `sd_hash` covers: everything up to and including the last `~`. */
  readonly signedPart: string;
}

const readPresentation = (presentation: string): Option.Option<Presentation> => {
  const end = presentation.lastIndexOf("~") + 1;
  const [issuerJwt, ...disclosures] = presentation.slice(0, Math.max(0, end - 1)).split("~");
  const keyBindingJwt = presentation.slice(end);
  return issuerJwt === undefined || issuerJwt === "" || disclosures.length > MAX_DISCLOSURES
    ? Option.none()
    : Option.some({
        issuerJwt,
        disclosures,
        keyBindingJwt,
        signedPart: presentation.slice(0, end),
      });
};

/** One disclosure: an object property, or an array element when it has no name. */
interface Disclosure {
  readonly name: Option.Option<string>;
  readonly value: Types.Json;
}

const decodeDisclosure = Schema.decodeUnknownOption(
  Schema.fromJsonString(
    Schema.Union([
      Schema.Tuple([Schema.String, Schema.String, Schema.Json]),
      Schema.Tuple([Schema.String, Schema.Json]),
    ]),
  ),
);

const RESERVED_NAMES = ["_sd", "..."] as const;

const readDisclosure = (encoded: string): Option.Option<Disclosure> =>
  Result.getSuccess(Base64Url.decodeString(encoded)).pipe(
    Option.flatMap(decodeDisclosure),
    Option.map((parts): Disclosure =>
      parts.length === 3
        ? { name: Option.some(parts[1]), value: parts[2] }
        : { name: Option.none(), value: parts[1] },
    ),
    Option.filter(
      ({ name }) => !Option.exists(name, (held) => RESERVED_NAMES.some((word) => word === held)),
    ),
  );

/** A value with its disclosures put back, and every digest met on the way. */
interface Unpacked<A> {
  readonly value: A;
  readonly digests: ReadonlyArray<string>;
}

type Unpack<A> = Result.Result<Unpacked<A>, string>;

const joined = <A>(parts: ReadonlyArray<Unpacked<ReadonlyArray<A>>>) => ({
  value: Array.flatMap(parts, (part) => part.value),
  digests: Array.flatMap(parts, (part) => part.digests),
});

const isObject = (value: Types.Json): value is Types.JsonObject =>
  Predicate.isObject(value) && !Array.isArray(value);

const isList = (value: Types.Json): value is ReadonlyArray<Types.Json> => Array.isArray(value);

const isStrings = (value: Types.Json): value is ReadonlyArray<string> =>
  Array.isArray(value) && value.every(Predicate.isString);

/** The digest an array element `{"...": digest}` stands for. */
const elementDigest = (element: Types.Json): Option.Option<string> =>
  isObject(element) && Record.size(element) === 1
    ? Option.filter(Record.get(element, "..."), Predicate.isString)
    : Option.none();

/**
 * Put `disclosures` back into `payload` (RFC 9901 §7.1): a digest with no
 * disclosure is dropped, and one that names an existing claim, or a
 * disclosure of the wrong kind, refuses the whole credential.
 */
const unpackWith = (disclosures: Record.ReadonlyRecord<string, Disclosure>) => {
  const unpack = (value: Types.Json, depth: number): Unpack<Types.Json> =>
    depth > MAX_DEPTH
      ? Result.fail("nests too deep")
      : isObject(value)
        ? unpackObject(value, depth)
        : isList(value)
          ? unpackArray(value, depth)
          : Result.succeed({ value, digests: [] });

  const unpackArray = (items: ReadonlyArray<Types.Json>, depth: number): Unpack<Types.Json> =>
    Result.map(
      Result.all(
        Array.map(items, (item): Unpack<ReadonlyArray<Types.Json>> =>
          Option.match(elementDigest(item), {
            onNone: () =>
              Result.map(unpack(item, depth + 1), ({ value, digests }) => ({
                value: [value],
                digests,
              })),
            onSome: (digest) =>
              Option.match(Record.get(disclosures, digest), {
                onNone: () => Result.succeed({ value: [], digests: [digest] }),
                onSome: (disclosure) =>
                  Option.isSome(disclosure.name)
                    ? Result.fail("discloses a property as an array element")
                    : Result.map(unpack(disclosure.value, depth + 1), ({ value, digests }) => ({
                        value: [value],
                        digests: [digest, ...digests],
                      })),
              }),
          }),
        ),
      ),
      joined,
    );

  /** The properties `_sd` holds that were disclosed. */
  const disclosedProperties = (
    digests: ReadonlyArray<string>,
    depth: number,
  ): Unpack<ReadonlyArray<readonly [string, Types.Json]>> =>
    Result.map(
      Result.all(
        Array.map(digests, (digest): Unpack<ReadonlyArray<readonly [string, Types.Json]>> =>
          Option.match(Record.get(disclosures, digest), {
            onNone: () => Result.succeed({ value: [], digests: [digest] }),
            onSome: ({ name, value: disclosed }) =>
              Option.match(name, {
                onNone: () => Result.fail("discloses an array element as a property"),
                onSome: (property) =>
                  Result.map(unpack(disclosed, depth + 1), ({ value, digests: inner }) => ({
                    value: [[property, value] as const],
                    digests: [digest, ...inner],
                  })),
              }),
          }),
        ),
      ),
      joined,
    );

  const unpackObject = (object: Types.JsonObject, depth: number): Unpack<Types.JsonObject> =>
    Result.gen(function* () {
      const { _sd: digests = [], ...plain } = object;
      if (!isStrings(digests)) return yield* Result.fail("holds a malformed _sd");
      const kept = yield* Result.all(
        Array.map(Record.toEntries(plain), ([key, value]) =>
          Result.map(unpack(value, depth + 1), (inner) => ({ key, ...inner })),
        ),
      );
      const disclosed = yield* disclosedProperties(digests, depth);
      const entries = [
        ...Array.map(kept, ({ key, value }) => [key, value] as const),
        ...disclosed.value,
      ];
      const names = Array.map(entries, ([key]) => key);
      if (Array.dedupe(names).length !== names.length) {
        return yield* Result.fail("discloses a claim it already holds");
      }

      return {
        value: Record.fromEntries(entries),
        digests: [...Array.flatMap(kept, (item) => item.digests), ...disclosed.digests],
      };
    });

  return (payload: Types.JsonObject) => unpackObject(payload, 0);
};

/** The value `path` leads to in `claims`. */
const valueAt = (claims: Types.Json, path: ClaimPath): Option.Option<Types.Json> =>
  Option.match(Array.head(path), {
    onNone: () => Option.some(claims),
    onSome: (step) =>
      Option.flatMap(
        Predicate.isString(step)
          ? isObject(claims)
            ? Record.get(claims, step)
            : Option.none()
          : isList(claims)
            ? Array.get(claims, step)
            : Option.none(),
        (value) => valueAt(value, Array.drop(path, 1)),
      ),
  });

/** The time claim `name`, in epoch milliseconds. */
const timeClaim = (
  claims: Types.JsonObject,
  name: string,
): Result.Result<Option.Option<number>, string> =>
  Option.match(Record.get(claims, name), {
    onNone: () => Result.succeed(Option.none()),
    onSome: (value) =>
      Predicate.isNumber(value) && Number.isFinite(value)
        ? Result.succeed(Option.some(value * 1000))
        : Result.fail("holds a time that is not a number"),
  });

const isNonEmptyText = Predicate.compose(
  Predicate.isString,
  (value: string): value is string => value !== "",
);

/** The leaf-first DER chain of an `x5c` header. */
const readX5c = (x5c: Types.Json) =>
  isStrings(x5c) && Array.isReadonlyArrayNonEmpty(x5c)
    ? Effect.mapError(Effect.fromResult(Result.all(Array.map(x5c, decodeBase64))), () =>
        fail("malformed", "The credential's x5c does not parse"),
      )
    : Effect.fail(fail("malformed", "The credential's x5c does not parse"));

const SIGNATURE_ALGORITHM: Record<IdTokenAlgorithm, Option.Option<Signature.Algorithm>> = {
  ES256: Option.some(Signature.ecdsaP256),
  ES384: Option.some(Signature.ecdsaP384),
  EdDSA: Option.some(Signature.ed25519),
  // An RSA certificate key: the modulus length is the certificate's.
  RS256: Option.none(),
  PS256: Option.none(),
};

/** A certificate's key as a JWK for `algorithm`. */
const certificateJwk = (certificate: Certificate, algorithm: IdTokenAlgorithm) =>
  Effect.gen(function* () {
    const known = Option.orElse(SIGNATURE_ALGORITHM[algorithm], () =>
      certificate.key.type === "rsa"
        ? Option.some(
            Signature.rsaPkcs1v15({
              hash: Digest.sha256,
              modulusLength: certificate.key.modulusBits,
            }),
          )
        : Option.none(),
    );
    const key = yield* KeyFormat.decodePublic(
      KeyFormat.spki,
      yield* Effect.fromOption(known),
      certificate.spki,
    );
    const {
      kty,
      crv,
      x: firstText,
      y: secondText,
      n: name,
      e: entry,
    } = yield* KeyFormat.encode(KeyFormat.jwk, key);

    return Record.filter(
      { kty, crv, x: firstText, y: secondText, n: name, e: entry },
      Predicate.isNotUndefined,
    ) satisfies Types.JsonObject;
  });

/** The key and trust list entry that signed a credential. */
interface IssuerKey {
  readonly issuerId: string;
  readonly keys: ReadonlyArray<Types.JsonObject>;
}

/** The algorithm of `header`, when the crypto profile and this library allow it. */
const allowedAlgorithm = (header: Types.JsonObject, profile: CryptoProfile.Profile) => {
  const alg = header["alg"];
  return isIdTokenAlgorithm(alg) && CryptoProfile.allowsJwsAlgorithm(profile, alg)
    ? Effect.succeed(alg)
    : Effect.fail(fail("algorithm", "The credential's signature algorithm is not accepted"));
};

const verifiesWithAny = (
  token: string,
  keys: ReadonlyArray<Types.JsonObject>,
  algorithm: IdTokenAlgorithm,
) =>
  Effect.map(
    Effect.forEach(
      Array.filter(keys, (key) => jwkSuitsAlgorithm(algorithm, key)),
      (key) => Effect.orElseSucceed(verifiesWithJwk(token, key, algorithm), () => false),
      { concurrency: 1 },
    ),
    (verified) => verified.includes(true),
  );

const readJwt = (token: string, what: string) =>
  Effect.fromOption(readAssertion(token), () =>
    fail("malformed", `The credential's ${what} does not parse`),
  );

/**
 * Accept SD-JWT VCs from `issuers`. A presentation needs a key-binding JWT:
 * a credential with no holder key, or presented without proving it, is refused.
 *
 * @since 0.21.0
 * @category constructors
 */
export const sdJwtVc = (
  config: SdJwtVcConfig,
): Effect.Effect<CredentialFormat, DigitalCredentialError, Signature.Signature | Digest.Digest> =>
  Effect.gen(function* () {
    const entries = yield* readTrustList(config.issuers);
    if (config.issuers.some((issuer) => issuer.jwks !== undefined && issuer.issuer === undefined)) {
      return yield* fail("config", "A trusted issuer with jwks needs the issuer its iss names");
    }
    if (
      config.issuers.some(
        (issuer) => issuer.jwks === undefined && issuer.certificates === undefined,
      )
    ) {
      return yield* fail("config", "A trusted issuer has neither certificates nor jwks");
    }
    const profile = yield* CryptoProfile.CryptoProfile;
    const digest = yield* Digest.Digest;
    const toleranceMs = yield* lifetime(
      "SdJwtVcConfig.clockTolerance",
      "1 minute",
      config.clockTolerance,
      { allowZero: true },
    );
    const maxProofAgeMs = yield* lifetime(
      "SdJwtVcConfig.maxProofAge",
      "5 minutes",
      config.maxProofAge,
    );
    const verifyChain = yield* chainVerifier(entries, {
      toleranceMs,
      revocation: config.revocation,
      leafProblem: () => Option.none(),
    });
    const algorithms = Array.filter(["ES256", "ES384", "EdDSA", "RS256", "PS256"] as const, (alg) =>
      CryptoProfile.allowsJwsAlgorithm(profile, alg),
    );

    /** The issuer keys a credential may be signed with: its trusted chain's, or its issuer's own. */
    const issuerKeys = (
      header: Types.JsonObject,
      claims: Types.JsonObject,
      now: number,
      algorithm: IdTokenAlgorithm,
    ): Effect.Effect<IssuerKey, DigitalCredentialError | AuthError> =>
      Effect.gen(function* () {
        const iss = claims["iss"];
        const x5c = header["x5c"];
        if (x5c !== undefined) {
          const chain = yield* verifyChain(yield* readX5c(x5c), now);
          const issuer = Array.findFirst(config.issuers, (held) => held.id === chain.issuerId);
          if (Option.exists(issuer, (held) => held.issuer !== undefined && held.issuer !== iss)) {
            return yield* fail("untrusted", "The credential's iss is not its trusted issuer's");
          }
          const key = yield* Effect.mapError(certificateJwk(chain.leaf, algorithm), () =>
            fail("algorithm", "The issuer's certificate key does not suit its signature"),
          );
          return { issuerId: chain.issuerId, keys: [key] };
        }
        const kid = header["kid"];
        return yield* Effect.fromOption(
          Option.map(
            Array.findFirst(
              config.issuers,
              (held) => held.jwks !== undefined && held.issuer !== undefined && held.issuer === iss,
            ),
            (held) => ({
              issuerId: held.id,
              keys: Array.filter(
                held.jwks ?? [],
                (key) => kid === undefined || key["kid"] === undefined || key["kid"] === kid,
              ),
            }),
          ),
          () => fail("untrusted", "The credential's issuer is not in the trust list"),
        );
      });

    /** The credential's claims with every disclosure put back, each accounted for. */
    const disclosedClaims = (
      claims: Types.JsonObject,
      disclosures: ReadonlyArray<string>,
      hash: Digest.Algorithm,
    ) =>
      Effect.gen(function* () {
        const read = yield* Effect.fromOption(
          Option.all(Array.map(disclosures, readDisclosure)),
          () => fail("malformed", "A disclosure does not parse"),
        );
        const digests = yield* Effect.forEach(
          disclosures,
          (disclosure) =>
            Effect.map(digest.digest(hash, encoder.encode(disclosure)), Base64Url.encode),
          { concurrency: "unbounded" },
        );
        const { _sd_alg: _, ...payload } = claims;
        const unpacked = yield* Effect.mapError(
          Effect.fromResult(unpackWith(Record.fromEntries(Array.zip(digests, read)))(payload)),
          (problem) => fail("malformed", `The credential ${problem}`),
        );
        if (Array.dedupe(unpacked.digests).length !== unpacked.digests.length) {
          return yield* fail("malformed", "The credential repeats a digest");
        }
        if (!digests.every((held) => unpacked.digests.includes(held))) {
          return yield* fail("digest", "A disclosed claim is not one the issuer signed");
        }
        if (NEVER_DISCLOSED.some((name) => name in unpacked.value && !(name in claims))) {
          return yield* fail("malformed", "The credential discloses a claim it must sign openly");
        }

        return unpacked.value;
      });

    /** Check the holder's key-binding JWT (RFC 9901 §7.3). */
    const checkKeyBinding = (
      presented: Presentation,
      claims: Types.JsonObject,
      hash: Digest.Algorithm,
      expected: { readonly origin: string; readonly nonce: string; readonly now: number },
    ) =>
      Effect.gen(function* () {
        const cnf = claims["cnf"];
        const jwk = cnf !== undefined && isObject(cnf) ? cnf["jwk"] : undefined;
        if (jwk === undefined || !isObject(jwk) || presented.keyBindingJwt === "") {
          return yield* fail("device-binding", "The credential was presented without its key");
        }
        const proof = yield* readJwt(presented.keyBindingJwt, "key binding");
        const algorithm = yield* allowedAlgorithm(proof.header, profile);
        if (
          proof.header["typ"] !== "kb+jwt" ||
          !(yield* verifiesWithAny(presented.keyBindingJwt, [jwk], algorithm))
        ) {
          return yield* fail("device-binding", "The presenter did not prove the credential's key");
        }
        if (proof.claims["aud"] !== `origin:${expected.origin}`) {
          return yield* fail("audience", "The credential was presented to another verifier");
        }
        if (proof.claims["nonce"] !== expected.nonce) {
          return yield* fail("nonce", "The credential was presented for another request");
        }
        const covered = yield* digest.digest(hash, encoder.encode(presented.signedPart));
        if (proof.claims["sd_hash"] !== Base64Url.encode(covered)) {
          return yield* fail("device-binding", "The holder's proof covers another presentation");
        }
        const issuedAt = Option.flatten(Result.getSuccess(timeClaim(proof.claims, "iat")));
        if (
          !Option.exists(
            issuedAt,
            (at) =>
              at <= expected.now + toleranceMs && at >= expected.now - maxProofAgeMs - toleranceMs,
          )
        ) {
          return yield* fail("device-binding", "The holder's proof is not recent");
        }
        return yield* Effect.void;
      });

    return {
      format: SD_JWT_VC,
      capabilities: { "sd-jwt_alg_values": algorithms, "kb-jwt_alg_values": algorithms },
      verify: Effect.fn("SdJwtVc.verify")(function* (presentation, request, binding) {
        if (binding.protocol !== "openid4vp") {
          return yield* fail("protocol", "An SD-JWT VC is presented over OpenID4VP");
        }
        const presented = yield* Effect.fromOption(readPresentation(presentation), () =>
          fail("malformed", "The presentation is not an SD-JWT"),
        );
        const { header, claims } = yield* readJwt(presented.issuerJwt, "issuer JWT");
        const vct = claims["vct"];
        if (header["typ"] !== SD_JWT_VC || !isNonEmptyText(vct)) {
          return yield* fail("format", "The credential is not an SD-JWT VC");
        }
        const now = yield* Clock.currentTimeMillis;
        const algorithm = yield* allowedAlgorithm(header, profile);
        const { issuerId, keys } = yield* issuerKeys(header, claims, now, algorithm);
        if (!(yield* verifiesWithAny(presented.issuerJwt, keys, algorithm))) {
          return yield* fail("signature", "The issuer's signature does not verify");
        }
        if (!request.types.includes(vct)) {
          return yield* fail("format", "The credential is not of a type the request accepts");
        }
        const hash = Option.flatMap(
          Option.filter(
            Option.orElseSome(Record.get(claims, "_sd_alg"), () => "sha-256"),
            Predicate.isString,
          ),
          (name) => Record.get(HASHES, name),
        );
        if (Option.isNone(hash)) {
          return yield* fail("algorithm", "The credential's digest algorithm is not accepted");
        }
        const [from, until] = yield* Effect.mapError(
          Effect.fromResult(Result.all([timeClaim(claims, "nbf"), timeClaim(claims, "exp")])),
          (problem) => fail("malformed", `The credential ${problem}`),
        );
        yield* checkValidity(now, toleranceMs, { from, until });
        const disclosed = yield* disclosedClaims(claims, presented.disclosures, hash.value);
        yield* checkKeyBinding(presented, claims, hash.value, {
          origin: binding.origin,
          nonce: binding.nonce,
          now,
        });
        yield* checkStatus(config.revocation, issuerId, Record.get(claims, "status"));

        return {
          id: request.id,
          format: SD_JWT_VC,
          type: vct,
          issuerId,
          claims: yield* requestedClaims(request.claims, (path) => valueAt(disclosed, path)),
          validUntil: Option.map(until, DateTime.makeUnsafe),
        } satisfies VerifiedCredential;
      }),
    } satisfies CredentialFormat;
  });
