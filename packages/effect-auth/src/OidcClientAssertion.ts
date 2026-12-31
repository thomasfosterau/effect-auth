/**
 * RFC 7523 `private_key_jwt` client authentication for the OIDC provider: the
 * assertion's header, signature and claims. The provider resolves the
 * client's keys and spends the `jti`. Internal.
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { jwkSuitsAlgorithm, verifiesWithJwk } from "./JwsSignature.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import type * as Types from "./Types.ts";

/** The RFC 7523 §2.2 `client_assertion_type` for a JWT client assertion. */
export const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** The signing algorithms a client assertion may use. */
export const CLIENT_ASSERTION_ALGORITHMS = ["RS256", "ES256", "EdDSA"] as const;
type ClientAssertionAlgorithm = (typeof CLIENT_ASSERTION_ALGORITHMS)[number];

/** The longest an assertion may live from now, so a spent `jti` is kept that long only. */
const CLIENT_ASSERTION_MAX_LIFETIME_MS = 5 * 60_000;

/** Clock skew tolerated on `exp`, `nbf` and `iat`. */
const CLIENT_ASSERTION_CLOCK_SKEW_MS = 30_000;

const decodeText = Schema.decodeUnknownOption(Schema.StringFromBase64Url);
const decodeObject = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.JsonObject));

const decodeSegment = (segment: string): Option.Option<Types.JsonObject> =>
  Option.flatMap(decodeText(segment), decodeObject);

/** The header and claims of a compact JWS, read before its signature is checked. */
export interface UnverifiedAssertion {
  readonly header: Types.JsonObject;
  readonly claims: Types.JsonObject;
}

/** The header and claims of `assertion`, or `None` when it is not a compact JWS of two JSON objects. */
export const readAssertion = (assertion: string): Option.Option<UnverifiedAssertion> => {
  const segments = assertion.split(".");
  if (segments.length !== 3) return Option.none();
  return Option.all({
    header: Option.flatMap(Array.get(segments, 0), decodeSegment),
    claims: Option.flatMap(Array.get(segments, 1), decodeSegment),
  });
};

const isAlgorithm = (alg: unknown): alg is ClientAssertionAlgorithm =>
  CLIENT_ASSERTION_ALGORITHMS.some((supported) => supported === alg);

/**
 * The key in `keys` that verifies a header's `alg` and `kid`: the one with that
 * `kid`, or with no `kid` in the header the only key that suits the algorithm.
 */
export const pickKey =
  (header: Types.JsonObject) =>
  (keys: ReadonlyArray<Types.JsonObject>): Option.Option<Types.JsonObject> => {
    const alg = header["alg"];
    if (!isAlgorithm(alg)) return Option.none();
    const suitable = Array.filter(keys, (key) => jwkSuitsAlgorithm(alg, key));
    const kid = header["kid"];
    if (Predicate.isString(kid)) return Array.findFirst(suitable, (key) => key["kid"] === kid);
    return suitable.length === 1 ? Array.head(suitable) : Option.none();
  };

/** What an assertion must satisfy, beyond its signature. */
export interface AssertionExpectations {
  readonly clientId: string;
  /** Accepted `aud` values: the issuer and the endpoint URLs. */
  readonly audiences: ReadonlyArray<string>;
  /** Refuse an `aud` that is a list, whatever it holds (FAPI 2.0 §5.3.2.1). */
  readonly onlyAudience: boolean;
  /** Epoch milliseconds. */
  readonly now: number;
}

/** The checked claims a provider needs to spend the assertion. */
export interface CheckedAssertion {
  readonly jti: string;
  /** Epoch milliseconds. */
  readonly expiresAt: number;
}

/**
 * Check an assertion's claims (RFC 7523 §3): `iss` and `sub` are the client,
 * `aud` names this server, `exp` is present, not passed and at most
 * {@link CLIENT_ASSERTION_MAX_LIFETIME_MS} away, `nbf` and `iat` (if any) have come, and
 * `jti` is present. Answers the reason it fails, or the claims to spend.
 */
export const checkClaims = (
  claims: Types.JsonObject,
  expected: AssertionExpectations,
): { readonly failure: string } | CheckedAssertion => {
  if (claims["iss"] !== expected.clientId || claims["sub"] !== expected.clientId) {
    return { failure: "client_assertion iss and sub must be the client_id" };
  }
  const aud = claims["aud"];
  const audiences = Predicate.isString(aud)
    ? [aud]
    : globalThis.Array.isArray(aud) && !expected.onlyAudience
      ? aud
      : [];
  if (
    !Array.some(
      audiences,
      (named) => Predicate.isString(named) && expected.audiences.includes(named),
    )
  ) {
    return { failure: "client_assertion aud does not name this server" };
  }
  const exp = claims["exp"];
  if (!Predicate.isNumber(exp)) return { failure: "client_assertion has no exp" };
  const expiresAt = exp * 1000;
  if (expected.now > expiresAt + CLIENT_ASSERTION_CLOCK_SKEW_MS) {
    return { failure: "client_assertion has expired" };
  }
  if (
    expiresAt >
    expected.now + CLIENT_ASSERTION_MAX_LIFETIME_MS + CLIENT_ASSERTION_CLOCK_SKEW_MS
  ) {
    return { failure: "client_assertion lives too long" };
  }
  const begins = Array.filter([claims["nbf"], claims["iat"]], Predicate.isNotUndefined);
  if (
    Array.some(
      begins,
      (at) => !Predicate.isNumber(at) || at * 1000 > expected.now + CLIENT_ASSERTION_CLOCK_SKEW_MS,
    )
  ) {
    return { failure: "client_assertion is not yet valid" };
  }
  const jti = claims["jti"];
  if (!Predicate.isString(jti) || jti === "") return { failure: "client_assertion has no jti" };
  return { jti, expiresAt: expiresAt + CLIENT_ASSERTION_CLOCK_SKEW_MS };
};

/** Whether `assertion` verifies under `key` for its header's algorithm; a key that is unusable is `false`. */
export const signatureVerifies = (
  assertion: string,
  header: Types.JsonObject,
  key: Types.JsonObject,
): Effect.Effect<boolean> => {
  const alg = header["alg"];
  if (!isAlgorithm(alg)) return Effect.succeed(false);
  return verifiesWithJwk(assertion, key, alg).pipe(Effect.orElseSucceed(() => false));
};

/**
 * Whether `jwks` is a JWK Set of public signing keys a client may register:
 * a non-empty `keys` array of objects, none of them carrying private material.
 */
export const publicJwkSetKeys = (
  jwks: Types.JsonObject,
): Option.Option<ReadonlyArray<Types.JsonObject>> => {
  const keys = jwks["keys"];
  if (!globalThis.Array.isArray(keys) || Array.isReadonlyArrayEmpty(keys)) return Option.none();
  const objects = Array.filter(keys, Predicate.isObject).filter(
    (key): key is Types.JsonObject => !globalThis.Array.isArray(key),
  );
  if (objects.length !== keys.length) return Option.none();
  return Array.some(objects, (key) => key["d"] !== undefined || key["k"] !== undefined)
    ? Option.none()
    : Option.some(objects);
};

/** Whether some allowed algorithm can use `key`, so a registered set holds no dead key. */
export const isSigningKey = (key: Types.JsonObject): boolean =>
  CLIENT_ASSERTION_ALGORITHMS.some((alg) => jwkSuitsAlgorithm(alg, key));

const JwkSetDocument = Schema.Struct({ keys: Schema.Array(Schema.JsonObject) });
const decodeJwkSet = Schema.decodeUnknownEffect(JwkSetDocument);

/** A client's `jwks_uri` could not be read; the cause goes only to the log. */
class ClientJwksError extends Schema.TaggedError<
  ClientJwksError,
  { readonly brand: unique symbol }
>()("ClientJwksError", {
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

const jwksError = (cause: unknown) => new ClientJwksError({ cause });

/** Fetch a client's `jwks_uri` through `outbound` and read its keys. */
export const fetchClientJwks = (
  outbound: OutboundHttp.Outbound,
  url: string,
): Effect.Effect<ReadonlyArray<Types.JsonObject>, ClientJwksError> =>
  Effect.gen(function* () {
    const response = yield* OutboundHttp.send(
      outbound.client,
      OutboundHttp.getJson(url),
      outbound.limits,
      outbound.urlPolicy,
    ).pipe(Effect.mapError(jwksError));
    if (!OutboundHttp.isOk(response)) {
      yield* OutboundHttp.logUpstreamFailure("Client JWKS request failed", response);
      return yield* new ClientJwksError({});
    }
    const document = yield* OutboundHttp.parseJson(response.body).pipe(
      Effect.flatMap(decodeJwkSet),
      Effect.mapError(jwksError),
    );

    return document.keys;
  });
