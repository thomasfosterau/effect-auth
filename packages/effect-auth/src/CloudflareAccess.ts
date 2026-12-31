/**
 * Cloudflare Access: verify the application token Access forwards (the
 * `Cf-Access-Jwt-Assertion` header, and the `CF_Authorization` cookie when
 * `sources` names it) and provide its identity as the request's user or service
 * token. A cookie credential is ambient, so it needs the usual CSRF defence.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Option } from "effect"
 * import { FetchHttpClient } from "effect/http"
 * import { CloudflareAccess, SessionResolution } from "@thomasfosterau/effect-auth"
 *
 * const AccessLive = CloudflareAccess.CloudflareAccessVerifier.layer({
 *   teamDomain: "example-team.cloudflareaccess.com",
 *   audience: "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2",
 * }).pipe(Layer.provide(FetchHttpClient.layer))
 *
 * // A request with no Access token is anonymous, and nothing is fetched.
 * const request = new Request("https://example.com/notes/1")
 * const identity = await Effect.runPromise(
 *   Effect.gen(function* () {
 *     const access = yield* CloudflareAccess.CloudflareAccessVerifier
 *     return yield* access.verifyRequest(SessionResolution.fromRequest(request))
 *   }).pipe(Effect.provide(AccessLive)),
 * )
 * assert.equal(Option.isNone(identity), true)
 * ```
 *
 * @since 0.6.0
 * @module cloudflare-access
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Formatter from "effect/Formatter";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import type { HttpClient } from "effect/http";
import type { CredentialClass, CurrentCredential, CurrentPrincipal } from "./Authorizer.ts";
import { verifiesWithJwk } from "./JwsSignature.ts";
import type { AuthError } from "./Errors.ts";
import { IdentifierStore, lookupIdentifier } from "./Identifier.ts";
import { lifetime } from "./Lifetime.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import * as RemoteJwks from "./RemoteJwks.ts";
import type { CredentialSource } from "./SessionResolution.ts";
import { type CurrentUser, userLayer } from "./SessionContext.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import { isInGoodStanding } from "./UserStanding.ts";
import { normalizeEmail } from "./Normalize.ts";
import { definedKeys } from "./DefinedKeys.ts";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/**
 * The request header Access forwards the application token in.
 *
 * @since 0.6.0
 * @category constants
 */
export const ACCESS_JWT_HEADER = "cf-access-jwt-assertion";

/**
 * The cookie Access sets on the application's domain for browsers.
 *
 * @since 0.6.0
 * @category constants
 */
export const ACCESS_JWT_COOKIE = "CF_Authorization";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/**
 * Why a token, or the configuration, was refused.
 *
 * @since 0.6.0
 * @category errors
 */
export const CloudflareAccessFailure = Schema.Literals([
  "config",
  "malformed",
  "algorithm",
  "key",
  "jwks",
  "signature",
  "issuer",
  "audience",
  "expired",
  "not-yet-valid",
  "claims",
]);
export type CloudflareAccessFailure = typeof CloudflareAccessFailure.Type;

/**
 * A refused Access token, an unreachable key set, or an invalid configuration.
 * `reason` says which; `message` is safe to log and never carries the token.
 *
 * @since 0.6.0
 * @category errors
 */
export class CloudflareAccessError extends Schema.TaggedError<
  CloudflareAccessError,
  { readonly brand: unique symbol }
>()("CloudflareAccessError", {
  reason: CloudflareAccessFailure,
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

// ---------------------------------------------------------------------------
// Config and identity
// ---------------------------------------------------------------------------

/**
 * Where {@link CloudflareAccessVerifier.verifyRequest} looks for the token.
 *
 * @since 0.6.0
 * @category models
 */
export type CloudflareAccessSource = "header" | "cookie";

/**
 * Configuration for {@link CloudflareAccessVerifier.layer}.
 *
 * @since 0.6.0
 * @category models
 */
export interface CloudflareAccessConfig {
  /**
   * The team domain, `<team>.cloudflareaccess.com`, with or without
   * `https://`. The token's `iss` must equal `https://<teamDomain>`.
   */
  readonly teamDomain: string;
  /**
   * The Access application's AUD tag (Zero Trust → Access → Applications →
   * the application → Additional settings), or several when one origin
   * serves more than one Access application. The token's `aud` must contain
   * one of them.
   */
  readonly audience: string | ReadonlyArray<string>;
  /**
   * Where the token is read from, in order; the first one present is used,
   * and an invalid one is refused rather than skipped. Default `["header"]`.
   */
  readonly sources?: ReadonlyArray<CloudflareAccessSource>;
  /** Override the key set URL (tests). Default `https://<teamDomain>/cdn-cgi/access/certs`. */
  readonly certsUrl?: string;
  /** Allowed clock skew for `exp` and `nbf`. Default `"1 minute"`; `0` allows none. A number is milliseconds, here and below. */
  readonly clockTolerance?: Duration.Input;
  /** How long a fetched key set is used before it is refetched. Default `"1 hour"`. */
  readonly keysTtl?: Duration.Input;
  /**
   * The least time between two key set fetches, whatever `kid` a token
   * names. Default `"30 seconds"`.
   */
  readonly minRefreshInterval?: Duration.Input;
  /** How long a key set fetch may take. Default `"5 seconds"`. */
  readonly fetchTimeout?: Duration.Input;
}

/**
 * The identity a verified Access token carries.
 *
 * @since 0.6.0
 * @category models
 */
export interface CloudflareAccessIdentity {
  /** A person signed in through the identity provider, or a service token. */
  readonly kind: "user" | "service-token";
  /** The user's stable Access id (`sub`), or the service token's client id. */
  readonly subject: string;
  /** The email the identity provider attested; users only. */
  readonly email?: string;
  /** The service token's client id (`common_name`); service tokens only. */
  readonly commonName?: string;
  /** The country Access saw the sign-in from (`country`), when present. */
  readonly country?: string;
  /** The `identity_nonce`, for `/cdn-cgi/access/get-identity`, when present. */
  readonly identityNonce?: string;
  /** When Access issued the token (`iat`), when present. */
  readonly issuedAt?: DateTime.Utc;
  /** When the token expires (`exp`). */
  readonly expiresAt: DateTime.Utc;
  /** Every verified claim. */
  readonly claims: Types.JsonObject;
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/**
 * Verifies Cloudflare Access application tokens against the team's key set.
 *
 * Holds the key cache, so build the layer once per process (a Worker
 * isolate), not once per request.
 *
 * @since 0.6.0
 * @category services
 */
export class CloudflareAccessVerifier extends Context.Service<
  CloudflareAccessVerifier,
  {
    /** Verify one application token and return its identity. */
    readonly verify: (
      token: string,
    ) => Effect.Effect<CloudflareAccessIdentity, CloudflareAccessError>;
    /**
     * Read the token from a request (see `sources`) and verify it.
     * `Option.none()` when the request carries no token; a token that fails
     * verification fails, it is never read as anonymous.
     */
    readonly verifyRequest: (
      source: CredentialSource,
    ) => Effect.Effect<Option.Option<CloudflareAccessIdentity>, CloudflareAccessError>;
  }
>()("@effect-auth/CloudflareAccessVerifier") {
  /**
   * A layer over {@link make}. Fails with a `"config"` {@link CloudflareAccessError}
   * when the team domain or audience is unusable. The key set is fetched
   * through the `HttpClient` the application provides (`FetchHttpClient.layer`).
   */
  static readonly layer = (config: CloudflareAccessConfig) =>
    Layer.effect(CloudflareAccessVerifier, make(config));
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

const fail = (reason: CloudflareAccessFailure, message: string, cause?: unknown) =>
  new CloudflareAccessError({ reason, message, ...(cause !== undefined && { cause }) });

/** `https://<host>` from a team domain given with or without its scheme. */
const issuerOf = (teamDomain: string): Option.Option<string> => {
  const host = teamDomain
    .trim()
    .replace(/^https:\/\//i, "")
    .replace(/\/+$/, "")
    .toLowerCase();
  return /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(host)
    ? Option.some(`https://${host}`)
    : Option.none();
};

const decodeSegmentJson = Schema.decodeSync(Schema.fromJsonString(Schema.JsonObject));
const decodeBase64UrlText = Schema.decodeSync(Schema.StringFromBase64Url);
const decodeBase64UrlBytes = Schema.decodeSync(Schema.Uint8ArrayFromBase64Url);
const decodeSegment = (segment: string): Types.JsonObject =>
  decodeSegmentJson(decodeBase64UrlText(segment));

const Jwks = Schema.Struct({ keys: Schema.Array(Schema.JsonObject) });
const decodeJwks = Schema.decodeUnknownEffect(Jwks);

/** A JWT `NumericDate` (seconds) as an instant. */
const dateOf = (seconds: number): DateTime.Utc => DateTime.makeUnsafe(seconds * 1000);

const findKey = (keys: ReadonlyArray<Types.JsonObject>, kid: string) =>
  Array.findFirst(keys, (key) => key["kid"] === kid);

const missingKey = () => fail("key", "No Cloudflare Access key matches the token's kid");

const nonBlank = (value: string): boolean => value.trim() !== "";

/** Read one token source from a request. */
const readSource = (source: CredentialSource) => (from: CloudflareAccessSource) =>
  from === "header" ? source.header(ACCESS_JWT_HEADER) : source.cookie(ACCESS_JWT_COOKIE);

const optionalString = (claims: Types.JsonObject, name: string): Option.Option<string> =>
  Option.filter(
    Record.get(claims, name),
    (value): value is string => Predicate.isString(value) && value !== "",
  );

/** The identity in a verified payload, or `None` when it names neither a user nor a service token. */
const identityOf = (
  claims: Types.JsonObject,
  exp: number,
): Option.Option<CloudflareAccessIdentity> => {
  const email = optionalString(claims, "email");
  const commonName = optionalString(claims, "common_name");
  const sub = optionalString(claims, "sub");
  const common = definedKeys({
    country: Option.getOrUndefined(optionalString(claims, "country")),
    identityNonce: Option.getOrUndefined(optionalString(claims, "identity_nonce")),
    issuedAt: Option.getOrUndefined(
      Option.map(Option.filter(Record.get(claims, "iat"), Predicate.isNumber), dateOf),
    ),
    expiresAt: dateOf(exp),
    claims,
  });
  if (Option.isSome(email)) {
    return Option.map(sub, (subject) => ({
      kind: "user" as const,
      subject,
      email: email.value,
      ...common,
    }));
  }
  return Option.map(commonName, (name) => ({
    kind: "service-token" as const,
    subject: name,
    commonName: name,
    ...common,
  }));
};

/** The first claim check (`iss`, `aud`, `exp`, `nbf`) the payload fails, if any. */
const claimFailure = (
  payload: Types.JsonObject,
  issuer: string,
  audiences: ReadonlyArray<string>,
  now: number,
  toleranceMs: number,
): Option.Option<CloudflareAccessError> => {
  if (payload["iss"] !== issuer) return Option.some(fail("issuer", "Access token issuer mismatch"));
  const aud = payload["aud"];
  const tokenAudiences = Predicate.isString(aud) ? [aud] : globalThis.Array.isArray(aud) ? aud : [];
  if (
    !tokenAudiences.some(
      (tokenAudience) => Predicate.isString(tokenAudience) && audiences.includes(tokenAudience),
    )
  ) {
    return Option.some(fail("audience", "Access token audience mismatch"));
  }
  const exp = payload["exp"];
  if (!Predicate.isNumber(exp)) return Option.some(fail("claims", "Access token has no exp"));
  if (now - toleranceMs >= exp * 1000) return Option.some(fail("expired", "Access token expired"));
  const nbf = payload["nbf"];
  if (nbf !== undefined && (!Predicate.isNumber(nbf) || now + toleranceMs < nbf * 1000)) {
    return Option.some(fail("not-yet-valid", "Access token is not valid yet"));
  }
  return Option.none();
};

/**
 * Build a {@link CloudflareAccessVerifier}. The key set is fetched lazily, on
 * the first token.
 *
 * @since 0.6.0
 * @category constructors
 */
export const make = (
  config: CloudflareAccessConfig,
): Effect.Effect<
  typeof CloudflareAccessVerifier.Service,
  CloudflareAccessError,
  HttpClient.HttpClient
> =>
  Effect.gen(function* () {
    const issuerOption = issuerOf(config.teamDomain);
    if (Option.isNone(issuerOption)) {
      return yield* fail(
        "config",
        `Invalid Cloudflare Access team domain: ${Formatter.format(config.teamDomain)}`,
      );
    }
    const issuer = issuerOption.value;
    const audiences: ReadonlyArray<string> = Predicate.isString(config.audience)
      ? [config.audience]
      : config.audience;
    if (
      !Array.isReadonlyArrayNonEmpty(audiences) ||
      audiences.some((audience) => audience.trim() === "")
    ) {
      return yield* fail("config", "Cloudflare Access audience must be one or more AUD tags");
    }
    const sources = config.sources ?? ["header"];
    if (!Array.isReadonlyArrayNonEmpty(sources)) {
      return yield* fail("config", "Cloudflare Access sources must name at least one source");
    }
    const certsUrl = config.certsUrl ?? `${issuer}/cdn-cgi/access/certs`;
    const toleranceMs = yield* lifetime(
      "CloudflareAccessConfig.clockTolerance",
      "1 minute",
      config.clockTolerance,
      { allowZero: true },
    );
    const keysTtlMs = yield* lifetime("CloudflareAccessConfig.keysTtl", "1 hour", config.keysTtl);
    const minRefreshIntervalMs = yield* lifetime(
      "CloudflareAccessConfig.minRefreshInterval",
      "30 seconds",
      config.minRefreshInterval,
      { allowZero: true },
    );
    const fetchTimeoutMs = yield* lifetime(
      "CloudflareAccessConfig.fetchTimeout",
      "5 seconds",
      config.fetchTimeout,
    );

    const outbound = yield* OutboundHttp.resolve();
    const fetchKeys = OutboundHttp.send(outbound.client, OutboundHttp.getJson(certsUrl), {
      ...outbound.limits,
      timeout: fetchTimeoutMs,
    }).pipe(
      Effect.mapError((cause) =>
        fail(
          "jwks",
          cause.reason === "timeout"
            ? "Timed out fetching the Cloudflare Access keys"
            : "Failed to fetch the Cloudflare Access keys",
          cause,
        ),
      ),
      Effect.flatMap((response) =>
        OutboundHttp.isOk(response)
          ? OutboundHttp.parseJson(response.body).pipe(
              Effect.flatMap((body) => decodeJwks(body)),
              Effect.mapError((cause) => fail("jwks", "Invalid Cloudflare Access key set", cause)),
            )
          : OutboundHttp.logUpstreamFailure(
              "Cloudflare Access key set request failed",
              response,
            ).pipe(
              Effect.andThen(
                Effect.fail(
                  fail(
                    "jwks",
                    `Cloudflare Access key set request failed with status ${response.status}`,
                  ),
                ),
              ),
            ),
      ),
      Effect.map((jwks) => jwks.keys),
    );

    const keySet = yield* RemoteJwks.make(fetchKeys, {
      ttlMs: keysTtlMs,
      minRefreshIntervalMs,
    });
    const keyFor = (kid: string): Effect.Effect<Types.JsonObject, CloudflareAccessError> =>
      keySet
        .key((keys) => findKey(keys, kid))
        .pipe(Effect.flatMap((found) => Effect.mapError(Effect.fromOption(found), missingKey)));

    const verify = Effect.fn("CloudflareAccessVerifier.verify")(function* (token: string) {
      const [headerSeg, payloadSeg, signatureSeg, ...rest] = token.split(".");
      if (
        headerSeg === undefined ||
        payloadSeg === undefined ||
        signatureSeg === undefined ||
        Array.isReadonlyArrayNonEmpty(rest)
      ) {
        return yield* fail("malformed", "Malformed Access token");
      }
      const { header, payload } = yield* Effect.try({
        try: () => {
          // A signature segment that is not base64url is malformed, not a bad signature.
          decodeBase64UrlBytes(signatureSeg);
          return { header: decodeSegment(headerSeg), payload: decodeSegment(payloadSeg) };
        },
        catch: (cause) => fail("malformed", "Malformed Access token", cause),
      });
      if (header["alg"] !== "RS256") {
        return yield* fail(
          "algorithm",
          `Unsupported Access token algorithm: ${Formatter.format(header["alg"])}`,
        );
      }
      const kid = header["kid"];
      if (!Predicate.isString(kid) || kid === "") {
        return yield* fail("key", "Access token has no kid");
      }
      const jwk = yield* keyFor(kid);
      const verified = yield* verifiesWithJwk(token, jwk, "RS256").pipe(
        Effect.mapError((cause) =>
          fail("signature", "Access token signature verification failed", cause),
        ),
      );
      if (!verified) return yield* fail("signature", "Invalid Access token signature");

      const failure = claimFailure(
        payload,
        issuer,
        audiences,
        yield* Clock.currentTimeMillis,
        toleranceMs,
      );
      if (Option.isSome(failure)) return yield* failure.value;

      // `claimFailure` has checked that `exp` is a number.
      const exp = payload["exp"];
      const identity = Predicate.isNumber(exp) ? identityOf(payload, exp) : Option.none();
      if (Option.isNone(identity)) {
        return yield* fail("claims", "Access token names neither a user nor a service token");
      }

      return identity.value;
    });

    const tokenIn = (source: CredentialSource): Option.Option<string> =>
      Option.map(
        Array.findFirst(sources, (from) => Option.filter(readSource(source)(from), nonBlank)),
        (token) => token.trim(),
      );

    return {
      verify,
      verifyRequest: (source) => {
        const token = tokenIn(source);
        return Option.isNone(token) ? Effect.succeedNone : Effect.asSome(verify(token.value));
      },
    };
  });

// ---------------------------------------------------------------------------
// Mapping to effect-auth users
// ---------------------------------------------------------------------------

/**
 * The effect-auth user an Access identity belongs to: the owner of a
 * **verified** email identifier equal to the identity's email (normalised with `normalizeEmail`).
 *
 * `Option.none()` for a service token, for an email no user holds, for an
 * address held only unverified (Access proves the address, but this function
 * never promotes or clears an account; a first-proof flow does that), and for
 * a user who is banned or SCIM-deactivated. Users are never created here.
 *
 * @since 0.6.0
 * @category users
 */
export const findUser = (
  identity: CloudflareAccessIdentity,
): Effect.Effect<Option.Option<Types.User>, AuthError, IdentifierStore | UserStore> =>
  Effect.gen(function* () {
    if (identity.kind !== "user" || identity.email === undefined) return Option.none();
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const identifier = yield* lookupIdentifier(
      identifiers,
      "email",
      normalizeEmail(identity.email),
    );
    if (Option.isNone(identifier) || !identifier.value.verified) return Option.none();
    const user = yield* users.get(identifier.value.userId);
    if (Option.isNone(user) || !(yield* isInGoodStanding(user.value))) return Option.none();

    return user;
  });

/**
 * The credential class an Access identity authenticates as: a service token
 * is `"machine"`, a person `"interactive"`.
 *
 * @since 0.6.0
 * @category users
 */
export const credentialClassOf = (identity: CloudflareAccessIdentity): CredentialClass =>
  identity.kind === "service-token" ? "machine" : "interactive";

/**
 * Provide `CurrentUser`, `CurrentPrincipal` and `CurrentCredential` for a user
 * {@link findUser} resolved from an Access identity, through
 * `SessionContext.userLayer`. Access issued no effect-auth session, so
 * `CurrentSession` and `MaybeCurrentSession` are not provided.
 *
 * @since 0.6.0
 * @category users
 */
export const userContextLayer = (
  identity: CloudflareAccessIdentity,
  user: Types.User,
): Layer.Layer<CurrentUser | CurrentPrincipal | CurrentCredential> =>
  userLayer(user, { credentialClass: credentialClassOf(identity) });
