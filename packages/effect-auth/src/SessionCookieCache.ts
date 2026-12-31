/**
 * Signed session-data cookie cache: an optionally encrypted snapshot of the
 * session and user, bound to the session cookie. A hit skips the store for up
 * to `maxAge`, so a revoked session works until then. Users with server-only or
 * standing attributes are never cached. Change `version` to invalidate every
 * cookie.
 */
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as HashSet from "effect/HashSet";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import type { Aead, Mac, SecureRandom } from "effect/crypto";
import * as Cipher from "./Cipher.ts";
import { requireBoundCookie } from "./DeviceBoundSession.ts";
import { weakSecretProblem } from "./RootSecret.ts";
import type { AuthError } from "./Errors.ts";
import { DEFAULT_SERVER_ONLY_ATTRIBUTES, UserService } from "./User.ts";
import { timingSafeEqualBytes } from "./TokenHash.ts";
import { STANDING_ATTRIBUTES } from "./UserStanding.ts";
import * as Types from "./Types.ts";
import { lifetimeOrThrow } from "./Lifetime.ts";

/** Cookie-cache configuration (part of `CookieConfig`). */
export interface SessionCacheConfig {
  readonly enabled: boolean;
  /** Cache lifetime (a number is milliseconds). Default `"5 minutes"`. */
  readonly maxAge?: Duration.Input;
  /** HMAC secret. Use `Redacted.make(...)` / `Config.Redacted`. */
  readonly secret: Redacted.Redacted;
  /**
   * The cache epoch. Every cookie carries it, and one issued under another
   * epoch is rejected (the request falls through to the store), so changing it
   * invalidates every outstanding cache cookie at once. Default `""`.
   *
   * It must be a static value. A function of the cached payload cannot work:
   * on a cache hit the expected value would be computed from the cached
   * payload itself, so it always agrees with itself and invalidates nothing.
   */
  readonly version?: string;
  /**
   * Encrypt the payload (AES-256-GCM, under a key derived from `secret`
   * separately from the HMAC key), so the browser cannot read the session and
   * user data. Default `false`: signed only. Turning it on or off invalidates
   * every outstanding cache cookie.
   */
  readonly encrypt?: boolean;
  /**
   * The HMAC new cookies are signed with: `"sha256"` (the `v1` scheme, the
   * default) or `"sha384"` (`v2`, which a `cnsa2` deployment sets, since the
   * HTTP tier does not read the crypto profile). Cookies of either scheme are
   * read, so changing it invalidates nothing.
   *
   * @since 0.13.0
   */
  readonly hmac?: "sha256" | "sha384";
}

/** Resolved cache config used internally by the HTTP layer. */
export interface ResolvedSessionCache {
  readonly maxAge: number;
  /** Kept redacted; unwrapped only inside `sign`. */
  readonly secret: Redacted.Redacted;
  /** {@link SessionCacheConfig.version}, `""` when unset. */
  readonly version: string;
  /** {@link SessionCacheConfig.encrypt}: the payload is sealed under a key derived from `secret`. */
  readonly encrypt: boolean;
  /** {@link SessionCacheConfig.hmac}; omitted means `"sha256"`. */
  readonly hmac?: "sha256" | "sha384";
}

/** The session cache is enabled with an HMAC secret that is too weak. */
class SessionCacheConfigError extends Schema.TaggedError<
  SessionCacheConfigError,
  { readonly brand: unique symbol }
>()("SessionCacheConfigError", {
  message: Schema.String,
}) {}

/**
 * Validate a {@link SessionCacheConfig}: `None` when the cache is disabled, otherwise the
 * resolved settings. Throws when the secret is shorter than 32 bytes once trimmed, or has fewer
 * than eight distinct characters (the `AUTH_SECRET` rule).
 */
export const resolveSessionCache = (
  config?: SessionCacheConfig,
): Option.Option<ResolvedSessionCache> => {
  if (!config?.enabled) return Option.none();
  const weak = weakSecretProblem("SessionCacheConfig.secret", Redacted.value(config.secret));
  if (Option.isSome(weak)) throw new SessionCacheConfigError({ message: weak.value });
  return Option.some({
    maxAge: lifetimeOrThrow("SessionCacheConfig.maxAge", "5 minutes", config.maxAge, {
      allowZero: true,
    }),
    secret: config.secret,
    version: config.version ?? "",
    encrypt: config.encrypt === true,
    hmac: config.hmac ?? "sha256",
  });
};

const PAYLOAD_VERSION = 1;

const b64url = (data: Uint8Array): string => Base64Url.encode(data);

type CacheHmac = "sha256" | "sha384";

/**
 * The keys one secret signs and encrypts under, kept per secret object (the
 * same `Redacted` for the life of the resolved config) so a request on the
 * cache's hit path imports no key: the `Mac` and `Aead` services cache the
 * imported key per key object. A rotated secret is a new object, with keys
 * of its own.
 */
interface SecretKeys {
  readonly mac: MutableHashMap.MutableHashMap<CacheHmac, Mac.Key>;
  readonly aead: MutableHashMap.MutableHashMap<CacheHmac, Aead.Key>;
}

const keysBySecret = new WeakMap<Redacted.Redacted, SecretKeys>();

const keysOf = (secret: Redacted.Redacted): SecretKeys => {
  const found = keysBySecret.get(secret);
  if (found !== undefined) return found;
  const created: SecretKeys = {
    mac: MutableHashMap.empty(),
    aead: MutableHashMap.empty(),
  };
  keysBySecret.set(secret, created);
  return created;
};

/** Memoise `make` under `slot` of `map`; only a key that was built is kept. */
const memoised = <K, V, E, R>(
  map: MutableHashMap.MutableHashMap<K, V>,
  slot: K,
  make: Effect.Effect<V, E, R>,
): Effect.Effect<V, E, R> =>
  Effect.suspend(() =>
    Option.match(MutableHashMap.get(map, slot), {
      onSome: Effect.succeed,
      onNone: () =>
        Effect.tap(make, (built) => Effect.sync(() => MutableHashMap.set(map, slot, built))),
    }),
  );

const macKey = (algorithm: CacheHmac, secret: Redacted.Redacted) =>
  memoised(keysOf(secret).mac, algorithm, Cipher.hmacKey(algorithm, Redacted.value(secret)));

const sign = (
  algorithm: CacheHmac,
  data: string,
  secret: Redacted.Redacted,
): Effect.Effect<string, AuthError, Mac.Mac> =>
  Effect.flatMap(macKey(algorithm, secret), (key) =>
    Effect.map(Cipher.hmacWith(key, data), b64url),
  );

// A key of its own, derived from the secret, so the HMAC key is never also the
// encryption key; under HMAC-SHA384, its first 32 bytes.
const encryptionKey = (
  algorithm: CacheHmac,
  secret: Redacted.Redacted,
): Effect.Effect<Aead.Key, AuthError, Mac.Mac> =>
  memoised(
    keysOf(secret).aead,
    algorithm,
    Effect.flatMap(macKey(algorithm, secret), (key) =>
      Effect.flatMap(Cipher.hmacWith(key, "effect-auth/session-cache/encrypt"), (derived) =>
        Cipher.aes256GcmKey(derived.subarray(0, 32)),
      ),
    ),
  );

const timingSafeEqualStr = (left: string, right: string): boolean =>
  timingSafeEqualBytes(new TextEncoder().encode(left), new TextEncoder().encode(right));

// Schemas for the JSON-serialized payload form (dates stored as ms timestamps).
const SerializedSession = Schema.Struct({
  id: Schema.String,
  userId: Schema.String,
  expiresAt: Schema.Finite,
  createdAt: Schema.Finite,
  lastActivityAt: Schema.Finite,
  attributes: Types.Attributes,
});

const SerializedUser = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.String),
  image: Schema.optional(Schema.String),
  createdAt: Schema.Finite,
  updatedAt: Schema.Finite,
  attributes: Types.Attributes,
});

const SerializedPayload = Schema.Struct({
  v: Schema.Literal(PAYLOAD_VERSION),
  /** The cache epoch; absent on cookies issued before it existed. */
  e: Schema.optional(Schema.String),
  exp: Schema.Finite,
  sid: Schema.String,
  session: SerializedSession,
  user: SerializedUser,
});

/** Marks an encrypted payload; base64url never contains it. */
const ENCRYPTED_PREFIX = "~";

/**
 * The signature scheme a cookie names before its body, and its HMAC: `v1` is
 * HMAC-SHA256 over `v1.` and the body, so the scheme is signed too, and `v2`
 * HMAC-SHA384 over `v2.` and the body. A cookie without one predates them and
 * is HMAC-SHA256 over the body alone; it is accepted until it expires. A
 * future MAC gets a new scheme beside these.
 */
const SIGNATURE_SCHEMES = { v1: "sha256", v2: "sha384" } as const;

const schemeFor = (algorithm: CacheHmac): keyof typeof SIGNATURE_SCHEMES =>
  algorithm === "sha384" ? "v2" : "v1";

const isSignatureScheme = (scheme: string): scheme is keyof typeof SIGNATURE_SCHEMES =>
  scheme === "v1" || scheme === "v2";

/** A cookie split into its HMAC, what was signed, the body and the signature. */
interface SignedCookie {
  readonly algorithm: CacheHmac;
  readonly signed: string;
  readonly encoded: string;
  readonly signature: string;
}

/** Neither the body (base64url, or `~` and base64url) nor a signature contains a `.`. */
const splitCookie = (cookie: string): Option.Option<SignedCookie> => {
  const parts = cookie.split(".");
  const [scheme = ""] = parts;
  if (parts.length === 3 && isSignatureScheme(scheme)) {
    const [, encoded = "", signature = ""] = parts;
    return encoded && signature
      ? Option.some({
          algorithm: SIGNATURE_SCHEMES[scheme],
          signed: `${scheme}.${encoded}`,
          encoded,
          signature,
        })
      : Option.none();
  }
  if (parts.length === 2) {
    const [encoded = "", signature = ""] = parts;
    return encoded && signature
      ? Option.some({ algorithm: "sha256", signed: encoded, encoded, signature })
      : Option.none();
  }
  return Option.none();
};

const gateOf = (serverOnly: ReadonlyArray<string>): HashSet.HashSet<string> =>
  HashSet.fromIterable([...serverOnly, ...STANDING_ATTRIBUTES]);

const defaultGate = gateOf(DEFAULT_SERVER_ONLY_ATTRIBUTES);

/**
 * The attributes the cache keeps out of its snapshots: the server-only
 * attributes of the `UserService` in context (or
 * {@link DEFAULT_SERVER_ONLY_ATTRIBUTES} without one), plus the ban and SCIM
 * standing keys, whatever the config.
 */
export const sessionCacheGateAttributes: Effect.Effect<HashSet.HashSet<string>> = Effect.map(
  Effect.serviceOption(UserService),
  (service) =>
    Option.isSome(service) && service.value.serverOnlyAttributes !== undefined
      ? gateOf(service.value.serverOnlyAttributes)
      : defaultGate,
);

const holdsGateAttribute = (user: Types.User, gate: HashSet.HashSet<string>): boolean =>
  Array.some(Record.keys<string, Types.Json>(user.attributes), (key) => HashSet.has(gate, key));

// `Schema.Unknown` passes the payload through untouched, so encoding is exactly
// `JSON.stringify`; decoding parses and validates in one step.
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));
const decodePayloadJson = Schema.decodeUnknownOption(Schema.fromJsonString(SerializedPayload));

/** A session bound to a client key (DPoP or a device-bound session), which every request must prove. */
const isKeyBound = (session: Types.Session): boolean =>
  session.attributes[Types.DPOP_JKT_ATTRIBUTE] !== undefined ||
  session.attributes[Types.DEVICE_BOUND_KEY_ATTRIBUTE] !== undefined;

/**
 * Serialize + sign a `SessionWithUser` into the cache cookie value. Returns
 * `undefined`, and nothing should be cached, when the user holds one of the
 * `gateAttributes` (default {@link DEFAULT_SERVER_ONLY_ATTRIBUTES} and the
 * standing keys), or the session is bound to a client key
 * (`Types.DPOP_JKT_ATTRIBUTE`, `Types.DEVICE_BOUND_KEY_ATTRIBUTE`), which
 * every request must prove.
 * `primarySessionId` is the primary session's stored id (the digest of its
 * token), as {@link decodeSessionCacheCookie} is given it.
 */
export const encodeSessionCacheCookie = (
  value: Types.SessionWithUser,
  cache: ResolvedSessionCache,
  now: number,
  primarySessionId: string,
  gateAttributes: HashSet.HashSet<string> = defaultGate,
): Effect.Effect<
  Option.Option<string>,
  AuthError,
  Mac.Mac | Aead.Aead | SecureRandom.SecureRandom
> =>
  Effect.gen(function* () {
    const session = value.session;
    const user = value.user;
    if (holdsGateAttribute(user, gateAttributes) || isKeyBound(session)) return Option.none();
    const payload = {
      v: PAYLOAD_VERSION,
      e: cache.version,
      exp: now + cache.maxAge,
      sid: primarySessionId,
      session: {
        ...session,
        expiresAt: DateTime.toEpochMillis(session.expiresAt),
        createdAt: DateTime.toEpochMillis(session.createdAt),
        lastActivityAt: DateTime.toEpochMillis(session.lastActivityAt),
      },
      user: {
        ...user,
        createdAt: DateTime.toEpochMillis(user.createdAt),
        updatedAt: DateTime.toEpochMillis(user.updatedAt),
      },
    };
    const json = encodeJson(payload);
    const encoded = cache.encrypt
      ? `${ENCRYPTED_PREFIX}${yield* Cipher.aes256GcmSealWith(yield* encryptionKey(cache.hmac ?? "sha256", cache.secret), json)}`
      : b64url(new TextEncoder().encode(json));

    const hmac = cache.hmac ?? "sha256";
    const signed = `${schemeFor(hmac)}.${encoded}`;
    return Option.some(`${signed}.${yield* sign(hmac, signed, cache.secret)}`);
  });

/**
 * Verify + parse a cache cookie. Answers `None` (falling back to store
 * validation) on a bad signature, a version, epoch or expiry mismatch, an
 * encryption setting the cookie was not issued under, an expired underlying
 * session, a key-bound session, an unbound one that
 * `DeviceBoundSession.RequiredBinding` no longer accepts, a `sid` that doesn't match `primarySessionId` (or none of them,
 * for every id the session token may be stored under), or a user holding
 * one of the `gateAttributes` (default {@link DEFAULT_SERVER_ONLY_ATTRIBUTES} and the
 * standing keys).
 */
export const decodeSessionCacheCookie = (
  cookie: string,
  cache: ResolvedSessionCache,
  now: number,
  primarySessionId: string | ReadonlyArray<string>,
  gateAttributes: HashSet.HashSet<string> = defaultGate,
): Effect.Effect<Option.Option<Types.SessionWithUser>, never, Mac.Mac | Aead.Aead> =>
  Effect.gen(function* () {
    const split = splitCookie(cookie);
    if (Option.isNone(split)) return Option.none();
    const { algorithm, signed, encoded, signature } = split.value;
    const expected = yield* Effect.option(sign(algorithm, signed, cache.secret));
    if (Option.isNone(expected) || !timingSafeEqualStr(signature, expected.value))
      return Option.none();

    const json = yield* payloadJson(encoded, cache, algorithm);
    const restored = Option.flatMap(Option.flatMap(json, decodePayloadJson), (payload) =>
      restoreSnapshot(payload, cache, now, primarySessionId, gateAttributes),
    );
    if (Option.isNone(restored)) return Option.none();
    // Required binding ends an unbound session's time here as in the store.
    return yield* Effect.option(
      Effect.as(requireBoundCookie(restored.value.session), restored.value),
    );
  });

/** The signed body's JSON: decrypted under `cache.encrypt` (the key of the cookie's HMAC), else base64url-decoded. */
const payloadJson = (
  encoded: string,
  cache: ResolvedSessionCache,
  algorithm: CacheHmac,
): Effect.Effect<Option.Option<string>, never, Aead.Aead | Mac.Mac> =>
  Effect.gen(function* () {
    if (encoded.startsWith(ENCRYPTED_PREFIX) !== cache.encrypt) return Option.none();
    if (!cache.encrypt) return Result.getSuccess(Base64Url.decodeString(encoded));
    const key = yield* Effect.option(encryptionKey(algorithm, cache.secret));
    if (Option.isNone(key)) return Option.none();
    return yield* Cipher.aes256GcmOpenWith(key.value, encoded.slice(ENCRYPTED_PREFIX.length));
  });

/** The snapshot a verified payload carries, or `None` when it may not be served. */
const restoreSnapshot = (
  payload: typeof SerializedPayload.Type,
  cache: ResolvedSessionCache,
  now: number,
  primarySessionId: string | ReadonlyArray<string>,
  gateAttributes: HashSet.HashSet<string>,
): Option.Option<Types.SessionWithUser> => {
  if (now >= payload.exp) return Option.none();
  if ((payload.e ?? "") !== cache.version) return Option.none();

  // Reject if the cache was issued for a different primary session.
  const primary = Predicate.isString(primarySessionId) ? [primarySessionId] : primarySessionId;
  if (!Array.contains(primary, payload.sid)) return Option.none();

  const ss = payload.session;
  const session: Types.Session = {
    id: ss.id,
    userId: ss.userId,
    expiresAt: DateTime.makeUnsafe(ss.expiresAt),
    createdAt: DateTime.makeUnsafe(ss.createdAt),
    lastActivityAt: DateTime.makeUnsafe(ss.lastActivityAt),
    attributes: ss.attributes,
  };
  // Honour the session's own expiry even within the cache window.
  if (now > DateTime.toEpochMillis(session.expiresAt)) return Option.none();
  // A key-bound session is validated against its key's proof every time.
  if (isKeyBound(session)) return Option.none();

  const su = payload.user;
  const user: Types.User = {
    id: su.id,
    name: su.name,
    image: su.image,
    createdAt: DateTime.makeUnsafe(su.createdAt),
    updatedAt: DateTime.makeUnsafe(su.updatedAt),
    attributes: su.attributes,
  };
  // An authorization-bearing attribute is never served from a snapshot.
  if (holdsGateAttribute(user, gateAttributes)) return Option.none();

  return Option.some({ session, user });
};
