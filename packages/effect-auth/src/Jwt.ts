/**
 * JSON Web Tokens on `effect/jose`: short-lived, asymmetrically signed JWTs
 * (`ES256` by default, or `ES384`, `PS256`, `RS256` or `EdDSA`) that services verify against the published
 * JWKS. Private keys are stored as JWE under a root-secret key. Serve
 * `getJwks` at your issuer's `/.well-known/jwks.json`.
 *
 * @module jwt
 */

import * as DateTime from "effect/DateTime";
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Redacted from "effect/Redacted";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableRef from "effect/MutableRef";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import type * as Scope from "effect/Scope";
import { Aead, Digest, Kdf, SecureRandom, Signature } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { FetchHttpClient, HttpClient } from "effect/http";
import { JoseError, Jwe, Jwk, Jwks as JoseJwks, Jwt as JoseJwt } from "effect/jose";
import { optionalSecret } from "./OptionalSecretConfig.ts";
import type { TokenCipher } from "./Cipher.ts";
import * as Errors from "./Errors.ts";
import { guardCurrentSession } from "./Impersonation.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as RootSecret from "./RootSecret.ts";
import * as Signer from "./Signer.ts";
import * as Types from "./Types.ts";
import * as Obs from "./Observability.ts";
import * as Lifetime from "./Lifetime.ts";

/**
 * JWT error
 */
export class JwtError extends Schema.TaggedError<JwtError, { readonly brand: unique symbol }>()(
  "JwtError",
  {
    code: Schema.Literals([
      Errors.ErrorCode.JWT_INVALID,
      Errors.ErrorCode.JWT_EXPIRED,
      Errors.ErrorCode.JWT_ALGORITHM_NOT_ALLOWED,
      Errors.ErrorCode.JWT_KEY_UNAVAILABLE,
      Errors.ErrorCode.JWT_SIGNER_FAILED,
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

/**
 * The algorithms {@link JwtService} signs and verifies with. Each stored key
 * names its own, so a deployment can change `JwtConfig.algorithm` and rotate
 * without invalidating tokens the earlier keys signed.
 *
 * @since 0.13.0
 */
export const JWT_ALGORITHMS = ["ES256", "ES384", "PS256", "RS256", "EdDSA"] as const;

/**
 * Supported signing algorithms: ECDSA over P-256 or P-384, RSASSA-PSS or
 * RSASSA-PKCS1-v1_5 with SHA-256 (a 2048-bit key), or Ed25519. `RS256` is for
 * relying parties that verify nothing else, which OIDC Core allows, and for
 * OpenID certification, which requires it.
 */
export type JwtAlgorithm = (typeof JWT_ALGORITHMS)[number];

const DEFAULT_ALGORITHM: JwtAlgorithm = "ES256";

/** The supported signing algorithms, as read from `JWT_ALGORITHM`. */
const JwtAlgorithm = Schema.Literals(JWT_ALGORITHMS);

/**
 * A stored signing key pair.
 *
 * `publicKey` is the public JWK, safe to publish in the JWKS document.
 * `privateKey` is the private JWK as the service stores it: a compact JWE
 * (`dir` + `A256GCM`) whose protected header names the key id, or the
 * output of a custom {@link TokenCipher}. Records written before the JWE
 * format hold a PKCS#8 PEM (plain, or sealed by the earlier ciphers) here and
 * still load.
 */
export interface JwtKeyPair {
  /** Key id (`kid`), embedded in token headers and the JWKS */
  readonly id: string;
  readonly algorithm: JwtAlgorithm;
  /** Public key as a JWK (no private material) */
  readonly publicKey: Jwk.PublicJwk;
  /** The private key, encrypted at rest; never plaintext for keys this library writes */
  readonly privateKey: string;
  readonly createdAt: DateTime.Utc;
  /**
   * When the key stopped signing ({@link JwtService.rotateKey}). It
   * still verifies, and stays in the JWKS, until a token it signed last has
   * expired: `retiredAt` plus the service's `expiresIn` and clock-skew leeway.
   */
  readonly retiredAt?: DateTime.Utc;
}

/**
 * A freshly generated key pair, its private JWK not yet encrypted.
 */
export interface GeneratedJwtKeyPair {
  readonly id: string;
  readonly algorithm: JwtAlgorithm;
  readonly publicKey: Jwk.PublicJwk;
  readonly privateKey: Redacted.Redacted<Jwk.PrivateJwk>;
  readonly createdAt: DateTime.Utc;
}

/**
 * Storage interface for JWT signing keys
 */
export class JwtKeyStore extends Context.Service<
  JwtKeyStore,
  {
    /**
     * The key pair new tokens should be signed with: the most recently
     * created one that is not retired, or `None` when there is none.
     */
    readonly getActive: Effect.Effect<Option.Option<JwtKeyPair>, Errors.AuthError>;
    readonly create: (pair: JwtKeyPair) => Effect.Effect<JwtKeyPair, Errors.AuthError>;
    /** Every known key pair, retired ones included (verification matches tokens by `kid`) */
    readonly list: Effect.Effect<readonly JwtKeyPair[], Errors.AuthError>;
    /**
     * Record that the key `id` stopped signing at `retiredAt`. A key already
     * retired keeps its earlier time; an unknown id changes nothing.
     */
    readonly retire: (id: string, retiredAt: DateTime.Utc) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/JwtKeyStore") {}

/**
 * JWT service configuration
 */
export interface JwtConfig {
  /** Value of the `iss` claim; verification requires an exact match */
  readonly issuer: string;
  /** Value of the `aud` claim; when set, verification requires it */
  readonly audience?: string;
  /** Token lifetime (default `"15 minutes"`; a number is milliseconds) */
  readonly expiresIn?: Duration.Input;
  /**
   * Signing algorithm for newly generated keys (default: "ES256"). Ignored
   * with {@link JwtService.layerWithSigner}, whose signer owns its keys.
   */
  readonly algorithm?: JwtAlgorithm;
  /** Derive the `sub` claim from the user (default: `user.id`) */
  readonly getSubject?: (user: Types.User) => string;
  /** Extra claims merged into every token's payload */
  readonly definePayload?: (user: Types.User) => Types.JsonObject;
  /**
   * Clock-skew tolerance applied to `exp` and `nbf` checks (a number is
   * milliseconds). A token expired by less than `clockSkewLeeway` is still
   * accepted; a not-yet-valid token whose `nbf` is within `clockSkewLeeway`
   * in the future is also accepted. Default: 0 (zero tolerance).
   */
  readonly clockSkewLeeway?: Duration.Input;
  /**
   * How the private key in {@link JwtKeyStore} is encrypted at rest; it
   * always is. By default it is a JWE under a key derived from the
   * {@link RootSecret.RootSecret}. Pass `{ secret }` to derive that key from
   * an override secret instead (keys stored under it before still open), or
   * `{ cipher }` for a custom {@link TokenCipher} (envelope encryption,
   * HSM-backed keys, etc.). A key stored as plaintext PEM before still reads.
   */
  readonly encryptPrivateKey?:
    | { readonly secret: Redacted.Redacted }
    | { readonly cipher: TokenCipher };
}

/**
 * A signed token plus its expiry.
 */
export interface JwtSignResult {
  readonly token: string;
  readonly expiresAt: DateTime.Utc;
}

/**
 * The JWKS document (RFC 7517) to serve at `/.well-known/jwks.json`: an
 * `effect/jose` key set of public JWKs.
 */
export interface Jwks {
  readonly keys: ReadonlyArray<Jwk.PublicJwk>;
}

/**
 * The `typ` header of every JWT {@link JwtService.sign} issues: the RFC 9068
 * access-token type. {@link JwtService.verify} and {@link RemoteJwksVerifier}
 * accept only this type (or its `application/at+jwt` spelling), so a token the
 * same keys sign for another purpose, such as an OIDC `id_token`, is refused.
 *
 * @since 0.1.0
 */
export const ACCESS_TOKEN_TYPE = "at+jwt";

/** A clock tolerance no `exp` falls outside: an ID token hint's expiry is not checked. */
const ANY_AGE = Duration.days(36_500);

/**
 * The claims of an OIDC `id_token` handed to {@link JwtService.signIdToken}.
 * `iat` and `exp` are added by the service.
 */
export interface IdTokenClaims {
  readonly iss: string;
  readonly sub: string;
  readonly aud: string;
  readonly [claim: string]: Types.Json;
}

/**
 * Claims that depend on the algorithm an `id_token` is signed with, such as
 * `at_hash` and `c_hash` (OIDC Core §3.3.2.11): answered once the key is known.
 *
 * @since 0.20.0
 */
export type AlgorithmClaims = (
  algorithm: Jwk.AsymmetricAlgorithm,
) => Effect.Effect<Types.JsonObject>;

const noAlgorithmClaims: AlgorithmClaims = () => Effect.succeed({});

/**
 * What an OIDC Logout Token names (OIDC Back-Channel Logout §2.4), handed to
 * {@link JwtService.signLogoutToken}, which adds the rest.
 *
 * @since 0.20.0
 */
export interface LogoutTokenClaims {
  readonly iss: string;
  readonly sub: string;
  readonly aud: string;
  readonly sid: string;
  /** Unique to the token, so the client can refuse a replay. */
  readonly jti: string;
}

/** The `events` member that makes a JWT a Logout Token. */
export const BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

/** How long a Logout Token is valid, in seconds: §2.4 recommends at most two minutes. */
const LOGOUT_TOKEN_SECONDS = 120;

/**
 * JWT service
 */
export class JwtService extends Context.Service<
  JwtService,
  {
    /**
     * What new tokens may be signed with, for a discovery document: the
     * configured algorithm (call {@link rotateKey} after changing it, since
     * the active key signs until then), or, over a {@link Signer.Signer}, whose
     * keys are known only when asked for, every {@link JWT_ALGORITHMS} entry
     * the crypto profile allows.
     */
    readonly signingAlgorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm>;

    /**
     * Sign an access JWT for a user. The header is
     * `{ alg, kid, typ: "at+jwt" }` ({@link ACCESS_TOKEN_TYPE}); the
     * payload carries `iss`/`aud?`/`sub`/`iat`/`exp` plus `definePayload(user)`
     * and any `extraClaims`. Lazily generates and persists a key pair on first
     * use when the store is empty.
     *
     * A token cannot be revoked before it expires, so an impersonation
     * session in context (`Impersonation.guardCurrentSession`) is refused with
     * `ImpersonationForbiddenError`.
     */
    readonly sign: (
      user: Types.User,
      extraClaims?: Types.JsonObject,
    ) => Effect.Effect<
      JwtSignResult,
      JwtError | Errors.AuthError | Errors.ImpersonationForbiddenError
    >;

    /**
     * Sign an OIDC `id_token` with the same keys. The header is
     * `{ alg, kid, typ: "JWT" }`, so {@link verify} refuses the result; the
     * payload is exactly `claims` plus `iat` and `exp`, never
     * `definePayload` or the configured `audience`, and what
     * `algorithmClaims` answers for the signing key's algorithm.
     */
    readonly signIdToken: (
      claims: IdTokenClaims,
      algorithmClaims?: AlgorithmClaims,
    ) => Effect.Effect<JwtSignResult, JwtError | Errors.AuthError>;

    /**
     * Sign an OIDC Logout Token (Back-Channel Logout §2.4) with the same
     * keys. The header is `{ alg, kid, typ: "logout+jwt" }`, so neither
     * {@link verify} nor an ID token check accepts it, and it expires after two
     * minutes.
     *
     * @since 0.20.0
     */
    readonly signLogoutToken: (
      claims: LogoutTokenClaims,
    ) => Effect.Effect<JwtSignResult, JwtError | Errors.AuthError>;

    /**
     * Sign a Security Event Token (RFC 8417) with the same keys. The header
     * is `{ alg, kid, typ: "secevent+jwt" }`, so {@link verify} refuses the
     * result; the payload is exactly `claims`, with no `exp`, which the Shared
     * Signals Framework forbids.
     *
     * @since 0.20.0
     */
    readonly signSecurityEvent: (
      claims: Types.JsonObject,
    ) => Effect.Effect<string, JwtError | Errors.AuthError>;

    /**
     * Verify a compact access JWS and return its decoded payload. Requires
     * the `typ` header {@link ACCESS_TOKEN_TYPE}, validates the signature
     * against the stored key whose `kid` matches the header, then checks
     * `exp` (required), `nbf`, `iss`, and (when configured) `aud`. Fails with
     * {@link JwtError} on any mismatch.
     */
    readonly verify: (
      token: string,
    ) => Effect.Effect<Types.JsonObject, JwtError | Errors.AuthError>;

    /**
     * Verify an `id_token` this service signed, handed back as an OIDC
     * `id_token_hint`, and return its claims: the signature, `typ` and `iss`,
     * but not `exp`, since a hint is usually an expired token (OIDC Core
     * §3.1.2.1). Never a credential. A token signed by a key that has left the
     * JWKS fails with {@link JwtError}.
     */
    readonly verifyIdTokenHint: (
      token: string,
    ) => Effect.Effect<Types.JsonObject, JwtError | Errors.AuthError>;

    /**
     * The JWKS document containing every public key that still verifies
     * (with `kid`, `alg`, and `use: "sig"`) and no private material: the
     * active key and each retired key until the tokens it signed have
     * expired. With no active key yet, one is made first, so a verifier that
     * caches the set knows the first token's key. Serve this at
     * `/.well-known/jwks.json`.
     */
    readonly getJwks: Effect.Effect<Jwks, Errors.AuthError>;

    /**
     * Start signing with a new key: the signer makes one (the default
     * generates and stores one with the configured algorithm), which becomes
     * the active key, and retires the key that was active. The retired key keeps verifying until the tokens
     * it signed have expired, then leaves the JWKS. A verifier that caches
     * the JWKS refetches it on a `kid` it does not know
     * ({@link RemoteJwksVerifier} does), so tokens from the new key verify at
     * once.
     */
    readonly rotateKey: Effect.Effect<Signer.SignerKey, JwtError | Errors.AuthError>;
  }
>()("@effect-auth/JwtService") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = (config: JwtConfig) =>
    Layer.effect(JwtService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));

  /**
   * A Layer signing through the {@link Signer.Signer} in context, such as one
   * over a KMS or HSM, instead of keys in a {@link JwtKeyStore}. The signer
   * owns the keys, so `algorithm` and `encryptPrivateKey` are ignored. The
   * OIDC provider's `id_token`s sign through it too.
   */
  static readonly layerWithSigner = (config: JwtConfig) =>
    Layer.effect(JwtService, makeWithSigner(config)).pipe(Layer.provide(PlatformCrypto.layer));

  /**
   * Construct a Layer from environment variables via {@link jwtServiceConfig}.
   *
   * Required env vars: `JWT_ISSUER`.
   * Optional: `JWT_AUDIENCE`, `JWT_EXPIRES_IN_MS`, `JWT_ALGORITHM`,
   * `JWT_CLOCK_SKEW_LEEWAY_MS`, `JWT_ENCRYPT_PRIVATE_KEY_SECRET`.
   */
  static readonly layerFromEnv = Layer.effect(
    JwtService,
    Effect.gen(function* () {
      const cfg = yield* jwtServiceConfig;
      return yield* make({
        issuer: cfg.issuer,
        ...(cfg.audience !== undefined && { audience: cfg.audience }),
        ...(cfg.expiresIn !== undefined && { expiresIn: cfg.expiresIn }),
        ...(cfg.algorithm !== undefined && { algorithm: cfg.algorithm }),
        ...(cfg.clockSkewLeeway !== undefined && { clockSkewLeeway: cfg.clockSkewLeeway }),
        ...(cfg.encryptPrivateKey !== undefined && { encryptPrivateKey: cfg.encryptPrivateKey }),
      });
    }),
  ).pipe(Layer.provide(PlatformCrypto.layer));
}

/**
 * Effect `Config` for {@link JwtConfig}.
 *
 * Required env vars: `JWT_ISSUER`.
 * Optional: `JWT_AUDIENCE`, `JWT_EXPIRES_IN_MS`, `JWT_ALGORITHM`,
 * `JWT_CLOCK_SKEW_LEEWAY_MS`, `JWT_ENCRYPT_PRIVATE_KEY_SECRET`.
 */
export const jwtServiceConfig = Config.all({
  issuer: Config.String("JWT_ISSUER"),
  audience: Config.String("JWT_AUDIENCE").pipe(Config.orElse(() => Config.succeed(undefined))),
  expiresIn: Config.Int("JWT_EXPIRES_IN_MS").pipe(Config.orElse(() => Config.succeed(undefined))),
  // Unset is the default algorithm; a value that names no supported algorithm
  // fails the config rather than reaching `make`.
  algorithm: Config.schema(JwtAlgorithm, "JWT_ALGORITHM").pipe(
    Config.option,
    Config.map(Option.getOrUndefined),
  ),
  clockSkewLeeway: Config.Int("JWT_CLOCK_SKEW_LEEWAY_MS").pipe(
    Config.orElse(() => Config.succeed(undefined)),
  ),
  encryptPrivateKey: optionalSecret("JWT_ENCRYPT_PRIVATE_KEY_SECRET").pipe(
    Config.map((secret) =>
      Option.getOrUndefined(Option.map(secret, (value) => ({ secret: value }) as const)),
    ),
  ),
});

/** The claims schema: any JSON object. */
const Claims = Types.JsonObject;

const PrivateJwkFromString = Schema.fromJsonString(Jwk.PrivateJwk);
const decodePrivateJwk = Schema.decodeUnknownEffect(PrivateJwkFromString);
const encodePrivateJwk = Schema.encodeEffect(PrivateJwkFromString);

/** The `cty` of a stored private key's JWE. */
const PRIVATE_KEY_CONTENT_TYPE = "jwk+json";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** What a JOSE failure means to a caller, in the messages this module has always used. */
const claimMessages: Record<JoseError.ClaimValidationFailed["claim"], string> = {
  exp: "Token has expired",
  nbf: "Token not yet valid",
  iss: "Token issuer mismatch",
  aud: "Token audience mismatch",
  sub: "Token subject mismatch",
  iat: "Token issued-at is invalid",
  jti: "Token id is invalid",
  typ: "Token type mismatch",
};

const reasonMessage = (reason: JoseError.JoseErrorReason): string =>
  Match.value(reason).pipe(
    Match.tags({
      ClaimValidationFailed: (failed) => claimMessages[failed.claim],
      SignatureVerificationFailed: () => "Invalid token signature",
      KeyNotFound: () => "Unknown signing key (kid not found)",
      AlgorithmNotAllowed: () => "Token algorithm does not match the signing key",
      InvalidToken: (invalid) => `Malformed JWT: ${invalid.message}`,
    }),
    Match.orElse((other) => other.message),
  );

/** Whether verification failed only because the token's `exp` has passed. */
const isExpiry = (error: JoseJwt.JwtError): boolean =>
  JoseError.isJoseError(error) &&
  Predicate.isTagged(error.reason, "ClaimValidationFailed") &&
  error.reason.claim === "exp";

/** A JOSE or claims-schema failure as a {@link JwtError}. */
const toJwtError = (error: JoseJwt.JwtError): JwtError =>
  new JwtError({
    code: isExpiry(error) ? Errors.ErrorCode.JWT_EXPIRED : Errors.ErrorCode.JWT_INVALID,
    message: JoseError.isJoseError(error) ? reasonMessage(error.reason) : "Malformed JWT payload",
    cause: error,
  });

/**
 * Generate a fresh signing key pair for the given algorithm: ECDSA over
 * P-256 for `ES256` and P-384 for `ES384`, a 2048-bit RSA key for `PS256` and `RS256`,
 * Ed25519 for `EdDSA`, with a random key id.
 */
export const generateKeyPair = (
  algorithm: JwtAlgorithm,
): Effect.Effect<GeneratedJwtKeyPair, JwtError, SecureRandom.SecureRandom | Signature.Signature> =>
  Effect.gen(function* () {
    const id = yield* SecureRandom.SecureRandom.use((random) => random.uuidV4());
    const pair = yield* Jwk.generateKeyPair({ algorithm, kid: id }).pipe(
      Effect.mapError(
        (cause) =>
          new JwtError({
            code: Errors.ErrorCode.JWT_KEY_UNAVAILABLE,
            message: `Failed to generate ${algorithm} key pair`,
            cause,
          }),
      ),
    );

    return {
      id,
      algorithm,
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      createdAt: yield* DateTime.now,
    };
  });

/** The key set {@link JwtService.getJwks} serves for `keys`. */
const keySetOf = (keys: ReadonlyArray<Signer.SignerKey>): Jwks => ({
  keys: Array.map(keys, Signer.publicJwk),
});

/**
 * The algorithms a token may name: the verifying keys' own, so a signer's key
 * outside {@link JWT_ALGORITHMS} still verifies, and nothing else does.
 */
const verifyingAlgorithms = (
  keys: ReadonlyArray<Signer.SignerKey>,
): ReadonlyArray<Jwk.AsymmetricAlgorithm> =>
  Array.isReadonlyArrayNonEmpty(keys)
    ? Array.dedupe(Array.map(keys, (key) => key.algorithm))
    : JWT_ALGORITHMS;

/** The JWE key for stored private keys: the purpose's key, as a `dir` secret. */
const jweKey = (bytes: Uint8Array): Effect.Effect<Jwk.SecretKey<"dir">> =>
  Effect.orDie(
    Jwk.importSecret(Redacted.make({ kty: "oct" as const, k: Base64Url.encode(bytes) }), "dir"),
  );

/** A compact JWE has five segments; every earlier stored format has fewer. */
const isCompactJwe = (stored: string): boolean => stored.split(".").length === 5;

const encryptionFailed = (cause: unknown) =>
  new JwtError({
    code: Errors.ErrorCode.JWT_KEY_UNAVAILABLE,
    message: "Failed to encrypt the private key",
    cause,
  });

const decryptionFailed = (cause: unknown) =>
  new JwtError({
    code: Errors.ErrorCode.JWT_KEY_UNAVAILABLE,
    message: "Failed to decrypt the private key",
    cause,
  });

/** The {@link Signer.SignerKey} a stored key pair is. */
const signerKeyOf = (pair: JwtKeyPair): Signer.SignerKey => ({
  id: pair.id,
  algorithm: pair.algorithm,
  publicKey: pair.publicKey,
  ...(pair.retiredAt !== undefined && { retiredAt: pair.retiredAt }),
});

const toSignerError = (error: JwtError): Signer.SignerError =>
  new Signer.SignerError({ message: error.message, cause: error });

/** Options for {@link keyStoreSigner}: the key fields of {@link JwtConfig}. */
export type KeyStoreSignerOptions = Pick<JwtConfig, "algorithm" | "encryptPrivateKey">;

/**
 * The default {@link Signer.Signer}: key pairs in the {@link JwtKeyStore},
 * their private keys sealed at rest and opened in this process to sign. It
 * generates and stores the first key on first use, and `rotate` generates a
 * new one and retires the old. {@link JwtService.layer} builds one; build it
 * yourself only to share one signer between services.
 */
export const keyStoreSigner = (
  options: KeyStoreSignerOptions = {},
): Effect.Effect<
  typeof Signer.Signer.Service,
  never,
  | JwtKeyStore
  | SecureRandom.SecureRandom
  | Signature.Signature
  | Aead.Aead
  | Digest.Digest
  | Kdf.Kdf
  | RootSecret.RootSecret
> =>
  Effect.gen(function* () {
    const algorithm = options.algorithm ?? DEFAULT_ALGORITHM;
    yield* CryptoProfile.requireJwsAlgorithm("JwtConfig.algorithm", algorithm);
    const encryption = options.encryptPrivateKey;
    const cipher =
      encryption !== undefined && "cipher" in encryption ? encryption.cipher : undefined;

    // Opens the formats written before the JWE one (sealed or plaintext PEM).
    const legacy = yield* RootSecret.sealerFor("jwt-private-key", encryption);
    // The key the profile writes under first; a private key stored before a
    // rotation of the root secret, or before the profile changed, opens under
    // one of the others.
    const sets =
      encryption !== undefined && "secret" in encryption
        ? yield* RootSecret.overrideKeySets(Redacted.value(encryption.secret), "jwt-private-key", {
            readAll: true,
          })
        : yield* RootSecret.keySets("jwt-private-key", { readAll: true });
    const key = yield* Effect.cached(Effect.flatMap(sets[0].key, jweKey));
    const keys = yield* Effect.cached(
      Effect.flatMap(RootSecret.everyKey(sets), (all) =>
        Effect.forEach(all, (entry) => jweKey(entry.key), { concurrency: "unbounded" }),
      ),
    );
    const context = yield* Effect.context<
      Aead.Aead | Kdf.Kdf | SecureRandom.SecureRandom | Signature.Signature
    >();
    const signature = yield* Signature.Signature;

    const store = yield* JwtKeyStore;

    /** Encrypt a private JWK for storage under its key id. */
    const sealPrivate = (pair: GeneratedJwtKeyPair): Effect.Effect<string, JwtError> =>
      Effect.gen(function* () {
        const json = yield* encodePrivateJwk(Redacted.value(pair.privateKey));
        if (cipher !== undefined) return yield* cipher.encrypt(json);
        const token = yield* Jwe.encrypt(encoder.encode(json), yield* key, {
          kid: pair.id,
          cty: PRIVATE_KEY_CONTENT_TYPE,
        });

        return Redacted.value(token);
      }).pipe(Effect.mapError(encryptionFailed), Effect.provideContext(context));

    /** The stored private key as text: a private JWK's JSON, or a PEM. */
    const openPrivate = (pair: JwtKeyPair): Effect.Effect<string, JwtError> =>
      Effect.gen(function* () {
        if (cipher === undefined && isCompactJwe(pair.privateKey)) {
          // A key that did not seal it fails authentication, so the first to open it is the one.
          const opened = yield* Effect.firstSuccessOf(
            (yield* keys).map((secretKey) => Jwe.decrypt(pair.privateKey, secretKey)),
          );
          // The protected header is authenticated: a JWE moved to another key id is refused.
          if (opened.protectedHeader.kid !== pair.id) {
            return yield* new JwtError({
              code: Errors.ErrorCode.JWT_KEY_UNAVAILABLE,
              message: "The private key belongs to another key id",
            });
          }
          return decoder.decode(opened.plaintext);
        }
        return yield* legacy.open(pair.privateKey, pair.id);
      }).pipe(Effect.mapError(decryptionFailed), Effect.provideContext(context));

    /** The signing key of a stored pair, from its JWK or, for older records, its PEM. */
    const importSigningKey = (pair: JwtKeyPair): Effect.Effect<Jwk.PrivateKey, JwtError> =>
      Effect.gen(function* () {
        const text = yield* openPrivate(pair);
        if (text.trimStart().startsWith("{")) {
          const jwk = yield* decodePrivateJwk(text);
          return yield* Jwk.importPrivate(Redacted.make({ ...jwk, kid: pair.id }), pair.algorithm);
        }
        return yield* Jwk.importPkcs8(Redacted.make(text), pair.algorithm, { kid: pair.id });
      }).pipe(
        Effect.mapError((cause) => (cause instanceof JwtError ? cause : decryptionFailed(cause))),
        Effect.provideContext(context),
      );

    // Imported signing keys by key id: a key is opened once per signer.
    const signingKeys = MutableHashMap.empty<string, Jwk.PrivateKey>();
    const signingKeyOf = (
      keyId: string,
    ): Effect.Effect<Jwk.PrivateKey, JwtError | Errors.AuthError> =>
      Option.match(MutableHashMap.get(signingKeys, keyId), {
        onSome: Effect.succeed,
        onNone: () =>
          Effect.gen(function* () {
            const pair = Array.findFirst(yield* store.list, (stored) => stored.id === keyId);
            if (Option.isNone(pair)) {
              return yield* new JwtError({
                code: Errors.ErrorCode.JWT_KEY_UNAVAILABLE,
                message: "Unknown signing key",
              });
            }
            const imported = yield* importSigningKey(pair.value);

            MutableHashMap.set(signingKeys, keyId, imported);
            return imported;
          }),
      });

    /** Generate a key pair and store it, its private key sealed. */
    const createKey = Effect.fn("JwtService.createKey")(function* (): Effect.fn.Return<
      JwtKeyPair,
      JwtError | Errors.AuthError
    > {
      const generated = yield* generateKeyPair(algorithm).pipe(Effect.provideContext(context));
      return yield* store.create({
        id: generated.id,
        algorithm: generated.algorithm,
        publicKey: generated.publicKey,
        privateKey: yield* sealPrivate(generated),
        createdAt: generated.createdAt,
      });
    });

    // Concurrent first signers would each see no active key and generate
    // one; the lock makes the check-then-create a single step.
    const createLock = yield* Semaphore.make(1);

    /**
     * Fetch the active key pair, lazily generating and persisting one when the
     * store is empty; concurrent first calls generate one key between them.
     */
    const getOrCreateActiveKey = Effect.fn("JwtService.getOrCreateActiveKey")(
      function* (): Effect.fn.Return<JwtKeyPair, JwtError | Errors.AuthError> {
        const active = yield* store.getActive;
        if (Option.isSome(active)) return active.value;
        return yield* store.getActive.pipe(
          Effect.flatMap(Option.match({ onSome: Effect.succeed, onNone: () => createKey() })),
          Semaphore.withPermit(createLock),
        );
      },
    );

    return Signer.Signer.of({
      activeKey: getOrCreateActiveKey().pipe(Effect.map(signerKeyOf), asSignerError),
      keys: Effect.map(store.list, Array.map(signerKeyOf)),
      sign: (keyId, data) =>
        Effect.gen(function* () {
          const signingKey = yield* signingKeyOf(keyId);
          return yield* signature.sign(signingKey.key, data).pipe(
            Effect.mapError(
              (cause) =>
                new JwtError({
                  code: Errors.ErrorCode.JWT_SIGNER_FAILED,
                  message: "Failed to sign token",
                  cause,
                }),
            ),
          );
        }).pipe(asSignerError),
      rotate: Effect.gen(function* () {
        const previous = yield* store.getActive;
        const pair = yield* createKey();
        if (Option.isSome(previous) && previous.value.id !== pair.id) {
          yield* store.retire(previous.value.id, yield* DateTime.now);
        }

        return signerKeyOf(pair);
      }).pipe(asSignerError),
    });
  });

/** A {@link Signer.SignerError} as an infrastructure fault. */
const asAuthError = <A, R>(
  self: Effect.Effect<A, Signer.SignerError | Errors.AuthError, R>,
): Effect.Effect<A, Errors.AuthError, R> =>
  Effect.mapError(self, (error) =>
    Predicate.isTagged(error, "SignerError")
      ? new Errors.AuthError({ message: error.message, cause: error })
      : error,
  );

/** A {@link Signer.SignerError} as the {@link JwtError} the service has always failed with. */
const asJwtError = <A, R>(
  self: Effect.Effect<A, Signer.SignerError | Errors.AuthError, R>,
): Effect.Effect<A, JwtError | Errors.AuthError, R> =>
  Effect.mapError(self, (error) =>
    Predicate.isTagged(error, "SignerError")
      ? // The key-store signer's own failure keeps its code.
        error.cause instanceof JwtError
        ? error.cause
        : new JwtError({
            code: Errors.ErrorCode.JWT_SIGNER_FAILED,
            message: error.message,
            cause: error,
          })
      : error,
  );

/** A {@link JwtError} raised inside the key-store signer as its {@link Signer.SignerError}. */
const asSignerError = <A, R>(
  self: Effect.Effect<A, JwtError | Errors.AuthError, R>,
): Effect.Effect<A, Signer.SignerError | Errors.AuthError, R> =>
  Effect.mapError(self, (error) =>
    Predicate.isTagged(error, "JwtError") ? toSignerError(error) : error,
  );

/**
 * Create a JWT service over the {@link Signer.Signer} in context: the keys,
 * and where they sign, are the signer's, so `algorithm` and
 * `encryptPrivateKey` are ignored.
 */
export const makeWithSigner = (
  config: JwtConfig,
): Effect.Effect<typeof JwtService.Service, never, Signer.Signer | Signature.Signature> =>
  Effect.gen(function* () {
    const expiresIn = yield* Lifetime.lifetime(
      "JwtConfig.expiresIn",
      "15 minutes",
      config.expiresIn,
    );
    const getSubject = config.getSubject ?? ((user: Types.User) => user.id);
    const leewayMs = yield* Lifetime.lifetime(
      "JwtConfig.clockSkewLeeway",
      0,
      config.clockSkewLeeway,
      {
        allowZero: true,
      },
    );
    const signer = yield* Signer.Signer;
    const context = yield* Effect.context<Signature.Signature>();
    const profile = yield* CryptoProfile.CryptoProfile;

    /**
     * The crypto profile is checked here at use, not at build: the signer's
     * keys (in a KMS, say) are known only when asked for.
     */
    const profileAlgorithms = (algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm>) => {
      const allowed = Array.filter(algorithms, (algorithm) =>
        CryptoProfile.allowsJwsAlgorithm(profile, algorithm),
      );
      return Array.isReadonlyArrayNonEmpty(allowed)
        ? Effect.succeed(allowed)
        : Effect.fail(
            new JwtError({
              code: Errors.ErrorCode.JWT_ALGORITHM_NOT_ALLOWED,
              message: `No verifying key's algorithm is allowed by the ${profile} crypto profile`,
            }),
          );
    };

    /**
     * The signer's keys that still verify at `now`: every key not retired, and
     * each retired one until a token it signed when it retired has expired.
     */
    const verifyingKeys = Effect.fn("JwtService.verifyingKeys")(function* () {
      const now = yield* DateTime.now;

      return Array.filter(
        yield* asAuthError(signer.keys),
        (key) =>
          key.retiredAt === undefined ||
          DateTime.isLessThanOrEqualTo(
            now,
            DateTime.add(key.retiredAt, { milliseconds: expiresIn + leewayMs }),
          ),
      );
    });

    const lifetime = (now: number) => ({
      iat: Math.floor(now / 1000),
      exp: Math.floor((now + expiresIn) / 1000),
    });

    /**
     * The Jwks with its importer, memoised on the key-set fingerprint: a fresh
     * `JoseJwks.makeLocal` per `verify` would re-import the verifying public
     * key on every call, since its WeakMap cache is local to that build.
     */
    const keySetCache = MutableRef.make({
      fingerprint: "",
      keySet: Option.none<JoseJwks.Jwks["Service"]>(),
    });
    const keySetFor = Effect.fn("JwtService.keySetFor")(function* (
      keys: ReadonlyArray<Signer.SignerKey>,
    ) {
      const fingerprint = Array.map(keys, (key) => `${key.id}|${key.algorithm}`).join(";");
      const cached = MutableRef.get(keySetCache);
      if (cached.fingerprint === fingerprint && Option.isSome(cached.keySet)) {
        return cached.keySet.value;
      }
      const keySet = yield* JoseJwks.makeLocal(keySetOf(keys));

      MutableRef.set(keySetCache, { fingerprint, keySet: Option.some(keySet) });
      return keySet;
    });

    /** Sign `payload` under the active key with header type `typ`. */
    const signPayload = Effect.fn(Obs.spanNames.tokenSign)(
      (
        typ: string,
        payload: Types.JsonObject,
        algorithmClaims: AlgorithmClaims = noAlgorithmClaims,
      ) =>
        Effect.flatMap(asJwtError(signer.activeKey), (key) =>
          CryptoProfile.allowsJwsAlgorithm(profile, key.algorithm)
            ? Effect.flatMap(algorithmClaims(key.algorithm), (more) =>
                asJwtError(Signer.signCompact(signer, key, { ...payload, ...more }, typ)),
              )
            : Effect.fail(
                new JwtError({
                  code: Errors.ErrorCode.JWT_ALGORITHM_NOT_ALLOWED,
                  message: `The signing key is ${key.algorithm}, which the ${profile} crypto profile does not allow`,
                }),
              ),
        ),
    );

    /** {@link signPayload} for a token that expires at `exp` (seconds). */
    const signToken = (
      typ: string,
      payload: Types.JsonObject,
      exp: number,
      algorithmClaims?: AlgorithmClaims,
    ) =>
      Effect.map(signPayload(typ, payload, algorithmClaims), (token): JwtSignResult => ({
        token,
        expiresAt: DateTime.makeUnsafe(exp * 1000),
      }));

    /** Verify a compact JWS one of this service's own keys signed. */
    const verifyOwn = (
      token: string,
      options: Pick<
        JoseJwt.VerifyOptions,
        "typ" | "audience" | "clockTolerance" | "requiredClaims"
      >,
    ) =>
      Effect.gen(function* () {
        const keys = yield* verifyingKeys();
        const keySet = yield* keySetFor(keys);
        const verified = yield* JoseJwt.verifyWithKeySet(Claims, token, {
          ...options,
          algorithms: yield* profileAlgorithms(verifyingAlgorithms(keys)),
          issuer: config.issuer,
        }).pipe(
          Effect.mapError(toJwtError),
          Effect.provideService(JoseJwks.Jwks, keySet),
          Effect.provideContext(context),
        );

        return verified.claims;
      });

    return {
      signingAlgorithms: Array.filter(JWT_ALGORITHMS, (algorithm) =>
        CryptoProfile.allowsJwsAlgorithm(profile, algorithm),
      ),

      sign: Effect.fn("JwtService.sign")((user: Types.User, extraClaims?: Types.JsonObject) =>
        Effect.gen(function* () {
          yield* guardCurrentSession;
          const times = lifetime(yield* Clock.currentTimeMillis);
          return yield* signToken(
            ACCESS_TOKEN_TYPE,
            {
              iss: config.issuer,
              ...(config.audience !== undefined && { aud: config.audience }),
              sub: getSubject(user),
              ...times,
              ...config.definePayload?.(user),
              ...extraClaims,
            },
            times.exp,
          );
        }),
      ),

      signIdToken: Effect.fn("JwtService.signIdToken")(
        (claims: IdTokenClaims, algorithmClaims?: AlgorithmClaims) =>
          Effect.gen(function* () {
            const times = lifetime(yield* Clock.currentTimeMillis);
            return yield* signToken("JWT", { ...claims, ...times }, times.exp, algorithmClaims);
          }),
      ),

      signLogoutToken: Effect.fn("JwtService.signLogoutToken")((claims: LogoutTokenClaims) =>
        Effect.gen(function* () {
          const iat = Math.floor((yield* Clock.currentTimeMillis) / 1000);
          const exp = iat + LOGOUT_TOKEN_SECONDS;
          const events = { [BACKCHANNEL_LOGOUT_EVENT]: {} };
          return yield* signToken("logout+jwt", { ...claims, events, iat, exp }, exp);
        }),
      ),
      signSecurityEvent: Effect.fn("JwtService.signSecurityEvent")((claims: Types.JsonObject) =>
        signPayload("secevent+jwt", claims),
      ),

      verify: Effect.fn("JwtService.verify")((token: string) =>
        verifyOwn(token, {
          typ: ACCESS_TOKEN_TYPE,
          ...(config.audience !== undefined && { audience: config.audience }),
          clockTolerance: Duration.millis(leewayMs),
          requiredClaims: ["exp"],
        }).pipe(
          Effect.withSpan(Obs.spanNames.tokenVerify, { attributes: { type: "jwt" } }),
          Effect.tap(() => Obs.recordTokenVerification("jwt", "success")),
          Effect.tapError(() => Obs.recordTokenVerification("jwt", "failure")),
        ),
      ),

      verifyIdTokenHint: Effect.fn("JwtService.verifyIdTokenHint")((token: string) =>
        verifyOwn(token, { typ: "JWT", clockTolerance: ANY_AGE }),
      ),

      getJwks: Effect.gen(function* () {
        const keys = yield* verifyingKeys();
        if (Array.some(keys, (key) => key.retiredAt === undefined)) return keySetOf(keys);
        // Publish the key before its first signature: a verifier may cache this answer.
        yield* asAuthError(signer.activeKey);

        return keySetOf(yield* verifyingKeys());
      }).pipe(Effect.withSpan("JwtService.getJwks")),

      rotateKey: asJwtError(signer.rotate).pipe(Effect.withSpan("JwtService.rotateKey")),
    };
  });

/**
 * Create a JWT service over the default signer ({@link keyStoreSigner}): keys
 * in the {@link JwtKeyStore}, sealed at rest.
 */
export const make = (
  config: JwtConfig,
): Effect.Effect<
  typeof JwtService.Service,
  never,
  | JwtKeyStore
  | SecureRandom.SecureRandom
  | Signature.Signature
  | Aead.Aead
  | Digest.Digest
  | Kdf.Kdf
  | RootSecret.RootSecret
> =>
  makeWithSigner(config).pipe(
    Effect.provideServiceEffect(Signer.Signer, keyStoreSigner(config)),
    Effect.map((service) => ({
      ...service,
      signingAlgorithms: [config.algorithm ?? DEFAULT_ALGORITHM],
    })),
  );

// ---------------------------------------------------------------------------
// Remote JWKS verification
// ---------------------------------------------------------------------------

/**
 * Configuration for verifying JWTs against a remote JWKS endpoint.
 * Intended for resource servers that receive tokens but do not hold private
 * signing keys.
 */
export interface RemoteJwksConfig {
  /** URL of the JWKS document, e.g. `https://auth.example.com/.well-known/jwks.json` */
  readonly jwksUri: string;
  /** Expected `iss` claim; verification requires an exact match */
  readonly issuer: string;
  /** Expected `aud` claim; when set, verification requires it */
  readonly audience?: string;
  /** How long to cache a fetched JWKS (default `"5 minutes"`; a number is milliseconds) */
  readonly cacheTtl?: Duration.Input;
  /**
   * Clock-skew tolerance applied to `exp` and `nbf` checks (default: 0; a
   * number is milliseconds).
   */
  readonly clockSkewLeeway?: Duration.Input;
  /**
   * The algorithms a token may be signed with (default: every
   * {@link JWT_ALGORITHMS} entry).
   */
  readonly algorithms?: ReadonlyArray<Jwk.AsymmetricAlgorithm>;
  /**
   * The `typ` header a token must carry (default: {@link ACCESS_TOKEN_TYPE}).
   * Media types compare case-insensitively and without the `application/`
   * prefix, so an `id_token` (`typ: "JWT"`) is refused by default. `false`
   * skips the check, for an issuer whose access tokens carry no `typ` (WorkOS);
   * the issuer, signature and `exp` are checked whatever it says.
   */
  readonly tokenType?: string | false;
}

/**
 * A stand-alone JWT verifier backed by a remote JWKS document.
 */
export class RemoteJwksVerifier extends Context.Service<
  RemoteJwksVerifier,
  {
    /**
     * Verify a compact JWS against the remote JWKS. The key set is fetched on
     * first use and cached for `cacheTtl`; a `kid` the cached set lacks
     * refetches it (at most once per cooldown) to follow a key rotation.
     */
    readonly verify: (token: string) => Effect.Effect<Types.JsonObject, JwtError>;
  }
>()("@effect-auth/RemoteJwksVerifier") {
  /** The verifier over the platform `fetch`. */
  static readonly layer = (config: RemoteJwksConfig): Layer.Layer<RemoteJwksVerifier, JwtError> =>
    RemoteJwksVerifier.layerHttpClient(config).pipe(Layer.provide(FetchHttpClient.layer));

  /** The verifier over the `HttpClient` in context, for a custom transport or a test. */
  static readonly layerHttpClient = (
    config: RemoteJwksConfig,
  ): Layer.Layer<RemoteJwksVerifier, JwtError, HttpClient.HttpClient> =>
    Layer.effect(RemoteJwksVerifier, remoteJwksVerifier(config)).pipe(
      Layer.provide(PlatformCrypto.layer),
    );
}

/**
 * Create a {@link RemoteJwksVerifier} over `effect/jose`'s remote key set:
 * the JWKS at `config.jwksUri`, fetched through the `HttpClient`, cached for
 * `cacheTtl`, with concurrent fetches shared.
 */
export const remoteJwksVerifier = (
  config: RemoteJwksConfig,
): Effect.Effect<
  typeof RemoteJwksVerifier.Service,
  JwtError,
  HttpClient.HttpClient | Scope.Scope | Signature.Signature
> =>
  Effect.gen(function* () {
    const cacheTtl = yield* Lifetime.lifetime(
      "RemoteJwksConfig.cacheTtl",
      "5 minutes",
      config.cacheTtl,
    );
    const leewayMs = yield* Lifetime.lifetime(
      "RemoteJwksConfig.clockSkewLeeway",
      0,
      config.clockSkewLeeway,
      { allowZero: true },
    );
    const client = yield* HttpClient.HttpClient;
    const keySet = yield* JoseJwks.makeRemote({
      url: config.jwksUri,
      timeToLive: Duration.millis(cacheTtl),
    }).pipe(
      Effect.mapError(toJwtError),
      Effect.provideService(HttpClient.HttpClient, OutboundHttp.withoutRedirects(client)),
    );
    const signature = yield* Signature.Signature;
    const algorithms = yield* CryptoProfile.allowedJwsAlgorithms(
      "RemoteJwksConfig.algorithms",
      config.algorithms ?? JWT_ALGORITHMS,
    );

    const options: JoseJwt.VerifyWithKeySetOptions = {
      ...(config.tokenType !== false && { typ: config.tokenType ?? ACCESS_TOKEN_TYPE }),
      algorithms,
      issuer: config.issuer,
      ...(config.audience !== undefined && { audience: config.audience }),
      clockTolerance: Duration.millis(leewayMs),
      requiredClaims: ["exp"],
    };
    return {
      verify: (token) =>
        JoseJwt.verifyWithKeySet(Claims, token, options).pipe(
          Effect.map((verified) => verified.claims),
          Effect.mapError(toJwtError),
          Effect.provideService(JoseJwks.Jwks, JoseJwks.Jwks.of(keySet)),
          Effect.provideService(Signature.Signature, signature),
        ),
    };
  });
