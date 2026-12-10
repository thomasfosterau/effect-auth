/**
 * The one server-side secret every keyed primitive derives from: the OTP and
 * backup-code pepper, the PKCE verifier key, and the encryption keys for TOTP
 * secrets, OAuth provider tokens and JWT private keys, each through HKDF with
 * its own purpose string, so no two purposes share a key.
 *
 * @module root-secret
 */
import * as Config from "effect/Config";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as R from "effect/Record";
import * as Result from "effect/Result";
import * as Str from "effect/String";
import { Aead, Digest, Kdf, Mac, SecureRandom } from "effect/crypto";
import { Base64Url, Hex } from "effect/encoding";
import * as Cipher from "./Cipher.ts";
import { optionalSecret } from "./OptionalSecretConfig.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { constantTimeHashEqual } from "./TokenHash.ts";

/** The purposes a key is derived for. */
export type Purpose =
  | "otp-pepper"
  | "password-pepper"
  | "pkce-verifier"
  | "totp-secret"
  | "oauth-tokens"
  | "jwt-private-key"
  | "sso-client-secret"
  | "client-network"
  | "audit-checkpoint"
  | "device-bound-session";

const PURPOSES: ReadonlyArray<Purpose> = [
  "otp-pepper",
  "password-pepper",
  "pkce-verifier",
  "totp-secret",
  "oauth-tokens",
  "jwt-private-key",
  "sso-client-secret",
  "client-network",
  "audit-checkpoint",
  "device-bound-session",
];

/** The shortest root secret accepted, in UTF-8 bytes: 256 bits of hex or base64 text. */
export const MIN_ROOT_SECRET_BYTES = 32;

/** The environment variable {@link RootSecret.layerConfig} reads. */
export const ROOT_SECRET_ENV = "AUTH_SECRET";

/**
 * The environment variable {@link RootSecret.layerConfig} reads the previous
 * root secrets from, newest first and comma-separated, while a rotation is
 * under way.
 */
export const PREVIOUS_ROOT_SECRETS_ENV = "AUTH_SECRET_PREVIOUS";

/**
 * The root secret is missing, shorter than {@link MIN_ROOT_SECRET_BYTES} once
 * trimmed, or has fewer than eight distinct characters.
 */
export class RootSecretError extends Schema.TaggedError<
  RootSecretError,
  { readonly brand: unique symbol }
>()("RootSecretError", {
  message: Schema.String,
}) {}

const encoder = new TextEncoder();

/** The fewest distinct characters a secret may have: random hex has 16, a repeated character 1. */
const MIN_DISTINCT_CHARACTERS = 8;

/**
 * Why `secret` is too weak to key anything, or `None` when it is not:
 * fewer than {@link MIN_ROOT_SECRET_BYTES} UTF-8 bytes once surrounding
 * whitespace is trimmed, or fewer than eight distinct characters (thirty-two
 * spaces, one character repeated). A sanity check against placeholders and
 * empty-looking values, not an entropy estimate.
 *
 * @internal
 */
export const weakSecretProblem = (name: string, secret: string): Option.Option<string> => {
  if (encoder.encode(secret.trim()).length < MIN_ROOT_SECRET_BYTES) {
    return Option.some(
      `${name} must be at least ${MIN_ROOT_SECRET_BYTES} bytes; generate one with \`openssl rand -hex 32\``,
    );
  }
  if (Arr.dedupe(Arr.fromIterable(secret)).length < MIN_DISTINCT_CHARACTERS) {
    return Option.some(
      `${name} must not be one character repeated; generate one with \`openssl rand -hex 32\``,
    );
  }
  return Option.none();
};

/** The HKDF info string for `purpose`; the version names the derivation, not the data. */
const info = (purpose: Purpose): Uint8Array => encoder.encode(`effect-auth/${purpose}/v1`);

/**
 * Derive the 32-byte key for `purpose` from `secret` (HKDF-SHA256, empty
 * salt). Also derives the keys for the per-feature override secrets.
 */
export const deriveKey = (
  secret: string,
  purpose: Purpose,
): Effect.Effect<Uint8Array, never, Kdf.Kdf> =>
  Kdf.Kdf.use((kdf) =>
    kdf.derive(Kdf.hkdfSha256, encoder.encode(secret), {
      salt: new Uint8Array(0),
      length: 32,
      info: info(purpose),
    }),
  ).pipe(Effect.orDie);

/** Options for {@link RootSecret.layer}. */
export interface RootSecretOptions {
  /**
   * Read a stored TOTP secret, OAuth token or JWT private key that is neither
   * sealed (`v2.`) nor a legacy ciphertext as plaintext, as rows written before
   * the deployment encrypted them are (default `true`). Set it to `false` once
   * no such row remains, or from the start: an unsealed value is then refused,
   * so someone who can write the table but lacks the key cannot plant one.
   */
  readonly allowLegacyPlaintext?: boolean;
  /**
   * The secrets this one replaced, newest first. Everything is still sealed,
   * signed and peppered under the current secret; a sealed value, a JWT
   * private key, an OTP or a backup code written under a previous one keeps
   * opening and matching until that secret is dropped from the list. Each is
   * held to the same strength check as the current secret.
   */
  readonly previous?: ReadonlyArray<Redacted.Redacted | string>;
}

/** The server's root secret, as the keys derived from it. */
export class RootSecret extends Context.Service<
  RootSecret,
  {
    /** The 32-byte key for `purpose`, derived on first use and kept. */
    readonly key: (purpose: Purpose) => Effect.Effect<Uint8Array>;
    /**
     * The keys for `purpose` under the previous secrets, newest first: what
     * a value written before a rotation was keyed with. Omitted means none.
     */
    readonly previousKeys?: (purpose: Purpose) => Effect.Effect<ReadonlyArray<Uint8Array>>;
    /**
     * Whether the sealers read a stored value that is neither sealed nor a
     * legacy ciphertext as plaintext, as a deployment that stored secrets
     * before it encrypted them needs. Omitted means `true`.
     */
    readonly allowLegacyPlaintext?: boolean;
  }
>()("@effect-auth/RootSecret") {
  /**
   * The root secret from a value. Fails with {@link RootSecretError} when it
   * is shorter than {@link MIN_ROOT_SECRET_BYTES} UTF-8 bytes once trimmed, or
   * has fewer than eight distinct characters. It builds
   * synchronously: each key is derived on its first use.
   */
  static readonly layer = (
    secret: Redacted.Redacted | string,
    options?: RootSecretOptions,
  ): Layer.Layer<RootSecret, RootSecretError> =>
    Layer.effect(
      RootSecret,
      make(Redacted.isRedacted(secret) ? Redacted.value(secret) : secret, options),
    );

  /**
   * The root secret from an effect run once, when the layer is built: a
   * secret fetched from a secret manager or unwrapped by a KMS, instead of
   * an environment variable. The result is held to the same checks as
   * {@link RootSecret.layer}, and rotation works as there: return the new
   * secret as `secret` and the ones it replaced as `previous`. The layer is
   * asynchronous, so build `Http.make`'s services with `Http.makeAsync`.
   *
   * To keep the root secret itself out of the process, implement
   * {@link RootSecret} directly: `key(purpose)` may answer a key the KMS
   * derives (a KMS HMAC over `effect-auth/<purpose>/v1`, say), since only the
   * per-purpose keys are used here.
   */
  static readonly layerEffect = <E, R>(
    acquire: Effect.Effect<
      { readonly secret: Redacted.Redacted | string } & RootSecretOptions,
      E,
      R
    >,
  ): Layer.Layer<RootSecret, RootSecretError | E, R> =>
    Layer.effect(
      RootSecret,
      Effect.flatMap(acquire, ({ secret, ...options }) =>
        make(Redacted.isRedacted(secret) ? Redacted.value(secret) : secret, options),
      ),
    );

  /**
   * The root secret from the `AUTH_SECRET` config value, which is required,
   * and the previous ones from `AUTH_SECRET_PREVIOUS` (optional, newest
   * first, comma-separated; set but empty fails).
   */
  static readonly layerConfig: Layer.Layer<RootSecret, RootSecretError | Config.ConfigError> =
    Layer.unwrap(
      Effect.gen(function* () {
        const secret = yield* Config.Redacted(ROOT_SECRET_ENV);
        const previous = yield* optionalSecret(PREVIOUS_ROOT_SECRETS_ENV);
        return RootSecret.layer(
          secret,
          previous === undefined ? undefined : { previous: splitSecrets(previous) },
        );
      }),
    );
}

/** A comma-separated list of secrets, each trimmed, the empty entries dropped. */
const splitSecrets = (list: Redacted.Redacted): ReadonlyArray<Redacted.Redacted> =>
  Arr.filterMap(Str.split(Redacted.value(list), ","), (entry) => {
    const trimmed = Str.trim(entry);
    return Str.isNonEmpty(trimmed) ? Result.succeed(Redacted.make(trimmed)) : Result.failVoid;
  });

/** Each purpose's key under `secret`, derived on first use and kept. */
const purposeKeys = (secret: string) =>
  Effect.map(
    Effect.forEach(
      PURPOSES,
      (purpose) =>
        Effect.map(
          Effect.cached(PlatformCrypto.provide(deriveKey(secret, purpose))),
          (key) => [purpose, key] as const,
        ),
      { concurrency: "unbounded" },
    ),
    R.fromEntries,
  );

const make = (
  secret: string,
  options?: RootSecretOptions,
): Effect.Effect<typeof RootSecret.Service, RootSecretError> =>
  Effect.gen(function* () {
    const weak = weakSecretProblem(ROOT_SECRET_ENV, secret);
    if (Option.isSome(weak)) return yield* new RootSecretError({ message: weak.value });
    const previous = Arr.map(options?.previous ?? [], (entry) =>
      Redacted.isRedacted(entry) ? Redacted.value(entry) : entry,
    );
    const problem = Arr.findFirst(previous, (entry) =>
      weakSecretProblem(PREVIOUS_ROOT_SECRETS_ENV, entry),
    );
    if (Option.isSome(problem)) return yield* new RootSecretError({ message: problem.value });
    const keys = yield* purposeKeys(secret);
    const previousKeys = yield* Effect.forEach(previous, purposeKeys, { concurrency: 1 });
    return RootSecret.of({
      key: (purpose) => keys[purpose],
      previousKeys: (purpose) =>
        Effect.all(
          Arr.map(previousKeys, (set) => set[purpose]),
          { concurrency: "unbounded" },
        ),
      allowLegacyPlaintext: options?.allowLegacyPlaintext ?? true,
    });
  });

/** HMAC-SHA256 under `bytes`, the key imported on first use. */
const macUnder = (
  mac: typeof Mac.Mac.Service,
  bytes: Effect.Effect<Uint8Array>,
): Effect.Effect<(data: Uint8Array) => Effect.Effect<Uint8Array>> =>
  Effect.map(
    Effect.cached(Effect.orDie(Effect.flatMap(bytes, (raw) => Mac.key(Mac.hmacSha256, raw)))),
    (key) => (data) => Effect.orDie(Effect.flatMap(key, (k) => mac.sign(k, data))),
  );

/** HMAC-SHA256 under the key for `purpose`, imported on first use. */
const macWith = (
  purpose: Purpose,
): Effect.Effect<(data: Uint8Array) => Effect.Effect<Uint8Array>, never, RootSecret | Mac.Mac> =>
  Effect.gen(function* () {
    const rootSecret = yield* RootSecret;
    return yield* macUnder(yield* Mac.Mac, rootSecret.key(purpose));
  });

/**
 * HMAC-SHA256 under the key for `purpose` and then under each previous
 * secret's, newest first; the previous keys are read on first use.
 */
const macsWith = (
  purpose: Purpose,
): Effect.Effect<
  (data: Uint8Array) => Effect.Effect<Arr.NonEmptyReadonlyArray<Uint8Array>>,
  never,
  RootSecret | Mac.Mac
> =>
  Effect.gen(function* () {
    const mac = yield* Mac.Mac;
    const rootSecret = yield* RootSecret;
    const current = yield* macUnder(mac, rootSecret.key(purpose));
    const previous = yield* Effect.cached(
      Effect.flatMap(rootSecret.previousKeys?.(purpose) ?? Effect.succeed([]), (keys) =>
        Effect.forEach(keys, (key) => macUnder(mac, Effect.succeed(key)), { concurrency: 1 }),
      ),
    );
    return (data) =>
      Effect.gen(function* () {
        const others = yield* Effect.forEach(yield* previous, (sign) => sign(data), {
          concurrency: "unbounded",
        });
        return Arr.prepend(others, yield* current(data));
      });
  });

/**
 * HMAC-SHA256 under the `device-bound-session` key: the current key's tag
 * first, then each previous secret's, newest first. Device-bound session
 * challenges and bound cookies are signed with the first and accepted under
 * any (`DeviceBoundSession.ts`).
 */
export const deviceBoundSessionMacs: Effect.Effect<
  (data: Uint8Array) => Effect.Effect<Arr.NonEmptyReadonlyArray<Uint8Array>>,
  never,
  RootSecret | Mac.Mac
> = macsWith("device-bound-session");

/**
 * The keyed digest of a short secret (an OTP, a backup code): hex
 * HMAC-SHA256 under the root secret's `otp-pepper` key, so a database read
 * alone cannot brute-force it.
 */
export const pepperHasher: Effect.Effect<
  (secret: string) => Effect.Effect<string>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macWith("otp-pepper"),
  (sign) => (secret: string) => Effect.map(sign(encoder.encode(secret)), Hex.encode),
);

/**
 * The keyed digest of a client's coarse network (`ClientIP.networkPrefix`):
 * base64url HMAC-SHA256 under the root secret's `client-network` key, so a
 * session row tells two networks apart without naming either. A /24 is only
 * 2^24 values, so a bare digest would be reversible.
 *
 * @since 0.13.0
 */
export const networkHasher: Effect.Effect<
  (network: string) => Effect.Effect<string>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macWith("client-network"),
  (sign) => (network: string) => Effect.map(sign(encoder.encode(network)), Base64Url.encode),
);

/**
 * Every digest a stored short secret may have been written as: the
 * {@link pepperHasher} digest under the current secret first, then under
 * each previous secret, newest first. A comparison checks them all.
 */
export const pepperCandidates: Effect.Effect<
  (secret: string) => Effect.Effect<Arr.NonEmptyReadonlyArray<string>>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macsWith("otp-pepper"),
  (sign) => (secret: string) =>
    Effect.map(
      sign(encoder.encode(secret)),
      Arr.map((digest) => Hex.encode(digest)),
    ),
);

/** One password pepper key: its public id and HMAC-SHA256 under it. */
export interface PasswordPepperKey {
  /** Eight hex characters naming the key, written beside a peppered hash. */
  readonly id: string;
  /** HMAC-SHA256 of `data` under the key. */
  readonly mac: (data: Uint8Array) => Effect.Effect<Uint8Array>;
}

const PEPPER_KEY_ID_LABEL = encoder.encode("effect-auth/password-pepper/key-id");

const pepperKey = (
  mac: typeof Mac.Mac.Service,
  bytes: Effect.Effect<Uint8Array>,
): Effect.Effect<Effect.Effect<PasswordPepperKey>> =>
  Effect.flatMap(macUnder(mac, bytes), (sign) =>
    Effect.cached(
      Effect.map(sign(PEPPER_KEY_ID_LABEL), (label) => ({
        id: Hex.encode(label.subarray(0, 4)),
        mac: sign,
      })),
    ),
  );

const pepperKeysUnder = Effect.fn("RootSecret.passwordPepperKeys")(function* (
  mac: typeof Mac.Mac.Service,
  rootSecret: typeof RootSecret.Service,
) {
  const current = yield* pepperKey(mac, rootSecret.key("password-pepper"));
  return yield* Effect.cached(
    Effect.gen(function* () {
      const keys = yield* rootSecret.previousKeys?.("password-pepper") ?? Effect.succeed([]);
      const previous = yield* Effect.forEach(
        keys,
        (key) => Effect.flatten(pepperKey(mac, Effect.succeed(key))),
        { concurrency: 1 },
      );
      return Arr.prepend(previous, yield* current);
    }),
  );
});

/**
 * The password pepper keys (the root secret's `password-pepper` purpose):
 * the current secret's first, then each previous secret's, newest first,
 * each derived on first use. A key's id is a MAC of a fixed label under it,
 * so a stored hash names the key it was peppered under without revealing it.
 */
export const passwordPepperKeys: Effect.Effect<
  Effect.Effect<Arr.NonEmptyReadonlyArray<PasswordPepperKey>>,
  never,
  RootSecret | Mac.Mac
> = Mac.Mac.use((mac) => RootSecret.use((rootSecret) => pepperKeysUnder(mac, rootSecret)));

/**
 * Whether `secret` is what the stored `digest` was peppered from, under the
 * current secret or any previous one. Every candidate is compared in
 * constant time, so the answer takes as long whichever matched.
 */
export const pepperMatcher: Effect.Effect<
  (secret: string, digest: string) => Effect.Effect<boolean>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  pepperCandidates,
  (candidates) => (secret: string, digest: string) =>
    Effect.map(candidates(secret), (all) =>
      Arr.reduce(all, false, (matched, candidate) =>
        constantTimeHashEqual(digest, candidate) ? true : matched,
      ),
    ),
);

/**
 * The PKCE `code_verifier` for an OAuth `state`, derived rather than stored:
 * base64url HMAC-SHA256 of the raw state under the `pkce-verifier` key (43
 * characters, within RFC 7636's 43 to 128).
 */
export const pkceVerifier: Effect.Effect<
  (state: string) => Effect.Effect<string>,
  never,
  RootSecret | Mac.Mac
> = Effect.map(
  macWith("pkce-verifier"),
  (sign) => (state: string) => Effect.map(sign(encoder.encode(state)), Base64Url.encode),
);

/**
 * How a feature encrypts what it stores: the root secret's key for its
 * purpose by default, an override secret (whose key is derived the same way,
 * and whose earlier ciphertexts still open), or a custom cipher.
 */
export type Encryption =
  | { readonly secret: Redacted.Redacted }
  | { readonly cipher: Cipher.TokenCipher };

/** The {@link Cipher.SecretSealer} for `purpose` under `encryption`. */
export const sealerFor = (
  purpose: Purpose,
  encryption?: Encryption,
): Effect.Effect<
  Cipher.SecretSealer,
  never,
  RootSecret | Aead.Aead | Digest.Digest | Kdf.Kdf | SecureRandom.SecureRandom
> =>
  Effect.gen(function* () {
    if (encryption !== undefined && "cipher" in encryption) {
      return Cipher.cipherSealer(encryption.cipher);
    }
    const rootSecret = yield* RootSecret;
    const allowLegacyPlaintext = rootSecret.allowLegacyPlaintext ?? true;
    if (encryption === undefined) {
      return yield* Cipher.secretSealer({
        key: rootSecret.key(purpose),
        ...(rootSecret.previousKeys !== undefined && {
          previousKeys: rootSecret.previousKeys(purpose),
        }),
        purpose,
        allowLegacyPlaintext,
      });
    }
    const secret = Redacted.value(encryption.secret);
    // A weak override secret is not refused: rows already sealed under it would have no way
    // back, since nothing reseals them under another key.
    const weak = weakSecretProblem(`the ${purpose} override secret`, secret);
    if (Option.isSome(weak)) {
      yield* Effect.logWarning(
        `${weak.value}. What it seals can be brute-forced from a copy of the database; a new deployment should omit the override and use AUTH_SECRET.`,
      );
    }
    return yield* Cipher.secretSealer({
      key: deriveKey(secret, purpose),
      purpose,
      legacy: Cipher.aes256GcmCipher(secret),
      allowLegacyPlaintext,
    });
  });
