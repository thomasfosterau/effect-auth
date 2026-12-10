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
import { Aead, Digest, Kdf, Mac, SecureRandom } from "effect/crypto";
import { Base64Url, Hex } from "effect/encoding";
import * as Cipher from "./Cipher.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";

/** The purposes a key is derived for. */
export type Purpose =
  | "otp-pepper"
  | "pkce-verifier"
  | "totp-secret"
  | "oauth-tokens"
  | "jwt-private-key"
  | "sso-client-secret";

const PURPOSES: ReadonlyArray<Purpose> = [
  "otp-pepper",
  "pkce-verifier",
  "totp-secret",
  "oauth-tokens",
  "jwt-private-key",
  "sso-client-secret",
];

/** The shortest root secret accepted, in UTF-8 bytes: 256 bits of hex or base64 text. */
export const MIN_ROOT_SECRET_BYTES = 32;

/** The environment variable {@link RootSecret.layerConfig} reads. */
export const ROOT_SECRET_ENV = "AUTH_SECRET";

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
}

/** The server's root secret, as the keys derived from it. */
export class RootSecret extends Context.Service<
  RootSecret,
  {
    /** The 32-byte key for `purpose`, derived on first use and kept. */
    readonly key: (purpose: Purpose) => Effect.Effect<Uint8Array>;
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

  /** The root secret from the `AUTH_SECRET` config value, which is required. */
  static readonly layerConfig: Layer.Layer<RootSecret, RootSecretError | Config.ConfigError> =
    Layer.unwrap(
      Effect.gen(function* () {
        return RootSecret.layer(yield* Config.Redacted(ROOT_SECRET_ENV));
      }),
    );
}

const make = (
  secret: string,
  options?: RootSecretOptions,
): Effect.Effect<typeof RootSecret.Service, RootSecretError> =>
  Effect.gen(function* () {
    const weak = weakSecretProblem(ROOT_SECRET_ENV, secret);
    if (Option.isSome(weak)) return yield* new RootSecretError({ message: weak.value });
    const keys = R.fromEntries(
      yield* Effect.forEach(
        PURPOSES,
        (purpose) =>
          Effect.map(
            Effect.cached(PlatformCrypto.provide(deriveKey(secret, purpose))),
            (key) => [purpose, key] as const,
          ),
        { concurrency: "unbounded" },
      ),
    );
    return RootSecret.of({
      key: (purpose) => keys[purpose],
      allowLegacyPlaintext: options?.allowLegacyPlaintext ?? true,
    });
  });

/** HMAC-SHA256 under the key for `purpose`, imported on first use. */
const macWith = (
  purpose: Purpose,
): Effect.Effect<(data: Uint8Array) => Effect.Effect<Uint8Array>, never, RootSecret | Mac.Mac> =>
  Effect.gen(function* () {
    const mac = yield* Mac.Mac;
    const rootSecret = yield* RootSecret;
    const key = yield* Effect.cached(
      Effect.orDie(
        Effect.flatMap(rootSecret.key(purpose), (bytes) => Mac.key(Mac.hmacSha256, bytes)),
      ),
    );
    return (data) => Effect.orDie(Effect.flatMap(key, (k) => mac.sign(k, data)));
  });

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
        purpose,
        allowLegacyPlaintext,
      });
    }
    const secret = Redacted.value(encryption.secret);
    return yield* Cipher.secretSealer({
      key: deriveKey(secret, purpose),
      purpose,
      legacy: Cipher.aes256GcmCipher(secret),
      allowLegacyPlaintext,
    });
  });
