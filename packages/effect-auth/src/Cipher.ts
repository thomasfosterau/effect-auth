/**
 * The AEAD cipher seam shared across JWT private-key storage, TOTP secret
 * storage and OAuth token storage, keyed HMAC and the WebAuthn signature
 * primitives, all over `effect/crypto`. JWS and JWK work is `effect/jose`'s.
 *
 * @module cipher
 */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import {
  Aead,
  type CryptoError,
  Digest,
  KeyFormat,
  Mac,
  SecureRandom,
  Signature,
} from "effect/crypto";
import { Base64Url } from "effect/encoding";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import { AuthError } from "./Errors.ts";

/**
 * Pluggable encryption/decryption interface for secrets stored at rest.
 * Implement this to use an HSM, envelope encryption, or any other custom
 * cipher. The built-in {@link aes256GcmCipher} covers most use-cases.
 */
export interface TokenCipher {
  /** Encrypt a plaintext string; returns an opaque encoded string. */
  readonly encrypt: (plaintext: string) => Effect.Effect<string, AuthError>;
  /** Decrypt a previously-encrypted string back to the original plaintext. */
  readonly decrypt: (ciphertext: string) => Effect.Effect<string, AuthError>;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const utf8 = (data: Uint8Array | string): Uint8Array =>
  Predicate.isString(data) ? encoder.encode(data) : data;

const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/**
 * Seal `plaintext` under an AES-256-GCM key as
 * `base64url(iv[12] ‖ tag[16] ‖ ciphertext)`. WebCrypto appends the tag to
 * the ciphertext; the stored layout puts it first, as it always has.
 */
const sealWith =
  (aead: typeof Aead.Aead.Service, random: typeof SecureRandom.SecureRandom.Service) =>
  (
    key: Aead.Key,
    plaintext: string,
    aad?: Uint8Array,
  ): Effect.Effect<string, CryptoError.CryptoError> =>
    Effect.gen(function* () {
      const nonce = yield* random.randomBytes(NONCE_LENGTH);
      const sealed = yield* aead.encrypt(key, encoder.encode(plaintext), {
        nonce,
        ...(aad !== undefined && { aad }),
      });

      const body = sealed.subarray(0, sealed.length - TAG_LENGTH);
      const tag = sealed.subarray(sealed.length - TAG_LENGTH);
      const out = new Uint8Array(NONCE_LENGTH + sealed.length);
      out.set(nonce, 0);
      out.set(tag, NONCE_LENGTH);
      out.set(body, NONCE_LENGTH + TAG_LENGTH);
      return Base64Url.encode(out);
    });

/**
 * Open what {@link sealWith} sealed, or `None` when it is malformed, fails
 * authentication or is not UTF-8.
 */
const openWith =
  (aead: typeof Aead.Aead.Service) =>
  (key: Aead.Key, sealed: string, aad?: Uint8Array): Effect.Effect<Option.Option<string>> =>
    Effect.gen(function* () {
      const decoded = Result.getSuccess(Base64Url.decode(sealed));
      if (Option.isNone(decoded)) return Option.none();
      const bytes = decoded.value;
      if (bytes.length < NONCE_LENGTH + TAG_LENGTH) return Option.none();
      const nonce = bytes.subarray(0, NONCE_LENGTH);
      const tag = bytes.subarray(NONCE_LENGTH, NONCE_LENGTH + TAG_LENGTH);
      const body = bytes.subarray(NONCE_LENGTH + TAG_LENGTH);
      const joined = new Uint8Array(body.length + TAG_LENGTH);
      joined.set(body, 0);
      joined.set(tag, body.length);
      const opened = yield* Effect.option(
        aead.decrypt(key, joined, { nonce, ...(aad !== undefined && { aad }) }),
      );

      if (Option.isNone(opened)) return Option.none();
      return Result.getSuccess(Result.try(() => decoder.decode(opened.value)));
    });

const aesKey = (bytes: Uint8Array): Effect.Effect<Aead.Key<Aead.AesGcm>, AuthError> =>
  Aead.key(Aead.aes256Gcm, bytes).pipe(
    Effect.mapError(
      (cause) => new AuthError({ message: `Invalid AES-256-GCM key: ${cause.message}`, cause }),
    ),
  );

/**
 * Create an AES-256-GCM {@link TokenCipher} from a secret string. The key is a
 * bare SHA-256 of `secret`, with no stretching, so `secret` must be random
 * (32 bytes or more, as `openssl rand -hex 32` gives), never a password.
 *
 * Each call to
 * `encrypt` generates a fresh random 12-byte IV; the encoded output is
 * `base64url(iv[12] ‖ tag[16] ‖ ciphertext)`. The GCM auth-tag ensures
 * integrity: decryption fails loudly on any tampering.
 *
 * The same cipher instance can be shared across JWT private-key storage,
 * TOTP secret storage, and OAuth token storage — or each can use a
 * separate instance (different secrets / key rotation policies).
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { aes256GcmCipher } from "@thomasfosterau/effect-auth/Cipher"
 * import { PlatformCrypto } from "@thomasfosterau/effect-auth"
 *
 * const program = Effect.gen(function* () {
 *   const cipher = yield* aes256GcmCipher("example-encryption-secret")
 *   // The cipher round-trips, and tampering is detected by the GCM tag.
 *   const sealed = yield* cipher.encrypt("refresh-token-123")
 *   assert.notEqual(sealed, "refresh-token-123")
 *   assert.equal(yield* cipher.decrypt(sealed), "refresh-token-123")
 *   assert.ok(yield* Effect.isFailure(cipher.decrypt(`${sealed.slice(0, -2)}AA`)))
 * })
 *
 * await Effect.runPromise(program.pipe(Effect.provide(PlatformCrypto.layer)))
 * ```
 */
export const aes256GcmCipher = (
  secret: string,
): Effect.Effect<TokenCipher, AuthError, Aead.Aead | Digest.Digest | SecureRandom.SecureRandom> =>
  Effect.gen(function* () {
    const aead = yield* Aead.Aead;
    const random = yield* SecureRandom.SecureRandom;
    const digest = yield* Digest.Digest;
    const key = yield* aesKey(yield* digest.digest(Digest.sha256, encoder.encode(secret)));

    const seal = sealWith(aead, random);
    const open = openWith(aead);
    return {
      encrypt: (plaintext) =>
        seal(key, plaintext).pipe(
          Effect.mapError(
            (cause) => new AuthError({ message: `Encryption failed: ${cause.message}`, cause }),
          ),
        ),
      decrypt: (ciphertext) =>
        Effect.flatMap(open(key, ciphertext), (opened) =>
          Effect.mapError(
            Effect.fromOption(opened),
            () => new AuthError({ message: "Decryption failed" }),
          ),
        ),
    };
  });

// ---------------------------------------------------------------------------
// Secrets sealed at rest
// ---------------------------------------------------------------------------

/**
 * Seals one purpose's secrets at rest (TOTP secrets, provider tokens, JWT
 * private keys), each bound to the row it is stored in: a ciphertext moved to
 * another row or purpose does not open.
 */
export interface SecretSealer {
  /** Seal `plaintext` for the row named `row`. */
  readonly seal: (plaintext: string, row: string) => Effect.Effect<string, AuthError>;
  /**
   * Open what `seal` wrote for `row`. A value in an earlier format still
   * opens: a legacy ciphertext under the override secret, else plaintext
   * unless the sealer refuses it (`allowLegacyPlaintext: false`).
   */
  readonly open: (stored: string, row: string) => Effect.Effect<string, AuthError>;
  /**
   * {@link open}, and whether the value is stale: opened under a previous
   * key or in an earlier format, so writing `seal`'s answer back would move
   * it to the current key. Omitted means no value is ever stale.
   */
  readonly openWithStatus?: (stored: string, row: string) => Effect.Effect<OpenedSecret, AuthError>;
}

/** What {@link SecretSealer.openWithStatus} answers. */
export interface OpenedSecret {
  readonly plaintext: string;
  /** Opened under a previous key or in an earlier format. */
  readonly stale: boolean;
}

/** The prefix of a value {@link secretSealer} sealed under a key derived with HKDF-SHA256. */
export const SEALED_PREFIX = "v2.";

/**
 * The prefix of a value {@link secretSealer} sealed under a key derived with
 * HKDF-SHA384 (`sealIn: "sha384"`, the `cnsa2` crypto profile).
 *
 * @since 0.13.0
 */
export const SEALED_SHA384_PREFIX = "v3.";

/**
 * The default {@link SecretSealer}: AES-256-GCM under `key` (a 32-byte key
 * derived for `purpose`), with `purpose` and the row as associated data,
 * written as `v2.` + `base64url(iv ‖ tag ‖ ciphertext)`. A stored value
 * without the prefix predates it: `legacy` (the {@link aes256GcmCipher} of an
 * override secret) opens it when it can, and otherwise it is read as the
 * plaintext an unencrypted deployment wrote. A `v2.` value that `key` does
 * not open is tried under each of `previousKeys`, so a value sealed before
 * a rotation of the root secret keeps opening. With `sealIn: "sha384"` it seals
 * under `sha384.key` instead, written `v3.`, and a `v2.` value it opens is
 * stale; a `v3.` value opens under `sha384`'s keys whatever `sealIn` says.
 * With `allowLegacyPlaintext: false`
 * that last step is refused with an {@link AuthError} instead, so a value
 * planted in the table without the key never opens; a deployment that has
 * never stored a secret unsealed should turn it off.
 */
export const secretSealer = <RK = never, RL = never>(options: {
  readonly key: Effect.Effect<Uint8Array, never, RK>;
  /**
   * Keys a value may have been sealed under before a rotation, tried after
   * `key` in order; nothing is sealed under them.
   */
  readonly previousKeys?: Effect.Effect<ReadonlyArray<Uint8Array>, never, RK>;
  /** The keys derived with HKDF-SHA384, which `v3.` values are sealed under. */
  readonly sha384?: {
    readonly key: Effect.Effect<Uint8Array, never, RK>;
    readonly previousKeys?: Effect.Effect<ReadonlyArray<Uint8Array>, never, RK>;
  };
  /** The keys new values are sealed under: `sha256` (`v2.`, the default) or `sha384` (`v3.`). */
  readonly sealIn?: "sha256" | "sha384";
  readonly purpose: string;
  readonly legacy?: Effect.Effect<TokenCipher, AuthError, RL>;
  /** Read a value with neither format as plaintext (default `true`). */
  readonly allowLegacyPlaintext?: boolean;
}): Effect.Effect<SecretSealer, never, Aead.Aead | SecureRandom.SecureRandom | RK | RL> =>
  Effect.gen(function* () {
    const context = yield* Effect.context<RK | RL>();
    /** A suite's keys, imported on first use, its current key first. */
    const keyring = (
      current: Effect.Effect<Uint8Array, never, RK>,
      previous?: Effect.Effect<ReadonlyArray<Uint8Array>, never, RK>,
    ) =>
      Effect.cached(
        Effect.gen(function* () {
          const first = yield* Effect.flatMap(current, aesKey);
          const rest = yield* Effect.forEach(yield* previous ?? Effect.succeed([]), aesKey, {
            concurrency: "unbounded",
          });

          return Array.prepend(rest, first);
        }).pipe(Effect.provideContext(context)),
      );
    const sha256Keys = yield* keyring(options.key, options.previousKeys);
    const sha384Keys =
      options.sha384 === undefined
        ? undefined
        : yield* keyring(options.sha384.key, options.sha384.previousKeys);
    const sealIn = options.sealIn ?? "sha256";
    if (sealIn === "sha384" && sha384Keys === undefined) {
      return yield* Effect.die(new AuthError({ message: "sealIn sha384 needs sha384 keys" }));
    }
    const writeKeys = sealIn === "sha384" && sha384Keys !== undefined ? sha384Keys : sha256Keys;
    const writePrefix = sealIn === "sha384" ? SEALED_SHA384_PREFIX : SEALED_PREFIX;
    const legacyCipher =
      options.legacy === undefined
        ? undefined
        : yield* Effect.cached(Effect.provideContext(options.legacy, context));
    const seal = sealWith(yield* Aead.Aead, yield* SecureRandom.SecureRandom);
    const open = openWith(yield* Aead.Aead);

    const allowLegacyPlaintext = options.allowLegacyPlaintext ?? true;
    const aad = (row: string) => encoder.encode(`effect-auth/${options.purpose}\u0000${row}`);
    return {
      seal: (plaintext, row) =>
        Effect.flatMap(writeKeys, ([key]) => seal(key, plaintext, aad(row))).pipe(
          Effect.map((sealed) => writePrefix + sealed),
          Effect.mapError(
            (cause) => new AuthError({ message: `Encryption failed: ${cause.message}`, cause }),
          ),
        ),
      open: (stored, row) => Effect.map(openWithStatus(stored, row), (opened) => opened.plaintext),
      openWithStatus: (stored, row) => openWithStatus(stored, row),
    };

    function openWithStatus(stored: string, row: string): Effect.Effect<OpenedSecret, AuthError> {
      const prefix = stored.startsWith(SEALED_SHA384_PREFIX)
        ? SEALED_SHA384_PREFIX
        : stored.startsWith(SEALED_PREFIX)
          ? SEALED_PREFIX
          : undefined;
      if (prefix !== undefined) {
        const sealed = stored.slice(prefix.length);
        const ring = prefix === SEALED_SHA384_PREFIX ? sha384Keys : sha256Keys;
        // GCM authenticates, so only the key a value was sealed under opens it.
        return Effect.gen(function* () {
          const keys = ring === undefined ? [] : yield* ring;
          const opened = yield* Effect.forEach(keys, (key) => open(key, sealed, aad(row)), {
            concurrency: 1,
          });

          return Array.findFirstIndex(opened, Option.isSome).pipe(
            Option.flatMap((index) =>
              Option.map(Option.flatten(Option.fromUndefinedOr(opened[index])), (plaintext) => ({
                plaintext,
                stale: index > 0 || prefix !== writePrefix,
              })),
            ),
          );
        }).pipe(
          Effect.flatMap(
            Option.match({
              onNone: () => Effect.fail(new AuthError({ message: "Decryption failed" })),
              onSome: Effect.succeed,
            }),
          ),
        );
      }
      // Neither form is the current one, so whatever opens it is stale.
      const plaintext = allowLegacyPlaintext
        ? Effect.succeed({ plaintext: stored, stale: true })
        : Effect.fail(new AuthError({ message: "Decryption failed: the value is not sealed" }));
      if (legacyCipher === undefined) return plaintext;
      return Effect.flatMap(legacyCipher, (cipher) => cipher.decrypt(stored)).pipe(
        Effect.map((decrypted) => ({ plaintext: decrypted, stale: true })),
        Effect.catch(() => plaintext),
      );
    }
  });

/** A {@link SecretSealer} over a custom {@link TokenCipher}, which keeps its own format. */
export const cipherSealer = (cipher: TokenCipher): SecretSealer => ({
  seal: (plaintext) => cipher.encrypt(plaintext),
  open: (stored) => cipher.decrypt(stored),
});

// ---------------------------------------------------------------------------
// Digest
// ---------------------------------------------------------------------------

/** SHA-256 digest of `data` (a string is UTF-8 encoded). */
export const sha256 = (
  data: Uint8Array | string,
): Effect.Effect<Uint8Array, never, Digest.Digest> =>
  Digest.Digest.use((digest) => digest.digest(Digest.sha256, utf8(data)));

// ---------------------------------------------------------------------------
// Keyed HMAC
// ---------------------------------------------------------------------------

const MAC_ALGORITHMS = {
  sha1: Mac.hmacSha1,
  sha256: Mac.hmacSha256,
  sha384: Mac.hmacSha384,
  sha512: Mac.hmacSha512,
} as const;

/**
 * Compute a keyed HMAC digest. Used for signed cookies (session cache,
 * trusted-device tokens) and RFC 4226/6238 HOTP/TOTP. An empty `secret` is
 * refused with an {@link AuthError}.
 */
export const hmac = (
  algorithm: "sha1" | "sha256" | "sha384" | "sha512",
  secret: Uint8Array | string,
  data: Uint8Array | string,
): Effect.Effect<Uint8Array, AuthError, Mac.Mac> =>
  Effect.flatMap(hmacKey(algorithm, secret), (key) => hmacWith(key, data));

/**
 * The HMAC key {@link hmac} signs with. A caller that signs often under one
 * secret keeps it: the `Mac` service caches the imported key per key object.
 *
 * @internal
 */
export const hmacKey = (
  algorithm: "sha1" | "sha256" | "sha384" | "sha512",
  secret: Uint8Array | string,
): Effect.Effect<Mac.Key, AuthError> =>
  Mac.key(MAC_ALGORITHMS[algorithm], utf8(secret)).pipe(
    Effect.mapError((cause) => new AuthError({ message: `HMAC failed: ${cause.message}`, cause })),
  );

/**
 * {@link hmac} under a key from {@link hmacKey}.
 *
 * @internal
 */
export const hmacWith = (
  key: Mac.Key,
  data: Uint8Array | string,
): Effect.Effect<Uint8Array, AuthError, Mac.Mac> =>
  Mac.Mac.use((mac) =>
    mac
      .sign(key, utf8(data))
      .pipe(
        Effect.mapError(
          (cause) => new AuthError({ message: `HMAC failed: ${cause.message}`, cause }),
        ),
      ),
  );

/**
 * AES-256-GCM seal under a 32-byte `key`:
 * `base64url(iv[12] ‖ tag[16] ‖ ciphertext)`, the {@link aes256GcmCipher}
 * format.
 *
 * @internal
 */
export const aes256GcmSeal = (
  key: Uint8Array,
  plaintext: string,
): Effect.Effect<string, AuthError, Aead.Aead | SecureRandom.SecureRandom> =>
  Effect.flatMap(aesKey(key), (aes) => aes256GcmSealWith(aes, plaintext));

/**
 * The AES-256-GCM key of 32 bytes, for {@link aes256GcmSealWith} and
 * {@link aes256GcmOpenWith}.
 *
 * @internal
 */
export const aes256GcmKey = (key: Uint8Array): Effect.Effect<Aead.Key, AuthError> => aesKey(key);

/**
 * {@link aes256GcmSeal} under a key from {@link aes256GcmKey}.
 *
 * @internal
 */
export const aes256GcmSealWith = (
  key: Aead.Key,
  plaintext: string,
): Effect.Effect<string, AuthError, Aead.Aead | SecureRandom.SecureRandom> =>
  Effect.gen(function* () {
    const seal = sealWith(yield* Aead.Aead, yield* SecureRandom.SecureRandom);
    return yield* seal(key, plaintext).pipe(
      Effect.mapError(
        (cause) => new AuthError({ message: `Encryption failed: ${cause.message}`, cause }),
      ),
    );
  });

/**
 * {@link aes256GcmOpen} under a key from {@link aes256GcmKey}.
 *
 * @internal
 */
export const aes256GcmOpenWith = (
  key: Aead.Key,
  sealed: string,
): Effect.Effect<Option.Option<string>, never, Aead.Aead> =>
  Aead.Aead.use((aead) => openWith(aead)(key, sealed));

/**
 * Open what {@link aes256GcmSeal} sealed, or `None` when it is malformed or
 * fails authentication.
 *
 * @internal
 */
export const aes256GcmOpen = (
  key: Uint8Array,
  sealed: string,
): Effect.Effect<Option.Option<string>, never, Aead.Aead> =>
  Effect.gen(function* () {
    const open = openWith(yield* Aead.Aead);
    const aes = yield* Effect.option(aesKey(key));
    if (Option.isNone(aes)) return Option.none();
    return yield* open(aes.value, sealed);
  });

// ---------------------------------------------------------------------------
// SPKI primitives for WebAuthn. Authenticators produce algorithm-native
// signature encodings (DER ECDSA, PKCS1-v1.5 RSA, raw EdDSA and ML-DSA); ECDSA
// is converted to the IEEE P1363 `r || s` form WebCrypto verifies.
// ---------------------------------------------------------------------------

/** The classical signature algorithms, whose public keys have a JWK form. */
export type ClassicalSpkiAlgorithm = "ES256" | "RS256" | "EdDSA";

/** The ML-DSA (FIPS 204, post-quantum) parameter sets, named as RFC 9964 names them. */
export type MlDsaAlgorithm = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

/** The signature algorithms a stored SPKI public key is verified under. */
export type SpkiAlgorithm = ClassicalSpkiAlgorithm | MlDsaAlgorithm;

const CLASSICAL_SPKI_ALGORITHMS = {
  ES256: Signature.ecdsaP256,
  RS256: Signature.rsaPkcs1v15Sha256,
  EdDSA: Signature.ed25519,
} as const;

const ML_DSA_ALGORITHMS = {
  "ML-DSA-44": Signature.mlDsa44,
  "ML-DSA-65": Signature.mlDsa65,
  "ML-DSA-87": Signature.mlDsa87,
} as const;

const SPKI_ALGORITHMS = { ...CLASSICAL_SPKI_ALGORITHMS, ...ML_DSA_ALGORITHMS } as const;

/** Convert a public JWK to SPKI DER, for compact storage. */
export const jwkToSpkiDer = (
  algorithm: ClassicalSpkiAlgorithm,
  jwk: KeyFormat.JsonWebKey,
): Effect.Effect<Uint8Array, CryptoError.CryptoError> =>
  KeyFormat.decodePublic(KeyFormat.jwk, CLASSICAL_SPKI_ALGORITHMS[algorithm], jwk).pipe(
    Effect.flatMap((key) => KeyFormat.encode(KeyFormat.spki, key)),
  );

/**
 * Convert a raw FIPS 204 ML-DSA public key to SPKI DER, for storage beside the
 * classical keys. ML-DSA keys have no JWK form in `effect/crypto`.
 */
export const mlDsaPublicKeyToSpkiDer = (
  algorithm: MlDsaAlgorithm,
  publicKey: Uint8Array,
): Effect.Effect<Uint8Array, CryptoError.CryptoError> =>
  Signature.publicKey(ML_DSA_ALGORITHMS[algorithm], publicKey).pipe(
    Effect.flatMap((key) => KeyFormat.encode(KeyFormat.spki, key)),
  );

/**
 * Whether the `Signature` service can sign and verify with `algorithm`: ML-DSA
 * needs Node 24.7 or later, or Cloudflare Workers with the
 * `webcrypto_modern_algorithms` compatibility flag. Generates a throwaway key
 * pair and checks one signature.
 */
export const supportsMlDsa = (
  algorithm: MlDsaAlgorithm,
): Effect.Effect<boolean, never, Signature.Signature> =>
  Effect.gen(function* () {
    const signer = yield* Signature.Signature;
    const pair = yield* signer.generateKeyPair(ML_DSA_ALGORITHMS[algorithm]);
    const message = encoder.encode("effect-auth/ml-dsa-probe");
    const signature = yield* signer.sign(pair.privateKey, message);
    return yield* signer.verify(pair.publicKey, signature, message);
  }).pipe(Effect.orElseSucceed(() => false));

/**
 * The DER `INTEGER` at `offset`, as `size` big-endian bytes, and the offset
 * after it; `None` when it is not a minimal positive integer that fits.
 */
const derInteger = (
  der: Uint8Array,
  offset: number,
  size: number,
): Option.Option<{ readonly value: Uint8Array; readonly next: number }> => {
  if (der[offset] !== 0x02) return Option.none();
  const length = der[offset + 1];
  if (length === undefined || length === 0 || length > 0x7f) return Option.none();
  const start = offset + 2;
  const end = start + length;
  if (end > der.length) return Option.none();
  let bytes = der.subarray(start, end);
  const first = bytes[0];
  const second = bytes[1];
  if (first === undefined) return Option.none();
  // A leading 0x00 only marks a high-bit-set positive value.
  if ((first & 0x80) !== 0) return Option.none();
  if (bytes.length > 1 && first === 0 && second !== undefined && (second & 0x80) === 0) {
    return Option.none();
  }
  if (first === 0) bytes = bytes.subarray(1);
  if (bytes.length > size) return Option.none();
  const value = new Uint8Array(size);
  value.set(bytes, size - bytes.length);
  return Option.some({ value, next: end });
};

/**
 * A DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) as the
 * IEEE P1363 `r || s` of `size`-byte halves, or `None` when malformed.
 *
 * @internal
 */
export const derToP1363 = (der: Uint8Array, size: number): Option.Option<Uint8Array> => {
  if (der[0] !== 0x30) return Option.none();
  const length = der[1];
  if (length === undefined || length > 0x7f || length + 2 !== der.length) return Option.none();
  return Option.flatMap(derInteger(der, 2, size), (result) =>
    Option.flatMap(derInteger(der, result.next, size), (state) => {
      if (state.next !== der.length) return Option.none();
      const out = new Uint8Array(size * 2);
      out.set(result.value, 0);
      out.set(state.value, size);
      return Option.some(out);
    }),
  );
};

/**
 * Verify `signature` over `message` against an SPKI DER public key: ES256
 * takes a DER-encoded ECDSA signature (a malformed one verifies `false`),
 * RS256 RSASSA-PKCS1-v1_5 over SHA-256, EdDSA a raw Ed25519 signature, and
 * ML-DSA a raw FIPS 204 signature with an empty context. Fails only when the
 * key itself cannot be imported, or the runtime lacks the algorithm.
 */
export const verifySpkiSignature = (
  algorithm: SpkiAlgorithm,
  publicKeyDer: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Effect.Effect<boolean, CryptoError.CryptoError, Signature.Signature> =>
  Effect.gen(function* () {
    const verifier = yield* Signature.Signature;
    const key = yield* KeyFormat.decodePublic(
      KeyFormat.spki,
      SPKI_ALGORITHMS[algorithm],
      publicKeyDer,
    );
    const encoded = algorithm === "ES256" ? derToP1363(signature, 32) : Option.some(signature);
    if (Option.isNone(encoded)) return false;
    return yield* verifier.verify(key, encoded.value, message);
  });
