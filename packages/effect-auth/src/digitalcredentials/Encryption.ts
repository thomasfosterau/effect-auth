/**
 * How a wallet encrypts its response to the request's one-time P-256 key:
 * a compact JWE under ECDH-ES (RFC 7518 §4.6) for OpenID4VP, and HPKE base
 * mode (RFC 9180) for ISO 18013-7 Annex C. Built from `effect/crypto`, since
 * `effect/jose` has neither. Every failure is one message: which step refused
 * a ciphertext is nobody's business.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Aead, Digest, KeyAgreement, KeyFormat, Mac } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import * as Result from "effect/Result";
import type * as Types from "../Types.ts";
import { bigEndian, concat } from "./Cbor.ts";
import { DigitalCredentialError } from "./DigitalCredentialError.ts";

const encoder = new TextEncoder();
const ascii = (value: string) => encoder.encode(value);

/** The services this module draws on. */
export type Services = KeyAgreement.KeyAgreement | Mac.Mac | Digest.Digest | Aead.Aead;

/** A one-time recipient key: the private half as PKCS#8, the public half as an uncompressed point. */
export interface EncryptionKey {
  readonly privateKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/** A fresh {@link EncryptionKey}. */
export const generateKey: Effect.Effect<EncryptionKey, never, KeyAgreement.KeyAgreement> =
  KeyAgreement.KeyAgreement.use((agreement) =>
    Effect.gen(function* () {
      const pair = yield* agreement.generateKeyPair(KeyAgreement.ecdhP256);

      return {
        privateKey: yield* KeyAgreement.toBytes(pair.privateKey),
        publicKey: yield* KeyAgreement.toBytes(pair.publicKey),
      };
    }).pipe(Effect.orDie),
  );

/** The recipient key whose private half is `pkcs8`. */
export const keyFromPrivate = (pkcs8: Uint8Array) =>
  Effect.gen(function* () {
    const agreement = yield* KeyAgreement.KeyAgreement;
    const privateKey = yield* KeyFormat.decodePrivate(
      KeyFormat.pkcs8,
      KeyAgreement.ecdhP256,
      pkcs8,
    );
    const publicKey = yield* KeyAgreement.toBytes(yield* agreement.publicKeyOf(privateKey));

    return { privateKey: pkcs8, publicKey } satisfies EncryptionKey;
  });

/** The coordinates of an uncompressed P-256 point. */
export const coordinates = (point: Uint8Array) => ({
  x: point.slice(1, 33),
  y: point.slice(33, 65),
});

/** `left` and `right` as an uncompressed point. */
export const uncompressedPoint = (left: Uint8Array, right: Uint8Array): Uint8Array =>
  concat([Uint8Array.of(4), left, right]);

/** The public JWK of an uncompressed P-256 point. */
export const publicJwk = (point: Uint8Array): Types.JsonObject => {
  const { x: firstBytes, y: secondBytes } = coordinates(point);
  return {
    kty: "EC",
    crv: "P-256",
    x: Base64Url.encode(firstBytes),
    y: Base64Url.encode(secondBytes),
  };
};

const refused = () =>
  new DigitalCredentialError({
    reason: "decryption",
    message: "The wallet's response does not decrypt under this request's key",
  });

const sharedSecret = (key: EncryptionKey, peer: Uint8Array) =>
  Effect.gen(function* () {
    const agreement = yield* KeyAgreement.KeyAgreement;
    const privateKey = yield* KeyFormat.decodePrivate(
      KeyFormat.pkcs8,
      KeyAgreement.ecdhP256,
      key.privateKey,
    );
    const publicKey = yield* KeyAgreement.publicKey(KeyAgreement.ecdhP256, peer);
    return yield* agreement.deriveSharedSecret(privateKey, publicKey);
  });

const openGcm = (
  algorithm: Aead.AesGcm,
  key: Uint8Array,
  ciphertext: Uint8Array,
  options: { readonly nonce: Uint8Array; readonly aad: Uint8Array },
) =>
  Effect.gen(function* () {
    const aead = yield* Aead.Aead;
    return yield* aead.decrypt(yield* Aead.key(algorithm, key), ciphertext, options);
  });

// ---------------------------------------------------------------------------
// JWE, ECDH-ES direct key agreement
// ---------------------------------------------------------------------------

const CONTENT_ENCRYPTION = {
  A128GCM: Aead.aes128Gcm,
  A256GCM: Aead.aes256Gcm,
} as const;

/** The content encryptions a response may use, for `encrypted_response_enc_values_supported`. */
export const CONTENT_ENCRYPTIONS = ["A128GCM", "A256GCM"] as const;

/** The protected header of a response; a header asking for more (`zip`, `crit`) is refused. */
const JweHeader = Schema.fromJsonString(
  Schema.Struct({
    alg: Schema.Literal("ECDH-ES"),
    enc: Schema.Literals(CONTENT_ENCRYPTIONS),
    epk: Schema.Struct({
      kty: Schema.Literal("EC"),
      crv: Schema.Literal("P-256"),
      x: Schema.Uint8ArrayFromBase64Url,
      y: Schema.Uint8ArrayFromBase64Url,
    }),
    apu: Schema.optionalKey(Schema.Uint8ArrayFromBase64Url),
    apv: Schema.optionalKey(Schema.Uint8ArrayFromBase64Url),
    zip: Schema.optionalKey(Schema.Never),
    crit: Schema.optionalKey(Schema.Never),
  }),
);
const decodeHeader = Schema.decodeUnknownEffect(JweHeader);

const lengthPrefixed = (value: Uint8Array) => concat([bigEndian(value.length, 4), value]);

/** NIST SP 800-56A Concat KDF as RFC 7518 §4.6.2 fixes it; one SHA-256 round covers both encryptions. */
const concatKdf = (
  secret: Uint8Array,
  options: {
    readonly algorithm: string;
    readonly apu: Uint8Array;
    readonly apv: Uint8Array;
    readonly keyLength: number;
  },
) =>
  Digest.Digest.use((digest) =>
    Effect.map(
      digest.digest(
        Digest.sha256,
        concat([
          bigEndian(1, 4),
          secret,
          lengthPrefixed(ascii(options.algorithm)),
          lengthPrefixed(options.apu),
          lengthPrefixed(options.apv),
          bigEndian(options.keyLength * 8, 4),
        ]),
      ),
      (derived) => derived.slice(0, options.keyLength),
    ),
  );

const EMPTY = new Uint8Array();

/** The plaintext of a compact JWE encrypted to `key`. */
export const decryptJwe = (
  jwe: string,
  key: EncryptionKey,
): Effect.Effect<Uint8Array, DigitalCredentialError, Services> =>
  Effect.gen(function* () {
    const [protectedHeader, encryptedKey, iv, ciphertext, tag, ...rest] = jwe.split(".");
    if (
      protectedHeader === undefined ||
      encryptedKey !== "" ||
      iv === undefined ||
      ciphertext === undefined ||
      tag === undefined ||
      Array.isReadonlyArrayNonEmpty(rest)
    ) {
      return yield* refused();
    }
    const header = yield* decodeHeader(
      yield* Effect.fromResult(Base64Url.decodeString(protectedHeader)),
    );
    const algorithm = CONTENT_ENCRYPTION[header.enc];
    const secret = yield* sharedSecret(key, uncompressedPoint(header.epk.x, header.epk.y));
    const contentKey = yield* concatKdf(secret, {
      algorithm: header.enc,
      apu: header.apu ?? EMPTY,
      apv: header.apv ?? EMPTY,
      keyLength: algorithm.keyLength,
    });
    const parts = yield* Effect.fromResult(
      Result.all([Base64Url.decode(ciphertext), Base64Url.decode(tag), Base64Url.decode(iv)]),
    );
    if (parts[1].length !== 16) return yield* refused();
    return yield* openGcm(algorithm, contentKey, concat([parts[0], parts[1]]), {
      nonce: parts[2],
      aad: ascii(protectedHeader),
    });
  }).pipe(Effect.mapError(refused));

// ---------------------------------------------------------------------------
// HPKE: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode
// ---------------------------------------------------------------------------

const KEM_SUITE = concat([ascii("KEM"), bigEndian(0x0010, 2)]);
const HPKE_SUITE = concat([
  ascii("HPKE"),
  bigEndian(0x0010, 2),
  bigEndian(0x0001, 2),
  bigEndian(0x0001, 2),
]);
const HASH_LENGTH = 32;
/** HMAC pads its key with zeros, so this is RFC 5869's empty salt. */
const NO_SALT = new Uint8Array(HASH_LENGTH);

const hmac = (key: Uint8Array, data: Uint8Array) =>
  Mac.Mac.use((mac) =>
    Effect.flatMap(Mac.key(Mac.hmacSha256, key), (value) => mac.sign(value, data)),
  );

const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
  hmac(salt, concat([ascii("HPKE-v1"), suite, ascii(label), ikm]));

/** `LabeledExpand` for at most one hash of output, which is all these suites ask for. */
const labeledExpand = (
  suite: Uint8Array,
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
) =>
  Effect.map(
    hmac(
      prk,
      concat([bigEndian(length, 2), ascii("HPKE-v1"), suite, ascii(label), info, Uint8Array.of(1)]),
    ),
    (output) => output.slice(0, length),
  );

/** Open the single message `ciphertext` sealed to `key` with encapsulated key `enc` and no associated data. */
export const openHpke = (
  sealed: { readonly enc: Uint8Array; readonly ciphertext: Uint8Array },
  key: EncryptionKey,
  info: Uint8Array,
): Effect.Effect<Uint8Array, DigitalCredentialError, Services> =>
  Effect.gen(function* () {
    const dh = yield* sharedSecret(key, sealed.enc);
    const eaePrk = yield* labeledExtract(KEM_SUITE, NO_SALT, "eae_prk", dh);
    const secret = yield* labeledExpand(
      KEM_SUITE,
      eaePrk,
      "shared_secret",
      concat([sealed.enc, key.publicKey]),
      HASH_LENGTH,
    );
    const pskIdHash = yield* labeledExtract(HPKE_SUITE, NO_SALT, "psk_id_hash", EMPTY);
    const infoHash = yield* labeledExtract(HPKE_SUITE, NO_SALT, "info_hash", info);
    const context = concat([Uint8Array.of(0), pskIdHash, infoHash]);
    const prk = yield* labeledExtract(HPKE_SUITE, secret, "secret", EMPTY);
    const contentKey = yield* labeledExpand(HPKE_SUITE, prk, "key", context, 16);
    const nonce = yield* labeledExpand(HPKE_SUITE, prk, "base_nonce", context, 12);
    return yield* openGcm(Aead.aes128Gcm, contentKey, sealed.ciphertext, { nonce, aad: EMPTY });
  }).pipe(Effect.mapError(refused));

const decodeJson = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.JsonObject));

/** `plaintext` read as a JSON object. */
export const jsonObject = (plaintext: Uint8Array): Option.Option<Types.JsonObject> =>
  decodeJson(new TextDecoder().decode(plaintext));
