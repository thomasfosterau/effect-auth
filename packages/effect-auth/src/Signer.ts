/**
 * The seam every JWS the library issues is signed through: JWT access tokens
 * and OIDC `id_token`s ({@link Jwt.JwtService}). The default keeps keys in the
 * `JwtKeyStore`, sealed at rest, and signs in process; a {@link Signer} backed
 * by a KMS or HSM keeps the private keys there, so they never enter the
 * process (SP 800-53 SC-12).
 *
 * @since 0.13.0
 */
import * as DateTime from "effect/DateTime";
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Signature } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import type { Jwk } from "effect/jose";
import type * as Errors from "./Errors.ts";
import type * as Types from "./Types.ts";

/**
 * A signer refused or could not sign: an unknown key id, a key the signer
 * will not use, or a signature in the wrong form. An infrastructure fault
 * (the KMS is unreachable) is an `AuthError` instead.
 *
 * @since 0.13.0
 */
export class SignerError extends Schema.TaggedError<
  SignerError,
  { readonly brand: unique symbol }
>()("SignerError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/**
 * A key a {@link Signer} holds, by its public half.
 *
 * @since 0.13.0
 */
export interface SignerKey {
  /** The key id, written as the JWS `kid` and published in the JWKS. */
  readonly id: string;
  /** The JWS algorithm the key signs with. */
  readonly algorithm: Jwk.AsymmetricAlgorithm;
  /** The public key. */
  readonly publicKey: Jwk.PublicJwk;
  /**
   * When the key stopped signing. A retired key still verifies until
   * the last token it signed has expired; omitted means it is not retired.
   */
  readonly retiredAt?: DateTime.Utc;
}

/**
 * Signs JWS signing inputs with keys it holds. Implement it over a KMS or HSM
 * (AWS KMS `Sign`, Google Cloud KMS `asymmetricSign`, a PKCS#11 session) to
 * keep the private keys out of the process; the library then sees only key
 * ids, public keys and signatures.
 *
 * @since 0.13.0
 */
export class Signer extends Context.Service<
  Signer,
  {
    /** The key new signatures are made with. */
    readonly activeKey: Effect.Effect<SignerKey, SignerError | Errors.AuthError>;
    /**
     * Every key whose signatures may still be in circulation: the active key
     * and each retired one, with its `retiredAt`. The verifier and the JWKS
     * drop a retired key once the tokens it signed have expired.
     */
    readonly keys: Effect.Effect<ReadonlyArray<SignerKey>, SignerError | Errors.AuthError>;
    /**
     * Sign `data` (the JWS signing input) with the key `keyId`, answering the
     * signature as JWS carries it (RFC 7518 §3): for ECDSA the raw `r || s`
     * pair, never the DER a KMS usually returns (convert with
     * {@link ecdsaDerToJose}).
     */
    readonly sign: (
      keyId: string,
      data: Uint8Array,
    ) => Effect.Effect<Uint8Array, SignerError | Errors.AuthError>;
    /**
     * Make a new key the active one and retire the key that was active. A
     * signer whose keys rotate elsewhere (in the KMS) fails with
     * {@link SignerError}.
     */
    readonly rotate: Effect.Effect<SignerKey, SignerError | Errors.AuthError>;
  }
>()("@effect-auth/Signer") {}

/**
 * The JWKS entry for `key`: its public JWK with `kid`, `alg` and `use: "sig"`.
 *
 * @since 0.13.0
 */
export const publicJwk = (key: SignerKey): Jwk.PublicJwk => ({
  ...key.publicKey,
  kid: key.id,
  alg: key.algorithm,
  use: "sig",
});

const encoder = new TextEncoder();
const encodeJson = Schema.encodeEffect(Schema.fromJsonString(Schema.Json));

/**
 * Sign `payload` as a compact JWS under `key`, through `signer`. The
 * protected header is `{ alg, kid, typ? }`.
 *
 * @since 0.13.0
 */
export const signCompact = (
  signer: typeof Signer.Service,
  key: SignerKey,
  payload: Types.JsonObject,
  typ?: string,
): Effect.Effect<string, SignerError | Errors.AuthError> =>
  Effect.gen(function* () {
    const header = { alg: key.algorithm, kid: key.id, ...(typ !== undefined && { typ }) };
    const encode = (value: Schema.Json) =>
      Effect.map(encodeJson(value), (json) => Base64Url.encode(encoder.encode(json)));
    const signingInput = `${yield* encode(header)}.${yield* encode(payload)}`;
    const signature = yield* signer.sign(key.id, encoder.encode(signingInput));

    return `${signingInput}.${Base64Url.encode(signature)}`;
  }).pipe(
    Effect.catchTag("SchemaError", (cause) =>
      Effect.fail(new SignerError({ message: "The JWS header or payload is not JSON", cause })),
    ),
  );

/** The byte length of each of `r` and `s` for each ECDSA algorithm. */
const ECDSA_COORDINATE_BYTES: Partial<Record<Jwk.AsymmetricAlgorithm, number>> = {
  ES256: 32,
  ES384: 48,
  ES512: 66,
};

/** One DER INTEGER at `offset`: its content bytes and the offset after it. */
const readInteger = (
  der: Uint8Array,
  offset: number,
): Option.Option<{ readonly value: Uint8Array; readonly next: number }> => {
  const length = der[offset + 1];
  const start = offset + 2;
  return der[offset] === 0x02 &&
    length !== undefined &&
    length <= 0x7f &&
    start + length <= der.length
    ? Option.some({ value: der.subarray(start, start + length), next: start + length })
    : Option.none();
};

/** `value` as an unsigned big-endian integer of exactly `size` bytes. */
const fixedWidth = (value: Uint8Array, size: number): Option.Option<Uint8Array> => {
  const leadingZeros = Array.findFirstIndex(value, (byte) => byte !== 0);
  const trimmed = value.subarray(Option.getOrElse(leadingZeros, () => value.length));
  if (trimmed.length > size) return Option.none();
  const out = new Uint8Array(size);
  out.set(trimmed, size - trimmed.length);
  return Option.some(out);
};

/** The `r || s` a DER `ECDSA-Sig-Value` holds, at `size` bytes each. */
const parseEcdsaDer = (der: Uint8Array, size: number): Option.Option<Uint8Array> => {
  // A SEQUENCE, with a long-form length only for ES512.
  const lengthByte = der[1];
  if (lengthByte === undefined) return Option.none();
  const longForm = lengthByte === 0x81;
  const bodyStart = longForm ? 3 : 2;
  const bodyLength = longForm ? der[2] : lengthByte;
  if (
    bodyLength === undefined ||
    der[0] !== 0x30 ||
    lengthByte > 0x81 ||
    bodyStart + bodyLength !== der.length
  ) {
    return Option.none();
  }
  return Option.gen(function* () {
    const firstInteger = yield* readInteger(der, bodyStart);
    const secondInteger = yield* readInteger(der, firstInteger.next);
    if (secondInteger.next !== der.length) return yield* Option.none();
    const out = new Uint8Array(size * 2);
    out.set(yield* fixedWidth(firstInteger.value, size), 0);
    out.set(yield* fixedWidth(secondInteger.value, size), size);

    return out;
  });
};

/**
 * Convert a DER `ECDSA-Sig-Value` (what AWS KMS, Google Cloud KMS and most
 * PKCS#11 modules return) to the JWS form, `r || s` at the curve's width.
 * Fails with {@link SignerError} on anything that is not one.
 *
 * @since 0.13.0
 */
export const ecdsaDerToJose = (
  der: Uint8Array,
  algorithm: Jwk.AsymmetricAlgorithm,
): Effect.Effect<Uint8Array, SignerError> =>
  Effect.mapError(
    Effect.fromOption(
      Option.flatMap(Option.fromNullishOr(ECDSA_COORDINATE_BYTES[algorithm]), (size) =>
        parseEcdsaDer(der, size),
      ),
    ),
    () => new SignerError({ message: `Not a DER ECDSA signature for ${algorithm}` }),
  );

/**
 * A {@link Signer} over private keys already imported in this process, with
 * one active key and no rotation: for tests, and for a key a secret manager
 * hands over at startup. Prefer a KMS-backed signer where the key may not
 * leave the module.
 *
 * @since 0.13.0
 */
export const fromPrivateKeys = (
  keys: ReadonlyArray<{
    readonly key: SignerKey;
    readonly privateKey: Jwk.PrivateKey;
  }>,
): Effect.Effect<typeof Signer.Service, SignerError, Signature.Signature> =>
  Effect.gen(function* () {
    const signature = yield* Signature.Signature;
    const active = Array.findFirst(keys, (entry) => entry.key.retiredAt === undefined);
    if (Option.isNone(active)) {
      return yield* new SignerError({ message: "No key that is not retired" });
    }

    return Signer.of({
      activeKey: Effect.succeed(active.value.key),
      keys: Effect.succeed(Array.map(keys, (entry) => entry.key)),
      sign: (keyId, data) =>
        Option.match(
          Array.findFirst(keys, (entry) => entry.key.id === keyId),
          {
            onNone: () => Effect.fail(new SignerError({ message: "Unknown signing key" })),
            onSome: (entry) =>
              signature
                .sign(entry.privateKey.key, data)
                .pipe(
                  Effect.mapError(
                    (cause) => new SignerError({ message: "Failed to sign with the key", cause }),
                  ),
                ),
          },
        ),
      rotate: Effect.fail(new SignerError({ message: "This signer does not rotate its keys" })),
    });
  });
