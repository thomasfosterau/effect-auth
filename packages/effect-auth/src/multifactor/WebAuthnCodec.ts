/**
 * WebAuthn wire-format decoding (CBOR, `clientDataJSON`, authenticator data,
 * attestation objects, COSE keys), so the core needs only `effect`. It keeps
 * the validation rules and messages of the library it replaced. Signatures are
 * verified elsewhere, against the stored SPKI key. Every parser returns a
 * `Result` and never throws.
 *
 * @module webauthn-codec
 */

import * as Match from "effect/Match";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { timingSafeEqualBytes } from "../TokenHash.ts";

// ---------------------------------------------------------------------------
// CBOR (RFC 8949) — the definite-length subset WebAuthn uses
// ---------------------------------------------------------------------------

/** A decoded CBOR map. Integer keys are stringified (`-1` → `"-1"`). */
export type CBORMap = ReadonlyMap<string, CBORValue>;

/** Any value the decoder can produce. */
export type CBORValue =
  | number
  | bigint
  | string
  | Uint8Array
  | boolean
  | null
  | undefined
  | readonly CBORValue[]
  | CBORMap;

/** The failure for any input this decoder rejects. */
export class CBORParseError extends Schema.TaggedError<
  CBORParseError,
  { readonly brand: unique symbol }
>()("CBORParseError", {
  message: Schema.String,
}) {
  /** This error with its decoder's prefix on `message`. */
  static withDetail(message: string): CBORParseError {
    return new CBORParseError({ message: `Failed to decode CBOR: ${message}` });
  }
}

/**
 * The failure of the {@link COSEPublicKey} accessors, {@link decodeCOSEPublicKey}
 * and the base64url decoder for input they reject.
 */
export class CodecError extends Schema.TaggedError<CodecError, { readonly brand: unique symbol }>()(
  "CodecError",
  {
    message: Schema.String,
  },
) {}

/** A decoded value and the offset just past it. */
type Decoded<A> = Result.Result<readonly [A, number], CBORParseError>;

const cborFailure = (message: string): Result.Result<never, CBORParseError> =>
  Result.fail(CBORParseError.withDetail(message));

/** The indices `0, 1, …, count - 1` (empty when `count` is 0). */
const indices = (count: number): ReadonlyArray<number> =>
  globalThis.Array.from({ length: count }, (_, index) => index);

/** Big-endian unsigned integer from bytes. */
const bigIntFromBytes = (bytes: Uint8Array): bigint =>
  Array.reduce(bytes, 0n, (value, byte) => (value << 8n) | BigInt(byte));

/**
 * Maximum nesting depth. CTAP2 attestation objects nest at most three levels
 * (`attestationObject` → `attStmt` → `x5c` → certificate), so four is ample
 * and bounds the work a hostile authenticator response can cause.
 */
const MAX_CBOR_DEPTH = 4;

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE = BigInt(Number.MIN_SAFE_INTEGER);

/** Integers become `number` when exactly representable, `bigint` otherwise. */
const narrowInteger = (value: bigint): number | bigint =>
  value <= MAX_SAFE && value >= MIN_SAFE ? Number(value) : value;

const utf8 = new TextDecoder("utf-8", { fatal: true });

/** The byte size of the argument each additional-information value 24–27 names. */
const argumentSize = (additionalInformation: number): number =>
  additionalInformation === 24
    ? 1
    : additionalInformation === 25
      ? 2
      : additionalInformation === 26
        ? 4
        : additionalInformation === 27
          ? 8
          : 0;

/** Read the argument that follows a CBOR head byte. */
const readArgument = (
  data: Uint8Array,
  offset: number,
  additionalInformation: number,
): Decoded<bigint> => {
  if (additionalInformation < 24) {
    return Result.succeed([BigInt(additionalInformation), offset + 1]);
  }
  const size = argumentSize(additionalInformation);
  // 28–30 are reserved; 31 is the indefinite-length form, which CTAP2
  // canonical CBOR forbids.
  if (size === 0) return cborFailure("Unsupported or reserved additional information");
  if (data.byteLength < offset + 1 + size) return cborFailure("Insufficient bytes");
  return Result.succeed([
    bigIntFromBytes(data.subarray(offset + 1, offset + 1 + size)),
    offset + 1 + size,
  ]);
};

/** Read a definite length/count argument as a bounded JS number. */
const readLength = (
  data: Uint8Array,
  offset: number,
  additionalInformation: number,
): Decoded<number> =>
  Result.flatMap(readArgument(data, offset, additionalInformation), ([raw, next]) =>
    // Every length/count is bounded by the input: a byte string needs that
    // many bytes, and an array/map needs at least one byte per item.
    raw > BigInt(data.byteLength)
      ? cborFailure("Insufficient bytes")
      : Result.succeed([Number(raw), next] as const),
  );

/**
 * Decode `count` items from `start`, handing each to `accept`. A fold rather
 * than recursion, so a hostile count cannot exhaust the stack; once an item
 * fails, the remaining steps pass the failure on.
 */
const decodeItems = (
  data: Uint8Array,
  start: number,
  count: number,
  depth: number,
  accept: (value: CBORValue, next: number) => Result.Result<number, CBORParseError>,
): Result.Result<number, CBORParseError> =>
  Array.reduce(indices(count), succeedAt(start), (cursor) =>
    Result.isFailure(cursor)
      ? cursor
      : Result.flatMap(decodeItem(data, cursor.success, depth + 1), ([value, next]) =>
          accept(value, next),
        ),
  );

const succeedAt = (offset: number): Result.Result<number, CBORParseError> => Result.succeed(offset);

/** A map key as the decoder stores it: text as is, integers stringified. */
const mapKey = (key: CBORValue): Result.Result<string, CBORParseError> =>
  Predicate.isString(key)
    ? Result.succeed(key)
    : Predicate.isNumber(key) || Predicate.isBigInt(key)
      ? Result.succeed(key.toString())
      : cborFailure("Unsupported map key type");

const decodeString = (
  data: Uint8Array,
  offset: number,
  majorType: number,
  additionalInformation: number,
): Decoded<CBORValue> =>
  Result.flatMap(
    readLength(data, offset, additionalInformation),
    ([length, start]): Decoded<CBORValue> => {
      if (data.byteLength < start + length) return cborFailure("Insufficient bytes");
      const bytes = data.slice(start, start + length);
      if (majorType === 2) return Result.succeed([bytes, start + length] as const);
      return Result.mapBoth(
        Result.try(() => utf8.decode(bytes)),
        {
          onFailure: () => CBORParseError.withDetail("Invalid UTF-8 text string"),
          onSuccess: (text) => [text, start + length] as const,
        },
      );
    },
  );

const decodeArray = (
  data: Uint8Array,
  offset: number,
  additionalInformation: number,
  depth: number,
): Decoded<CBORValue> =>
  Result.flatMap(readLength(data, offset, additionalInformation), ([count, start]) => {
    const elements: CBORValue[] = [];
    return Result.map(
      decodeItems(data, start, count, depth, (element, next) => {
        elements.push(element);
        return Result.succeed(next);
      }),
      (end) => [elements, end] as const,
    );
  });

const decodeMap = (
  data: Uint8Array,
  offset: number,
  additionalInformation: number,
  depth: number,
): Decoded<CBORValue> =>
  Result.flatMap(readLength(data, offset, additionalInformation), ([count, start]) => {
    // A native `Map`: `CBORMap` is a public `ReadonlyMap`, and callers
    // recognise a decoded map with `instanceof Map`.
    const entries = new Map<string, CBORValue>();
    return Result.map(
      decodeItems(data, start, count, depth, (key, afterKey) =>
        Result.flatMap(mapKey(key), (name) => {
          if (entries.has(name)) return cborFailure("Duplicate map key");
          return Result.map(decodeItem(data, afterKey, depth + 1), ([value, afterValue]) => {
            entries.set(name, value);
            return afterValue;
          });
        }),
      ),
      (end) => [entries, end] as const,
    );
  });

/** A simple value (major type 7): only `false`, `true`, `null` and `undefined`. */
const decodeSimple = (offset: number, additionalInformation: number): Decoded<CBORValue> =>
  additionalInformation === 20
    ? Result.succeed([false, offset + 1])
    : additionalInformation === 21
      ? Result.succeed([true, offset + 1])
      : additionalInformation === 22
        ? Result.succeed([null, offset + 1])
        : additionalInformation === 23
          ? Result.succeed([undefined, offset + 1])
          : cborFailure("Unsupported simple value, float, or break");

/** Decode one CBOR data item at `offset`. */
const decodeItem = (data: Uint8Array, offset: number, depth: number): Decoded<CBORValue> => {
  if (depth > MAX_CBOR_DEPTH) return cborFailure("Maximum depth exceeded");
  // `offset` is a non-negative integer, so this is `data.byteLength < offset + 1`.
  const head = data[offset];
  if (head === undefined) return cborFailure("Insufficient bytes");

  const majorType = head >> 5;
  const additionalInformation = head & 0x1f;

  return Match.value(majorType).pipe(
    Match.withReturnType<Decoded<CBORValue>>(),
    Match.when(0, () =>
      Result.map(
        readArgument(data, offset, additionalInformation),
        ([value, next]) => [narrowInteger(value), next] as const,
      ),
    ),
    Match.when(1, () =>
      Result.map(
        readArgument(data, offset, additionalInformation),
        ([value, next]) => [narrowInteger(-1n - value), next] as const,
      ),
    ),
    Match.whenOr(2, 3, () => decodeString(data, offset, majorType, additionalInformation)),
    Match.when(4, () => decodeArray(data, offset, additionalInformation, depth)),
    Match.when(5, () => decodeMap(data, offset, additionalInformation, depth)),
    // Tagged value — the tag itself carries no meaning for WebAuthn, so the
    // tagged value is returned directly.
    Match.when(6, () =>
      Result.flatMap(readArgument(data, offset, additionalInformation), ([, start]) =>
        decodeItem(data, start, depth + 1),
      ),
    ),
    Match.orElse(() => decodeSimple(offset, additionalInformation)),
  );
};

/**
 * Decode a single CBOR data item, with the number of bytes consumed. Trailing
 * bytes are permitted (attested credential data is followed by optional
 * extensions).
 */
export const decodeCBOR = (
  data: Uint8Array,
): Result.Result<readonly [CBORValue, number], CBORParseError> => decodeItem(data, 0, 0);

/**
 * Decode a single CBOR data item, rejecting any trailing bytes, nested at most
 * `maxDepth` levels (an mdoc nests deeper than WebAuthn's structures).
 */
export const decodeCBORNoLeftoverBytes = (
  data: Uint8Array,
  maxDepth: number = MAX_CBOR_DEPTH,
): Result.Result<CBORValue, CBORParseError> =>
  Result.flatMap(decodeItem(data, 0, MAX_CBOR_DEPTH - maxDepth), ([value, size]) =>
    size === data.byteLength
      ? Result.succeed(value)
      : cborFailure(`${data.byteLength - size} leftover bytes`),
  );

// ---------------------------------------------------------------------------
// COSE public keys (RFC 8152)
// ---------------------------------------------------------------------------

/** COSE algorithm identifier for ECDSA w/ SHA-256 (P-256). */
export const coseAlgorithmES256 = -7;
/** COSE algorithm identifier for EdDSA (Ed25519). */
export const coseAlgorithmEdDSA = -8;
/** COSE algorithm identifier for RSASSA-PKCS1-v1_5 w/ SHA-256. */
export const coseAlgorithmRS256 = -257;
/** COSE algorithm identifier for ML-DSA-44 (RFC 9964), a post-quantum signature. */
export const coseAlgorithmMLDSA44 = -48;
/** COSE algorithm identifier for ML-DSA-65 (RFC 9964), a post-quantum signature. */
export const coseAlgorithmMLDSA65 = -49;
/** COSE algorithm identifier for ML-DSA-87 (RFC 9964), a post-quantum signature. */
export const coseAlgorithmMLDSA87 = -50;
/** COSE elliptic curve identifier (`crv`) for P-256, the only curve ES256 signs on. */
export const coseEllipticCurveP256 = 1;

/** The FIPS 204 public key size of each ML-DSA COSE algorithm, in bytes. */
const ML_DSA_PUBLIC_KEY_BYTES: ReadonlyMap<number, number> = new Map([
  [coseAlgorithmMLDSA44, 1312],
  [coseAlgorithmMLDSA65, 1952],
  [coseAlgorithmMLDSA87, 2592],
]);

/** COSE key types (`kty`), as their registered integer values. */
const COSEKeyType = {
  OKP: 1,
  EC2: 2,
  RSA: 3,
  Symmetric: 4,
  AKP: 7,
} as const;

/** An EC2 (elliptic curve) COSE public key. */
export interface COSEEC2PublicKey {
  readonly curve: number;
  readonly x: bigint;
  readonly y: bigint;
}

/** An RSA COSE public key. */
export interface COSERSAPublicKey {
  readonly n: bigint;
  readonly e: bigint;
}

/** An OKP (octet key pair) COSE public key. */
export interface COSEOKPPublicKey {
  readonly curve: number;
  readonly x: Uint8Array;
}

/** An AKP (algorithm key pair, RFC 9964) COSE public key: an ML-DSA public key. */
export interface COSEAKPPublicKey {
  readonly algorithm: number;
  /** The raw FIPS 204 public key. */
  readonly pub: Uint8Array;
}

const codecFailure = (message: string): Result.Result<never, CodecError> =>
  Result.fail(new CodecError({ message }));

/** A byte string parameter, of exactly `size` bytes when `size` is given. */
const byteParameter = (
  value: CBORValue,
  name: string,
  size?: number,
): Result.Result<Uint8Array, CodecError> =>
  value instanceof Uint8Array && (size === undefined || value.byteLength === size)
    ? Result.succeed(value)
    : codecFailure(`Invalid or missing parameter '${name}'`);

/** A number parameter. */
const numberParameter = (value: CBORValue, name: string): Result.Result<number, CodecError> =>
  Predicate.isNumber(value)
    ? Result.succeed(value)
    : codecFailure(`Invalid or missing parameter '${name}'`);

/** The `kty` parameter (label 1). */
const keyType = (decoded: CBORMap): Result.Result<number, CodecError> =>
  Result.flatMap(numberParameter(decoded.get("1"), "kty"), (value) =>
    value < 1 || value > 7 || !Number.isInteger(value)
      ? codecFailure(`Unknown 'kty' value '${value}'`)
      : Result.succeed(value),
  );

/** The `kty` parameter, which must be `expected`. */
const requireKeyType = (
  decoded: CBORMap,
  expected: number,
  message: string,
): Result.Result<void, CodecError> =>
  Result.flatMap(keyType(decoded), (type) =>
    type === expected ? Result.void : codecFailure(message),
  );

/** The `alg` parameter (label 3). */
const keyAlgorithm = (decoded: CBORMap): Result.Result<number, CodecError> =>
  numberParameter(decoded.get("3"), "alg");

const ec2Key = (decoded: CBORMap): Result.Result<COSEEC2PublicKey, CodecError> =>
  Result.gen(function* () {
    yield* requireKeyType(decoded, COSEKeyType.EC2, "Expected an elliptic curve public key");
    const curve = yield* numberParameter(decoded.get("-1"), "crv");
    const firstBytes = yield* byteParameter(decoded.get("-2"), "x", 32);
    const secondBytes = yield* byteParameter(decoded.get("-3"), "y", 32);

    return { curve, x: bigIntFromBytes(firstBytes), y: bigIntFromBytes(secondBytes) };
  });

const rsaKey = (decoded: CBORMap): Result.Result<COSERSAPublicKey, CodecError> =>
  Result.gen(function* () {
    yield* requireKeyType(decoded, COSEKeyType.RSA, "Expected an RSA public key");
    const firstBytes = yield* byteParameter(decoded.get("-1"), "n", 256);
    const secondBytes = yield* byteParameter(decoded.get("-2"), "e", 3);

    return { n: bigIntFromBytes(firstBytes), e: bigIntFromBytes(secondBytes) };
  });

const okpKey = (decoded: CBORMap): Result.Result<COSEOKPPublicKey, CodecError> =>
  Result.gen(function* () {
    yield* requireKeyType(decoded, COSEKeyType.OKP, "Expected an octet key pair public key");
    const curve = yield* numberParameter(decoded.get("-1"), "curve");
    const bytes = yield* byteParameter(decoded.get("-2"), "x");
    if (decoded.has("-4")) return yield* codecFailure("Unexpected parameter 'd'");

    return { curve, x: bytes };
  });

const akpKey = (decoded: CBORMap): Result.Result<COSEAKPPublicKey, CodecError> =>
  Result.gen(function* () {
    yield* requireKeyType(decoded, COSEKeyType.AKP, "Expected an algorithm key pair public key");
    const algorithm = yield* keyAlgorithm(decoded);
    const size = ML_DSA_PUBLIC_KEY_BYTES.get(algorithm);
    if (size === undefined) {
      return yield* codecFailure(`Unsupported AKP algorithm '${algorithm}'`);
    }
    const pub = yield* byteParameter(decoded.get("-1"), "pub", size);
    if (decoded.has("-2")) return yield* codecFailure("Unexpected parameter 'priv'");

    return { algorithm, pub };
  });

/**
 * A COSE_Key map, validated lazily: each accessor checks only the parameters
 * that key type requires and fails otherwise.
 */
export class COSEPublicKey {
  constructor(private readonly decoded: CBORMap) {}

  /** The `kty` parameter (label 1). */
  type(): Result.Result<number, CodecError> {
    return keyType(this.decoded);
  }

  /** Whether an `alg` parameter (label 3) is present and well-formed. */
  isAlgorithmDefined(): Result.Result<boolean, CodecError> {
    if (!this.decoded.has("3")) return Result.succeed(false);
    return Predicate.isNumber(this.decoded.get("3"))
      ? Result.succeed(true)
      : codecFailure("Invalid parameter 'alg'");
  }

  /** The `alg` parameter (label 3), e.g. {@link coseAlgorithmES256}. */
  algorithm(): Result.Result<number, CodecError> {
    return keyAlgorithm(this.decoded);
  }

  /** Interpret the key as an EC2 (P-256) public key. */
  ec2(): Result.Result<COSEEC2PublicKey, CodecError> {
    return ec2Key(this.decoded);
  }

  /** Interpret the key as a 2048-bit RSA public key. */
  rsa(): Result.Result<COSERSAPublicKey, CodecError> {
    return rsaKey(this.decoded);
  }

  /** Interpret the key as an OKP (Ed25519) public key. */
  okp(): Result.Result<COSEOKPPublicKey, CodecError> {
    return okpKey(this.decoded);
  }

  /**
   * Interpret the key as an AKP (ML-DSA) public key: `alg` must name an
   * ML-DSA algorithm and `pub` (label -1) must be its FIPS 204 size. A key
   * carrying private material (`priv`, label -2) is refused.
   */
  akp(): Result.Result<COSEAKPPublicKey, CodecError> {
    return akpKey(this.decoded);
  }
}

/**
 * Decode a COSE_Key from the head of `data`, with the number of bytes consumed
 * (attested credential data may be followed by extensions).
 */
export const decodeCOSEPublicKey = (
  data: Uint8Array,
): Result.Result<readonly [COSEPublicKey, number], CodecError> =>
  Result.match(decodeCBOR(data), {
    onFailure: () => codecFailure("Failed to decode CBOR"),
    onSuccess: ([decoded, size]) =>
      decoded instanceof Map
        ? Result.succeed([new COSEPublicKey(decoded), size] as const)
        : codecFailure("Invalid CBOR map"),
  });

// ---------------------------------------------------------------------------
// clientDataJSON
// ---------------------------------------------------------------------------

/** The `type` member of `clientDataJSON`. */
export const ClientDataType = {
  Get: 0,
  Create: 1,
} as const;

/** The `type` member of `clientDataJSON`, as a value. */
export type ClientDataType = (typeof ClientDataType)[keyof typeof ClientDataType];

/** The `status` member of `clientDataJSON.tokenBinding`. */
const TokenBindingStatus = {
  Supported: 0,
  Present: 1,
} as const;

/** The `status` member of `clientDataJSON.tokenBinding`, as a value. */
export type TokenBindingStatus = (typeof TokenBindingStatus)[keyof typeof TokenBindingStatus];

/** Token-binding information, when the client supplies it. */
export interface TokenBinding {
  readonly id: Uint8Array;
  readonly status: TokenBindingStatus;
}

/** A parsed and validated `clientDataJSON`. */
export interface ClientData {
  readonly type: ClientDataType;
  readonly challenge: Uint8Array;
  readonly origin: string;
  readonly crossOrigin: boolean;
  readonly tokenBinding: Option.Option<TokenBinding>;
}

/** The failure when `clientDataJSON` is missing required members or malformed. */
export class ClientDataParseError extends Schema.TaggedError<
  ClientDataParseError,
  { readonly brand: unique symbol }
>()("ClientDataParseError", {
  message: Schema.String,
}) {
  /** This error with its decoder's prefix on `message`. */
  static withDetail(message: string): ClientDataParseError {
    return new ClientDataParseError({ message: `Failed to parse client data: ${message}` });
  }
}

const clientDataFailure = (message: string): Result.Result<never, ClientDataParseError> =>
  Result.fail(ClientDataParseError.withDetail(message));

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** The value of one group of up to four base64url sextets, and how many whole bytes it holds. */
const sextetGroup = (group: ReadonlyArray<number>) => {
  const value = Array.reduce(group, 0, (acc, sextet) => acc * 64 + sextet);
  const byteCount = Math.floor((group.length * 6) / 8);
  return { value, byteCount, spareBits: group.length * 6 - byteCount * 8 };
};

/**
 * Strict base64url decode, tolerating (but not requiring) `=` padding. Fails
 * on any character outside the base64url alphabet, so a malformed challenge
 * is rejected rather than silently truncated the way
 * `Buffer.from(s, "base64")` would.
 */
const decodeBase64urlIgnorePadding = (encoded: string): Result.Result<Uint8Array, CodecError> => {
  const body = encoded.replace(/=+$/u, "");
  if (encoded.length - body.length > 2) return codecFailure("Invalid padding");
  if (body.length % 4 === 1) return codecFailure("Invalid length");

  // Code points, as `for…of` iterated them; every valid one is a single unit.
  const sextets = Array.map(Array.fromIterable(body), (char) => BASE64URL_ALPHABET.indexOf(char));
  if (Array.some(sextets, (index) => index < 0)) return codecFailure("Invalid character");
  // Each 4 characters are 24 bits, 3 bytes: arithmetic on one number per
  // group, so the work stays linear with no per-bit strings (and no
  // `Arr.chunksOf`, which is quadratic). Only the last group can be short.
  const groupCount = Math.ceil(sextets.length / 4);
  // `Arr.makeBy` makes at least one element, so an empty body is its own case.
  const groups =
    groupCount > 0
      ? Array.makeBy(groupCount, (index) => sextetGroup(sextets.slice(index * 4, index * 4 + 4)))
      : [];
  const last = groups[groupCount - 1];
  // Any bits past the last whole byte must be zero padding.
  if (last !== undefined && last.value % 2 ** last.spareBits !== 0) {
    return codecFailure("Invalid padding bits");
  }
  return Result.succeed(
    Uint8Array.from(
      Array.flatMap(groups, ({ value, byteCount, spareBits }) => {
        const whole = value / 2 ** spareBits;
        return Array.makeBy(
          byteCount,
          (index) => Math.floor(whole / 256 ** (byteCount - 1 - index)) % 256,
        );
      }),
    ),
  );
};

/** `JSON.parse`, as a schema: any JSON value. */
const decodeJsonOption = Schema.decodeUnknownOption(Schema.fromJsonString(Schema.Unknown));

/** Decode a base64url string property, failing with `message` when it is not one. */
const base64urlProperty = (
  value: unknown,
  key: string,
  message: string,
): Result.Result<Uint8Array, ClientDataParseError> => {
  const raw = Predicate.hasProperty(value, key) ? value[key] : undefined;
  if (!Predicate.isString(raw)) return clientDataFailure(message);
  return Result.mapError(decodeBase64urlIgnorePadding(raw), () =>
    ClientDataParseError.withDetail(message),
  );
};

/** The ceremony `type` of the client data. */
const clientDataType = (parsed: unknown): Result.Result<ClientDataType, ClientDataParseError> => {
  const rawType = Predicate.hasProperty(parsed, "type") ? parsed.type : undefined;
  if (rawType === "webauthn.get") return Result.succeed(ClientDataType.Get);
  if (rawType === "webauthn.create") return Result.succeed(ClientDataType.Create);
  return clientDataFailure("Missing or invalid property 'type'");
};

/** The optional `crossOrigin` flag, `false` when absent. */
const clientDataCrossOrigin = (parsed: unknown): Result.Result<boolean, ClientDataParseError> => {
  if (!Predicate.hasProperty(parsed, "crossOrigin")) return Result.succeed(false);
  return Predicate.isBoolean(parsed.crossOrigin)
    ? Result.succeed(parsed.crossOrigin)
    : clientDataFailure("Invalid property 'crossOrigin'");
};

/** The `tokenBinding.status` value. */
const tokenBindingStatus = (
  raw: unknown,
): Result.Result<TokenBindingStatus, ClientDataParseError> => {
  const rawStatus = Predicate.hasProperty(raw, "status") ? raw.status : undefined;
  if (rawStatus === "present") return Result.succeed(TokenBindingStatus.Present);
  if (rawStatus === "supported") return Result.succeed(TokenBindingStatus.Supported);
  return clientDataFailure("Missing or invalid property 'tokenBinding.status'");
};

/** The optional `tokenBinding` member, `None` when absent. */
const clientDataTokenBinding = (
  parsed: unknown,
): Result.Result<Option.Option<TokenBinding>, ClientDataParseError> =>
  Result.gen(function* () {
    if (!Predicate.hasProperty(parsed, "tokenBinding")) return Option.none();
    const raw = parsed.tokenBinding;
    // Any non-null object, arrays included.
    if (!Predicate.isObjectOrArray(raw)) {
      return yield* clientDataFailure("Invalid property 'tokenBinding'");
    }
    const id = yield* base64urlProperty(raw, "id", "Missing or invalid property 'tokenBinding.id'");
    const status = yield* tokenBindingStatus(raw);

    return Option.some({ id, status });
  });

/** Parse and validate the `clientDataJSON` a client returns. */
export const parseClientDataJSON = (
  encoded: Uint8Array,
): Result.Result<ClientData, ClientDataParseError> =>
  Result.gen(function* () {
    const parsed = decodeJsonOption(new TextDecoder().decode(encoded));
    // Any non-null object, arrays included.
    if (Option.isNone(parsed) || !Predicate.isObjectOrArray(parsed.value)) {
      return yield* clientDataFailure("Invalid client data JSON");
    }
    const json = parsed.value;

    const type = yield* clientDataType(json);
    const challenge = yield* base64urlProperty(
      json,
      "challenge",
      "Missing or invalid property 'challenge'",
    );

    const origin = Predicate.hasProperty(json, "origin") ? json.origin : undefined;
    if (!Predicate.isString(origin)) {
      return yield* clientDataFailure("Missing or invalid property 'origin'");
    }

    const crossOrigin = yield* clientDataCrossOrigin(json);
    const tokenBinding = yield* clientDataTokenBinding(json);

    return { type, challenge, origin, crossOrigin, tokenBinding };
  });

// ---------------------------------------------------------------------------
// Authenticator data
// ---------------------------------------------------------------------------

/** Attested credential data, present only on registration responses. */
export interface AttestedCredential {
  readonly authenticatorAAGUID: Uint8Array;
  readonly id: Uint8Array;
  readonly publicKey: COSEPublicKey;
}

/** The failure when authenticator data is truncated or otherwise malformed. */
export class AuthenticatorDataParseError extends Schema.TaggedError<
  AuthenticatorDataParseError,
  { readonly brand: unique symbol }
>()("AuthenticatorDataParseError", {
  message: Schema.String,
}) {
  /** This error with its decoder's prefix on `message`. */
  static withDetail(message: string): AuthenticatorDataParseError {
    return new AuthenticatorDataParseError({
      message: `Failed to parse authenticator data: ${message}`,
    });
  }
}

const authenticatorDataFailure = (
  message: string,
): Result.Result<never, AuthenticatorDataParseError> =>
  Result.fail(AuthenticatorDataParseError.withDetail(message));

/** Parsed authenticator data (WebAuthn §6.1). */
export class AuthenticatorData {
  constructor(
    readonly relyingPartyIdHash: Uint8Array,
    readonly userPresent: boolean,
    readonly userVerified: boolean,
    /** BE (bit 3): the credential may be backed up (a multi-device passkey). */
    readonly backupEligible: boolean,
    /** BS (bit 4): the credential is backed up right now. */
    readonly backupState: boolean,
    readonly signatureCounter: number,
    readonly credential: Option.Option<AttestedCredential>,
    /**
     * The authenticator extension outputs (ED, bit 7), keyed by extension
     * identifier, such as `credProtect`. `None` when the flag is clear.
     */
    readonly extensions: Option.Option<CBORMap> = Option.none(),
  ) {}

  /**
   * Constant-time check that this response was produced for the relying party
   * whose ID hashes to `expected` (the authenticator reports SHA-256 of the RP
   * ID, never the ID itself).
   */
  verifyRelyingPartyIdHash(expected: Uint8Array): boolean {
    return timingSafeEqualBytes(this.relyingPartyIdHash, expected);
  }
}

/** A big-endian view over `data`'s own bytes. Every read below is bounds-checked first. */
const view = (data: Uint8Array): DataView =>
  new DataView(data.buffer, data.byteOffset, data.byteLength);

/**
 * The attested credential data that starts at byte 37 (WebAuthn §6.5.2), and
 * the offset just past it.
 */
const attestedCredentialData = (
  encoded: Uint8Array,
): Result.Result<readonly [AttestedCredential, number], AuthenticatorDataParseError> => {
  if (encoded.byteLength < 37 + 18) {
    return authenticatorDataFailure("Invalid credential data");
  }
  const authenticatorAAGUID = encoded.slice(37, 53);
  const credentialIdLength = view(encoded).getUint16(53);
  if (encoded.byteLength < 37 + 18 + credentialIdLength) {
    return authenticatorDataFailure("Insufficient bytes");
  }
  const id = encoded.slice(55, 55 + credentialIdLength);
  return Result.mapBoth(decodeCOSEPublicKey(encoded.slice(55 + credentialIdLength)), {
    onFailure: () => AuthenticatorDataParseError.withDetail("Failed to parse public key"),
    onSuccess: ([publicKey, size]) =>
      [{ authenticatorAAGUID, id, publicKey }, 55 + credentialIdLength + size] as const,
  });
};

/**
 * The extension outputs from `offset` to the end, which must be exactly one
 * CBOR map with text keys (WebAuthn §6.1, ED); nothing may follow them.
 */
const extensionOutputs = (
  encoded: Uint8Array,
  offset: number,
): Result.Result<CBORMap, AuthenticatorDataParseError> =>
  Result.flatMap(
    Result.mapError(decodeCBORNoLeftoverBytes(encoded.slice(offset)), () =>
      AuthenticatorDataParseError.withDetail("Invalid extension data"),
    ),
    (decoded) =>
      decoded instanceof Map && Array.every([...decoded.keys()], Predicate.isString)
        ? Result.succeed(decoded)
        : authenticatorDataFailure("Invalid extension data"),
  );

/** Parse the authenticator data blob returned by an authenticator. */
export const parseAuthenticatorData = (
  encoded: Uint8Array,
): Result.Result<AuthenticatorData, AuthenticatorDataParseError> => {
  if (encoded.byteLength < 37) return authenticatorDataFailure("Insufficient bytes");
  const flags = view(encoded).getUint8(32);
  const includesAttestedCredentialData = ((flags >> 6) & 0x01) === 1;
  const includesExtensionData = ((flags >> 7) & 0x01) === 1;
  return Result.gen(function* () {
    const [attested, end] = includesAttestedCredentialData
      ? yield* Result.map(
          attestedCredentialData(encoded),
          ([credential, after]) => [Option.some(credential), after] as const,
        )
      : ([Option.none<AttestedCredential>(), 37] as const);
    const extensions = includesExtensionData
      ? Option.some(yield* extensionOutputs(encoded, end))
      : Option.none<CBORMap>();
    // Nothing may follow what the flags announce.
    if (!includesExtensionData && end !== encoded.byteLength) {
      return yield* authenticatorDataFailure(`${encoded.byteLength - end} leftover bytes`);
    }

    return new AuthenticatorData(
      encoded.slice(0, 32),
      (flags & 0x01) === 1,
      ((flags >> 2) & 0x01) === 1,
      ((flags >> 3) & 0x01) === 1,
      ((flags >> 4) & 0x01) === 1,
      view(encoded).getUint32(33),
      attested,
      extensions,
    );
  });
};

// ---------------------------------------------------------------------------
// Attestation object
// ---------------------------------------------------------------------------

/** Attestation statement formats defined by the WebAuthn registry. */
const AttestationStatementFormat = {
  Packed: 0,
  TPM: 1,
  AndroidKey: 2,
  AndroidSafetyNet: 3,
  FIDOU2F: 4,
  AppleAnonymous: 5,
  None: 6,
} as const;

/** Attestation statement format, as a value. */
export type AttestationStatementFormat =
  (typeof AttestationStatementFormat)[keyof typeof AttestationStatementFormat];

/** Each `fmt` this codec reads, by its registered identifier. */
interface AttestationFormats {
  readonly [fmt: string]: AttestationStatementFormat;
}

const ATTESTATION_FORMATS: AttestationFormats = {
  packed: AttestationStatementFormat.Packed,
  tpm: AttestationStatementFormat.TPM,
  "android-key": AttestationStatementFormat.AndroidKey,
  "android-safetynet": AttestationStatementFormat.AndroidSafetyNet,
  "fido-u2f": AttestationStatementFormat.FIDOU2F,
  none: AttestationStatementFormat.None,
  apple: AttestationStatementFormat.AppleAnonymous,
};

/** A parsed attestation object (WebAuthn §6.5). */
export interface AttestationObject {
  readonly format: AttestationStatementFormat;
  /** The `fmt` identifier as the authenticator wrote it, such as `"packed"`. */
  readonly formatName: string;
  readonly authenticatorData: AuthenticatorData;
  /** The authenticator data as encoded, which attestation signatures cover. */
  readonly rawAuthenticatorData: Uint8Array;
  /** The attestation statement map, undecoded: its shape depends on the format. */
  readonly attestationStatement: CBORMap;
}

/** The failure when an attestation object is malformed or uses an unknown format. */
export class AttestationObjectParseError extends Schema.TaggedError<
  AttestationObjectParseError,
  { readonly brand: unique symbol }
>()("AttestationObjectParseError", {
  message: Schema.String,
}) {
  /** This error with its decoder's prefix on `message`. */
  static withDetail(message: string): AttestationObjectParseError {
    return new AttestationObjectParseError({
      message: `Failed to parse attestation object: ${message}`,
    });
  }
}

const attestationFailure = (message: string): Result.Result<never, AttestationObjectParseError> =>
  Result.fail(AttestationObjectParseError.withDetail(message));

/** Parse the CBOR attestation object returned during registration. */
export const parseAttestationObject = (
  encoded: Uint8Array,
): Result.Result<AttestationObject, AttestationObjectParseError | AuthenticatorDataParseError> =>
  Result.gen(function* () {
    const decoded = yield* Result.mapError(decodeCBORNoLeftoverBytes(encoded), () =>
      AttestationObjectParseError.withDetail("Invalid CBOR data"),
    );
    if (!(decoded instanceof Map)) return yield* attestationFailure("Invalid CBOR data");

    const fmt = decoded.get("fmt");
    if (!Predicate.isString(fmt))
      return yield* attestationFailure("Invalid or missing property 'fmt'");
    const attStmt = decoded.get("attStmt");
    if (!(attStmt instanceof Map)) {
      return yield* attestationFailure("Invalid or missing property 'attStmt'");
    }
    const authData = decoded.get("authData");
    if (!(authData instanceof Uint8Array)) {
      return yield* attestationFailure("Invalid or missing property 'authData'");
    }

    const format = ATTESTATION_FORMATS[fmt];
    if (format === undefined) {
      return yield* attestationFailure(`Unsupported attestation statement format '${fmt}'`);
    }

    return {
      format,
      formatName: fmt,
      authenticatorData: yield* parseAuthenticatorData(authData),
      rawAuthenticatorData: authData,
      attestationStatement: attStmt,
    };
  });
