/**
 * A minimal DER reader for the X.509 structures the core inspects (pinned
 * SAML certificates, smartcard client certificates and their CRLs), since
 * Workers have no X.509 parser. Every read is bounds-checked and fails with
 * the reason the bytes are not what was expected.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import { Base64, Hex } from "effect/encoding";

/** A read that fails with the reason the bytes are not what was expected. */
export type Read<A> = Result.Result<A, string>;

/** The public key a certificate or a pin carries. */
export type PublicKeyFacts =
  | { readonly type: "rsa"; readonly modulusBits: number }
  | { readonly type: "ec"; readonly curve: "P-256" | "P-384" | "P-521" }
  | { readonly type: "ed25519" | "ed448" };

export const TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  oid: 0x06,
  utf8String: 0x0c,
  printableString: 0x13,
  ia5String: 0x16,
  utcTime: 0x17,
  generalizedTime: 0x18,
  sequence: 0x30,
  set: 0x31,
  explicit0: 0xa0,
  explicit3: 0xa3,
} as const;

/** One DER element: its tag and where its header and contents start and end in the bytes. */
export interface Tlv {
  /** The identifier octet: class, constructed bit and, below 31, the tag number. */
  readonly tag: number;
  /** The tag number, which for 31 and above follows the identifier octet in base 128. */
  readonly tagNumber: number;
  /** Where the element's tag byte is. */
  readonly offset: number;
  /** Where its contents start. */
  readonly start: number;
  readonly end: number;
}

/** A byte the caller has already bounds-checked. */
export const byteAt = (bytes: Uint8Array, index: number): number => {
  const byte = bytes[index];
  if (byte === undefined) throw new RangeError(`DER byte ${index} is out of bounds`);
  return byte;
};

/** At most three base-128 octets: tag numbers up to 2^21, past any the structures read here use. */
const MAX_TAG_OCTETS = 3;

/** A high tag number's base-128 octets after `offset`: the number and the offset past them. */
const highTagNumber = (
  bytes: Uint8Array,
  offset: number,
  limit: number,
): Read<readonly [number, number]> => {
  const read = (at: number, value: number): Read<readonly [number, number]> => {
    if (at >= limit) return Result.fail("truncated tag");
    if (at - offset >= MAX_TAG_OCTETS) return Result.fail("unsupported tag");
    const byte = byteAt(bytes, at);
    // DER encodes the number in the fewest octets, so it never starts with 0x80.
    if (at === offset && byte === 0x80) return Result.fail("non-minimal tag");
    const next = value * 128 + (byte & 0x7f);
    return (byte & 0x80) === 0 ? Result.succeed([next, at + 1]) : read(at + 1, next);
  };
  return Result.flatMap(read(offset, 0), ([number, after]) =>
    number < 0x1f ? Result.fail("non-minimal tag") : Result.succeed([number, after] as const),
  );
};

export const readTlv = (bytes: Uint8Array, offset: number, limit: number): Read<Tlv> =>
  Result.gen(function* () {
    if (offset + 2 > limit) return yield* Result.fail("truncated element");
    const tag = byteAt(bytes, offset);
    const [tagNumber, lengthAt] =
      (tag & 0x1f) === 0x1f
        ? yield* highTagNumber(bytes, offset + 1, limit)
        : ([tag & 0x1f, offset + 1] as const);
    if (lengthAt >= limit) return yield* Result.fail("truncated element");
    const first = byteAt(bytes, lengthAt);
    const longForm = (first & 0x80) !== 0;
    const octets = longForm ? first & 0x7f : 0;
    if (longForm && (octets === 0 || octets > 4)) return yield* Result.fail("unsupported length");
    const start = lengthAt + 1 + octets;
    if (start > limit) return yield* Result.fail("truncated length");

    const length = longForm
      ? bytes.subarray(lengthAt + 1, start).reduce((sum, byte) => sum * 256 + byte, 0)
      : first;
    const end = start + length;
    return end > limit
      ? yield* Result.fail("element overruns its container")
      : { tag, tagNumber, offset, start, end };
  });

/** The one element `bytes` holds, which must fill them. */
export const readWhole = (bytes: Uint8Array, tag: number, what: string): Read<Tlv> =>
  Result.flatMap(readTlv(bytes, 0, bytes.length), (outer) =>
    outer.tag !== tag
      ? Result.fail(`expected ${what}`)
      : outer.end !== bytes.length
        ? Result.fail("trailing bytes")
        : Result.succeed(outer),
  );

/** The children of a constructed element, in order. */
export const children = (bytes: Uint8Array, parent: Tlv): Read<ReadonlyArray<Tlv>> =>
  // Unfolded, not recursive: the sender picks how many there are, and each
  // would take a stack frame. A failed read is the last.
  Result.all(
    Array.unfold(parent.start, (offset) => {
      if (offset >= parent.end) return Option.none();
      const child = readTlv(bytes, offset, parent.end);
      return Option.some([
        child,
        Result.isSuccess(child) ? child.success.end : parent.end,
      ] as const);
    }),
  );

/** The one element a constructed (explicitly tagged) element wraps. */
export const inner = (bytes: Uint8Array, outer: Tlv): Read<Tlv> =>
  Result.flatMap(readTlv(bytes, outer.start, outer.end), (child) =>
    child.end === outer.end ? Result.succeed(child) : Result.fail("trailing bytes"),
  );

export const ofTag = (tlv: Tlv, tag: number, what: string): Read<Tlv> =>
  tlv.tag === tag ? Result.succeed(tlv) : Result.fail(`expected ${what}`);

/** The `index`th element of `list`, which must carry `tag`. */
export const nth = (
  list: ReadonlyArray<Tlv>,
  index: number,
  tag: number,
  what: string,
): Read<Tlv> =>
  Result.fromOption(
    Option.filter(Array.get(list, index), (tlv) => tlv.tag === tag),
    () => `expected ${what}`,
  );

/** An element's contents. */
export const contents = (bytes: Uint8Array, tlv: Tlv): Uint8Array =>
  bytes.subarray(tlv.start, tlv.end);

/** An element whole: its tag, length and contents. */
export const encoded = (bytes: Uint8Array, tlv: Tlv): Uint8Array =>
  bytes.subarray(tlv.offset, tlv.end);

export const hexOf = (bytes: Uint8Array, tlv: Tlv): string => Hex.encode(contents(bytes, tlv));

/** A `BOOLEAN`'s value. */
export const booleanOf = (bytes: Uint8Array, tlv: Tlv): boolean =>
  tlv.end > tlv.start && byteAt(bytes, tlv.start) !== 0;

/** A small non-negative `INTEGER`'s value, or a failure past 2^31. */
export const smallInteger = (bytes: Uint8Array, tlv: Tlv): Read<number> => {
  const value = contents(bytes, tlv);
  if (value.byteLength === 0 || value.length > 4 || (byteAt(value, 0) & 0x80) !== 0) {
    return Result.fail("expected a small integer");
  }
  return Result.succeed(value.reduce((sum, byte) => sum * 256 + byte, 0));
};

/** The bit length of an unsigned big-endian INTEGER's value. */
const integerBits = (bytes: Uint8Array, tlv: Tlv): number => {
  const value = contents(bytes, tlv);
  const first = value.findIndex((byte) => byte !== 0);
  return first === -1
    ? 0
    : (value.length - first - 1) * 8 + (32 - Math.clz32(byteAt(value, first)));
};

/** A BIT STRING's bytes after its unused-bits octet. */
export const bitStringBody = (tlv: Tlv): Read<Tlv> =>
  tlv.end > tlv.start
    ? Result.succeed({ ...tlv, start: tlv.start + 1 })
    : Result.fail("empty bit string");

/** A BIT STRING's first 16 named bits, bit 0 the most significant. */
export const namedBits = (bytes: Uint8Array, tlv: Tlv): Read<number> =>
  Result.map(
    bitStringBody(tlv),
    (body) =>
      (byteAt(bytes, body.start) << 8) |
      (body.end > body.start + 1 ? byteAt(bytes, body.start + 1) : 0),
  );

/** Whether named bit `index` (0 the first) is set in {@link namedBits}' value. */
export const hasBit = (bits: number, index: number): boolean => (bits & (0x8000 >> index)) !== 0;

/** An OBJECT IDENTIFIER's contents in dotted form, `2.5.29.19`. */
export const dottedOid = (bytes: Uint8Array, tlv: Tlv): Read<string> => {
  // Pushed to rather than appended, which would copy the list for each arc.
  const arcs: Array<number> = [];
  let pending = 0;
  contents(bytes, tlv).forEach((byte) => {
    const value = pending * 128 + (byte & 0x7f);
    if ((byte & 0x80) !== 0) {
      pending = value;
    } else {
      arcs.push(value);
      pending = 0;
    }
  });
  return Result.map(
    Result.fromOption(Array.head(arcs), () => "empty object identifier"),
    (first) => {
      const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
      return [...head, ...arcs.slice(1)].join(".");
    },
  );
};

/** A `UTCTime` or `GeneralizedTime`, in UTC, as epoch milliseconds. */
export const readTime = (bytes: Uint8Array, tlv: Tlv): Read<number> => {
  const text = new TextDecoder().decode(contents(bytes, tlv));
  const yearDigits = tlv.tag === TAG.utcTime ? 2 : tlv.tag === TAG.generalizedTime ? 4 : 0;
  if (yearDigits === 0 || !new RegExp(`^\\d{${yearDigits + 10}}Z$`).test(text)) {
    return Result.fail("unsupported time");
  }
  const field = (from: number, length: number): number => Number(text.slice(from, from + length));
  const shortYear = field(0, yearDigits);
  // RFC 5280 §4.1.2.5.1: a two-digit year of 50 or more is 19YY.
  const year = yearDigits === 2 ? (shortYear >= 50 ? 1900 : 2000) + shortYear : shortYear;
  return Result.fromOption(
    DateTime.make({
      year,
      month: field(yearDigits, 2),
      day: field(yearDigits + 2, 2),
      hour: field(yearDigits + 4, 2),
      minute: field(yearDigits + 6, 2),
      second: field(yearDigits + 8, 2),
      millisecond: 0,
    }),
    () => "invalid time",
  ).pipe(Result.map(DateTime.toEpochMillis));
};

export const isTime = (tlv: Tlv): boolean =>
  tlv.tag === TAG.utcTime || tlv.tag === TAG.generalizedTime;

const KEY_OID = {
  rsaEncryption: "2a864886f70d010101",
  rsassaPss: "2a864886f70d01010a",
  ecPublicKey: "2a8648ce3d0201",
  ed25519: "2b6570",
  ed448: "2b6571",
} as const;

const CURVES: Record.ReadonlyRecord<string, "P-256" | "P-384" | "P-521"> = {
  "2a8648ce3d030107": "P-256",
  "2b81040022": "P-384",
  "2b81040023": "P-521",
};

type KeyReader = (
  bytes: Uint8Array,
  parameters: Option.Option<Tlv>,
  keyBits: Tlv,
) => Read<PublicKeyFacts>;

const readRsaKey: KeyReader = (bytes, _parameters, keyBits) =>
  Result.gen(function* () {
    const rsaKey = yield* readTlv(bytes, keyBits.start, keyBits.end);
    const fields = yield* children(bytes, yield* ofTag(rsaKey, TAG.sequence, "an RSA key"));
    const modulus = yield* nth(fields, 0, TAG.integer, "an RSA modulus");

    return { type: "rsa", modulusBits: integerBits(bytes, modulus) } as const;
  });

const readEcKey: KeyReader = (bytes, parameters) =>
  Result.fromOption(
    Option.flatMap(
      Option.filter(parameters, (tlv) => tlv.tag === TAG.oid),
      (curve) => Record.get(CURVES, hexOf(bytes, curve)),
    ),
    () => "unsupported elliptic curve",
  ).pipe(Result.map((curve) => ({ type: "ec", curve }) as const));

const KEY_READERS: Record.ReadonlyRecord<string, KeyReader> = {
  [KEY_OID.rsaEncryption]: readRsaKey,
  [KEY_OID.rsassaPss]: readRsaKey,
  [KEY_OID.ecPublicKey]: readEcKey,
  [KEY_OID.ed25519]: () => Result.succeed({ type: "ed25519" }),
  [KEY_OID.ed448]: () => Result.succeed({ type: "ed448" }),
};

/** A `SubjectPublicKeyInfo`'s key type and size. */
export const readKey = (bytes: Uint8Array, spki: Tlv): Read<PublicKeyFacts> =>
  Result.gen(function* () {
    const parts = yield* children(bytes, yield* ofTag(spki, TAG.sequence, "a public key"));
    const algorithm = yield* children(bytes, yield* nth(parts, 0, TAG.sequence, "an algorithm"));
    const keyBits = yield* bitStringBody(yield* nth(parts, 1, TAG.bitString, "a public key"));
    const oid = yield* nth(algorithm, 0, TAG.oid, "an algorithm");
    const reader = yield* Result.fromOption(
      Record.get(KEY_READERS, hexOf(bytes, oid)),
      () => "unsupported key type",
    );
    return yield* reader(bytes, Array.get(algorithm, 1), keyBits);
  });

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([^-]*)-----END \1-----/g;

/** Each PEM block in `text`, in order: its label and its base64 body. */
export const pemBlocks = (
  text: string,
): ReadonlyArray<{ readonly label: string; readonly body: string }> =>
  Array.getSomes(
    Array.map(Array.fromIterable(text.matchAll(PEM_BLOCK)), (block) =>
      Option.all({ label: Array.get(block, 1), body: Array.get(block, 2) }),
    ),
  );

/** Base64 with any whitespace in it, as PEM bodies and metadata carry it. */
export const decodeBase64 = (body: string): Read<Uint8Array> =>
  Result.mapError(Base64.decode(body.replace(/\s+/g, "")), () => "is not valid base64");
