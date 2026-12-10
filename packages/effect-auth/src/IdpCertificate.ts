/**
 * Reads the facts the SAML cheat sheet asks about out of a pinned IdP
 * certificate (key type and size, CA flag, key usage, expiry) with a minimal
 * DER reader, since Workers have no X.509 parser. It judges the pin, never a
 * signature: verification still trusts the pinned key as pinned.
 *
 * @internal
 */
import * as Arr from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Option from "effect/Option";
import * as R from "effect/Record";
import * as Result from "effect/Result";
import { Base64, Hex } from "effect/encoding";

/** The smallest RSA modulus a pinned key may have, in bits. */
export const MIN_RSA_MODULUS_BITS = 2048;

/** How long before `notAfter` a pinned certificate starts to warn: 30 days. */
export const CERTIFICATE_EXPIRY_WARNING_MS = 30 * 24 * 60 * 60 * 1000;

/** The public key a pin carries. */
export type PinnedKey =
  | { readonly type: "rsa"; readonly modulusBits: number }
  | { readonly type: "ec"; readonly curve: "P-256" | "P-384" | "P-521" }
  | { readonly type: "ed25519" | "ed448" };

/** What a certificate says about its own use. */
interface CertificateUse {
  readonly isCa: boolean;
  /** `None` when the certificate has no `keyUsage` extension (any use). */
  readonly digitalSignature: Option.Option<boolean>;
}

/** What a pinned entry says about itself. A bare public key has no `certificate`. */
export interface PinnedKeyFacts {
  readonly key: PinnedKey;
  readonly certificate: Option.Option<
    CertificateUse & {
      /** Epoch milliseconds. */
      readonly notAfter: number;
    }
  >;
}

/** Something about a pinned certificate an operator should act on, short of refusing it. */
export interface SamlCertificateWarning {
  /** Position of the certificate in `idpCertificates`. */
  readonly index: number;
  readonly code: "expired" | "expires-soon" | "no-digital-signature";
  readonly message: string;
}

/** What {@link assessPinnedCertificates} found. */
export interface PinnedCertificateAssessment {
  readonly refusals: ReadonlyArray<string>;
  readonly warnings: ReadonlyArray<SamlCertificateWarning>;
}

/** A read that fails with the reason the bytes are not what was expected. */
type Read<A> = Result.Result<A, string>;

const OID = {
  rsaEncryption: "2a864886f70d010101",
  rsassaPss: "2a864886f70d01010a",
  ecPublicKey: "2a8648ce3d0201",
  ed25519: "2b6570",
  ed448: "2b6571",
  basicConstraints: "551d13",
  keyUsage: "551d0f",
} as const;

const CURVES: R.ReadonlyRecord<string, "P-256" | "P-384" | "P-521"> = {
  "2a8648ce3d030107": "P-256",
  "2b81040022": "P-384",
  "2b81040023": "P-521",
};

const TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  oid: 0x06,
  utcTime: 0x17,
  generalizedTime: 0x18,
  sequence: 0x30,
  version: 0xa0,
  extensions: 0xa3,
} as const;

/** One DER element: its tag and where its contents start and end in the bytes. */
interface Tlv {
  readonly tag: number;
  readonly start: number;
  readonly end: number;
}

/** A byte the caller has already bounds-checked. */
const byteAt = (bytes: Uint8Array, index: number): number => bytes[index] ?? 0;

const readTlv = (bytes: Uint8Array, offset: number, limit: number): Read<Tlv> => {
  if (offset + 2 > limit) return Result.fail("truncated element");
  const tag = byteAt(bytes, offset);
  // Multi-byte tags never occur in the structures read here.
  if ((tag & 0x1f) === 0x1f) return Result.fail("unsupported tag");
  const first = byteAt(bytes, offset + 1);
  const longForm = (first & 0x80) !== 0;
  const octets = longForm ? first & 0x7f : 0;
  if (longForm && (octets === 0 || octets > 4)) return Result.fail("unsupported length");
  const start = offset + 2 + octets;
  if (start > limit) return Result.fail("truncated length");
  const length = longForm
    ? bytes.subarray(offset + 2, start).reduce((sum, byte) => sum * 256 + byte, 0)
    : first;
  const end = start + length;
  return end > limit
    ? Result.fail("element overruns its container")
    : Result.succeed({ tag, start, end });
};

/** The children of a constructed element, in order. */
const children = (bytes: Uint8Array, parent: Tlv): Read<ReadonlyArray<Tlv>> => {
  const from = (offset: number, read: ReadonlyArray<Tlv>): Read<ReadonlyArray<Tlv>> =>
    offset >= parent.end
      ? Result.succeed(read)
      : Result.flatMap(readTlv(bytes, offset, parent.end), (child) =>
          from(child.end, Arr.append(read, child)),
        );
  return from(parent.start, []);
};

const ofTag = (tlv: Tlv, tag: number, what: string): Read<Tlv> =>
  tlv.tag === tag ? Result.succeed(tlv) : Result.fail(`expected ${what}`);

/** The `index`th element of `list`, which must carry `tag`. */
const nth = (list: ReadonlyArray<Tlv>, index: number, tag: number, what: string): Read<Tlv> =>
  Result.fromOption(
    Option.filter(Arr.get(list, index), (tlv) => tlv.tag === tag),
    () => `expected ${what}`,
  );

const hexOf = (bytes: Uint8Array, tlv: Tlv): string =>
  Hex.encode(bytes.subarray(tlv.start, tlv.end));

/** The bit length of an unsigned big-endian INTEGER's value. */
const integerBits = (bytes: Uint8Array, tlv: Tlv): number => {
  const value = bytes.subarray(tlv.start, tlv.end);
  const first = value.findIndex((byte) => byte !== 0);
  return first === -1
    ? 0
    : (value.length - first - 1) * 8 + (32 - Math.clz32(byteAt(value, first)));
};

/** A BIT STRING's bytes after its unused-bits octet. */
const bitStringBody = (tlv: Tlv): Read<Tlv> =>
  tlv.end > tlv.start
    ? Result.succeed({ tag: tlv.tag, start: tlv.start + 1, end: tlv.end })
    : Result.fail("empty bit string");

type KeyReader = (
  bytes: Uint8Array,
  parameters: Option.Option<Tlv>,
  keyBits: Tlv,
) => Read<PinnedKey>;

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
      (curve) => R.get(CURVES, hexOf(bytes, curve)),
    ),
    () => "unsupported elliptic curve",
  ).pipe(Result.map((curve) => ({ type: "ec", curve }) as const));

const KEY_READERS: R.ReadonlyRecord<string, KeyReader> = {
  [OID.rsaEncryption]: readRsaKey,
  [OID.rsassaPss]: readRsaKey,
  [OID.ecPublicKey]: readEcKey,
  [OID.ed25519]: () => Result.succeed({ type: "ed25519" }),
  [OID.ed448]: () => Result.succeed({ type: "ed448" }),
};

/** A `SubjectPublicKeyInfo`. */
const readKey = (bytes: Uint8Array, spki: Tlv): Read<PinnedKey> =>
  Result.gen(function* () {
    const parts = yield* children(bytes, yield* ofTag(spki, TAG.sequence, "a public key"));
    const algorithm = yield* children(bytes, yield* nth(parts, 0, TAG.sequence, "an algorithm"));
    const keyBits = yield* bitStringBody(yield* nth(parts, 1, TAG.bitString, "a public key"));
    const oid = yield* nth(algorithm, 0, TAG.oid, "an algorithm");
    const reader = yield* Result.fromOption(
      R.get(KEY_READERS, hexOf(bytes, oid)),
      () => "unsupported key type",
    );
    return yield* reader(bytes, Arr.get(algorithm, 1), keyBits);
  });

/** A `UTCTime` or `GeneralizedTime`, in UTC, as epoch milliseconds. */
const readTime = (bytes: Uint8Array, tlv: Tlv): Read<number> => {
  const text = new TextDecoder().decode(bytes.subarray(tlv.start, tlv.end));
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

const NO_EXTENSIONS: CertificateUse = { isCa: false, digitalSignature: Option.none() };

/** The part of {@link CertificateUse} one extension decides; `{}` for any other. */
const readExtension = (bytes: Uint8Array, extension: Tlv): Read<Partial<CertificateUse>> =>
  Result.gen(function* () {
    const parts = yield* children(bytes, yield* ofTag(extension, TAG.sequence, "an extension"));
    const id = hexOf(bytes, yield* nth(parts, 0, TAG.oid, "an extension id"));
    const value = yield* nth(parts, parts.length - 1, TAG.octetString, "an extension value");
    const inner = yield* readTlv(bytes, value.start, value.end);
    if (id === OID.basicConstraints) {
      const fields = yield* children(bytes, yield* ofTag(inner, TAG.sequence, "basic constraints"));
      // `cA` is DEFAULT FALSE, so DER omits it unless it is true.
      return {
        isCa: Option.exists(
          Arr.get(fields, 0),
          (flag) => flag.tag === TAG.boolean && byteAt(bytes, flag.start) !== 0,
        ),
      };
    }
    if (id === OID.keyUsage) {
      const usage = yield* bitStringBody(yield* ofTag(inner, TAG.bitString, "key usage"));
      // `digitalSignature` is bit 0, the first octet's most significant bit.
      return {
        digitalSignature: Option.some(
          usage.end > usage.start && (byteAt(bytes, usage.start) & 0x80) !== 0,
        ),
      };
    }
    return {};
  });

const readExtensions = (bytes: Uint8Array, wrapper: Option.Option<Tlv>): Read<CertificateUse> =>
  Option.match(wrapper, {
    onNone: () => Result.succeed(NO_EXTENSIONS),
    onSome: (explicit) =>
      Result.gen(function* () {
        const list = yield* nth(yield* children(bytes, explicit), 0, TAG.sequence, "extensions");
        const read = yield* Result.all(
          Arr.map(yield* children(bytes, list), (extension) => readExtension(bytes, extension)),
        );
        return Arr.reduce(read, NO_EXTENSIONS, (use, part) => ({ ...use, ...part }));
      }),
  });

const readCertificate = (bytes: Uint8Array, outer: Tlv): Read<PinnedKeyFacts> =>
  Result.gen(function* () {
    const tbs = yield* nth(yield* children(bytes, outer), 0, TAG.sequence, "a certificate body");
    const fields = yield* children(bytes, tbs);
    const rest = Option.exists(Arr.get(fields, 0), (field) => field.tag === TAG.version)
      ? Arr.drop(fields, 1)
      : fields;
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, …
    const validity = yield* children(bytes, yield* nth(rest, 3, TAG.sequence, "a validity period"));
    const notAfter = yield* readTime(
      bytes,
      yield* Result.fromOption(Arr.get(validity, 1), () => "expected a time"),
    );
    const key = yield* readKey(bytes, yield* nth(rest, 5, TAG.sequence, "a public key"));
    const use = yield* readExtensions(
      bytes,
      Arr.findFirst(Arr.drop(rest, 6), (field) => field.tag === TAG.extensions),
    );
    return { key, certificate: Option.some({ ...use, notAfter }) };
  });

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([^-]*)-----END \1-----/g;

/**
 * Reads one `idpCertificates` entry: a PEM `CERTIFICATE` or `PUBLIC KEY`, or a
 * certificate's bare base64 (what IdP metadata carries). Fails with the reason
 * when the entry is anything else or does not parse.
 */
export const readPinnedKey = (entry: string): Read<PinnedKeyFacts> => {
  const blocks = Arr.fromIterable(entry.matchAll(PEM_BLOCK));
  if (blocks.length > 1) return Result.fail("holds more than one PEM block");
  const [label, body] = Option.match(Arr.head(blocks), {
    onNone: () => ["CERTIFICATE", entry] as const,
    onSome: (block) => [block[1] ?? "", block[2] ?? ""] as const,
  });
  if (label !== "CERTIFICATE" && label !== "PUBLIC KEY") {
    return Result.fail(`is a PEM ${label}, not a CERTIFICATE or PUBLIC KEY`);
  }
  return Result.gen(function* () {
    const bytes = yield* Result.mapError(
      Base64.decode(body.replace(/\s+/g, "")),
      () => "is not valid base64",
    );
    const parsed = Result.gen(function* () {
      const outer = yield* ofTag(
        yield* readTlv(bytes, 0, bytes.length),
        TAG.sequence,
        "a DER sequence",
      );
      if (outer.end !== bytes.length) return yield* Result.fail("trailing bytes");
      return label === "PUBLIC KEY"
        ? { key: yield* readKey(bytes, outer), certificate: Option.none() }
        : yield* readCertificate(bytes, outer);
    });
    return yield* Result.mapError(parsed, (reason) => `does not parse (${reason})`);
  });
};

const describeKey = (key: PinnedKey): string =>
  key.type === "rsa" ? `an RSA ${key.modulusBits}-bit key` : `an ${key.type} key`;

const assessOne = (entry: string, index: number, now: number): PinnedCertificateAssessment => {
  const name = `idpCertificates[${index}]`;
  const read = readPinnedKey(entry);
  if (Result.isFailure(read)) return { refusals: [`${name} ${read.failure}`], warnings: [] };
  const { key, certificate } = read.success;
  const weak = key.type === "rsa" && key.modulusBits < MIN_RSA_MODULUS_BITS;
  const keyRefusals = weak
    ? [
        `${name} holds ${describeKey(key)}; an IdP signing key must be at least RSA ${MIN_RSA_MODULUS_BITS}`,
      ]
    : [];
  if (Option.isNone(certificate)) return { refusals: keyRefusals, warnings: [] };
  const { isCa, digitalSignature, notAfter } = certificate.value;
  const expiry = DateTime.formatIso(DateTime.makeUnsafe(notAfter));
  const expiryWarning: ReadonlyArray<SamlCertificateWarning> =
    notAfter <= now
      ? [{ index, code: "expired", message: `${name} expired at ${expiry}` }]
      : notAfter - now <= CERTIFICATE_EXPIRY_WARNING_MS
        ? [{ index, code: "expires-soon", message: `${name} expires at ${expiry}` }]
        : [];
  return {
    refusals: isCa
      ? [
          ...keyRefusals,
          `${name} is a CA certificate (basicConstraints CA:TRUE); pin the IdP's own signing certificate`,
        ]
      : keyRefusals,
    warnings: [
      ...(Option.contains(digitalSignature, false)
        ? [
            {
              index,
              code: "no-digital-signature" as const,
              message: `${name}'s keyUsage does not include digitalSignature`,
            },
          ]
        : []),
      ...expiryWarning,
    ],
  };
};

/**
 * Judges each pinned entry: refuses one that does not parse, an RSA key under
 * {@link MIN_RSA_MODULUS_BITS} and a CA certificate; warns on a certificate
 * past or within {@link CERTIFICATE_EXPIRY_WARNING_MS} of its `notAfter`, and
 * on one whose `keyUsage` leaves out `digitalSignature`.
 */
export const assessPinnedCertificates = (
  entries: ReadonlyArray<string>,
  now: number,
): PinnedCertificateAssessment => {
  const assessed = Arr.map(entries, (entry, index) => assessOne(entry, index, now));
  return {
    refusals: Arr.flatMap(assessed, (one) => one.refusals),
    warnings: Arr.flatMap(assessed, (one) => one.warnings),
  };
};
