/**
 * Reads the facts the SAML cheat sheet asks about out of a pinned IdP
 * certificate (key type and size, CA flag, key usage, expiry) with a minimal
 * DER reader, since Workers have no X.509 parser. It judges the pin, never a
 * signature: verification still trusts the pinned key as pinned.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import {
  bitStringBody,
  byteAt,
  children,
  decodeBase64,
  hexOf,
  nth,
  ofTag,
  pemBlocks,
  type PublicKeyFacts,
  type Read,
  readKey,
  readTime,
  readTlv,
  TAG as DER_TAG,
  type Tlv,
} from "./Der.ts";

/** The smallest RSA modulus a pinned key may have, in bits. */
export const MIN_RSA_MODULUS_BITS = 2048;

/** How long before `notAfter` a pinned certificate starts to warn: 30 days. */
export const CERTIFICATE_EXPIRY_WARNING_MS = 30 * 24 * 60 * 60 * 1000;

/** The public key a pin carries. */
export type PinnedKey = PublicKeyFacts;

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

const OID = {
  basicConstraints: "551d13",
  keyUsage: "551d0f",
} as const;

const TAG = { ...DER_TAG, version: 0xa0, extensions: 0xa3 } as const;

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
          Array.get(fields, 0),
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
          Array.map(yield* children(bytes, list), (extension) => readExtension(bytes, extension)),
        );

        return Array.reduce(read, NO_EXTENSIONS, (use, part) => ({ ...use, ...part }));
      }),
  });

const readCertificate = (bytes: Uint8Array, outer: Tlv): Read<PinnedKeyFacts> =>
  Result.gen(function* () {
    const tbs = yield* nth(yield* children(bytes, outer), 0, TAG.sequence, "a certificate body");
    const fields = yield* children(bytes, tbs);
    const rest = Option.exists(Array.get(fields, 0), (field) => field.tag === TAG.version)
      ? Array.drop(fields, 1)
      : fields;
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, …
    const validity = yield* children(bytes, yield* nth(rest, 3, TAG.sequence, "a validity period"));
    const notAfter = yield* readTime(
      bytes,
      yield* Result.fromOption(Array.get(validity, 1), () => "expected a time"),
    );
    const key = yield* readKey(bytes, yield* nth(rest, 5, TAG.sequence, "a public key"));
    const use = yield* readExtensions(
      bytes,
      Array.findFirst(Array.drop(rest, 6), (field) => field.tag === TAG.extensions),
    );

    return { key, certificate: Option.some({ ...use, notAfter }) };
  });

/**
 * Reads one `idpCertificates` entry: a PEM `CERTIFICATE` or `PUBLIC KEY`, or a
 * certificate's bare base64 (what IdP metadata carries). Fails with the reason
 * when the entry is anything else or does not parse.
 */
export const readPinnedKey = (entry: string): Read<PinnedKeyFacts> => {
  const blocks = pemBlocks(entry);
  if (blocks.length > 1) return Result.fail("holds more than one PEM block");
  const [label, body] = Option.match(Array.head(blocks), {
    onNone: () => ["CERTIFICATE", entry] as const,
    onSome: (block) => [block.label, block.body] as const,
  });
  if (label !== "CERTIFICATE" && label !== "PUBLIC KEY") {
    return Result.fail(`is a PEM ${label}, not a CERTIFICATE or PUBLIC KEY`);
  }
  return Result.gen(function* () {
    const bytes = yield* decodeBase64(body);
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
  const assessed = Array.map(entries, (entry, index) => assessOne(entry, index, now));
  return {
    refusals: Array.flatMap(assessed, (one) => one.refusals),
    warnings: Array.flatMap(assessed, (one) => one.warnings),
  };
};
