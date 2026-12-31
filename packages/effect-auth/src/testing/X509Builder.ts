/**
 * Builds X.509 certificates and CRLs in DER for the client-certificate
 * suites, signed with `effect/crypto` ECDSA keys, so each check gets a
 * fixture shaped exactly as it needs. Internal test support: not exported
 * from `./testing`.
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import { KeyFormat, Signature } from "effect/crypto";

const concat = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  parts.reduce((offset, part) => (out.set(part, offset), offset + part.length), 0);
  return out;
};

/** `value`'s digits in base `base`, the most significant first. */
const digits = (value: number, base: number): ReadonlyArray<number> =>
  value < base ? [value] : [...digits(Math.floor(value / base), base), value % base];

const lengthOf = (length: number): Uint8Array => {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes = digits(length, 256);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
};

/** One DER element. */
const tlv = (tag: number, ...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const body = concat(...parts);
  return concat(Uint8Array.of(tag), lengthOf(body.length), body);
};

const sequence = (...parts: ReadonlyArray<Uint8Array>) => tlv(0x30, ...parts);

const base128 = (value: number): ReadonlyArray<number> => {
  const groups = digits(value, 128);
  return groups.map((group, index) => (index < groups.length - 1 ? group | 0x80 : group));
};

/** An OBJECT IDENTIFIER from its dotted form. */
const oid = (dotted: string): Uint8Array => {
  const [first = 0, second = 0, ...rest] = dotted.split(".").map(Number);
  return tlv(0x06, Uint8Array.from([first * 40 + second, ...rest.flatMap(base128)]));
};

/** Bytes from hex the tests wrote themselves. */
const hexBytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));

const integer = (hex: string): Uint8Array => {
  const bytes = hexBytes(hex.length % 2 === 0 ? hex : `0${hex}`);
  const first = bytes[0];
  if (first === undefined) throw new RangeError("DER INTEGER has no bytes");
  return tlv(0x02, (first & 0x80) !== 0 ? concat(Uint8Array.of(0), bytes) : bytes);
};

const utf8 = (text: string) => tlv(0x0c, new TextEncoder().encode(text));
const bool = (value: boolean) => tlv(0x01, Uint8Array.of(value ? 0xff : 0));
const octets = (bytes: Uint8Array) => tlv(0x04, bytes);
const ia5 = (tag: number, text: string) => tlv(tag, new TextEncoder().encode(text));

/** A GeneralizedTime. */
const time = (epochMs: number): Uint8Array =>
  tlv(
    0x18,
    new TextEncoder().encode(
      DateTime.formatIso(DateTime.makeUnsafe(epochMs))
        .replace(/[-:T]/g, "")
        .replace(/\.\d+Z$/, "Z"),
    ),
  );

/** A distinguished name holding one common name. */
const name = (commonName: string): Uint8Array =>
  sequence(tlv(0x31, sequence(oid("2.5.4.3"), utf8(commonName))));

/** A distinguished name of `[type, value]` attributes, one per RDN, in order. */
export const distinguishedName = (
  attributes: ReadonlyArray<readonly [type: string, value: string]>,
): Uint8Array =>
  sequence(...attributes.map(([type, value]) => tlv(0x31, sequence(oid(type), utf8(value)))));

/** DER building blocks, for extension values the helpers here do not make. */
export const derParts = { tlv, sequence, oid, octets, integer, bool, utf8, concat };

const ALGORITHM = {
  ES256: "1.2.840.10045.4.3.2",
  ES384: "1.2.840.10045.4.3.3",
  /** ecdsa-with-SHA1, which nothing accepts. */
  SHA1: "1.2.840.10045.4.1",
} as const;

export interface Extension {
  readonly id: string;
  readonly critical?: boolean;
  readonly value: Uint8Array;
}

const extension = ({ id, critical, value }: Extension) =>
  sequence(oid(id), ...(critical === true ? [bool(true)] : []), octets(value));

export const basicConstraints = (isCa: boolean, pathLength?: number): Extension => ({
  id: "2.5.29.19",
  critical: true,
  value: sequence(
    ...(isCa ? [bool(true)] : []),
    ...(pathLength === undefined ? [] : [integer(pathLength.toString(16))]),
  ),
});

/** `keyUsage` with each named bit set. */
export const keyUsage = (...bits: ReadonlyArray<number>): Extension => {
  const value = bits.reduce((mask, bit) => mask | (0x8000 >> bit), 0);
  return {
    id: "2.5.29.15",
    critical: true,
    value: tlv(0x03, Uint8Array.of(0, value >> 8, value & 0xff)),
  };
};

export const extendedKeyUsage = (...usages: ReadonlyArray<string>): Extension => ({
  id: "2.5.29.37",
  value: sequence(...usages.map(oid)),
});

export const policies = (...ids: ReadonlyArray<string>): Extension => ({
  id: "2.5.29.32",
  value: sequence(...ids.map((id) => sequence(oid(id)))),
});

export const alternativeNames = (names: {
  readonly emails?: ReadonlyArray<string>;
  readonly upn?: string;
  readonly fascN?: string;
  readonly uuid?: string;
}): Extension => ({
  id: "2.5.29.17",
  value: sequence(
    ...(names.emails ?? []).map((email) => ia5(0x81, email)),
    ...(names.upn === undefined
      ? []
      : [tlv(0xa0, oid("1.3.6.1.4.1.311.20.2.3"), tlv(0xa0, utf8(names.upn)))]),
    ...(names.fascN === undefined
      ? []
      : [tlv(0xa0, oid("2.16.840.1.101.3.6.6"), tlv(0xa0, octets(hexBytes(names.fascN))))]),
    ...(names.uuid === undefined ? [] : [ia5(0x86, `urn:uuid:${names.uuid}`)]),
  ),
});

/** A `DistributionPointName` holding one URI, as both the certificate and the CRL spell it. */
const distributionPointName = (uri: string): Uint8Array => tlv(0xa0, tlv(0xa0, ia5(0x86, uri)));

export const crlDistributionPoint = (uri: string): Extension => ({
  id: "2.5.29.31",
  value: sequence(sequence(distributionPointName(uri))),
});

export const nameConstraints: Extension = {
  id: "2.5.29.30",
  critical: true,
  value: sequence(tlv(0xa0, sequence(tlv(0x82, new TextEncoder().encode("example.gov"))))),
};

/** A critical extension nothing reads. */
export const unknownCritical: Extension = {
  id: "1.3.6.1.4.1.99999.1",
  critical: true,
  value: tlv(0x05, new Uint8Array(0)),
};

/** A party that can sign: its key pair and its name. */
export interface Signer {
  readonly name: Uint8Array;
  readonly keys: Signature.KeyPair<Signature.Ecdsa>;
  readonly spki: Uint8Array;
}

export const makeSigner = (
  commonName: string,
  curve: Signature.Ecdsa = Signature.ecdsaP256,
): Effect.Effect<Signer, never, Signature.Signature> =>
  Effect.gen(function* () {
    const signature = yield* Signature.Signature;
    const keys = yield* Effect.orDie(signature.generateKeyPair(curve));
    const spki = yield* Effect.orDie(KeyFormat.encode(KeyFormat.spki, keys.publicKey));

    return { name: name(commonName), keys, spki };
  });

/** An unsigned big-endian integer as a minimal DER INTEGER. */
const asInteger = (bytes: Uint8Array) => {
  const first = bytes.findIndex((byte) => byte !== 0);
  const trimmed = first === -1 ? Uint8Array.of(0) : bytes.subarray(first);
  const leading = trimmed[0];
  if (leading === undefined) throw new RangeError("DER INTEGER has no bytes");
  return tlv(0x02, (leading & 0x80) !== 0 ? concat(Uint8Array.of(0), trimmed) : trimmed);
};

/** An IEEE P1363 ECDSA signature as DER. */
const derSignature = (raw: Uint8Array): Uint8Array => {
  const half = raw.length / 2;
  return sequence(asInteger(raw.subarray(0, half)), asInteger(raw.subarray(half)));
};

/** `message` signed by `signer`'s ECDSA key, as a DER `Ecdsa-Sig-Value` (COSE ES256 attestation). */
export const signDer = (
  signer: Signer,
  message: Uint8Array,
): Effect.Effect<Uint8Array, never, Signature.Signature> =>
  Effect.gen(function* () {
    const signature = yield* Signature.Signature;

    return derSignature(yield* Effect.orDie(signature.sign(signer.keys.privateKey, message)));
  });

/** The algorithm id `issuer`'s key signs under, or the one `claimed` names instead. */
const algorithmOf = (issuer: Signer, claimed?: "SHA1"): string =>
  claimed === "SHA1"
    ? ALGORITHM.SHA1
    : issuer.keys.privateKey.algorithm.namedCurve === "P-384"
      ? ALGORITHM.ES384
      : ALGORITHM.ES256;

const signed = (
  body: Uint8Array,
  issuer: Signer,
  algorithm: string,
): Effect.Effect<Uint8Array, never, Signature.Signature> =>
  Effect.gen(function* () {
    const signature = yield* Signature.Signature;
    const raw = yield* Effect.orDie(signature.sign(issuer.keys.privateKey, body));

    return sequence(body, sequence(oid(algorithm)), tlv(0x03, Uint8Array.of(0), derSignature(raw)));
  });

export interface CertificateOptions {
  readonly subject: Signer;
  /** The subject name to write in place of the subject signer's own. */
  readonly subjectName?: Uint8Array;
  readonly issuer: Signer;
  readonly serial?: string;
  readonly notBefore: number;
  readonly notAfter: number;
  readonly extensions?: ReadonlyArray<Extension>;
  /** Claim ecdsa-with-SHA1 in place of the issuer key's own algorithm. */
  readonly algorithm?: "SHA1";
}

export const certificate = (
  options: CertificateOptions,
): Effect.Effect<Uint8Array, never, Signature.Signature> => {
  const algorithm = algorithmOf(options.issuer, options.algorithm);
  const extensions = options.extensions ?? [];
  const body = sequence(
    tlv(0xa0, integer("02")),
    integer(options.serial ?? "01"),
    sequence(oid(algorithm)),
    options.issuer.name,
    sequence(time(options.notBefore), time(options.notAfter)),
    options.subjectName ?? options.subject.name,
    options.subject.spki,
    ...wrapped(0xa3, extensions.map(extension)),
  );
  return signed(body, options.issuer, algorithm);
};

/** `items` as a SEQUENCE under `tag`, or nothing when there are none. */
const wrapped = (tag: number, items: ReadonlyArray<Uint8Array>): ReadonlyArray<Uint8Array> =>
  Array.match(items, { onEmpty: () => [], onNonEmpty: (all) => [tlv(tag, sequence(...all))] });

export interface CrlOptions {
  readonly issuer: Signer;
  /** The name the CRL claims as its issuer; default the signer's. */
  readonly issuerName?: Uint8Array;
  readonly thisUpdate: number;
  readonly nextUpdate?: number;
  readonly revoked?: ReadonlyArray<string>;
  /** An `issuingDistributionPoint`'s fields, encoded. */
  readonly scope?: ReadonlyArray<Uint8Array>;
  readonly extensions?: ReadonlyArray<Extension>;
}

/** `onlyContainsUserCerts`, `onlyContainsCACerts` and `indirectCRL`, for {@link CrlOptions.scope}. */
export const scope = {
  onlyUserCerts: tlv(0x81, Uint8Array.of(0xff)),
  onlyCaCerts: tlv(0x82, Uint8Array.of(0xff)),
  indirect: tlv(0x84, Uint8Array.of(0xff)),
  distributionPoint: distributionPointName,
};

export const crl = (options: CrlOptions): Effect.Effect<Uint8Array, never, Signature.Signature> => {
  const revoked = options.revoked ?? [];
  const extensions = [
    ...(options.scope === undefined
      ? []
      : [{ id: "2.5.29.28", critical: true, value: sequence(...options.scope) }]),
    ...(options.extensions ?? []),
  ];
  const body = sequence(
    integer("01"),
    sequence(oid(algorithmOf(options.issuer))),
    options.issuerName ?? options.issuer.name,
    time(options.thisUpdate),
    ...(options.nextUpdate === undefined ? [] : [time(options.nextUpdate)]),
    ...Array.match(revoked, {
      onEmpty: () => [],
      onNonEmpty: (serials) => [
        sequence(...serials.map((serial) => sequence(integer(serial), time(options.thisUpdate)))),
      ],
    }),
    ...wrapped(0xa0, extensions.map(extension)),
  );
  return signed(body, options.issuer, algorithmOf(options.issuer));
};

/** DER as PEM under `label`. */
export const pem = (der: Uint8Array, label = "CERTIFICATE"): string =>
  `-----BEGIN ${label}-----\n${btoa(String.fromCharCode(...der))
    .match(/.{1,64}/g)
    ?.join("\n")}\n-----END ${label}-----\n`;
