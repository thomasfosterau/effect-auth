/**
 * X.509 certificates and CRLs (RFC 5280) read with the core's DER reader, and
 * their signatures checked through `effect/crypto`, so client-certificate
 * sign-in runs on Workers. It reads what path validation needs and refuses
 * what it cannot judge: a critical extension it does not process makes the
 * caller refuse the certificate.
 *
 * @internal
 */
import * as Array from "effect/Array";
import type * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Ref from "effect/Ref";
import * as Result from "effect/Result";
import { type CryptoError, Digest, KeyFormat, Signature } from "effect/crypto";
import type { Jwk } from "effect/jose";
import {
  booleanOf,
  byteAt,
  children,
  contents,
  decodeBase64,
  dottedOid,
  encoded,
  hasBit,
  hexOf,
  inner,
  isTime,
  namedBits,
  nth,
  ofTag,
  pemBlocks,
  type PublicKeyFacts,
  type Read,
  readKey,
  readTime,
  readWhole,
  smallInteger,
  TAG,
  type Tlv,
} from "./Der.ts";
import * as CryptoProfile from "./CryptoProfile.ts";

const CONTEXT = {
  /** `[0]` primitive: an `otherName`'s value wrapper is constructed, below. */
  rfc822Name: 0x81,
  uri: 0x86,
  otherName: 0xa0,
  explicit0: 0xa0,
  /** `[0]` constructed: a `DistributionPointName`. */
  distributionPoint: 0xa0,
  onlyUserCerts: 0x81,
  onlyCaCerts: 0x82,
  onlySomeReasons: 0x83,
  indirectCrl: 0x84,
  onlyAttributeCerts: 0x85,
} as const;

/** Extension ids, as their contents' hex. */
const EXT = {
  basicConstraints: "551d13",
  keyUsage: "551d0f",
  extKeyUsage: "551d25",
  certificatePolicies: "551d20",
  subjectAltName: "551d11",
  crlDistributionPoints: "551d1f",
  nameConstraints: "551d1e",
  // Never critical, and read by nothing here.
  subjectKeyIdentifier: "551d0e",
  authorityKeyIdentifier: "551d23",
  authorityInfoAccess: "2b06010505070101",
  // CRL extensions.
  crlNumber: "551d14",
  issuingDistributionPoint: "551d1c",
  reasonCode: "551d15",
} as const;

/** `otherName` type ids, as their contents' hex. */
const OTHER_NAME = {
  /** Microsoft's `userPrincipalName`, 1.3.6.1.4.1.311.20.2.3. */
  upn: "2b060104018237140203",
  /** FIPS 201's FASC-N, 2.16.840.1.101.3.6.6. */
  fascN: "6086480165030606",
} as const;

/** `commonName`, 2.5.4.3. */
const COMMON_NAME = "550403";

/** Key usage bits (RFC 5280 §4.2.1.3). */
export const KEY_USAGE = {
  digitalSignature: 0,
  keyCertSign: 5,
  cRLSign: 6,
} as const;

/** The signature algorithms certificates and CRLs may be signed with, by OID hex. */
const SIGNATURE_ALGORITHMS: Record.ReadonlyRecord<
  string,
  {
    readonly jws: Jwk.AsymmetricAlgorithm;
    readonly key: PublicKeyFacts["type"];
    readonly hash: Option.Option<Digest.Algorithm>;
  }
> = {
  "2a864886f70d01010b": { jws: "RS256", key: "rsa", hash: Option.some(Digest.sha256) },
  "2a864886f70d01010c": { jws: "RS384", key: "rsa", hash: Option.some(Digest.sha384) },
  "2a864886f70d01010d": { jws: "RS512", key: "rsa", hash: Option.some(Digest.sha512) },
  "2a8648ce3d040302": { jws: "ES256", key: "ec", hash: Option.some(Digest.sha256) },
  "2a8648ce3d040303": { jws: "ES384", key: "ec", hash: Option.some(Digest.sha384) },
  "2a8648ce3d040304": { jws: "ES512", key: "ec", hash: Option.some(Digest.sha512) },
  "2b6570": { jws: "EdDSA", key: "ed25519", hash: Option.none() },
};

/** What a certificate's `basicConstraints` says, when it has one. */
export interface BasicConstraints {
  readonly isCa: boolean;
  readonly pathLength: Option.Option<number>;
}

/** The names a certificate's `subjectAltName` carries that sign-in can map. */
export interface AlternativeNames {
  readonly emails: ReadonlyArray<string>;
  readonly userPrincipalNames: ReadonlyArray<string>;
  /** Each FASC-N, as lower-case hex. */
  readonly fascNs: ReadonlyArray<string>;
  readonly uris: ReadonlyArray<string>;
}

/** The extensions path validation reads; `None` for one the certificate lacks. */
export interface Extensions {
  readonly basicConstraints: Option.Option<BasicConstraints>;
  /** {@link namedBits}' value. */
  readonly keyUsage: Option.Option<number>;
  /** Dotted OIDs. */
  readonly extendedKeyUsage: Option.Option<ReadonlyArray<string>>;
  /** Dotted OIDs. */
  readonly policies: Option.Option<ReadonlyArray<string>>;
  readonly alternativeNames: AlternativeNames;
  /** Each distribution point's name, encoded, for matching a CRL's scope. */
  readonly distributionPoints: ReadonlyArray<Uint8Array>;
  readonly hasNameConstraints: boolean;
  /** The `subjectKeyIdentifier`, as lower-case hex. */
  readonly subjectKeyIdentifier: Option.Option<string>;
  /** Dotted OIDs of the critical extensions none of the above reads. */
  readonly unhandledCritical: ReadonlyArray<string>;
  /** Every extension none of the above reads, critical or not, for a caller that reads its own. */
  readonly others: ReadonlyArray<OtherExtension>;
}

/** An extension {@link Extensions} does not read, for the caller to read. */
export interface OtherExtension {
  /** Dotted OID. */
  readonly id: string;
  readonly critical: boolean;
  /** The element its `OCTET STRING` wraps, encoded. */
  readonly value: Uint8Array;
}

/** What is signed, by what, and the signature. */
interface Signed {
  /** The signed part, encoded. */
  readonly tbs: Uint8Array;
  /** The signature algorithm's OID hex. */
  readonly signatureAlgorithm: string;
  readonly signature: Uint8Array;
  readonly issuer: Uint8Array;
}

/** One certificate, read. */
export interface Certificate extends Signed {
  readonly der: Uint8Array;
  /** The serial number's contents, as lower-case hex. */
  readonly serialNumber: string;
  readonly subject: Uint8Array;
  readonly commonName: Option.Option<string>;
  /** Epoch milliseconds. */
  readonly notBefore: number;
  readonly notAfter: number;
  readonly spki: Uint8Array;
  readonly key: PublicKeyFacts;
  readonly extensions: Extensions;
}

/** What a CRL's `issuingDistributionPoint` limits it to. */
export interface CrlScope {
  readonly distributionPoint: Option.Option<Uint8Array>;
  readonly onlyUserCerts: boolean;
  readonly onlyCaCerts: boolean;
  /** Indirect, reason-partitioned or attribute-certificate CRLs, which nothing here reads. */
  readonly unsupported: boolean;
}

/** One certificate revocation list, read. */
export interface Crl extends Signed {
  /** Epoch milliseconds. */
  readonly thisUpdate: number;
  readonly nextUpdate: Option.Option<number>;
  /** The revoked serial numbers, as lower-case hex. */
  readonly revoked: ReadonlyArray<string>;
  readonly scope: CrlScope;
  /** Dotted OIDs of the critical CRL or entry extensions nothing here reads. */
  readonly unhandledCritical: ReadonlyArray<string>;
}

const STRING_TAGS: ReadonlyArray<number> = [TAG.utf8String, TAG.printableString, TAG.ia5String];

const text = (bytes: Uint8Array, tlv: Tlv): Option.Option<string> =>
  Array.contains(STRING_TAGS, tlv.tag)
    ? Option.some(new TextDecoder().decode(contents(bytes, tlv)))
    : Option.none();

/** One `Extension`: its id, criticality and the element its `OCTET STRING` wraps. */
interface ExtensionRead {
  readonly id: string;
  readonly oid: Tlv;
  readonly critical: boolean;
  readonly value: Tlv;
}

const readExtension = (bytes: Uint8Array, extension: Tlv): Read<ExtensionRead> =>
  Result.gen(function* () {
    const parts = yield* children(bytes, yield* ofTag(extension, TAG.sequence, "an extension"));
    const oid = yield* nth(parts, 0, TAG.oid, "an extension id");
    const critical = Option.exists(
      Array.get(parts, 1),
      (flag) => flag.tag === TAG.boolean && booleanOf(bytes, flag),
    );
    const wrapper = yield* nth(parts, parts.length - 1, TAG.octetString, "an extension value");
    const value = yield* inner(bytes, wrapper);

    return { id: hexOf(bytes, oid), oid, critical, value };
  });

/** The extensions inside an explicit `[n]` wrapper, or none. */
const extensionList = (bytes: Uint8Array, wrapper: Option.Option<Tlv>) =>
  Option.match(wrapper, {
    onNone: () => Result.succeed([]),
    onSome: (explicit) =>
      Result.gen(function* () {
        const list = yield* ofTag(yield* inner(bytes, explicit), TAG.sequence, "extensions");
        return yield* Result.all(
          Array.map(yield* children(bytes, list), (extension) => readExtension(bytes, extension)),
        );
      }),
  });

const oidList = (bytes: Uint8Array, value: Tlv, what: string): Read<ReadonlyArray<string>> =>
  Result.gen(function* () {
    const list = yield* children(bytes, yield* ofTag(value, TAG.sequence, what));
    return yield* Result.all(
      Array.map(list, (item) =>
        Result.flatMap(ofTag(item, TAG.oid, what), (oid) => dottedOid(bytes, oid)),
      ),
    );
  });

const readBasicConstraints = (bytes: Uint8Array, value: Tlv): Read<BasicConstraints> =>
  Result.gen(function* () {
    const fields = yield* children(bytes, yield* ofTag(value, TAG.sequence, "basic constraints"));

    // `cA` is DEFAULT FALSE, so DER omits it unless it is true.
    const isCa = Option.exists(
      Array.get(fields, 0),
      (flag) => flag.tag === TAG.boolean && booleanOf(bytes, flag),
    );
    const length = Array.findFirst(fields, (field) => field.tag === TAG.integer);
    return {
      isCa,
      pathLength: Option.isSome(length)
        ? Option.some(yield* smallInteger(bytes, length.value))
        : Option.none(),
    };
  });

/** `certificatePolicies`: each `PolicyInformation`'s policy id, qualifiers ignored. */
const readPolicies = (bytes: Uint8Array, value: Tlv): Read<ReadonlyArray<string>> =>
  Result.gen(function* () {
    const list = yield* children(bytes, yield* ofTag(value, TAG.sequence, "certificate policies"));
    return yield* Result.all(
      Array.map(list, (information) =>
        Result.gen(function* () {
          const fields = yield* children(
            bytes,
            yield* ofTag(information, TAG.sequence, "a policy"),
          );
          return yield* dottedOid(bytes, yield* nth(fields, 0, TAG.oid, "a policy id"));
        }),
      ),
    );
  });

const NO_NAMES: AlternativeNames = { emails: [], userPrincipalNames: [], fascNs: [], uris: [] };

/** One `otherName`'s contribution to {@link AlternativeNames}. */
const readOtherName = (bytes: Uint8Array, name: Tlv): Read<Partial<AlternativeNames>> =>
  Result.gen(function* () {
    const fields = yield* children(bytes, name);
    const typeId = hexOf(bytes, yield* nth(fields, 0, TAG.oid, "an otherName type"));
    const value = yield* inner(
      bytes,
      yield* nth(fields, 1, CONTEXT.explicit0, "an otherName value"),
    );

    if (typeId === OTHER_NAME.upn) {
      return { userPrincipalNames: Option.toArray(text(bytes, value)) };
    }
    if (typeId === OTHER_NAME.fascN && value.tag === TAG.octetString) {
      return { fascNs: [hexOf(bytes, value)] };
    }
    return {};
  });

const readGeneralName = (bytes: Uint8Array, name: Tlv): Read<Partial<AlternativeNames>> => {
  const ascii = () => new TextDecoder().decode(contents(bytes, name));
  if (name.tag === CONTEXT.rfc822Name) return Result.succeed({ emails: [ascii()] });
  if (name.tag === CONTEXT.uri) return Result.succeed({ uris: [ascii()] });
  if (name.tag === CONTEXT.otherName) return readOtherName(bytes, name);
  return Result.succeed({});
};

const readAlternativeNames = (bytes: Uint8Array, value: Tlv): Read<AlternativeNames> =>
  Result.gen(function* () {
    const list = yield* children(bytes, yield* ofTag(value, TAG.sequence, "alternative names"));
    const parts = yield* Result.all(Array.map(list, (name) => readGeneralName(bytes, name)));

    return {
      emails: Array.flatMap(parts, (part) => part.emails ?? []),
      userPrincipalNames: Array.flatMap(parts, (part) => part.userPrincipalNames ?? []),
      fascNs: Array.flatMap(parts, (part) => part.fascNs ?? []),
      uris: Array.flatMap(parts, (part) => part.uris ?? []),
    };
  });

/** Each `DistributionPoint`'s `distributionPoint` name, encoded. */
const readDistributionPoints = (bytes: Uint8Array, value: Tlv): Read<ReadonlyArray<Uint8Array>> =>
  Result.gen(function* () {
    const points = yield* children(bytes, yield* ofTag(value, TAG.sequence, "distribution points"));
    const names = yield* Result.all(
      Array.map(points, (point) =>
        Result.map(children(bytes, point), (fields) =>
          Option.map(
            Array.findFirst(fields, (field) => field.tag === CONTEXT.distributionPoint),
            (name) => encoded(bytes, name),
          ),
        ),
      ),
    );

    return Array.getSomes(names);
  });

const NO_EXTENSIONS: Extensions = {
  basicConstraints: Option.none(),
  keyUsage: Option.none(),
  extendedKeyUsage: Option.none(),
  policies: Option.none(),
  alternativeNames: NO_NAMES,
  distributionPoints: [],
  hasNameConstraints: false,
  subjectKeyIdentifier: Option.none(),
  unhandledCritical: [],
  others: [],
};

/** Extensions that are read for nothing and are never critical in practice; a critical one is still refused. */
const IGNORED: ReadonlyArray<string> = [EXT.authorityKeyIdentifier, EXT.authorityInfoAccess];

const START_EXTENSIONS: Read<Extensions> = Result.succeed(NO_EXTENSIONS);

const applyExtension = (
  bytes: Uint8Array,
  extensions: Extensions,
  extension: ExtensionRead,
): Read<Extensions> => {
  const { id, value } = extension;
  const set =
    <K extends keyof Extensions>(key: K) =>
    (found: Extensions[K]) => ({
      ...extensions,
      [key]: found,
    });
  if (id === EXT.basicConstraints) {
    return Result.map(readBasicConstraints(bytes, value), (found) =>
      set("basicConstraints")(Option.some(found)),
    );
  }
  if (id === EXT.keyUsage) {
    return Result.map(namedBits(bytes, value), (bits) => set("keyUsage")(Option.some(bits)));
  }
  if (id === EXT.extKeyUsage) {
    return Result.map(oidList(bytes, value, "extended key usage"), (usages) =>
      set("extendedKeyUsage")(Option.some(usages)),
    );
  }
  if (id === EXT.certificatePolicies) {
    return Result.map(readPolicies(bytes, value), (policies) =>
      set("policies")(Option.some(policies)),
    );
  }
  if (id === EXT.subjectAltName) {
    return Result.map(readAlternativeNames(bytes, value), set("alternativeNames"));
  }
  if (id === EXT.crlDistributionPoints) {
    return Result.map(readDistributionPoints(bytes, value), set("distributionPoints"));
  }
  if (id === EXT.nameConstraints) return Result.succeed(set("hasNameConstraints")(true));
  if (id === EXT.subjectKeyIdentifier) {
    return Result.map(ofTag(value, TAG.octetString, "a key identifier"), (identifier) =>
      set("subjectKeyIdentifier")(Option.some(hexOf(bytes, identifier))),
    );
  }
  if (Array.contains(IGNORED, id)) return Result.succeed(extensions);
  return Result.map(dottedOid(bytes, extension.oid), (dotted) => {
    const withOther: Extensions = {
      ...extensions,
      others: [
        ...extensions.others,
        { id: dotted, critical: extension.critical, value: encoded(bytes, value) },
      ],
    };
    return extension.critical
      ? { ...withOther, unhandledCritical: [...extensions.unhandledCritical, dotted] }
      : withOther;
  });
};

const readCommonName = (bytes: Uint8Array, name: Tlv): Read<Option.Option<string>> =>
  Result.gen(function* () {
    const sets = yield* children(bytes, name);
    const attributes = Array.flatten(
      yield* Result.all(Array.map(sets, (set) => children(bytes, set))),
    );
    const pairs = yield* Result.all(
      Array.map(attributes, (attribute) => children(bytes, attribute)),
    );

    return Array.findFirst(pairs, (pair) =>
      Option.flatMap(
        Option.filter(
          Array.get(pair, 0),
          (oid) => oid.tag === TAG.oid && hexOf(bytes, oid) === COMMON_NAME,
        ),
        () => Option.flatMap(Array.get(pair, 1), (value) => text(bytes, value)),
      ),
    );
  });

/** The `AlgorithmIdentifier`'s OID hex; parameters other than NULL or absent are refused. */
const readAlgorithm = (bytes: Uint8Array, tlv: Tlv): Read<string> =>
  Result.gen(function* () {
    const fields = yield* children(bytes, yield* ofTag(tlv, TAG.sequence, "an algorithm"));

    return hexOf(bytes, yield* nth(fields, 0, TAG.oid, "an algorithm id"));
  });

/** `SEQUENCE { tbs, signatureAlgorithm, signatureValue }`, with the two algorithm fields agreeing. */
const readSigned = (
  bytes: Uint8Array,
  what: string,
): Read<{
  readonly tbs: Tlv;
  readonly signatureAlgorithm: string;
  readonly signature: Uint8Array;
}> =>
  Result.gen(function* () {
    const outer = yield* readWhole(bytes, TAG.sequence, what);
    const parts = yield* children(bytes, outer);
    if (parts.length !== 3) return yield* Result.fail(`expected ${what}`);
    const tbs = yield* nth(parts, 0, TAG.sequence, `${what} body`);
    const signatureAlgorithm = yield* readAlgorithm(
      bytes,
      yield* nth(parts, 1, TAG.sequence, "a signature algorithm"),
    );
    const bits = yield* nth(parts, 2, TAG.bitString, "a signature");
    if (bits.end <= bits.start || byteAt(bytes, bits.start) !== 0) {
      return yield* Result.fail("malformed signature");
    }

    return { tbs, signatureAlgorithm, signature: bytes.slice(bits.start + 1, bits.end) };
  });

/** Read one DER certificate. */
export const readCertificate = (der: Uint8Array): Read<Certificate> =>
  Result.gen(function* () {
    const { tbs, signatureAlgorithm, signature } = yield* readSigned(der, "a certificate");
    const fields = yield* children(der, tbs);
    const versioned = Option.exists(
      Array.get(fields, 0),
      (field) => field.tag === CONTEXT.explicit0,
    );
    const rest = versioned ? Array.drop(fields, 1) : fields;
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, …
    const serial = yield* nth(rest, 0, TAG.integer, "a serial number");
    const innerAlgorithm = yield* readAlgorithm(
      der,
      yield* nth(rest, 1, TAG.sequence, "an algorithm"),
    );
    if (innerAlgorithm !== signatureAlgorithm) {
      return yield* Result.fail("signature algorithms disagree");
    }
    const issuer = yield* nth(rest, 2, TAG.sequence, "an issuer");
    const validity = yield* children(der, yield* nth(rest, 3, TAG.sequence, "a validity period"));
    const subject = yield* nth(rest, 4, TAG.sequence, "a subject");
    const spki = yield* nth(rest, 5, TAG.sequence, "a public key");
    const timeAt = (index: number) =>
      Result.flatMap(
        Result.fromOption(
          Option.filter(Array.get(validity, index), isTime),
          () => "expected a time",
        ),
        (time) => readTime(der, time),
      );
    const notBefore = yield* timeAt(0);
    const notAfter = yield* timeAt(1);
    const extensions = yield* extensionList(
      der,
      Array.findFirst(Array.drop(rest, 6), (field) => field.tag === TAG.explicit3),
    );

    return {
      der,
      tbs: encoded(der, tbs),
      signatureAlgorithm,
      signature,
      serialNumber: hexOf(der, serial),
      issuer: encoded(der, issuer),
      subject: encoded(der, subject),
      commonName: yield* readCommonName(der, subject),
      notBefore,
      notAfter,
      spki: encoded(der, spki),
      key: yield* readKey(der, spki),
      extensions: yield* Array.reduce(extensions, START_EXTENSIONS, (read, extension) =>
        Result.flatMap(read, (found) => applyExtension(der, found, extension)),
      ),
    };
  });

const readScope = (bytes: Uint8Array, value: Tlv): Read<CrlScope> =>
  Result.gen(function* () {
    const fields = yield* children(
      bytes,
      yield* ofTag(value, TAG.sequence, "an issuing distribution point"),
    );

    const flag = (tag: number) =>
      Option.exists(
        Array.findFirst(fields, (field) => field.tag === tag),
        (field) => booleanOf(bytes, field),
      );
    return {
      distributionPoint: Option.map(
        Array.findFirst(fields, (field) => field.tag === CONTEXT.distributionPoint),
        (name) => encoded(bytes, name),
      ),
      onlyUserCerts: flag(CONTEXT.onlyUserCerts),
      onlyCaCerts: flag(CONTEXT.onlyCaCerts),
      unsupported:
        flag(CONTEXT.indirectCrl) ||
        flag(CONTEXT.onlyAttributeCerts) ||
        fields.some((field) => field.tag === CONTEXT.onlySomeReasons),
    };
  });

const WHOLE_SCOPE: CrlScope = {
  distributionPoint: Option.none(),
  onlyUserCerts: false,
  onlyCaCerts: false,
  unsupported: false,
};

/** The dotted ids of the critical extensions in `extensions` that `handled` leaves out. */
const criticalOids = (
  bytes: Uint8Array,
  extensions: ReadonlyArray<ExtensionRead>,
  handled: ReadonlyArray<string>,
): Read<ReadonlyArray<string>> =>
  Result.all(
    Array.map(
      Array.filter(
        extensions,
        (extension) => extension.critical && !handled.includes(extension.id),
      ),
      (extension) => dottedOid(bytes, extension.oid),
    ),
  );

/** One `revokedCertificates` entry: its serial, and any critical entry extension. */
const readEntry = (
  bytes: Uint8Array,
  entry: Tlv,
): Read<{ readonly serial: string; readonly unhandledCritical: ReadonlyArray<string> }> =>
  Result.gen(function* () {
    const fields = yield* children(bytes, yield* ofTag(entry, TAG.sequence, "a revoked entry"));
    const serial = yield* nth(fields, 0, TAG.integer, "a revoked serial");
    const entryExtensions = yield* Option.match(
      Array.findFirst(Array.drop(fields, 2), (field) => field.tag === TAG.sequence),
      {
        onNone: () => Result.succeed([]),
        onSome: (list) =>
          Result.flatMap(children(bytes, list), (items) =>
            Result.all(Array.map(items, (item) => readExtension(bytes, item))),
          ),
      },
    );

    return {
      serial: hexOf(bytes, serial),
      unhandledCritical: yield* criticalOids(bytes, entryExtensions, [EXT.reasonCode]),
    };
  });

/** Read one DER CRL. */
export const readCrl = (der: Uint8Array): Read<Crl> =>
  Result.gen(function* () {
    const { tbs, signatureAlgorithm, signature } = yield* readSigned(der, "a CRL");
    const fields = yield* children(der, tbs);
    const rest = Option.exists(Array.get(fields, 0), (field) => field.tag === TAG.integer)
      ? Array.drop(fields, 1)
      : fields;
    const innerAlgorithm = yield* readAlgorithm(
      der,
      yield* nth(rest, 0, TAG.sequence, "an algorithm"),
    );
    if (innerAlgorithm !== signatureAlgorithm) {
      return yield* Result.fail("signature algorithms disagree");
    }
    const issuer = yield* nth(rest, 1, TAG.sequence, "an issuer");
    const thisUpdate = yield* readTime(
      der,
      yield* Result.fromOption(Option.filter(Array.get(rest, 2), isTime), () => "expected a time"),
    );
    const nextField = Option.filter(Array.get(rest, 3), isTime);
    const nextUpdate = Option.isSome(nextField)
      ? Option.some(yield* readTime(der, nextField.value))
      : Option.none<number>();
    const tail = Array.drop(rest, Option.isSome(nextField) ? 4 : 3);
    const entries = yield* Option.match(
      Array.findFirst(tail, (field) => field.tag === TAG.sequence),
      {
        onNone: () => Result.succeed([]),
        onSome: (list) =>
          Result.flatMap(children(der, list), (items) =>
            Result.all(Array.map(items, (item) => readEntry(der, item))),
          ),
      },
    );
    const extensions = yield* extensionList(
      der,
      Array.findFirst(tail, (field) => field.tag === CONTEXT.explicit0),
    );
    const scopeExtension = Array.findFirst(
      extensions,
      (extension) => extension.id === EXT.issuingDistributionPoint,
    );
    const scope = Option.isSome(scopeExtension)
      ? yield* readScope(der, scopeExtension.value.value)
      : WHOLE_SCOPE;
    const handled: ReadonlyArray<string> = [
      EXT.crlNumber,
      EXT.authorityKeyIdentifier,
      EXT.issuingDistributionPoint,
    ];
    const unhandledCritical = yield* criticalOids(der, extensions, handled);

    return {
      tbs: encoded(der, tbs),
      signatureAlgorithm,
      signature,
      issuer: encoded(der, issuer),
      thisUpdate,
      nextUpdate,
      revoked: Array.map(entries, (entry) => entry.serial),
      scope,
      unhandledCritical: [
        ...unhandledCritical,
        ...Array.flatMap(entries, (entry) => entry.unhandledCritical),
      ],
    };
  });

/**
 * The DER items `input` holds: each PEM block labelled `label`, else the
 * whole text as one bare base64 item, or the bytes themselves.
 */
export const derItems = (
  input: string | Uint8Array,
  label: string,
): Read<ReadonlyArray<Uint8Array>> => {
  if (!Predicate.isString(input)) return Result.succeed([input]);
  const blocks = pemBlocks(input);
  if (!Array.isReadonlyArrayNonEmpty(blocks)) return Result.map(decodeBase64(input), Array.of);
  if (blocks.some((block) => block.label !== label)) {
    return Result.fail(`holds a PEM block that is not a ${label}`);
  }
  return Result.all(Array.map(blocks, (block) => decodeBase64(block.body)));
};

/** The JWS name of the algorithm that signed `signed`, when it is one this module verifies. */
export const signatureAlgorithmName = (signed: Signed): Option.Option<Jwk.AsymmetricAlgorithm> =>
  Option.map(Record.get(SIGNATURE_ALGORITHMS, signed.signatureAlgorithm), (known) => known.jws);

const CURVE_SIZE = { "P-256": 32, "P-384": 48, "P-521": 66 } as const;

const CURVE_ALGORITHM = {
  "P-256": Signature.ecdsaP256,
  "P-384": Signature.ecdsaP384,
  "P-521": Signature.ecdsaP521,
} as const;

/** A DER `Ecdsa-Sig-Value` as IEEE P1363 `r || s`, each half `size` bytes. */
const ecdsaP1363 = (signature: Uint8Array, size: number): Option.Option<Uint8Array> =>
  Result.getSuccess(
    Result.gen(function* () {
      const outer = yield* readWhole(signature, TAG.sequence, "an ECDSA signature");
      const parts = yield* children(signature, outer);
      if (parts.length !== 2) return yield* Result.fail("expected two integers");
      const halves = yield* Result.all(
        Array.map(parts, (part) =>
          Result.flatMap(ofTag(part, TAG.integer, "an integer"), (integer) => {
            const raw = contents(signature, integer);
            const value = raw.length > 1 && raw[0] === 0 ? raw.subarray(1) : raw;
            return value.length > size || value.byteLength === 0
              ? Result.fail("integer too long")
              : Result.succeed(value);
          }),
        ),
      );

      const out = new Uint8Array(size * 2);
      halves.forEach((half, index) => out.set(half, (index + 1) * size - half.length));
      return out;
    }),
  );

/**
 * Whether `signed` carries a valid signature by `issuerSpki`'s key. `false`
 * for a signature algorithm this module does not verify or that does not suit
 * the key; fails only when the runtime cannot import the key.
 */
const verifySignature = (
  signed: Signed,
  issuer: Pick<Certificate, "spki" | "key">,
): Effect.Effect<boolean, CryptoError.CryptoError, Signature.Signature> =>
  Effect.gen(function* () {
    const known = Record.get(SIGNATURE_ALGORITHMS, signed.signatureAlgorithm);
    if (Option.isNone(known) || known.value.key !== issuer.key.type) return false;
    const { hash } = known.value;
    const key = issuer.key;
    const verifier = yield* Signature.Signature;
    if (key.type === "ec" && Option.isSome(hash)) {
      const algorithm = { ...CURVE_ALGORITHM[key.curve], hash: hash.value };
      const publicKey = yield* KeyFormat.decodePublic(KeyFormat.spki, algorithm, issuer.spki);
      const raw = ecdsaP1363(signed.signature, CURVE_SIZE[key.curve]);
      return Option.isSome(raw) ? yield* verifier.verify(publicKey, raw.value, signed.tbs) : false;
    }
    if (key.type === "rsa" && Option.isSome(hash)) {
      const algorithm = Signature.rsaPkcs1v15({ hash: hash.value, modulusLength: key.modulusBits });
      const publicKey = yield* KeyFormat.decodePublic(KeyFormat.spki, algorithm, issuer.spki);
      return yield* verifier.verify(publicKey, signed.signature, signed.tbs);
    }
    if (key.type === "ed25519") {
      const publicKey = yield* KeyFormat.decodePublic(
        KeyFormat.spki,
        Signature.ed25519,
        issuer.spki,
      );
      return yield* verifier.verify(publicKey, signed.signature, signed.tbs);
    }

    return false;
  });

/** Whether two encoded names are the same, byte for byte (RFC 5280 §7.1's binary comparison). */
export const sameBytes = (left: Uint8Array, right: Uint8Array): boolean =>
  left.length === right.length && left.every((byte, index) => byte === right[index]);

/** One attribute of a distinguished name: its dotted type and its text. */
export interface NameAttribute {
  readonly type: string;
  readonly value: string;
}

/** The attributes of an encoded distinguished name with a text value, in order. */
export const nameAttributes = (name: Uint8Array): Read<ReadonlyArray<NameAttribute>> =>
  Result.gen(function* () {
    const sets = yield* children(name, yield* readWhole(name, TAG.sequence, "a name"));
    const attributes = Array.flatten(
      yield* Result.all(Array.map(sets, (set) => children(name, set))),
    );
    const pairs = yield* Result.all(
      Array.map(attributes, (attribute) => children(name, attribute)),
    );
    const decoded = yield* Result.all(
      Array.map(pairs, (pair) => {
        const type = Option.filter(Array.get(pair, 0), (oid) => oid.tag === TAG.oid);
        const value = Option.flatMap(Array.get(pair, 1), (field) => text(name, field));
        return Option.isSome(type) && Option.isSome(value)
          ? Result.map(dottedOid(name, type.value), (dotted) => [
              { type: dotted, value: value.value },
            ])
          : Result.succeed([]);
      }),
    );

    return Array.flatten(decoded);
  });

// ---------------------------------------------------------------------------
// Certification paths
// ---------------------------------------------------------------------------

/** A path: the leaf first, then each intermediate, then the trust anchor. */
export type Path = ReadonlyArray<Certificate>;

/** Whether `basicConstraints` makes `certificate` a CA. */
export const isCa = (certificate: Certificate): boolean =>
  Option.exists(certificate.extensions.basicConstraints, (constraints) => constraints.isCa);

/** Whether `certificate`'s key usage allows `bit`; a certificate without the extension allows any. */
export const allowsUse = (certificate: Certificate, bit: number): boolean =>
  Option.match(certificate.extensions.keyUsage, {
    onNone: () => true,
    onSome: (bits) => hasBit(bits, bit),
  });

/** The first `Some` that `transform` answers for `items`, in order. */
export const firstSome = <A, B, E, R>(
  items: ReadonlyArray<A>,
  transform: (item: A) => Effect.Effect<Option.Option<B>, E, R>,
): Effect.Effect<Option.Option<B>, E, R> =>
  Option.match(Array.head(items), {
    onNone: () => Effect.succeedNone,
    onSome: (head) =>
      Effect.filterOrElse(transform(head), Option.isSome, () =>
        firstSome(Array.drop(items, 1), transform),
      ),
  });

/** Where {@link buildPath} looks for issuers, and how it judges a signature. */
export interface PathSearch {
  readonly anchors: ReadonlyArray<Certificate>;
  readonly intermediates: ReadonlyArray<Certificate>;
  /** The most certificates a path may hold before its anchor. */
  readonly maxLength: number;
  /** Whether `issuer` signed `signed` with an algorithm the caller allows. */
  readonly signedBy: (signed: Certificate, issuer: Certificate) => Effect.Effect<boolean>;
}

/**
 * The most signatures one {@link buildPath} verifies. The sender picks the
 * intermediates, and certificates that all issue one another make a path for
 * each ordering of them.
 */
const MAX_SIGNATURE_CHECKS = 100;

/**
 * A path from `leaf` to one of `search.anchors`, each certificate signed by
 * the next, through `search.intermediates`; an anchor is preferred to an
 * intermediate at each step, and no certificate appears twice. `None` too once
 * {@link MAX_SIGNATURE_CHECKS} signatures have not found one.
 */
export const buildPath = Effect.fnUntraced(function* (leaf: Certificate, search: PathSearch) {
  const checks = yield* Ref.make(0);
  const signedBy = (signed: Certificate, issuer: Certificate) =>
    Effect.flatMap(
      Ref.getAndUpdate(checks, (made) => made + 1),
      (made) =>
        made < MAX_SIGNATURE_CHECKS ? search.signedBy(signed, issuer) : Effect.succeed(false),
    );
  const extend = (path: Path): Effect.Effect<Option.Option<Path>> => {
    const current = path[path.length - 1];
    if (current === undefined || path.length > search.maxLength) return Effect.succeedNone;
    const issuersIn = (candidates: ReadonlyArray<Certificate>) =>
      Array.filter(
        candidates,
        (candidate) =>
          sameBytes(candidate.subject, current.issuer) &&
          !path.some((held) => sameBytes(held.der, candidate.der)),
      );
    return Effect.filterOrElse(
      firstSome(issuersIn(search.anchors), (anchor) =>
        Effect.map(signedBy(current, anchor), (ok) =>
          ok ? Option.some(Array.append(path, anchor)) : Option.none(),
        ),
      ),
      Option.isSome,
      () =>
        firstSome(issuersIn(search.intermediates), (intermediate) =>
          Effect.flatMap(signedBy(current, intermediate), (ok) =>
            ok ? extend(Array.append(path, intermediate)) : Effect.succeedNone,
          ),
        ),
    );
  };
  return yield* extend([leaf]);
});

/** A rule of RFC 5280 path validation a path breaks, whatever the leaf is for. */
export interface PathViolation {
  readonly reason: "not-yet-valid" | "expired" | "key" | "extension";
  readonly message: string;
}

/**
 * The first rule `path` breaks that holds for every leaf: each certificate
 * within its validity (`toleranceMs` either side), no RSA key under
 * `minRsaModulusBits`, no critical extension this reader does not handle,
 * no name constraints. The issuer rules are {@link issuersMayIssue}; what the
 * leaf may be used for is the caller's.
 */
export const pathViolation = (
  path: Path,
  options: {
    readonly now: number;
    readonly toleranceMs: number;
    readonly minRsaModulusBits: number;
  },
): Option.Option<PathViolation> => {
  const { now, toleranceMs, minRsaModulusBits } = options;
  const violation = (reason: PathViolation["reason"], message: string) =>
    Option.some({ reason, message });
  if (path.some((certificate) => now + toleranceMs < certificate.notBefore)) {
    return violation("not-yet-valid", "A certificate in the path is not valid yet");
  }
  if (path.some((certificate) => now - toleranceMs > certificate.notAfter)) {
    return violation("expired", "A certificate in the path has expired");
  }
  if (
    path.some(
      (certificate) =>
        certificate.key.type === "rsa" && certificate.key.modulusBits < minRsaModulusBits,
    )
  ) {
    return violation(
      "key",
      `A certificate in the path holds an RSA key under ${minRsaModulusBits} bits`,
    );
  }
  if (
    path.some((certificate) =>
      Array.isReadonlyArrayNonEmpty(certificate.extensions.unhandledCritical),
    )
  ) {
    return violation(
      "extension",
      "A certificate in the path has a critical extension that is not supported",
    );
  }
  if (path.some((certificate) => certificate.extensions.hasNameConstraints)) {
    return violation("extension", "Name constraints are not supported");
  }
  return Option.none();
};

/**
 * Whether every certificate above the leaf is a CA by `basicConstraints`,
 * may sign certificates by its key usage, and holds its `pathLen`.
 */
export const issuersMayIssue = (path: Path): boolean =>
  Array.drop(path, 1).every(
    (issuer, index) =>
      isCa(issuer) &&
      allowsUse(issuer, KEY_USAGE.keyCertSign) &&
      Option.exists(
        issuer.extensions.basicConstraints,
        (constraints) =>
          // The intermediates below this issuer: the path between the leaf and it.
          Option.getOrElse(constraints.pathLength, () => Number.POSITIVE_INFINITY) >= index,
      ),
  );

/**
 * Whether `issuer` signed `signed` with an algorithm `profile` allows; a
 * runtime that cannot import the key answers `false`.
 */
export const profileSignedBy =
  (profile: CryptoProfile.Profile, signer: Context.Context<Signature.Signature>) =>
  (signed: Signed, issuer: Pick<Certificate, "spki" | "key">): Effect.Effect<boolean> =>
    Option.exists(signatureAlgorithmName(signed), (name) =>
      CryptoProfile.allowsJwsAlgorithm(profile, name),
    )
      ? verifySignature(signed, issuer).pipe(
          Effect.provide(signer),
          Effect.orElseSucceed(() => false),
        )
      : Effect.succeed(false);
