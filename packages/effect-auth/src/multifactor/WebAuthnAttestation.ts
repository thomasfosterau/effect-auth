/**
 * Verifies WebAuthn attestation statements (WebAuthn Level 3 §8): the
 * `packed`, `tpm`, `android-key`, `fido-u2f`, `apple` and `none` formats,
 * over the core's own X.509 and DER readers so it runs on Workers. A
 * statement that verifies names the certificate chain, if any, that vouches
 * for the authenticator; whether that chain reaches a trusted root is
 * {@link anchoredChain}'s question.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as String from "effect/String";
import { Digest, type Signature } from "effect/crypto";
import * as Cipher from "../Cipher.ts";
import {
  children,
  contents,
  type PublicKeyFacts,
  type Read,
  readWhole,
  smallInteger,
  TAG,
  type Tlv,
} from "../Der.ts";
import {
  buildPath,
  type Certificate,
  isCa,
  issuersMayIssue,
  nameAttributes,
  pathViolation,
  readCertificate,
  sameBytes,
} from "../X509.ts";
import {
  type CBORMap,
  type CBORValue,
  coseAlgorithmEdDSA,
  coseAlgorithmES256,
  coseAlgorithmRS256,
  coseEllipticCurveP256,
  type COSEPublicKey,
} from "./WebAuthnCodec.ts";

/** What a verified statement says vouches for the credential. */
export type Statement =
  /** No statement: `none`, or a format read under `attestation: "none"`. */
  | { readonly kind: "none" }
  /** Signed by the credential's own key: proves possession, says nothing of the model. */
  | { readonly kind: "self" }
  /** Vouched for by a certificate chain, leaf first, not yet anchored. */
  | { readonly kind: "certified"; readonly chain: Array.NonEmptyReadonlyArray<Certificate> };

/** What {@link verifyStatement} reads from the registration. */
export interface StatementInput {
  readonly format: string;
  readonly statement: CBORMap;
  /** The authenticator data as encoded. */
  readonly authenticatorData: Uint8Array;
  readonly clientDataHash: Uint8Array;
  readonly credentialId: Uint8Array;
  readonly credentialKey: COSEPublicKey;
  readonly credentialAlgorithm: number;
  /** The credential's key as SPKI DER, as the service stores it. */
  readonly credentialSpki: Uint8Array;
  readonly aaguid: Uint8Array;
  /** Whether the crypto profile allows a COSE algorithm for a statement signature. */
  readonly allowsAlgorithm: (algorithm: number) => boolean;
}

/** A refusal, as the reason the statement does not verify. */
type Verified<A> = Effect.Effect<A, string, Signature.Signature | Digest.Digest>;

const refuse = (reason: string): Effect.Effect<never, string> => Effect.fail(reason);

// ---------------------------------------------------------------------------
// Statement fields
// ---------------------------------------------------------------------------

const field = <A extends CBORValue>(
  statement: CBORMap,
  name: string,
  is: (value: CBORValue) => value is A,
): Effect.Effect<A, string> => {
  const value = statement.get(name);
  return value !== undefined && is(value)
    ? Effect.succeed(value)
    : refuse(`missing or invalid '${name}'`);
};

const isBytes = (value: CBORValue): value is Uint8Array => value instanceof Uint8Array;
const isInteger = (value: CBORValue): value is number =>
  Predicate.isNumber(value) && Number.isSafeInteger(value);
const isText = (value: CBORValue): value is string => Predicate.isString(value);
const isList = (value: CBORValue): value is ReadonlyArray<CBORValue> =>
  globalThis.Array.isArray(value);

/** `x5c`, read: at least one certificate, the attestation certificate first. */
const certificateChain = (
  statement: CBORMap,
): Effect.Effect<Array.NonEmptyReadonlyArray<Certificate>, string> =>
  Effect.gen(function* () {
    const list = yield* field(statement, "x5c", isList);
    const ders = Array.filter(list, isBytes);
    if (ders.length !== list.length || !Array.isReadonlyArrayNonEmpty(ders)) {
      return yield* refuse("missing or invalid 'x5c'");
    }
    const read = Result.all(Array.map(ders, readCertificate));
    if (Result.isFailure(read)) return yield* refuse(`an attestation certificate ${read.failure}`);
    const [leaf, ...rest] = read.success;
    if (leaf === undefined) return yield* refuse("missing or invalid 'x5c'");

    return [leaf, ...rest];
  });

/** The statement holds exactly `names`. */
const onlyFields = (
  statement: CBORMap,
  names: ReadonlyArray<string>,
): Effect.Effect<void, string> => {
  const extra = Array.filter(Array.fromIterable(statement.keys()), (key) => !names.includes(key));
  return Array.isReadonlyArrayNonEmpty(extra)
    ? refuse(`unexpected field '${extra[0]}'`)
    : Effect.void;
};

const concat = (...parts: ReadonlyArray<Uint8Array>): Uint8Array => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  Array.reduce(parts, 0, (offset, part) => {
    out.set(part, offset);
    return offset + part.length;
  });
  return out;
};

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/** The statement signature algorithms read here, by COSE id, with the key each needs. */
const STATEMENT_ALGORITHMS: Record.ReadonlyRecord<
  string,
  {
    readonly spki: Cipher.ClassicalSpkiAlgorithm;
    readonly suits: (key: PublicKeyFacts) => boolean;
    readonly hash: Digest.Algorithm;
  }
> = {
  [coseAlgorithmES256]: {
    spki: "ES256",
    suits: (key) => key.type === "ec" && key.curve === "P-256",
    hash: Digest.sha256,
  },
  [coseAlgorithmRS256]: { spki: "RS256", suits: (key) => key.type === "rsa", hash: Digest.sha256 },
  [coseAlgorithmEdDSA]: {
    spki: "EdDSA",
    suits: (key) => key.type === "ed25519",
    hash: Digest.sha512,
  },
};

const statementAlgorithm = (input: StatementInput, algorithm: number) =>
  Option.match(Record.get(STATEMENT_ALGORITHMS, globalThis.String(algorithm)), {
    onNone: () => refuse(`unsupported signature algorithm ${algorithm}`),
    onSome: (known) =>
      input.allowsAlgorithm(algorithm)
        ? Effect.succeed(known)
        : refuse(`signature algorithm ${algorithm} is not allowed`),
  });

/** Whether `signature` over `message` verifies under the SPKI key, as COSE `algorithm` signs. */
const verifies = (
  spki: Cipher.ClassicalSpkiAlgorithm,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Effect.Effect<boolean, never, Signature.Signature> =>
  Cipher.verifySpkiSignature(spki, publicKey, message, signature).pipe(
    Effect.orElseSucceed(() => false),
  );

/** `sig` over `message` by the attestation certificate's key, under `alg`. */
const signedByCertificate = (
  input: StatementInput,
  certificate: Certificate,
  message: Uint8Array,
): Verified<void> =>
  Effect.gen(function* () {
    const algorithm = yield* statementAlgorithm(
      input,
      yield* field(input.statement, "alg", isInteger),
    );
    if (!algorithm.suits(certificate.key)) {
      return yield* refuse("the attestation key does not suit the signature algorithm");
    }
    const signature = yield* field(input.statement, "sig", isBytes);
    if (!(yield* verifies(algorithm.spki, certificate.spki, message, signature))) {
      return yield* refuse("the attestation signature does not verify");
    }

    return undefined;
  });

// ---------------------------------------------------------------------------
// Certificate extensions
// ---------------------------------------------------------------------------

const OID = {
  fidoAaguid: "1.3.6.1.4.1.45724.1.1.4",
  androidKeyDescription: "1.3.6.1.4.1.11129.2.1.17",
  appleNonce: "1.2.840.113635.100.8.2",
  tcgAikCertificate: "2.23.133.8.3",
  country: "2.5.4.6",
  organization: "2.5.4.10",
  organizationalUnit: "2.5.4.11",
  commonName: "2.5.4.3",
} as const;

/** The element an extension wraps, when the certificate has it. */
const extension = (certificate: Certificate, id: string) =>
  Array.findFirst(certificate.extensions.others, (other) => other.id === id);

/**
 * WebAuthn §8.2.1 and §8.3.1: an `id-fido-gen-ce-aaguid` extension, when the
 * certificate has one, is not critical and names the authenticator data's AAGUID.
 */
const aaguidExtensionMatches = (
  certificate: Certificate,
  aaguid: Uint8Array,
): Effect.Effect<void, string> =>
  Option.match(extension(certificate, OID.fidoAaguid), {
    onNone: () => Effect.void,
    onSome: (found) => {
      const value = Result.map(readWhole(found.value, TAG.octetString, "an AAGUID"), (tlv) =>
        contents(found.value, tlv),
      );
      return !found.critical && Result.isSuccess(value) && sameBytes(value.success, aaguid)
        ? Effect.void
        : refuse("the attestation certificate names another AAGUID");
    },
  });

// ---------------------------------------------------------------------------
// Formats
// ---------------------------------------------------------------------------

/** §8.7: `none` carries an empty statement. */
const none = (input: StatementInput): Verified<Statement> =>
  input.statement.size === 0
    ? Effect.succeed({ kind: "none" })
    : refuse("a 'none' statement is not empty");

const signedData = (input: StatementInput) => concat(input.authenticatorData, input.clientDataHash);

/** §8.2.1: the attestation certificate's subject and constraints. */
const packedCertificate = (
  certificate: Certificate,
  aaguid: Uint8Array,
): Effect.Effect<void, string> =>
  Effect.gen(function* () {
    const attributes = yield* Effect.fromResult(nameAttributes(certificate.subject)).pipe(
      Effect.mapError((reason) => `the attestation certificate's subject ${reason}`),
    );
    const has = (type: string, value?: string) =>
      attributes.some(
        (attribute) =>
          attribute.type === type &&
          String.isNonEmpty(attribute.value) &&
          (value === undefined || attribute.value === value),
      );
    if (!(
      has(OID.country) &&
      has(OID.organization) &&
      has(OID.commonName) &&
      has(OID.organizationalUnit, "Authenticator Attestation")
    )) {
      return yield* refuse("the attestation certificate's subject is not an attestation subject");
    }
    if (isCa(certificate)) return yield* refuse("the attestation certificate is a CA");
    yield* aaguidExtensionMatches(certificate, aaguid);

    return undefined;
  });

/** §8.2: `packed`, signed by an attestation certificate or by the credential itself. */
const packed = (input: StatementInput): Verified<Statement> =>
  Effect.gen(function* () {
    const { statement } = input;
    if (statement.has("ecdaaKeyId")) return yield* refuse("ECDAA attestation is not supported");
    if (!statement.has("x5c")) {
      yield* onlyFields(statement, ["alg", "sig"]);
      const algorithm = yield* field(statement, "alg", isInteger);
      if (algorithm !== input.credentialAlgorithm) {
        return yield* refuse("a self attestation names another algorithm than the credential");
      }
      const known = yield* statementAlgorithm(input, algorithm);
      const signature = yield* field(statement, "sig", isBytes);
      if (!(yield* verifies(known.spki, input.credentialSpki, signedData(input), signature))) {
        return yield* refuse("the self attestation signature does not verify");
      }
      return { kind: "self" };
    }
    yield* onlyFields(statement, ["alg", "sig", "x5c"]);
    const chain = yield* certificateChain(statement);
    yield* signedByCertificate(input, chain[0], signedData(input));
    yield* packedCertificate(chain[0], input.aaguid);

    return { kind: "certified", chain };
  });

/** A big-endian unsigned integer as its minimal bytes. */
const integerBytes = (value: bigint): Uint8Array => {
  const hex = value.toString(16);
  // `0n` is one zero byte, as `withoutLeadingZeros` spells it.
  const even = hex.length % 2 === 0 ? hex : `0${hex}`;
  return Uint8Array.from(even.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
};

const fixedBytes = (value: bigint, size: number): Uint8Array => {
  const bytes = integerBytes(value);
  const out = new Uint8Array(size);
  out.set(bytes.subarray(Math.max(0, bytes.length - size)), Math.max(0, size - bytes.length));
  return out;
};

/** The credential's P-256 key as an uncompressed point, as U2F and TPM spell it. */
const p256Point = (
  input: StatementInput,
): Effect.Effect<{ readonly x: Uint8Array; readonly y: Uint8Array }, string> => {
  const ec2 = input.credentialKey.ec2();
  return Result.isSuccess(ec2) &&
    ec2.success.curve === coseEllipticCurveP256 &&
    input.credentialAlgorithm === coseAlgorithmES256
    ? Effect.succeed({ x: fixedBytes(ec2.success.x, 32), y: fixedBytes(ec2.success.y, 32) })
    : refuse("the credential is not a P-256 key");
};

/** §8.6: `fido-u2f`, an ES256 signature by the one attestation certificate's P-256 key. */
const fidoU2f = (input: StatementInput): Verified<Statement> =>
  Effect.gen(function* () {
    yield* onlyFields(input.statement, ["sig", "x5c"]);
    const chain = yield* certificateChain(input.statement);
    if (chain.length !== 1)
      return yield* refuse("a 'fido-u2f' statement holds more than one certificate");
    const certificate = chain[0];
    if (!(certificate.key.type === "ec" && certificate.key.curve === "P-256")) {
      return yield* refuse("the attestation key is not a P-256 key");
    }
    const { x: firstBytes, y: secondBytes } = yield* p256Point(input);
    const message = concat(
      Uint8Array.of(0),
      input.authenticatorData.subarray(0, 32),
      input.clientDataHash,
      input.credentialId,
      Uint8Array.of(4),
      firstBytes,
      secondBytes,
    );
    const signature = yield* field(input.statement, "sig", isBytes);
    if (!(yield* verifies("ES256", certificate.spki, message, signature))) {
      return yield* refuse("the attestation signature does not verify");
    }

    return { kind: "certified", chain };
  });

// --- android-key -------------------------------------------------------------

/** Android Keymaster tags (KeyDescription's AuthorizationList), by tag number. */
const KEYMASTER = { purpose: 1, allApplications: 600, origin: 702 } as const;
const KM_PURPOSE_SIGN = 2;
const KM_ORIGIN_GENERATED = 0;
/** `SecurityLevel`: 0 software, 1 trusted environment, 2 StrongBox. */
const SOFTWARE = 0;

const CONTEXT_CLASS = 0x80;

/** The explicitly tagged `[number]` entry of an `AuthorizationList`, unwrapped. */
const authorization = (
  bytes: Uint8Array,
  list: ReadonlyArray<Tlv>,
  number: number,
): Read<Option.Option<Tlv>> =>
  Option.match(
    Array.findFirst(
      list,
      (entry) => (entry.tag & 0xc0) === CONTEXT_CLASS && entry.tagNumber === number,
    ),
    {
      onNone: () => Result.succeed(Option.none()),
      onSome: (entry) =>
        Result.flatMap(children(bytes, entry), (wrapped) =>
          wrapped.length === 1 && wrapped[0] !== undefined
            ? Result.succeed(Option.some(wrapped[0]))
            : Result.fail("expected one authorization value"),
        ),
    },
  );

/** What WebAuthn §8.4.1 asks of a KeyDescription, read from its hardware-enforced list. */
const keyDescriptionHolds = (value: Uint8Array, clientDataHash: Uint8Array): Read<boolean> =>
  Result.gen(function* () {
    const fields = yield* children(
      value,
      yield* readWhole(value, TAG.sequence, "a key description"),
    );
    const [, securityLevel, , , challenge, , softwareEnforced, teeEnforced] = fields;
    if (
      securityLevel === undefined ||
      challenge?.tag !== TAG.octetString ||
      softwareEnforced?.tag !== TAG.sequence ||
      teeEnforced?.tag !== TAG.sequence ||
      fields.length !== 8
    ) {
      return yield* Result.fail("expected a key description");
    }
    const software = yield* children(value, softwareEnforced);
    const hardware = yield* children(value, teeEnforced);
    const allApplications = [
      ...Option.toArray(yield* authorization(value, software, KEYMASTER.allApplications)),
      ...Option.toArray(yield* authorization(value, hardware, KEYMASTER.allApplications)),
    ];
    const origin = yield* authorization(value, hardware, KEYMASTER.origin);
    const purposes = yield* authorization(value, hardware, KEYMASTER.purpose);
    const purposeValues = Option.isSome(purposes)
      ? yield* Result.all(
          Array.map(yield* children(value, purposes.value), (purpose) =>
            smallInteger(value, purpose),
          ),
        )
      : [];
    const originValue = Option.isSome(origin) ? yield* smallInteger(value, origin.value) : -1;

    return (
      (yield* smallInteger(value, securityLevel)) !== SOFTWARE &&
      sameBytes(contents(value, challenge), clientDataHash) &&
      Array.isReadonlyArrayEmpty(allApplications) &&
      originValue === KM_ORIGIN_GENERATED &&
      purposeValues.includes(KM_PURPOSE_SIGN)
    );
  });

/**
 * §8.4: `android-key`. The key the leaf certifies is the credential's, and
 * its key description says the trusted environment generated it for signing
 * for this challenge alone. Keys only software enforces are refused.
 */
const androidKey = (input: StatementInput): Verified<Statement> =>
  Effect.gen(function* () {
    yield* onlyFields(input.statement, ["alg", "sig", "x5c"]);
    const chain = yield* certificateChain(input.statement);
    const leaf = chain[0];
    yield* signedByCertificate(input, leaf, signedData(input));
    if (!sameBytes(leaf.spki, input.credentialSpki)) {
      return yield* refuse("the attestation certificate certifies another key than the credential");
    }
    const description = yield* Effect.fromOption(extension(leaf, OID.androidKeyDescription)).pipe(
      Effect.mapError(() => "the attestation certificate has no key description"),
    );
    const holds = keyDescriptionHolds(description.value, input.clientDataHash);
    if (!Result.getOrElse(holds, () => false)) {
      return yield* refuse(
        "the key description does not describe a hardware key for this challenge",
      );
    }

    return { kind: "certified", chain };
  });

// --- apple -------------------------------------------------------------------

/** §8.8: `apple`, whose leaf certifies the credential's key under a nonce over the registration. */
const apple = (input: StatementInput): Verified<Statement> =>
  Effect.gen(function* () {
    yield* onlyFields(input.statement, ["x5c"]);
    const chain = yield* certificateChain(input.statement);
    const leaf = chain[0];
    const digest = yield* Digest.Digest;
    const expected = yield* digest.digest(Digest.sha256, signedData(input));
    const nonce = Option.flatMap(extension(leaf, OID.appleNonce), (found) =>
      Result.getSuccess(
        Result.gen(function* () {
          const outer = yield* children(
            found.value,
            yield* readWhole(found.value, TAG.sequence, "a nonce"),
          );
          const wrapper = outer[0];
          if (outer.length !== 1 || wrapper === undefined || wrapper.tag !== 0xa1) {
            return yield* Result.fail("expected a nonce");
          }
          const inner = yield* children(found.value, wrapper);

          const value = inner[0];
          return inner.length === 1 && value?.tag === TAG.octetString
            ? contents(found.value, value)
            : yield* Result.fail("expected a nonce");
        }),
      ),
    );
    if (!Option.exists(nonce, (value) => sameBytes(value, expected))) {
      return yield* refuse("the attestation nonce does not match");
    }
    if (!sameBytes(leaf.spki, input.credentialSpki)) {
      return yield* refuse("the attestation certificate certifies another key than the credential");
    }

    return { kind: "certified", chain };
  });

// --- tpm ---------------------------------------------------------------------

/** A cursor over big-endian TPM structures. */
interface Cursor {
  readonly bytes: Uint8Array;
  readonly at: number;
}

const take = (cursor: Cursor, length: number): Read<readonly [Uint8Array, Cursor]> =>
  cursor.at + length > cursor.bytes.length
    ? Result.fail("truncated TPM structure")
    : Result.succeed([
        cursor.bytes.subarray(cursor.at, cursor.at + length),
        { bytes: cursor.bytes, at: cursor.at + length },
      ]);

const uint = (cursor: Cursor, length: 2 | 4): Read<readonly [number, Cursor]> =>
  Result.map(take(cursor, length), ([bytes, next]) => [
    bytes.reduce((sum, byte) => sum * 256 + byte, 0),
    next,
  ]);

/** A `TPM2B`: a 16-bit size and that many bytes. */
const sized = (cursor: Cursor): Read<readonly [Uint8Array, Cursor]> =>
  Result.flatMap(uint(cursor, 2), ([length, next]) => take(next, length));

const TPM = {
  generated: 0xff544347,
  attestCertify: 0x8017,
  rsa: 0x0001,
  ecc: 0x0023,
  null: 0x0010,
  sha256: 0x000b,
  sha384: 0x000c,
  sha512: 0x000d,
  nistP256: 0x0003,
} as const;

const NAME_ALGORITHMS: Record.ReadonlyRecord<string, Digest.Algorithm> = {
  [TPM.sha256]: Digest.sha256,
  [TPM.sha384]: Digest.sha384,
  [TPM.sha512]: Digest.sha512,
};

/** The key a `TPMT_PUBLIC` holds, and its name algorithm. */
type TpmKey =
  | { readonly type: "rsa"; readonly nameAlg: number; readonly n: Uint8Array; readonly e: number }
  | {
      readonly type: "ecc";
      readonly nameAlg: number;
      readonly curve: number;
      readonly x: Uint8Array;
      readonly y: Uint8Array;
    };

/** A `TPMT_*_SCHEME` or `TPMT_SYM_DEF_OBJECT` that must be `TPM_ALG_NULL` or carry a hash. */
const scheme = (cursor: Cursor, symmetric: boolean): Read<Cursor> =>
  Result.flatMap(uint(cursor, 2), ([algorithm, next]) =>
    algorithm === TPM.null
      ? Result.succeed(next)
      : symmetric
        ? Result.fail("a signing key with a symmetric algorithm")
        : Result.map(uint(next, 2), ([, after]) => after),
  );

/** TPM 2.0 Part 2 §12.2.4 `TPMT_PUBLIC`, for an RSA or ECC signing key. */
const readPubArea = (bytes: Uint8Array): Read<TpmKey> =>
  Result.gen(function* () {
    const [type, afterType] = yield* uint({ bytes, at: 0 }, 2);
    const [nameAlg, afterName] = yield* uint(afterType, 2);
    const [, afterAttributes] = yield* uint(afterName, 4);
    const [, afterPolicy] = yield* sized(afterAttributes);
    const afterSymmetric = yield* scheme(afterPolicy, true);
    const afterScheme = yield* scheme(afterSymmetric, false);
    if (type === TPM.rsa) {
      const [, afterBits] = yield* uint(afterScheme, 2);
      const [exponent, afterExponent] = yield* uint(afterBits, 4);
      const [normals, end] = yield* sized(afterExponent);
      if (end.at !== bytes.length) return yield* Result.fail("trailing bytes in pubArea");
      return { type: "rsa", nameAlg, n: normals, e: exponent === 0 ? 65537 : exponent } as const;
    }
    if (type === TPM.ecc) {
      const [curve, afterCurve] = yield* uint(afterScheme, 2);
      const afterKdf = yield* scheme(afterCurve, false);
      const [firstBytes, afterX] = yield* sized(afterKdf);
      const [secondBytes, end] = yield* sized(afterX);
      if (end.at !== bytes.length) return yield* Result.fail("trailing bytes in pubArea");
      return { type: "ecc", nameAlg, curve, x: firstBytes, y: secondBytes } as const;
    }
    return yield* Result.fail("unsupported TPM key type");
  });

/** TPM 2.0 Part 2 §10.12.12 `TPMS_ATTEST` for `TPM_ST_ATTEST_CERTIFY`. */
const readCertInfo = (
  bytes: Uint8Array,
): Read<{ readonly extraData: Uint8Array; readonly name: Uint8Array }> =>
  Result.gen(function* () {
    const [magic, afterMagic] = yield* uint({ bytes, at: 0 }, 4);
    const [type, afterType] = yield* uint(afterMagic, 2);
    if (magic !== TPM.generated || type !== TPM.attestCertify) {
      return yield* Result.fail("certInfo is not a certification");
    }
    const [, afterSigner] = yield* sized(afterType);
    const [extraData, afterExtra] = yield* sized(afterSigner);
    // clockInfo (17 bytes) and firmwareVersion (8 bytes) are not checked.
    const [, afterClock] = yield* take(afterExtra, 17 + 8);
    const [name, afterName] = yield* sized(afterClock);
    const [, end] = yield* sized(afterName);
    if (end.at !== bytes.length) return yield* Result.fail("trailing bytes in certInfo");

    return { extraData, name };
  });

const withoutLeadingZeros = (bytes: Uint8Array): Uint8Array => {
  const first = bytes.findIndex((byte) => byte !== 0);
  return first === -1 ? Uint8Array.of(0) : bytes.subarray(first);
};

/** Whether the TPM key is the credential's key. */
const tpmKeyMatches = (key: TpmKey, input: StatementInput): boolean => {
  if (key.type === "rsa") {
    const rsa = input.credentialKey.rsa();
    return (
      input.credentialAlgorithm === coseAlgorithmRS256 &&
      Result.isSuccess(rsa) &&
      sameBytes(integerBytes(rsa.success.n), withoutLeadingZeros(key.n)) &&
      rsa.success.e === BigInt(key.e)
    );
  }
  const ec2 = input.credentialKey.ec2();
  return (
    input.credentialAlgorithm === coseAlgorithmES256 &&
    key.curve === TPM.nistP256 &&
    Result.isSuccess(ec2) &&
    ec2.success.curve === coseEllipticCurveP256 &&
    sameBytes(fixedBytes(ec2.success.x, 32), key.x) &&
    sameBytes(fixedBytes(ec2.success.y, 32), key.y)
  );
};

/** An encoded empty distinguished name. */
const EMPTY_NAME = Uint8Array.of(0x30, 0x00);

/** §8.3.1: the AIK certificate. */
const aikCertificate = (
  certificate: Certificate,
  aaguid: Uint8Array,
): Effect.Effect<void, string> =>
  Effect.gen(function* () {
    if (!sameBytes(certificate.subject, EMPTY_NAME)) {
      return yield* refuse("the AIK certificate's subject is not empty");
    }
    if (
      !Option.exists(certificate.extensions.extendedKeyUsage, (usages) =>
        usages.includes(OID.tcgAikCertificate),
      )
    ) {
      return yield* refuse("the AIK certificate is not for attestation");
    }
    if (isCa(certificate)) return yield* refuse("the AIK certificate is a CA");
    yield* aaguidExtensionMatches(certificate, aaguid);

    return undefined;
  });

/**
 * §8.3: `tpm`. The TPM certified the credential's key (`pubArea`), over this
 * registration (`extraData`), and the AIK certificate's key signed that.
 */
const tpm = (input: StatementInput): Verified<Statement> =>
  Effect.gen(function* () {
    const { statement } = input;
    yield* onlyFields(statement, ["ver", "alg", "x5c", "sig", "certInfo", "pubArea"]);
    if ((yield* field(statement, "ver", isText)) !== "2.0") {
      return yield* refuse("unsupported TPM version");
    }
    const pubArea = yield* field(statement, "pubArea", isBytes);
    const certInfo = yield* field(statement, "certInfo", isBytes);
    const key = yield* Effect.fromResult(readPubArea(pubArea));
    if (!tpmKeyMatches(key, input)) {
      return yield* refuse("pubArea holds another key than the credential");
    }
    const info = yield* Effect.fromResult(readCertInfo(certInfo));
    const algorithm = yield* statementAlgorithm(input, yield* field(statement, "alg", isInteger));
    const digest = yield* Digest.Digest;
    if (!sameBytes(info.extraData, yield* digest.digest(algorithm.hash, signedData(input)))) {
      return yield* refuse("certInfo was not made for this registration");
    }
    const nameAlgorithm = yield* Effect.fromOption(
      Record.get(NAME_ALGORITHMS, globalThis.String(key.nameAlg)),
    ).pipe(Effect.mapError(() => "unsupported TPM name algorithm"));
    const name = concat(
      Uint8Array.of(key.nameAlg >> 8, key.nameAlg & 0xff),
      yield* digest.digest(nameAlgorithm, pubArea),
    );
    if (!sameBytes(info.name, name)) return yield* refuse("certInfo certifies another key");
    const chain = yield* certificateChain(statement);
    yield* signedByCertificate(input, chain[0], certInfo);
    yield* aikCertificate(chain[0], input.aaguid);

    return { kind: "certified", chain };
  });

const FORMATS: Record.ReadonlyRecord<string, (input: StatementInput) => Verified<Statement>> = {
  none,
  packed,
  "fido-u2f": fidoU2f,
  "android-key": androidKey,
  apple,
  tpm,
};

/**
 * Verify an attestation statement. Fails with the reason for a statement
 * that does not verify, and for a format it does not read
 * (`android-safetynet`, a deprecated JWS format, among them).
 */
export const verifyStatement = (input: StatementInput): Verified<Statement> =>
  Option.match(Record.get(FORMATS, input.format), {
    onNone: () => refuse(`attestation format '${input.format}' is not supported`),
    onSome: (verify) =>
      verify(input).pipe(Effect.mapError((reason) => `'${input.format}' statement: ${reason}`)),
  });

// ---------------------------------------------------------------------------
// Trust
// ---------------------------------------------------------------------------

/** How {@link anchoredChain} validates a chain. */
export interface ChainCheck {
  readonly anchors: ReadonlyArray<Certificate>;
  readonly now: number;
  readonly toleranceMs: number;
  readonly minRsaModulusBits: number;
  readonly maxPathLength: number;
  readonly signedBy: (signed: Certificate, issuer: Certificate) => Effect.Effect<boolean>;
}

/**
 * Whether `chain` (leaf first) reaches one of `check.anchors`: a valid path
 * through the chain's own certificates, every certificate in its validity,
 * every issuer a CA. A leaf that is itself an anchor (a metadata statement may
 * list an attestation certificate as its root) counts when it is valid.
 */
export const anchoredChain = (
  chain: Array.NonEmptyReadonlyArray<Certificate>,
  check: ChainCheck,
): Effect.Effect<boolean> =>
  Effect.gen(function* () {
    const leaf = chain[0];
    const valid = (path: ReadonlyArray<Certificate>) =>
      Option.isNone(pathViolation(path, check)) && issuersMayIssue(path);
    if (check.anchors.some((anchor) => sameBytes(anchor.der, leaf.der))) return valid([leaf]);
    const path = yield* buildPath(leaf, {
      anchors: check.anchors,
      intermediates: Array.filter(Array.drop(chain, 1), isCa),
      maxLength: check.maxPathLength,
      signedBy: check.signedBy,
    });

    return Option.exists(path, valid);
  });
