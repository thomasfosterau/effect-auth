/**
 * ISO/IEC 18013-5 mdoc presentations, such as a mobile driving licence: the
 * mobile security object under its issuer's certificate, the disclosed
 * elements against its digests, and the device's signature over this
 * request's session transcript.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import { Digest, KeyFormat, Signature } from "effect/crypto";
import type { Jwk } from "effect/jose";
import { Base64Url } from "effect/encoding";
import * as CryptoProfile from "../CryptoProfile.ts";
import { lifetime } from "../Lifetime.ts";
import type { CBORMap, CBORValue } from "../multifactor/WebAuthnCodec.ts";
import { timingSafeEqualBytes } from "../TokenHash.ts";
import type * as Types from "../Types.ts";
import type { Certificate } from "../X509.ts";
import * as Cbor from "./Cbor.ts";
import {
  type CertificateInput,
  chainVerifier,
  checkStatus,
  checkValidity,
  type CredentialFormat,
  type CredentialRevocation,
  type PresentationBinding,
  readTrustList,
  requestedClaims,
  type VerifiedCredential,
} from "./CredentialFormat.ts";
import {
  type ClaimPath,
  type CredentialRequest,
  MDL_DOCTYPE,
  MSO_MDOC,
} from "./CredentialRequest.ts";
import { type DigitalCredentialError, fail } from "./DigitalCredentialError.ts";
import { uncompressedPoint } from "./Encryption.ts";

/**
 * An issuer whose mdocs are accepted.
 *
 * @since 0.21.0
 * @category models
 */
export interface MdocIssuer {
  /**
   * Your own stable name for it. Account links are kept under it, so changing
   * it orphans them.
   */
  readonly id: string;
  /** Its root certificates (an IACA root, for a driving licence); list a new one beside the old during a rollover. */
  readonly certificates: Array.NonEmptyReadonlyArray<CertificateInput>;
}

/**
 * Configuration for {@link mdoc}.
 *
 * @since 0.21.0
 * @category models
 */
export interface MdocConfig {
  readonly issuers: Array.NonEmptyReadonlyArray<MdocIssuer>;
  readonly revocation: CredentialRevocation;
  /**
   * The extended key usages an issuer's document signing certificate may
   * assert. One that asserts none of these is refused, and a driving licence's
   * must assert one. Default {@link MDL_DOCUMENT_SIGNER}.
   */
  readonly extendedKeyUsages?: ReadonlyArray<string>;
  /** Clock skew tolerated on every time check. Default 1 minute. */
  readonly clockTolerance?: Duration.Input;
}

/**
 * The extended key usage of a driving licence's document signer (ISO 18013-5
 * Annex B).
 *
 * @since 0.21.0
 * @category constants
 */
export const MDL_DOCUMENT_SIGNER = "1.0.18013.5.1.2";

// ---------------------------------------------------------------------------
// Session transcripts
// ---------------------------------------------------------------------------

/** What a transcript's handover hashes, and the name it goes by. */
const handover = (
  binding: PresentationBinding,
): { readonly name: string; readonly info: Uint8Array } =>
  binding.protocol === "openid4vp"
    ? {
        name: "OpenID4VPDCAPIHandover",
        info: Cbor.array([
          Cbor.text(binding.origin),
          Cbor.text(binding.nonce),
          Cbor.bytes(binding.keyThumbprint),
        ]),
      }
    : {
        name: "dcapi",
        info: Cbor.array([Cbor.text(binding.encryptionInfo), Cbor.text(binding.origin)]),
      };

/** The encoded `SessionTranscript` both sides derive from the request (OpenID4VP Appendix B, ISO 18013-7 Annex C). */
export const sessionTranscript = (binding: PresentationBinding) => {
  const { name, info } = handover(binding);
  return Digest.Digest.use((digest) =>
    Effect.map(digest.digest(Digest.sha256, info), (hash) =>
      Cbor.array([Cbor.nil, Cbor.nil, Cbor.array([Cbor.text(name), Cbor.bytes(hash)])]),
    ),
  );
};

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/** One `DocRequest`, its elements grouped by namespace. */
const docRequest = (request: CredentialRequest): Uint8Array => {
  const byNamespace = Array.groupBy(request.claims, (claim) => String(claim.path[0]));
  const items = Cbor.map([
    [Cbor.text("docType"), Cbor.text(request.types[0])],
    [
      Cbor.text("nameSpaces"),
      Cbor.map(
        Array.map(Record.toEntries(byNamespace), ([namespace, claims]) => [
          Cbor.text(namespace),
          Cbor.map(
            Array.map(claims, (claim) => [
              Cbor.text(String(claim.path[1])),
              Cbor.bool(claim.retain === true),
            ]),
          ),
        ]),
      ),
    ],
  ]);
  return Cbor.map([[Cbor.text("itemsRequest"), Cbor.embedded(items)]]);
};

/** The encoded `DeviceRequest` asking for `requests`. */
export const deviceRequest = (requests: ReadonlyArray<CredentialRequest>): Uint8Array =>
  Cbor.map([
    [Cbor.text("version"), Cbor.text("1.0")],
    [Cbor.text("docRequests"), Cbor.array(Array.map(requests, docRequest))],
  ]);

/** The encoded `EncryptionInfo` asking for a response encrypted to `point`. */
export const encryptionInfo = (
  nonce: Uint8Array,
  point: { readonly x: Uint8Array; readonly y: Uint8Array },
): Uint8Array =>
  Cbor.array([
    Cbor.text("dcapi"),
    Cbor.map([
      [Cbor.text("nonce"), Cbor.bytes(nonce)],
      [
        Cbor.text("recipientPublicKey"),
        Cbor.map([
          [Cbor.int(1), Cbor.int(2)],
          [Cbor.int(-1), Cbor.int(1)],
          [Cbor.int(-2), Cbor.bytes(point.x)],
          [Cbor.int(-3), Cbor.bytes(point.y)],
        ]),
      ],
    ]),
  ]);

// ---------------------------------------------------------------------------
// Reading CBOR
// ---------------------------------------------------------------------------

type Read<A> = Result.Result<A, DigitalCredentialError>;

const malformed = (what: string) =>
  Result.fail(fail("malformed", `The presentation's ${what} does not parse`));

const isMap = (value: CBORValue): value is CBORMap => value instanceof Map;

const isList = (value: CBORValue): value is ReadonlyArray<CBORValue> => Array.isArray(value);

const mapOf = (value: CBORValue, what: string): Read<CBORMap> =>
  isMap(value) ? Result.succeed(value) : malformed(what);

const listOf = (value: CBORValue, what: string): Read<ReadonlyArray<CBORValue>> =>
  isList(value) ? Result.succeed(value) : malformed(what);

const bytesOf = (value: CBORValue, what: string): Read<Uint8Array> =>
  value instanceof Uint8Array ? Result.succeed(value) : malformed(what);

const textOf = (value: CBORValue, what: string): Read<string> =>
  Predicate.isString(value) ? Result.succeed(value) : malformed(what);

const decoded = (value: Uint8Array, what: string): Read<CBORValue> =>
  Result.orElse(Cbor.decode(value), () => malformed(what));

/** The map a byte string embeds. */
const embeddedMap = (value: CBORValue, what: string): Read<CBORMap> =>
  Result.gen(function* () {
    return yield* mapOf(yield* decoded(yield* bytesOf(value, what), what), what);
  });

/** `value` as JSON: byte strings as base64url, integers past 2^53 as text. */
const toJson = (value: CBORValue): Types.Json =>
  value instanceof Uint8Array
    ? Base64Url.encode(value)
    : Predicate.isBigInt(value)
      ? value.toString()
      : isMap(value)
        ? Record.fromEntries(
            Array.map(Array.fromIterable(value), ([key, held]) => [key, toJson(held)]),
          )
        : isList(value)
          ? Array.map(value, toJson)
          : (value ?? null);

// ---------------------------------------------------------------------------
// COSE signatures
// ---------------------------------------------------------------------------

/** A `COSE_Sign1`, its payload detached when `None`. */
interface CoseSign1 {
  readonly protectedHeader: Uint8Array;
  readonly algorithm: number;
  readonly unprotected: CBORMap;
  readonly payload: Option.Option<Uint8Array>;
  readonly signature: Uint8Array;
}

const readSign1 = (value: CBORValue, what: string): Read<CoseSign1> =>
  Result.gen(function* () {
    const parts = yield* listOf(value, what);
    if (parts.length !== 4) return yield* malformed(what);
    const protectedHeader = yield* bytesOf(parts[0], what);
    const header = yield* embeddedMap(protectedHeader, what);
    const algorithm = header.get("1");
    // A critical header parameter is one this reader would have to understand.
    if (!Predicate.isNumber(algorithm) || header.has("2")) return yield* malformed(what);

    return {
      protectedHeader,
      algorithm,
      unprotected: yield* mapOf(parts[1], what),
      payload: parts[2] === null ? Option.none() : Option.some(yield* bytesOf(parts[2], what)),
      signature: yield* bytesOf(parts[3], what),
    };
  });

/** What a `COSE_Sign1` signs over (RFC 9052 §4.4). */
const signatureInput = (sign1: CoseSign1, payload: Uint8Array): Uint8Array =>
  Cbor.array([
    Cbor.text("Signature1"),
    Cbor.bytes(sign1.protectedHeader),
    Cbor.bytes(new Uint8Array()),
    Cbor.bytes(payload),
  ]);

interface CoseAlgorithm {
  readonly jws: Jwk.AsymmetricAlgorithm;
  readonly algorithm: Signature.Ecdsa | Signature.Ed25519;
  /** The COSE curve its key is on. */
  readonly curve: number;
}

const P256 = { jws: "ES256", algorithm: Signature.ecdsaP256, curve: 1 } as const;
const P384 = { jws: "ES384", algorithm: Signature.ecdsaP384, curve: 2 } as const;
const ED25519 = { jws: "EdDSA", algorithm: Signature.ed25519, curve: 6 } as const;

/** By COSE id: the RFC 9053 algorithms and their fully specified RFC 9864 forms. */
const COSE_ALGORITHMS: Record.ReadonlyRecord<string, CoseAlgorithm> = {
  "-7": P256,
  "-9": P256,
  "-35": P384,
  "-51": P384,
  "-8": ED25519,
  "-19": ED25519,
};

const allowed = (profile: CryptoProfile.Profile) => (id: number) =>
  Option.filter(Record.get(COSE_ALGORITHMS, String(id)), (known) =>
    CryptoProfile.allowsJwsAlgorithm(profile, known.jws),
  );

/** The raw public key a `COSE_Key` holds for `algorithm`. */
const deviceKeyBytes = (key: CBORMap, algorithm: CoseAlgorithm): Option.Option<Uint8Array> => {
  const item = key.get("-2");
  const other = key.get("-3");
  return key.get("-1") !== algorithm.curve || !(item instanceof Uint8Array)
    ? Option.none()
    : algorithm === ED25519
      ? Option.liftPredicate(item, () => key.get("1") === 1)
      : key.get("1") === 2 && other instanceof Uint8Array
        ? Option.some(uncompressedPoint(item, other))
        : Option.none();
};

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/** The parts of the one document a response may hold. */
interface Document {
  readonly docType: string;
  readonly namespaces: CBORMap;
  readonly issuerAuth: CoseSign1;
  readonly deviceNamespaces: Uint8Array;
  readonly deviceAuth: CBORMap;
}

const readDocument = (response: Uint8Array): Read<Document> =>
  Result.gen(function* () {
    const root = yield* mapOf(yield* decoded(response, "response"), "response");
    const documents = yield* listOf(root.get("documents"), "documents");
    if (root.get("status") !== 0 || documents.length !== 1) {
      return yield* Result.fail(
        fail("protocol", "The wallet did not answer with exactly one document"),
      );
    }
    const document = yield* mapOf(documents[0], "document");
    const issuerSigned = yield* mapOf(document.get("issuerSigned"), "issuer-signed part");
    const deviceSigned = yield* mapOf(document.get("deviceSigned"), "device-signed part");

    return {
      docType: yield* textOf(document.get("docType"), "document type"),
      namespaces: yield* mapOf(issuerSigned.get("nameSpaces"), "elements"),
      issuerAuth: yield* readSign1(issuerSigned.get("issuerAuth"), "issuer signature"),
      deviceNamespaces: yield* bytesOf(deviceSigned.get("nameSpaces"), "device-signed elements"),
      deviceAuth: yield* mapOf(deviceSigned.get("deviceAuth"), "device authentication"),
    };
  });

/** The doctype of the document in `presentation`, before anything about it is verified. */
export const presentedDocType = (presentation: Uint8Array): Option.Option<string> =>
  Option.map(Result.getSuccess(readDocument(presentation)), (document) => document.docType);

/** The mobile security object an issuer signs. */
interface SecurityObject {
  readonly docType: string;
  readonly hash: Digest.Algorithm;
  readonly valueDigests: CBORMap;
  readonly deviceKey: CBORMap;
  /** Epoch milliseconds. */
  readonly signed: number;
  readonly validFrom: number;
  readonly validUntil: number;
  readonly status: Option.Option<Types.Json>;
}

const HASHES: Record.ReadonlyRecord<string, Digest.Algorithm> = {
  "SHA-256": Digest.sha256,
  "SHA-384": Digest.sha384,
  "SHA-512": Digest.sha512,
};

const timeOf = (value: CBORValue): Read<number> =>
  Result.flatMap(textOf(value, "validity"), (text) =>
    Option.match(DateTime.make(text), {
      onNone: () => malformed("validity"),
      onSome: (at) => Result.succeed(DateTime.toEpochMillis(at)),
    }),
  );

const readSecurityObject = (payload: Uint8Array): Read<SecurityObject> =>
  Result.gen(function* () {
    const what = "security object";
    const object = yield* embeddedMap(yield* decoded(payload, what), what);
    const validity = yield* mapOf(object.get("validityInfo"), what);
    const keyInfo = yield* mapOf(object.get("deviceKeyInfo"), what);
    const hash = Record.get(HASHES, yield* textOf(object.get("digestAlgorithm"), what));
    if (Option.isNone(hash)) {
      return yield* Result.fail(
        fail("algorithm", "The credential's digest algorithm is not accepted"),
      );
    }

    return {
      docType: yield* textOf(object.get("docType"), what),
      hash: hash.value,
      valueDigests: yield* mapOf(object.get("valueDigests"), what),
      deviceKey: yield* mapOf(keyInfo.get("deviceKey"), what),
      signed: yield* timeOf(validity.get("signed")),
      validFrom: yield* timeOf(validity.get("validFrom")),
      validUntil: yield* timeOf(validity.get("validUntil")),
      status: object.has("status") ? Option.some(toJson(object.get("status"))) : Option.none(),
    };
  });

/** One disclosed element, and the bytes its digest covers. */
interface Element {
  readonly namespace: string;
  readonly digestId: string;
  readonly identifier: string;
  readonly value: CBORValue;
  readonly covered: Uint8Array;
}

/** The shortest `random` that keeps a digest from being guessed (ISO 18013-5 §9.1.2.5). */
const MIN_RANDOM_BYTES = 16;

const readElement = (namespace: string, item: CBORValue): Read<Element> =>
  Result.gen(function* () {
    const what = "element";
    const encoded = yield* bytesOf(item, what);
    const element = yield* embeddedMap(encoded, what);
    const digestId = element.get("digestID");
    const random = yield* bytesOf(element.get("random"), what);
    if (!Predicate.isNumber(digestId) || random.length < MIN_RANDOM_BYTES)
      return yield* malformed(what);

    return {
      namespace,
      digestId: String(digestId),
      identifier: yield* textOf(element.get("elementIdentifier"), what),
      value: element.get("elementValue"),
      covered: Cbor.embedded(encoded),
    };
  });

const readElements = (namespaces: CBORMap): Read<ReadonlyArray<Element>> =>
  Result.gen(function* () {
    const groups = yield* Result.all(
      Array.map(Array.fromIterable(namespaces), ([namespace, items]) =>
        Result.flatMap(listOf(items, "elements"), (held) =>
          Result.all(Array.map(held, (item) => readElement(namespace, item))),
        ),
      ),
    );

    const elements = Array.flatten(groups);
    const unique = Array.dedupeWith(
      elements,
      (left, right) => left.namespace === right.namespace && left.identifier === right.identifier,
    );
    return unique.length === elements.length ? elements : yield* malformed("elements");
  });

/** The certificates of an `x5chain` header, the leaf first. */
const readChain = (issuerAuth: CoseSign1): Read<ReadonlyArray<Uint8Array>> => {
  const chain = issuerAuth.unprotected.get("33");
  return chain instanceof Uint8Array
    ? Result.succeed([chain])
    : Result.flatMap(listOf(chain, "certificate chain"), (held) =>
        Result.all(Array.map(held, (item) => bytesOf(item, "certificate chain"))),
      );
};

const unsupported = () => fail("algorithm", "The credential's signature algorithm is not accepted");

/**
 * Accept ISO mdocs from `issuers`. Only a device signature binds a
 * presentation: a wallet that answers with a device MAC is refused, since a
 * MAC key needs a reader key no browser flow has.
 *
 * @since 0.21.0
 * @category constructors
 */
export const mdoc = (
  config: MdocConfig,
): Effect.Effect<CredentialFormat, DigitalCredentialError, Signature.Signature | Digest.Digest> =>
  Effect.gen(function* () {
    const entries = yield* readTrustList(config.issuers);
    const profile = yield* CryptoProfile.CryptoProfile;
    const digest = yield* Digest.Digest;
    const signature = yield* Signature.Signature;
    const transcriptOf = (binding: PresentationBinding) =>
      Effect.provideService(sessionTranscript(binding), Digest.Digest, digest);
    const algorithmOf = allowed(profile);
    const toleranceMs = yield* lifetime(
      "MdocConfig.clockTolerance",
      "1 minute",
      config.clockTolerance,
      { allowZero: true },
    );
    const extendedKeyUsages = config.extendedKeyUsages ?? [MDL_DOCUMENT_SIGNER];
    const verifyChain = yield* chainVerifier(entries, {
      toleranceMs,
      revocation: config.revocation,
      leafProblem: (leaf) =>
        Option.exists(
          leaf.extensions.extendedKeyUsage,
          (usages) => !usages.some((usage) => extendedKeyUsages.includes(usage)),
        )
          ? Option.some("The issuer's certificate is not a document signer's")
          : Option.none(),
    });

    const verifiesWithCertificate = (
      sign1: CoseSign1,
      algorithm: CoseAlgorithm,
      payload: Uint8Array,
      certificate: Certificate,
    ) =>
      Effect.gen(function* () {
        const key = yield* KeyFormat.decodePublic(
          KeyFormat.spki,
          algorithm.algorithm,
          certificate.spki,
        );
        return yield* signature.verify(key, sign1.signature, signatureInput(sign1, payload));
      }).pipe(Effect.orElseSucceed(() => false));

    const verifiesWithDeviceKey = (
      sign1: CoseSign1,
      algorithm: CoseAlgorithm,
      payload: Uint8Array,
      deviceKey: CBORMap,
    ) =>
      Effect.gen(function* () {
        const raw = yield* Effect.fromOption(deviceKeyBytes(deviceKey, algorithm));
        const key = yield* Signature.publicKey(algorithm.algorithm, raw);
        return yield* signature.verify(key, sign1.signature, signatureInput(sign1, payload));
      }).pipe(Effect.orElseSucceed(() => false));

    /** The security object, once its issuer is trusted and its signature verifies. */
    const issuerSigned = (document: Document, now: number) =>
      Effect.gen(function* () {
        const { issuerAuth } = document;
        const algorithm = yield* Effect.fromOption(algorithmOf(issuerAuth.algorithm), unsupported);
        const chain = yield* verifyChain(yield* Effect.fromResult(readChain(issuerAuth)), now);
        const payload = yield* Effect.fromOption(issuerAuth.payload, () =>
          fail("malformed", "The credential carries no security object"),
        );
        if (!(yield* verifiesWithCertificate(issuerAuth, algorithm, payload, chain.leaf))) {
          return yield* fail("signature", "The issuer's signature does not verify");
        }
        const object = yield* Effect.fromResult(readSecurityObject(payload));
        if (
          object.docType === MDL_DOCTYPE &&
          Option.isNone(chain.leaf.extensions.extendedKeyUsage)
        ) {
          return yield* fail("untrusted", "The issuer's certificate is not a document signer's");
        }
        if (object.signed < chain.leaf.notBefore || object.signed > chain.leaf.notAfter) {
          return yield* fail(
            "untrusted",
            "The credential was signed outside its certificate's life",
          );
        }

        return { object, issuerId: chain.issuerId };
      });

    /** Check every disclosed element against the digest its issuer signed. */
    const checkDigests = (object: SecurityObject, elements: ReadonlyArray<Element>) =>
      Effect.gen(function* () {
        const matches = yield* Effect.forEach(
          elements,
          (element) =>
            Effect.map(digest.digest(object.hash, element.covered), (actual) => {
              const digests = object.valueDigests.get(element.namespace);
              const signed = isMap(digests) ? digests.get(element.digestId) : undefined;
              return signed instanceof Uint8Array && timingSafeEqualBytes(signed, actual);
            }),
          { concurrency: "unbounded" },
        );
        if (matches.includes(false)) {
          return yield* fail("digest", "A disclosed claim is not one the issuer signed");
        }
        return yield* Effect.void;
      });

    /** Check the device's signature over the transcript of this request. */
    const checkDevice = (
      document: Document,
      object: SecurityObject,
      binding: PresentationBinding,
    ) =>
      Effect.gen(function* () {
        const presented = document.deviceAuth.get("deviceSignature");
        if (presented === undefined) {
          return yield* fail("device-binding", "The wallet did not sign the presentation");
        }
        const sign1 = yield* Effect.fromResult(readSign1(presented, "device signature"));
        const algorithm = yield* Effect.fromOption(algorithmOf(sign1.algorithm), unsupported);
        const authentication = Cbor.embedded(
          Cbor.array([
            Cbor.text("DeviceAuthentication"),
            yield* transcriptOf(binding),
            Cbor.text(document.docType),
            Cbor.embedded(document.deviceNamespaces),
          ]),
        );
        if (
          Option.isSome(sign1.payload) ||
          !(yield* verifiesWithDeviceKey(sign1, algorithm, authentication, object.deviceKey))
        ) {
          return yield* fail(
            "device-binding",
            "The presenter did not prove the credential's key for this request",
          );
        }
        return yield* Effect.void;
      });

    const algorithmIds = Array.filter([-7, -9, -35, -51, -8, -19], (id) =>
      Option.isSome(algorithmOf(id)),
    );

    return {
      format: MSO_MDOC,
      capabilities: { issuerauth_alg_values: algorithmIds, deviceauth_alg_values: algorithmIds },
      verify: Effect.fn("Mdoc.verify")(function* (presentation, request, binding) {
        const response = yield* Effect.mapError(
          Effect.fromResult(Base64Url.decode(presentation)),
          () => fail("malformed", "The presentation is not base64url"),
        );
        const document = yield* Effect.fromResult(readDocument(response));
        const now = yield* Clock.currentTimeMillis;
        const { object, issuerId } = yield* issuerSigned(document, now);
        if (object.docType !== document.docType || !request.types.includes(object.docType)) {
          return yield* fail("format", "The credential is not of the type the request asks for");
        }
        yield* checkValidity(now, toleranceMs, {
          from: Option.some(object.validFrom),
          until: Option.some(object.validUntil),
        });
        const elements = yield* Effect.fromResult(readElements(document.namespaces));
        yield* checkDigests(object, elements);
        yield* checkDevice(document, object, binding);
        yield* checkStatus(config.revocation, issuerId, object.status);

        const lookup = ([namespace, identifier]: ClaimPath) =>
          Option.map(
            Array.findFirst(
              elements,
              (element) => element.namespace === namespace && element.identifier === identifier,
            ),
            (element) => toJson(element.value),
          );
        return {
          id: request.id,
          format: MSO_MDOC,
          type: object.docType,
          issuerId,
          claims: yield* requestedClaims(request.claims, lookup),
          validUntil: Option.some(DateTime.makeUnsafe(object.validUntil)),
        } satisfies VerifiedCredential;
      }),
    } satisfies CredentialFormat;
  });
