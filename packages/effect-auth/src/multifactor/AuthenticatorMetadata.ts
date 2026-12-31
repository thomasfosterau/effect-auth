/**
 * Reads a FIDO Metadata Service (MDS3) BLOB, verified offline, so a relying
 * party can trust authenticator attestation by model without a network call
 * at registration: download the BLOB and the FIDO root certificate out of
 * band, read it once at startup with {@link read}, and pass the result as
 * `WebAuthnConfig.attestationTrust.metadata`.
 *
 * @since 0.13.0
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import type { Signature } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import { Jwk, Jws } from "effect/jose";
import * as CryptoProfile from "../CryptoProfile.ts";
import { decodeBase64 } from "../Der.ts";
import { MIN_RSA_MODULUS_BITS } from "../IdpCertificate.ts";
import { derItems, profileSignedBy, readCertificate } from "../X509.ts";
import { anchoredChain } from "./WebAuthnAttestation.ts";

/**
 * The status reports (FIDO MDS3 §3.1.4) that mean an authenticator must not be
 * trusted. A registration from a model whose latest report is one of them is
 * refused whatever its attestation says.
 *
 * @since 0.13.0
 */
export const COMPROMISED_STATUSES: ReadonlyArray<string> = [
  "REVOKED",
  "USER_VERIFICATION_BYPASS",
  "ATTESTATION_KEY_COMPROMISE",
  "USER_KEY_REMOTE_COMPROMISE",
  "USER_KEY_PHYSICAL_COMPROMISE",
];

/**
 * One authenticator model the BLOB describes.
 *
 * @since 0.13.0
 */
export interface AuthenticatorMetadataEntry {
  /** A FIDO2 model's AAGUID, as a lowercase hyphenated UUID. */
  readonly aaguid: Option.Option<string>;
  /** A U2F model's attestation certificate key identifiers, as lowercase hex. */
  readonly attestationCertificateKeyIdentifiers: ReadonlyArray<string>;
  readonly description: Option.Option<string>;
  /** The DER roots this model's attestation certificates chain to. */
  readonly attestationRootCertificates: ReadonlyArray<Uint8Array>;
  /** The latest status report's status, such as `"FIDO_CERTIFIED_L1"` or `"REVOKED"`. */
  readonly status: Option.Option<string>;
}

/**
 * A verified MDS3 BLOB.
 *
 * @since 0.13.0
 */
export interface AuthenticatorMetadata {
  /** The BLOB's serial number (`no`). */
  readonly serial: number;
  /** When FIDO publishes the next BLOB, as epoch milliseconds. */
  readonly nextUpdate: number;
  /**
   * Until when this BLOB's roots and statuses count, as epoch milliseconds:
   * `nextUpdate` plus the grace period it was read with. Past it the
   * service trusts no attestation through it, so a required attestation
   * fails until a fresh BLOB is read.
   */
  readonly usableUntil: number;
  readonly entries: ReadonlyArray<AuthenticatorMetadataEntry>;
}

/**
 * A BLOB that does not verify or does not parse.
 *
 * @since 0.13.0
 */
export class AuthenticatorMetadataError extends Schema.TaggedError<
  AuthenticatorMetadataError,
  { readonly brand: unique symbol }
>()("AuthenticatorMetadataError", {
  message: Schema.String,
}) {}

/**
 * How {@link read} verifies a BLOB.
 *
 * @since 0.13.0
 */
export interface ReadOptions {
  /**
   * The certificate the BLOB's signing chain must reach, PEM or DER: the
   * FIDO Alliance's MDS root (GlobalSign Root R3 for the public service),
   * downloaded out of band. Several PEM blocks are several roots.
   */
  readonly root: string | Uint8Array;
  /** How long past `nextUpdate` the BLOB still counts (default 0). */
  readonly gracePeriodMs?: number;
  /** How far a certificate's validity may be off the clock (default one minute). */
  readonly clockToleranceMs?: number;
}

const fail = (message: string) =>
  Effect.fail(new AuthenticatorMetadataError({ message: `FIDO metadata ${message}` }));

const Header = Schema.Struct({
  alg: Schema.Literals(["RS256", "ES256"]),
  x5c: Schema.NonEmptyArray(Schema.String),
});

const StatusReport = Schema.Struct({
  status: Schema.String,
  effectiveDate: Schema.optional(Schema.String),
});

const Entry = Schema.Struct({
  aaguid: Schema.optional(Schema.String),
  attestationCertificateKeyIdentifiers: Schema.optional(Schema.Array(Schema.String)),
  metadataStatement: Schema.optional(
    Schema.Struct({
      description: Schema.optional(Schema.String),
      attestationRootCertificates: Schema.optional(Schema.Array(Schema.String)),
    }),
  ),
  statusReports: Schema.Array(StatusReport),
});

const Payload = Schema.Struct({
  no: Schema.Finite,
  nextUpdate: Schema.String,
  entries: Schema.Array(Entry),
});

const decodeHeader = Schema.decodeUnknownOption(Schema.fromJsonString(Header));
const decodePayload = Schema.decodeUnknownOption(Schema.fromJsonString(Payload));

const text = new TextDecoder();

/** The latest report's status; a report with no date counts as the earliest. */
const latestStatus = (reports: ReadonlyArray<typeof StatusReport.Type>): Option.Option<string> =>
  Option.map(
    Array.last(
      Array.sort(
        reports,
        Order.mapInput(
          String.Order,
          (report: typeof StatusReport.Type) => report.effectiveDate ?? "",
        ),
      ),
    ),
    (report) => report.status,
  );

const readEntry = (entry: typeof Entry.Type): Result.Result<AuthenticatorMetadataEntry, string> =>
  Result.map(
    Result.all(
      Array.map(entry.metadataStatement?.attestationRootCertificates ?? [], (root) =>
        decodeBase64(root),
      ),
    ),
    (roots) => ({
      aaguid: Option.map(Option.fromNullishOr(entry.aaguid), String.toLowerCase),
      attestationCertificateKeyIdentifiers: Array.map(
        entry.attestationCertificateKeyIdentifiers ?? [],
        String.toLowerCase,
      ),
      description: Option.fromNullishOr(entry.metadataStatement?.description),
      attestationRootCertificates: roots,
      status: latestStatus(entry.statusReports),
    }),
  );

/**
 * Verify and read an MDS3 BLOB (a compact JWS): its signing chain (the
 * header's `x5c`) must reach `options.root` with every certificate valid now
 * and every signature an algorithm the crypto profile allows, and the BLOB's
 * signature must verify under the chain's leaf. Revocation of the signing
 * chain is not checked: the BLOB is read offline.
 *
 * @since 0.13.0
 */
export const read = (
  blob: string,
  options: ReadOptions,
): Effect.Effect<AuthenticatorMetadata, AuthenticatorMetadataError, Signature.Signature> =>
  Effect.gen(function* () {
    const parts = blob.trim().split(".");
    const [encodedHeader, ,] = parts;
    if (parts.length !== 3 || encodedHeader === undefined)
      return yield* fail("is not a compact JWS");
    const header = Option.flatMap(Result.getSuccess(Base64Url.decode(encodedHeader)), (bytes) =>
      decodeHeader(text.decode(bytes)),
    );
    if (Option.isNone(header)) return yield* fail("has an unreadable header");
    const profile = yield* CryptoProfile.CryptoProfile;
    if (!CryptoProfile.allowsJwsAlgorithm(profile, header.value.alg)) {
      return yield* fail(
        `is signed with ${header.value.alg}, which the crypto profile does not allow`,
      );
    }
    const chain = Result.all(
      Array.map(header.value.x5c, (item) => Result.flatMap(decodeBase64(item), readCertificate)),
    );
    if (Result.isFailure(chain)) return yield* fail(`signing certificate ${chain.failure}`);
    const [leaf, ...intermediates] = chain.success;
    if (leaf === undefined) return yield* fail("has no signing certificate");
    const roots = Result.flatMap(derItems(options.root, "CERTIFICATE"), (items) =>
      Result.all(Array.map(items, readCertificate)),
    );
    if (Result.isFailure(roots)) return yield* fail(`root ${roots.failure}`);
    const signedBy = profileSignedBy(profile, yield* Effect.context<Signature.Signature>());
    const anchored = yield* anchoredChain([leaf, ...intermediates], {
      anchors: roots.success,
      now: yield* Clock.currentTimeMillis,
      toleranceMs: options.clockToleranceMs ?? 60_000,
      minRsaModulusBits: MIN_RSA_MODULUS_BITS,
      maxPathLength: 4,
      signedBy,
    });
    if (!anchored) return yield* fail("signing certificate does not chain to the root");
    const verified = yield* Jwk.importSpki(leaf.spki, header.value.alg).pipe(
      Effect.flatMap((key) => Jws.verify(blob.trim(), key)),
      Effect.mapError(
        () =>
          new AuthenticatorMetadataError({ message: "FIDO metadata signature does not verify" }),
      ),
    );
    const payload = decodePayload(text.decode(verified.payload));
    if (Option.isNone(payload)) return yield* fail("payload does not parse");
    const nextUpdate = Option.map(DateTime.make(payload.value.nextUpdate), DateTime.toEpochMillis);
    if (Option.isNone(nextUpdate)) return yield* fail("has an unreadable nextUpdate");
    const entries = Result.all(Array.map(payload.value.entries, readEntry));
    if (Result.isFailure(entries)) return yield* fail(`root certificate ${entries.failure}`);

    return {
      serial: payload.value.no,
      nextUpdate: nextUpdate.value,
      usableUntil: nextUpdate.value + (options.gracePeriodMs ?? 0),
      entries: entries.success,
    };
  });
