/**
 * What a credential format does for the verifier, and what the built-in ones
 * share: the trust list, certificate paths and the revocation seam.
 *
 * @internal
 */
import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import type { Signature } from "effect/crypto";
import * as CryptoProfile from "../CryptoProfile.ts";
import type { AuthError } from "../Errors.ts";
import { MIN_RSA_MODULUS_BITS } from "../IdpCertificate.ts";
import type * as Types from "../Types.ts";
import {
  allowsUse,
  buildPath,
  type Certificate,
  derItems,
  isCa,
  issuersMayIssue,
  KEY_USAGE,
  type Path,
  pathViolation,
  profileSignedBy,
  readCertificate,
  sameBytes,
} from "../X509.ts";
import {
  acceptsValue,
  type ClaimPath,
  type ClaimRequest,
  type CredentialRequest,
  samePath,
} from "./CredentialRequest.ts";
import { type DigitalCredentialError, fail } from "./DigitalCredentialError.ts";

/**
 * A claim a wallet disclosed and its issuer signed.
 *
 * @since 0.21.0
 * @category models
 */
export interface VerifiedClaim {
  readonly path: ClaimPath;
  /** The value as JSON: an mdoc's byte strings are base64url, its dates their text. */
  readonly value: Types.Json;
}

/**
 * A credential that passed every check.
 *
 * @since 0.21.0
 * @category models
 */
export interface VerifiedCredential {
  /** The id of the {@link CredentialRequest} it answers. */
  readonly id: string;
  readonly format: string;
  /** Its doctype or `vct`. */
  readonly type: string;
  /** The trust list entry that vouches for it. */
  readonly issuerId: string;
  /** The requested claims, and no others the wallet may have sent. */
  readonly claims: ReadonlyArray<VerifiedClaim>;
  readonly validUntil: Option.Option<DateTime.Utc>;
}

/**
 * The value of the claim at `path`, when the credential was asked for it.
 *
 * @since 0.21.0
 * @category getters
 */
export const claimAt = (
  credential: Pick<VerifiedCredential, "claims">,
  path: ClaimPath,
): Option.Option<Types.Json> =>
  Option.map(
    Array.findFirst(credential.claims, (claim) => samePath(claim.path, path)),
    (claim) => claim.value,
  );

/**
 * What a presentation must be bound to: the request's nonce and origin and,
 * by protocol, the key the response was encrypted to.
 *
 * @since 0.21.0
 * @category models
 */
export type PresentationBinding =
  | {
      readonly protocol: "openid4vp";
      readonly origin: string;
      readonly nonce: string;
      /** SHA-256 JWK thumbprint of the encryption key. */
      readonly keyThumbprint: Uint8Array;
    }
  | {
      readonly protocol: "iso-mdoc";
      readonly origin: string;
      /** The request's `encryptionInfo`, base64url. */
      readonly encryptionInfo: string;
    };

/**
 * A credential format: how to verify a presentation of it. `mdoc` and
 * `sdJwtVc` build the two this library ships; implement it for another.
 *
 * @since 0.21.0
 * @category models
 */
export interface CredentialFormat {
  /** Its OpenID4VP format identifier. */
  readonly format: string;
  /** What it supports, for the request's `vp_formats_supported`. */
  readonly capabilities: Types.JsonObject;
  /**
   * Verify `presentation` (the string in the response's `vp_token`) against
   * `request`: the issuer's signature to a trusted issuer, the holder's
   * proof over `binding`, validity, revocation, and that every requested claim
   * is there with an accepted value.
   */
  readonly verify: (
    presentation: string,
    request: CredentialRequest,
    binding: PresentationBinding,
  ) => Effect.Effect<VerifiedCredential, DigitalCredentialError | AuthError>;
}

/**
 * What a revocation source says; `"unknown"` refuses the credential.
 *
 * @since 0.21.0
 * @category models
 */
export type CredentialStatus = "good" | "revoked" | "unknown";

/**
 * How revocation is checked: explicitly not at all, or by both checks.
 *
 * @since 0.21.0
 * @category models
 */
export type CredentialRevocation =
  | "none"
  | {
      /** Judges each certificate below the trust anchor, usually against the issuer's CRL. */
      readonly certificate: (query: {
        readonly issuerId: string;
        readonly certificate: Uint8Array;
        /** Lower-case hex. */
        readonly serialNumber: string;
        readonly issuer: Uint8Array;
      }) => Effect.Effect<CredentialStatus, AuthError>;
      /** Judges a credential by the `status` its issuer signed into it (a status list reference). */
      readonly credential: (query: {
        readonly issuerId: string;
        readonly status: Types.Json;
      }) => Effect.Effect<CredentialStatus, AuthError>;
    };

/** A PEM string (one or more blocks), bare base64 DER, or DER bytes. */
export type CertificateInput = string | Uint8Array;

/** One entry of a trust list, its anchors read. */
export interface TrustEntry {
  readonly id: string;
  readonly anchors: ReadonlyArray<Certificate>;
}

const readAnchors = (id: string, inputs: ReadonlyArray<CertificateInput>) =>
  Effect.fromResult(
    Result.mapError(
      Result.flatMap(
        Result.all(Array.map(inputs, (input) => derItems(input, "CERTIFICATE"))),
        (items) => Result.all(Array.map(Array.flatten(items), readCertificate)),
      ),
      (reason) => fail("config", `Issuer ${id}: a certificate ${reason}`),
    ),
  );

/** Read a trust list, refusing an empty one, a repeated id and an anchor two entries share. */
export const readTrustList = (
  issuers: ReadonlyArray<{
    readonly id: string;
    readonly certificates?: ReadonlyArray<CertificateInput>;
  }>,
): Effect.Effect<ReadonlyArray<TrustEntry>, DigitalCredentialError> =>
  Effect.gen(function* () {
    if (Array.isReadonlyArrayEmpty(issuers)) {
      return yield* fail("config", "The trust list is empty, so no credential would verify");
    }
    if (issuers.some((issuer) => issuer.id === "")) {
      return yield* fail("config", "A trusted issuer has no id");
    }
    const ids = Array.map(issuers, (issuer) => issuer.id);
    if (Array.dedupe(ids).length !== ids.length) {
      return yield* fail("config", "Two trusted issuers share an id");
    }
    const entries = yield* Effect.forEach(
      issuers,
      (issuer) =>
        Effect.map(readAnchors(issuer.id, issuer.certificates ?? []), (anchors) => ({
          id: issuer.id,
          anchors,
        })),
      { concurrency: 1 },
    );
    const anchors = Array.flatMap(entries, (entry) => entry.anchors);
    if (
      Array.dedupeWith(anchors, (left, right) => sameBytes(left.der, right.der)).length !==
      anchors.length
    ) {
      return yield* fail("config", "Two trusted issuers share a certificate");
    }

    return entries;
  });

/** The most certificates an issuer's chain may hold below its anchor. */
const MAX_PATH_LENGTH = 4;

/** A chain that reached the trust list. */
export interface TrustedChain {
  readonly issuerId: string;
  readonly leaf: Certificate;
}

/** How {@link chainVerifier} judges a chain beyond RFC 5280. */
interface ChainOptions {
  readonly toleranceMs: number;
  readonly revocation: CredentialRevocation;
  /** What is wrong with the leaf for this format, if anything. */
  readonly leafProblem: (leaf: Certificate) => Option.Option<string>;
}

/** The refusal a revocation answer calls for. */
const refuseUnlessGood = (status: CredentialStatus) =>
  status === "good"
    ? Effect.void
    : status === "revoked"
      ? Effect.fail(fail("revoked", "The credential or its issuer's certificate is revoked"))
      : Effect.fail(
          fail("revocation-unknown", "The credential's revocation status could not be determined"),
        );

const leafMaySign = (leaf: Certificate) =>
  !isCa(leaf) && allowsUse(leaf, KEY_USAGE.digitalSignature);

/**
 * Judge a certificate chain, the leaf first, against `entries`, under the
 * crypto profile in force where it is built.
 */
export const chainVerifier = (
  entries: ReadonlyArray<TrustEntry>,
  options: ChainOptions,
): Effect.Effect<
  (
    chain: ReadonlyArray<Uint8Array>,
    now: number,
  ) => Effect.Effect<TrustedChain, DigitalCredentialError | AuthError>,
  never,
  Signature.Signature
> =>
  Effect.gen(function* () {
    const signedBy = profileSignedBy(
      yield* CryptoProfile.CryptoProfile,
      yield* Effect.context<Signature.Signature>(),
    );
    const { revocation, toleranceMs } = options;

    const pathProblem = (path: Path, leaf: Certificate, now: number) =>
      pathViolation(path, { now, toleranceMs, minRsaModulusBits: MIN_RSA_MODULUS_BITS }).pipe(
        Option.map((violation) =>
          fail(
            violation.reason === "expired" || violation.reason === "not-yet-valid"
              ? violation.reason
              : "untrusted",
            violation.message,
          ),
        ),
        Option.orElse(() =>
          issuersMayIssue(path) && leafMaySign(leaf)
            ? Option.none()
            : Option.some(fail("untrusted", "A certificate in the issuer's chain may not sign")),
        ),
        Option.orElse(() =>
          Option.map(options.leafProblem(leaf), (problem) => fail("untrusted", problem)),
        ),
      );

    const checkRevocation = (path: Path, issuerId: string) =>
      revocation === "none"
        ? Effect.void
        : Effect.forEach(
            Array.zip(path, Array.drop(path, 1)),
            ([certificate, issuer]) =>
              Effect.flatMap(
                revocation.certificate({
                  issuerId,
                  certificate: certificate.der,
                  serialNumber: certificate.serialNumber,
                  issuer: issuer.der,
                }),
                refuseUnlessGood,
              ),
            { concurrency: 1, discard: true },
          );

    return Effect.fnUntraced(function* (chain: ReadonlyArray<Uint8Array>, now: number) {
      const read = Result.all(Array.map(chain, readCertificate));
      if (Result.isFailure(read)) {
        return yield* fail("malformed", "The credential's certificate chain does not parse");
      }
      const [leaf, ...intermediates] = read.success;
      if (leaf === undefined || intermediates.length > MAX_PATH_LENGTH) {
        return yield* fail("untrusted", "The credential carries no usable certificate chain");
      }
      const path = yield* buildPath(leaf, {
        anchors: Array.flatMap(entries, (entry) => entry.anchors),
        intermediates: Array.filter(intermediates, isCa),
        maxLength: MAX_PATH_LENGTH,
        signedBy,
      });
      const entry = Option.flatMap(Option.flatMap(path, Array.last), (anchor) =>
        Array.findFirst(entries, (candidate) =>
          candidate.anchors.some((held) => sameBytes(held.der, anchor.der)),
        ),
      );
      if (Option.isNone(path) || Option.isNone(entry)) {
        return yield* fail("untrusted", "The credential's issuer is not in the trust list");
      }
      const problem = pathProblem(path.value, leaf, now);
      if (Option.isSome(problem)) return yield* problem.value;
      yield* checkRevocation(path.value, entry.value.id);

      return { issuerId: entry.value.id, leaf };
    });
  });

/** Refuse a credential whose signed `status` the configured check does not call good. */
export const checkStatus = (
  revocation: CredentialRevocation,
  issuerId: string,
  status: Option.Option<Types.Json>,
): Effect.Effect<void, DigitalCredentialError | AuthError> =>
  revocation === "none" || Option.isNone(status)
    ? Effect.void
    : Effect.flatMap(revocation.credential({ issuerId, status: status.value }), refuseUnlessGood);

/** Refuse a moment outside `[from, until]`, either side stretched by `toleranceMs`. */
export const checkValidity = (
  now: number,
  toleranceMs: number,
  window: { readonly from: Option.Option<number>; readonly until: Option.Option<number> },
): Effect.Effect<void, DigitalCredentialError> =>
  Option.exists(window.from, (from) => now + toleranceMs < from)
    ? Effect.fail(fail("not-yet-valid", "The credential is not valid yet"))
    : Option.exists(window.until, (until) => now - toleranceMs >= until)
      ? Effect.fail(fail("expired", "The credential has expired"))
      : Effect.void;

/** The requested claims, each found by `lookup` with an accepted value. */
export const requestedClaims = (
  claims: ReadonlyArray<ClaimRequest>,
  lookup: (path: ClaimPath) => Option.Option<Types.Json>,
): Effect.Effect<ReadonlyArray<VerifiedClaim>, DigitalCredentialError> =>
  Effect.fromOption(
    Option.all(
      Array.map(claims, (claim) =>
        Option.map(
          Option.filter(lookup(claim.path), (value) => acceptsValue(claim, value)),
          (value) => ({ path: claim.path, value }),
        ),
      ),
    ),
    () => fail("claims", "The credential does not disclose every requested claim as asked"),
  );
