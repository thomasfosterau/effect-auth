/**
 * Smartcard (PIV/CAC) sign-in with an X.509 client certificate: the TLS
 * terminator asks for the certificate and proves the card holds its key, then
 * forwards it in a header; {@link ClientCertificateVerifier} validates the
 * path to the configured trust anchors (RFC 5280: signatures, validity, basic
 * constraints, key usage, extended key usage, certificate policies) and its
 * revocation (an offline CRL set, or the application's own check), and
 * {@link ClientCertificateSignInService} maps it to a user and signs them in.
 *
 * The header is trusted only as far as the proxy is: a certificate is public,
 * so anyone can send one. Configure `forwarded.proxySecret` (a header only
 * the proxy sets) or, where the network lets nothing else reach the app,
 * `forwarded.trustNetwork`, and make the proxy overwrite the header on every
 * request.
 *
 * Not supported, and refused rather than skipped: name constraints, policy
 * mappings and any other critical extension it does not read, indirect, delta
 * and reason-partitioned CRLs, RSASSA-PSS signatures and SHA-1.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Option, Redacted } from "effect"
 * import { ClientCertificate, PlatformCrypto, SessionResolution } from "@thomasfosterau/effect-auth"
 *
 * const verifier = ClientCertificate.ClientCertificateVerifier.layer({
 *   trustAnchors: [],
 *   forwarded: { proxySecret: { header: "x-proxy-secret", secret: Redacted.make("s3cret") } },
 *   revocation: { crls: [] },
 * })
 *
 * // A request without a forwarded certificate is not a smartcard sign-in.
 * const found = await Effect.runPromise(
 *   Effect.gen(function* () {
 *     const certificates = yield* ClientCertificate.ClientCertificateVerifier
 *     return yield* certificates.verifyRequest(
 *       SessionResolution.fromRequest(new Request("https://example.com/")),
 *     )
 *   }).pipe(Effect.provide(verifier), PlatformCrypto.provide),
 * )
 * assert.equal(Option.isNone(found), true)
 * ```
 *
 * @since 0.13.0
 * @module ClientCertificate
 */
import * as Arr from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { Digest, SecureRandom, type Signature } from "effect/crypto";
import { Hex } from "effect/encoding";
import {
  type ClientCertificateBinding,
  type ClientCertificateBindingKind,
  ClientCertificateStore,
} from "./ClientCertificateStore.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import { hasBit, type Read } from "./Der.ts";
import {
  resolveSecondFactorCheck,
  type SecondFactorCheck,
  sessionOrChallenge,
  type SessionOrChallenge,
} from "./email/EmailPassword.ts";
import * as Errors from "./Errors.ts";
import { type HookError, Hooks, reportAuthenticationFailure } from "./Hooks.ts";
import { IdentifierStore, lookupIdentifier } from "./Identifier.ts";
import { guardCurrentSession } from "./Impersonation.ts";
import { MIN_RSA_MODULUS_BITS } from "./IdpCertificate.ts";
import { normalizeEmail } from "./Normalize.ts";
import { lifetime } from "./Lifetime.ts";
import { guardRecentSession } from "./Reauthentication.ts";
import { SessionService } from "./SessionService.ts";
import type { CredentialSource } from "./SessionResolution.ts";
import { constantTimeHashEqual } from "./TokenHash.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import { verifiedAccountGate } from "./VerifiedAccount.ts";
import {
  type Certificate,
  type Crl,
  derItems,
  KEY_USAGE,
  readCertificate,
  readCrl,
  sameBytes,
  signatureAlgorithmName,
  verifySignature,
} from "./X509.ts";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/**
 * The header the certificate is read from by default, as nginx's
 * `$ssl_client_escaped_cert` is usually forwarded.
 *
 * @since 0.13.0
 * @category constants
 */
export const DEFAULT_CERTIFICATE_HEADER = "x-client-certificate";

/**
 * The extended key usages a client certificate may assert by default: TLS
 * client authentication, Microsoft smart card logon and PKINIT client
 * authentication, which PIV Authentication certificates carry. A certificate
 * with no `extendedKeyUsage` is unrestricted and accepted unless
 * `requireExtendedKeyUsage` is set.
 *
 * @since 0.13.0
 * @category constants
 */
export const DEFAULT_EXTENDED_KEY_USAGES: ReadonlyArray<string> = [
  "1.3.6.1.5.5.7.3.2",
  "1.3.6.1.4.1.311.20.2.2",
  "1.3.6.1.5.2.3.4",
];

/** `anyExtendedKeyUsage`. */
const ANY_EXTENDED_KEY_USAGE = "2.5.29.37.0";

/** `anyPolicy`. */
const ANY_POLICY = "2.5.29.32.0";

/** The longest path (leaf and intermediates, the anchor not counted) built by default. */
const DEFAULT_MAX_PATH_LENGTH = 6;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/**
 * Why a certificate, or the configuration, was refused.
 *
 * @since 0.13.0
 * @category errors
 */
export const ClientCertificateFailure = Schema.Literals([
  "config",
  "proxy",
  "missing",
  "malformed",
  "untrusted",
  "algorithm",
  "key",
  "expired",
  "not-yet-valid",
  "usage",
  "policy",
  "extension",
  "revoked",
  "revocation-unknown",
  "unbound",
  "ambiguous",
]);
export type ClientCertificateFailure = typeof ClientCertificateFailure.Type;

/**
 * A refused client certificate, a request whose proxy could not be trusted,
 * or an invalid configuration. `reason` says which; `message` is safe to log
 * and names no certificate.
 *
 * @since 0.13.0
 * @category errors
 */
export class ClientCertificateError extends Schema.TaggedError<
  ClientCertificateError,
  { readonly brand: unique symbol }
>()("ClientCertificateError", {
  reason: ClientCertificateFailure,
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

const fail = (reason: ClientCertificateFailure, message: string, cause?: unknown) =>
  new ClientCertificateError({ reason, message, ...(cause !== undefined && { cause }) });

// ---------------------------------------------------------------------------
// Config and identity
// ---------------------------------------------------------------------------

/**
 * A certificate or CRL: PEM (one or more blocks), a bare base64 DER item, or
 * the DER bytes.
 *
 * @since 0.13.0
 * @category models
 */
export type DerInput = string | Uint8Array;

/**
 * What a custom revocation check answers for one certificate. `"unknown"` is
 * refused like `"revoked"`.
 *
 * @since 0.13.0
 * @category models
 */
export type RevocationStatus = "good" | "revoked" | "unknown";

/**
 * A certificate in the validated path, and the one that issued it, for a
 * custom revocation check (an OCSP client, for one).
 *
 * @since 0.13.0
 * @category models
 */
export interface RevocationSubject {
  readonly certificate: Uint8Array;
  /** The certificate's serial number, lower-case hex. */
  readonly serialNumber: string;
  readonly issuer: Uint8Array;
}

/**
 * How revocation is checked for every certificate in the path but the trust
 * anchor:
 *
 * - `{ crls }`: an offline CRL set, or an Effect that loads it on each
 *   verification (the application caches). A certificate needs a CRL from its
 *   issuer, signed with the issuer's key, current (`thisUpdate` passed,
 *   `nextUpdate` present and not more than `gracePeriod` past) and covering
 *   it; with none, the certificate is refused as `revocation-unknown`.
 * - `{ check }`: the application's own answer, an OCSP client say.
 * - `"none"`: no revocation check, for tests and for a proxy that already
 *   enforces one. Say so explicitly; there is no default.
 *
 * @since 0.13.0
 * @category models
 */
export type RevocationConfig =
  | {
      readonly crls:
        | ReadonlyArray<DerInput>
        | Effect.Effect<ReadonlyArray<DerInput>, Errors.AuthError>;
      /** How long past `nextUpdate` a CRL still counts (a number is milliseconds). Default 0. */
      readonly gracePeriod?: Duration.Input;
    }
  | {
      readonly check: (
        subject: RevocationSubject,
      ) => Effect.Effect<RevocationStatus, Errors.AuthError>;
    }
  | "none";

/**
 * Where the forwarded certificate is read and why the header is believed.
 * Exactly one of `proxySecret` and `trustNetwork` is required.
 *
 * @since 0.13.0
 * @category models
 */
export interface ForwardedCertificateConfig {
  /** Default {@link DEFAULT_CERTIFICATE_HEADER}; for Envoy, `x-forwarded-client-cert`. */
  readonly header?: string;
  /**
   * `"pem"` (default): PEM, URL-encoded or not, the leaf first and any chain
   * after it (nginx's `$ssl_client_escaped_cert`, an AWS ALB's
   * `X-Amzn-Mtls-Clientcert`). `"xfcc"`: Envoy's `x-forwarded-client-cert`,
   * whose last element's `Chain` (else `Cert`) is read.
   */
  readonly format?: "pem" | "xfcc";
  /** A header the proxy sets to a shared secret on every request; compared in constant time. */
  readonly proxySecret?: {
    readonly header: string;
    readonly secret: Redacted.Redacted;
  };
  /**
   * Accept the header with no secret: only when nothing but the proxy can
   * reach the application, and the proxy overwrites the header.
   */
  readonly trustNetwork?: true;
}

/**
 * Configuration for {@link ClientCertificateVerifier.layer}.
 *
 * @since 0.13.0
 * @category models
 */
export interface ClientCertificateConfig {
  /** The CA certificates a path must end at (the agency or Federal Common Policy roots). */
  readonly trustAnchors: ReadonlyArray<DerInput>;
  /** Intermediate CA certificates to build paths with, beside any the proxy forwards. */
  readonly intermediates?: ReadonlyArray<DerInput>;
  readonly forwarded: ForwardedCertificateConfig;
  readonly revocation: RevocationConfig;
  /**
   * Certificate policy OIDs the leaf must assert one of (the PIV
   * Authentication policy, `2.16.840.1.101.3.2.1.3.13`, say), each
   * intermediate asserting it or `anyPolicy`. Policy mappings are not
   * followed. Default: no policy is required.
   */
  readonly acceptedPolicies?: ReadonlyArray<string>;
  /** Default {@link DEFAULT_EXTENDED_KEY_USAGES}. */
  readonly extendedKeyUsages?: ReadonlyArray<string>;
  /** Refuse a leaf with no `extendedKeyUsage`. Default `false`. */
  readonly requireExtendedKeyUsage?: boolean;
  /** Clock skew allowed on every validity period and CRL time (a number is milliseconds). Default 1 minute. */
  readonly clockTolerance?: Duration.Input;
  /** Default 6. */
  readonly maxPathLength?: number;
}

/**
 * A verified client certificate's identity.
 *
 * @since 0.13.0
 * @category models
 */
export interface ClientCertificateIdentity {
  /** SHA-256 of the certificate, lower-case hex. */
  readonly fingerprint: string;
  /** Lower-case hex. */
  readonly serialNumber: string;
  /** SHA-256 of the issuing CA's certificate, lower-case hex. */
  readonly issuerFingerprint: string;
  readonly commonName: Option.Option<string>;
  readonly emails: ReadonlyArray<string>;
  readonly userPrincipalNames: ReadonlyArray<string>;
  /** The FASC-N, lower-case hex, when the certificate carries exactly one. */
  readonly fascN: Option.Option<string>;
  /** Card UUIDs (`urn:uuid:` names), lower-case, without the prefix. */
  readonly uuids: ReadonlyArray<string>;
  /** The certificate's policies, dotted. */
  readonly policies: ReadonlyArray<string>;
  readonly notAfter: Date;
}

// ---------------------------------------------------------------------------
// Forwarded header
// ---------------------------------------------------------------------------

const urlDecoded = (raw: string): Read<string> =>
  Result.try({ try: () => decodeURIComponent(raw), catch: () => "is not URL-encoded" });

/** An XFCC element's `key=value` pairs, a quoted value unquoted. */
const xfccFields = (element: string): ReadonlyArray<readonly [string, string]> =>
  Arr.map(Arr.fromIterable(element.matchAll(/([A-Za-z]+)=("(?:[^"\\]|\\.)*"|[^;]*)/g)), (match) => {
    const value = match[2] ?? "";
    return [
      (match[1] ?? "").toLowerCase(),
      value.startsWith('"') ? value.slice(1, -1).replace(/\\(.)/g, "$1") : value,
    ] as const;
  });

/** The certificate PEM of an XFCC header's last element: `Chain`, else `Cert`. */
const xfccPem = (header: string): Read<string> => {
  const elements = Arr.fromIterable(header.matchAll(/(?:"(?:[^"\\]|\\.)*"|[^,"])+/g));
  const last = Option.getOrElse(
    Option.map(Arr.last(elements), (match) => match[0]),
    () => "",
  );
  const fields = xfccFields(last);
  const value = (key: string) =>
    Option.map(
      Arr.findFirst(fields, ([name]) => name === key),
      ([, found]) => found,
    );
  return Result.flatMap(
    Result.fromOption(
      Option.orElse(value("chain"), () => value("cert")),
      () => "names no Cert",
    ),
    urlDecoded,
  );
};

/** The DER certificates a forwarded header carries, the leaf first. */
const forwardedChain = (header: string, format: "pem" | "xfcc"): Read<ReadonlyArray<Uint8Array>> =>
  Result.gen(function* () {
    const pem =
      format === "xfcc"
        ? yield* xfccPem(header)
        : header.includes("%")
          ? yield* urlDecoded(header)
          : header;
    const items = yield* derItems(pem.trim(), "CERTIFICATE");
    return Arr.isReadonlyArrayNonEmpty(items) ? items : yield* Result.fail("holds no certificate");
  });

// ---------------------------------------------------------------------------
// Path validation
// ---------------------------------------------------------------------------

/** Read each configured certificate or CRL, or fail naming the option. */
const readConfigured = <A>(
  inputs: ReadonlyArray<DerInput>,
  label: string,
  read: (der: Uint8Array) => Read<A>,
  what: string,
): Effect.Effect<ReadonlyArray<A>, ClientCertificateError> =>
  Effect.fromResult(
    Result.mapError(
      Result.flatMap(Result.all(Arr.map(inputs, (input) => derItems(input, label))), (items) =>
        Result.all(Arr.map(Arr.flatten(items), read)),
      ),
      (reason) => fail("config", `${what} ${reason}`),
    ),
  );

const isCa = (certificate: Certificate): boolean =>
  Option.exists(certificate.extensions.basicConstraints, (constraints) => constraints.isCa);

const allowsUse = (certificate: Certificate, bit: number): boolean =>
  Option.match(certificate.extensions.keyUsage, {
    onNone: () => true,
    onSome: (bits) => hasBit(bits, bit),
  });

/** The first `Some` that `f` answers for `items`, in order. */
const firstSome = <A, B, E, R>(
  items: ReadonlyArray<A>,
  f: (item: A) => Effect.Effect<Option.Option<B>, E, R>,
): Effect.Effect<Option.Option<B>, E, R> =>
  Option.match(Arr.head(items), {
    onNone: () => Effect.succeedNone,
    onSome: (head) =>
      Effect.flatMap(f(head), (found) =>
        Option.isSome(found) ? Effect.succeed(found) : firstSome(Arr.drop(items, 1), f),
      ),
  });

/** A path: the leaf first, then each intermediate, then the trust anchor. */
type Path = ReadonlyArray<Certificate>;

// ---------------------------------------------------------------------------
// Verifier service
// ---------------------------------------------------------------------------

/**
 * Validates forwarded smartcard client certificates. Holds the parsed trust
 * anchors and, for a static CRL set, the parsed CRLs, so build the layer once.
 *
 * @since 0.13.0
 * @category services
 */
export class ClientCertificateVerifier extends Context.Service<
  ClientCertificateVerifier,
  {
    /** Validate a chain, the leaf first, and return the leaf's identity. */
    readonly verify: (
      chain: ReadonlyArray<Uint8Array>,
    ) => Effect.Effect<ClientCertificateIdentity, ClientCertificateError | Errors.AuthError>;
    /**
     * Check the proxy's proof, then read the forwarded certificate and
     * verify it. `Option.none()` when the request carries no certificate; a
     * certificate that fails, or a request whose proxy proof fails, fails.
     */
    readonly verifyRequest: (
      source: CredentialSource,
    ) => Effect.Effect<
      Option.Option<ClientCertificateIdentity>,
      ClientCertificateError | Errors.AuthError
    >;
  }
>()("@effect-auth/ClientCertificateVerifier") {
  /**
   * A layer over {@link make}. Fails with a `"config"`
   * {@link ClientCertificateError} when a trust anchor, intermediate or
   * static CRL does not parse, or the forwarded header has no trust.
   */
  static readonly layer = (config: ClientCertificateConfig) =>
    Layer.effect(ClientCertificateVerifier, make(config));
}

/**
 * Build a {@link ClientCertificateVerifier}. The signature algorithms it
 * accepts answer to the crypto profile in force where it is built.
 *
 * @since 0.13.0
 * @category constructors
 */
export const make = (
  config: ClientCertificateConfig,
): Effect.Effect<
  typeof ClientCertificateVerifier.Service,
  ClientCertificateError,
  Signature.Signature | Digest.Digest
> =>
  Effect.gen(function* () {
    const forwarded = config.forwarded;
    if ((forwarded.proxySecret === undefined) === (forwarded.trustNetwork === undefined)) {
      return yield* fail(
        "config",
        "Set exactly one of forwarded.proxySecret and forwarded.trustNetwork",
      );
    }
    const anchors = yield* readConfigured(
      config.trustAnchors,
      "CERTIFICATE",
      readCertificate,
      "A trust anchor",
    );
    if (Arr.isReadonlyArrayEmpty(anchors) && Arr.isReadonlyArrayNonEmpty(config.trustAnchors)) {
      return yield* fail("config", "The trust anchors hold no certificate");
    }
    const configuredIntermediates = yield* readConfigured(
      config.intermediates ?? [],
      "CERTIFICATE",
      readCertificate,
      "An intermediate",
    );
    const revocation = config.revocation;
    const staticCrls =
      revocation !== "none" && "crls" in revocation && !Effect.isEffect(revocation.crls)
        ? Option.some(yield* readConfigured(revocation.crls, "X509 CRL", readCrl, "A CRL"))
        : Option.none<ReadonlyArray<Crl>>();

    const profile = yield* CryptoProfile.CryptoProfile;
    const digest = yield* Digest.Digest;
    const signer = yield* Effect.context<Signature.Signature>();
    const header = (forwarded.header ?? DEFAULT_CERTIFICATE_HEADER).toLowerCase();
    const format = forwarded.format ?? "pem";
    const tolerance = yield* lifetime(
      "ClientCertificateConfig.clockTolerance",
      "1 minute",
      config.clockTolerance,
      {
        allowZero: true,
      },
    );
    const crlGraceMs =
      revocation !== "none" && "crls" in revocation
        ? yield* lifetime("RevocationConfig.gracePeriod", 0, revocation.gracePeriod, {
            allowZero: true,
          })
        : 0;
    const maxPathLength = config.maxPathLength ?? DEFAULT_MAX_PATH_LENGTH;
    const acceptedPolicies = config.acceptedPolicies ?? [];
    const extendedKeyUsages = config.extendedKeyUsages ?? DEFAULT_EXTENDED_KEY_USAGES;

    const sha256Hex = (bytes: Uint8Array) =>
      Effect.map(digest.digest(Digest.sha256, bytes), Hex.encode);

    /** Whether `issuer` signed `signed` with an algorithm the profile allows. */
    const signedBy = (
      signed: Parameters<typeof verifySignature>[0],
      issuer: Certificate,
    ): Effect.Effect<boolean> =>
      Option.exists(signatureAlgorithmName(signed), (name) =>
        CryptoProfile.allowsJwsAlgorithm(profile, name),
      )
        ? verifySignature(signed, issuer).pipe(
            Effect.provide(signer),
            Effect.orElseSucceed(() => false),
          )
        : Effect.succeed(false);

    /** A path from `path`'s last certificate up to an anchor, through `pool`. */
    const buildPath = (
      path: Path,
      pool: ReadonlyArray<Certificate>,
    ): Effect.Effect<Option.Option<Path>> => {
      const current = path[path.length - 1];
      if (current === undefined || path.length > maxPathLength) return Effect.succeedNone;
      const issuersIn = (candidates: ReadonlyArray<Certificate>) =>
        Arr.filter(
          candidates,
          (candidate) =>
            sameBytes(candidate.subject, current.issuer) &&
            !path.some((held) => sameBytes(held.der, candidate.der)),
        );
      return Effect.flatMap(
        firstSome(issuersIn(anchors), (anchor) =>
          Effect.map(signedBy(current, anchor), (ok) =>
            ok ? Option.some(Arr.append(path, anchor)) : Option.none(),
          ),
        ),
        (anchored) =>
          Option.isSome(anchored)
            ? Effect.succeed(anchored)
            : firstSome(issuersIn(pool), (intermediate) =>
                Effect.flatMap(signedBy(current, intermediate), (ok) =>
                  ok ? buildPath(Arr.append(path, intermediate), pool) : Effect.succeedNone,
                ),
              ),
      );
    };

    /** The first rule `path` breaks, if any. */
    const pathFailure = (path: Path, now: number): Option.Option<ClientCertificateError> => {
      const leaf = path[0];
      if (leaf === undefined) return Option.some(fail("untrusted", "Empty certificate path"));
      const issuers = Arr.drop(path, 1);
      const checks: ReadonlyArray<() => Option.Option<ClientCertificateError>> = [
        () =>
          path.find((certificate) => now + tolerance < certificate.notBefore) === undefined
            ? Option.none()
            : Option.some(fail("not-yet-valid", "A certificate in the path is not valid yet")),
        () =>
          path.find((certificate) => now - tolerance > certificate.notAfter) === undefined
            ? Option.none()
            : Option.some(fail("expired", "A certificate in the path has expired")),
        () =>
          path.some(
            (certificate) =>
              certificate.key.type === "rsa" && certificate.key.modulusBits < MIN_RSA_MODULUS_BITS,
          )
            ? Option.some(
                fail(
                  "key",
                  `A certificate in the path holds an RSA key under ${MIN_RSA_MODULUS_BITS} bits`,
                ),
              )
            : Option.none(),
        () =>
          path.some((certificate) =>
            Arr.isReadonlyArrayNonEmpty(certificate.extensions.unhandledCritical),
          )
            ? Option.some(
                fail(
                  "extension",
                  "A certificate in the path has a critical extension that is not supported",
                ),
              )
            : Option.none(),
        () =>
          path.some((certificate) => certificate.extensions.hasNameConstraints)
            ? Option.some(fail("extension", "Name constraints are not supported"))
            : Option.none(),
        () =>
          isCa(leaf) || !allowsUse(leaf, KEY_USAGE.digitalSignature)
            ? Option.some(fail("usage", "The certificate is not for signing in"))
            : Option.none(),
        () =>
          Option.match(leaf.extensions.extendedKeyUsage, {
            onNone: () => config.requireExtendedKeyUsage === true,
            onSome: (usages) =>
              !usages.some(
                (usage) => usage === ANY_EXTENDED_KEY_USAGE || extendedKeyUsages.includes(usage),
              ),
          })
            ? Option.some(
                fail(
                  "usage",
                  "The certificate's extended key usage does not allow client authentication",
                ),
              )
            : Option.none(),
        () =>
          issuers.every(
            (issuer, index) =>
              isCa(issuer) &&
              allowsUse(issuer, KEY_USAGE.keyCertSign) &&
              Option.match(issuer.extensions.basicConstraints, {
                onNone: () => false,
                // The intermediates below this issuer: the path between the leaf and it.
                onSome: (constraints) =>
                  Option.match(constraints.pathLength, {
                    onNone: () => true,
                    onSome: (limit) => index <= limit,
                  }),
              }),
          )
            ? Option.none()
            : Option.some(
                fail("untrusted", "A certificate in the path may not issue certificates"),
              ),
        () =>
          !Arr.isReadonlyArrayNonEmpty(acceptedPolicies) ||
          (Option.exists(leaf.extensions.policies, (policies) =>
            policies.some((policy) => acceptedPolicies.includes(policy)),
          ) &&
            path
              .slice(1, -1)
              .every((intermediate) =>
                Option.exists(intermediate.extensions.policies, (policies) =>
                  policies.some(
                    (policy) => policy === ANY_POLICY || acceptedPolicies.includes(policy),
                  ),
                ),
              ))
            ? Option.none()
            : Option.some(fail("policy", "The certificate does not assert an accepted policy")),
      ];
      return Arr.findFirst(checks, (check) => check());
    };

    /** Whether `crl`, from `issuer`, covers `certificate` now. */
    const covers = (
      crl: Crl,
      certificate: Certificate,
      issuer: Certificate,
      now: number,
      graceMs: number,
    ): Effect.Effect<boolean> => {
      const scopeFits =
        sameBytes(crl.issuer, certificate.issuer) &&
        !Arr.isReadonlyArrayNonEmpty(crl.unhandledCritical) &&
        !crl.scope.unsupported &&
        !(crl.scope.onlyUserCerts && isCa(certificate)) &&
        !(crl.scope.onlyCaCerts && !isCa(certificate)) &&
        Option.match(crl.scope.distributionPoint, {
          onNone: () => true,
          onSome: (point) =>
            certificate.extensions.distributionPoints.some((held) => sameBytes(held, point)),
        }) &&
        crl.thisUpdate <= now + tolerance &&
        Option.exists(crl.nextUpdate, (next) => now - tolerance <= next + graceMs) &&
        allowsUse(issuer, KEY_USAGE.cRLSign);
      return scopeFits ? signedBy(crl, issuer) : Effect.succeed(false);
    };

    const loadCrls: Effect.Effect<ReadonlyArray<Crl>, Errors.AuthError> = Option.match(staticCrls, {
      onSome: Effect.succeed,
      onNone: () =>
        P.isObject(revocation) && "crls" in revocation && Effect.isEffect(revocation.crls)
          ? Effect.map(revocation.crls, (inputs) =>
              Arr.flatMap(inputs, (input) =>
                Result.match(derItems(input, "X509 CRL"), {
                  // A CRL that does not parse covers nothing.
                  onFailure: () => [],
                  onSuccess: (items) =>
                    Arr.getSomes(Arr.map(items, (der) => Result.getSuccess(readCrl(der)))),
                }),
              ),
            )
          : Effect.succeed([]),
    });

    /** The status of `certificate`, issued by `issuer`, under the configured check. */
    const statusOf = (
      certificate: Certificate,
      issuer: Certificate,
      crls: ReadonlyArray<Crl>,
      now: number,
    ): Effect.Effect<RevocationStatus, Errors.AuthError> => {
      if (revocation === "none") return Effect.succeed("good");
      if ("check" in revocation) {
        return revocation.check({
          certificate: certificate.der,
          serialNumber: certificate.serialNumber,
          issuer: issuer.der,
        });
      }
      return Effect.map(
        Effect.filter(crls, (crl) => covers(crl, certificate, issuer, now, crlGraceMs)),
        (covering): RevocationStatus =>
          !Arr.isReadonlyArrayNonEmpty(covering)
            ? "unknown"
            : covering.some((crl) => crl.revoked.includes(certificate.serialNumber))
              ? "revoked"
              : "good",
      );
    };

    const checkRevocation = (path: Path, now: number) =>
      Effect.gen(function* () {
        const crls = revocation === "none" || "check" in revocation ? [] : yield* loadCrls;
        const statuses = yield* Effect.forEach(
          Arr.zip(path.slice(0, -1), path.slice(1)),
          ([certificate, issuer]) => statusOf(certificate, issuer, crls, now),
          { concurrency: 1 },
        );
        return yield* statuses.includes("revoked")
          ? Effect.fail(fail("revoked", "A certificate in the path is revoked"))
          : statuses.includes("unknown")
            ? Effect.fail(
                fail(
                  "revocation-unknown",
                  "No current revocation information covers a certificate in the path",
                ),
              )
            : Effect.void;
      });

    const identityOf = (path: Path) =>
      Effect.gen(function* () {
        const [leaf, issuer] = path;
        if (leaf === undefined || issuer === undefined) {
          return yield* fail("untrusted", "Empty certificate path");
        }
        const names = leaf.extensions.alternativeNames;
        return {
          fingerprint: yield* sha256Hex(leaf.der),
          serialNumber: leaf.serialNumber,
          issuerFingerprint: yield* sha256Hex(issuer.der),
          commonName: leaf.commonName,
          emails: names.emails,
          userPrincipalNames: names.userPrincipalNames,
          fascN: names.fascNs.length === 1 ? Arr.head(names.fascNs) : Option.none(),
          uuids: Arr.filterMap(names.uris, (uri) =>
            /^urn:uuid:/i.test(uri) ? Result.succeed(uri.slice(9).toLowerCase()) : Result.failVoid,
          ),
          policies: Option.getOrElse(leaf.extensions.policies, () => []),
          notAfter: DateTime.toDateUtc(DateTime.makeUnsafe(leaf.notAfter)),
        } satisfies ClientCertificateIdentity;
      });

    const verify = Effect.fn("ClientCertificateVerifier.verify")(function* (
      chain: ReadonlyArray<Uint8Array>,
    ) {
      const read = Result.all(Arr.map(chain, readCertificate));
      if (Result.isFailure(read)) {
        return yield* fail("malformed", `The forwarded certificate ${read.failure}`);
      }
      const [leaf, ...forwardedIntermediates] = read.success;
      if (leaf === undefined) return yield* fail("missing", "No client certificate was forwarded");
      if (Option.isNone(signatureAlgorithmName(leaf))) {
        return yield* fail("algorithm", "The certificate's signature algorithm is not supported");
      }
      if (anchors.some((anchor) => sameBytes(anchor.der, leaf.der))) {
        return yield* fail("usage", "A trust anchor is not a client certificate");
      }
      const path = yield* buildPath(
        [leaf],
        [...configuredIntermediates, ...forwardedIntermediates.filter(isCa)],
      );
      if (Option.isNone(path)) {
        return yield* fail("untrusted", "The certificate does not chain to a trust anchor");
      }
      const now = yield* Clock.currentTimeMillis;
      const broken = pathFailure(path.value, now);
      if (Option.isSome(broken)) return yield* broken.value;
      yield* checkRevocation(path.value, now);
      return yield* identityOf(path.value);
    });

    const proxyTrusted = (source: CredentialSource): Effect.Effect<boolean> => {
      const proof = forwarded.proxySecret;
      if (proof === undefined) return Effect.succeed(true);
      const presented = source.header(proof.header.toLowerCase());
      if (!P.isString(presented) || presented === "") return Effect.succeed(false);
      return Effect.map(
        Effect.all(
          [
            sha256Hex(new TextEncoder().encode(presented)),
            sha256Hex(new TextEncoder().encode(Redacted.value(proof.secret))),
          ],
          { concurrency: "unbounded" },
        ),
        ([left, right]) => constantTimeHashEqual(left, right),
      );
    };

    return {
      verify,
      verifyRequest: Effect.fn("ClientCertificateVerifier.verifyRequest")(function* (
        source: CredentialSource,
      ) {
        const raw = source.header(header);
        if (!P.isString(raw) || raw.trim() === "") return Option.none();
        if (!(yield* proxyTrusted(source))) {
          return yield* fail(
            "proxy",
            "The forwarded certificate did not come from the trusted proxy",
          );
        }
        const chain = forwardedChain(raw, format);
        if (Result.isFailure(chain)) {
          return yield* fail("malformed", `The forwarded certificate header ${chain.failure}`);
        }
        return Option.some(yield* verify(chain.success));
      }),
    };
  });

// ---------------------------------------------------------------------------
// Mapping to users and sign-in
// ---------------------------------------------------------------------------

/**
 * How a verified certificate finds its user: a {@link ClientCertificateBinding}
 * of one of the binding kinds, or `"email"`, a **verified** email identifier
 * equal to one of the certificate's `rfc822Name`s.
 *
 * @since 0.13.0
 * @category models
 */
export type ClientCertificateMapping = ClientCertificateBindingKind | "email";

/**
 * The values of `kind` a certificate carries, normalized as bindings store
 * them.
 *
 * @since 0.13.0
 * @category users
 */
export const bindingValues = (
  identity: ClientCertificateIdentity,
  kind: ClientCertificateBindingKind,
): ReadonlyArray<string> =>
  Match.value(kind).pipe(
    Match.when("fingerprint", () => [identity.fingerprint]),
    Match.when("fasc-n", () => Option.toArray(identity.fascN)),
    Match.when("uuid", () => identity.uuids),
    Match.when("upn", () =>
      Arr.map(identity.userPrincipalNames, (upn) => upn.trim().toLowerCase()),
    ),
    Match.exhaustive,
  );

/**
 * Options for {@link ClientCertificateSignInService.layer}.
 *
 * @since 0.13.0
 * @category models
 */
export interface ClientCertificateSignInConfig {
  /**
   * How a certificate finds its user, tried in order; the first that finds
   * one wins. Default `["fingerprint"]`: only a certificate bound with
   * `enroll` signs in.
   */
  readonly mapping?: ReadonlyArray<ClientCertificateMapping>;
  /**
   * Whether a smartcard sign-in skips an enrolled second factor. A PIV
   * Authentication key is usable only after the card's PIN, so the card is
   * itself two factors; a Card Authentication key is not, so the default is
   * `false`, gated like any first factor unless `"client-certificate"` is in
   * `SecondFactorExemptMethods`.
   */
  readonly satisfiesSecondFactor?: boolean;
}

/**
 * What a smartcard sign-in answers: the user, and the session or the
 * second-factor challenge.
 *
 * @since 0.13.0
 * @category models
 */
export type ClientCertificateSignInResult = { readonly user: Types.User } & SessionOrChallenge;

/** No second factor: the check a sign-in that satisfies it runs. */
const satisfied: SecondFactorCheck = () => Effect.succeed(undefined);

/**
 * Smartcard sign-in and card enrolment over a {@link ClientCertificateVerifier}.
 * Requires `SessionService`, `UserStore`, `ClientCertificateStore` and
 * `Hooks`; the `"email"` mapping and the enrolment gate read an
 * `IdentifierStore` when one is provided.
 *
 * @since 0.13.0
 * @category services
 */
export class ClientCertificateSignInService extends Context.Service<
  ClientCertificateSignInService,
  {
    /**
     * Verify the request's forwarded certificate, find its user (fires
     * `beforeAuthenticate` with method `"client-certificate"`, unkeyed when
     * the certificate fails or finds no one) and sign them in through the
     * second-factor gate.
     */
    readonly signIn: (
      source: CredentialSource,
      attributes?: Types.Attributes,
    ) => Effect.Effect<
      ClientCertificateSignInResult,
      ClientCertificateError | Errors.AuthError | HookError
    >;
    /**
     * Bind the request's certificate to `userId` by `kind` (default
     * `"fingerprint"`). A credential enrolment: the account must hold a
     * verified identifier, and a session in context must be the user's own,
     * not an impersonation, and recent. Fails with `"ambiguous"` when the
     * certificate carries no value or several of `kind`, and `"unbound"` when
     * another binding holds the value.
     */
    readonly enroll: (
      userId: string,
      source: CredentialSource,
      options?: { readonly kind?: ClientCertificateBindingKind; readonly name?: string },
    ) => Effect.Effect<
      ClientCertificateBinding,
      | ClientCertificateError
      | Errors.AuthError
      | Errors.UnverifiedAccountError
      | Errors.ImpersonationForbiddenError
      | Errors.ReauthenticationRequiredError
    >;
    readonly list: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<ClientCertificateBinding>, Errors.AuthError>;
    /** Remove one of `userId`'s bindings; another user's id is a no-op. */
    readonly remove: (
      userId: string,
      bindingId: string,
    ) => Effect.Effect<
      void,
      Errors.AuthError | Errors.ImpersonationForbiddenError | Errors.ReauthenticationRequiredError
    >;
  }
>()("@effect-auth/ClientCertificateSignInService") {
  static readonly layer = (
    config: ClientCertificateSignInConfig = {},
  ): Layer.Layer<
    ClientCertificateSignInService,
    never,
    | ClientCertificateVerifier
    | SessionService
    | UserStore
    | ClientCertificateStore
    | Hooks
    | SecureRandom.SecureRandom
  > => Layer.effect(ClientCertificateSignInService, makeSignIn(config));
}

const makeSignIn = (config: ClientCertificateSignInConfig) =>
  Effect.gen(function* () {
    const verifier = yield* ClientCertificateVerifier;
    const sessions = yield* SessionService;
    const users = yield* UserStore;
    const bindings = yield* ClientCertificateStore;
    const identifiers = yield* Effect.serviceOption(IdentifierStore);
    const hooks = yield* Hooks;
    const random = yield* SecureRandom.SecureRandom;
    const reportFailure = reportAuthenticationFailure(hooks);
    const requireVerifiedAccount = yield* verifiedAccountGate;
    const checkSecondFactor =
      config.satisfiesSecondFactor === true ? satisfied : yield* resolveSecondFactorCheck;
    const mapping = config.mapping ?? ["fingerprint"];

    const userIdFor = (
      identity: ClientCertificateIdentity,
      kind: ClientCertificateMapping,
    ): Effect.Effect<Option.Option<string>, Errors.AuthError> =>
      kind === "email"
        ? Option.match(identifiers, {
            onNone: () => Effect.succeedNone,
            onSome: (store) =>
              firstSome(identity.emails, (email) =>
                Effect.map(lookupIdentifier(store, "email", normalizeEmail(email)), (found) =>
                  Option.map(
                    Option.filter(found, (identifier) => identifier.verified),
                    (identifier) => identifier.userId,
                  ),
                ),
              ),
          })
        : firstSome(bindingValues(identity, kind), (value) =>
            Effect.map(bindings.findByValue(kind, value), (found) =>
              Option.map(
                Option.filter(found, (binding) => binding.kind === kind && binding.value === value),
                (binding) => binding.userId,
              ),
            ),
          );

    /** Fail after firing `beforeAuthenticate` unkeyed, so the per-IP limit counts it. */
    const refuseUnkeyed = <E>(error: E): Effect.Effect<never, E | HookError> =>
      hooks
        .beforeAuthenticate({ method: "client-certificate" })
        .pipe(Effect.andThen(Effect.fail(error)));

    const requireIdentity = (source: CredentialSource) =>
      verifier.verifyRequest(source).pipe(
        Effect.catchTag("ClientCertificateError", refuseUnkeyed),
        Effect.flatMap(
          Option.match({
            onNone: () => refuseUnkeyed(fail("missing", "No client certificate was forwarded")),
            onSome: Effect.succeed,
          }),
        ),
      );

    return {
      signIn: (source: CredentialSource, attributes?: Types.Attributes) =>
        Effect.gen(function* () {
          const identity = yield* requireIdentity(source);
          const userId = yield* firstSome(mapping, (kind) => userIdFor(identity, kind));
          const user = Option.isSome(userId) ? yield* users.get(userId.value) : Option.none();
          if (Option.isNone(user)) {
            return yield* refuseUnkeyed(
              fail("unbound", "The certificate is not bound to an account"),
            );
          }
          yield* hooks.beforeAuthenticate({
            method: "client-certificate",
            userId: user.value.id,
          });
          const outcome = yield* sessionOrChallenge(
            sessions,
            checkSecondFactor,
            user.value,
            "client-certificate",
            attributes,
          );
          return { user: user.value, ...outcome };
        }).pipe(reportFailure, Effect.withSpan("ClientCertificateSignInService.signIn")),
      enroll: Effect.fn("ClientCertificateSignInService.enroll")(function* (
        userId: string,
        source: CredentialSource,
        options?: { readonly kind?: ClientCertificateBindingKind; readonly name?: string },
      ) {
        yield* guardCurrentSession;
        yield* guardRecentSession();
        yield* requireVerifiedAccount(userId);
        const identity = yield* verifier.verifyRequest(source).pipe(
          Effect.flatMap(
            Option.match({
              onNone: () => Effect.fail(fail("missing", "No client certificate was forwarded")),
              onSome: Effect.succeed,
            }),
          ),
        );
        const kind = options?.kind ?? "fingerprint";
        const values = bindingValues(identity, kind);
        const [value] = values;
        if (value === undefined || values.length > 1) {
          return yield* fail("ambiguous", `The certificate carries no single ${kind} to bind`);
        }
        const held = yield* bindings.findByValue(kind, value);
        if (Option.isSome(held)) {
          return yield* fail("unbound", "Another binding already holds this certificate");
        }
        return yield* bindings.create({
          id: yield* random.uuidV4(),
          userId,
          kind,
          value,
          createdAt: DateTime.toDateUtc(yield* DateTime.now),
          ...(options?.name !== undefined && { name: options.name }),
        });
      }),
      list: (userId: string) => bindings.listByUserId(userId),
      remove: Effect.fn("ClientCertificateSignInService.remove")(function* (
        userId: string,
        bindingId: string,
      ) {
        yield* guardCurrentSession;
        yield* guardRecentSession();
        const held = yield* bindings.listByUserId(userId);
        if (held.some((binding) => binding.id === bindingId)) yield* bindings.delete(bindingId);
      }),
    } satisfies typeof ClientCertificateSignInService.Service;
  });

/**
 * The binding kinds a {@link ClientCertificateIdentity} can be bound by, for
 * an enrolment form.
 *
 * @since 0.13.0
 * @category users
 */
export const bindableKinds = (
  identity: ClientCertificateIdentity,
): ReadonlyArray<ClientCertificateBindingKind> =>
  Arr.filter(
    ["fingerprint", "fasc-n", "uuid", "upn"] as const,
    (kind) => bindingValues(identity, kind).length === 1,
  );
