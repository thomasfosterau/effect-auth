/**
 * WebAuthn types and service for passkey authentication.
 * Following Copenhagen/Oslo guidelines for WebAuthn implementation.
 */

import { lifetime } from "../Lifetime.ts";
import * as CryptoProfile from "../CryptoProfile.ts";
import * as DateTime from "effect/DateTime";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import { guardCurrentSession } from "../Impersonation.ts";
import { guardRecentSession } from "../Reauthentication.ts";
import { verifiedAccountGate } from "../VerifiedAccount.ts";
import * as Array from "effect/Array";
import * as Schema from "effect/Schema";
import { Base64, Base64Url, Hex } from "effect/encoding";
import { type CryptoError, Digest, type KeyFormat, SecureRandom, Signature } from "effect/crypto";
import {
  type AttestationObject,
  parseAttestationObject,
  parseClientDataJSON,
  parseAuthenticatorData,
  coseAlgorithmES256,
  coseAlgorithmRS256,
  coseAlgorithmEdDSA,
  coseAlgorithmMLDSA44,
  coseAlgorithmMLDSA65,
  coseAlgorithmMLDSA87,
  coseEllipticCurveP256,
  COSEPublicKey,
  type CodecError,
  ClientDataType,
  type ClientData,
  type AuthenticatorData,
} from "./WebAuthnCodec.ts";
import * as Cipher from "../Cipher.ts";
import * as Errors from "../Errors.ts";
import { type HookError, Hooks, notifyAfter, reportAuthenticationFailure } from "../Hooks.ts";
import * as Obs from "../Observability.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { timingSafeEqualBytes } from "../TokenHash.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { MIN_RSA_MODULUS_BITS } from "../IdpCertificate.ts";
import { derItems, profileSignedBy, readCertificate } from "../X509.ts";
import { type AuthenticatorMetadata, COMPROMISED_STATUSES } from "./AuthenticatorMetadata.ts";
import { anchoredChain, verifyStatement } from "./WebAuthnAttestation.ts";

/**
 * The WebAuthn ceremony a challenge was issued for: `"registration"`
 * (`navigator.credentials.create()`) or `"authentication"`
 * (`navigator.credentials.get()`). A challenge is redeemable only by the
 * ceremony it was issued for.
 */
export const WebAuthnCeremony = Schema.Literals(["registration", "authentication"]);

/** The WebAuthn ceremony a challenge was issued for. */
export type WebAuthnCeremony = typeof WebAuthnCeremony.Type;

/**
 * Whether `value` names a {@link WebAuthnCeremony}. Store adapters read a
 * stored ceremony back through it; anything else reads as a missing challenge.
 */
export const isWebAuthnCeremony: (value: unknown) => value is WebAuthnCeremony =
  Schema.is(WebAuthnCeremony);

/**
 * Represents a WebAuthn challenge used during registration and authentication
 */
export interface WebAuthnChallenge {
  /** Challenge bytes (random value) */
  challenge: Uint8Array;
  /** The ceremony this challenge was issued for; the other ceremony refuses it. */
  ceremony: WebAuthnCeremony;
  /** Expiration timestamp */
  expiresAt: DateTime.Utc;
  /**
   * The user the challenge was issued to. Always set on a registration
   * challenge; set on a bound authentication challenge and absent on a
   * discoverable (usernameless) one.
   */
  userId?: string;
}

/**
 * Represents a stored WebAuthn credential (passkey)
 */
export interface WebAuthnCredential {
  /** Unique credential ID */
  id: string;
  /** User ID this credential belongs to */
  userId: string;
  /** Public key in COSE format */
  publicKey: Uint8Array;
  /** Algorithm used (COSE algorithm identifier) */
  algorithm: number;
  /** Counter value to prevent replay attacks */
  counter: number;
  /** When the credential was created */
  createdAt: DateTime.Utc;
  /** Optional credential name/label */
  name?: string;
  /** Transports this credential supports */
  transports?: readonly string[];
  /**
   * BE: whether the credential may be backed up (a multi-device passkey), as
   * the authenticator reported at registration. It never changes for a
   * credential (WebAuthn Level 3 §6.1.3), so an assertion reporting another
   * value is refused. Absent on a credential stored before it was recorded;
   * the next sign-in records it.
   */
  readonly backupEligible?: boolean;
  /**
   * BS: whether the credential was backed up at its latest ceremony. It may
   * change, and each sign-in records it.
   */
  readonly backupState?: boolean;
  /**
   * The authenticator's AAGUID from registration, as a lowercase hyphenated
   * UUID (all zeros when the authenticator reports none), for an app's own
   * allow- or deny-list of authenticator models. Under `none` attestation it is
   * the authenticator's claim, not a verified fact. Absent on a credential
   * registered before it was recorded.
   */
  readonly aaguid?: string;
  /**
   * What vouched for the credential at registration: see
   * {@link CredentialAttestation}. Absent on a credential registered before
   * it was recorded.
   */
  readonly attestation?: CredentialAttestation;
  /**
   * Whether the credential can evaluate the PRF extension, as its registration
   * reported under {@link WebAuthnConfig.prf}. The client's claim, not a
   * verified fact. Absent on a credential registered without `prf`.
   *
   * @since 0.20.0
   */
  readonly prfEnabled?: boolean;
}

/**
 * How far a credential's attestation was verified at registration.
 *
 * - `"none"`: no statement, or one that was not verified (the service asked
 *   for `attestation: "none"`).
 * - `"self"`: signed with the credential's own key, which proves nothing
 *   about the authenticator.
 * - `"unanchored"`: a certificate chain that signed a valid statement but
 *   reaches no root in {@link WebAuthnConfig.attestationTrust}.
 * - `"anchored"`: a valid statement whose chain reaches a trusted root.
 *
 * @since 0.13.0
 */
export type AttestationTrustLevel = "none" | "self" | "unanchored" | "anchored";

/**
 * The attestation recorded on a credential: its statement format (`fmt`,
 * such as `"packed"`) and how far it was verified.
 *
 * @since 0.13.0
 */
export interface CredentialAttestation {
  readonly format: string;
  readonly trust: AttestationTrustLevel;
}

/**
 * The attestation conveyance preference a relying party can ask for
 * (WebAuthn Level 3 §5.4.7): see {@link WebAuthnConfig.attestation}.
 */
export type AttestationConveyancePreference = "none" | "indirect" | "direct" | "enterprise";

/**
 * The kind of authenticator a browser should put first in its prompt
 * (WebAuthn Level 3 §5.8.7): see {@link WebAuthnConfig.hints}.
 *
 * @since 0.20.0
 */
export type PublicKeyCredentialHint = "security-key" | "client-device" | "hybrid";

/**
 * `WebAuthnService.layer` (or `make`) was configured with settings it cannot
 * honour, such as an attestation conveyance other than `"none"` without
 * {@link WebAuthnConfig.attestationTrust}; the layer build dies with this
 * error, so the app fails to start.
 */
export class WebAuthnConfigError extends Schema.TaggedError<
  WebAuthnConfigError,
  { readonly brand: unique symbol }
>()("WebAuthnConfigError", {
  message: Schema.String,
}) {}

/**
 * Configuration for WebAuthn service
 */
export interface WebAuthnConfig {
  /** Relying party ID (typically your domain) */
  relyingPartyId: string;
  /** Relying party name */
  relyingPartyName: string;
  /** Expected origin(s) for WebAuthn requests */
  expectedOrigin: string | readonly string[];
  /**
   * Other sites' origins that may use this relying party's passkeys, such as
   * `["https://example.com.au"]` for the RP ID `example.com` (WebAuthn Level 3
   * §5.11). A ceremony run on one verifies as on `expectedOrigin`, and
   * `Http.make` lists them at `/.well-known/webauthn`, which browsers read
   * from `https://<relyingPartyId>/.well-known/webauthn`: serve it there when
   * the handler is mounted under a prefix or on another host. Each must be an
   * `https` origin with no path (`http` only for `localhost`), else the layer
   * build dies with {@link WebAuthnConfigError}. Browsers may read only the
   * first five distinct registrable names.
   *
   * @since 0.20.0
   */
  readonly relatedOrigins?: ReadonlyArray<string>;
  /**
   * The kinds of authenticator the browser should offer first, most preferred
   * first, in both ceremonies: `["security-key"]` for a workforce issued with
   * them. Advice to the browser, never enforced; `authenticatorPolicy`
   * restricts which authenticators are accepted.
   *
   * @since 0.20.0
   */
  readonly hints?: ReadonlyArray<PublicKeyCredentialHint>;
  /**
   * Ask for the PRF extension at registration (default `false`), so an
   * application can derive client-side keys from a passkey, and accept its
   * `hmac-secret` outputs in both ceremonies. Only whether the passkey
   * supports it is recorded ({@link WebAuthnCredential.prfEnabled}); its
   * secrets stay in the browser.
   *
   * @since 0.20.0
   */
  readonly prf?: boolean;
  /** Challenge lifetime (a number is milliseconds; default `"5 minutes"`) */
  challengeExpiresIn?: Duration.Input;
  /**
   * Discoverable-credential (passkey) requirement advertised during
   * registration (default `"required"`, with `requireResidentKey: true`), so
   * a usernameless sign-in finds every passkey. An app that uses security
   * keys as a second factor and does not need them discoverable sets
   * `"preferred"` or `"discouraged"`.
   */
  residentKey?: "required" | "preferred" | "discouraged";
  /**
   * User-verification requirement (default `"required"`), advertised in both
   * ceremonies. `"required"` is also enforced: a registration or assertion
   * whose authenticator data lacks the UV flag is refused, and registration
   * asks the authenticator to protect the credential with UV (the
   * `credProtect` extension, not enforced, so an authenticator without it
   * still registers). Under `"preferred"` or `"discouraged"` the flag is
   * reported (`userVerified` on the results) for the host to act on: set one
   * of them for security keys without a PIN used as a second factor.
   */
  userVerification?: "required" | "preferred" | "discouraged";
  /**
   * What a sign-in whose signature counter does not advance past the stored
   * one does (default `"log"`). `"log"` signs in, logs a warning naming the
   * credential and counts it on `effect_auth_webauthn_counter_regressions_total`
   * for review: counters go backwards for ordinary reasons (an authenticator
   * reset, a synced passkey reporting from another device), and the
   * single-use challenge already stops a replayed assertion. `"refuse"`
   * fails the sign-in as a possible cloned authenticator. The stored counter
   * only ever grows either way.
   */
  readonly onCounterRegression?: "log" | "refuse";
  /**
   * The most passkeys one user may hold (default 10); a registration past it
   * is refused with `PasskeyLimitError`, both when the challenge is issued
   * and when the response is verified. `false` sets no limit. Anything else
   * than a positive integer or `false` dies with {@link WebAuthnConfigError}.
   */
  readonly maxCredentialsPerUser?: number | false;
  /**
   * Names a new passkey from its authenticator's AAGUID (a lowercase
   * hyphenated UUID), such as from a list of known authenticator models,
   * when the registration gives no name. `None` leaves it unnamed. Under
   * `none` attestation the AAGUID is the authenticator's claim, so the name
   * is a label, never proof of the model.
   */
  readonly aaguidName?: (aaguid: string) => Option.Option<string>;
  /**
   * Attestation conveyance advertised during registration (default
   * `"none"`). Under `"none"` the service never verifies an attestation
   * statement, so a registration says nothing about the authenticator's
   * make or model and its AAGUID is a claim.
   *
   * Any other value verifies every statement: `packed` (with a certificate
   * chain or self-signed), `tpm`, `android-key` (keys the trusted
   * environment generated and enforces only), `fido-u2f`, `apple` and
   * `none`. A statement that does not verify, or one in another format
   * (`android-safetynet` among them), refuses the registration. The
   * statement's certificate chain is then checked against
   * {@link attestationTrust}, which these values require, and the outcome is
   * recorded on the credential ({@link CredentialAttestation}); to refuse
   * every registration it does not anchor, set
   * `authenticatorPolicy.requireAttestation`. A value other than `"none"`
   * without `attestationTrust` dies with {@link WebAuthnConfigError}.
   */
  readonly attestation?: AttestationConveyancePreference;
  /**
   * The roots attestation certificate chains are checked against: see
   * {@link AttestationTrust}. Needed by any `attestation` but `"none"`.
   */
  readonly attestationTrust?: AttestationTrust;
  /**
   * Offer post-quantum (ML-DSA, RFC 9964) passkeys ahead of the classical
   * algorithms when the runtime can verify them (default `true`). An
   * authenticator takes the first algorithm it supports, so one that has
   * ML-DSA creates a post-quantum passkey and every other one still gets
   * ES256, EdDSA or RS256. The runtime check runs once, when the layer is
   * built: ML-DSA needs Node 24.7 or later, or Cloudflare Workers with the
   * `webcrypto_modern_algorithms` compatibility flag. A deployment that has
   * stored ML-DSA passkeys must stay on such a runtime to verify them.
   */
  readonly postQuantum?: boolean;
  /**
   * The COSE algorithms this service may register and sign in with, such as
   * `[-50, -7]` for ML-DSA-87 and ES256. Omitted means every supported one.
   * It narrows what `postQuantum` and the crypto profile allow, never widens
   * it, and a passkey of another algorithm is refused at sign-in too. An
   * allow-list that leaves nothing dies with {@link WebAuthnConfigError}.
   */
  readonly algorithms?: ReadonlyArray<number>;
  /**
   * Which authenticators may hold a passkey: see {@link AuthenticatorPolicy}.
   * Omitted admits every one.
   */
  readonly authenticatorPolicy?: AuthenticatorPolicy;
}

/**
 * Which authenticators may hold a passkey, checked at registration and again
 * at every sign-in, so tightening it also shuts out passkeys registered
 * before. A refusal is a `WebAuthnVerificationError`.
 *
 * Under `none` attestation the AAGUID is the authenticator's claim, not a
 * verified fact: the lists keep honest authenticators out (or in), and only a
 * verified attestation would make them a control against a dishonest one.
 *
 * @since 0.13.0
 */
export interface AuthenticatorPolicy {
  /**
   * Whether a backup-eligible credential (a synced, multi-device passkey) may
   * register and sign in (default `true`). `false` admits only device-bound
   * passkeys, as NIST SP 800-63B-4 AAL3 requires.
   */
  readonly allowBackupEligible?: boolean;
  /**
   * When given, only these AAGUIDs (lowercase hyphenated UUIDs) may register
   * or sign in; a passkey stored without an AAGUID is refused too.
   */
  readonly allowedAaguids?: ReadonlyArray<string>;
  /** These AAGUIDs may not register or sign in. */
  readonly deniedAaguids?: ReadonlyArray<string>;
  /**
   * Admit only passkeys whose attestation reached a trusted root (default
   * `false`): a registration whose statement is `none`, self-signed or
   * unanchored is refused, and so is a sign-in with a passkey that was not
   * recorded as anchored (one registered before, among them). Needs an
   * `attestation` other than `"none"`, else the layer build dies with
   * {@link WebAuthnConfigError}. With it, the AAGUID lists above are a
   * control against a dishonest authenticator too.
   */
  readonly requireAttestation?: boolean;
}

/**
 * Where an attestation's certificate chain may end. A chain counts as
 * anchored when it reaches one of `roots`, or one of the roots `metadata`
 * lists for the authenticator's model (by AAGUID, or for a U2F key by its
 * attestation certificate's key identifier), with every certificate valid
 * and every signature an algorithm the crypto profile allows.
 *
 * `metadata` also refuses a model whose latest status report is one of
 * `AuthenticatorMetadata.COMPROMISED_STATUSES`, at registration and at every
 * sign-in. Past its `usableUntil` its roots no longer anchor anything, so
 * read a fresh BLOB before then.
 *
 * @since 0.13.0
 */
export interface AttestationTrust {
  /** Roots any authenticator's attestation may chain to, PEM or DER. */
  readonly roots?: ReadonlyArray<string | Uint8Array>;
  /** A verified FIDO MDS3 BLOB, from `AuthenticatorMetadata.read`. */
  readonly metadata?: AuthenticatorMetadata;
  /** How far a certificate's validity may be off the clock (default one minute). */
  readonly clockToleranceMs?: number;
}

/**
 * The authenticator extension outputs each ceremony may carry: `credProtect`
 * at registration, and under `prf` the CTAP extensions that back it. Every
 * other output is refused.
 */
const allowedExtensionOutputs = (
  prf: boolean,
): Record<WebAuthnCeremony, ReadonlyArray<string>> => ({
  registration: ["credProtect", ...(prf ? ["hmac-secret", "hmac-secret-mc"] : [])],
  authentication: prf ? ["hmac-secret"] : [],
});

const AAGUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The AAGUID an authenticator that names no model reports. */
const ZERO_AAGUID = "00000000-0000-0000-0000-000000000000";

/** The most certificates an attestation chain may hold before its root. */
const ATTESTATION_MAX_PATH_LENGTH = 6;

/**
 * The values the {@link WebAuthnConfig} fields take when left out, in one
 * place.
 *
 * @since 0.13.0
 */
export const WEBAUTHN_DEFAULTS = {
  challengeExpiresIn: "5 minutes",
  userVerification: "required",
  residentKey: "required",
  onCounterRegression: "log",
  maxCredentialsPerUser: 10,
} as const satisfies Required<
  Pick<
    WebAuthnConfig,
    | "challengeExpiresIn"
    | "userVerification"
    | "residentKey"
    | "onCounterRegression"
    | "maxCredentialsPerUser"
  >
>;

/**
 * The `credProtect` registration extension inputs (CTAP 2.1 §12.1) as
 * `navigator.credentials.create()` takes them: protect the credential with
 * user verification, but register it on an authenticator that cannot.
 *
 * @since 0.13.0
 */
export interface CredentialProtectionExtension {
  readonly credentialProtectionPolicy: "userVerificationRequired";
  readonly enforceCredentialProtectionPolicy: false;
}

/**
 * The registration extension inputs, as `navigator.credentials.create()` takes
 * them: `credProtect` under `userVerification: "required"`, and `prf` (with
 * nothing to evaluate) under {@link WebAuthnConfig.prf}.
 *
 * @since 0.20.0
 */
export interface RegistrationExtensions extends Partial<CredentialProtectionExtension> {
  readonly prf?: Readonly<Record<string, never>>;
}

/** A `PublicKeyCredentialParameters` entry advertised to the authenticator. */
export interface PublicKeyCredentialParameter {
  readonly type: "public-key";
  readonly alg: number;
}

/** A credential the authenticator should exclude (registration) or allow. */
export interface PublicKeyCredentialDescriptor {
  readonly type: "public-key";
  /** Credential ID, base64url-encoded. */
  readonly id: string;
  readonly transports?: readonly string[];
}

/** Authenticator-selection criteria advertised during registration. */
export interface AuthenticatorSelectionCriteria {
  readonly residentKey?: "required" | "preferred" | "discouraged";
  readonly requireResidentKey?: boolean;
  readonly userVerification: "required" | "preferred" | "discouraged";
}

/**
 * Registration challenge plus the options a client passes to
 * `navigator.credentials.create()`.
 */
export interface RegistrationChallenge {
  readonly challenge: Uint8Array;
  expiresAt: DateTime.Utc;
  /** Algorithms the RP accepts, most-preferred first. */
  readonly pubKeyCredParams: readonly PublicKeyCredentialParameter[];
  /** The user's existing credentials, to prevent duplicate registration. */
  readonly excludeCredentials: readonly PublicKeyCredentialDescriptor[];
  readonly authenticatorSelection: AuthenticatorSelectionCriteria;
  /** Attestation conveyance to pass to `navigator.credentials.create()`; always `"none"`. */
  readonly attestation: AttestationConveyancePreference;
  /** The relying party, as `navigator.credentials.create()` takes it. */
  readonly rp: { readonly id: string; readonly name: string };
  /**
   * The user, as `navigator.credentials.create()` takes it: `id` is the user
   * handle, the base64url of the user id's UTF-8 bytes.
   */
  readonly user: { readonly id: string; readonly name: string; readonly displayName: string };
  /** How long the ceremony may take, in milliseconds: until the challenge expires. */
  readonly timeout: number;
  /** The extensions to ask for, else absent: see {@link RegistrationExtensions}. */
  readonly extensions?: RegistrationExtensions;
  /** {@link WebAuthnConfig.hints}, when configured. */
  readonly hints?: ReadonlyArray<PublicKeyCredentialHint>;
}

/**
 * An authentication challenge plus the options a client passes to
 * `navigator.credentials.get()`.
 *
 * @since 0.13.0
 */
export interface AuthenticationChallenge {
  readonly challenge: Uint8Array;
  expiresAt: DateTime.Utc;
  readonly rpId: string;
  readonly userVerification: "required" | "preferred" | "discouraged";
  /** How long the ceremony may take, in milliseconds: until the challenge expires. */
  readonly timeout: number;
  /**
   * The user's credentials for a challenge bound to a user; empty for a
   * usernameless one, which any discoverable credential may answer.
   */
  readonly allowCredentials: readonly PublicKeyCredentialDescriptor[];
  /** {@link WebAuthnConfig.hints}, when configured. */
  readonly hints?: ReadonlyArray<PublicKeyCredentialHint>;
}

/**
 * User information for WebAuthn registration
 */
export interface WebAuthnUser {
  /** User ID */
  id: string;
  /** Username or email */
  name: string;
  /** Display name */
  displayName: string;
}

/**
 * Registration response from client
 */
export interface RegistrationResponse {
  /** Credential ID */
  credentialId: Uint8Array;
  /** Attestation object from client */
  attestationObject: Uint8Array;
  /** Client data JSON from client */
  clientDataJSON: Uint8Array;
  /**
   * `"conditional"` when the browser created the passkey without a prompt
   * (`mediation: "conditional"` on `create`). Such a registration reports
   * neither user presence nor user verification, so neither is required
   * (WebAuthn Level 3 §7.1); every sign-in with the passkey still requires
   * them. The caller passes `userVerification: "preferred"` to such a
   * `create`, which otherwise may fail with a `ConstraintError`.
   *
   * @since 0.20.0
   */
  readonly mediation?: "conditional";
  /**
   * `prf.enabled` from the client's extension results: whether the passkey
   * supports PRF. `true` without {@link WebAuthnConfig.prf} is refused as an
   * unrequested output.
   *
   * @since 0.20.0
   */
  readonly prfEnabled?: boolean;
}

/**
 * Authentication response from client
 */
export interface AuthenticationResponse {
  /** Credential ID */
  credentialId: Uint8Array;
  /** Authenticator data from client */
  authenticatorData: Uint8Array;
  /** Client data JSON from client */
  clientDataJSON: Uint8Array;
  /** Signature from authenticator */
  signature: Uint8Array;
}

/**
 * The authenticator-data flags of a verified ceremony (WebAuthn Level 3
 * §6.1): whether the user was verified (UV), and the credential's backup
 * eligibility (BE) and backup state (BS).
 */
export interface AuthenticatorFlags {
  /** UV: the authenticator verified the user (PIN, biometric), not only their presence. */
  readonly userVerified: boolean;
  /** BE: the credential may be backed up (a multi-device passkey). */
  readonly backupEligible: boolean;
  /** BS: the credential is backed up right now. */
  readonly backupState: boolean;
}

/**
 * Result of successful registration
 */
export interface RegistrationResult extends AuthenticatorFlags {
  /** The newly created credential */
  credential: WebAuthnCredential;
}

/**
 * Result of successful authentication
 */
export interface AuthenticationResult extends AuthenticatorFlags {
  /** The credential used for authentication */
  credential: WebAuthnCredential;
  /** Updated counter value */
  newCounter: number;
}

/**
 * The classical COSE algorithm identifiers this service registers and
 * verifies: ES256 (-7, ECDSA P-256), RS256 (-257, RSASSA-PKCS1-v1_5), and
 * EdDSA (-8, Ed25519), in the order they are advertised.
 */
export const CLASSICAL_COSE_ALGORITHMS = [
  coseAlgorithmES256,
  coseAlgorithmRS256,
  coseAlgorithmEdDSA,
] as const;

/**
 * The post-quantum COSE algorithm identifiers (RFC 9964): ML-DSA-65 (-49),
 * ML-DSA-44 (-48) and ML-DSA-87 (-50), in the order they are advertised.
 * ML-DSA-65 leads for its security margin (NIST category 3); ML-DSA-44 has
 * the smallest keys and signatures. Advertised before the classical
 * algorithms when {@link WebAuthnConfig.postQuantum} is on and the runtime
 * supports ML-DSA.
 */
export const POST_QUANTUM_COSE_ALGORITHMS = [
  coseAlgorithmMLDSA65,
  coseAlgorithmMLDSA44,
  coseAlgorithmMLDSA87,
] as const;

/**
 * Every COSE algorithm identifier this service can register and verify. The
 * ones advertised in `pubKeyCredParams`, and accepted at registration, are
 * the classical ones, led by the post-quantum ones where they are on.
 */
export const SUPPORTED_COSE_ALGORITHMS = [
  ...POST_QUANTUM_COSE_ALGORITHMS,
  ...CLASSICAL_COSE_ALGORITHMS,
] as const;

/** The `Cipher` name of each supported COSE algorithm. */
const ML_DSA_BY_COSE: Record.ReadonlyRecord<string, Cipher.MlDsaAlgorithm> = {
  [coseAlgorithmMLDSA44]: "ML-DSA-44",
  [coseAlgorithmMLDSA65]: "ML-DSA-65",
  [coseAlgorithmMLDSA87]: "ML-DSA-87",
};

const SPKI_ALGORITHM_BY_COSE: Record.ReadonlyRecord<string, Cipher.SpkiAlgorithm> = {
  [coseAlgorithmES256]: "ES256",
  [coseAlgorithmRS256]: "RS256",
  [coseAlgorithmEdDSA]: "EdDSA",
  ...ML_DSA_BY_COSE,
};

const mlDsaOf = (alg: number): Option.Option<Cipher.MlDsaAlgorithm> =>
  Record.get(ML_DSA_BY_COSE, String(alg));

const spkiAlgorithmOf = (alg: number): Option.Option<Cipher.SpkiAlgorithm> =>
  Record.get(SPKI_ALGORITHM_BY_COSE, String(alg));

/**
 * The COSE algorithms a service accepts: the supported ones the crypto
 * profile allows, narrowed to `algorithms` when given.
 */
export const acceptedCoseAlgorithms = (config: {
  readonly algorithms?: ReadonlyArray<number>;
}): Effect.Effect<ReadonlyArray<number>> =>
  Effect.map(CryptoProfile.CryptoProfile, (profile) =>
    Array.filter(
      SUPPORTED_COSE_ALGORITHMS,
      (alg) =>
        Array.contains(CryptoProfile.COSE_ALGORITHMS[profile], alg) &&
        (config.algorithms === undefined || Array.contains(config.algorithms, alg)),
    ),
  );

/**
 * The COSE algorithms a service offers, in order: the post-quantum ones
 * first when `postQuantum` is on (the default) and the runtime verifies
 * ML-DSA, then the classical ones; only those {@link acceptedCoseAlgorithms}
 * accepts.
 */
export const offeredCoseAlgorithms = (config: {
  readonly postQuantum?: boolean;
  readonly algorithms?: ReadonlyArray<number>;
}): Effect.Effect<ReadonlyArray<number>, never, Signature.Signature> =>
  Effect.gen(function* () {
    const accepted = yield* acceptedCoseAlgorithms(config);
    const postQuantum =
      config.postQuantum === false
        ? []
        : yield* Effect.filter(POST_QUANTUM_COSE_ALGORITHMS, (alg) =>
            Option.match(mlDsaOf(alg), {
              onNone: () => Effect.succeed(false),
              onSome: Cipher.supportsMlDsa,
            }),
          );

    return Array.filter([...postQuantum, ...CLASSICAL_COSE_ALGORITHMS], (alg) =>
      Array.contains(accepted, alg),
    );
  });

/** What a passkey sign-in writes to its credential: the new counter and the backup flags. */
export interface WebAuthnCredentialUse {
  readonly counter: number;
  readonly backupEligible: boolean;
  readonly backupState: boolean;
}

/**
 * Whether a sign-in reporting `next` may follow a credential stored with
 * `stored`: the counter must grow, unless both are 0 (an authenticator that
 * keeps no counter, WebAuthn §6.1.1).
 */
export const counterAdvances = (stored: number, next: number): boolean =>
  stored < next || (stored === 0 && next === 0);

/**
 * `credential` after the sign-in `use`, or `None` when its counter does not
 * advance: the `CredentialStore.recordAuthentication` contract as a pure
 * function.
 */
export const applyCredentialUse = (
  credential: WebAuthnCredential,
  use: WebAuthnCredentialUse,
): Option.Option<WebAuthnCredential> =>
  counterAdvances(credential.counter, use.counter)
    ? Option.some({
        ...credential,
        counter: use.counter,
        backupEligible: use.backupEligible,
        backupState: use.backupState,
      })
    : Option.none();

/**
 * WebAuthn challenge store interface
 * Implement this to store challenges in your database
 *
 * Context tag for ChallengeStore
 */
export class ChallengeStore extends Context.Service<
  ChallengeStore,
  {
    /** Store a challenge with its ceremony, replacing one with the same bytes. */
    create: (challenge: WebAuthnChallenge) => Effect.Effect<WebAuthnChallenge, Errors.AuthError>;
    /**
     * Get a challenge by its value, or `None` when no such challenge exists.
     * A stored challenge whose ceremony is missing or unknown (one written
     * before ceremonies were recorded) reads as `None`.
     */
    get: (
      challenge: Uint8Array,
    ) => Effect.Effect<Option.Option<WebAuthnChallenge>, Errors.AuthError>;
    /** Delete a challenge */
    delete: (challenge: Uint8Array) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Spend a challenge: delete it and return it, as one atomic step, or
     * `None` when there is none (a challenge with no known ceremony reads as
     * `None`, as in `get`). Of concurrent calls with one challenge, at most
     * one receives it (`DELETE … RETURNING` on SQL).
     */
    consume: (
      challenge: Uint8Array,
    ) => Effect.Effect<Option.Option<WebAuthnChallenge>, Errors.AuthError>;
  }
>()("@effect-auth/ChallengeStore") {}

/**
 * WebAuthn credential store interface
 * Implement this to store credentials in your database
 *
 * Context tag for CredentialStore
 */
export class CredentialStore extends Context.Service<
  CredentialStore,
  {
    /**
     * Store a credential. The service refuses an id that is already
     * registered before it calls this; a store with a unique key on the id
     * should still fail (`AuthError`) rather than overwrite a concurrent
     * registration of the same id.
     */
    create: (credential: WebAuthnCredential) => Effect.Effect<WebAuthnCredential, Errors.AuthError>;
    /** Get a credential by ID, or `null` when no such credential exists. */
    get: (
      credentialId: string,
    ) => Effect.Effect<Option.Option<WebAuthnCredential>, Errors.AuthError>;
    /** Resolve a credential by its raw credential ID (base64url-encoded); used on the discoverable/usernameless login path. */
    getByCredentialId: (
      credentialId: string,
    ) => Effect.Effect<Option.Option<WebAuthnCredential>, Errors.AuthError>;
    /**
     * Write a credential whole. For seeding and imports: the service renames
     * through `rename` and records a sign-in through `recordAuthentication`,
     * so neither writes back a counter or backup flag it read before.
     */
    update: (credential: WebAuthnCredential) => Effect.Effect<WebAuthnCredential, Errors.AuthError>;
    /**
     * Write only the credential's `name`. Answers the credential as stored
     * after the write, or `None` when no such credential exists; it never
     * creates one.
     *
     * @since 0.21.0
     */
    rename: (
      credentialId: string,
      name: string,
    ) => Effect.Effect<Option.Option<WebAuthnCredential>, Errors.AuthError>;
    /**
     * Record a sign-in as one compare-and-set: write only the counter and
     * the backup flags, and only while {@link counterAdvances} holds against
     * the stored counter. Answers the updated credential, or `None` when the
     * credential is gone or its counter no longer advances (a concurrent
     * sign-in or a cloned authenticator got there first). On SQL this is one
     * `UPDATE … WHERE counter < ? … RETURNING`.
     */
    recordAuthentication: (
      credentialId: string,
      use: WebAuthnCredentialUse,
    ) => Effect.Effect<Option.Option<WebAuthnCredential>, Errors.AuthError>;
    /** Delete a credential */
    delete: (credentialId: string) => Effect.Effect<void, Errors.AuthError>;
    /** List all credentials for a user */
    listByUserId: (
      userId: string,
    ) => Effect.Effect<readonly WebAuthnCredential[], Errors.AuthError>;
    /**
     * Delete every credential `userId` registered; a no-op when they hold
     * none. Deleting a user calls it before the user row goes, and the
     * first proof of an address calls it too.
     */
    deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;
  }
>()("@effect-auth/CredentialStore") {}

/**
 * Helper to decode base64url to Uint8Array
 */
export function base64UrlDecode(str: string): Uint8Array {
  // Convert base64url to base64
  const unpadded = str.replace(/-/g, "+").replace(/_/g, "/");
  // Add padding if needed
  const base64 = unpadded.padEnd(unpadded.length + ((4 - (unpadded.length % 4)) % 4), "=");
  // Input that is not base64url decodes to no bytes, which matches nothing.
  return Result.getOrElse(Base64.decode(base64), () => new Uint8Array(0));
}

/** A ceremony response that fails a verification step. */
const verificationError = (message: string) => new Errors.WebAuthnVerificationError({ message });

const clonedAuthenticator = () =>
  verificationError("Invalid counter value (possible cloned authenticator)");

const CREDENTIAL_PROTECTION: CredentialProtectionExtension = {
  credentialProtectionPolicy: "userVerificationRequired",
  enforceCredentialProtectionPolicy: false,
};

/** Whether `origin` is one a browser accepts as a related origin: `https`, or `localhost`. */
const isRelatedOrigin = (origin: string): boolean =>
  Result.match(
    Result.try(() => new URL(origin)),
    {
      onFailure: () => false,
      onSuccess: (url) =>
        url.origin === origin && (url.protocol === "https:" || url.hostname === "localhost"),
    },
  );

/** The configured related origins, dying with {@link WebAuthnConfigError} on a malformed one. */
const checkedRelatedOrigins = (config: WebAuthnConfig): Effect.Effect<ReadonlyArray<string>> => {
  const origins = config.relatedOrigins ?? [];
  const malformed = Array.filter(origins, (origin) => !isRelatedOrigin(origin));
  return Array.isReadonlyArrayNonEmpty(malformed)
    ? Effect.die(
        new WebAuthnConfigError({
          message: `WebAuthn relatedOrigins must be https origins without a path: ${malformed.join(", ")}`,
        }),
      )
    : Effect.succeed(origins);
};

/** The extension inputs a registration asks for, absent when there are none. */
const registrationExtensions = (
  userVerification: "required" | "preferred" | "discouraged",
  prf: boolean,
): { readonly extensions?: RegistrationExtensions } =>
  userVerification === "required" || prf
    ? {
        extensions: {
          ...(userVerification === "required" && CREDENTIAL_PROTECTION),
          ...(prf && { prf: {} }),
        },
      }
    : {};

const passkeyLimit = (limit: number) =>
  new Errors.PasskeyLimitError({
    message: `You can hold at most ${limit} passkeys; remove one to add another`,
    limit,
  });

/** A codec failure, as the verification error a ceremony answers with. */
const parseFailure = (message: string) => (cause: unknown) =>
  new Errors.WebAuthnVerificationError({ message, cause });

const invalidKey = parseFailure("Invalid credential public key");

/**
 * The attestation checks a service built from `config` runs: its trust
 * settings read and validated once, dying with {@link WebAuthnConfigError}.
 */
const makeAttestationJudge = Effect.fnUntraced(function* (
  config: WebAuthnConfig,
  attestation: AttestationConveyancePreference,
) {
  const attestationTrust = config.attestationTrust;
  if (attestation !== "none" && attestationTrust === undefined) {
    return yield* Effect.die(
      new WebAuthnConfigError({
        message: `WebAuthn attestation "${attestation}" needs attestationTrust: roots or FIDO metadata to check attestation certificates against`,
      }),
    );
  }
  if (config.authenticatorPolicy?.requireAttestation === true && attestation === "none") {
    return yield* Effect.die(
      new WebAuthnConfigError({
        message:
          'WebAuthn authenticatorPolicy.requireAttestation needs an attestation other than "none": no statement is verified under it',
      }),
    );
  }
  const attestationRoots = Result.flatMap(
    Result.all(Array.map(attestationTrust?.roots ?? [], (root) => derItems(root, "CERTIFICATE"))),
    (items) => Result.all(Array.map(Array.flatten(items), readCertificate)),
  );
  if (Result.isFailure(attestationRoots)) {
    return yield* Effect.die(
      new WebAuthnConfigError({
        message: `WebAuthn attestationTrust.roots ${attestationRoots.failure}`,
      }),
    );
  }
  const metadata = Option.fromNullishOr(attestationTrust?.metadata);
  // Each model's roots, read once; a root that does not parse anchors nothing.
  const models = Array.map(
    Option.match(metadata, { onNone: () => [], onSome: (blob) => blob.entries }),
    (entry) => ({
      entry,
      roots: Array.getSomes(
        Array.map(entry.attestationRootCertificates, (der) =>
          Result.getSuccess(readCertificate(der)),
        ),
      ),
    }),
  );
  const profile = yield* CryptoProfile.CryptoProfile;
  const digest = yield* Digest.Digest;
  const signature = yield* Signature.Signature;

  /** The metadata entry for a model, by AAGUID (never the all-zero one). */
  const modelOf = (aaguid: string) =>
    aaguid === ZERO_AAGUID
      ? Option.none()
      : Array.findFirst(models, (model) =>
          Option.exists(model.entry.aaguid, (id) => id === aaguid),
        );

  const isCompromised = (model: (typeof models)[number]) =>
    Option.exists(model.entry.status, (status) => Array.contains(COMPROMISED_STATUSES, status));

  const signedBy = profileSignedBy(profile, yield* Effect.context<Signature.Signature>());
  const clockToleranceMs = attestationTrust?.clockToleranceMs ?? 60_000;

  /**
   * Verify the registration's attestation statement and anchor its chain
   * (only under an `attestation` other than `"none"`), refusing a model the
   * metadata reports compromised.
   */
  const judgeAttestation = Effect.fnUntraced(function* (
    attestationObject: AttestationObject,
    credentialSpki: Uint8Array,
    credentialId: Uint8Array,
    clientDataJSON: Uint8Array,
  ) {
    const format = attestationObject.formatName;
    if (attestation === "none") return { format, trust: "none" } satisfies CredentialAttestation;
    const attested = attestationObject.authenticatorData.credential;
    if (Option.isNone(attested)) {
      return yield* verificationError("No credential in authenticator data");
    }
    const credential = attested.value;
    const credentialAlgorithm = yield* Effect.fromResult(credential.publicKey.algorithm()).pipe(
      Effect.mapError(parseFailure("Invalid credential public key")),
    );
    const statement = yield* verifyStatement({
      format,
      statement: attestationObject.attestationStatement,
      authenticatorData: attestationObject.rawAuthenticatorData,
      clientDataHash: yield* digest.digest(Digest.sha256, clientDataJSON),
      credentialId,
      credentialKey: credential.publicKey,
      credentialAlgorithm,
      credentialSpki,
      aaguid: credential.authenticatorAAGUID,
      allowsAlgorithm: (algorithm) =>
        Array.contains(CryptoProfile.COSE_ALGORITHMS[profile], algorithm),
    }).pipe(
      Effect.provideService(Signature.Signature, signature),
      Effect.provideService(Digest.Digest, digest),
      Effect.mapError((reason) => verificationError(`Invalid attestation statement: ${reason}`)),
    );
    if (statement.kind !== "certified") {
      return { format, trust: statement.kind } satisfies CredentialAttestation;
    }
    const [leaf] = statement.chain;
    // A U2F key has no AAGUID: metadata names its model by the attestation
    // certificate's key identifier.
    const model = Option.orElse(modelOf(formatAaguid(credential.authenticatorAAGUID)), () =>
      Option.flatMap(leaf.extensions.subjectKeyIdentifier, (keyId) =>
        Array.findFirst(models, (candidate) =>
          Array.contains(candidate.entry.attestationCertificateKeyIdentifiers, keyId),
        ),
      ),
    );
    if (Option.exists(model, isCompromised)) {
      return yield* verificationError("This authenticator is not accepted");
    }
    const now = yield* Clock.currentTimeMillis;
    const metadataUsable = Option.exists(metadata, (blob) => now <= blob.usableUntil);
    const anchored = yield* anchoredChain(statement.chain, {
      anchors: [
        ...attestationRoots.success,
        ...(metadataUsable
          ? Option.match(model, { onNone: () => [], onSome: (found) => found.roots })
          : []),
      ],
      now,
      toleranceMs: clockToleranceMs,
      minRsaModulusBits: MIN_RSA_MODULUS_BITS,
      maxPathLength: ATTESTATION_MAX_PATH_LENGTH,
      signedBy,
    });

    return {
      format,
      trust: anchored ? "anchored" : "unanchored",
    } satisfies CredentialAttestation;
  });

  return { judge: judgeAttestation, modelOf, isCompromised };
});

/**
 * Create a WebAuthn service
 */
export const make = (
  config: WebAuthnConfig,
): Effect.Effect<
  typeof WebAuthnService.Service,
  never,
  | ChallengeStore
  | CredentialStore
  | Hooks
  | SecureRandom.SecureRandom
  | Signature.Signature
  | Digest.Digest
> =>
  Effect.gen(function* () {
    const attestation = config.attestation ?? "none";
    const attestationJudge = yield* makeAttestationJudge(config, attestation);
    const maxCredentials = config.maxCredentialsPerUser ?? WEBAUTHN_DEFAULTS.maxCredentialsPerUser;
    if (maxCredentials !== false && !(Number.isSafeInteger(maxCredentials) && maxCredentials > 0)) {
      return yield* Effect.die(
        new WebAuthnConfigError({
          message: `WebAuthn maxCredentialsPerUser must be a positive integer or false, not ${maxCredentials}`,
        }),
      );
    }
    const onCounterRegression = config.onCounterRegression ?? WEBAUTHN_DEFAULTS.onCounterRegression;
    const residentKey = config.residentKey ?? WEBAUTHN_DEFAULTS.residentKey;
    const policy = config.authenticatorPolicy ?? {};
    const malformedAaguids = Array.filter(
      [...(policy.allowedAaguids ?? []), ...(policy.deniedAaguids ?? [])],
      (aaguid) => !AAGUID_PATTERN.test(aaguid),
    );
    if (Array.isReadonlyArrayNonEmpty(malformedAaguids)) {
      return yield* Effect.die(
        new WebAuthnConfigError({
          message: `WebAuthn authenticatorPolicy names AAGUIDs that are not lowercase hyphenated UUIDs: ${malformedAaguids.join(", ")}`,
        }),
      );
    }
    const relatedOrigins = yield* checkedRelatedOrigins(config);
    const prf = config.prf ?? false;
    const extensionOutputs = allowedExtensionOutputs(prf);
    const challengeStore = yield* ChallengeStore;
    const credentialStore = yield* CredentialStore;
    const requireVerifiedAccount = yield* verifiedAccountGate;
    const hooks = yield* Hooks;
    const reportFailure = reportAuthenticationFailure(hooks);
    const crypto = yield* SecureRandom.SecureRandom;
    const digest = yield* Digest.Digest;
    const signature = yield* Signature.Signature;
    const acceptedAlgorithms = yield* acceptedCoseAlgorithms(config);
    const offeredAlgorithms = yield* offeredCoseAlgorithms(config);
    if (!Array.isReadonlyArrayNonEmpty(offeredAlgorithms)) {
      return yield* Effect.die(
        new WebAuthnConfigError({
          message: `No passkey algorithm is left to offer: the ${yield* CryptoProfile.CryptoProfile} crypto profile, postQuantum and algorithms together allow none this runtime verifies`,
        }),
      );
    }
    const offeredNames = offeredAlgorithms
      .map((alg) => `${Option.getOrElse(spkiAlgorithmOf(alg), () => "unknown")} (${alg})`)
      .join(", ");
    const relyingPartyIdHash = yield* digest.digest(
      Digest.sha256,
      new TextEncoder().encode(config.relyingPartyId),
    );

    /**
     * Fail a passkey sign-in that names no user (an unknown or expired
     * challenge, an unknown credential, or another user's credential) after
     * firing the `beforeAuthenticate` gate unkeyed, so the per-IP limit
     * counts it.
     */
    const refuseUnkeyed = <E>(error: E): Effect.Effect<never, E | HookError> =>
      hooks.beforeAuthenticate({ method: "passkey" }).pipe(Effect.andThen(Effect.fail(error)));

    const challengeExpiresIn = yield* lifetime(
      "WebAuthnConfig.challengeExpiresIn",
      WEBAUTHN_DEFAULTS.challengeExpiresIn,
      config.challengeExpiresIn,
    );

    const generateChallenge = (): Effect.Effect<Uint8Array> => crypto.randomBytes(32);

    /** The user's credentials, as descriptors for the ceremony options. */
    const descriptorsOf = (userId: string) =>
      Effect.map(credentialStore.listByUserId(userId), (credentials) =>
        credentials.map((credential): PublicKeyCredentialDescriptor =>
          credential.transports === undefined
            ? { type: "public-key", id: credential.id }
            : { type: "public-key", id: credential.id, transports: credential.transports },
        ),
      );

    const userVerification = config.userVerification ?? WEBAUTHN_DEFAULTS.userVerification;

    /** Refuse a registration for a user who already holds the most passkeys allowed. */
    const requireRoomForPasskey = (userId: string) =>
      maxCredentials === false
        ? Effect.void
        : Effect.flatMap(credentialStore.listByUserId(userId), (credentials) =>
            credentials.length >= maxCredentials
              ? Effect.fail(passkeyLimit(maxCredentials))
              : Effect.void,
          );

    /**
     * A counter that did not advance: refused under `"refuse"`, else logged and
     * counted, and the sign-in goes on.
     */
    const counterRegressed = (credential: WebAuthnCredential, reported: number) =>
      onCounterRegression === "refuse"
        ? Effect.fail(clonedAuthenticator())
        : Effect.logWarning("Passkey signature counter did not advance").pipe(
            Effect.annotateLogs({
              credentialId: credential.id,
              storedCounter: credential.counter,
              reportedCounter: reported,
            }),
            Effect.andThen(Obs.recordWebAuthnCounterRegression),
          );

    const origins = Array.appendAll(Array.ensure(config.expectedOrigin), relatedOrigins);

    /**
     * The stored challenge, once it is known to be live and issued for
     * `ceremony`. A challenge issued for the other ceremony is refused and
     * left in place, so presenting it here cannot cancel the ceremony it
     * belongs to; an expired one is deleted.
     */
    const liveChallenge = Effect.fnUntraced(function* (
      challenge: Uint8Array,
      ceremony: WebAuthnCeremony,
    ) {
      const foundStored = yield* challengeStore.get(challenge);
      if (Option.isNone(foundStored)) {
        return yield* new Errors.ChallengeNotFoundError({ message: "Challenge not found" });
      }
      const stored = foundStored.value;
      if (stored.ceremony !== ceremony) {
        return yield* verificationError(
          `Challenge was issued for ${stored.ceremony}, not ${ceremony}`,
        );
      }
      if (DateTime.isGreaterThan(yield* DateTime.now, stored.expiresAt)) {
        yield* challengeStore.delete(challenge);
        return yield* new Errors.ChallengeExpiredError({ message: "Challenge has expired" });
      }

      return stored;
    });

    /**
     * Spend the challenge `liveChallenge` answered, atomically, before its
     * response is verified, so of concurrent ceremonies with one challenge
     * only one goes on, and a failed verification cannot be retried with it.
     */
    const spendChallenge = Effect.fnUntraced(function* (
      challenge: Uint8Array,
      ceremony: WebAuthnCeremony,
    ) {
      const spent = yield* challengeStore.consume(challenge);
      if (Option.isNone(spent) || spent.value.ceremony !== ceremony) {
        return yield* new Errors.ChallengeNotFoundError({ message: "Challenge not found" });
      }

      return spent.value;
    });

    /**
     * The first steps of a passkey sign-in: the live authentication challenge
     * and the credential the assertion names (the bound user's, on a bound
     * challenge), then the `beforeAuthenticate` gate for the credential's
     * user, before the signature is checked or the challenge spent.
     * Answers the credential.
     */
    const resolveAssertion = Effect.fnUntraced(function* (
      challenge: Uint8Array,
      response: AuthenticationResponse,
    ) {
      const storedChallenge = yield* liveChallenge(challenge, "authentication").pipe(
        Effect.catchTags({
          ChallengeNotFoundError: (error) => refuseUnkeyed(error),
          ChallengeExpiredError: (error) => refuseUnkeyed(error),
          WebAuthnVerificationError: (error) => refuseUnkeyed(error),
        }),
      );

      // On the usernameless path the credentialId is the lookup key; on the
      // bound path we use the same route for consistency.
      const credentialId = base64UrlEncode(response.credentialId);
      const foundCredential = yield* credentialStore.get(credentialId);
      if (Option.isNone(foundCredential)) {
        return yield* refuseUnkeyed(
          new Errors.CredentialNotFoundError({ message: "Credential not found", credentialId }),
        );
      }
      const credential = foundCredential.value;

      // Bound challenge: the credential must belong to the expected user.
      if (storedChallenge.userId !== undefined && credential.userId !== storedChallenge.userId) {
        return yield* refuseUnkeyed(
          new Errors.WebAuthnVerificationError({
            message: "Credential does not belong to the expected user",
          }),
        );
      }

      yield* hooks.beforeAuthenticate({
        method: "passkey",
        identifier: { type: "user", value: credential.userId },
        userId: credential.userId,
      });

      return credential;
    });

    /**
     * The credential after a sign-in whose counter write did not happen (a
     * regression, or a concurrent sign-in that advanced it first): refused
     * under `"refuse"`, and when the credential is gone, else re-read, logged
     * and counted.
     */
    const regressedCredential = Effect.fnUntraced(function* (
      credential: WebAuthnCredential,
      reported: number,
    ) {
      const current = yield* credentialStore.get(credential.id);
      if (Option.isNone(current)) {
        return yield* new Errors.CredentialNotFoundError({
          message: "Credential not found",
          credentialId: credential.id,
        });
      }
      yield* counterRegressed(current.value, reported);

      return current.value;
    });

    /** The `clientDataJSON` checks (WebAuthn §7.1 steps 7-10, §7.2 steps 11-14). */
    const verifyClientData = Effect.fnUntraced(function* (
      clientDataJSON: Uint8Array,
      type: ClientDataType,
      challenge: Uint8Array,
    ) {
      const clientData: ClientData = yield* Effect.fromResult(
        parseClientDataJSON(clientDataJSON),
      ).pipe(Effect.mapError(parseFailure("Failed to parse client data JSON")));
      if (clientData.type !== type) {
        return yield* verificationError(`Invalid type: ${clientData.type}`);
      }
      if (!compareUint8Arrays(clientData.challenge, challenge)) {
        return yield* verificationError("Challenge mismatch");
      }
      if (!Array.contains(origins, clientData.origin)) {
        return yield* verificationError(`Invalid origin: ${clientData.origin}`);
      }
      // A ceremony run inside a cross-origin iframe is never expected here.
      if (clientData.crossOrigin) {
        return yield* verificationError("Cross-origin ceremonies are not accepted");
      }

      return clientData;
    });

    /**
     * Refuse an authenticator the policy keeps out: by its AAGUID (`None` for
     * a passkey stored before AAGUIDs were), its backup eligibility, its
     * attestation (`None` for one stored before attestations were) and its
     * model's metadata status.
     */
    const admitAuthenticator = Effect.fnUntraced(function* (
      aaguid: Option.Option<string>,
      backupEligible: boolean,
      attested: Option.Option<CredentialAttestation>,
    ) {
      if (policy.allowBackupEligible === false && backupEligible) {
        return yield* verificationError("Synced passkeys are not accepted");
      }
      if (
        policy.requireAttestation === true &&
        !Option.exists(attested, (record) => record.trust === "anchored")
      ) {
        return yield* verificationError("This passkey's attestation is not trusted");
      }
      if (
        Option.exists(
          Option.flatMap(aaguid, attestationJudge.modelOf),
          attestationJudge.isCompromised,
        )
      ) {
        return yield* verificationError("This authenticator is not accepted");
      }
      const allowed = policy.allowedAaguids;
      const admitted = Option.match(aaguid, {
        onNone: () => allowed === undefined,
        onSome: (id) =>
          (allowed === undefined || Array.contains(allowed, id)) &&
          !Array.contains(policy.deniedAaguids ?? [], id),
      });
      if (!admitted) {
        return yield* verificationError("This authenticator is not accepted");
      }

      return undefined;
    });

    /**
     * The UP and UV checks. A conditional registration shows no prompt, so its
     * authenticator reports neither.
     */
    const verifyUserFlags = (
      authenticatorData: AuthenticatorData,
      conditional: boolean,
    ): Effect.Effect<void, Errors.WebAuthnVerificationError> => {
      if (conditional) return Effect.void;
      if (!authenticatorData.userPresent) {
        return Effect.fail(verificationError("User not present"));
      }
      return userVerification === "required" && !authenticatorData.userVerified
        ? Effect.fail(verificationError("User verification is required"))
        : Effect.void;
    };

    /**
     * Whether a new credential supports PRF, when the service asks for it: as
     * the client reported, or as the authenticator did (`hmac-secret`).
     */
    const registeredPrf = (
      authenticatorData: AuthenticatorData,
      reported: boolean,
    ): Effect.Effect<{ readonly prfEnabled?: boolean }, Errors.WebAuthnVerificationError> => {
      if (prf) {
        const supported = Option.exists(
          authenticatorData.extensions,
          (outputs) => outputs.get("hmac-secret") === true,
        );
        return Effect.succeed({ prfEnabled: reported || supported });
      }
      return reported
        ? Effect.fail(verificationError("Unrequested client extension output: prf"))
        : Effect.succeed({});
    };

    /** RP ID hash and flag checks shared by both ceremonies (§7.1 steps 14-18, §7.2 steps 15-19). */
    const verifyAuthenticatorData = Effect.fnUntraced(function* (
      authenticatorData: AuthenticatorData,
      ceremony: WebAuthnCeremony,
      conditional = false,
    ) {
      // Only the extension outputs the service asked for (§7.1 step 22,
      // §7.2 step 18).
      const allowedExtensions = extensionOutputs[ceremony];
      const unrequested = Option.match(authenticatorData.extensions, {
        onNone: () => [],
        onSome: (outputs) =>
          Array.filter([...outputs.keys()], (key) => !Array.contains(allowedExtensions, key)),
      });
      if (Array.isReadonlyArrayNonEmpty(unrequested)) {
        return yield* verificationError(
          `Unrequested authenticator extension output: ${unrequested.join(", ")}`,
        );
      }
      if (!authenticatorData.verifyRelyingPartyIdHash(relyingPartyIdHash)) {
        return yield* verificationError("Invalid relying party ID hash");
      }
      yield* verifyUserFlags(authenticatorData, conditional);
      // A credential that cannot be backed up cannot be backed up now.
      if (!authenticatorData.backupEligible && authenticatorData.backupState) {
        return yield* verificationError(
          "Backup state set on a credential that is not backup eligible",
        );
      }

      const flags: AuthenticatorFlags = {
        userVerified: authenticatorData.userVerified,
        backupEligible: authenticatorData.backupEligible,
        backupState: authenticatorData.backupState,
      };
      return flags;
    });

    /** The attested credential's id and stored public key (§7.1 steps 19-25). */
    const attestedCredential = Effect.fnUntraced(function* (
      authenticatorData: AuthenticatorData,
      reportedId: Uint8Array,
    ) {
      const found = authenticatorData.credential;
      if (Option.isNone(found)) {
        return yield* verificationError("No credential in authenticator data");
      }
      const attested = found.value;
      // The stored id is the one the authenticator attested (at most 1023
      // bytes), and it must be the id the client reported.
      if (attested.id.byteLength > 1023) {
        return yield* verificationError("Credential ID is longer than 1023 bytes");
      }
      if (!compareUint8Arrays(attested.id, reportedId)) {
        return yield* verificationError("Credential ID does not match the attested credential");
      }
      const algorithm = yield* Effect.fromResult(attested.publicKey.algorithm()).pipe(
        Effect.mapError(parseFailure("Invalid credential public key")),
      );
      // Only an algorithm this service offered: an authenticator must pick
      // one of `pubKeyCredParams`.
      if (!Array.some(offeredAlgorithms, (offered) => offered === algorithm)) {
        return yield* verificationError(
          `Unsupported algorithm: ${algorithm}. Supported: ${offeredNames}.`,
        );
      }
      const publicKey = yield* serializePublicKey(attested.publicKey, algorithm).pipe(
        Effect.mapError(invalidKey),
      );

      return {
        id: base64UrlEncode(attested.id),
        algorithm,
        publicKey,
        aaguid: formatAaguid(attested.authenticatorAAGUID),
      };
    });

    const hints = definedKeys({ hints: config.hints });

    return {
      relyingParty: {
        id: config.relyingPartyId,
        name: config.relyingPartyName,
        relatedOrigins,
      },

      generateRegistrationChallenge: Effect.fn("WebAuthnService.generateRegistrationChallenge")(
        function* (user: WebAuthnUser) {
          yield* guardCurrentSession;
          yield* guardRecentSession("Confirm it's you to change your passkeys");
          yield* requireVerifiedAccount(user.id);
          yield* requireRoomForPasskey(user.id);
          // Generate random challenge (32 bytes = 256 bits)
          const challenge: Uint8Array = yield* generateChallenge();
          const expiresAt = DateTime.add(yield* DateTime.now, { milliseconds: challengeExpiresIn });

          yield* challengeStore.create({
            challenge,
            ceremony: "registration",
            expiresAt,
            userId: user.id,
          });

          // Exclude the user's existing credentials to prevent re-registering
          // the same authenticator.
          const excludeCredentials = yield* descriptorsOf(user.id);

          const authenticatorSelection: AuthenticatorSelectionCriteria = {
            residentKey,
            requireResidentKey: residentKey === "required",
            userVerification,
          };

          return {
            challenge,
            expiresAt,
            pubKeyCredParams: offeredAlgorithms.map((alg): PublicKeyCredentialParameter => ({
              type: "public-key",
              alg,
            })),
            excludeCredentials,
            authenticatorSelection,
            attestation,
            rp: { id: config.relyingPartyId, name: config.relyingPartyName },
            user: {
              id: base64UrlEncode(new TextEncoder().encode(user.id)),
              name: user.name,
              displayName: user.displayName,
            },
            timeout: challengeExpiresIn,
            ...registrationExtensions(userVerification, prf),
            ...hints,
          };
        },
      ),

      verifyRegistration: Effect.fn("WebAuthnService.verifyRegistration")(
        (userId: string, challenge: Uint8Array, response: RegistrationResponse) =>
          Effect.gen(function* () {
            yield* guardCurrentSession;
            yield* guardRecentSession("Confirm it's you to change your passkeys");
            const storedChallenge = yield* liveChallenge(challenge, "registration");

            // The credential is filed under the signed-in user the host passes,
            // and only on a challenge that was issued to that same user.
            if (storedChallenge.userId !== userId) {
              return yield* verificationError("Challenge was not issued to this user");
            }
            yield* spendChallenge(challenge, "registration");
            yield* requireRoomForPasskey(userId);

            yield* verifyClientData(response.clientDataJSON, ClientDataType.Create, challenge);

            const attestationObject = yield* Effect.fromResult(
              parseAttestationObject(response.attestationObject),
            ).pipe(Effect.mapError(parseFailure("Failed to parse attestation object")));
            const authenticatorData = attestationObject.authenticatorData;

            const flags = yield* verifyAuthenticatorData(
              authenticatorData,
              "registration",
              response.mediation === "conditional",
            );
            const prfRecord = yield* registeredPrf(authenticatorData, response.prfEnabled === true);
            const attested = yield* attestedCredential(authenticatorData, response.credentialId);
            const attestationRecord = yield* attestationJudge.judge(
              attestationObject,
              attested.publicKey,
              response.credentialId,
              response.clientDataJSON,
            );
            yield* admitAuthenticator(
              Option.some(attested.aaguid),
              flags.backupEligible,
              Option.some(attestationRecord),
            );

            // §7.1 step 26: an id that is already registered, to this user or
            // another, is refused rather than overwritten.
            if (Option.isSome(yield* credentialStore.get(attested.id))) {
              return yield* verificationError("Credential is already registered");
            }

            const credential: WebAuthnCredential = {
              id: attested.id,
              userId,
              publicKey: attested.publicKey,
              algorithm: attested.algorithm,
              counter: authenticatorData.signatureCounter,
              createdAt: yield* DateTime.now,
              backupEligible: flags.backupEligible,
              backupState: flags.backupState,
              aaguid: attested.aaguid,
              attestation: attestationRecord,
              ...prfRecord,
              ...Option.match(
                Option.flatMap(Option.fromNullishOr(config.aaguidName), (name) =>
                  name(attested.aaguid),
                ),
                { onNone: () => ({}), onSome: (name) => ({ name }) },
              ),
            };

            yield* credentialStore.create(credential);
            yield* notifyAfter(hooks.afterMultiFactorChange, {
              userId,
              kind: "passkey",
              change: "added",
            });

            return { credential, ...flags };
          }).pipe(
            Effect.withSpan(Obs.spanNames.webauthnRegister),
            Effect.tap(() => Obs.recordWebAuthnRegistration("success")),
            Effect.tapError(() => Obs.recordWebAuthnRegistration("failure")),
          ),
      ),

      generateAuthenticationChallenge: Effect.fn("WebAuthnService.generateAuthenticationChallenge")(
        function* (userId?: string) {
          const challenge: Uint8Array = yield* generateChallenge();
          const expiresAt = DateTime.add(yield* DateTime.now, { milliseconds: challengeExpiresIn });

          yield* challengeStore.create({
            challenge,
            ceremony: "authentication",
            expiresAt,
            ...definedKeys({ userId }),
          });

          return {
            challenge,
            expiresAt,
            rpId: config.relyingPartyId,
            userVerification,
            timeout: challengeExpiresIn,
            allowCredentials: userId === undefined ? [] : yield* descriptorsOf(userId),
            ...hints,
          };
        },
      ),

      verifyAuthentication: Effect.fn("WebAuthnService.verifyAuthentication")(
        (challenge: Uint8Array, response: AuthenticationResponse) =>
          Effect.gen(function* () {
            const credential = yield* resolveAssertion(challenge, response);
            yield* spendChallenge(challenge, "authentication");

            yield* verifyClientData(response.clientDataJSON, ClientDataType.Get, challenge);

            const authenticatorData: AuthenticatorData = yield* Effect.fromResult(
              parseAuthenticatorData(response.authenticatorData),
            ).pipe(Effect.mapError(parseFailure("Failed to parse authenticator data")));

            const flags = yield* verifyAuthenticatorData(authenticatorData, "authentication");
            yield* admitAuthenticator(
              Option.fromNullishOr(credential.aaguid),
              flags.backupEligible,
              Option.fromNullishOr(credential.attestation),
            );

            // §6.1.3: backup eligibility is fixed when the credential is
            // created, so a change means this is not the registered credential.
            if (
              credential.backupEligible !== undefined &&
              credential.backupEligible !== flags.backupEligible
            ) {
              return yield* verificationError("Backup eligibility changed for this credential");
            }

            // The counter should grow, unless the authenticator keeps none.
            // The single-use challenge already stops a replayed assertion, so
            // a regression is refused only under `onCounterRegression: "refuse"`.
            const counterRegression = !counterAdvances(
              credential.counter,
              authenticatorData.signatureCounter,
            );
            if (counterRegression && onCounterRegression === "refuse") {
              return yield* clonedAuthenticator();
            }

            // A passkey of an algorithm the service no longer accepts (the
            // crypto profile or the allow-list) does not sign in.
            if (!Array.contains(acceptedAlgorithms, credential.algorithm)) {
              return yield* verificationError(
                `Unsupported algorithm: ${credential.algorithm}. Supported: ${offeredNames}.`,
              );
            }

            // Verify signature
            const verified = yield* verifySignature(
              digest,
              signature,
              credential.publicKey,
              credential.algorithm,
              response.authenticatorData,
              response.clientDataJSON,
              response.signature,
            );

            if (!verified) {
              return yield* verificationError("Invalid signature");
            }

            // Record the counter and the backup state (and the eligibility of a
            // credential stored before it was recorded), only while the counter
            // still advances: a concurrent sign-in reporting the same counter
            // loses here. A regression writes nothing, so the stored counter
            // never moves back.
            const recorded = counterRegression
              ? Option.none()
              : yield* credentialStore.recordAuthentication(credential.id, {
                  counter: authenticatorData.signatureCounter,
                  backupEligible: flags.backupEligible,
                  backupState: flags.backupState,
                });
            const used = Option.isSome(recorded)
              ? recorded.value
              : yield* regressedCredential(credential, authenticatorData.signatureCounter);

            return {
              credential: used,
              newCounter: authenticatorData.signatureCounter,
              ...flags,
            };
          }).pipe(
            reportFailure,
            Effect.withSpan(Obs.spanNames.webauthnAuthenticate),
            Effect.tap(() => Obs.recordWebAuthnAuthentication("success")),
            Effect.tapError(() => Obs.recordWebAuthnAuthentication("failure")),
          ),
      ),

      listCredentials: Effect.fn("WebAuthnService.listCredentials")((userId: string) =>
        credentialStore.listByUserId(userId),
      ),

      deleteCredential: Effect.fn("WebAuthnService.deleteCredential")(function* (
        userId: string,
        credentialId: string,
      ) {
        yield* guardCurrentSession;
        yield* guardRecentSession("Confirm it's you to change your passkeys");
        const foundCredential = yield* credentialStore.get(credentialId);
        if (Option.isNone(foundCredential)) {
          return yield* new Errors.CredentialNotFoundError({
            message: "Credential not found",
            credentialId,
          });
        }
        const credential = foundCredential.value;
        if (credential.userId !== userId) {
          return yield* new Errors.AuthError({
            message: "Not authorized to delete this credential",
          });
        }
        yield* credentialStore.delete(credentialId);
        return yield* notifyAfter(hooks.afterMultiFactorChange, {
          userId,
          kind: "passkey",
          change: "removed",
        });
      }),

      renameCredential: Effect.fn("WebAuthnService.renameCredential")(function* (
        userId: string,
        credentialId: string,
        name: string,
      ) {
        const notFound = () =>
          new Errors.CredentialNotFoundError({ message: "Credential not found", credentialId });
        const credential = yield* Effect.fromOption(
          yield* credentialStore.get(credentialId),
          notFound,
        );
        if (credential.userId !== userId) {
          return yield* new Errors.AuthError({
            message: "Not authorized to rename this credential",
          });
        }
        return yield* Effect.fromOption(
          yield* credentialStore.rename(credentialId, name),
          notFound,
        );
      }),
    };
  });

/**
 * WebAuthn service for managing passkey registration and authentication.
 *
 * Requires `ChallengeStore`, `CredentialStore` and `Hooks` (passkey sign-in
 * fires `beforeAuthenticate`; provide `Hooks.Default` for no plugins).
 */
export class WebAuthnService extends Context.Service<
  WebAuthnService,
  {
    /**
     * The relying party this service verifies for, and the other origins that
     * may use its passkeys ({@link WebAuthnConfig.relatedOrigins}).
     *
     * @since 0.20.0
     */
    readonly relyingParty: {
      readonly id: string;
      readonly name: string;
      readonly relatedOrigins: ReadonlyArray<string>;
    };

    /** Generate a challenge for registration */
    generateRegistrationChallenge: (
      user: WebAuthnUser,
    ) => Effect.Effect<
      RegistrationChallenge,
      | Errors.AuthError
      | Errors.ImpersonationForbiddenError
      | Errors.ReauthenticationRequiredError
      | Errors.UnverifiedAccountError
      | Errors.PasskeyLimitError
    >;

    /**
     * Verify a registration response and store the attested credential under
     * `userId`. Pass the signed-in user's id, from the session, never from
     * the request: the challenge must be a registration challenge issued to
     * that same user. The stored credential id is the attested one, which
     * must equal `response.credentialId`; an id already registered is refused.
     */
    verifyRegistration: (
      userId: string,
      challenge: Uint8Array,
      response: RegistrationResponse,
    ) => Effect.Effect<
      RegistrationResult,
      | Errors.WebAuthnVerificationError
      | Errors.ChallengeNotFoundError
      | Errors.ChallengeExpiredError
      | Errors.AuthError
      | Errors.ImpersonationForbiddenError
      | Errors.ReauthenticationRequiredError
      | Errors.PasskeyLimitError
    >;

    /**
     * Generate a challenge for authentication.
     * Pass `userId` for a bound challenge (known user); omit for a
     * discoverable/usernameless challenge.
     */
    generateAuthenticationChallenge: (
      userId?: string,
    ) => Effect.Effect<AuthenticationChallenge, Errors.AuthError>;

    /**
     * Verify authentication response from client (passkey sign-in).
     *
     * Fires the `beforeAuthenticate` hook (method `"passkey"`, keyed on the
     * credential's user) before the signature is checked or the challenge
     * spent, and unkeyed before failing on an unknown or expired challenge,
     * an unknown credential or another user's credential. A refusal
     * fails with the hook's error.
     */
    verifyAuthentication: (
      challenge: Uint8Array,
      response: AuthenticationResponse,
    ) => Effect.Effect<
      AuthenticationResult,
      | Errors.WebAuthnVerificationError
      | Errors.CredentialNotFoundError
      | Errors.ChallengeNotFoundError
      | Errors.ChallengeExpiredError
      | Errors.AuthError
      | HookError
    >;

    /** List all passkeys registered for a user */
    listCredentials: (
      userId: string,
    ) => Effect.Effect<readonly WebAuthnCredential[], Errors.AuthError>;

    /** Delete a passkey; fails if the credential does not belong to `userId` */
    deleteCredential: (
      userId: string,
      credentialId: string,
    ) => Effect.Effect<
      void,
      | Errors.CredentialNotFoundError
      | Errors.AuthError
      | Errors.ImpersonationForbiddenError
      | Errors.ReauthenticationRequiredError
    >;

    /** Rename a passkey; fails if the credential does not belong to `userId` */
    renameCredential: (
      userId: string,
      credentialId: string,
      name: string,
    ) => Effect.Effect<WebAuthnCredential, Errors.CredentialNotFoundError | Errors.AuthError>;
  }
>()("@effect-auth/WebAuthnService") {
  static readonly layer = (config: WebAuthnConfig) =>
    Layer.effect(WebAuthnService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/** A COSE algorithm outside {@link SUPPORTED_COSE_ALGORITHMS} reached key handling. */
class UnsupportedAlgorithmError extends Schema.TaggedError<
  UnsupportedAlgorithmError,
  { readonly brand: unique symbol }
>()("UnsupportedAlgorithmError", {
  message: Schema.String,
}) {}

const b64url = (bytes: Uint8Array): string => Base64Url.encode(bytes);

/** A 16-byte AAGUID as a lowercase hyphenated UUID (8-4-4-4-12). */
const formatAaguid = (aaguid: Uint8Array): string => {
  const hex = Hex.encode(aaguid);
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join("-");
};

/**
 * Serialize a COSE public key to SPKI DER for storage. Using a single
 * key-independent encoding (rather than a raw EC point) lets ES256, RS256,
 * EdDSA and ML-DSA credentials share one storage format and one verification
 * path.
 */
const RSA_PUBLIC_EXPONENT = 65537n;

function serializePublicKey(
  publicKey: COSEPublicKey,
  algorithm: number,
): Effect.Effect<Uint8Array, CodecError | UnsupportedAlgorithmError | CryptoError.CryptoError> {
  const mlDsa = mlDsaOf(algorithm);
  if (Option.isSome(mlDsa)) {
    return Effect.fromResult(publicKey.akp()).pipe(
      Effect.flatMap((akp) => Cipher.mlDsaPublicKeyToSpkiDer(mlDsa.value, akp.pub)),
    );
  }
  return Effect.fromResult(classicalJwk(publicKey, algorithm)).pipe(
    Effect.flatMap(([spkiAlgorithm, jwk]) => Cipher.jwkToSpkiDer(spkiAlgorithm, jwk)),
  );
}

/** The JWK of an ES256, RS256 or EdDSA COSE key, with the SPKI algorithm it encodes under. */
const classicalJwk = (
  publicKey: COSEPublicKey,
  algorithm: number,
): Result.Result<
  readonly [Cipher.ClassicalSpkiAlgorithm, KeyFormat.JsonWebKey],
  CodecError | UnsupportedAlgorithmError
> =>
  Result.gen(function* () {
    if (algorithm === coseAlgorithmES256) {
      const ec2 = yield* publicKey.ec2();
      // ES256 is ECDSA over P-256 only (RFC 9053 §2.1).
      if (ec2.curve !== coseEllipticCurveP256) {
        return yield* Result.fail(
          new UnsupportedAlgorithmError({ message: `ES256 key on curve ${ec2.curve}, not P-256` }),
        );
      }
      const jwk: KeyFormat.JsonWebKey = {
        kty: "EC",
        crv: "P-256",
        x: b64url(bigintToBytes(ec2.x, 32)),
        y: b64url(bigintToBytes(ec2.y, 32)),
      };
      return ["ES256", jwk] as const;
    }
    if (algorithm === coseAlgorithmRS256) {
      const rsa = yield* publicKey.rsa();
      // Every RSA authenticator key uses the F4 exponent; refuse anything else.
      if (rsa.e !== RSA_PUBLIC_EXPONENT) {
        return yield* Result.fail(
          new UnsupportedAlgorithmError({ message: `RS256 key with exponent ${rsa.e}, not 65537` }),
        );
      }
      const jwk: KeyFormat.JsonWebKey = {
        kty: "RSA",
        n: b64url(bigintToBytes(rsa.n, 256)),
        e: b64url(bigintToBytes(rsa.e)),
      };
      return ["RS256", jwk] as const;
    }
    if (algorithm === coseAlgorithmEdDSA) {
      const okp = yield* publicKey.okp();
      const jwk: KeyFormat.JsonWebKey = { kty: "OKP", crv: "Ed25519", x: b64url(okp.x) };
      return ["EdDSA", jwk] as const;
    }
    return yield* Result.fail(
      new UnsupportedAlgorithmError({ message: `Unsupported algorithm: ${algorithm}` }),
    );
  });

/**
 * Helper to convert bigint to bytes
 */
function bigintToBytes(value: bigint, minLength?: number): Uint8Array {
  const hex = value.toString(16);
  const paddedHex = hex.length % 2 === 0 ? hex : "0" + hex;
  const finalHex = paddedHex.padStart(minLength ? minLength * 2 : 0, "0");
  // `finalHex` is even-length hex by construction, so the decode cannot fail.
  return Result.getOrElse(Hex.decode(finalHex), () => new Uint8Array(0));
}

/**
 * Verify an assertion signature over `authenticatorData || SHA-256(clientDataJSON)`
 * through `Cipher.verifySpkiSignature`, which takes the algorithm-native
 * encodings authenticators produce: ES256 (DER-encoded ECDSA), RS256
 * (RSASSA-PKCS1-v1_5), and EdDSA (Ed25519). The stored public key is the SPKI
 * DER produced by {@link serializePublicKey}.
 */
function verifySignature(
  digest: typeof Digest.Digest.Service,
  signer: typeof Signature.Signature.Service,
  publicKeyDer: Uint8Array,
  algorithm: number,
  authenticatorData: Uint8Array,
  clientDataJSON: Uint8Array,
  signature: Uint8Array,
): Effect.Effect<boolean, Errors.WebAuthnVerificationError> {
  return Effect.gen(function* () {
    const clientDataHash = yield* digest.digest(Digest.sha256, clientDataJSON);

    const message = new Uint8Array(authenticatorData.length + clientDataHash.length);
    message.set(authenticatorData, 0);
    message.set(clientDataHash, authenticatorData.length);

    const spkiAlgorithm = spkiAlgorithmOf(algorithm);
    if (Option.isNone(spkiAlgorithm)) {
      return yield* new Errors.WebAuthnVerificationError({
        message: "Failed to verify signature",
        cause: new UnsupportedAlgorithmError({ message: `Unsupported algorithm: ${algorithm}` }),
      });
    }
    return yield* Cipher.verifySpkiSignature(
      spkiAlgorithm.value,
      publicKeyDer,
      message,
      signature,
    ).pipe(
      Effect.provideService(Signature.Signature, signer),
      Effect.mapError(
        (cause) =>
          new Errors.WebAuthnVerificationError({
            message: "Failed to verify signature",
            cause,
          }),
      ),
    );
  });
}

/**
 * Helper to compare two Uint8Arrays using timing-safe comparison
 */
function compareUint8Arrays(left: Uint8Array, right: Uint8Array): boolean {
  return timingSafeEqualBytes(left, right);
}

/**
 * Helper to encode Uint8Array to base64url
 */
function base64UrlEncode(buffer: Uint8Array): string {
  return Base64Url.encode(buffer);
}
