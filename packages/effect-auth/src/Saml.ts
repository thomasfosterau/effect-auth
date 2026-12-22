/**
 * SAML 2.0 contracts for the service-provider side of SSO: {@link SamlVerifier}
 * and {@link SamlReplayStore}. `@thomasfosterau/effect-auth/saml` implements
 * them, so the core carries no XML stack. {@link SamlVerifier} lists what a
 * conforming verifier must reject.
 *
 * @module saml
 */
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Duration from "effect/Duration";
import type * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import { amortizedPrune } from "./AmortizedPrune.ts";
import type { AuthError } from "./Errors.ts";

/** Failure to build, parse, or verify a SAML message. */
export class SamlError extends Schema.TaggedError<SamlError, { readonly brand: unique symbol }>()(
  "SamlError",
  {
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

/**
 * Digest strength accepted for XML-DSig signature and digest methods, named the
 * way SAML deployments name it. `"sha1"` is listed for the handful of legacy
 * IdPs that still emit it and must be opted into explicitly — it is never part
 * of the default allow-list.
 */
export type SamlSignatureAlgorithm = "sha1" | "sha256" | "sha512";

/** The default signature/digest allow-list: SHA-256 and stronger. */
export const defaultSignatureAlgorithms: ReadonlyArray<SamlSignatureAlgorithm> = [
  "sha256",
  "sha512",
];

/** Default tolerance for clock drift between the IdP and this SP: 3 minutes. */
export const defaultClockSkewMs = 3 * 60 * 1000;

/**
 * How old an IdP's `LogoutRequest` may be, by its `IssueInstant` and beside
 * the clock skew: 5 minutes. It bounds how long a spent request's id is kept.
 *
 * @since 0.20.0
 */
export const logoutRequestMaxAgeMs = 5 * 60 * 1000;

/**
 * This SP's own signing key. With one, every message this SP sends
 * (`AuthnRequest`, `LogoutRequest`, `LogoutResponse`) is signed with
 * RSA-SHA256 and the metadata carries the certificate.
 *
 * @since 0.20.0
 */
export interface SamlSpSigning {
  /** The RSA private key, PEM-encoded. */
  readonly privateKey: Redacted.Redacted;
  /** Its certificate, PEM-encoded, for the IdP to verify with. */
  readonly certificate: string;
}

/** A SAML Response to verify, together with everything needed to judge it. */
export interface SamlVerifyInput {
  /**
   * The `SAMLResponse` form field exactly as posted to the ACS endpoint:
   * base64-encoded `<samlp:Response>`. Base64 is the implementation's job so
   * core never has to carry a decoder.
   */
  readonly samlResponse: string;
  /** `RelayState` as received, echoed back on the result for correlation. */
  readonly relayState?: string;
  /**
   * Pinned IdP signing certificates, PEM-encoded. More than one entry supports
   * certificate rotation: any of them may verify the signature.
   */
  readonly idpCertificates: ReadonlyArray<string>;
  /** Expected `Issuer` — the IdP's entity id. */
  readonly idpEntityId: string;
  /** This SP's entity id; must appear in `AudienceRestriction`. */
  readonly spEntityId: string;
  /** This SP's assertion consumer service URL; checked against `Destination`/`Recipient`. */
  readonly acsUrl: string;
  /** AuthnRequest id this response must answer. Omit for IdP-initiated flows. */
  readonly expectedInResponseTo?: string;
  /** Clock-drift tolerance (a number is milliseconds). Default {@link defaultClockSkewMs}. */
  readonly clockSkew?: Duration.Input;
  /** Require a signature over the `Assertion`. Default `true`. */
  readonly wantAssertionsSigned?: boolean;
  /** Require a signature over the whole `Response`. Default `false`. */
  readonly wantAuthnResponseSigned?: boolean;
  /** Accepted signature/digest strengths. Default {@link defaultSignatureAlgorithms}. */
  readonly allowedSignatureAlgorithms?: ReadonlyArray<SamlSignatureAlgorithm>;
}

/**
 * A verified assertion. Every field here came out of the signed bytes; nothing
 * is carried over from the unverified envelope.
 */
export interface SamlAssertion {
  /** The `Assertion/@ID`. Use it as the one-time replay key. */
  readonly id: string;
  /** The verified `Issuer`. */
  readonly issuer: string;
  /** `Subject/NameID` — the IdP's identifier for the user. */
  readonly nameId: string;
  /** `Subject/NameID/@Format`, when the IdP set one. */
  readonly nameIdFormat?: string;
  /** `Subject/NameID/@NameQualifier`, which a logout of this user sends back. */
  readonly nameQualifier?: string;
  /** `Subject/NameID/@SPNameQualifier`, which a logout of this user sends back. */
  readonly spNameQualifier?: string;
  /** Email claim, from an email-format NameID or a recognised attribute. */
  readonly email?: string;
  /** Display name, when the IdP sent one. */
  readonly displayName?: string;
  /** All attribute statements, by attribute name. */
  readonly attributes: Readonly<Record<string, string | ReadonlyArray<string>>>;
  /** `AuthnStatement/@SessionIndex`, which single logout names the session by. */
  readonly sessionIndex?: string;
  /**
   * The request this response answers, when the flow was SP-initiated, read
   * only from signed content: the assertion's `SubjectConfirmationData`, or
   * the `Response` attribute when the Response signature is required. Absent,
   * the response is unsolicited (IdP-initiated).
   */
  readonly inResponseTo?: string;
  /**
   * Assertion expiry (epoch ms), for sizing the replay window. The verifier
   * accepts the assertion until this plus the clock skew.
   */
  readonly notOnOrAfter?: number;
  /** `RelayState` as received. */
  readonly relayState?: string;
}

/** What to put in an `<samlp:AuthnRequest>` and where to send it. */
export interface SamlAuthnRequestInput {
  /** The IdP's HTTP-Redirect binding SSO endpoint. */
  readonly ssoUrl: string;
  /** This SP's entity id (the request's `Issuer`). */
  readonly spEntityId: string;
  /** This SP's assertion consumer service URL. */
  readonly acsUrl: string;
  /**
   * The id to stamp on the request. Supplied by the caller so it can be
   * persisted (see {@link SamlReplayStore}) before the user is redirected.
   * Must be a valid XML `NCName` — start it with `_` or a letter.
   */
  readonly requestId: string;
  /** Opaque value the IdP echoes back on the ACS POST. */
  readonly relayState?: string;
  /** Ask the IdP to re-authenticate even if it has a live session. */
  readonly forceAuthn?: boolean;
  /** `NameIDPolicy/@Format`. Defaults to the emailAddress format. */
  readonly nameIdFormat?: string;
  /** Sign the request with this key. Unsigned without one. */
  readonly signing?: SamlSpSigning;
}

/** A redirect target for the HTTP-Redirect binding. */
export interface SamlAuthnRequest {
  /** Fully-formed URL: the SSO endpoint plus `SAMLRequest` (and `RelayState`). */
  readonly url: string;
  /** The `AuthnRequest/@ID`, to match against the response's `InResponseTo`. */
  readonly requestId: string;
}

/** Everything needed to render this SP's `EntityDescriptor`. */
export interface SamlMetadataInput {
  readonly spEntityId: string;
  readonly acsUrl: string;
  /** Advertise `WantAssertionsSigned`. Default `true`. */
  readonly wantAssertionsSigned?: boolean;
  /** `NameIDFormat` to advertise. Defaults to the emailAddress format. */
  readonly nameIdFormat?: string;
  /** Advertise this key's certificate, and that this SP signs its `AuthnRequest`s. */
  readonly signing?: SamlSpSigning;
  /** This SP's single logout endpoint, advertised as its `SingleLogoutService`. */
  readonly sloUrl?: string;
}

/**
 * A SAML message as its binding carried it.
 *
 * @since 0.20.0
 */
export type SamlLogoutMessage =
  | {
      readonly binding: "post";
      /** The `SAMLRequest` form field exactly as posted (base64). */
      readonly samlRequest: string;
      readonly relayState?: string;
    }
  | {
      readonly binding: "redirect";
      /**
       * The request's query string exactly as received, still percent-encoded
       * and without the `?`: the signature covers those bytes.
       */
      readonly query: string;
    };

/**
 * An IdP's `LogoutRequest` to verify.
 *
 * @since 0.20.0
 */
export interface SamlLogoutVerifyInput {
  readonly message: SamlLogoutMessage;
  /** Pinned IdP signing certificates, PEM-encoded, as for {@link SamlVerifyInput}. */
  readonly idpCertificates: ReadonlyArray<string>;
  /** Expected `Issuer`: the IdP's entity id. */
  readonly idpEntityId: string;
  /** This SP's entity id. */
  readonly spEntityId: string;
  /** This SP's single logout endpoint; the request's `Destination` must equal it. */
  readonly sloUrl: string;
  /** Clock-drift tolerance (a number is milliseconds). Default {@link defaultClockSkewMs}. */
  readonly clockSkew?: Duration.Input;
  /** Accepted signature/digest strengths. Default {@link defaultSignatureAlgorithms}. */
  readonly allowedSignatureAlgorithms?: ReadonlyArray<SamlSignatureAlgorithm>;
}

/**
 * A verified `LogoutRequest`. Every field but `relayState` on the POST
 * binding came out of the signed bytes.
 *
 * @since 0.20.0
 */
export interface SamlLogoutRequest {
  /** The `LogoutRequest/@ID`: the one-time replay key, and what the response answers. */
  readonly id: string;
  readonly issuer: string;
  /** The `NameID` of the user to log out. */
  readonly nameId: string;
  /** The sessions to end. Empty means every session of the user. */
  readonly sessionIndexes: ReadonlyArray<string>;
  /** Until when (epoch ms) the verifier accepts this request, clock skew included. */
  readonly acceptedUntil: number;
  /** `RelayState` as received, to send back with the response. */
  readonly relayState?: string;
}

/**
 * The `LogoutResponse` that answers an IdP's request, by the HTTP-Redirect
 * binding.
 *
 * @since 0.20.0
 */
export interface SamlLogoutResponseInput {
  /** The IdP's HTTP-Redirect single logout endpoint. */
  readonly sloUrl: string;
  readonly spEntityId: string;
  /** The `LogoutRequest/@ID` it answers. */
  readonly inResponseTo: string;
  readonly relayState?: string;
  readonly signing: SamlSpSigning;
}

/**
 * A `LogoutRequest` from this SP, by the HTTP-Redirect binding.
 *
 * @since 0.20.0
 */
export interface SamlLogoutRequestInput {
  /** The IdP's HTTP-Redirect single logout endpoint. */
  readonly sloUrl: string;
  readonly spEntityId: string;
  /** The user's `NameID` as the assertion carried it. */
  readonly nameId: string;
  readonly nameIdFormat?: string;
  readonly nameQualifier?: string;
  readonly spNameQualifier?: string;
  readonly sessionIndex?: string;
  readonly signing: SamlSpSigning;
}

/**
 * Parse, verify and generate SAML messages.
 *
 * Core declares this tag; provide it from
 * `@thomasfosterau/effect-auth/saml`'s `layer`. {@link module:sso} resolves it
 * *optionally*, so an app that registers no SAML connections never has to
 * install an XML stack — the SAML paths simply report that support is absent.
 *
 * A conforming implementation rejects, never warns, unless:
 *
 * 1. the signature verifies against a pinned
 *    {@link SamlVerifyInput.idpCertificates} entry (never a `KeyInfo`
 *    certificate), and profile data comes only from the signed bytes;
 * 2. the Response holds at most one `Assertion`, and the assertion is signed
 *    (or, with `wantAssertionsSigned: false`, the whole Response is);
 * 3. `Issuer` equals {@link SamlVerifyInput.idpEntityId}, the audience
 *    contains {@link SamlVerifyInput.spEntityId}, the `Response` carries a
 *    `Destination` and the assertion a bearer `SubjectConfirmation` with a
 *    `Recipient` and a `NotOnOrAfter`, and every `Destination` and
 *    `Recipient` equals {@link SamlVerifyInput.acsUrl};
 * 4. the document is well-formed XML with no document type declaration and
 *    bounded nesting, checked before it is parsed;
 * 5. `NotBefore` / `NotOnOrAfter` hold within
 *    {@link SamlVerifyInput.clockSkew}, and `InResponseTo` equals
 *    {@link SamlVerifyInput.expectedInResponseTo} when one is given;
 * 6. the algorithms are allow-listed (no SHA-1 by default, never HMAC), and
 *    the assertion is not encrypted.
 *
 * It holds a `LogoutRequest` to 1, 4 and 6 (an unsigned one is refused on
 * either binding), to its `Issuer`, to a `Destination` that equals
 * {@link SamlLogoutVerifyInput.sloUrl}, and to an `IssueInstant` within
 * {@link logoutRequestMaxAgeMs} and a `NotOnOrAfter` not passed.
 */
export class SamlVerifier extends Context.Service<
  SamlVerifier,
  {
    /**
     * Verify a SAML Response against the pinned IdP certificates and the SP's
     * own identity, returning only data covered by the signature.
     */
    readonly verify: (input: SamlVerifyInput) => Effect.Effect<SamlAssertion, SamlError>;
    /** Build an HTTP-Redirect binding `AuthnRequest` URL. */
    readonly buildAuthnRequest: (
      input: SamlAuthnRequestInput,
    ) => Effect.Effect<SamlAuthnRequest, SamlError>;
    /** Render this SP's `EntityDescriptor` XML, for the IdP to consume. */
    readonly spMetadataXml: (input: SamlMetadataInput) => Effect.Effect<string, SamlError>;
    /** Verify an IdP's `LogoutRequest` against the pinned certificates. */
    readonly verifyLogoutRequest: (
      input: SamlLogoutVerifyInput,
    ) => Effect.Effect<SamlLogoutRequest, SamlError>;
    /** Build the URL that carries a signed, successful `LogoutResponse` to the IdP. */
    readonly buildLogoutResponse: (
      input: SamlLogoutResponseInput,
    ) => Effect.Effect<string, SamlError>;
    /** Build the URL that carries this SP's signed `LogoutRequest` to the IdP. */
    readonly buildLogoutRequest: (
      input: SamlLogoutRequestInput,
    ) => Effect.Effect<string, SamlError>;
  }
>()("@effect-auth/SamlVerifier") {}

/** What a one-time SAML record is guarding against. */
export type SamlReplayKind =
  /** An `AuthnRequest` id, held until its response comes back. */
  | "authn-request"
  /** An `Assertion` id already consumed, held until the assertion expires. */
  | "assertion"
  /** An IdP's `LogoutRequest` id already consumed, held until it is too old to accept. */
  | "logout-request";

/**
 * The store key of a one-time SAML record: its kind, its scope (the
 * connection for an `AuthnRequest`, the verified `Issuer` for an `Assertion`
 * or a `LogoutRequest`)
 * and the SAML id. A response that names another kind's or another
 * connection's id then finds nothing, so it cannot spend that record. The
 * scope is length-prefixed, so no choice of scope and id collides with another.
 */
export const samlReplayKey = (kind: SamlReplayKind, scope: string, samlId: string): string =>
  `${kind}:${scope.length}:${scope}:${samlId}`;

/** A one-time SAML record. */
export interface SamlReplayRecord {
  /** The store key, {@link samlReplayKey} of the message's or assertion's `ID`. */
  readonly id: string;
  readonly kind: SamlReplayKind;
  /** The SSO connection the record belongs to. */
  readonly providerId: string;
  /** `RelayState` minted with an `AuthnRequest`, to match on the way back. */
  readonly relayState?: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * One-time storage for SAML ids, keyed by {@link samlReplayKey}.
 *
 * Both operations are **atomic** by contract; SAML's replay defences are only
 * as good as that atomicity:
 *
 * - {@link create} is insert-if-absent. It returns `None` — it does *not* fail
 *   — when a record with the same id already exists, and that `None` is exactly
 *   how {@link module:sso} detects a replayed assertion. Implement it as a
 *   single `INSERT ... ON CONFLICT DO NOTHING` (or an equivalent conditional
 *   put), never as a read followed by a write.
 * - {@link consume} is get-and-delete. Two concurrent callers passing the same
 *   id must not both receive the record; the loser gets `None`. Implement it as
 *   a conditional delete returning the deleted row (or a compare-and-swap), the
 *   same way `DeviceAuthorizationStore.claimApproval` does.
 *
 * Expired records may be purged lazily; {@link consume} must treat an expired
 * record as absent.
 */
export class SamlReplayStore extends Context.Service<
  SamlReplayStore,
  {
    /** Insert if absent. `null` means the id was already recorded (a replay). */
    readonly create: (
      record: SamlReplayRecord,
    ) => Effect.Effect<Option.Option<SamlReplayRecord>, AuthError>;
    /** Atomically fetch and delete. `null` when unknown or expired. */
    readonly consume: (id: string) => Effect.Effect<Option.Option<SamlReplayRecord>, AuthError>;
  }
>()("@effect-auth/SamlReplayStore") {}

/**
 * In-memory {@link SamlReplayStore}, backed by a `MutableHashMap`. Single-process only —
 * good for tests and single-instance deployments; behind a load balancer use a
 * shared store so a replay can't simply land on another instance.
 *
 * Atomicity holds trivially here: JavaScript's single-threaded execution makes
 * each `Effect.sync` body indivisible.
 */
export const memorySamlReplayStore = (
  records: MutableHashMap.MutableHashMap<string, SamlReplayRecord> = MutableHashMap.empty(),
): typeof SamlReplayStore.Service => {
  const prune = amortizedPrune(records);
  return {
    create: (record) =>
      Effect.flatMap(DateTime.now, (now) =>
        Effect.sync(() => {
          // Every unauthenticated sign-in adds a record; expired ones go once
          // the map has doubled, so it stays bounded by its live records.
          prune((stored) => DateTime.isGreaterThan(now, stored.expiresAt));
          const existing = MutableHashMap.get(records, record.id);
          if (
            Option.exists(existing, (stored) => DateTime.isLessThanOrEqualTo(now, stored.expiresAt))
          )
            return Option.none();
          MutableHashMap.set(records, record.id, record);
          return Option.some(record);
        }),
      ),
    consume: (id) =>
      Effect.flatMap(DateTime.now, (now) =>
        Effect.sync(() => {
          const existing = MutableHashMap.get(records, id);
          if (Option.isSome(existing)) MutableHashMap.remove(records, id);
          return Option.filter(existing, (stored) =>
            DateTime.isLessThanOrEqualTo(now, stored.expiresAt),
          );
        }),
      ),
  };
};
