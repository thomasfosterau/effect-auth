/**
 * The {@link SamlVerifier} implementation: `@node-saml/node-saml` wrapped in an
 * Effect service, plus the checks node-saml deliberately leaves to its caller.
 *
 * @module saml/verifier
 */
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as String from "effect/String";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import { Base64 } from "effect/encoding";
import { inflateRawSync } from "node:zlib";
import { SAML, ValidateInResponseTo, generateServiceProviderMetadata } from "@node-saml/node-saml";
import type { Profile } from "@node-saml/node-saml";
import {
  SamlError,
  SamlVerifier,
  defaultClockSkewMs,
  defaultSignatureAlgorithms,
  logoutRequestMaxAgeMs,
  type SamlAssertion,
  type SamlAuthnRequest,
  type SamlAuthnRequestInput,
  type SamlLogoutMessage,
  type SamlLogoutRequest,
  type SamlLogoutRequestInput,
  type SamlLogoutResponseInput,
  type SamlLogoutVerifyInput,
  type SamlMetadataInput,
  type SamlSignatureAlgorithm,
  type SamlSpSigning,
  type SamlVerifyInput,
} from "../Saml.ts";
import { readRoot, wellFormedProblem } from "./WellFormed.ts";
import { decodeMillis } from "../Lifetime.ts";

/** The emailAddress NameID format, the sensible default for a B2B SP. */
export const EMAIL_NAMEID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

/** What an absent `NameID/@Format` means (SAML 2.0 core, section 8.3). */
const UNSPECIFIED_NAMEID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

/**
 * node-saml requires an `idpCert` on every `SAML` instance, including one built
 * only to generate an unsigned `AuthnRequest` — a path that never touches it.
 * Rather than make callers thread certificates into a code path that ignores
 * them, request-only instances get this placeholder. It is never used to make a
 * trust decision: {@link verify} always builds its own instance from the real,
 * pinned certificates.
 */
const REQUEST_ONLY_IDP_CERT = "request-generation-only";

const fail = (message: string, cause?: unknown): Effect.Effect<never, SamlError> =>
  Effect.fail(new SamlError({ message, ...(cause !== undefined && { cause }) }));

const messageOf = (cause: unknown): string =>
  Predicate.isError(cause) ? cause.message : globalThis.String(cause);

// -----------------------------------------------------------------------------
// Pre-flight checks on the raw document
// -----------------------------------------------------------------------------
//
// These three run against the decoded XML *before* it reaches node-saml, using
// string scans rather than a DOM. That is a deliberate trade: every one of them
// is a *conservative* check — it scans the whole document and rejects if
// anything anywhere fails, including inside unsigned decoy elements an attacker
// controls. The worst an attacker gets from that breadth is a rejected login;
// the alternative (parsing, then trusting the parse to tell signed content from
// unsigned) is the exact confusion these CVEs are made of. It also keeps this
// package's dependency surface to node-saml alone.

/**
 * The XML text of a base64 form field. IdPs may line-wrap the base64, so
 * whitespace is dropped before decoding.
 */
const decodeFormField = (
  field: "SAMLResponse" | "SAMLRequest",
  value: string,
): Effect.Effect<string, SamlError> =>
  Effect.fromResult(Base64.decodeString(value.replace(/\s+/gu, ""))).pipe(
    Effect.mapError((cause) => new SamlError({ message: `${field} is not valid base64`, cause })),
  );

/** Elements whose presence means "encrypted", which this version does not support. */
const ENCRYPTED_ELEMENT = /<[A-Za-z0-9_.-]*:?Encrypted(Assertion|ID|Attribute)\b/;

/** Collect the `Algorithm` of every element with the given local name. */
const algorithmsOf = (xml: string, localName: string): ReadonlyArray<string> => {
  const element = new RegExp(`<[A-Za-z0-9_.-]*:?${localName}\\b[^>]*>`, "g");
  return Array.map(Array.fromIterable(xml.matchAll(element)), (match) => {
    const attribute = /\bAlgorithm\s*=\s*("([^"]*)"|'([^']*)')/.exec(match[0]);
    // An element with no parsable Algorithm is recorded as "" so it fails the
    // allow-list below rather than slipping through unexamined.
    return attribute?.[2] ?? attribute?.[3] ?? "";
  });
};

/** Digest strength named by an XML-DSig algorithm URI, or `null` if unrecognised. */
const strengthOf = (uri: string): number | null => {
  const match = /sha[-_]?(1|224|256|384|512)\b/i.exec(uri);
  return match === null ? null : Number(match[1]);
};

const namedStrength: Record<SamlSignatureAlgorithm, number> = { sha1: 1, sha256: 256, sha512: 512 };

/** Why `uri` is unacceptable as a `what`, or none when it is fine. */
const algorithmProblem = (
  what: string,
  uri: string,
  allowed: ReadonlyArray<SamlSignatureAlgorithm>,
): Option.Option<string> => {
  if (/hmac/i.test(uri)) {
    return Option.some(`Refusing HMAC ${what} "${uri}": SAML signatures must be asymmetric`);
  }
  const strength = strengthOf(uri);
  if (strength === null) {
    return Option.some(`Unrecognised ${what} algorithm "${uri}"`);
  }
  return strength < Math.min(...allowed.map((name) => namedStrength[name]))
    ? Option.some(`${what} "${uri}" is weaker than the configured minimum (${allowed.join(", ")})`)
    : Option.none();
};

/**
 * Reject weak or unacceptable signature/digest methods.
 *
 * The allow-list is expressed as a *floor*: the weakest named algorithm sets
 * the minimum digest strength, so `["sha256", "sha512"]` also accepts SHA-384
 * without anyone having to enumerate every URI the IANA registry will ever
 * hold. HMAC methods are refused outright at any strength — a shared secret is
 * not an identity, and an SP that accepts one can be made to verify a signature
 * it produced itself.
 */
const checkAlgorithms = (
  xml: string,
  allowed: ReadonlyArray<SamlSignatureAlgorithm>,
): Effect.Effect<void, SamlError> => {
  // The first offending method, in document order, signature methods first.
  const methods = Array.flatMap(["SignatureMethod", "DigestMethod"], (localName) =>
    Array.map(algorithmsOf(xml, localName), (uri) => ({ localName, uri })),
  );
  return Option.match(
    Array.findFirst(methods, ({ localName, uri }) => algorithmProblem(localName, uri, allowed)),
    { onNone: () => Effect.void, onSome: (message) => fail(message) },
  );
};

// -----------------------------------------------------------------------------
// Reading the verified assertion
// -----------------------------------------------------------------------------

/** An element's attributes, as xml2js puts them under `$`. */
type XmlAttributes = Readonly<Record<string, string | undefined>>;

/** What xml2js puts under an element name: text, a child element, or a list of either. */
type XmlValue = string | XmlNode | ReadonlyArray<XmlValue>;

interface XmlNode {
  readonly $?: XmlAttributes;
  readonly [name: string]: XmlValue | XmlAttributes | undefined;
}

// xml2js output: element names mapping to text, child elements or lists of
// them, and attributes under `$`.
const isXmlNode = (value: XmlValue | XmlAttributes | undefined): value is XmlNode =>
  Predicate.isObject(value);

/** node-saml's parse of the verified assertion, which it types loosely. */
const isParsedXml = (value: unknown): value is XmlNode => Predicate.isObject(value);

/** Text-only elements (and stray nested lists) carry no attributes or children. */
const emptyNode: XmlNode = {};

const asNode = (value: XmlValue): XmlNode => (isXmlNode(value) ? value : emptyNode);

const children = (node: XmlNode | undefined, name: string): ReadonlyArray<XmlNode> => {
  const value = node?.[name];
  return globalThis.Array.isArray(value) ? Array.map(value, asNode) : [];
};

/**
 * xml2js arrays every element except the document root (`explicitRoot`), so a
 * lookup has to cope with both shapes.
 */
const firstChild = (node: XmlNode | undefined, name: string): XmlNode | undefined => {
  const value = node?.[name];
  if (globalThis.Array.isArray(value)) {
    return Option.getOrUndefined(Option.map(Array.head(value), asNode));
  }
  return isXmlNode(value) ? value : undefined;
};

/** Attribute names IdPs commonly use for an email address. */
const EMAIL_KEYS = [
  "email",
  "emailAddress",
  "mail",
  "urn:oid:0.9.2342.19200300.100.1.3",
  "urn:oid:1.2.840.113549.1.9.1",
  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];

/** Attribute names IdPs commonly use for a display name. */
const NAME_KEYS = [
  "displayName",
  "name",
  "cn",
  "urn:oid:2.16.840.1.113730.3.1.241",
  "urn:oid:2.5.4.3",
  "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
  "http://schemas.microsoft.com/identity/claims/displayname",
];

/** Narrow node-saml's loose attribute bag to strings and string arrays. */
type AttributeValue = string | ReadonlyArray<string>;

const isAttributeValue = <A>(value: A): value is A & AttributeValue =>
  Predicate.isString(value) || (globalThis.Array.isArray(value) && value.every(Predicate.isString));

/** Narrow node-saml's loose `attributes` bag to strings and string arrays. */
const normalizeAttributes = (profile: Profile): Readonly<Record<string, AttributeValue>> => {
  const raw = profile["attributes"];
  return Predicate.isObject(raw) ? Record.filter(raw, isAttributeValue) : {};
};

/** The value itself, or an array's first element, when it is a non-empty string. */
const firstNonEmpty = (value: AttributeValue | undefined): Option.Option<string> =>
  Option.filter(
    Option.fromUndefinedOr(Predicate.isString(value) ? value : value?.[0]),
    String.isNonEmpty,
  );

/**
 * The email claim: the first source that carries one, which must name exactly
 * one address. An attribute with several distinct addresses is refused rather
 * than resolved to whichever the IdP listed first.
 */
const singleEmail = (
  sources: ReadonlyArray<AttributeValue | undefined>,
): Effect.Effect<Option.Option<string>, SamlError> => {
  const values = Array.findFirst(sources, (source) => {
    const present = Array.dedupe(
      Array.filter(Predicate.isString(source) ? [source] : (source ?? []), String.isNonEmpty),
    );
    return Array.isReadonlyArrayNonEmpty(present) ? Option.some(present) : Option.none();
  });
  if (Option.isNone(values)) return Effect.succeedNone;
  return values.value.length === 1
    ? Effect.succeedSome(Array.headNonEmpty(values.value))
    : fail("SAML assertion carries more than one email address");
};

const pick = (
  attributes: Readonly<Record<string, AttributeValue>>,
  keys: ReadonlyArray<string>,
): string | undefined =>
  Option.getOrUndefined(Array.findFirst(keys, (key) => firstNonEmpty(attributes[key])));

/** An `xs:dateTime` that names its zone: `Z` or a `±hh:mm` offset. */
const zonedInstant = /(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * Read a SAML instant attribute as epoch millis. SAML requires UTC
 * (`xs:dateTime` with a zone), so an instant with no zone is rejected rather
 * than read as the server's local time, and so is one that does not parse.
 * An absent attribute is `None`.
 */
const parseInstant = (
  value: string | undefined,
  what: string,
): Effect.Effect<Option.Option<number>, SamlError> => {
  if (value === undefined) return Effect.succeedNone;
  if (!zonedInstant.test(value)) {
    return fail(`SAML ${what} "${value}" has no time zone; SAML instants must be UTC`);
  }
  return Option.match(DateTime.make(value), {
    onNone: () => fail(`SAML ${what} "${value}" is not a valid instant`),
    onSome: (instant) => Effect.succeedSome(DateTime.toEpochMillis(instant)),
  });
};

/**
 * The `SubjectConfirmationData` node-saml leaves for us to police.
 *
 * With `validateInResponseTo: never` — the setting this package uses, because
 * one-time-use is the SSO service's job, not a cache inside a short-lived
 * verifier — node-saml skips the subject-confirmation block wholesale. That
 * block is where `Recipient` lives, so bearer-assertion delivery to the right
 * SP would otherwise go unchecked. Everything read here comes out of the
 * *verified* assertion, so an attacker cannot rewrite it.
 */
interface SubjectConfirmation {
  readonly recipient: string;
  readonly inResponseTo?: string;
  readonly notOnOrAfter: number;
}

/** The Web Browser SSO profile's confirmation method: whoever presents the assertion. */
const BEARER_METHOD = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/**
 * The first bearer `SubjectConfirmation`'s data, which must name a
 * `Recipient` and a `NotOnOrAfter` (SAML 2.0 profiles, section 4.1.4.2): an
 * assertion without them could be presented at any SP that shares the
 * audience, for as long as its `Conditions` allow.
 */
const readSubjectConfirmation = (
  assertion: XmlNode,
): Effect.Effect<SubjectConfirmation, SamlError> =>
  Effect.gen(function* () {
    const subject = firstChild(assertion, "Subject");
    const bearer = Array.findFirst(
      children(subject, "SubjectConfirmation"),
      (confirmation) => confirmation.$?.["Method"] === BEARER_METHOD,
    );
    if (Option.isNone(bearer)) {
      return yield* fail("SAML assertion has no bearer SubjectConfirmation");
    }
    const data = firstChild(bearer.value, "SubjectConfirmationData")?.$ ?? {};
    const recipient = data["Recipient"];
    if (recipient === undefined || recipient === "") {
      return yield* fail("SAML subject confirmation names no Recipient");
    }
    const notOnOrAfter = yield* parseInstant(
      data["NotOnOrAfter"],
      "SubjectConfirmationData NotOnOrAfter",
    );
    if (Option.isNone(notOnOrAfter)) {
      return yield* fail("SAML subject confirmation has no NotOnOrAfter");
    }

    return {
      recipient,
      ...(data["InResponseTo"] !== undefined && { inResponseTo: data["InResponseTo"] }),
      notOnOrAfter: notOnOrAfter.value,
    };
  });

// -----------------------------------------------------------------------------
// The service
// -----------------------------------------------------------------------------

/**
 * Read the subject confirmation and check it: its `Recipient` must be this
 * SP's ACS URL, and its `NotOnOrAfter` must not have passed (allowing
 * `clockSkewMs`).
 */
const checkSubjectConfirmation = (
  assertion: XmlNode,
  acsUrl: string,
  clockSkewMs: number,
): Effect.Effect<SubjectConfirmation, SamlError> =>
  Effect.gen(function* () {
    const confirmation = yield* readSubjectConfirmation(assertion);
    if (confirmation.recipient !== acsUrl) {
      return yield* fail(
        `SAML assertion was issued for "${confirmation.recipient}", not this SP's ACS URL`,
      );
    }
    if ((yield* Clock.currentTimeMillis) - clockSkewMs >= confirmation.notOnOrAfter) {
      return yield* fail("SAML subject confirmation has expired");
    }

    return confirmation;
  });

/** The root element's own attributes, as {@link readRoot} reads them. */
type RootAttributes = Readonly<Record<string, string>>;

/**
 * `Destination` sits on the Response element, which is only authenticated
 * when the whole response is signed. The root `Response` must carry it
 * (SAML 2.0 bindings, section 3.5.5.2, requires it on a signed message, and
 * every mainstream IdP sends it on all of them), and every `Destination`
 * anywhere in the document, decoys included, must equal the ACS URL.
 */
const checkDestination = (
  xml: string,
  root: RootAttributes,
  acsUrl: string,
): Effect.Effect<void, SamlError> => {
  if ((root["Destination"] ?? "") === "") return fail("SAML Response names no Destination");
  const foreignDestination = Array.findFirst(
    Array.fromIterable(xml.matchAll(/\bDestination\s*=\s*("([^"]*)"|'([^']*)')/g)),
    (match) => {
      const destination = match[2] ?? match[3] ?? "";
      return destination !== "" && destination !== acsUrl
        ? Option.some(destination)
        : Option.none();
    },
  );
  return Option.isSome(foreignDestination)
    ? fail(`SAML response Destination "${foreignDestination.value}" is not this SP's ACS URL`)
    : Effect.void;
};

/**
 * Every non-empty `InResponseTo` in the decoded document, read from the raw
 * XML rather than from node-saml's profile. The Response element's attribute
 * is not covered by an assertion-only signature, and node-saml 5.2 stopped
 * reporting it (`profile.inResponseTo` became the signed value), so a
 * rewritten attribute would otherwise go unnoticed. Conservative like the
 * pre-flight scans: decoys anywhere in the document count.
 */
const documentInResponseTo = (xml: string): ReadonlyArray<string> =>
  Array.dedupe(
    Array.filter(
      Array.map(
        Array.fromIterable(xml.matchAll(/\bInResponseTo\s*=\s*("([^"]*)"|'([^']*)')/g)),
        (match) => match[2] ?? match[3] ?? "",
      ),
      (value) => value !== "",
    ),
  );

/** Decode the response and run every check that needs no parser, before node-saml sees it. */
const preflight = (input: SamlVerifyInput): Effect.Effect<string, SamlError> =>
  Effect.gen(function* () {
    const xml = yield* decodeFormField("SAMLResponse", input.samlResponse);
    if (!xml.includes("<")) {
      return yield* fail("SAMLResponse did not decode to XML");
    }
    // node-saml's parser recovers from each error in superlinear time, on an
    // unauthenticated route, so nothing malformed reaches it.
    const malformed = wellFormedProblem(xml);
    if (Option.isSome(malformed)) return yield* fail(malformed.value);
    if (ENCRYPTED_ELEMENT.test(xml)) {
      return yield* fail(
        "Encrypted SAML assertions are not supported in this version — configure the IdP for signed, unencrypted assertions over TLS",
      );
    }
    yield* checkAlgorithms(xml, input.allowedSignatureAlgorithms ?? defaultSignatureAlgorithms);

    return xml;
  });

const noCertificate = fail("No IdP certificate configured: there is nothing to verify against");

const readClockSkew = (
  input: Pick<SamlVerifyInput, "clockSkew">,
): Effect.Effect<number, SamlError> =>
  decodeMillis(input.clockSkew ?? defaultClockSkewMs).pipe(
    Option.filter((ms) => ms >= 0),
    Option.match({
      onNone: () =>
        fail(
          "clockSkew must be a finite duration, 0 or more (node-saml reads -1 as 'skip checks')",
        ),
      onSome: Effect.succeed,
    }),
  );

const verify = (input: SamlVerifyInput): Effect.Effect<SamlAssertion, SamlError> =>
  Effect.gen(function* () {
    if (Array.isReadonlyArrayEmpty(input.idpCertificates)) {
      return yield* noCertificate;
    }
    const clockSkewMs = yield* readClockSkew(input);

    const xml = yield* preflight(input);
    const read = readRoot(xml);
    if (Result.isFailure(read)) return yield* fail(read.failure);
    const root = read.success.attributes;

    // `wantAssertionsSigned: false` is only tenable when the enclosing Response
    // is signed instead; otherwise nothing in the document is authenticated.
    const wantAssertionsSigned = input.wantAssertionsSigned ?? true;
    const wantAuthnResponseSigned = input.wantAuthnResponseSigned ?? !wantAssertionsSigned;

    const saml = yield* Effect.try({
      try: () =>
        new SAML({
          // Pinned certificates only. node-saml verifies against exactly these;
          // a `KeyInfo` embedded in the document is never consulted.
          idpCert: [...input.idpCertificates],
          idpIssuer: input.idpEntityId,
          issuer: input.spEntityId,
          audience: input.spEntityId,
          callbackUrl: input.acsUrl,
          acceptedClockSkewMs: clockSkewMs,
          wantAssertionsSigned,
          wantAuthnResponseSigned,
          // One-time use is enforced by the SSO service against a shared store;
          // node-saml's in-process cache would be both redundant and, behind a
          // load balancer, wrong.
          validateInResponseTo: ValidateInResponseTo.never,
          identifierFormat: null,
          disableRequestedAuthnContext: true,
        }),
      catch: (cause) =>
        new SamlError({ message: `Invalid SAML configuration: ${messageOf(cause)}`, cause }),
    });

    const profile = yield* Effect.tryPromise({
      try: async (): Promise<Profile | null> =>
        (
          await saml.validatePostResponseAsync({
            SAMLResponse: input.samlResponse,
          })
        ).profile,
      catch: (cause) =>
        new SamlError({ message: `SAML response rejected: ${messageOf(cause)}`, cause }),
    });
    if (profile === null) {
      return yield* fail("SAML response carried no assertion");
    }

    if (profile.getAssertion === undefined) {
      return yield* fail("SAML response carried no verified assertion");
    }
    // node-saml builds `getAssertion()` from xml2js's parse of the verified assertion.
    const verified = profile.getAssertion();
    const assertion = isParsedXml(verified) ? firstChild(verified, "Assertion") : undefined;
    if (assertion === undefined) {
      return yield* fail("Verified SAML content contained no Assertion");
    }

    const id = assertion.$?.["ID"];
    if (id === undefined || id === "") {
      return yield* fail("SAML assertion has no ID, so it cannot be spent one time only");
    }
    if (profile.issuer !== input.idpEntityId) {
      return yield* fail(
        `SAML issuer "${profile.issuer}" does not match the expected "${input.idpEntityId}"`,
      );
    }

    const confirmation = yield* checkSubjectConfirmation(assertion, input.acsUrl, clockSkewMs);
    yield* checkDestination(xml, root, input.acsUrl);

    // Take `InResponseTo` only from signed content, and reject a document
    // whose `InResponseTo` values disagree, with the signed one or among
    // themselves. The values come from the raw XML, never from node-saml's
    // profile, whose `inResponseTo` changed meaning in 5.2. The Response
    // attribute counts only when the Response signature is required (and so
    // verified): otherwise anyone can wrap a signed assertion that names no
    // request in a Response naming one they minted, and pass it off as an
    // answer to that request. Such an assertion reads as unsolicited. It is
    // read from the root tag alone: a comment is no part of what is signed, so
    // one that spells the attribute can be added to a signed Response.
    const documentValues = documentInResponseTo(xml);
    const signedValues = confirmation.inResponseTo === undefined ? [] : [confirmation.inResponseTo];
    if (Array.dedupe([...signedValues, ...documentValues]).length > 1) {
      return yield* fail("SAML response InResponseTo disagrees with the signed assertion");
    }
    const responseInResponseTo = wantAuthnResponseSigned ? root["InResponseTo"] : undefined;
    const inResponseTo = confirmation.inResponseTo ?? (responseInResponseTo || undefined);
    if (input.expectedInResponseTo !== undefined && inResponseTo !== input.expectedInResponseTo) {
      return yield* fail("SAML response does not answer the expected AuthnRequest");
    }

    const attributes = normalizeAttributes(profile);
    // An emailAddress-format NameID *is* the email claim; plenty of IdPs send
    // nothing else. It is inside the signature either way.
    const nameIdEmail =
      profile.nameIDFormat?.endsWith(":emailAddress") && profile.nameID.includes("@")
        ? profile.nameID
        : undefined;
    const claimedEmail = yield* singleEmail([
      // node-saml copies these onto the profile as whatever the XML held.
      isAttributeValue(profile.email) ? profile.email : undefined,
      isAttributeValue(profile.mail) ? profile.mail : undefined,
      ...Array.map(EMAIL_KEYS, (key) => attributes[key]),
    ]);
    const email = Option.orElse(claimedEmail, () => Option.fromUndefinedOr(nameIdEmail));
    const displayName = pick(attributes, NAME_KEYS);
    const conditionsNotOnOrAfter = yield* parseInstant(
      firstChild(assertion, "Conditions")?.$?.["NotOnOrAfter"],
      "Conditions NotOnOrAfter",
    );
    const notOnOrAfter = Option.getOrElse(conditionsNotOnOrAfter, () => confirmation.notOnOrAfter);

    return {
      id,
      issuer: profile.issuer,
      nameId: profile.nameID,
      ...(profile.nameIDFormat !== undefined && { nameIdFormat: profile.nameIDFormat }),
      ...(profile.nameQualifier !== undefined && { nameQualifier: profile.nameQualifier }),
      ...(profile.spNameQualifier !== undefined && { spNameQualifier: profile.spNameQualifier }),
      ...(Option.isSome(email) && { email: email.value }),
      ...(displayName !== undefined && { displayName }),
      attributes,
      ...(profile.sessionIndex !== undefined && { sessionIndex: profile.sessionIndex }),
      ...(inResponseTo !== undefined && { inResponseTo }),
      notOnOrAfter,
      ...(input.relayState !== undefined && { relayState: input.relayState }),
    } satisfies SamlAssertion;
  });

/** node-saml's options for signing what it sends: RSA-SHA256. */
const signingOptions = (signing: SamlSpSigning) => ({
  privateKey: Redacted.value(signing.privateKey),
  signatureAlgorithm: "sha256" as const,
});

const buildAuthnRequest = (
  input: SamlAuthnRequestInput,
): Effect.Effect<SamlAuthnRequest, SamlError> =>
  Effect.tryPromise({
    try: async (): Promise<SamlAuthnRequest> => {
      const saml = new SAML({
        idpCert: REQUEST_ONLY_IDP_CERT,
        issuer: input.spEntityId,
        callbackUrl: input.acsUrl,
        entryPoint: input.ssoUrl,
        identifierFormat: input.nameIdFormat ?? EMAIL_NAMEID_FORMAT,
        forceAuthn: input.forceAuthn ?? false,
        // Leave the authentication method to the IdP: an SP that demands
        // PasswordProtectedTransport quietly forbids the IdP's stronger
        // factors, which is the opposite of what an SSO deployment wants.
        disableRequestedAuthnContext: true,
        // The caller minted this id and has already persisted it; node-saml
        // must stamp that exact value so the response can be matched to it.
        generateUniqueId: () => input.requestId,
        ...(input.signing !== undefined && signingOptions(input.signing)),
      });
      const url = await saml.getAuthorizeUrlAsync(input.relayState ?? "", undefined, {});
      return { url, requestId: input.requestId };
    },
    catch: (cause) =>
      new SamlError({ message: `Failed to build AuthnRequest: ${messageOf(cause)}`, cause }),
  });

const spMetadataXml = (input: SamlMetadataInput): Effect.Effect<string, SamlError> =>
  Effect.try({
    try: () =>
      generateServiceProviderMetadata({
        issuer: input.spEntityId,
        callbackUrl: input.acsUrl,
        identifierFormat: input.nameIdFormat ?? EMAIL_NAMEID_FORMAT,
        wantAssertionsSigned: input.wantAssertionsSigned ?? true,
        ...(input.signing !== undefined && {
          ...signingOptions(input.signing),
          publicCerts: input.signing.certificate,
        }),
        ...(input.sloUrl !== undefined && { logoutCallbackUrl: input.sloUrl }),
      }),
    catch: (cause) =>
      new SamlError({ message: `Failed to render SP metadata: ${messageOf(cause)}`, cause }),
  });

// -----------------------------------------------------------------------------
// Single logout
// -----------------------------------------------------------------------------

const notDeflated = (cause: unknown): SamlError =>
  new SamlError({ message: "SAMLRequest is not valid deflated base64", cause });

/** The most XML a `SAMLRequest` may inflate to. */
const MAX_INFLATED_BYTES = 256 * 1024;

/** The query parameters the HTTP-Redirect signature covers, in the order it covers them. */
const SIGNED_PARAMETERS = ["SAMLRequest", "RelayState", "SigAlg"] as const;

/** A `LogoutRequest` taken off its binding: its XML, and how node-saml verifies its signature. */
interface UnpackedLogoutRequest {
  readonly xml: string;
  readonly relayState: Option.Option<string>;
  readonly validate: (saml: SAML) => Promise<{ readonly profile: Profile | null }>;
}

/**
 * The raw `name=value` token of each SAML parameter in a query string. One
 * that appears twice is refused: the signature covers one of them, and
 * nothing says which. Other parameters are not signed, so they are ignored.
 */
const samlParameters = (
  query: string,
): Effect.Effect<(name: string) => Option.Option<string>, SamlError> => {
  const tokens = query.split("&");
  const named = (name: string) => Array.filter(tokens, (token) => token.split("=", 1)[0] === name);
  const repeated = Array.findFirst(
    [...SIGNED_PARAMETERS, "Signature"],
    (name) => named(name).length > 1,
  );
  return Option.isSome(repeated)
    ? fail(`SAML logout query has more than one ${repeated.value}`)
    : Effect.succeed((name: string) => Array.head(named(name)));
};

/** A raw query token's value, percent-decoded. */
const tokenValue = (token: string): string =>
  Option.getOrElse(Array.head(Array.fromIterable(new URLSearchParams(token).values())), () => "");

/**
 * The HTTP-Redirect binding. node-saml accepts a message with no `Signature`,
 * inflates without a limit and (before 5.2) finds the signed parameters by
 * searching the query, so it is handed a query rebuilt from the exact tokens,
 * once all of them are known to be there.
 */
const unpackRedirect = (
  query: string,
  allowed: ReadonlyArray<SamlSignatureAlgorithm>,
): Effect.Effect<UnpackedLogoutRequest, SamlError> =>
  Effect.gen(function* () {
    const parameter = yield* samlParameters(query);
    const required = Option.all({
      request: parameter("SAMLRequest"),
      algorithm: parameter("SigAlg"),
      signature: parameter("Signature"),
    });
    if (Option.isNone(required)) {
      return yield* fail("SAML LogoutRequest is not signed");
    }
    const { algorithm, request, signature } = required.value;
    const problem = algorithmProblem("SigAlg", tokenValue(algorithm), allowed);
    if (Option.isSome(problem)) return yield* fail(problem.value);

    const relayToken = parameter("RelayState");
    const xml = yield* Effect.fromResult(Base64.decode(tokenValue(request))).pipe(
      Effect.mapError(notDeflated),
      Effect.flatMap((deflated) =>
        Effect.try({
          try: () =>
            inflateRawSync(deflated, { maxOutputLength: MAX_INFLATED_BYTES }).toString("utf8"),
          catch: notDeflated,
        }),
      ),
    );

    const relayState = Option.map(relayToken, tokenValue);
    return {
      xml,
      relayState,
      validate: (saml) =>
        saml.validateRedirectAsync(
          {
            SAMLRequest: tokenValue(request),
            SigAlg: tokenValue(algorithm),
            Signature: tokenValue(signature),
            ...(Option.isSome(relayState) && { RelayState: relayState.value }),
          },
          [request, ...Option.toArray(relayToken), algorithm, signature].join("&"),
        ),
    };
  });

const unpackLogoutRequest = (
  message: SamlLogoutMessage,
  allowed: ReadonlyArray<SamlSignatureAlgorithm>,
): Effect.Effect<UnpackedLogoutRequest, SamlError> =>
  message.binding === "redirect"
    ? unpackRedirect(message.query, allowed)
    : Effect.map(decodeFormField("SAMLRequest", message.samlRequest), (xml) => ({
        xml,
        relayState: Option.fromUndefinedOr(message.relayState),
        validate: (saml) => saml.validatePostRequestAsync({ SAMLRequest: message.samlRequest }),
      }));

/**
 * What node-saml leaves to its caller, read from the root element: the
 * request was sent here, recently. Answers until when it is accepted, so a
 * spent request's id need be kept no longer.
 */
const checkLogoutRoot = (
  attributes: Readonly<Record<string, string>>,
  sloUrl: string,
  clockSkewMs: number,
): Effect.Effect<number, SamlError> =>
  Effect.gen(function* () {
    if (attributes["Destination"] !== sloUrl) {
      return yield* fail(
        `SAML LogoutRequest Destination "${attributes["Destination"] ?? ""}" is not this SP's single logout URL`,
      );
    }
    const issued = yield* parseInstant(attributes["IssueInstant"], "LogoutRequest IssueInstant");
    if (Option.isNone(issued)) return yield* fail("SAML LogoutRequest has no IssueInstant");
    const now = yield* Clock.currentTimeMillis;
    if (issued.value > now + clockSkewMs) {
      return yield* fail("SAML LogoutRequest was issued in the future");
    }
    const notOnOrAfter = yield* parseInstant(
      attributes["NotOnOrAfter"],
      "LogoutRequest NotOnOrAfter",
    );

    const acceptedUntil =
      Math.min(
        issued.value + logoutRequestMaxAgeMs,
        Option.getOrElse(notOnOrAfter, () => Infinity),
      ) + clockSkewMs;
    return now >= acceptedUntil ? yield* fail("SAML LogoutRequest has expired") : acceptedUntil;
  });

const verifyLogoutRequest = (
  input: SamlLogoutVerifyInput,
): Effect.Effect<SamlLogoutRequest, SamlError> =>
  Effect.gen(function* () {
    if (Array.isReadonlyArrayEmpty(input.idpCertificates)) return yield* noCertificate;
    const clockSkewMs = yield* readClockSkew(input);
    const allowed = input.allowedSignatureAlgorithms ?? defaultSignatureAlgorithms;
    const { relayState, validate, xml } = yield* unpackLogoutRequest(input.message, allowed);

    // Before node-saml, whose parser must see nothing malformed.
    const root = readRoot(xml, "SessionIndex");
    if (Result.isFailure(root)) return yield* fail(root.failure);
    if (ENCRYPTED_ELEMENT.test(xml)) {
      return yield* fail("Encrypted SAML logout requests are not supported");
    }
    yield* checkAlgorithms(xml, allowed);

    const saml = yield* Effect.try({
      try: () =>
        new SAML({
          idpCert: [...input.idpCertificates],
          idpIssuer: input.idpEntityId,
          issuer: input.spEntityId,
          callbackUrl: input.sloUrl,
          acceptedClockSkewMs: clockSkewMs,
        }),
      catch: (cause) =>
        new SamlError({ message: `Invalid SAML configuration: ${messageOf(cause)}`, cause }),
    });
    const { profile } = yield* Effect.tryPromise({
      try: () => validate(saml),
      catch: (cause) =>
        new SamlError({ message: `SAML LogoutRequest rejected: ${messageOf(cause)}`, cause }),
    });
    if (profile?.ID === undefined || profile.issuer !== input.idpEntityId) {
      return yield* fail("SAML LogoutRequest is not this connection's IdP's");
    }
    const acceptedUntil = yield* checkLogoutRoot(
      root.success.attributes,
      input.sloUrl,
      clockSkewMs,
    );

    // The signature covers the whole root element, so its direct children are
    // signed. node-saml reports only the first `SessionIndex`; one that is
    // empty must not widen the logout to every session.
    const sessionIndexes = root.success.texts;
    if (sessionIndexes.includes("") || root.success.attributes["ID"] !== profile.ID) {
      return yield* fail("SAML LogoutRequest names an empty SessionIndex or another ID");
    }

    return {
      id: profile.ID,
      issuer: profile.issuer,
      nameId: profile.nameID,
      sessionIndexes,
      acceptedUntil,
      ...(Option.isSome(relayState) && { relayState: relayState.value }),
    } satisfies SamlLogoutRequest;
  });

/** node-saml, set to send this SP's signed logout messages to `sloUrl`. */
const logoutSender = (input: {
  readonly sloUrl: string;
  readonly spEntityId: string;
  readonly signing: SamlSpSigning;
}): SAML =>
  new SAML({
    idpCert: REQUEST_ONLY_IDP_CERT,
    issuer: input.spEntityId,
    callbackUrl: input.sloUrl,
    entryPoint: input.sloUrl,
    logoutUrl: input.sloUrl,
    ...signingOptions(input.signing),
  });

const buildLogoutResponse = (input: SamlLogoutResponseInput): Effect.Effect<string, SamlError> =>
  Effect.tryPromise({
    try: () =>
      logoutSender(input).getLogoutResponseUrlAsync(
        // Of the request, node-saml reads only the ID the response answers.
        { ID: input.inResponseTo, issuer: "", nameID: "", nameIDFormat: "" },
        input.relayState ?? "",
        {},
        true,
      ),
    catch: (cause) =>
      new SamlError({ message: `Failed to build LogoutResponse: ${messageOf(cause)}`, cause }),
  });

const buildLogoutRequest = (input: SamlLogoutRequestInput): Effect.Effect<string, SamlError> =>
  Effect.tryPromise({
    try: () =>
      logoutSender(input).getLogoutUrlAsync(
        {
          issuer: "",
          nameID: input.nameId,
          nameIDFormat: input.nameIdFormat ?? UNSPECIFIED_NAMEID_FORMAT,
          ...(input.nameQualifier !== undefined && { nameQualifier: input.nameQualifier }),
          ...(input.spNameQualifier !== undefined && { spNameQualifier: input.spNameQualifier }),
          ...(input.sessionIndex !== undefined && { sessionIndex: input.sessionIndex }),
        },
        "",
        {},
      ),
    catch: (cause) =>
      new SamlError({ message: `Failed to build LogoutRequest: ${messageOf(cause)}`, cause }),
  });

/**
 * The verifier, as a plain object. Exposed alongside {@link layer} for the rare
 * call site that wants it without an Effect context — a metadata CLI, say.
 */
export const verifier: typeof SamlVerifier.Service = {
  verify,
  buildAuthnRequest,
  spMetadataXml,
  verifyLogoutRequest,
  buildLogoutResponse,
  buildLogoutRequest,
};

/**
 * A `Layer` providing core's `SamlVerifier`. Compose it into the layer stack
 * that builds `SsoService` — together with a `SamlReplayStore` — to turn on
 * SAML connections.
 *
 * @example Wiring the SSO service
 * ```ts
 * import { Layer } from "effect";
 * import { FetchHttpClient } from "effect/http";
 * import * as Saml from "@thomasfosterau/effect-auth/saml";
 * import { SamlReplayStore, memorySamlReplayStore } from "@thomasfosterau/effect-auth/Saml";
 * import { SsoService } from "@thomasfosterau/effect-auth/Sso";
 *
 * const ssoLayer = SsoService.layer().pipe(
 *   Layer.provide([
 *     Saml.layer,
 *     Layer.succeed(SamlReplayStore)(memorySamlReplayStore()),
 *     FetchHttpClient.layer,
 *   ]),
 * );
 * ```
 */
export const layer: Layer.Layer<SamlVerifier> = Layer.succeed(SamlVerifier, verifier);
