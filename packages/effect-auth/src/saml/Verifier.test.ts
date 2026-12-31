/**
 * Security regression tests for the SAML verifier.
 *
 * Each case here reproduces a *shape* of attack that has actually been used
 * against SAML SPs — an unsigned response, a second assertion smuggled beside a
 * signed one (the samlify CVE-2025-47949 shape), a signature that verifies over
 * a decoy element carrying a duplicated `ID` (the node-saml CVE-2025-54369
 * shape), a mis-addressed or expired bearer assertion, a foreign signing key.
 * They are written against the verifier's public surface so they keep their
 * meaning if the implementation is swapped out from under them.
 *
 * Fixtures are signed in-process with a throwaway RSA key. The "certificate" is
 * an SPKI public-key PEM rather than an X.509 certificate: node-saml normalises
 * any PEM label, and xml-crypto hands the value straight to
 * `crypto.createVerify().verify()`, which reads a public key out of either. It
 * keeps the fixtures to `node:crypto` with no certificate-authoring dependency,
 * and exercises exactly the code path a real certificate would.
 */
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Equal from "effect/Equal";
import { generateKeyPairSync } from "node:crypto";
import { SignedXml } from "xml-crypto";
import { SamlError, type SamlVerifyInput } from "../Saml.ts";
import { FUZZ_TIMEOUT_MS, failingSeeds } from "../testing/Fuzz.ts";
import { verifier } from "./index.ts";

const IDP = "https://idp.acme.test/metadata";
const SP = "https://app.test/saml/metadata";
const ACS = "https://app.test/api/auth/sso/saml/acs";
const SSO_URL = "https://idp.acme.test/sso";
const REQUEST_ID = "_req00000000000000000000000000000001";

const keyPair = () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    publicPem: publicKey.export({ type: "spki", format: "pem" }),
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }),
  };
};

const trusted = keyPair();
const foreign = keyPair();

const iso = (offsetMs: number): string =>
  DateTime.toDateUtc(DateTime.add(DateTime.nowUnsafe(), { milliseconds: offsetMs })).toISOString();

interface ResponseOptions {
  readonly audience?: string;
  readonly recipient?: string;
  readonly destination?: string;
  readonly issuer?: string;
  readonly notOnOrAfter?: string;
  readonly notBefore?: string;
  readonly inResponseTo?: string;
  readonly assertionId?: string;
  readonly nameId?: string;
}

/** One `<saml:Assertion>`, with every field a test might want to poison. */
const assertionXml = (
  responseOptions: ResponseOptions = {},
): string => `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${responseOptions.assertionId ?? "_assertion0000000000000000000001"}" Version="2.0" IssueInstant="${iso(-1000)}">
    <saml:Issuer>${responseOptions.issuer ?? IDP}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${responseOptions.nameId ?? "worker@acme.test"}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="${responseOptions.notOnOrAfter ?? iso(5 * 60_000)}" Recipient="${responseOptions.recipient ?? ACS}" InResponseTo="${responseOptions.inResponseTo ?? REQUEST_ID}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="${responseOptions.notBefore ?? iso(-60_000)}" NotOnOrAfter="${responseOptions.notOnOrAfter ?? iso(5 * 60_000)}">
      <saml:AudienceRestriction><saml:Audience>${responseOptions.audience ?? SP}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="${iso(-1000)}" SessionIndex="_session0001">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="displayName"><saml:AttributeValue>Worker Bee</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups"><saml:AttributeValue>eng</saml:AttributeValue><saml:AttributeValue>oncall</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>`;

const responseXml = (body: string, responseOptions: ResponseOptions = {}): string =>
  `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response00000000000000000000001" Version="2.0" IssueInstant="${iso(-1000)}" Destination="${responseOptions.destination ?? ACS}" InResponseTo="${responseOptions.inResponseTo ?? REQUEST_ID}">
  <saml:Issuer>${responseOptions.issuer ?? IDP}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  ${body}
</samlp:Response>`;

const SIG_ALG = {
  sha256: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  sha1: "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
} as const;
const DIGEST_ALG = {
  sha256: "http://www.w3.org/2001/04/xmlenc#sha256",
  sha1: "http://www.w3.org/2000/09/xmldsig#sha1",
} as const;

/** Sign the element the xpath selects, enveloping the signature inside it. */
const sign = (
  xml: string,
  xpath: string,
  options: { readonly privateKey?: string; readonly alg?: "sha256" | "sha1" } = {},
): string => {
  const alg = options.alg ?? "sha256";
  const sig = new SignedXml({
    privateKey: options.privateKey ?? trusted.privatePem,
    signatureAlgorithm: SIG_ALG[alg],
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
  });
  sig.addReference({
    xpath,
    transforms: [
      "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
      "http://www.w3.org/2001/10/xml-exc-c14n#",
    ],
    digestAlgorithm: DIGEST_ALG[alg],
  });
  sig.computeSignature(xml, { location: { reference: xpath, action: "append" } });
  return sig.getSignedXml();
};

const ASSERTION_XPATH = "//*[local-name(.)='Assertion']";

/** A well-formed, correctly signed response — the control for every test. */
const validResponse = (responseOptions: ResponseOptions = {}): string =>
  sign(responseXml(assertionXml(responseOptions), responseOptions), ASSERTION_XPATH);

const encode = (xml: string): string => Buffer.from(xml, "utf8").toString("base64");

const input = (xml: string, overrides: Partial<SamlVerifyInput> = {}): SamlVerifyInput => ({
  samlResponse: encode(xml),
  idpCertificates: [trusted.publicPem],
  idpEntityId: IDP,
  spEntityId: SP,
  acsUrl: ACS,
  ...overrides,
});

const run = <A>(effect: Effect.Effect<A, SamlError>) => effect;
const flip = (xml: string, overrides: Partial<SamlVerifyInput> = {}): Promise<SamlError> =>
  Effect.runPromise(Effect.flip(verifier.verify(input(xml, overrides))));

/** A valid response whose assertion carries an `email` attribute with these values. */
const withEmailValues = (...values: ReadonlyArray<string>): string =>
  sign(
    responseXml(
      assertionXml().replace(
        "</saml:AttributeStatement>",
        `<saml:Attribute Name="email">${values.map((value) => `<saml:AttributeValue>${value}</saml:AttributeValue>`).join("")}</saml:Attribute></saml:AttributeStatement>`,
      ),
    ),
    ASSERTION_XPATH,
  );

describe("SamlVerifier.verify — happy path", () => {
  it.effect("accepts a SAMLResponse whose base64 the IdP line-wrapped", () =>
    Effect.gen(function* () {
      const wrapped = encode(validResponse()).replace(/(.{76})/gu, "$1\r\n");
      const assertion = yield* run(verifier.verify({ ...input(""), samlResponse: wrapped }));
      expect(assertion.nameId).toBe("worker@acme.test");
    }),
  );

  it.effect("accepts a correctly signed assertion and returns only signed data", () =>
    Effect.gen(function* () {
      const assertion = yield* run(verifier.verify(input(validResponse())));

      expect(assertion.issuer).toBe(IDP);
      expect(assertion.nameId).toBe("worker@acme.test");
      expect(assertion.nameIdFormat).toContain("emailAddress");
      expect(assertion.email).toBe("worker@acme.test");
      expect(assertion.displayName).toBe("Worker Bee");
      expect(assertion.attributes["groups"]).toEqual(["eng", "oncall"]);
      expect(assertion.sessionIndex).toBe("_session0001");
      expect(assertion.inResponseTo).toBe(REQUEST_ID);
      expect(assertion.id).toBe("_assertion0000000000000000000001");
      expect(assertion.notOnOrAfter).toBeGreaterThan(DateTime.toEpochMillis(yield* DateTime.now));
    }),
  );

  it.effect("reads an email attribute as one address, whether or not the IdP lists it twice", () =>
    Effect.gen(function* () {
      const once = yield* run(verifier.verify(input(withEmailValues("ada@acme.test"))));
      expect(once.email).toBe("ada@acme.test");
      const twice = yield* run(
        verifier.verify(input(withEmailValues("ada@acme.test", "ada@acme.test"))),
      );
      expect(twice.email).toBe("ada@acme.test");
    }),
  );

  it.effect("refuses an email attribute naming more than one address", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(withEmailValues("ada@acme.test", "eve@evil.test")),
      );
      expect(err.message).toMatch(/more than one email address/);
    }),
  );

  it.effect("honours expectedInResponseTo when the caller supplies one", () =>
    Effect.gen(function* () {
      yield* run(verifier.verify(input(validResponse(), { expectedInResponseTo: REQUEST_ID })));
      const err = yield* Effect.promise(() =>
        flip(validResponse(), { expectedInResponseTo: "_someOtherRequest" }),
      );
      expect(err.message).toMatch(/does not answer the expected AuthnRequest/);
    }),
  );
});

describe("SamlVerifier.verify — signature scope", () => {
  // (a) The most basic forgery: no signature at all.
  it.effect("rejects an unsigned response", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() => flip(responseXml(assertionXml())));
      expect(err).toBeInstanceOf(SamlError);
      expect(err.message).toMatch(/signature/i);
    }),
  );

  // (b) samlify CVE-2025-47949 shape: a signed assertion the SP is meant to
  // trust, plus an unsigned one the SP is meant to read. Any response with more
  // than one assertion is invalid, so there is nothing to get confused about.
  it.effect("rejects a second, unsigned assertion smuggled beside a signed one", () =>
    Effect.gen(function* () {
      const signed = sign(responseXml(assertionXml()), ASSERTION_XPATH);
      const forged = assertionXml({
        assertionId: "_assertion0000000000000000000002",
        nameId: "admin@acme.test",
      });
      // Splice the decoy in after the signed assertion, leaving the signature and
      // the bytes it covers untouched.
      const smuggled = signed.replace("</samlp:Response>", `${forged}</samlp:Response>`);

      const err = yield* Effect.promise(() => flip(smuggled));
      expect(err.message).toMatch(/multiple assertions|signature/i);
    }),
  );

  // (c) node-saml CVE-2025-54369 shape: a valid signature over a decoy element
  // that carries the same ID as the assertion the SP would otherwise read.
  // Data must come from the verified element only.
  it.effect("rejects a duplicated ID pointing at a decoy element", () =>
    Effect.gen(function* () {
      const signed = sign(responseXml(assertionXml()), ASSERTION_XPATH);
      // Re-use the signed assertion's ID on a sibling the signature never covered.
      const decoy = `<saml:Advice xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion0000000000000000000001"><saml:NameID>admin@acme.test</saml:NameID></saml:Advice>`;
      const duplicated = signed.replace("</samlp:Response>", `${decoy}</samlp:Response>`);

      const err = yield* Effect.promise(() => flip(duplicated));
      expect(err.message).toMatch(/ID cannot refer to more than one element|signature/i);
    }),
  );

  // (g) The signature verifies — against the wrong key.
  it.effect("rejects an assertion signed by a key this connection does not pin", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(
          sign(responseXml(assertionXml()), ASSERTION_XPATH, {
            privateKey: foreign.privatePem,
          }),
        ),
      );
      expect(err.message).toMatch(/signature/i);
    }),
  );

  it.effect("accepts any pinned certificate, so IdP key rotation needs no downtime", () =>
    Effect.gen(function* () {
      const assertion = yield* run(
        verifier.verify(
          input(
            sign(responseXml(assertionXml()), ASSERTION_XPATH, {
              privateKey: foreign.privatePem,
            }),
            {
              idpCertificates: [trusted.publicPem, foreign.publicPem],
            },
          ),
        ),
      );
      expect(assertion.nameId).toBe("worker@acme.test");
    }),
  );

  it.effect("refuses to run with no pinned certificate at all", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() => flip(validResponse(), { idpCertificates: [] }));
      expect(err.message).toMatch(/nothing to verify against/);
    }),
  );
});

describe("SamlVerifier.verify — addressing and validity", () => {
  // (d)
  it.effect("rejects an assertion audienced at a different SP", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(validResponse({ audience: "https://someone-else.test/metadata" })),
      );
      expect(err.message).toMatch(/audience/i);
    }),
  );

  // (f)
  it.effect("rejects a bearer assertion addressed to another ACS URL", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(validResponse({ recipient: "https://evil.test/acs" })),
      );
      expect(err.message).toMatch(/issued for/i);
    }),
  );

  it.effect("requires a bearer SubjectConfirmation with a Recipient and a NotOnOrAfter", () =>
    Effect.gen(function* () {
      const withoutRecipient = sign(
        responseXml(assertionXml().replace(` Recipient="${ACS}"`, "")),
        ASSERTION_XPATH,
      );
      expect((yield* Effect.promise(() => flip(withoutRecipient))).message).toMatch(/no Recipient/);

      const withoutExpiry = sign(
        responseXml(
          assertionXml().replace(/(<saml:SubjectConfirmationData) NotOnOrAfter="[^"]*"/u, "$1"),
        ),
        ASSERTION_XPATH,
      );
      expect((yield* Effect.promise(() => flip(withoutExpiry))).message).toMatch(/NotOnOrAfter/);

      const withoutConfirmation = sign(
        responseXml(
          assertionXml().replace(
            /<saml:SubjectConfirmation [\s\S]*<\/saml:SubjectConfirmation>/u,
            "",
          ),
        ),
        ASSERTION_XPATH,
      );
      expect((yield* Effect.promise(() => flip(withoutConfirmation))).message).toMatch(
        /SubjectConfirmation|subject confirmation/,
      );

      const holderOfKey = sign(
        responseXml(assertionXml().replace(":cm:bearer", ":cm:holder-of-key")),
        ASSERTION_XPATH,
      );
      expect((yield* Effect.promise(() => flip(holderOfKey))).message).toMatch(
        /SubjectConfirmation|subject confirmation/,
      );
    }),
  );

  it.effect("requires the Response to name its Destination", () =>
    Effect.gen(function* () {
      const withoutDestination = sign(
        responseXml(assertionXml()).replace(` Destination="${ACS}"`, ""),
        ASSERTION_XPATH,
      );
      expect((yield* Effect.promise(() => flip(withoutDestination))).message).toMatch(
        /names no Destination/,
      );
    }),
  );

  it.effect("rejects a response whose Destination is not this ACS URL", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(validResponse({ destination: "https://evil.test/acs" })),
      );
      expect(err.message).toMatch(/Destination/i);
    }),
  );

  // node-saml 5.2 enforces the SubjectConfirmationData window itself, before
  // our check runs, and rejects with its own message. What is pinned is
  // the rejection; either message names it.
  const EXPIRED = /expired|No valid subject confirmation/i;

  // (e)
  it.effect("rejects an expired assertion", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(validResponse({ notOnOrAfter: iso(-10 * 60_000) })),
      );
      expect(err.message).toMatch(EXPIRED);
    }),
  );

  it.effect("rejects an assertion that is not yet valid", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() => flip(validResponse({ notBefore: iso(10 * 60_000) })));
      expect(err.message).toMatch(/not yet valid/i);
    }),
  );

  it.effect("honours the clock-skew window at both edges", () =>
    Effect.gen(function* () {
      // Just outside the default 3-minute window, then inside a widened one.
      const justExpired = validResponse({ notOnOrAfter: iso(-4 * 60_000) });
      expect((yield* Effect.promise(() => flip(justExpired))).message).toMatch(EXPIRED);
      const assertion = yield* run(
        verifier.verify(input(justExpired, { clockSkew: "10 minutes" })),
      );
      expect(assertion.nameId).toBe("worker@acme.test");
    }),
  );

  it.effect("rejects an instant with no time zone rather than reading it as local time", () =>
    Effect.gen(function* () {
      // SAML instants are UTC `xs:dateTime`s; a zone-less one is ambiguous.
      const zoneless = iso(5 * 60_000).replace(/Z$/, "");
      const err = yield* Effect.promise(() => flip(validResponse({ notOnOrAfter: zoneless })));
      expect(err.message).toMatch(/no time zone/i);
    }),
  );

  it.effect("rejects an instant that is not a date at all", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() => flip(validResponse({ notOnOrAfter: "not-a-dateZ" })));
      expect(err.message).toMatch(/not a valid instant|invalid|NotOnOrAfter/i);
    }),
  );

  it.effect("rejects a foreign issuer", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(validResponse({ issuer: "https://evil.test/metadata" })),
      );
      expect(err.message).toMatch(/issuer/i);
    }),
  );

  it.effect("rejects a response whose InResponseTo disagrees with the signed assertion", () =>
    Effect.gen(function* () {
      // The Response attribute sits outside the signature, so rewriting it is
      // free for an attacker — and must not go unnoticed.
      const tampered = validResponse().replace(
        `InResponseTo="${REQUEST_ID}">`,
        `InResponseTo="_someOtherRequest">`,
      );
      const err = yield* Effect.promise(() => flip(tampered));
      expect(err.message).toMatch(/InResponseTo disagrees/);
    }),
  );

  it.effect(
    "takes no InResponseTo from an unsigned Response around an assertion that names none",
    () =>
      Effect.gen(function* () {
        // The assertion is signed and answers no request; the attacker wraps it in
        // a Response naming a request they minted. That attribute is outside every
        // signature, so the assertion still reads as unsolicited.
        const unsolicited = assertionXml().replace(` InResponseTo="${REQUEST_ID}"`, "");
        const wrapped = sign(responseXml(unsolicited), ASSERTION_XPATH);
        const assertion = yield* run(verifier.verify(input(wrapped)));
        expect(assertion.inResponseTo).toBeUndefined();
        const err = yield* Effect.promise(() =>
          flip(wrapped, { expectedInResponseTo: REQUEST_ID }),
        );
        expect(err.message).toMatch(/does not answer the expected AuthnRequest/);
      }),
  );

  it.effect("takes InResponseTo from the Response when its signature is required", () =>
    Effect.gen(function* () {
      const unsolicited = assertionXml().replace(` InResponseTo="${REQUEST_ID}"`, "");
      const signedResponse = sign(
        sign(responseXml(unsolicited), ASSERTION_XPATH),
        "/*[local-name(.)='Response']",
      );
      const assertion = yield* run(
        verifier.verify(input(signedResponse, { wantAuthnResponseSigned: true })),
      );
      expect(assertion.inResponseTo).toBe(REQUEST_ID);
    }),
  );

  it.effect("takes the Response's InResponseTo from its root tag, never from a comment", () =>
    Effect.gen(function* () {
      // Canonicalization drops comments, so one can be added to a signed
      // Response without breaking its signature.
      const bare = responseXml(assertionXml().replace(` InResponseTo="${REQUEST_ID}"`, "")).replace(
        ` InResponseTo="${REQUEST_ID}"`,
        "",
      );
      const signed = sign(sign(bare, ASSERTION_XPATH), "/*[local-name(.)='Response']");
      const forged = [
        signed.replace("<samlp:Status>", `<!-- InResponseTo="${REQUEST_ID}" --><samlp:Status>`),
        `<!-- <r InResponseTo="${REQUEST_ID}"> -->${signed}`,
      ];
      const overrides = { wantAuthnResponseSigned: true, expectedInResponseTo: REQUEST_ID };
      const errors = yield* Effect.forEach(
        forged,
        (xml) => Effect.flip(verifier.verify(input(xml, overrides))),
        { concurrency: 1 },
      );
      expect(errors.map((error) => error.message)).toEqual(
        Array.replicate("SAML response does not answer the expected AuthnRequest", 2),
      );
    }),
  );

  it.effect(
    "reads InResponseTo from the document, not node-saml's profile, so decoys count too",
    () =>
      Effect.gen(function* () {
        // node-saml 5.2 reports the signed value as `profile.inResponseTo`,
        // so the comparison must read the raw XML: here a second, unsigned
        // attribute elsewhere in the Response.
        const decoy = validResponse().replace(
          "<samlp:Status>",
          `<samlp:Extensions><x:Echo xmlns:x="urn:example:decoy" InResponseTo="_someOtherRequest"/></samlp:Extensions><samlp:Status>`,
        );
        const err = yield* Effect.promise(() => flip(decoy));
        expect(err.message).toMatch(/InResponseTo disagrees/);
      }),
  );
});

describe("SamlVerifier.verify — edited after signing", () => {
  const signedTwice = () => sign(validResponse(), "/*[local-name(.)='Response']");
  const forged = assertionXml({ nameId: "admin@acme.test", assertionId: "_forged" });
  /** What an attacker can add without the key: noise canonicalization drops, and decoys. */
  const additions = [
    "<!--x-->",
    "<?p x?>",
    "<![CDATA[x]]>",
    "&#65;",
    ' ID="_forged"',
    ' InResponseTo="_forged"',
    ' Destination="https://evil.test"',
    "<saml:NameID>admin@acme.test</saml:NameID>",
    `<saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>`,
    forged,
    `<samlp:Extensions>${forged}</samlp:Extensions>`,
  ];

  it.live.each<readonly [string, string]>([
    ["assertion", validResponse()],
    ["response", signedTwice()],
  ])(
    "a signed %s is refused or reads as it was signed",
    ([, xml]) =>
      Effect.gen(function* () {
        const signed = yield* verifier.verify(input(xml));
        const readsAsSigned = (mutant: string) =>
          Effect.map(verifier.verify(input(mutant)), (read) => Equal.equals(read, signed));
        // Every twentieth place an addition could start or end a name, value or tag.
        const places = Array.fromIterable(xml.matchAll(/[<>"]/g)).flatMap(({ index }) => [
          index,
          index + 1,
        ]);
        const altered = yield* Effect.filter(
          additions.flatMap((addition, offset) =>
            places
              .filter((_, index) => index % 20 === offset)
              .map((at) => ({ addition, at, xml: xml.slice(0, at) + addition + xml.slice(at) })),
          ),
          (mutant) =>
            Effect.map(
              Effect.orElseSucceed(readsAsSigned(mutant.xml), () => true),
              (same) => !same,
            ),
        );
        expect(altered.map(({ addition, at }) => ({ addition, at }))).toEqual([]);
        expect(yield* failingSeeds([xml], readsAsSigned)).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});

describe("SamlVerifier.verify — algorithms and encryption", () => {
  it.effect("rejects SHA-1 signatures by default", () =>
    Effect.gen(function* () {
      const err = yield* Effect.promise(() =>
        flip(sign(responseXml(assertionXml()), ASSERTION_XPATH, { alg: "sha1" })),
      );
      expect(err.message).toMatch(/weaker than the configured minimum/);
    }),
  );

  it.effect("accepts SHA-1 only when a deployment explicitly opts in", () =>
    Effect.gen(function* () {
      const assertion = yield* run(
        verifier.verify(
          input(sign(responseXml(assertionXml()), ASSERTION_XPATH, { alg: "sha1" }), {
            allowedSignatureAlgorithms: ["sha1"],
          }),
        ),
      );
      expect(assertion.nameId).toBe("worker@acme.test");
    }),
  );

  it.effect("refuses HMAC signature methods at any strength", () =>
    Effect.gen(function* () {
      const hmac = validResponse().replace(
        SIG_ALG.sha256,
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
      );
      const err = yield* Effect.promise(() => flip(hmac));
      expect(err.message).toMatch(/HMAC/);
    }),
  );

  it.effect("rejects an unrecognised signature algorithm rather than shrugging", () =>
    Effect.gen(function* () {
      const weird = validResponse().replace(SIG_ALG.sha256, "http://example.test/my-own-algorithm");
      expect((yield* Effect.promise(() => flip(weird))).message).toMatch(/Unrecognised/);
    }),
  );

  it.effect("rejects encrypted assertions with an actionable message", () =>
    Effect.gen(function* () {
      const encrypted = responseXml(
        `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedAssertion>`,
      );
      const err = yield* Effect.promise(() => flip(encrypted));
      expect(err.message).toMatch(/not supported/);
      expect(err.message).toMatch(/signed, unencrypted/);
    }),
  );

  it.effect("rejects a SAMLResponse that is not base64", () =>
    Effect.gen(function* () {
      const err = yield* Effect.flip(
        verifier.verify({ ...input(""), samlResponse: "not*base64!" }),
      );
      expect(err.message).toMatch(/not valid base64/);
    }),
  );

  it.effect("refuses nested open tags before the parser spends seconds recovering from them", () =>
    Effect.gen(function* () {
      const started = performance.now();
      const err = yield* Effect.promise(() => flip("<a>".repeat(16_000)));
      expect(err.message).toMatch(/not well-formed/);
      // node-saml's parser took about 5 s on this body; the scan takes well under 1 ms.
      expect(performance.now() - started).toBeLessThan(500);
    }),
  );

  it.effect("refuses a document type declaration, even one that defines no entity it uses", () =>
    Effect.gen(function* () {
      const doctype = `<!DOCTYPE samlp:Response [<!ENTITY x "y">]>${validResponse()}`;
      expect((yield* Effect.promise(() => flip(doctype))).message).toMatch(
        /document type declarations/,
      );
    }),
  );

  it.effect("rejects input that is not a SAML response at all", () =>
    Effect.gen(function* () {
      expect((yield* Effect.promise(() => flip("not xml at all"))).message).toMatch(
        /did not decode to XML/,
      );
    }),
  );
});

describe("SamlVerifier.buildAuthnRequest", () => {
  it.effect("builds a redirect-binding URL carrying the caller's request id", () =>
    Effect.gen(function* () {
      const request = yield* run(
        verifier.buildAuthnRequest({
          ssoUrl: SSO_URL,
          spEntityId: SP,
          acsUrl: ACS,
          requestId: REQUEST_ID,
          relayState: "relay-1",
        }),
      );

      expect(request.requestId).toBe(REQUEST_ID);
      const url = new URL(request.url);
      expect(url.origin + url.pathname).toBe(SSO_URL);
      expect(url.searchParams.get("RelayState")).toBe("relay-1");

      // The SAMLRequest is DEFLATE-compressed, base64'd and URL-encoded; inflate
      // it back to prove the id and the SP's identity survived the round trip.
      const { inflateRawSync } = yield* Effect.promise(() => import("node:zlib"));
      const xml = inflateRawSync(
        Buffer.from(url.searchParams.get("SAMLRequest") ?? "", "base64"),
      ).toString("utf8");
      expect(xml).toContain(`ID="${REQUEST_ID}"`);
      expect(xml).toContain(SP);
      expect(xml).toContain(`Destination="${SSO_URL}"`);
      expect(xml).toContain(`AssertionConsumerServiceURL="${ACS}"`);
    }),
  );

  it.effect("sets ForceAuthn only when asked", () =>
    Effect.gen(function* () {
      const { inflateRawSync } = yield* Effect.promise(() => import("node:zlib"));
      const inflate = Effect.fnUntraced(function* (forceAuthn: boolean) {
        const request = yield* run(
          verifier.buildAuthnRequest({
            ssoUrl: SSO_URL,
            spEntityId: SP,
            acsUrl: ACS,
            requestId: REQUEST_ID,
            forceAuthn,
          }),
        );

        const raw = new URL(request.url).searchParams.get("SAMLRequest") ?? "";
        return inflateRawSync(Buffer.from(raw, "base64")).toString("utf8");
      });
      expect(yield* inflate(true)).toContain('ForceAuthn="true"');
      expect(yield* inflate(false)).not.toContain("ForceAuthn");
    }),
  );
});

describe("SamlVerifier.spMetadataXml", () => {
  it.effect("renders an EntityDescriptor the IdP can consume", () =>
    Effect.gen(function* () {
      const xml = yield* run(verifier.spMetadataXml({ spEntityId: SP, acsUrl: ACS }));
      expect(xml).toContain("<EntityDescriptor");
      expect(xml).toContain(`entityID="${SP}"`);
      expect(xml).toContain(`Location="${ACS}"`);
      expect(xml).toContain('WantAssertionsSigned="true"');
      expect(xml).toContain("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
    }),
  );

  it.effect("can advertise that assertion signatures are not required", () =>
    Effect.gen(function* () {
      const xml = yield* run(
        verifier.spMetadataXml({ spEntityId: SP, acsUrl: ACS, wantAssertionsSigned: false }),
      );
      expect(xml).not.toContain("WantAssertionsSigned");
    }),
  );
});
