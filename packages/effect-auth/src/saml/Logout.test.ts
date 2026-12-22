/** Single logout over the SAML verifier: each case is one shape of a request that must be refused. */
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import { deflateRawSync } from "node:zlib";
import type { SamlLogoutMessage, SamlLogoutVerifyInput } from "../Saml.ts";
import { GOOD_CERTIFICATE } from "../testing/IdpCertificates.ts";
import {
  encodeSamlPost,
  logoutRequestXml,
  type LogoutRequestOptions,
  readRedirect,
  samlInstant,
  samlKeyPair,
  signedRedirectQuery,
  signXml,
} from "../testing/SamlMessages.ts";
import { verifier } from "./index.ts";

const IDP = "https://idp.acme.test/metadata";
const SP = "https://app.test/saml/metadata";
const SP_SLO = "https://app.test/api/auth/sso/saml/slo/acme";
const IDP_SLO = "https://idp.acme.test/slo?tenant=1";

const idp = samlKeyPair();
const foreign = samlKeyPair();
const sp = samlKeyPair();
const signing = { privateKey: Redacted.make(sp.privatePem), certificate: sp.publicPem };

const request = (overrides: Partial<LogoutRequestOptions> = {}): string =>
  logoutRequestXml({
    issuer: IDP,
    destination: SP_SLO,
    nameId: "worker@acme.test",
    sessionIndexes: ["_s1"],
    ...overrides,
  });
const signed = (xml: string, key = idp.privatePem): string => signXml(xml, "LogoutRequest", key);
const post = (xml: string): SamlLogoutMessage => ({
  binding: "post",
  samlRequest: encodeSamlPost(xml),
});
const redirect = (query: string): SamlLogoutMessage => ({ binding: "redirect", query });

const verify = (message: SamlLogoutMessage, overrides: Partial<SamlLogoutVerifyInput> = {}) =>
  verifier.verifyLogoutRequest({
    message,
    idpCertificates: [idp.publicPem],
    idpEntityId: IDP,
    spEntityId: SP,
    sloUrl: SP_SLO,
    ...overrides,
  });
/** Why the request is refused; it dies when it is accepted. */
const refusal = (message: SamlLogoutMessage, overrides: Partial<SamlLogoutVerifyInput> = {}) =>
  verify(message, overrides).pipe(
    Effect.flip,
    Effect.map((error) => error.message),
    Effect.orDie,
  );

// The messages are issued by the wall clock, which node-saml reads.
const refusalUnder = (sigAlg: string) =>
  refusal(redirect(signedRedirectQuery(request(), idp.privatePem, { sigAlg })));

describe("SamlVerifier.verifyLogoutRequest", () => {
  it.live("reads the user and every SessionIndex from a signed POST", () =>
    Effect.gen(function* () {
      const result = yield* verify(post(signed(request({ sessionIndexes: ["_s1", "a &amp; b"] }))));
      expect(result).toMatchObject({
        id: "_logout1",
        issuer: IDP,
        nameId: "worker@acme.test",
        sessionIndexes: ["_s1", "a & b"],
      });
    }),
  );

  it.live("reads a signed redirect, whatever else the query carries, with its RelayState", () =>
    Effect.gen(function* () {
      const query = signedRedirectQuery(request({ sessionIndexes: [] }), idp.privatePem, {
        relayState: "a b+c",
      });
      const result = yield* verify(redirect(`utm=1&${query}&x=2`));
      expect(result).toMatchObject({ sessionIndexes: [], relayState: "a b+c" });
    }),
  );

  it.live("accepts any pinned certificate on both bindings", () =>
    Effect.gen(function* () {
      const idpCertificates = [foreign.publicPem, idp.publicPem];
      yield* verify(post(signed(request())), { idpCertificates });
      yield* verify(redirect(signedRedirectQuery(request(), idp.privatePem)), { idpCertificates });
    }),
  );

  it.live("refuses an unsigned request on both bindings", () =>
    Effect.gen(function* () {
      expect(yield* refusal(post(request()))).toMatch(/signature/i);
      const query = `SAMLRequest=${encodeURIComponent(deflateRawSync(request()).toString("base64"))}`;
      expect(yield* refusal(redirect(query))).toMatch(/not signed/);
      expect(yield* refusal(redirect(""))).toMatch(/not signed/);
    }),
  );

  it.live("refuses another key's signature on both bindings, and no pinned certificate", () =>
    Effect.gen(function* () {
      expect(yield* refusal(post(signed(request(), foreign.privatePem)))).toMatch(/signature/i);
      expect(yield* refusal(redirect(signedRedirectQuery(request(), foreign.privatePem)))).toMatch(
        /signature/i,
      );
      expect(yield* refusal(post(signed(request())), { idpCertificates: [] })).toMatch(
        /nothing to verify against/,
      );
    }),
  );

  it.live("refuses a request changed after it was signed", () =>
    Effect.gen(function* () {
      const changed = signed(request()).replace("worker@acme.test", "admin@acme.test");
      expect(yield* refusal(post(changed))).toMatch(/signature/i);
      const query = signedRedirectQuery(request(), idp.privatePem, { relayState: "one" });
      expect(yield* refusal(redirect(query.replace("RelayState=one", "RelayState=two")))).toMatch(
        /signature/i,
      );
    }),
  );

  it.live("refuses a repeated parameter, so the signed one is the one read", () =>
    Effect.gen(function* () {
      const query = signedRedirectQuery(request(), idp.privatePem);
      const evil = `SAMLRequest=${encodeURIComponent(deflateRawSync(request({ nameId: "x" })).toString("base64"))}`;
      expect(yield* refusal(redirect(`${evil}&${query}`))).toMatch(/more than one SAMLRequest/);
      expect(yield* refusal(redirect(`${query}&SigAlg=x`))).toMatch(/more than one SigAlg/);
    }),
  );

  it.live("refuses weak, HMAC and unknown redirect signature algorithms", () =>
    Effect.gen(function* () {
      expect(yield* refusalUnder("http://www.w3.org/2000/09/xmldsig#rsa-sha1")).toMatch(/weaker/);
      expect(yield* refusalUnder("http://www.w3.org/2001/04/xmldsig-more#hmac-sha256")).toMatch(
        /HMAC/,
      );
      expect(yield* refusalUnder("none")).toMatch(/Unrecognised/);
    }),
  );

  it.live("refuses a request for another destination, or for none", () =>
    Effect.gen(function* () {
      const elsewhere = signed(request({ destination: "https://other.test/slo" }));
      expect(yield* refusal(post(elsewhere))).toMatch(/Destination/);
      const none = signed(request().replace(` Destination="${SP_SLO}"`, ""));
      expect(yield* refusal(post(none))).toMatch(/Destination/);
    }),
  );

  it.live("reads the root's own attributes, not ones in a comment before it", () =>
    Effect.gen(function* () {
      // The comment is outside what the signature covers.
      const elsewhere = signed(request({ destination: "https://other.test/slo" }));
      const decoy = `<!--<samlp:LogoutRequest Destination="${SP_SLO}">-->`;
      expect(yield* refusal(post(decoy + elsewhere))).toMatch(/Destination/);
    }),
  );

  it.live("refuses a request from another issuer", () =>
    Effect.gen(function* () {
      expect(yield* refusal(post(signed(request({ issuer: "https://evil.test" }))))).toMatch(
        /issuer|IdP/i,
      );
    }),
  );

  it.live("refuses a stale, future, expired or undated request", () =>
    Effect.gen(function* () {
      const at = (overrides: Partial<LogoutRequestOptions>) =>
        refusal(post(signed(request(overrides))));
      expect(yield* at({ issueInstant: samlInstant(-9 * 60_000) })).toMatch(/expired/);
      expect(yield* at({ issueInstant: samlInstant(4 * 60_000) })).toMatch(/in the future/);
      expect(yield* at({ notOnOrAfter: samlInstant(-4 * 60_000) })).toMatch(/expired/i);
      const undated = signed(request().replace(/ IssueInstant="[^"]*"/u, ""));
      expect(yield* refusal(post(undated))).toMatch(/IssueInstant/);
      // Inside the clock skew.
      yield* verify(post(signed(request({ issueInstant: samlInstant(60_000) }))));
    }),
  );

  it.live(
    "refuses a SessionIndex that is empty or holds markup, which must not end every session",
    () =>
      Effect.gen(function* () {
        expect(yield* refusal(post(signed(request({ sessionIndexes: [""] }))))).toMatch(/empty/);
        expect(yield* refusal(post(signed(request({ sessionIndexes: ["_s1<!-- -->x"] }))))).toMatch(
          /markup inside/,
        );
      }),
  );

  it.live("refuses what does not decode, inflates past the cap, or is not well formed", () =>
    Effect.gen(function* () {
      expect(yield* refusal({ binding: "post", samlRequest: "%%%" })).toMatch(/base64/);
      expect(yield* refusal(post("<a><b></a>"))).toMatch(/well-formed/);
      const bomb = `${request()}${" ".repeat(1024 * 1024)}`;
      expect(yield* refusal(redirect(signedRedirectQuery(bomb, idp.privatePem)))).toMatch(
        /deflated/,
      );
    }),
  );
});

describe("SamlVerifier's own signed messages", () => {
  it.effect("answers a request with a signed, successful LogoutResponse", () =>
    Effect.gen(function* () {
      const url = yield* verifier.buildLogoutResponse({
        sloUrl: IDP_SLO,
        spEntityId: SP,
        inResponseTo: "_logout1",
        relayState: "relay",
        signing,
      });
      expect(url).toContain("https://idp.acme.test/slo?tenant=1&");
      const message = readRedirect(url.replace("tenant=1&", ""), sp.publicPem);
      expect(message.signed).toBe(true);
      expect(message.relayState).toBe("relay");
      expect(message.xml).toContain('InResponseTo="_logout1"');
      expect(message.xml).toContain("status:Success");
      expect(message.xml).toContain(SP);
    }),
  );

  it.effect("asks the IdP to end one session by the NameID it asserted", () =>
    Effect.gen(function* () {
      const url = yield* verifier.buildLogoutRequest({
        sloUrl: "https://idp.acme.test/slo",
        spEntityId: SP,
        nameId: "worker@acme.test",
        nameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        nameQualifier: "idp-q",
        spNameQualifier: "sp-q",
        sessionIndex: "_s1",
        signing,
      });
      const message = readRedirect(url, sp.publicPem);
      expect(message.signed).toBe(true);
      expect(message.xml).toContain("nameid-format:persistent");
      expect(message.xml).toContain('NameQualifier="idp-q"');
      expect(message.xml).toContain('SPNameQualifier="sp-q"');
      expect(message.xml).toMatch(/SessionIndex[^>]*>_s1</);
    }),
  );

  it.effect("signs AuthnRequests and advertises the key and the logout endpoint", () =>
    Effect.gen(function* () {
      const authn = yield* verifier.buildAuthnRequest({
        ssoUrl: "https://idp.acme.test/sso",
        spEntityId: SP,
        acsUrl: "https://app.test/acs",
        requestId: "_req1",
        relayState: "relay",
        signing,
      });
      expect(readRedirect(authn.url, sp.publicPem).signed).toBe(true);

      const metadata = yield* verifier.spMetadataXml({
        spEntityId: SP,
        acsUrl: "https://app.test/acs",
        signing: { ...signing, certificate: GOOD_CERTIFICATE },
        sloUrl: SP_SLO,
      });
      expect(metadata).toContain("SingleLogoutService");
      expect(metadata).toContain(SP_SLO);
      expect(metadata).toContain('AuthnRequestsSigned="true"');
      expect(metadata).toContain('use="signing"');
      expect(metadata).not.toContain("PRIVATE KEY");
    }),
  );

  it.effect("fails with SamlError when the signing key does not parse", () =>
    Effect.gen(function* () {
      const broken = { privateKey: Redacted.make("not a key"), certificate: sp.publicPem };
      const input = { sloUrl: IDP_SLO, spEntityId: SP, signing: broken };
      const response = yield* Effect.flip(
        verifier.buildLogoutResponse({ ...input, inResponseTo: "_1" }),
      );
      expect(response.message).toMatch(/LogoutResponse/);
      const request_ = yield* Effect.flip(verifier.buildLogoutRequest({ ...input, nameId: "x" }));
      expect(request_.message).toMatch(/LogoutRequest/);
    }),
  );
});
