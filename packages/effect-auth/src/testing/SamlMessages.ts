/**
 * Test support: a throwaway identity provider that signs SAML messages. Its
 * "certificate" is an SPKI public-key PEM, which node-saml and the pinned
 * certificate check both read. Internal: not exported from `./testing`.
 */
import * as DateTime from "effect/DateTime";
import { createSign, createVerify, generateKeyPairSync } from "node:crypto";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import { SignedXml } from "xml-crypto";

/** A fresh RSA key pair as PEMs. */
export const samlKeyPair = () => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return {
    publicPem: publicKey.export({ type: "spki", format: "pem" }),
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }),
  };
};

const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const EXCLUSIVE_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";

/** The wall clock, which node-saml reads too, as an `xs:dateTime`. */
export const samlInstant = (offsetMs = 0): string =>
  DateTime.toDateUtc(DateTime.add(DateTime.nowUnsafe(), { milliseconds: offsetMs })).toISOString();

/** Sign the element named `element`, its signature enveloped inside it. */
export const signXml = (xml: string, element: string, privateKey: string): string => {
  const xpath = `//*[local-name(.)='${element}']`;
  const signer = new SignedXml({
    privateKey,
    signatureAlgorithm: RSA_SHA256,
    canonicalizationAlgorithm: EXCLUSIVE_C14N,
  });
  signer.addReference({
    xpath,
    transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", EXCLUSIVE_C14N],
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
  });
  signer.computeSignature(xml, { location: { reference: xpath, action: "append" } });
  return signer.getSignedXml();
};

export interface LogoutRequestOptions {
  readonly id?: string;
  readonly issuer: string;
  readonly destination: string;
  readonly nameId: string;
  readonly sessionIndexes?: ReadonlyArray<string>;
  readonly issueInstant?: string;
  readonly notOnOrAfter?: string;
}

/** An unsigned `LogoutRequest`. */
export const logoutRequestXml = (logoutRequestOptions: LogoutRequestOptions): string =>
  `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${logoutRequestOptions.id ?? "_logout1"}" Version="2.0" IssueInstant="${logoutRequestOptions.issueInstant ?? samlInstant()}" Destination="${logoutRequestOptions.destination}"${logoutRequestOptions.notOnOrAfter === undefined ? "" : ` NotOnOrAfter="${logoutRequestOptions.notOnOrAfter}"`}><saml:Issuer>${logoutRequestOptions.issuer}</saml:Issuer><saml:NameID>${logoutRequestOptions.nameId}</saml:NameID>${(logoutRequestOptions.sessionIndexes ?? []).map((index) => `<samlp:SessionIndex>${index}</samlp:SessionIndex>`).join("")}</samlp:LogoutRequest>`;

export const encodeSamlPost = (xml: string): string => Buffer.from(xml, "utf8").toString("base64");

/** The HTTP-Redirect binding's signed query for `xml`. */
export const signedRedirectQuery = (
  xml: string,
  privateKey: string,
  options: { readonly relayState?: string; readonly sigAlg?: string } = {},
): string => {
  const signed = [
    `SAMLRequest=${encodeURIComponent(deflateRawSync(xml).toString("base64"))}`,
    ...(options.relayState === undefined
      ? []
      : [`RelayState=${encodeURIComponent(options.relayState)}`]),
    `SigAlg=${encodeURIComponent(options.sigAlg ?? RSA_SHA256)}`,
  ].join("&");
  const signature = createSign("RSA-SHA256").update(signed).sign(privateKey, "base64");
  return `${signed}&Signature=${encodeURIComponent(signature)}`;
};

/** The message an HTTP-Redirect URL carries, and whether `publicKey` signed it. */
export const readRedirect = (url: string, publicKey: string) => {
  const { searchParams, search } = new URL(url);
  const [signed = "", signature = ""] = search.slice(1).split("&Signature=");
  const message = searchParams.get("SAMLResponse") ?? searchParams.get("SAMLRequest") ?? "";
  return {
    xml: inflateRawSync(Buffer.from(message, "base64")).toString("utf8"),
    relayState: searchParams.get("RelayState"),
    signed: createVerify("RSA-SHA256")
      .update(signed)
      .verify(publicKey, decodeURIComponent(signature), "base64"),
  };
};
