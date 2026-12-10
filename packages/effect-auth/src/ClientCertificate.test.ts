import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import { assert, beforeAll, describe, expect, it } from "vite-plus/test";
import * as ClientCertificate from "./ClientCertificate.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as SessionResolution from "./SessionResolution.ts";
import {
  alternativeNames,
  basicConstraints,
  certificate,
  crl,
  crlDistributionPoint,
  extendedKeyUsage,
  type Extension,
  keyUsage,
  makeSigner,
  nameConstraints,
  pem,
  policies,
  scope,
  type Signer,
  unknownCritical,
} from "./testing/X509Builder.ts";

const DAY = 24 * 60 * 60 * 1000;
const NOW = DateTime.toEpochMillis(DateTime.nowUnsafe());
const PIV_AUTH = "2.16.840.1.101.3.2.1.3.13";
const CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
const LEAF_POINT = "http://crl.example.gov/piv.crl";
const FASC_N = "d4e739da739ced39ce739d836858210842108421c84210c3eb";
const CARD_UUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const SECRET = "proxy-s3cret";

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  Effect.runPromise(effect.pipe(PlatformCrypto.provide));

interface Pki {
  readonly root: Signer;
  readonly intermediate: Signer;
  readonly leaf: Signer;
  readonly rootDer: Uint8Array;
  readonly intermediateDer: Uint8Array;
  readonly leafDer: Uint8Array;
  /** The root's CRL over the intermediate, and the intermediate's over the leaf. */
  readonly crls: ReadonlyArray<Uint8Array>;
}

let pki: Pki;

const leafExtensions: ReadonlyArray<Extension> = [
  basicConstraints(false),
  keyUsage(0),
  extendedKeyUsage(CLIENT_AUTH),
  policies(PIV_AUTH),
  alternativeNames({
    emails: ["ada@example.gov"],
    upn: "Ada.Lovelace@EXAMPLE.gov",
    fascN: FASC_N,
    uuid: CARD_UUID.toUpperCase(),
  }),
  crlDistributionPoint(LEAF_POINT),
];

const caExtensions = (pathLength?: number): ReadonlyArray<Extension> => [
  basicConstraints(true, pathLength),
  keyUsage(5, 6),
  policies(PIV_AUTH),
];

/** A leaf for `subject` issued by `issuer`, with the default leaf extensions unless given others. */
const issueLeaf = (
  options: {
    readonly issuer?: Signer;
    readonly extensions?: ReadonlyArray<Extension>;
    readonly notBefore?: number;
    readonly notAfter?: number;
    readonly serial?: string;
    readonly algorithm?: "SHA1";
  } = {},
) =>
  run(
    certificate({
      subject: pki.leaf,
      issuer: options.issuer ?? pki.intermediate,
      serial: options.serial ?? "1001",
      notBefore: options.notBefore ?? NOW - DAY,
      notAfter: options.notAfter ?? NOW + 365 * DAY,
      extensions: options.extensions ?? leafExtensions,
      ...(options.algorithm !== undefined && { algorithm: options.algorithm }),
    }),
  );

const issueIntermediate = (extensions: ReadonlyArray<Extension>, subject?: Signer) =>
  run(
    certificate({
      subject: subject ?? pki.intermediate,
      issuer: pki.root,
      serial: "2001",
      notBefore: NOW - 30 * DAY,
      notAfter: NOW + 3650 * DAY,
      extensions,
    }),
  );

const currentCrl = (issuer: Signer, options: Partial<Parameters<typeof crl>[0]> = {}) =>
  run(crl({ issuer, thisUpdate: NOW - DAY, nextUpdate: NOW + 7 * DAY, ...options }));

beforeAll(async () => {
  const [root, intermediate, leaf] = await run(
    Effect.all(
      [makeSigner("Test Root CA"), makeSigner("Test PIV CA"), makeSigner("ADA LOVELACE")],
      {
        concurrency: "unbounded",
      },
    ),
  );
  const rootDer = await run(
    certificate({
      subject: root,
      issuer: root,
      notBefore: NOW - 365 * DAY,
      notAfter: NOW + 3650 * DAY,
      extensions: [basicConstraints(true), keyUsage(5, 6)],
    }),
  );
  pki = { root, intermediate, leaf, rootDer, intermediateDer: rootDer, leafDer: rootDer, crls: [] };
  const intermediateDer = await issueIntermediate(caExtensions(0));
  const leafDer = await issueLeaf();
  const crls = [await currentCrl(root), await currentCrl(intermediate)];
  pki = { root, intermediate, leaf, rootDer, intermediateDer, leafDer, crls };
});

const baseConfig = (): ClientCertificate.ClientCertificateConfig => ({
  trustAnchors: [pem(pki.rootDer)],
  forwarded: { proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) } },
  revocation: { crls: pki.crls },
});

/** Verify `chain` (default the leaf and its intermediate) and answer the identity or the failure reason. */
const verify = (
  chain?: ReadonlyArray<Uint8Array>,
  config: Partial<ClientCertificate.ClientCertificateConfig> = {},
  profile: CryptoProfile.Profile = "classic",
) =>
  run(
    Effect.gen(function* () {
      const verifier = yield* ClientCertificate.make({ ...baseConfig(), ...config });
      return yield* verifier.verify(chain ?? [pki.leafDer, pki.intermediateDer]);
    }).pipe(
      Effect.catchTag("ClientCertificateError", (error) => Effect.fail(error.reason)),
      Effect.result,
      Effect.provide(CryptoProfile.layer(profile)),
    ),
  );

const reasonOf = async (...args: Parameters<typeof verify>) => {
  const result = await verify(...args);
  return Result.isFailure(result) ? result.failure : "verified";
};

const forwardedHeaders = (
  chain: ReadonlyArray<Uint8Array>,
  extra: Record<string, string> = { "x-proxy-secret": SECRET },
) =>
  SessionResolution.fromHeaders({
    "x-client-certificate": encodeURIComponent(chain.map((der) => pem(der)).join("")),
    ...extra,
  });

const verifyRequest = (
  source: SessionResolution.CredentialSource,
  config: Partial<ClientCertificate.ClientCertificateConfig> = {},
) =>
  run(
    Effect.gen(function* () {
      const verifier = yield* ClientCertificate.make({ ...baseConfig(), ...config });
      return yield* verifier.verifyRequest(source);
    }).pipe(
      Effect.catchTag("ClientCertificateError", (error) => Effect.fail(error.reason)),
      Effect.result,
    ),
  );

describe("ClientCertificateVerifier — a valid smartcard certificate", () => {
  it("chains to the anchor, checks both CRLs and reads the card's names", async () => {
    const result = await verify();
    assert(Result.isSuccess(result));
    const identity = result.success;
    expect(identity.serialNumber).toBe("1001");
    expect(identity.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(identity.emails).toStrictEqual(["ada@example.gov"]);
    expect(identity.userPrincipalNames).toStrictEqual(["Ada.Lovelace@EXAMPLE.gov"]);
    expect(identity.fascN).toStrictEqual(Option.some(FASC_N));
    expect(identity.uuids).toStrictEqual([CARD_UUID]);
    expect(identity.policies).toStrictEqual([PIV_AUTH]);
    expect(identity.commonName).toStrictEqual(Option.some("ADA LOVELACE"));
  });

  it("builds the path through a configured intermediate when the proxy forwards only the leaf", async () => {
    expect(await reasonOf([pki.leafDer], { intermediates: [pki.intermediateDer] })).toBe(
      "verified",
    );
  });

  it("reads a URL-encoded PEM header behind the proxy secret", async () => {
    const found = await verifyRequest(forwardedHeaders([pki.leafDer, pki.intermediateDer]));
    expect(Result.isSuccess(found) && Option.isSome(found.success)).toBe(true);
  });

  it("reads the last element of an Envoy x-forwarded-client-cert header", async () => {
    const chain = encodeURIComponent(pem(pki.leafDer) + pem(pki.intermediateDer));
    const source = SessionResolution.fromHeaders({
      "x-forwarded-client-cert": `By=spiffe://a;Hash=00;Cert="x",By=spiffe://b;Hash=11;Chain="${chain}"`,
      "x-proxy-secret": SECRET,
    });
    const found = await verifyRequest(source, {
      forwarded: {
        header: "x-forwarded-client-cert",
        format: "xfcc",
        proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) },
      },
    });
    expect(Result.isSuccess(found) && Option.isSome(found.success)).toBe(true);
  });

  it("answers None for a request with no certificate", async () => {
    const found = await verifyRequest(SessionResolution.fromHeaders({}));
    expect(found).toStrictEqual(Result.succeed(Option.none()));
  });
});

describe("ClientCertificateVerifier — the proxy", () => {
  it("refuses a certificate without the proxy's secret, or with a wrong one", async () => {
    const chain = [pki.leafDer, pki.intermediateDer];
    expect(await verifyRequest(forwardedHeaders(chain, {}))).toStrictEqual(Result.fail("proxy"));
    expect(
      await verifyRequest(forwardedHeaders(chain, { "x-proxy-secret": `${SECRET}x` })),
    ).toStrictEqual(Result.fail("proxy"));
  });

  it("needs exactly one of proxySecret and trustNetwork", async () => {
    expect(await reasonOf(undefined, { forwarded: {} })).toBe("config");
    expect(
      await reasonOf(undefined, {
        forwarded: {
          trustNetwork: true,
          proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) },
        },
      }),
    ).toBe("config");
  });

  it("refuses a trust anchor that does not parse when the layer is built", async () => {
    expect(await reasonOf(undefined, { trustAnchors: ["not a certificate"] })).toBe("config");
  });

  it("refuses a malformed header", async () => {
    const source = SessionResolution.fromHeaders({
      "x-client-certificate": "%E0%A4%A",
      "x-proxy-secret": SECRET,
    });
    expect(await verifyRequest(source)).toStrictEqual(Result.fail("malformed"));
  });
});

describe("ClientCertificateVerifier — the path", () => {
  it("refuses a certificate another CA issued", async () => {
    const stranger = await run(makeSigner("Stranger CA"));
    expect(await reasonOf([await issueLeaf({ issuer: stranger })])).toBe("untrusted");
  });

  it("refuses a leaf whose signature was altered", async () => {
    const altered = pki.leafDer.slice();
    altered[altered.length - 2] = (altered[altered.length - 2] ?? 0) ^ 0x01;
    expect(await reasonOf([altered, pki.intermediateDer])).toBe("untrusted");
  });

  it("refuses an intermediate that is not a CA", async () => {
    const notCa = await issueIntermediate([basicConstraints(false), keyUsage(5, 6)]);
    expect(await reasonOf([pki.leafDer, notCa])).toBe("untrusted");
  });

  it("refuses an intermediate below a root whose path length allows none", async () => {
    const strictRoot = await run(
      certificate({
        subject: pki.root,
        issuer: pki.root,
        notBefore: NOW - DAY,
        notAfter: NOW + DAY,
        extensions: [basicConstraints(true, 0), keyUsage(5, 6)],
      }),
    );
    expect(await reasonOf(undefined, { trustAnchors: [strictRoot] })).toBe("untrusted");
  });

  it("refuses a leaf that is a CA, or whose key usage leaves out digitalSignature", async () => {
    expect(
      await reasonOf([await issueLeaf({ extensions: caExtensions() }), pki.intermediateDer]),
    ).toBe("usage");
    expect(
      await reasonOf([
        await issueLeaf({ extensions: [basicConstraints(false), keyUsage(2)] }),
        pki.intermediateDer,
      ]),
    ).toBe("usage");
  });

  it("refuses a leaf whose extended key usage is only for servers", async () => {
    const server = await issueLeaf({
      extensions: [basicConstraints(false), keyUsage(0), extendedKeyUsage("1.3.6.1.5.5.7.3.1")],
    });
    expect(await reasonOf([server, pki.intermediateDer])).toBe("usage");
  });

  it("refuses a leaf without extended key usage only when it is required", async () => {
    const bare = await issueLeaf({ extensions: [basicConstraints(false), keyUsage(0)] });
    expect(await reasonOf([bare, pki.intermediateDer])).toBe("verified");
    expect(await reasonOf([bare, pki.intermediateDer], { requireExtendedKeyUsage: true })).toBe(
      "usage",
    );
  });

  it("refuses an expired leaf and one not valid yet", async () => {
    const expired = await issueLeaf({ notBefore: NOW - 10 * DAY, notAfter: NOW - 2 * DAY });
    const early = await issueLeaf({ notBefore: NOW + 2 * DAY, notAfter: NOW + 10 * DAY });
    expect(await reasonOf([expired, pki.intermediateDer])).toBe("expired");
    expect(await reasonOf([early, pki.intermediateDer])).toBe("not-yet-valid");
  });

  it("refuses an unknown critical extension and name constraints", async () => {
    const odd = await issueLeaf({ extensions: [...leafExtensions, unknownCritical] });
    expect(await reasonOf([odd, pki.intermediateDer])).toBe("extension");
    const constrained = await issueIntermediate([...caExtensions(0), nameConstraints]);
    expect(await reasonOf([pki.leafDer, constrained])).toBe("extension");
  });

  it("refuses a signature algorithm it does not verify", async () => {
    expect(await reasonOf([await issueLeaf({ algorithm: "SHA1" }), pki.intermediateDer])).toBe(
      "algorithm",
    );
  });

  it("answers to the crypto profile: cnsa2 refuses a P-256 path", async () => {
    expect(await reasonOf(undefined, {}, "cnsa2")).toBe("untrusted");
    expect(await reasonOf(undefined, {}, "fips")).toBe("verified");
  });
});

describe("ClientCertificateVerifier — policies", () => {
  it("accepts a path asserting an accepted policy", async () => {
    expect(await reasonOf(undefined, { acceptedPolicies: [PIV_AUTH] })).toBe("verified");
  });

  it("refuses a leaf or an intermediate that does not assert one", async () => {
    const other = await issueLeaf({
      extensions: [basicConstraints(false), keyUsage(0), policies("2.16.840.1.101.3.2.1.3.17")],
    });
    expect(await reasonOf([other, pki.intermediateDer], { acceptedPolicies: [PIV_AUTH] })).toBe(
      "policy",
    );
    const unconstrained = await issueIntermediate([basicConstraints(true), keyUsage(5, 6)]);
    expect(await reasonOf([pki.leafDer, unconstrained], { acceptedPolicies: [PIV_AUTH] })).toBe(
      "policy",
    );
  });

  it("lets an intermediate assert anyPolicy", async () => {
    const any = await issueIntermediate([
      basicConstraints(true),
      keyUsage(5, 6),
      policies("2.5.29.32.0"),
    ]);
    expect(await reasonOf([pki.leafDer, any], { acceptedPolicies: [PIV_AUTH] })).toBe("verified");
  });
});

const withCrls = (crls: ReadonlyArray<Uint8Array>, gracePeriodMs?: number) => ({
  revocation: { crls, ...(gracePeriodMs !== undefined && { gracePeriodMs }) },
});

describe("ClientCertificateVerifier — revocation", () => {
  it("refuses a leaf its issuer's CRL lists", async () => {
    const listing = await currentCrl(pki.intermediate, { revoked: ["1001"] });
    expect(await reasonOf(undefined, withCrls([pki.crls[0] ?? listing, listing]))).toBe("revoked");
  });

  it("refuses when a certificate in the path has no CRL", async () => {
    expect(await reasonOf(undefined, withCrls(pki.crls.slice(1)))).toBe("revocation-unknown");
  });

  it("refuses a stale CRL, unless within the grace period", async () => {
    const stale = await currentCrl(pki.intermediate, {
      thisUpdate: NOW - 10 * DAY,
      nextUpdate: NOW - DAY,
    });
    const crls = [pki.crls[0] ?? stale, stale];
    expect(await reasonOf(undefined, withCrls(crls))).toBe("revocation-unknown");
    expect(await reasonOf(undefined, withCrls(crls, 2 * DAY))).toBe("verified");
  });

  it("refuses a CRL without nextUpdate, or from the future", async () => {
    const open = await run(crl({ issuer: pki.intermediate, thisUpdate: NOW - DAY }));
    const future = await currentCrl(pki.intermediate, { thisUpdate: NOW + DAY });
    expect(await reasonOf(undefined, withCrls([pki.crls[0] ?? open, open]))).toBe(
      "revocation-unknown",
    );
    expect(await reasonOf(undefined, withCrls([pki.crls[0] ?? future, future]))).toBe(
      "revocation-unknown",
    );
  });

  it("refuses a CRL that names the issuer but was signed by another key", async () => {
    const forger = await run(makeSigner("Forger"));
    const forged = await currentCrl(forger, { issuerName: pki.intermediate.name });
    expect(await reasonOf(undefined, withCrls([pki.crls[0] ?? forged, forged]))).toBe(
      "revocation-unknown",
    );
  });

  it("reads a CRL's scope: CA-only, indirect and another distribution point cover nothing here", async () => {
    const scoped = (fields: ReadonlyArray<Uint8Array>) =>
      currentCrl(pki.intermediate, { scope: fields });
    const caOnly = await scoped([scope.onlyCaCerts]);
    const indirect = await scoped([scope.indirect]);
    const elsewhere = await scoped([scope.distributionPoint("http://crl.example.gov/other.crl")]);
    const here = await scoped([scope.distributionPoint(LEAF_POINT), scope.onlyUserCerts]);
    const rootCrl = pki.crls[0] ?? here;
    expect(await reasonOf(undefined, withCrls([rootCrl, caOnly]))).toBe("revocation-unknown");
    expect(await reasonOf(undefined, withCrls([rootCrl, indirect]))).toBe("revocation-unknown");
    expect(await reasonOf(undefined, withCrls([rootCrl, elsewhere]))).toBe("revocation-unknown");
    expect(await reasonOf(undefined, withCrls([rootCrl, here]))).toBe("verified");
  });

  it("refuses a CRL from an issuer whose key usage leaves out cRLSign", async () => {
    const noCrlSign = await issueIntermediate([
      basicConstraints(true, 0),
      keyUsage(5),
      policies(PIV_AUTH),
    ]);
    expect(await reasonOf([pki.leafDer, noCrlSign])).toBe("revocation-unknown");
  });

  it("loads CRLs from an Effect on each verification", async () => {
    expect(await reasonOf(undefined, { revocation: { crls: Effect.succeed(pki.crls) } })).toBe(
      "verified",
    );
  });

  it("asks a custom check about every certificate but the anchor, and refuses unknown", async () => {
    const asked: Array<string> = [];
    const check = (status: ClientCertificate.RevocationStatus) => ({
      revocation: {
        check: (subject: ClientCertificate.RevocationSubject) =>
          Effect.sync(() => {
            asked.push(subject.serialNumber);
            return status;
          }),
      },
    });
    expect(await reasonOf(undefined, check("good"))).toBe("verified");
    expect(asked).toStrictEqual(["1001", "2001"]);
    expect(await reasonOf(undefined, check("unknown"))).toBe("revocation-unknown");
    expect(await reasonOf(undefined, check("revoked"))).toBe("revoked");
  });
});

describe("ClientCertificateVerifier — layer", () => {
  it("builds from its layer over the platform crypto", async () => {
    const layer = ClientCertificate.ClientCertificateVerifier.layer(baseConfig()).pipe(
      Layer.provide(PlatformCrypto.layer),
    );
    const identity = await Effect.runPromise(
      Effect.gen(function* () {
        const verifier = yield* ClientCertificate.ClientCertificateVerifier;
        return yield* verifier.verify([pki.leafDer, pki.intermediateDer]);
      }).pipe(Effect.provide(layer)),
    );
    expect(identity.serialNumber).toBe("1001");
  });
});
