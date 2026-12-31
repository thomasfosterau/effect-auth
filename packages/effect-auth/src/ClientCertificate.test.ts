import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Ref from "effect/Ref";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { assert, beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as ClientCertificate from "./ClientCertificate.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as SessionResolution from "./SessionResolution.ts";
import * as X509 from "./X509.ts";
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
import { FUZZ_TIMEOUT_MS, failingByteSeeds } from "./testing/Fuzz.ts";
import { TEST_EPOCH, atTestEpoch } from "./testing/TestEpoch.ts";

const DAY = 24 * 60 * 60 * 1000;
// A fixed instant: the tests set the test clock to it.
const NOW = TEST_EPOCH;
const PIV_AUTH = "2.16.840.1.101.3.2.1.3.13";
const CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
const LEAF_POINT = "http://crl.example.gov/piv.crl";
const FASC_N = "d4e739da739ced39ce739d836858210842108421c84210c3eb";
const CARD_UUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const SECRET = "proxy-s3cret";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  effect.pipe(PlatformCrypto.provide);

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
  const [root, intermediate, leaf] = await Effect.runPromise(
    run(
      Effect.all(
        [makeSigner("Test Root CA"), makeSigner("Test PIV CA"), makeSigner("ADA LOVELACE")],
        {
          concurrency: "unbounded",
        },
      ),
    ),
  );
  const rootDer = await Effect.runPromise(
    run(
      certificate({
        subject: root,
        issuer: root,
        notBefore: NOW - 365 * DAY,
        notAfter: NOW + 3650 * DAY,
        extensions: [basicConstraints(true), keyUsage(5, 6)],
      }),
    ),
  );
  pki = { root, intermediate, leaf, rootDer, intermediateDer: rootDer, leafDer: rootDer, crls: [] };
  const intermediateDer = await Effect.runPromise(issueIntermediate(caExtensions(0)));
  const leafDer = await Effect.runPromise(issueLeaf());
  const crls = [
    await Effect.runPromise(currentCrl(root)),
    await Effect.runPromise(currentCrl(intermediate)),
  ];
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

const reasonOf = (...args: Parameters<typeof verify>) =>
  Effect.map(verify(...args), (result) => (Result.isFailure(result) ? result.failure : "verified"));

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
  it.effect("chains to the anchor, checks both CRLs and reads the card's names", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const result = yield* verify();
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
    }),
  );

  it.effect(
    "builds the path through a configured intermediate when the proxy forwards only the leaf",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        expect(yield* reasonOf([pki.leafDer], { intermediates: [pki.intermediateDer] })).toBe(
          "verified",
        );
      }),
  );

  it.effect("reads a URL-encoded PEM header behind the proxy secret", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const found = yield* verifyRequest(forwardedHeaders([pki.leafDer, pki.intermediateDer]));
      expect(Result.isSuccess(found) && Option.isSome(found.success)).toBe(true);
    }),
  );

  it.effect("reads the last element of an Envoy x-forwarded-client-cert header", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const chain = encodeURIComponent(pem(pki.leafDer) + pem(pki.intermediateDer));
      const source = SessionResolution.fromHeaders({
        "x-forwarded-client-cert": `By=spiffe://a;Hash=00;Cert="x",By=spiffe://b;Hash=11;Chain="${chain}"`,
        "x-proxy-secret": SECRET,
      });
      const found = yield* verifyRequest(source, {
        forwarded: {
          header: "x-forwarded-client-cert",
          format: "xfcc",
          proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) },
        },
      });
      expect(Result.isSuccess(found) && Option.isSome(found.success)).toBe(true);
    }),
  );

  it.effect("answers None for a request with no certificate", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const found = yield* verifyRequest(SessionResolution.fromHeaders({}));
      expect(found).toStrictEqual(Result.succeed(Option.none()));
    }),
  );
});

describe("ClientCertificateVerifier — the proxy", () => {
  it.effect("refuses a certificate without the proxy's secret, or with a wrong one", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const chain = [pki.leafDer, pki.intermediateDer];
      expect(yield* verifyRequest(forwardedHeaders(chain, {}))).toStrictEqual(Result.fail("proxy"));
      expect(
        yield* verifyRequest(forwardedHeaders(chain, { "x-proxy-secret": `${SECRET}x` })),
      ).toStrictEqual(Result.fail("proxy"));
    }),
  );

  it.effect("needs exactly one of proxySecret and trustNetwork", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      expect(yield* reasonOf(undefined, { forwarded: {} })).toBe("config");
      expect(
        yield* reasonOf(undefined, {
          forwarded: {
            trustNetwork: true,
            proxySecret: { header: "x-proxy-secret", secret: Redacted.make(SECRET) },
          },
        }),
      ).toBe("config");
    }),
  );

  it.effect("refuses a trust anchor that does not parse when the layer is built", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      expect(yield* reasonOf(undefined, { trustAnchors: ["not a certificate"] })).toBe("config");
    }),
  );

  it.effect("refuses a malformed header", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const source = SessionResolution.fromHeaders({
        "x-client-certificate": "%E0%A4%A",
        "x-proxy-secret": SECRET,
      });
      expect(yield* verifyRequest(source)).toStrictEqual(Result.fail("malformed"));
    }),
  );
});

describe("ClientCertificateVerifier — the path", () => {
  it.effect("refuses a certificate another CA issued", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const stranger = yield* run(makeSigner("Stranger CA"));
      expect(yield* reasonOf([yield* issueLeaf({ issuer: stranger })])).toBe("untrusted");
    }),
  );

  it.effect("refuses a leaf whose signature was altered", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const altered = pki.leafDer.slice();
      altered[altered.length - 2] = (altered[altered.length - 2] ?? 0) ^ 0x01;
      expect(yield* reasonOf([altered, pki.intermediateDer])).toBe("untrusted");
    }),
  );

  it.effect("gives up on forwarded CAs that all issue one another", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const rogue = yield* run(makeSigner("Rogue CA"));
      const issue = (subject: Signer, serial: string, extensions: ReadonlyArray<Extension>) =>
        run(
          certificate({
            subject,
            issuer: rogue,
            serial,
            notBefore: NOW - DAY,
            notAfter: NOW + DAY,
            extensions,
          }),
        );
      const clique = yield* Effect.forEach(
        Array.makeBy(30, (index) => `30${String(index).padStart(2, "0")}`),
        (serial) => issue(rogue, serial, [basicConstraints(true)]),
        { concurrency: 1 },
      );
      const leaf = yield* issue(pki.leaf, "4001", leafExtensions);
      const checks = yield* Ref.make(0);
      const certificates = Result.all(Array.map([leaf, ...clique], X509.readCertificate));
      assert(Result.isSuccess(certificates));
      const [first, ...others] = certificates.success;
      assert(first !== undefined);
      const path = yield* X509.buildPath(first, {
        anchors: [],
        intermediates: others,
        maxLength: 6,
        signedBy: () =>
          Effect.as(
            Ref.update(checks, (made) => made + 1),
            true,
          ),
      });
      expect(Option.isNone(path)).toBe(true);
      // Unbounded, this is one check for each ordering of five of the thirty.
      expect(yield* Ref.get(checks)).toBeLessThanOrEqual(100);
      expect(yield* reasonOf([leaf, ...clique])).toBe("untrusted");
    }),
  );

  it.effect("refuses an intermediate that is not a CA", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const notCa = yield* issueIntermediate([basicConstraints(false), keyUsage(5, 6)]);
      expect(yield* reasonOf([pki.leafDer, notCa])).toBe("untrusted");
    }),
  );

  it.effect("refuses an intermediate below a root whose path length allows none", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const strictRoot = yield* run(
        certificate({
          subject: pki.root,
          issuer: pki.root,
          notBefore: NOW - DAY,
          notAfter: NOW + DAY,
          extensions: [basicConstraints(true, 0), keyUsage(5, 6)],
        }),
      );
      expect(yield* reasonOf(undefined, { trustAnchors: [strictRoot] })).toBe("untrusted");
    }),
  );

  it.effect("refuses a leaf that is a CA, or whose key usage leaves out digitalSignature", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const ca = yield* issueLeaf({ extensions: caExtensions() });
      expect(yield* reasonOf([ca, pki.intermediateDer])).toBe("usage");
      const noSignature = yield* issueLeaf({ extensions: [basicConstraints(false), keyUsage(2)] });
      expect(yield* reasonOf([noSignature, pki.intermediateDer])).toBe("usage");
    }),
  );

  it.effect("refuses a leaf whose extended key usage is only for servers", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const server = yield* issueLeaf({
        extensions: [basicConstraints(false), keyUsage(0), extendedKeyUsage("1.3.6.1.5.5.7.3.1")],
      });
      expect(yield* reasonOf([server, pki.intermediateDer])).toBe("usage");
    }),
  );

  it.effect("refuses a leaf without extended key usage only when it is required", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const bare = yield* issueLeaf({ extensions: [basicConstraints(false), keyUsage(0)] });
      expect(yield* reasonOf([bare, pki.intermediateDer])).toBe("verified");
      expect(yield* reasonOf([bare, pki.intermediateDer], { requireExtendedKeyUsage: true })).toBe(
        "usage",
      );
    }),
  );

  it.effect("refuses an expired leaf and one not valid yet", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const expired = yield* issueLeaf({ notBefore: NOW - 10 * DAY, notAfter: NOW - 2 * DAY });
      const early = yield* issueLeaf({ notBefore: NOW + 2 * DAY, notAfter: NOW + 10 * DAY });
      expect(yield* reasonOf([expired, pki.intermediateDer])).toBe("expired");
      expect(yield* reasonOf([early, pki.intermediateDer])).toBe("not-yet-valid");
    }),
  );

  it.effect("refuses an unknown critical extension and name constraints", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const odd = yield* issueLeaf({ extensions: [...leafExtensions, unknownCritical] });
      expect(yield* reasonOf([odd, pki.intermediateDer])).toBe("extension");
      const constrained = yield* issueIntermediate([...caExtensions(0), nameConstraints]);
      expect(yield* reasonOf([pki.leafDer, constrained])).toBe("extension");
    }),
  );

  it.effect("refuses a signature algorithm it does not verify", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const sha1 = yield* issueLeaf({ algorithm: "SHA1" });
      expect(yield* reasonOf([sha1, pki.intermediateDer])).toBe("algorithm");
    }),
  );

  it.effect("answers to the crypto profile: cnsa2 refuses a P-256 path", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      expect(yield* reasonOf(undefined, {}, "cnsa2")).toBe("untrusted");
      expect(yield* reasonOf(undefined, {}, "fips")).toBe("verified");
    }),
  );
});

describe("ClientCertificateVerifier — policies", () => {
  it.effect("accepts a path asserting an accepted policy", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      expect(yield* reasonOf(undefined, { acceptedPolicies: [PIV_AUTH] })).toBe("verified");
    }),
  );

  it.effect("refuses a leaf or an intermediate that does not assert one", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const other = yield* issueLeaf({
        extensions: [basicConstraints(false), keyUsage(0), policies("2.16.840.1.101.3.2.1.3.17")],
      });
      expect(yield* reasonOf([other, pki.intermediateDer], { acceptedPolicies: [PIV_AUTH] })).toBe(
        "policy",
      );
      const unconstrained = yield* issueIntermediate([basicConstraints(true), keyUsage(5, 6)]);
      expect(yield* reasonOf([pki.leafDer, unconstrained], { acceptedPolicies: [PIV_AUTH] })).toBe(
        "policy",
      );
    }),
  );

  it.effect("lets an intermediate assert anyPolicy", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const any = yield* issueIntermediate([
        basicConstraints(true),
        keyUsage(5, 6),
        policies("2.5.29.32.0"),
      ]);
      expect(yield* reasonOf([pki.leafDer, any], { acceptedPolicies: [PIV_AUTH] })).toBe(
        "verified",
      );
    }),
  );
});

const withCrls = (crls: ReadonlyArray<Uint8Array>, gracePeriod?: number) => ({
  revocation: { crls, ...(gracePeriod !== undefined && { gracePeriod }) },
});

describe("ClientCertificateVerifier — revocation", () => {
  it.effect("refuses a leaf its issuer's CRL lists", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const listing = yield* currentCrl(pki.intermediate, { revoked: ["1001"] });
      expect(yield* reasonOf(undefined, withCrls([pki.crls[0] ?? listing, listing]))).toBe(
        "revoked",
      );
    }),
  );

  it.effect("refuses when a certificate in the path has no CRL", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      expect(yield* reasonOf(undefined, withCrls(pki.crls.slice(1)))).toBe("revocation-unknown");
    }),
  );

  it.effect("refuses a stale CRL, unless within the grace period", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const stale = yield* currentCrl(pki.intermediate, {
        thisUpdate: NOW - 10 * DAY,
        nextUpdate: NOW - DAY,
      });
      const crls = [pki.crls[0] ?? stale, stale];
      expect(yield* reasonOf(undefined, withCrls(crls))).toBe("revocation-unknown");
      expect(yield* reasonOf(undefined, withCrls(crls, 2 * DAY))).toBe("verified");
    }),
  );

  it.effect("refuses a CRL without nextUpdate, or from the future", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const open = yield* run(crl({ issuer: pki.intermediate, thisUpdate: NOW - DAY }));
      const future = yield* currentCrl(pki.intermediate, { thisUpdate: NOW + DAY });
      expect(yield* reasonOf(undefined, withCrls([pki.crls[0] ?? open, open]))).toBe(
        "revocation-unknown",
      );
      expect(yield* reasonOf(undefined, withCrls([pki.crls[0] ?? future, future]))).toBe(
        "revocation-unknown",
      );
    }),
  );

  it.effect("refuses a CRL that names the issuer but was signed by another key", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const forger = yield* run(makeSigner("Forger"));
      const forged = yield* currentCrl(forger, { issuerName: pki.intermediate.name });
      expect(yield* reasonOf(undefined, withCrls([pki.crls[0] ?? forged, forged]))).toBe(
        "revocation-unknown",
      );
    }),
  );

  it.effect(
    "reads a CRL's scope: CA-only, indirect and another distribution point cover nothing here",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const scoped = (fields: ReadonlyArray<Uint8Array>) =>
          currentCrl(pki.intermediate, { scope: fields });
        const caOnly = yield* scoped([scope.onlyCaCerts]);
        const indirect = yield* scoped([scope.indirect]);
        const elsewhere = yield* scoped([
          scope.distributionPoint("http://crl.example.gov/other.crl"),
        ]);
        const here = yield* scoped([scope.distributionPoint(LEAF_POINT), scope.onlyUserCerts]);
        const rootCrl = pki.crls[0] ?? here;
        expect(yield* reasonOf(undefined, withCrls([rootCrl, caOnly]))).toBe("revocation-unknown");
        expect(yield* reasonOf(undefined, withCrls([rootCrl, indirect]))).toBe(
          "revocation-unknown",
        );
        expect(yield* reasonOf(undefined, withCrls([rootCrl, elsewhere]))).toBe(
          "revocation-unknown",
        );
        expect(yield* reasonOf(undefined, withCrls([rootCrl, here]))).toBe("verified");
      }),
  );

  it.effect("refuses a CRL from an issuer whose key usage leaves out cRLSign", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const noCrlSign = yield* issueIntermediate([
        basicConstraints(true, 0),
        keyUsage(5),
        policies(PIV_AUTH),
      ]);
      expect(yield* reasonOf([pki.leafDer, noCrlSign])).toBe("revocation-unknown");
    }),
  );

  it.effect("loads CRLs from an Effect on each verification", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      expect(yield* reasonOf(undefined, { revocation: { crls: Effect.succeed(pki.crls) } })).toBe(
        "verified",
      );
    }),
  );

  it.effect("asks a custom check about every certificate but the anchor, and refuses unknown", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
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
      expect(yield* reasonOf(undefined, check("good"))).toBe("verified");
      expect(asked).toStrictEqual(["1001", "2001"]);
      expect(yield* reasonOf(undefined, check("unknown"))).toBe("revocation-unknown");
      expect(yield* reasonOf(undefined, check("revoked"))).toBe("revoked");
    }),
  );
});

describe("ClientCertificateVerifier — layer", () => {
  it.effect("builds from its layer over the platform crypto", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const layer = ClientCertificate.ClientCertificateVerifier.layer(baseConfig()).pipe(
        Layer.provide(PlatformCrypto.layer),
      );
      const identity = yield* Effect.gen(function* () {
        const verifier = yield* ClientCertificate.ClientCertificateVerifier;
        return yield* verifier.verify([pki.leafDer, pki.intermediateDer]);
      }).pipe(Effect.provide(layer));
      expect(identity.serialNumber).toBe("1001");
    }),
  );
});

/** Whether what `chain` proves, if anything, is what the untouched chain does. */
const provesTheSame = (
  chain: ReadonlyArray<Uint8Array>,
  config: Partial<ClientCertificate.ClientCertificateConfig> = {},
) =>
  Effect.gen(function* () {
    const [expected, found] = [yield* verify(), yield* verify(chain, config)];

    assert(Result.isSuccess(expected));
    return Result.match(found, {
      onFailure: () => true,
      onSuccess: ({ fingerprint, ...identity }) => {
        const { fingerprint: original, ...issued } = expected.success;
        return encodeJson(identity) === encodeJson(issued) && fingerprint === original;
      },
    });
  });

describe("ClientCertificateVerifier — mutated certificates", () => {
  it.effect(
    "never prove another identity, whichever certificate or CRL was edited",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        expect(
          yield* failingByteSeeds([pki.leafDer, pki.intermediateDer], (bytes: Uint8Array) =>
            provesTheSame([bytes, pki.intermediateDer]),
          ),
        ).toEqual([]);
        expect(
          yield* failingByteSeeds([pki.intermediateDer, pki.leafDer], (bytes: Uint8Array) =>
            provesTheSame([pki.leafDer, bytes]),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );

  it.effect(
    "never lift a revocation when the CRL that lists it was edited",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const [rootCrl] = pki.crls;
        assert(rootCrl !== undefined);
        const revoking = yield* currentCrl(pki.intermediate, { revoked: ["1001", "1002"] });
        const samples = [revoking, rootCrl] as const;
        expect(
          yield* failingByteSeeds(samples, (bytes: Uint8Array) =>
            Effect.map(
              reasonOf(undefined, { revocation: { crls: [rootCrl, bytes] } }),
              (reason) => reason !== "verified",
            ),
          ),
        ).toEqual([]);
      }),
    FUZZ_TIMEOUT_MS,
  );
});
