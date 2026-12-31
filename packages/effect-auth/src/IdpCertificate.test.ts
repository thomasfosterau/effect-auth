import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import { describe, expect, it } from "vite-plus/test";
import {
  assessPinnedCertificates,
  CERTIFICATE_EXPIRY_WARNING_MS,
  readPinnedKey,
} from "./IdpCertificate.ts";
import {
  CA_CERTIFICATE,
  EC_P256_CERTIFICATE,
  FIXTURE_NOT_AFTER,
  GOOD_CERTIFICATE,
  GOOD_PUBLIC_KEY,
  KEY_ENCIPHERMENT_CERTIFICATE,
  PLAIN_CERTIFICATE,
  WEAK_PUBLIC_KEY,
  WEAK_RSA_CERTIFICATE,
} from "./testing/IdpCertificates.ts";

const DAY = 24 * 60 * 60 * 1000;
const NOW = FIXTURE_NOT_AFTER - 10 * 365 * DAY;

const bareBase64 = (pem: string): string =>
  pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, "");

const refusalsOf = (...entries: ReadonlyArray<string>) =>
  assessPinnedCertificates(entries, NOW).refusals;

/** The facts read from `entry`, or the reason it was refused. */
const factsOf = (entry: string) =>
  Result.match(readPinnedKey(entry), {
    onSuccess: (facts) => facts,
    onFailure: (reason) => reason,
  });

const assessedAt = (now: number) => assessPinnedCertificates([GOOD_CERTIFICATE], now);

describe("readPinnedKey", () => {
  it("reads the key, CA flag, key usage and notAfter of a certificate", () => {
    expect(factsOf(GOOD_CERTIFICATE)).toStrictEqual({
      key: { type: "rsa", modulusBits: 2048 },
      certificate: Option.some({
        isCa: false,
        digitalSignature: Option.some(true),
        notAfter: FIXTURE_NOT_AFTER,
      }),
    });
  });

  it("reads a certificate's bare base64, as IdP metadata carries it", () => {
    expect(readPinnedKey(bareBase64(GOOD_CERTIFICATE))).toStrictEqual(
      readPinnedKey(GOOD_CERTIFICATE),
    );
  });

  it("reads a bare public key, with no certificate facts", () => {
    expect(factsOf(GOOD_PUBLIC_KEY)).toStrictEqual({
      key: { type: "rsa", modulusBits: 2048 },
      certificate: Option.none(),
    });
  });

  it("reads an elliptic-curve key's curve", () => {
    expect(factsOf(EC_P256_CERTIFICATE)).toMatchObject({ key: { type: "ec", curve: "P-256" } });
  });

  it("refuses what is not one certificate or public key", () => {
    const good = bareBase64(GOOD_CERTIFICATE);
    const cases = {
      notBase64: "PEM",
      notDer: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----",
      truncated: good.slice(0, 200),
      trailing: `${good.slice(0, -4)}${btoa("xx")}`,
      twoBlocks: `${GOOD_CERTIFICATE}\n${GOOD_CERTIFICATE}`,
      privateKey: "-----BEGIN PRIVATE KEY-----\nMAA=\n-----END PRIVATE KEY-----",
    };
    expect(Record.map(cases, (entry) => Result.isFailure(readPinnedKey(entry)))).toStrictEqual(
      Record.map(cases, () => true),
    );
  });
});

describe("assessPinnedCertificates", () => {
  it("accepts an end-entity RSA 2048 or P-256 certificate, with or without extensions", () => {
    expect(
      assessPinnedCertificates(
        [GOOD_CERTIFICATE, EC_P256_CERTIFICATE, PLAIN_CERTIFICATE, GOOD_PUBLIC_KEY],
        NOW,
      ),
    ).toStrictEqual({ refusals: [], warnings: [] });
  });

  it("refuses an RSA key under 2048 bits, pinned as a certificate or bare", () => {
    expect(refusalsOf(WEAK_RSA_CERTIFICATE)).toStrictEqual([
      expect.stringMatching(/idpCertificates\[0\] holds an RSA 1024-bit key/),
    ]);
    expect(refusalsOf(GOOD_CERTIFICATE, WEAK_PUBLIC_KEY)).toStrictEqual([
      expect.stringMatching(/idpCertificates\[1\] holds an RSA 1024-bit key/),
    ]);
  });

  it("refuses a CA certificate", () => {
    expect(refusalsOf(CA_CERTIFICATE)).toStrictEqual([
      expect.stringMatching(/idpCertificates\[0\] is a CA certificate/),
    ]);
  });

  it("refuses an entry that does not parse, naming it", () => {
    expect(refusalsOf(GOOD_CERTIFICATE, "PEM")).toStrictEqual([
      expect.stringMatching(/^idpCertificates\[1\] /),
    ]);
  });

  it("warns, without refusing, when keyUsage leaves out digitalSignature", () => {
    expect(assessPinnedCertificates([KEY_ENCIPHERMENT_CERTIFICATE], NOW)).toStrictEqual({
      refusals: [],
      warnings: [
        {
          index: 0,
          code: "no-digital-signature",
          message: expect.stringContaining("digitalSignature"),
        },
      ],
    });
  });

  it("warns within 30 days of notAfter and after it, never refusing", () => {
    expect(assessedAt(FIXTURE_NOT_AFTER - CERTIFICATE_EXPIRY_WARNING_MS - DAY)).toStrictEqual({
      refusals: [],
      warnings: [],
    });
    expect(assessedAt(FIXTURE_NOT_AFTER - 10 * DAY).warnings).toStrictEqual([
      { index: 0, code: "expires-soon", message: expect.stringContaining("2036-12-07") },
    ]);
    expect(assessedAt(FIXTURE_NOT_AFTER + 1).warnings).toStrictEqual([
      { index: 0, code: "expired", message: expect.stringContaining("2036-12-07") },
    ]);
    expect(assessedAt(FIXTURE_NOT_AFTER + 1).refusals).toStrictEqual([]);
  });
});
