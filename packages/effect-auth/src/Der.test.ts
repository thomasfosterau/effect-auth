import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Der from "./Der.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { GOOD_CERTIFICATE } from "./testing/IdpCertificates.ts";
import { profileSignedBy, readCertificate } from "./X509.ts";

const certificateDer = (): Uint8Array => {
  const [block] = Der.pemBlocks(GOOD_CERTIFICATE);
  assert(block !== undefined, "the fixture is one PEM block");
  const der = Der.decodeBase64(block.body);
  assert(Result.isSuccess(der), "the fixture is base64");
  return der.success;
};

const GOOD = certificateDer();

/** Every element under `tlv`, read as constructed where it parses as such, each checked to sit inside its parent. */
const walk = (bytes: Uint8Array, tlv: Der.Tlv, depth: number): void => {
  expect(tlv.start).toBeLessThanOrEqual(tlv.end);
  if (depth === 0) return;
  const kids = Der.children(bytes, tlv);
  if (Result.isFailure(kids)) return;
  Arr.forEach(kids.success, (child) => {
    expect(child.offset).toBeGreaterThanOrEqual(tlv.start);
    expect(child.end).toBeLessThanOrEqual(tlv.end);
    walk(bytes, child, depth - 1);
  });
};

const mutate = (index: number, mask: number): Uint8Array => {
  const copy = GOOD.slice();
  const at = index % copy.length;
  copy[at] = (copy[at] ?? 0) ^ mask;
  return copy;
};

const Mask = Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 255 }));
const Index = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 1_000_000 }));

describe("Der", () => {
  it.prop(
    "reads any bytes as an element inside them or a refusal, never a throw",
    [Schema.Uint8Array],
    ([bytes]) => {
      const tlv = Der.readTlv(bytes, 0, bytes.length);
      if (Result.isFailure(tlv)) return;
      expect(tlv.success.end).toBeLessThanOrEqual(bytes.length);
      walk(bytes, tlv.success, 8);
    },
  );

  it.prop(
    "keeps every element of a flipped certificate inside its parent",
    [Index, Mask],
    ([index, mask]) => {
      const bytes = mutate(index, mask);
      const tlv = Der.readTlv(bytes, 0, bytes.length);
      if (Result.isSuccess(tlv)) walk(bytes, tlv.success, 8);
    },
  );
});

describe("X509.readCertificate", () => {
  it("reads the fixture", () => {
    expect(Result.isSuccess(readCertificate(GOOD))).toBe(true);
  });

  it.prop("answers any bytes with a certificate or a refusal", [Schema.Uint8Array], ([bytes]) => {
    readCertificate(bytes);
  });

  it.prop("answers every truncation with a refusal", [Index], ([index]) => {
    const cut = GOOD.subarray(0, index % GOOD.length);
    expect(Result.isFailure(readCertificate(cut))).toBe(true);
  });

  it.effect.prop(
    "never verifies a certificate with a byte of its signed part flipped",
    [Index, Mask],
    ([index, mask]) =>
      Effect.gen(function* () {
        const original = readCertificate(GOOD);
        assert(Result.isSuccess(original), "the fixture reads");
        const signedBy = profileSignedBy("classic", PlatformCrypto.context());
        expect(yield* signedBy(original.success, original.success)).toBe(true);

        // The signed part is the first child of the outer SEQUENCE.
        const outer = Der.readTlv(GOOD, 0, GOOD.length);
        assert(Result.isSuccess(outer), "the fixture is DER");
        const tbs = Der.readTlv(GOOD, outer.success.start, outer.success.end);
        assert(Result.isSuccess(tbs), "the fixture has a signed part");
        const span = tbs.success.end - tbs.success.offset;
        const flipped = mutate(tbs.success.offset + (index % span), mask);
        const read = readCertificate(flipped);
        if (Result.isFailure(read)) return;
        expect(yield* signedBy(read.success, original.success)).toBe(false);
      }),
  );
});
