import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Arbitrary from "effect/Arbitrary";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Der from "./Der.ts";
import * as X509 from "./X509.ts";
import { GOOD_CERTIFICATE } from "./testing/IdpCertificates.ts";

const certificateItems = Result.getSuccess(X509.derItems(GOOD_CERTIFICATE, "CERTIFICATE"));
assert(Option.isSome(certificateItems), "certificate fixture parses");
const certificateDerOption = Arr.head(certificateItems.value);
assert(Option.isSome(certificateDerOption), "certificate fixture is non-empty");
const certificateDer = certificateDerOption.value;

const certificateMutation = Arbitrary.map(
  Arbitrary.all({
    at: Arbitrary.schema(
      Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: certificateDer.length - 1 })),
    ),
    bit: Arbitrary.schema(Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 7 }))),
    truncate: Arbitrary.schema(Schema.Boolean),
  }),
  ({ at, bit, truncate }) => {
    if (truncate) return certificateDer.slice(0, at);
    const mutated = certificateDer.slice();
    const byte = mutated[at];
    if (byte !== undefined) mutated[at] = byte ^ (1 << bit);
    return mutated;
  },
);

const TlvRecord = Schema.Struct({
  tag: Schema.Int,
  tagNumber: Schema.Int,
  offset: Schema.Int,
  start: Schema.Int,
  end: Schema.Int,
});

const expectCertificateRead = (der: Uint8Array) => {
  const result = X509.readCertificate(der);
  expect(Option.exists(Result.getFailure(result), (error) => !P.isString(error))).toBe(false);
};

describe("dottedOid", () => {
  it("reads base-128 arcs", () => {
    const tlv: Der.Tlv = { tag: Der.TAG.oid, tagNumber: 0, offset: 0, start: 0, end: 2 };
    expect(Der.dottedOid(Uint8Array.of(42, 3), tlv)).toEqual(Result.succeed("1.2.3"));
  });

  it("rejects an empty object identifier", () => {
    const tlv: Der.Tlv = { tag: Der.TAG.oid, tagNumber: 0, offset: 0, start: 0, end: 0 };
    expect(Der.dottedOid(new Uint8Array(), tlv)).toEqual(Result.fail("empty object identifier"));
  });
});

describe("untrusted DER and X.509 input", () => {
  it.prop("readTlv and children stay within their bounds", [Schema.Uint8Array], ([bytes]) => {
    const parent = Result.getSuccess(Der.readTlv(bytes, 0, bytes.length));
    expect(
      Option.exists(
        parent,
        (tlv) =>
          tlv.offset < 0 || tlv.start < tlv.offset || tlv.end < tlv.start || tlv.end > bytes.length,
      ),
    ).toBe(false);
    const nested = Option.flatMap(parent, (tlv) =>
      Option.map(Result.getSuccess(Der.children(bytes, tlv)), (children) => ({ tlv, children })),
    );
    expect(
      Option.exists(nested, ({ tlv, children }) =>
        children.some((child) => child.offset < tlv.start || child.end > tlv.end),
      ),
    ).toBe(false);
  });

  it.prop(
    "nth returns the requested tag or a typed failure",
    [Schema.Array(TlvRecord), Schema.Int, Schema.Int],
    ([list, index, tag]) =>
      Result.match(Der.nth(list, index, tag, "an element"), {
        onSuccess: (found) => found.tag === tag,
        onFailure: (error) => P.isString(error),
      }),
  );

  it.prop(
    "readCertificate answers arbitrary bytes without a defect",
    [Schema.Uint8Array],
    ([der]) => {
      expectCertificateRead(der);
    },
  );

  it.prop(
    "readCertificate answers truncations and bit flips without a defect",
    [certificateMutation],
    ([der]) => {
      expectCertificateRead(der);
    },
  );
});
