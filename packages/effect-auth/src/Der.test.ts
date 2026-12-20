import { describe, expect, it } from "vite-plus/test";
import * as Result from "effect/Result";
import * as Der from "./Der.ts";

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
