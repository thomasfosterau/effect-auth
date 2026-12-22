import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Arbitrary from "effect/Arbitrary";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { MAX_ELEMENT_DEPTH, readRoot, wellFormedProblem } from "./WellFormed.ts";

const wellFormedDocument = Arbitrary.map(
  Arbitrary.all({
    depth: Arbitrary.schema(
      Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: MAX_ELEMENT_DEPTH })),
    ),
    name: Arbitrary.schema(Schema.Literals(["a", "p:Response", "_x"])),
    text: Arbitrary.schema(
      Schema.Literals(["", "plain", "&amp;", "&#38;", "<![CDATA[<raw>&x;]]>"]),
    ),
  }),
  ({ depth, name, text }) => `<${name} a="1">`.repeat(depth) + text + `</${name}>`.repeat(depth),
);

const excessiveDocument = Arbitrary.map(
  Arbitrary.schema(Schema.Int.check(Schema.isBetween({ minimum: 1, maximum: 8 }))),
  (depth) => nested(MAX_ELEMENT_DEPTH + depth),
);

const expectAccepted = (xml: string) =>
  expect(Option.getOrUndefined(wellFormedProblem(xml))).toBe(undefined);
const expectRefused = (xml: string, reason: RegExp) =>
  expect(Option.getOrElse(wellFormedProblem(xml), () => "accepted")).toMatch(reason);

const nested = (depth: number) => "<a>".repeat(depth) + "</a>".repeat(depth);

describe("wellFormedProblem", () => {
  it("accepts the shapes a SAML response uses", () => {
    expectAccepted(
      `<?xml version="1.0" encoding="UTF-8"?>\n<!-- IdP --><p:R xmlns:p="urn:x" A='1' B="&amp;&#38;&#x26;"><p:I>a &lt; b &gt; c</p:I><![CDATA[<raw>&x;]]><e/></p:R>\n`,
    );
  });

  it("caps nesting depth", () => {
    expectAccepted(nested(MAX_ELEMENT_DEPTH));
    expectRefused(nested(MAX_ELEMENT_DEPTH + 1), /nest deeper/);
  });

  it("refuses what makes node-saml's parser recover once per element", () => {
    expectRefused("<a>".repeat(10), /never closed/);
    expectRefused("<r><a><b></a></b></r>", /does not match/);
    expectRefused("<r>&x;</r>", /undefined entity in text/);
    expectRefused(`<r a="&x;"/>`, /undefined entity in attribute/);
    expectRefused(`<r a="1" a="2"/>`, /duplicate attribute/);
    expectRefused(`<r a=1/>`, /unquoted/);
    expectRefused(`<r a="<"/>`, /"<" in attribute/);
    expectRefused(`<r a="1"b="2"/>`, /whitespace before an attribute/);
    expectRefused("<1/>", /tag name/);
  });

  it("refuses document type declarations and anything outside one root", () => {
    expectRefused(`<!DOCTYPE r [<!ENTITY x "y">]><r/>`, /document type declarations/);
    expectRefused("<r/><r/>", /second root/);
    expectRefused("text<r/>", /outside the root/);
    expectRefused("<r/>text", /outside the root/);
    expectRefused("<!-- only a comment -->", /no root/);
    expectRefused("<r><!-- open", /unterminated comment/);
  });

  it("stays linear on long runs of what it reads character by character", () => {
    const started = performance.now();
    wellFormedProblem(`<a${" ".repeat(60_000)}x>`);
    wellFormedProblem(`<r>${"&amp;".repeat(12_000)}</r>`);
    wellFormedProblem(`<r>${"<a b='1' c='2'/>".repeat(4_000)}</r>`);
    expect(performance.now() - started).toBeLessThan(200);
  });

  it.prop("never throws on arbitrary input", [Schema.String], ([xml]) => {
    expect(() => wellFormedProblem(xml)).not.toThrow();
  });

  it.prop(
    "accepts generated well-formed documents within the depth cap",
    [wellFormedDocument],
    ([xml]) => {
      expect(wellFormedProblem(xml)).toEqual(Option.none());
    },
  );

  it.prop("refuses generated documents beyond the depth cap", [excessiveDocument], ([xml]) => {
    expect(Option.isSome(wellFormedProblem(xml))).toBe(true);
  });
});

const expectUnread = (xml: string, reason: RegExp) =>
  expect(Result.getFailure(readRoot(xml, "I"))).toEqual(Option.some(expect.stringMatching(reason)));

describe("readRoot", () => {
  it("reads the root's own attributes and its direct children's text", () => {
    const xml = `<?xml version="1.0"?><!-- <p:R ID="decoy"><p:I>decoy</p:I></p:R> --><p:R ID="_1" B='&lt;&#65;&#x42;'><p:I> a &amp; b </p:I><x C="inner"><p:I>nested</p:I></x><I/></p:R>`;
    expect(readRoot(xml, "I")).toEqual(
      Result.succeed({ attributes: { ID: "_1", B: "<AB" }, texts: ["a & b", ""] }),
    );
  });

  it("refuses markup two readers could read differently", () => {
    expectUnread("<R><I>a<!-- -->b</I></R>", /markup inside "I"/);
    expectUnread("<R><I><![CDATA[a]]></I></R>", /markup inside "I"/);
    expectUnread("<R><I><b/></I></R>", /markup inside "I"/);
    expectUnread("<R><I>&#x110000;</I></R>", /not well-formed/);
    expectUnread("<R><I></R>", /does not match/);
  });
});
