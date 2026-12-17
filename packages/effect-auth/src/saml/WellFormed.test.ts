import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Schema from "effect/Schema";
import * as Option from "effect/Option";
import { MAX_ELEMENT_DEPTH, wellFormedProblem } from "./WellFormed.ts";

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
});

const Name = Schema.String.check(
  Schema.isPattern(/^[A-Za-z_][\w.-]{0,8}(:[A-Za-z_][\w.-]{0,8})?$/),
);
const escapeText = (text: string): string =>
  text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const escapeAttribute = (text: string): string => escapeText(text).replaceAll('"', "&quot;");

/** One level of the generated document: its name, attributes, text and an empty sibling. */
const Level = Schema.Struct({
  name: Name,
  attributes: Schema.Array(Schema.String).check(Schema.isMaxLength(3)),
  text: Schema.String,
  hasSibling: Schema.Boolean,
});

/** A document nesting `levels` one inside the next, as deep as there are levels. */
const document = (levels: ReadonlyArray<typeof Level.Type>): string =>
  levels.reduceRight((inner, level) => {
    const attributes = level.attributes
      .map((value, index) => ` a${index}="${escapeAttribute(value)}"`)
      .join("");
    const sibling = level.hasSibling ? "<s/>" : "";
    return `<${level.name}${attributes}>${escapeText(level.text)}${inner}${sibling}</${level.name}>`;
  }, "");

describe("wellFormedProblem (properties)", () => {
  it.prop("answers any string without throwing", [Schema.String], ([xml]) => {
    wellFormedProblem(xml);
  });

  it.prop(
    "accepts every generated well-formed document up to the depth cap",
    [Schema.Array(Level).check(Schema.isMinLength(1), Schema.isMaxLength(MAX_ELEMENT_DEPTH - 1))],
    ([levels]) => {
      expectAccepted(document(levels));
    },
  );

  it.prop("refuses a generated document one level past the cap", [Level], ([level]) => {
    expectRefused(
      document(Array.from({ length: MAX_ELEMENT_DEPTH + 1 }, () => level)),
      /nest deeper/,
    );
  });
});
