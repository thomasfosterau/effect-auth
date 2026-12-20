import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Arbitrary from "effect/Arbitrary";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { domainToASCII } from "node:url";
import { decodePunycode } from "./Punycode.ts";

const asciiLetters = Arbitrary.schema(Schema.Literals(["a", "b", "c", "x", "y", "z", "0", "1"]));
const unicodeLetters = Arbitrary.schema(
  Schema.Literals(["ä", "ö", "ü", "ß", "é", "α", "β", "ж", "я", "例", "山", "한"]),
);

const unicodeLabel = Arbitrary.filter(
  Arbitrary.map(
    Arbitrary.all({
      ascii: Arbitrary.array(asciiLetters, { maxLength: 8 }),
      unicode: Arbitrary.array(unicodeLetters, { minLength: 1, maxLength: 4 }),
    }),
    ({ ascii, unicode }) => [...ascii, ...unicode].join(""),
  ),
  (label) => domainToASCII(label).startsWith("xn--"),
);

describe("decodePunycode", () => {
  it.prop("decodes the IDNA body of generated Unicode labels", [unicodeLabel], ([label]) => {
    const ascii = domainToASCII(label);
    expect(decodePunycode(ascii.slice("xn--".length))).toEqual(Option.some(label));
  });

  it.prop("never throws on arbitrary input", [Schema.String], ([input]) => {
    expect(() => decodePunycode(input)).not.toThrow();
  });
});
