import { domainToASCII, domainToUnicode } from "node:url";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { decodePunycode } from "./Punycode.ts";

// Letters from scripts a confusable label mixes, plus ASCII.
const Letter = Schema.Literals([
  ..."abcdefghijklmnopqrstuvwxyz0123456789".split(""),
  ..."äöüßéèñçøå".split(""),
  ..."аеорсухіјѕ".split(""),
  ..."αβγδεζηθικλμνοπρστυφχψω".split(""),
  ..."日本語中文한국어".split(""),
  ..."ابتثجحخدذ".split(""),
]);

describe("decodePunycode", () => {
  it.prop(
    "decodes what the URL parser encodes",
    [Schema.Array(Letter).check(Schema.isMinLength(1), Schema.isMaxLength(30))],
    ([letters]) => {
      const ascii = domainToASCII(letters.join(""));
      if (!ascii.startsWith("xn--")) return;
      expect(decodePunycode(ascii.slice(4))).toEqual(Option.some(domainToUnicode(ascii)));
    },
  );

  it.prop("answers any string with a label or none, never a throw", [Schema.String], ([input]) => {
    decodePunycode(input);
  });
});
