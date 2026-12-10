import { describe, expect, it } from "vite-plus/test";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import {
  emailDomain,
  isEmailAddress,
  normalizeDomain,
  normalizeEmail,
  normalizePhoneNumber,
} from "./Normalize.ts";

describe("normalizeEmail", () => {
  it("trims and lower-cases an ASCII address", () => {
    expect(normalizeEmail("  Bob@Example.COM ")).toBe("bob@example.com");
  });

  it("makes every spelling of an internationalised domain one identifier", () => {
    const spellings = [
      "bob@exämple.com", // precomposed
      "bob@exämple.com", // decomposed
      "bob@EXÄMPLE.com",
      "bob@xn--exmple-cua.com",
      "bob@XN--EXMPLE-CUA.COM",
    ];
    expect(Arr.dedupe(Arr.map(spellings, normalizeEmail))).toEqual(["bob@xn--exmple-cua.com"]);
  });

  it("keeps an internationalised domain distinct from its ASCII look-alike", () => {
    expect(normalizeEmail("bob@exämple.com")).not.toBe(normalizeEmail("bob@example.com"));
  });

  it("maps full-width domain letters to ASCII", () => {
    expect(normalizeEmail("bob@ｅｘａｍｐｌｅ.com")).toBe("bob@example.com");
  });

  it("NFC-normalises the local part and keeps it Unicode", () => {
    expect(normalizeEmail("Jäger@example.com")).toBe("jäger@example.com");
  });

  it("splits at the last @", () => {
    expect(normalizeEmail('"a@b"@Exämple.com')).toBe('"a@b"@xn--exmple-cua.com');
  });

  it("normalises a value with no @ as a whole", () => {
    expect(normalizeEmail(" Jäger ")).toBe("jäger");
  });
});

describe("normalizeDomain", () => {
  it("uses UTS 46 non-transitional processing", () => {
    expect(normalizeDomain("faß.de")).toBe("xn--fa-hia.de");
  });

  it("falls back to lower case and NFC when the domain is not a valid IDN", () => {
    // Labels the URL parser would refuse, split, decode or read as an address.
    expect(normalizeDomain("Exämple%2e.com")).toBe("exämple%2e.com");
    expect(normalizeDomain("[Ä::1]")).toBe("[ä::1]");
    expect(normalizeDomain("１.２.３.４")).toBe("１.２.３.４");
    expect(normalizeDomain("xn--ä.com")).toBe("xn--ä.com");
  });
});

describe("isEmailAddress and emailDomain", () => {
  it("accept one plain addr-spec and read its normalized domain", () => {
    expect(isEmailAddress(" Bob@Exämple.com ")).toBe(true);
    expect(emailDomain(" Bob@Exämple.com ")).toBe("xn--exmple-cua.com");
    expect(emailDomain("first.last+tag@sub.acme.test")).toBe("sub.acme.test");
  });

  it.each([
    "x@acme.test@evil.example",
    '"x@acme.test"@evil.example',
    "@acme.test",
    "x@",
    "x",
    "x@acme",
    "x@.acme.test",
    "x@acme.test.",
    "x@acme..test",
    "x y@acme.test",
    "x@acme test",
    "x@[127.0.0.1]",
    "x@acme.test/evil",
    "x\u0000@acme.test",
    "x@acme.test\u0007",
    `${"a".repeat(65)}@acme.test`,
  ])("refuse %j, which two parsers could split differently", (address) => {
    expect(isEmailAddress(address)).toBe(false);
    expect(emailDomain(address)).toBe("");
  });
});

describe("normalizePhoneNumber", () => {
  it("accepts E.164 with surrounding whitespace trimmed", () => {
    expect(normalizePhoneNumber("  +15550100 ")).toEqual(Option.some("+15550100"));
    expect(normalizePhoneNumber("+442071234567")).toEqual(Option.some("+442071234567"));
  });

  it.each(["+1 555 0100", "+1-555-0100", "15550100", "+0123456", "+1234567890123456", "+", ""])(
    "refuses %j, so one number has one spelling",
    (spelling) => {
      expect(normalizePhoneNumber(spelling)).toEqual(Option.none());
    },
  );
});
