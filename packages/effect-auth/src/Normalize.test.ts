import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as Errors from "./Errors.ts";
import {
  checkEmail,
  emailDomain,
  MAX_EMAIL_LENGTH,
  isEmailAddress,
  normalizeDomain,
  normalizeEmail,
  normalizePhoneNumber,
  normalizeUsername,
  parseEmail,
  STRICT_MAX_EMAIL_LENGTH,
} from "./Normalize.ts";

const refusal = (email: string, policy: "normalize" | "strict"): string =>
  Result.match(checkEmail(email, policy), {
    onSuccess: (stored) => `accepted as ${stored}`,
    onFailure: (rule) => rule,
  });

const addressOfLength = (length: number): string =>
  `${"a".repeat(length - "@example.com".length)}@example.com`;

describe("checkEmail", () => {
  it("rewrites into the comparison form under normalize", () => {
    expect(checkEmail("  Bob@Exämple.COM ", "normalize")).toEqual(
      Result.succeed("bob@xn--exmple-cua.com"),
    );
  });

  it.each(["normalize", "strict"] as const)(
    "refuses, under %s, an address without exactly one @",
    (policy) => {
      expect(refusal("", policy)).toBe("Email is required");
      expect(refusal("bob.example.com", policy)).toBe("Email must contain exactly one '@'");
      expect(refusal("a@acme.test@evil.example", policy)).toBe(
        "Email must contain exactly one '@'",
      );
    },
  );

  it("caps the length under each policy", () => {
    expect(Result.isSuccess(checkEmail(addressOfLength(MAX_EMAIL_LENGTH), "normalize"))).toBe(true);
    expect(refusal(addressOfLength(MAX_EMAIL_LENGTH + 1), "normalize")).toBe(
      `Email must be at most ${MAX_EMAIL_LENGTH} characters`,
    );
    expect(Result.isSuccess(checkEmail(addressOfLength(STRICT_MAX_EMAIL_LENGTH), "strict"))).toBe(
      true,
    );
    expect(refusal(addressOfLength(STRICT_MAX_EMAIL_LENGTH + 1), "strict")).toBe(
      `Email must be at most ${STRICT_MAX_EMAIL_LENGTH} characters`,
    );
  });

  it("keeps an address unchanged under strict", () => {
    expect(checkEmail(" ada.l+tag_1-x@mail.example.co ", "strict")).toEqual(
      Result.succeed("ada.l+tag_1-x@mail.example.co"),
    );
  });

  it("refuses rather than rewrites under strict", () => {
    const local = "Email local part must be non-empty and use only a-z, 0-9, '.', '_', '+' and '-'";
    const domain =
      "Email domain must use only a-z, 0-9, '.' and '-', with a dot between non-empty labels";
    expect(refusal("Ada@example.com", "strict")).toBe(local);
    expect(refusal("@example.com", "strict")).toBe(local);
    expect(refusal("ädä@example.com", "strict")).toBe(local);
    expect(refusal("ada@Example.com", "strict")).toBe(domain);
    expect(refusal("ada@exämple.com", "strict")).toBe(domain);
    expect(refusal("ada@localhost", "strict")).toBe(domain);
    expect(refusal("ada@.example.com", "strict")).toBe(domain);
    expect(refusal("ada@example..com", "strict")).toBe(domain);
    expect(refusal("ada@example.com.", "strict")).toBe(domain);
  });

  it.each(["a@b.co", "x+y@sub.example.org", "a_b-c.d@e-f.gh"])(
    "accepts %s under strict, and isEmailAddress agrees",
    (email) => {
      expect(Result.isSuccess(checkEmail(email, "strict"))).toBe(true);
      expect(isEmailAddress(email)).toBe(true);
    },
  );
});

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
    expect(Array.dedupe(Array.map(spellings, normalizeEmail))).toEqual(["bob@xn--exmple-cua.com"]);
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

  it("maps a capital the URL parser refuses as it maps the lower-case letter", () => {
    expect(normalizeDomain("\u10C2.com")).toBe(normalizeDomain("\u2D22.com"));
    expect(normalizeDomain("\u10C2.com")).toMatch(/^xn--/);
    expect(normalizeEmail("ada@\u10C2.com")).toBe(normalizeEmail("ada@\u2D22.com"));
  });

  it("maps a word-final capital sigma to σ, not to the different domain ς", () => {
    expect(normalizeDomain("ΟΔΟΣ.gr")).toBe(normalizeDomain("οδοσ.gr"));
    expect(normalizeDomain("ΟΔΟΣ.gr")).not.toBe(normalizeDomain("οδος.gr"));
  });

  it("is idempotent for every letter with a lower-case form", () => {
    const changed = Array.makeBy(0x1_ffff, (code) => String.fromCodePoint(code)).filter(
      (letter) => {
        if (letter.toLowerCase() === letter) return false;
        const once = normalizeEmail(`a@${letter}.com`);
        return normalizeEmail(once) !== once;
      },
    );
    expect(changed).toEqual([]);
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

describe("untrusted identifier properties", () => {
  it.prop("normalisers are idempotent", [Schema.String], ([input]) => {
    const email = normalizeEmail(input);
    const domain = normalizeDomain(input);
    const username = normalizeUsername(input);
    const phone = normalizePhoneNumber(input);
    expect(normalizeEmail(email)).toBe(email);
    expect(normalizeDomain(domain)).toBe(domain);
    expect(normalizeUsername(username)).toBe(username);
    expect(Option.flatMap(phone, normalizePhoneNumber)).toEqual(phone);
  });

  it.prop(
    "checkEmail answers a typed result for arbitrary input",
    [Schema.String, Schema.Literals(["normalize", "strict"])],
    ([input, policy]) => {
      const result = checkEmail(input, policy);
      expect(Option.exists(Result.getFailure(result), (error) => !Predicate.isString(error))).toBe(
        false,
      );
    },
  );

  it.effect.prop(
    "parseEmail never defects on arbitrary input",
    [Schema.String, Schema.Literals(["normalize", "strict"])],
    ([input, policy]) =>
      Effect.gen(function* () {
        const result = yield* Effect.result(parseEmail(input, policy));

        expect(
          Option.exists(
            Result.getFailure(result),
            (error) => !(error instanceof Errors.InvalidInputError),
          ),
        ).toBe(false);
        return true;
      }),
  );
});
