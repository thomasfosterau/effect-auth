import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { failureOf, successOf } from "../testing/ResultAssertions.ts";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import * as TestClock from "effect/testing/TestClock";
import * as Predicate from "effect/Predicate";
import * as Otp from "./Otp.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { atTestEpoch } from "../testing/TestEpoch.ts";

describe("OTP Secret Generation", () => {
  it.effect("should generate random bytes", () =>
    Effect.gen(function* () {
      const secret = yield* Otp.generateSecret(PlatformCrypto.instance, 20);

      expect(secret).toBeInstanceOf(Uint8Array);
      expect(secret.length).toBe(20);
    }),
  );

  it.effect("should generate different secrets each time", () =>
    Effect.gen(function* () {
      const secret1 = yield* Otp.generateSecret(PlatformCrypto.instance, 20);
      const secret2 = yield* Otp.generateSecret(PlatformCrypto.instance, 20);

      expect(secret1).not.toEqual(secret2);
    }),
  );

  it.effect("should generate base32-encoded secret", () =>
    Effect.gen(function* () {
      const secret = yield* Otp.generateBase32Secret(PlatformCrypto.instance, 20);

      expect(Predicate.isString(secret)).toBe(true);
      expect(secret.length).toBeGreaterThan(0);
      // Base32 should only contain A-Z and 2-7
      expect(/^[A-Z2-7]+$/.test(secret)).toBe(true);
    }),
  );
});

describe("Base32 Encoding/Decoding", () => {
  it.effect("should encode and decode correctly", () =>
    Effect.gen(function* () {
      const original = Buffer.from("Hello, World!");
      const encoded = Otp.encodeBase32(original);
      const decoded = yield* Otp.decodeBase32(encoded);

      expect(new TextDecoder().decode(decoded)).toBe(original.toString());
    }),
  );

  it.effect("should handle empty buffer", () =>
    Effect.gen(function* () {
      const original = Buffer.from("");
      const encoded = Otp.encodeBase32(original);
      const decoded = yield* Otp.decodeBase32(encoded);

      expect(new TextDecoder().decode(decoded)).toBe("");
    }),
  );

  it.effect("should decode lowercase base32", () =>
    Effect.gen(function* () {
      const uppercase = "JBSWY3DPEBLW64TMMQ======";
      const lowercase = uppercase.toLowerCase();

      const decodedUpper = yield* Otp.decodeBase32(uppercase);
      const decodedLower = yield* Otp.decodeBase32(lowercase);

      expect(decodedUpper).toEqual(decodedLower);
    }),
  );

  it.effect("should handle padding characters", () =>
    Effect.gen(function* () {
      const withPadding = "JBSWY3DPEBLW64TMMQ======";
      const withoutPadding = "JBSWY3DPEBLW64TMMQ";

      const decoded1 = yield* Otp.decodeBase32(withPadding);
      const decoded2 = yield* Otp.decodeBase32(withoutPadding);

      expect(decoded1).toEqual(decoded2);
    }),
  );

  it.each([
    ["", ""],
    ["f", "MY"],
    ["fo", "MZXQ"],
    ["foo", "MZXW6"],
    ["foob", "MZXW6YQ"],
    ["fooba", "MZXW6YTB"],
    ["foobar", "MZXW6YTBOI"],
  ])("matches the RFC 4648 test vector %j -> %j", async (text, encoded) => {
    const bytes = new TextEncoder().encode(text);
    expect(Otp.encodeBase32(bytes)).toBe(encoded);
    expect(await Effect.runPromise(Otp.decodeBase32(encoded))).toEqual(bytes);
  });

  it.effect("round-trips a large buffer", () =>
    Effect.gen(function* () {
      const original = Uint8Array.from({ length: 100_000 }, (_, index) => (index * 131) & 0xff);
      const decoded = yield* Otp.decodeBase32(Otp.encodeBase32(original));
      expect(decoded).toEqual(original);
    }),
  );

  it.effect("should fail on invalid base32 characters", () =>
    Effect.gen(function* () {
      const result = yield* Effect.result(Otp.decodeBase32("INVALID@CHARS"));

      expect(result._tag).toBe("Failure");
    }),
  );
});

describe("HOTP (RFC 4226)", () => {
  // RFC 4226 Appendix D - Test Values
  // Secret: "12345678901234567890" (ASCII) = 0x3132333435363738393031323334353637383930
  const rfcSecret = Buffer.from("12345678901234567890", "ascii");

  // Expected HOTP values from RFC 4226
  const rfcTestVectors = [
    { counter: 0, otp: "755224" },
    { counter: 1, otp: "287082" },
    { counter: 2, otp: "359152" },
    { counter: 3, otp: "969429" },
    { counter: 4, otp: "338314" },
    { counter: 5, otp: "254676" },
    { counter: 6, otp: "287922" },
    { counter: 7, otp: "162583" },
    { counter: 8, otp: "399871" },
    { counter: 9, otp: "520489" },
  ];

  rfcTestVectors.forEach(({ counter, otp }) => {
    it.effect(`should generate correct HOTP for counter ${counter}`, () =>
      Effect.gen(function* () {
        const result = yield* Otp.generateHotp(rfcSecret, counter, {
          digits: 6,
          algorithm: "sha1",
        });

        expect(result).toBe(otp);
      }),
    );
  });

  it.effect("should verify correct HOTP token", () =>
    Effect.gen(function* () {
      const token = "755224";
      const isValid = yield* Otp.verifyHotp(token, rfcSecret, 0, { digits: 6, algorithm: "sha1" });

      expect(isValid).toBe(true);
    }),
  );

  it.effect("should reject incorrect HOTP token", () =>
    Effect.gen(function* () {
      const token = "123456";
      const isValid = yield* Otp.verifyHotp(token, rfcSecret, 0, { digits: 6, algorithm: "sha1" });

      expect(isValid).toBe(false);
    }),
  );

  it.effect("should reject HOTP with wrong counter", () =>
    Effect.gen(function* () {
      const token = "755224"; // Valid for counter 0
      const isValid = yield* Otp.verifyHotp(token, rfcSecret, 1, { digits: 6, algorithm: "sha1" });

      expect(isValid).toBe(false);
    }),
  );

  it.effect("should support different digit lengths", () =>
    Effect.gen(function* () {
      const result = yield* Otp.generateHotp(rfcSecret, 0, { digits: 8, algorithm: "sha1" });

      expect(result.length).toBe(8);
    }),
  );

  it.effect("should work with base32-encoded secret", () =>
    Effect.gen(function* () {
      const base32Secret = Otp.encodeBase32(rfcSecret);
      const result = yield* Otp.generateHotp(base32Secret, 0, { digits: 6, algorithm: "sha1" });

      expect(result).toBe("755224");
    }),
  );
});

describe("TOTP (RFC 6238)", () => {
  const rfcSecret = Buffer.from("12345678901234567890", "ascii");
  const seeds = {
    sha1: rfcSecret,
    sha256: Buffer.from("12345678901234567890123456789012", "ascii"),
    sha512: Buffer.from(
      "1234567890123456789012345678901234567890123456789012345678901234",
      "ascii",
    ),
  } as const;

  // RFC 6238 Appendix B: T (seconds), then the 8-digit code per algorithm.
  const vectors: ReadonlyArray<readonly [number, string, string, string]> = [
    [59, "94287082", "46119246", "90693936"],
    [1111111109, "07081804", "68084774", "25091201"],
    [1111111111, "14050471", "67062674", "99943326"],
    [1234567890, "89005924", "91819424", "93441116"],
    [2000000000, "69279037", "90698825", "38618901"],
    [20000000000, "65353130", "77737706", "47863826"],
  ];
  const cases = vectors.flatMap(([time, sha1, sha256, sha512]) =>
    (
      [
        ["sha1", sha1],
        ["sha256", sha256],
        ["sha512", sha512],
      ] as const
    ).map(([algorithm, code]) => ({ time, algorithm, code })),
  );

  it.effect.each(cases)("Appendix B: T=$time $algorithm is $code", ({ time, algorithm, code }) =>
    Effect.gen(function* () {
      yield* TestClock.setTime(time * 1000);
      const config = { digits: 8, period: 30, algorithm, window: 0 } as const;

      expect(yield* Otp.generateTotp(seeds[algorithm], config)).toBe(code);
      const counter = yield* Otp.verifyTotp(code, seeds[algorithm], config);
      expect(counter).toEqual(Option.some(Math.floor(time / 30)));
    }),
  );

  it.effect("accepts a base32 secret the same as its bytes", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(59_000);
      const code = yield* Otp.generateTotp(Otp.encodeBase32(rfcSecret), { digits: 8 });

      expect(code).toBe("94287082");
    }),
  );

  it.effect("defaults to six digits, SHA-1 and 30-second steps", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(59_000);

      expect(yield* Otp.generateTotp(rfcSecret)).toBe("287082");
    }),
  );

  it.effect("rejects a code from no step in the window", () =>
    Effect.gen(function* () {
      yield* TestClock.setTime(59_000);

      expect(Option.isNone(yield* Otp.verifyTotp("000000", rfcSecret))).toBe(true);
    }),
  );

  // The clock sits at the start of step 100; each code is generated at its own step.
  const step = 100;
  const codeAt = (offset: number, period = 30) =>
    Effect.gen(function* () {
      yield* TestClock.setTime((step + offset) * period * 1000);
      const code = yield* Otp.generateTotp(rfcSecret, { period });
      yield* TestClock.setTime(step * period * 1000);

      return code;
    });

  it.effect.each([-1, 0, 1])("window 1 accepts step %i and returns its counter", (offset) =>
    Effect.gen(function* () {
      const code = yield* codeAt(offset);

      expect(yield* Otp.verifyTotp(code, rfcSecret, { window: 1 })).toEqual(
        Option.some(step + offset),
      );
    }),
  );

  it.effect.each([-2, 2])("window 1 refuses step %i", (offset) =>
    Effect.gen(function* () {
      const code = yield* codeAt(offset);

      expect(Option.isNone(yield* Otp.verifyTotp(code, rfcSecret, { window: 1 }))).toBe(true);
    }),
  );

  it.effect.each([-1, 1])("window 0 refuses step %i", (offset) =>
    Effect.gen(function* () {
      const code = yield* codeAt(offset);

      expect(Option.isNone(yield* Otp.verifyTotp(code, rfcSecret, { window: 0 }))).toBe(true);
    }),
  );

  it.effect("window 0 accepts the current step", () =>
    Effect.gen(function* () {
      const code = yield* codeAt(0);

      expect(yield* Otp.verifyTotp(code, rfcSecret, { window: 0 })).toEqual(Option.some(step));
    }),
  );

  it.effect("counts steps by a custom period", () =>
    Effect.gen(function* () {
      const code = yield* codeAt(-1, 60);

      expect(yield* Otp.verifyTotp(code, rfcSecret, { period: 60 })).toEqual(Option.some(step - 1));
    }),
  );
});

describe("OTP URI Generation", () => {
  it("should generate TOTP URI", () => {
    const uri = Otp.generateOtpUri({
      type: "totp",
      label: "user@example.com",
      issuer: "MyApp",
      secret: "JBSWY3DPEHPK3PXP",
    }).pipe(successOf);

    expect(uri).toContain("otpauth://totp/");
    expect(uri).toContain("MyApp:user%40example.com");
    expect(uri).toContain("secret=JBSWY3DPEHPK3PXP");
    expect(uri).toContain("issuer=MyApp");
  });

  it("should generate HOTP URI with counter", () => {
    const uri = Otp.generateOtpUri({
      type: "hotp",
      label: "user@example.com",
      issuer: "MyApp",
      secret: "JBSWY3DPEHPK3PXP",
      counter: 0,
    }).pipe(successOf);

    expect(uri).toContain("otpauth://hotp/");
    expect(uri).toContain("counter=0");
  });

  it("should include optional parameters", () => {
    const uri = Otp.generateOtpUri({
      type: "totp",
      label: "user@example.com",
      issuer: "MyApp",
      secret: "JBSWY3DPEHPK3PXP",
      period: 60,
      digits: 8,
      algorithm: "sha256",
    }).pipe(successOf);

    expect(uri).toContain("period=60");
    expect(uri).toContain("digits=8");
    expect(uri).toContain("algorithm=SHA256");
  });

  it("should encode special characters in label and issuer", () => {
    const uri = Otp.generateOtpUri({
      type: "totp",
      label: "user+test@example.com",
      issuer: "My App & Co.",
      secret: "JBSWY3DPEHPK3PXP",
    }).pipe(successOf);

    expect(uri).toContain("My%20App%20%26%20Co.");
    expect(uri).toContain("user%2Btest%40example.com");
  });

  it("should not include default values", () => {
    const uri = Otp.generateOtpUri({
      type: "totp",
      label: "user@example.com",
      issuer: "MyApp",
      secret: "JBSWY3DPEHPK3PXP",
      period: 30, // default
      digits: 6, // default
      algorithm: "sha1", // default
    }).pipe(successOf);

    expect(uri).not.toContain("period=");
    expect(uri).not.toContain("digits=");
    expect(uri).not.toContain("algorithm=");
  });
});

describe("Integration Tests", () => {
  it.effect("should work end-to-end for TOTP enrollment", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      // Step 1: Generate a secret
      const secret = yield* Otp.generateBase32Secret(PlatformCrypto.instance, 20);

      // Step 2: Generate URI for QR code
      const uri = Otp.generateOtpUri({
        type: "totp",
        label: "test@example.com",
        issuer: "TestApp",
        secret,
      }).pipe(successOf);

      expect(uri).toContain("otpauth://totp/");

      // Step 3: Generate TOTP
      const token = yield* Otp.generateTotp(secret);

      // Step 4: Verify TOTP
      const counter = yield* Otp.verifyTotp(token, secret);

      expect(Option.isNone(counter)).toBe(false);
    }),
  );

  it.effect("should work end-to-end for HOTP enrollment", () =>
    Effect.gen(function* () {
      // Step 1: Generate a secret
      const secret = yield* Otp.generateBase32Secret(PlatformCrypto.instance, 20);

      // Step 2: Generate URI for QR code with initial counter
      const uri = Otp.generateOtpUri({
        type: "hotp",
        label: "test@example.com",
        issuer: "TestApp",
        secret,
        counter: 0,
      }).pipe(successOf);

      expect(uri).toContain("otpauth://hotp/");
      expect(uri).toContain("counter=0");

      // Step 3: Generate HOTP for counter 0
      const token = yield* Otp.generateHotp(secret, 0);

      // Step 4: Verify HOTP
      const isValid = yield* Otp.verifyHotp(token, secret, 0);

      expect(isValid).toBe(true);
    }),
  );
});

describe("Input Validation and Edge Cases", () => {
  const validSecret = Otp.encodeBase32(Buffer.from("12345678901234567890", "ascii"));

  describe("generateSecret validation", () => {
    it.effect("should reject length less than 16 bytes", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateSecret(PlatformCrypto.instance, 15));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("at least 16 bytes");
      }),
    );

    it.effect("should reject negative length", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateSecret(PlatformCrypto.instance, -1));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
      }),
    );

    it.effect("should reject non-integer length", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateSecret(PlatformCrypto.instance, 20.5));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
      }),
    );
  });

  describe("generateHotp validation", () => {
    it.effect("should reject negative counter", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateHotp(validSecret, -1));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("non-negative");
      }),
    );

    it.effect("should reject non-integer counter", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateHotp(validSecret, 1.5));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
      }),
    );

    it.effect("should reject digits less than 6", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateHotp(validSecret, 0, { digits: 5 }));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("between 6 and 8");
      }),
    );

    it.effect("should reject digits greater than 8", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateHotp(validSecret, 0, { digits: 9 }));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("between 6 and 8");
      }),
    );

    it.effect("should reject empty string secret", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateHotp("", 0));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("non-empty");
      }),
    );

    it.effect("should reject empty buffer secret", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(Otp.generateHotp(Buffer.from([]), 0));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("cannot be empty");
      }),
    );
  });

  describe("verifyHotp validation", () => {
    it.effect("should reject empty token", () =>
      Effect.gen(function* () {
        const result = yield* Otp.verifyHotp("", validSecret, 0);

        expect(result).toBe(false);
      }),
    );

    it.effect("should reject non-numeric token", () =>
      Effect.gen(function* () {
        const result = yield* Otp.verifyHotp("12a456", validSecret, 0);

        expect(result).toBe(false);
      }),
    );

    it.effect("should reject token with special characters", () =>
      Effect.gen(function* () {
        const result = yield* Otp.verifyHotp("123-456", validSecret, 0);

        expect(result).toBe(false);
      }),
    );
  });

  describe("verifyTotp validation", () => {
    it.effect("should handle zero period by using default", () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const token = yield* Otp.generateTotp(validSecret);

        // Verify with zero period should fall back to default (30)
        const result = yield* Otp.verifyTotp(token, validSecret, { period: 0 });

        expect(Option.isNone(result)).toBe(false);
      }),
    );

    it.effect("should handle negative period by using default", () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const token = yield* Otp.generateTotp(validSecret);

        // Verify with negative period should fall back to default (30)
        const result = yield* Otp.verifyTotp(token, validSecret, { period: -10 });

        expect(Option.isNone(result)).toBe(false);
      }),
    );

    it.effect("should handle negative window by using default", () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const token = yield* Otp.generateTotp(validSecret);

        // Verify with negative window should fall back to default (1)
        const result = yield* Otp.verifyTotp(token, validSecret, { window: -5 });

        expect(Option.isNone(result)).toBe(false);
      }),
    );

    it.effect("should floor non-integer period", () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const token = yield* Otp.generateTotp(validSecret, { period: 30 });

        // Should floor 30.9 to 30 and work correctly
        const result = yield* Otp.verifyTotp(token, validSecret, { period: 30.9 });

        expect(Option.isNone(result)).toBe(false);
      }),
    );
  });

  describe("generateOtpUri validation", () => {
    it("should reject empty secret", () => {
      expect(
        failureOf(
          Otp.generateOtpUri({
            type: "totp",
            label: "test@example.com",
            issuer: "Test",
            secret: "",
          }),
        ).message,
      ).toContain("cannot be empty");
    });

    it("should reject invalid base32 characters", () => {
      expect(
        failureOf(
          Otp.generateOtpUri({
            type: "totp",
            label: "test@example.com",
            issuer: "Test",
            secret: "INVALID@CHARS",
          }),
        ).message,
      ).toContain("Invalid Base32");
    });

    it("should reject non-string secret", () => {
      // `generateOtpUri` as a JavaScript caller sees it: nothing checks that
      // `secret` is a string. Method parameters are bivariant, so the module
      // itself satisfies this wider signature without a cast.
      const untyped: {
        generateOtpUri(
          params: Omit<Otp.OtpUriParams, "secret"> & { readonly secret: string | number },
        ): Result.Result<string, Otp.OtpUriError>;
      } = Otp;
      expect(
        failureOf(
          untyped.generateOtpUri({
            type: "totp",
            label: "test@example.com",
            issuer: "Test",
            secret: 123,
          }),
        ).message,
      ).toContain("must be a string");
    });

    it("should require counter for HOTP", () => {
      expect(
        failureOf(
          Otp.generateOtpUri({
            type: "hotp",
            label: "test@example.com",
            issuer: "Test",
            secret: validSecret,
          }),
        ).message,
      ).toContain("Counter parameter is required");
    });

    it("should accept valid base32 with padding", () => {
      const uri = Otp.generateOtpUri({
        type: "totp",
        label: "test@example.com",
        issuer: "Test",
        secret: "JBSWY3DPEBLW64TMMQ======",
      }).pipe(successOf);

      expect(uri).toContain("secret=JBSWY3DPEBLW64TMMQ");
    });

    it("should normalize secret to uppercase", () => {
      const uri = Otp.generateOtpUri({
        type: "totp",
        label: "test@example.com",
        issuer: "Test",
        secret: "jbswy3dpehpk3pxp",
      }).pipe(successOf);

      expect(uri).toContain("secret=JBSWY3DPEHPK3PXP");
    });
  });
});
