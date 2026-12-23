import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import { expectFailTag } from "../testing/ResultAssertions.ts";
import { BcryptConfigError, bcryptHashers } from "./Bcrypt.ts";
import { checkPassword, multiAlgorithmVerifier, pbkdf2Hasher } from "./Password.ts";

const PASSWORD = "correctbatteryhorsestapler";
const HASH = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const withPrefix = (prefix: string) => `$${prefix}$${HASH.slice(4)}`;

const verifier = multiAlgorithmVerifier([pbkdf2Hasher({ iterations: 1000 }), ...bcryptHashers()]);

describe("bcryptHashers", () => {
  it.effect.each(["2a", "2b", "2y"])("verifies a $%s$ hash and asks for a rehash", (prefix) =>
    Effect.gen(function* () {
      const stored = withPrefix(prefix);
      expect(yield* checkPassword(verifier, PASSWORD, stored)).toEqual({
        valid: true,
        rehash: true,
      });
      expect(yield* checkPassword(verifier, "wrong password", stored)).toEqual({
        valid: false,
        rehash: false,
      });
    }),
  );

  it.effect("refuses a cost above maxCost, and a malformed hash, with a HashingError", () =>
    Effect.gen(function* () {
      const costly = HASH.replace("$04$", "$15$");
      expectFailTag(yield* Effect.exit(verifier.verify(PASSWORD, costly)), "HashingError");
      const strict = multiAlgorithmVerifier(bcryptHashers({ maxCost: 4 }));
      expect(yield* strict.verify(PASSWORD, HASH)).toBe(true);
      expectFailTag(
        yield* Effect.exit(strict.verify(PASSWORD, HASH.replace("$04$", "$05$"))),
        "HashingError",
      );
      expectFailTag(
        yield* Effect.exit(verifier.verify(PASSWORD, HASH.slice(0, -1))),
        "HashingError",
      );
    }),
  );

  it.effect("answers false, without hashing, past the password byte cap", () =>
    Effect.gen(function* () {
      expect(yield* verifier.verify("a".repeat(1025), HASH)).toBe(false);
    }),
  );

  it.effect("never writes a bcrypt hash", () =>
    Effect.gen(function* () {
      const [hasher] = bcryptHashers();
      assert(hasher !== undefined);
      expectFailTag(yield* Effect.exit(hasher.hash(PASSWORD)), "HashingError");
    }),
  );

  it.each([3, 32, 4.5, Number.NaN])("throws for maxCost %d", (maxCost) => {
    expect(() => bcryptHashers({ maxCost })).toThrow(BcryptConfigError);
  });
});
