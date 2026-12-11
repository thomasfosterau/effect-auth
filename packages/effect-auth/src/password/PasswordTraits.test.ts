import { describe, expect, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import { PasswordHasher } from "./Password.ts";
import * as Password from "./Password.ts";

// Mock hasher for testing multi-algorithm support
const makeMockBcryptHasher = (): typeof PasswordHasher.Service => ({
  algorithm: "bcrypt",
  hash: (password: string) =>
    Effect.succeed({
      hash: `bcrypt$12$mockSalt$${Buffer.from(password).toString("base64")}`,
      algorithm: "bcrypt",
    }),
  verify: (password: string, hash: string) =>
    Effect.sync(() => {
      const expectedHash = `bcrypt$12$mockSalt$${Buffer.from(password).toString("base64")}`;
      return hash === expectedHash;
    }),
});

describe("Multi-Algorithm Password Hashing", () => {
  describe("Password.pbkdf2Hasher", () => {
    it("should include algorithm identifier", () => {
      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      expect(hasher.algorithm).toBe("pbkdf2-sha256");
    });

    it.effect("should hash password with algorithm in PHC format", () =>
      Effect.gen(function* () {
        const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const result = yield* Effect.provide(
          hasher.hash("test123"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        expect(result.hash).toMatch(/^pbkdf2-sha256\$/);
        expect(result.algorithm).toBe("pbkdf2-sha256");
      }),
    );
  });

  describe("Password.multiAlgorithmVerifier", () => {
    it.effect("should verify password with correct algorithm", () =>
      Effect.gen(function* () {
        const pbkdf2Hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const bcryptHasher = makeMockBcryptHasher();
        const verifier = Password.multiAlgorithmVerifier([pbkdf2Hasher, bcryptHasher]);

        // Hash with PBKDF2
        const pbkdf2Hash = yield* Effect.provide(
          pbkdf2Hasher.hash("password123"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        // Verify with multi-algorithm verifier
        const isValid = yield* Effect.provide(
          verifier.verify("password123", pbkdf2Hash.hash),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        expect(isValid).toBe(true);
      }),
    );

    it.effect("should verify password with different algorithm", () =>
      Effect.gen(function* () {
        const pbkdf2Hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const bcryptHasher = makeMockBcryptHasher();
        const verifier = Password.multiAlgorithmVerifier([pbkdf2Hasher, bcryptHasher]);

        // Hash with mock bcrypt
        const bcryptHash = yield* Effect.provide(
          bcryptHasher.hash("password123"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        // Verify with multi-algorithm verifier
        const isValid = yield* Effect.provide(
          verifier.verify("password123", bcryptHash.hash),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        expect(isValid).toBe(true);
      }),
    );

    it.effect("should reject wrong password regardless of algorithm", () =>
      Effect.gen(function* () {
        const pbkdf2Hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const bcryptHasher = makeMockBcryptHasher();
        const verifier = Password.multiAlgorithmVerifier([pbkdf2Hasher, bcryptHasher]);

        // Hash with PBKDF2
        const hash = yield* Effect.provide(
          pbkdf2Hasher.hash("correctPassword"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        // Try to verify with wrong password
        const isValid = yield* Effect.provide(
          verifier.verify("wrongPassword", hash.hash),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        expect(isValid).toBe(false);
      }),
    );

    it.effect("should fail with unsupported algorithm", () =>
      Effect.gen(function* () {
        const pbkdf2Hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const verifier = Password.multiAlgorithmVerifier([pbkdf2Hasher]);

        // Try to verify a hash from an unsupported algorithm
        const result = yield* Effect.result(
          Effect.provide(
            verifier.verify("password", "argon2$someParams$hash"),
            Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
          ),
        );

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
        expect(result.failure.message).toContain("Unsupported algorithm");
        expect(result.failure.message).toContain("argon2");
      }),
    );

    it.effect("should support migration between algorithms", () =>
      Effect.gen(function* () {
        const pbkdf2Hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const bcryptHasher = makeMockBcryptHasher();
        const verifier = Password.multiAlgorithmVerifier([pbkdf2Hasher, bcryptHasher]);

        // Simulate old user with bcrypt hash
        const oldHash = yield* Effect.provide(
          bcryptHasher.hash("oldPassword"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        // New user with PBKDF2 hash
        const newHash = yield* Effect.provide(
          pbkdf2Hasher.hash("newPassword"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        // Both should verify correctly
        const oldValid = yield* Effect.provide(
          verifier.verify("oldPassword", oldHash.hash),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );
        const newValid = yield* Effect.provide(
          verifier.verify("newPassword", newHash.hash),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        );

        expect(oldValid).toBe(true);
        expect(newValid).toBe(true);
      }),
    );

    it.effect("should handle invalid hash format", () =>
      Effect.gen(function* () {
        const pbkdf2Hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const verifier = Password.multiAlgorithmVerifier([pbkdf2Hasher]);

        const result = yield* Effect.result(
          Effect.provide(
            verifier.verify("password", "invalidhash"),
            Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
          ),
        );

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("HashingError");
      }),
    );
  });
});
