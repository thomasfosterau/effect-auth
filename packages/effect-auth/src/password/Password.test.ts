import { describe, it, expect, assert } from "vite-plus/test";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Arr from "effect/Array";
import { PasswordHasher } from "./Password.ts";
import { scryptHasher } from "./Scrypt.ts";
import * as Password from "./Password.ts";

describe("PasswordHasher", () => {
  const hasher = Password.pbkdf2Hasher({ iterations: 1000 });

  it("should hash a password", async () => {
    const result = await Effect.runPromise(
      Effect.provide(
        hasher.hash("myPassword123"),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    expect(result.hash).toBeDefined();
    expect(result.hash.length).toBeGreaterThan(0);
    expect(result.algorithm).toBe("pbkdf2-sha256");
    expect(result.hash).toContain("pbkdf2-sha256$");
  });

  it("should verify a correct password", async () => {
    const hashResult = await Effect.runPromise(
      Effect.provide(
        hasher.hash("myPassword123"),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    const verifyResult = await Effect.runPromise(
      Effect.provide(
        hasher.verify("myPassword123", hashResult.hash),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    expect(verifyResult).toBe(true);
  });

  it("should reject an incorrect password", async () => {
    const hashResult = await Effect.runPromise(
      Effect.provide(
        hasher.hash("myPassword123"),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    const verifyResult = await Effect.runPromise(
      Effect.provide(
        hasher.verify("wrongPassword", hashResult.hash),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    expect(verifyResult).toBe(false);
  });

  it("should generate different hashes for the same password", async () => {
    const hash1 = await Effect.runPromise(
      Effect.provide(
        hasher.hash("myPassword123"),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    const hash2 = await Effect.runPromise(
      Effect.provide(
        hasher.hash("myPassword123"),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    // Hashes should be different due to random salt
    expect(hash1.hash).not.toBe(hash2.hash);

    // But both should verify correctly
    const verify1 = await Effect.runPromise(
      Effect.provide(
        hasher.verify("myPassword123", hash1.hash),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );
    const verify2 = await Effect.runPromise(
      Effect.provide(
        hasher.verify("myPassword123", hash2.hash),
        Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
      ),
    );

    expect(verify1).toBe(true);
    expect(verify2).toBe(true);
  });

  it("should fail on invalid hash format", async () => {
    const result = await Effect.runPromise(
      Effect.result(
        Effect.provide(
          hasher.verify("password", "invalid-hash"),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        ),
      ),
    );

    expect(result._tag).toBe("Failure");
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
  });

  it("should fail cleanly on malformed iterations (not a RangeError defect)", async () => {
    // A hash with a non-numeric iteration count must produce HashingError, never a thrown RangeError.
    const malformed = "pbkdf2-sha256$notanumber$aaaa$bbbb";
    const result = await Effect.runPromise(Effect.result(hasher.verify("password", malformed)));
    expect(result._tag).toBe("Failure");
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
  });

  it.each([
    ["an exponent", "1e9"],
    ["trailing junk", "600000abc"],
    ["a leading plus", "+600000"],
    ["hex", "0x927c0"],
    ["nothing (an empty count)", ""],
  ])("refuses a stored iteration count written with %s", async (_label, count) => {
    // parseInt would read "1e9" as 1 and "600000abc" as 600000; the stored count
    // is parsed strictly, as scrypt's N, r and p are.
    const malformed = `pbkdf2-sha256$${count}$${"00".repeat(16)}$${"00".repeat(32)}`;
    const result = await Effect.runPromise(Effect.result(hasher.verify("password", malformed)));
    expect(result._tag).toBe("Failure");
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
    expect(hasher.needsRehash?.(malformed)).toBe(true);
  });

  it("should fail cleanly on negative iterations", async () => {
    const malformed = "pbkdf2-sha256$-1$aaaa$bbbb";
    const result = await Effect.runPromise(Effect.result(hasher.verify("password", malformed)));
    expect(result._tag).toBe("Failure");
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
  });

  it("should return false (not defect) for an absurdly long password in verify", async () => {
    const longPassword = "a".repeat(2000);
    const hashResult = await Effect.runPromise(hasher.hash("short-password"));
    // Should return false without running the KDF, not throw or defect.
    const result = await Effect.runPromise(hasher.verify(longPassword, hashResult.hash));
    expect(result).toBe(false);
  });

  it("needsRehash returns false for a current hash and true for an old one", async () => {
    // A cheap explicit count, relative to the configured count: this test is
    // about which hashes the hasher flags for upgrade, not about KDF cost. The
    // production default (600,000) and needsRehash at that count are pinned, with
    // no KDF work, in Pbkdf2Defaults.test.ts ("needsRehash flags any hash below
    // the default count").
    const CURRENT_ITERATIONS = 2000;
    const OLD_ITERATIONS = 1000;
    const h = Password.pbkdf2Hasher({ iterations: CURRENT_ITERATIONS });
    const current = await Effect.runPromise(h.hash("pw"));
    expect(current.hash.startsWith(`pbkdf2-sha256$${CURRENT_ITERATIONS}$`)).toBe(true);
    expect(h.needsRehash?.(current.hash)).toBe(false);

    // Simulate a hash produced with old params (fewer iterations, 64-byte key).
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const keyMaterial = await globalThis.crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode("pw"),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const bits = await globalThis.crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: OLD_ITERATIONS, hash: "SHA-256" },
      keyMaterial,
      64 * 8,
    );
    const oldKey = Buffer.from(bits);
    const oldHash = `pbkdf2-sha256$${OLD_ITERATIONS}$${Buffer.from(salt).toString("hex")}$${oldKey.toString("hex")}`;
    expect(h.needsRehash?.(oldHash)).toBe(true);

    // Old hash must still verify correctly (uses stored key length).
    const valid = await Effect.runPromise(h.verify("pw", oldHash));
    expect(valid).toBe(true);
  });
});

describe("ScryptHasher", () => {
  it("should hash and verify a password", async () => {
    // A cheap explicit cost: this test is about the round trip, not the cost,
    // and the default N = 2^17 (128 MiB per derivation) times out on a loaded
    // machine. ScryptDefaults.test.ts pins the defaults structurally.
    const scrypt = scryptHasher({ cost: 1024 });

    const hashed = await Effect.runPromise(scrypt.hash("mySecurePassword123"));
    expect(hashed.algorithm).toBe("scrypt");
    expect(hashed.hash.startsWith("scrypt$")).toBe(true);

    const valid = await Effect.runPromise(scrypt.verify("mySecurePassword123", hashed.hash));
    expect(valid).toBe(true);

    const invalid = await Effect.runPromise(scrypt.verify("wrongPassword", hashed.hash));
    expect(invalid).toBe(false);
  });

  it("should produce different hashes for the same password (random salt)", async () => {
    const scrypt = scryptHasher({ cost: 1024 });

    const h1 = await Effect.runPromise(scrypt.hash("samePassword"));
    const h2 = await Effect.runPromise(scrypt.hash("samePassword"));
    expect(h1.hash).not.toBe(h2.hash);
  });

  it("should verify hashes produced with non-default parameters", async () => {
    const weak = scryptHasher({ cost: 1024, blockSize: 8, parallelization: 1 });
    const strong = scryptHasher();

    // Parameters are stored in the hash, so a default-config hasher verifies them.
    const hashed = await Effect.runPromise(weak.hash("migrating-password"));
    const valid = await Effect.runPromise(strong.verify("migrating-password", hashed.hash));
    expect(valid).toBe(true);
  });

  it("should hash and verify when p + 2 exceeds N (maxmem covers 128 * r * (N + p + 2))", async () => {
    // N = 4, r = 8, p = 8 needs 14336 bytes of scrypt memory; the former
    // 256 * N * r formula allowed 8192, so both hashing and verifying failed.
    const scrypt = scryptHasher({ cost: 4, blockSize: 8, parallelization: 8 });

    const hashed = await Effect.runPromise(scrypt.hash("small-n-large-p"));
    expect(hashed.hash.startsWith("scrypt$4$8$8$")).toBe(true);

    expect(await Effect.runPromise(scrypt.verify("small-n-large-p", hashed.hash))).toBe(true);
    expect(await Effect.runPromise(scrypt.verify("wrong-password", hashed.hash))).toBe(false);
  });

  it("should interop with the multi-algorithm verifier", async () => {
    const { pbkdf2Hasher, multiAlgorithmVerifier } = await import("./Password.ts");
    const verifier = multiAlgorithmVerifier([
      pbkdf2Hasher({ iterations: 1000 }),
      scryptHasher({ cost: 1024 }),
    ]);

    const scryptHash = await Effect.runPromise(scryptHasher({ cost: 1024 }).hash("pw-one"));
    const pbkdf2Hash = await Effect.runPromise(pbkdf2Hasher({ iterations: 1000 }).hash("pw-two"));

    expect(await Effect.runPromise(verifier.verify("pw-one", scryptHash.hash))).toBe(true);
    expect(await Effect.runPromise(verifier.verify("pw-two", pbkdf2Hash.hash))).toBe(true);
    expect(await Effect.runPromise(verifier.verify("nope", scryptHash.hash))).toBe(false);
  });

  it("should fail on malformed scrypt hash", async () => {
    const scrypt = scryptHasher();

    const result = await Effect.runPromise(Effect.result(scrypt.verify("password", "scrypt$bad")));
    expect(result._tag).toBe("Failure");
  });

  it("routes PHC-format (leading `$`) hashes by their second segment", async () => {
    const { multiAlgorithmVerifier } = await import("./Password.ts");
    // A stand-in PHC hasher (e.g. Argon2) whose hashes begin with `$argon2id$`.
    const phcHasher = {
      algorithm: "argon2id",
      hash: () =>
        Effect.succeed({ hash: "$argon2id$v=19$m=1,t=1,p=1$abc$def", algorithm: "argon2id" }),
      verify: (password: string) => Effect.succeed(password === "right"),
    };
    const verifier = multiAlgorithmVerifier([phcHasher]);
    const phc = "$argon2id$v=19$m=1,t=1,p=1$abc$def";
    expect(await Effect.runPromise(verifier.verify("right", phc))).toBe(true);
    expect(await Effect.runPromise(verifier.verify("wrong", phc))).toBe(false);
  });
});

// A stored hash with the given N, r and p. The salt and key are placeholders:
// verify must refuse the parameters before it derives anything.
const stored = (N: string, r: string, p: string) =>
  `scrypt$${N}$${r}$${p}$${"00".repeat(16)}$${"00".repeat(64)}`;

describe("scrypt stored parameter limits", () => {
  // Sets that would make an unguarded verify run a huge KDF (p = 1000000,
  // N * r above the memory cap) are tested in ScryptDefaults.test.ts against a
  // stubbed crypto.scrypt, so a regression fails on an assertion, not a timeout.
  const refused: ReadonlyArray<readonly [label: string, hash: string]> = [
    ["N not a power of two", stored("3", "8", "1")],
    ["N = 0", stored("0", "8", "1")],
    ["N = 1", stored("1", "8", "1")],
    ["a non-numeric N", stored("1e3", "8", "1")],
    ["r = 0", stored("1024", "0", "1")],
    ["p = 0", stored("1024", "8", "0")],
    ["N = 2^30", stored(String(2 ** 30), "8", "1")],
    ["r above the cap", stored("1024", "1000", "1")],
  ];

  it.each(refused)(
    "refuses a stored hash with %s as a HashingError, not a defect or a boolean",
    async (_label, hash) => {
      const result = await Effect.runPromise(
        Effect.result(scryptHasher().verify("password", hash)),
      );
      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("HashingError");
    },
  );

  it("refuses a parameter set Node rejects at hash time as a HashingError, not a defect", async () => {
    // N = 3 is not a power of two: hash() refuses the configuration before
    // calling Node (which would otherwise throw a RangeError synchronously).
    const result = await Effect.runPromise(
      Effect.result(scryptHasher({ cost: 3 }).hash("password")),
    );
    expect(result._tag).toBe("Failure");
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
  });

  it("refuses to hash with a configuration its own verify would refuse", async () => {
    // Node accepts blockSize 0, so without this check hash() would write
    // `scrypt$1024$0$1$…`, which verify then refuses forever (a lockout).
    const result = await Effect.runPromise(
      Effect.result(scryptHasher({ cost: 1024, blockSize: 0 }).hash("password")),
    );
    expect(result._tag).toBe("Failure");
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
  });

  it("verifies its own hashes across valid configurations", async () => {
    await Arr.reduce(
      [
        { cost: 1024 },
        { cost: 1024, blockSize: 1 },
        { cost: 2, blockSize: 8, parallelization: 8 },
        { cost: 1024, blockSize: 4, parallelization: 3 },
      ],
      Promise.resolve(),
      async (previous, options) => {
        await previous;
        const hasher = scryptHasher(options);
        const hashed = await Effect.runPromise(hasher.hash("round-trip"));
        expect(await Effect.runPromise(hasher.verify("round-trip", hashed.hash))).toBe(true);
      },
    );
  });

  it("still verifies a stored hash with r and p at the caps", async () => {
    const hasher = scryptHasher({ cost: 1024, blockSize: 32, parallelization: 16 });
    const hashed = await Effect.runPromise(hasher.hash("at-the-caps"));
    expect(hashed.hash.startsWith("scrypt$1024$32$16$")).toBe(true);
    expect(await Effect.runPromise(scryptHasher().verify("at-the-caps", hashed.hash))).toBe(true);
  });

  it("needsRehash flags a stored r or p below the configured value and keeps a stronger one", () => {
    const hasher = scryptHasher({ cost: 1024, blockSize: 8, parallelization: 2 });
    expect(hasher.needsRehash?.(stored("1024", "4", "2"))).toBe(true);
    expect(hasher.needsRehash?.(stored("1024", "8", "1"))).toBe(true);
    expect(hasher.needsRehash?.(stored("1024", "8", "2"))).toBe(false);
    expect(hasher.needsRehash?.(stored("1024", "16", "4"))).toBe(false);
  });

  it("needsRehash flags a stored hash that verify would refuse", () => {
    const hasher = scryptHasher({ cost: 1024 });
    Arr.forEach(refused, ([, hash]) => {
      expect(hasher.needsRehash?.(hash)).toBe(true);
    });
  });
});

describe("PBKDF2 iterations option", () => {
  it("round-trips at a configured count and verify reads the stored count", async () => {
    // The real KDF at a cheap count: the round trip is the point, not the cost.
    // Pbkdf2Defaults.test.ts pins the default (600,000) structurally.
    const hashed = await Effect.runPromise(
      Password.pbkdf2Hasher({ iterations: 1000 }).hash("pw-cheap"),
    );
    expect(hashed.hash.startsWith("pbkdf2-sha256$1000$")).toBe(true);

    const same = Password.pbkdf2Hasher({ iterations: 1000 });
    expect(await Effect.runPromise(same.verify("pw-cheap", hashed.hash))).toBe(true);
    expect(await Effect.runPromise(same.verify("wrong", hashed.hash))).toBe(false);

    // A hasher configured for a different count still verifies the stored count.
    const other = Password.pbkdf2Hasher({ iterations: 2000 });
    expect(await Effect.runPromise(other.verify("pw-cheap", hashed.hash))).toBe(true);
  });
});

/** A hasher that records the passwords it verifies and matches one exact string. */
const recording = (accepts: string) => {
  const seen: Array<string> = [];
  const inner: typeof PasswordHasher.Service = {
    algorithm: "test",
    hash: (password) => Effect.succeed({ hash: `test$${password}`, algorithm: "test" }),
    verify: (password) =>
      Effect.sync(() => {
        seen.push(password);
        return password === accepts;
      }),
    needsRehash: () => false,
  };
  return { seen, hasher: Password.normalizingHasher(inner) };
};

describe("normalizingHasher", () => {
  const composed = "Grüße aus Köln";
  const decomposed = composed.normalize("NFD");

  it("hashes the NFC form", async () => {
    const { hasher } = recording("");
    const { hash } = await Effect.runPromise(hasher.hash(decomposed));
    expect(hash).toBe(`test$${composed}`);
  });

  it("matches on the NFC form without a rehash", async () => {
    const { hasher, seen } = recording(composed);
    expect(await Effect.runPromise(Password.checkPassword(hasher, decomposed, "h"))).toEqual({
      valid: true,
      rehash: false,
    });
    expect(seen).toEqual([composed]);
  });

  it("falls back to the form as typed, and asks for a rehash", async () => {
    const { hasher, seen } = recording(decomposed);
    expect(await Effect.runPromise(Password.checkPassword(hasher, decomposed, "h"))).toEqual({
      valid: true,
      rehash: true,
    });
    expect(seen).toEqual([composed, decomposed]);
  });

  it("runs the KDF once for a password already in NFC", async () => {
    const { hasher, seen } = recording("something else");
    expect(await Effect.runPromise(hasher.verify(composed, "h"))).toBe(false);
    expect(seen).toEqual([composed]);
  });

  it("wraps every built-in hasher", async () => {
    const verified = await Effect.runPromise(
      Effect.forEach(
        [Password.pbkdf2Hasher({ iterations: 1000 }), scryptHasher({ cost: 1024 })],
        (hasher) =>
          Effect.flatMap(hasher.hash(composed), ({ hash }) => hasher.verify(decomposed, hash)),
        { concurrency: 1 },
      ),
    );
    expect(verified).toEqual([true, true]);
  });

  it("MultiAlgorithmVerifier reports the matching hasher's rehash", async () => {
    const { hasher } = recording(decomposed);
    const verifier = Password.multiAlgorithmVerifier([hasher]);
    assert(verifier.check !== undefined, "the built-in verifier checks");
    expect(await Effect.runPromise(verifier.check(decomposed, "test$x"))).toEqual({
      valid: true,
      rehash: true,
    });
  });
});

/** A hasher whose calls yield a few times while they run, counting how many overlap. */
const overlapping = () => {
  const counts = { inFlight: 0, peak: 0 };
  const busy = <A>(value: A) =>
    Effect.gen(function* () {
      counts.inFlight += 1;
      counts.peak = Math.max(counts.peak, counts.inFlight);
      yield* Effect.yieldNow;
      yield* Effect.yieldNow;
      yield* Effect.yieldNow;
      counts.inFlight -= 1;
      return value;
    });
  const hasher: typeof PasswordHasher.Service = {
    algorithm: "test",
    hash: (password) => busy({ hash: `test$${password}`, algorithm: "test" }),
    verify: () => busy(true),
  };
  return { counts, hasher };
};

describe("withConcurrency", () => {
  it("never runs more than `permits` hashes and verifies at once", async () => {
    const { counts, hasher } = overlapping();
    const bounded = Password.withConcurrency(hasher, 2);
    await Effect.runPromise(
      Effect.forEach(
        Arr.range(1, 10),
        (i) => (i % 2 === 0 ? bounded.verify("pw", "test$pw") : Effect.asVoid(bounded.hash("pw"))),
        { concurrency: "unbounded", discard: true },
      ),
    );
    expect(counts.peak).toBe(2);
    expect(counts.inFlight).toBe(0);
  });

  it("bounds `check` as well, so the sign-ins' verify waits its turn", async () => {
    const { counts, hasher } = overlapping();
    const bounded = Password.withConcurrency(Password.normalizingHasher(hasher), 3);
    await Effect.runPromise(
      Effect.forEach(Arr.range(1, 10), () => Password.checkPassword(bounded, "pw", "test$pw"), {
        concurrency: "unbounded",
        discard: true,
      }),
    );
    expect(counts.peak).toBe(3);
  });

  it("lets every call through unbounded without it", async () => {
    const { counts, hasher } = overlapping();
    await Effect.runPromise(
      Effect.forEach(Arr.range(1, 10), () => hasher.verify("pw", "test$pw"), {
        concurrency: "unbounded",
        discard: true,
      }),
    );
    expect(counts.peak).toBe(10);
  });

  it("refuses a bound that is not a positive integer", () => {
    const { hasher } = overlapping();
    expect(() => Password.withConcurrency(hasher, 0)).toThrow(
      Password.HashingConcurrencyConfigError,
    );
    expect(() => Password.withConcurrency(hasher, 1.5)).toThrow(
      Password.HashingConcurrencyConfigError,
    );
  });

  it("defaults to a positive integer", () => {
    const permits = Password.defaultHashingConcurrency();
    expect(Number.isSafeInteger(permits) && permits > 0).toBe(true);
  });
});

describe("pbkdf2Hasher over SHA-512", () => {
  const sha512 = Password.pbkdf2Hasher({ iterations: 1000, hash: "sha512" });
  const sha256 = Password.pbkdf2Hasher({ iterations: 1000 });

  it("writes a 64-byte pbkdf2-sha512 hash that only its own algorithm verifies", async () => {
    const { hash, sameKind, otherKind, wrong } = await Effect.runPromise(
      Effect.gen(function* () {
        const hashed = yield* sha512.hash("correct horse battery staple");
        return {
          hash: hashed.hash,
          sameKind: yield* sha512.verify("correct horse battery staple", hashed.hash),
          wrong: yield* sha512.verify("wrong horse battery staple", hashed.hash),
          otherKind: yield* Effect.result(
            sha256.verify("correct horse battery staple", hashed.hash),
          ),
        };
      }),
    );
    const [algorithm, iterations, , digest] = hash.split("$");
    expect(algorithm).toBe("pbkdf2-sha512");
    expect(iterations).toBe("1000");
    expect(digest).toHaveLength(128);
    expect(sameKind).toBe(true);
    expect(wrong).toBe(false);
    expect(Result.isFailure(otherKind) || !otherKind.success).toBe(true);
    expect(sha512.needsRehash?.(hash)).toBe(false);
  });

  it("defaults to OWASP's 210,000 iterations for SHA-512", async () => {
    const { hash } = await Effect.runPromise(
      Password.pbkdf2Hasher({ hash: "sha512" }).hash("correct horse battery staple"),
    );
    expect(hash.split("$")[1]).toBe("210000");
  });
});
