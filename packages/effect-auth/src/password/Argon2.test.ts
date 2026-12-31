import { describe, expect, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as crypto from "node:crypto";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Predicate from "effect/Predicate";
import { Kdf, Password as CryptoPassword } from "effect/crypto";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import {
  Argon2ConfigError,
  argon2DefaultProfile,
  argon2DefaultVerifyLimits,
  argon2idHasher,
  argon2idHasherLayer,
  argon2ServerProfile,
  checkArgon2Config,
  type Argon2Options,
} from "./Argon2.ts";
import { PasswordHasher } from "./Password.ts";

// `node:crypto.argon2` arrived in Node.js 24.7; `NodeCrypto.layerKdf` wraps
// the same call. The derivation cases skip where it is missing.
const hasArgon2 = Predicate.isFunction(crypto.argon2);

/** A `Kdf` deriving Argon2id with `node:crypto`, counting its calls. */
const nodeKdf = () => {
  let calls = 0;
  const kdf: typeof Kdf.Kdf.Service = {
    derive: (algorithm, secret, { salt, length }) =>
      Effect.callback((resume) => {
        calls++;
        if (!("memory" in algorithm)) {
          resume(Effect.die("argon2id only"));
          return;
        }
        crypto.argon2(
          "argon2id",
          {
            message: secret,
            nonce: salt,
            memory: algorithm.memory,
            passes: algorithm.passes,
            parallelism: algorithm.parallelism,
            tagLength: length,
          },
          (error, key) => resume(error ? Effect.die(error) : Effect.succeed(new Uint8Array(key))),
        );
      }),
  };
  return { kdf, calls: () => calls };
};

const cheap: Argon2Options = { memoryCost: 256, timeCost: 1, parallelism: 1 };
/** The `effect/crypto` `Password` service over `kdf`, hashing at the costs in `options`. */
const cryptoPasswords = (kdf: typeof Kdf.Kdf.Service, options?: Argon2Options) => {
  const costs = { ...argon2DefaultProfile, ...options };
  const algorithm = Kdf.argon2id({
    memory: costs.memoryCost,
    passes: costs.timeCost,
    parallelism: costs.parallelism,
  });
  return Effect.runSync(
    Effect.service(CryptoPassword.Password).pipe(
      Effect.provide(
        CryptoPassword.layer({ algorithm }).pipe(
          // The counting Kdf first, so the platform layer only fills the rest.
          Layer.provide(Layer.succeed(Kdf.Kdf, kdf)),
          Layer.provide(PlatformCrypto.layer),
        ),
      ),
    ),
  );
};

const hasherWith = (options?: Argon2Options) => {
  const { kdf, calls } = nodeKdf();
  return { hasher: argon2idHasher(cryptoPasswords(kdf, options), options), calls };
};
const run = <A, E>(effect: Effect.Effect<A, E>) => effect;
const runExit = <A, E>(effect: Effect.Effect<A, E>) => Effect.exit(effect);

// Written by effect-auth-argon2 (hash-wasm 4.13.0 through 0.1.x, the RustCrypto
// kernel since): stored hashes from that package must keep verifying.
const legacyArgon2id = [
  {
    password: "correct horse battery staple",
    hash: "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
  },
  {
    password: "pässwörd ✓ unicode",
    hash: "$argon2id$v=19$m=1024,t=3,p=2$dW5pY29kZXVuaWNvZGV1bg$ArA6wUYDEk3sakY9qcDxHKIPxwiuTCC14H0jPDlt1gQ",
  },
  {
    password: "pässwörd ✓ unicode",
    hash: "$argon2id$v=19$m=1024,t=3,p=2$MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY$NLXH3ZRWxhs7m+cua/TKcdSN0IuN1va/",
  },
  {
    password: "x",
    hash: "$argon2id$v=19$m=512,t=1,p=1$YWJjZGVmZ2hpamtsbW5vcA$v8f1zungZIxOiVMpZTtXo7oBSR0XYkXoZeFwBXRlXhj5vInkeyzMQXJmS/lrClT5SQxsH7+YSEoa/qnHFGnYPA",
  },
];

const storedFixture = legacyArgon2id[0];
assert(storedFixture !== undefined, "an effect-auth-argon2 fixture exists");

const stubPasswords = (
  overrides: Partial<typeof CryptoPassword.Password.Service> = {},
): typeof CryptoPassword.Password.Service =>
  CryptoPassword.Password.of({
    hash: () => Effect.succeed(storedFixture.hash),
    verify: (password, hash) =>
      Effect.succeed(password === storedFixture.password && hash === storedFixture.hash),
    needsRehash: (hash) => Effect.succeed(hash !== storedFixture.hash),
    ...overrides,
  });

describe("argon2idHasher PHC normalization", () => {
  it.effect("canonicalizes reordered costs before calling effect/crypto", () =>
    Effect.gen(function* () {
      const hasher = argon2idHasher(stubPasswords());
      const reordered = storedFixture.hash.replace("$m=19456,t=2,p=1$", "$t=2,p=1,m=19456$");
      expect(yield* run(hasher.verify(storedFixture.password, reordered))).toBe(true);
      expect(yield* run(hasher.needsRehash?.(reordered) ?? Effect.succeed(false))).toBe(false);
    }),
  );

  it.effect("rehashes when effect/crypto cannot read the canonical hash", () =>
    Effect.gen(function* () {
      const hasher = argon2idHasher(
        stubPasswords({
          needsRehash: () => CryptoPassword.decode("not a PHC string").pipe(Effect.as(true)),
        }),
      );
      expect(yield* run(hasher.needsRehash?.(storedFixture.hash) ?? Effect.succeed(false))).toBe(
        true,
      );
    }),
  );
});

describe.skipIf(!hasArgon2)("argon2idHasher derivation", () => {
  it.effect("round-trips and rejects a wrong password", () =>
    Effect.gen(function* () {
      const { hasher } = hasherWith(cheap);
      const { hash, algorithm } = yield* run(hasher.hash("correct horse"));
      expect(algorithm).toBe("argon2id");
      expect(hash).toMatch(
        /^\$argon2id\$v=19\$m=256,t=1,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/,
      );
      expect(yield* run(hasher.verify("correct horse", hash))).toBe(true);
      expect(yield* run(hasher.verify("correct hors", hash))).toBe(false);
    }),
  );

  it.effect("accepts the stored costs in any PHC order", () =>
    Effect.gen(function* () {
      const { hasher } = hasherWith(cheap);
      const { hash } = yield* run(hasher.hash("pw"));
      const reordered = hash.replace("$m=256,t=1,p=1$", "$t=1,p=1,m=256$");
      expect(yield* run(hasher.verify("pw", reordered))).toBe(true);
      expect(yield* run(hasher.needsRehash?.(reordered) ?? Effect.succeed(false))).toBe(false);
    }),
  );

  it.effect("draws a fresh salt for every hash", () =>
    Effect.gen(function* () {
      const { hasher } = hasherWith(cheap);
      const firstHashedPassword = yield* run(hasher.hash("same"));
      const secondHashedPassword = yield* run(hasher.hash("same"));
      expect(firstHashedPassword.hash).not.toBe(secondHashedPassword.hash);
    }),
  );

  it.each(legacyArgon2id)("verifies a stored effect-auth-argon2 hash ($hash)", async (fixture) => {
    const { hasher } = hasherWith();
    expect(await Effect.runPromise(run(hasher.verify(fixture.password, fixture.hash)))).toBe(true);
    expect(await Effect.runPromise(run(hasher.verify(`${fixture.password}!`, fixture.hash)))).toBe(
      false,
    );
  });

  it.effect("reads the costs from the stored hash, not the options", () =>
    Effect.gen(function* () {
      const { hasher: writer } = hasherWith(cheap);
      const { hash } = yield* run(writer.hash("pw"));
      const { hasher: reader } = hasherWith({ memoryCost: 512, timeCost: 2 });
      expect(yield* run(reader.verify("pw", hash))).toBe(true);
      expect(reader.needsRehash !== undefined ? yield* reader.needsRehash(hash) : false).toBe(true);
      expect(writer.needsRehash !== undefined ? yield* writer.needsRehash(hash) : false).toBe(
        false,
      );
    }),
  );

  it.effect("works as a layer over the Kdf service", () =>
    Effect.gen(function* () {
      const { kdf } = nodeKdf();
      const program = Effect.gen(function* () {
        const hasher = yield* PasswordHasher;
        const { hash } = yield* hasher.hash("pw");
        return yield* hasher.verify("pw", hash);
      }).pipe(
        Effect.provide(argon2idHasherLayer(cheap).pipe(Layer.provide(Layer.succeed(Kdf.Kdf, kdf)))),
      );
      expect(yield* run(program)).toBe(true);
    }),
  );
});

describe("argon2idHasher refusals", () => {
  it.effect("refuses a stored hash over the ceiling before the KDF", () =>
    Effect.gen(function* () {
      const { hasher, calls } = hasherWith();
      const salt = "MDEyMzQ1Njc4OWFiY2RlZg";
      const digest = "gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0";
      const exits = yield* Effect.forEach(
        ["m=4194304,t=2,p=1", "m=19456,t=11,p=1", "m=19456,t=2,p=9"],
        (params) => runExit(hasher.verify("pw", `$argon2id$v=19$${params}$${salt}$${digest}`)),
        { concurrency: "unbounded" },
      );
      expect(exits.every(Exit.isFailure)).toBe(true);
      expect(calls()).toBe(0);
    }),
  );

  it.each([
    "not-a-phc-string",
    "$argon2i$v=19$m=4096,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$VBRqg4+btGy7IwGibYuU9f0M9kmWU0rIiVedJHJJyHI",
    "$pbkdf2-sha256$i=1000,l=32$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$Z3k",
    "$argon2id$v=16$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=19456,m=1,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=19456,t=2,p=1,x=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=1e4,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=0,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=19456,t=2,p=1$c2hvcnQ$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg==$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0",
    "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg",
    `$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$${"A".repeat(600)}`,
  ])("fails, never returns false, on an unverifiable hash: %s", async (hash) => {
    const { hasher, calls } = hasherWith();
    const exit = await Effect.runPromise(runExit(hasher.verify("pw", hash)));
    assert(Exit.isFailure(exit));
    expect(calls()).toBe(0);
    expect(
      await Effect.runPromise((hasher.needsRehash ?? (() => Effect.succeed(false)))(hash)),
    ).toBe(true);
  });

  it.effect("refuses empty inputs and caps the password before the KDF", () =>
    Effect.gen(function* () {
      const { hasher, calls } = hasherWith();
      const stored =
        "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0";
      assert(Exit.isFailure(yield* runExit(hasher.hash(""))));
      assert(Exit.isFailure(yield* runExit(hasher.hash("x".repeat(1025)))));
      assert(Exit.isFailure(yield* runExit(hasher.verify("", stored))));
      assert(Exit.isFailure(yield* runExit(hasher.verify("pw", ""))));
      expect(yield* run(hasher.verify("x".repeat(1025), stored))).toBe(false);
      expect(calls()).toBe(0);
    }),
  );

  it("returns configuration failures as Results", () => {
    expect(
      Result.isSuccess(checkArgon2Config(argon2DefaultProfile, argon2DefaultVerifyLimits)),
    ).toBe(true);
    const checked = checkArgon2Config(
      { ...argon2DefaultProfile, memoryCost: 262144 },
      argon2DefaultVerifyLimits,
    );
    assert(Result.isFailure(checked));
    expect(checked.failure.message).toBe(
      "Argon2 memoryCost=262144 is over maxMemoryKiB=131072: its hashes would not verify",
    );
  });

  it("throws on a configuration whose hashes would not verify", () => {
    const { kdf } = nodeKdf();
    const make = (options: Argon2Options) => () => argon2idHasher(cryptoPasswords(kdf), options);
    expect(make({ memoryCost: 262144 })).toThrow(Argon2ConfigError);
    expect(make({ timeCost: 0 })).toThrow(Argon2ConfigError);
    expect(make({ parallelism: Number.NaN })).toThrow(Argon2ConfigError);
    expect(make({ maxIterations: 1.5 })).toThrow(Argon2ConfigError);
    expect(make(argon2ServerProfile)).not.toThrow();
    expect(make(argon2DefaultProfile)).not.toThrow();
  });

  it.effect("fails with a HashingError on a Kdf without Argon2id", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const hasher = yield* PasswordHasher;
        return yield* hasher.hash("pw");
      }).pipe(Effect.provide(argon2idHasherLayer().pipe(Layer.provide(Kdf.layerWebCrypto))));
      const exit = yield* runExit(program);
      assert(Exit.isFailure(exit));
      expect(String(exit.cause)).toContain("NodeCrypto.layerKdf");
    }),
  );
});
