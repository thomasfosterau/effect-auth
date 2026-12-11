/**
 * The kernel against the hashes this package wrote with its previous kernel and against
 * `@thomasfosterau/argon2`, whose wasm it embeds.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { hashPassword, verifyPassword } from "@thomasfosterau/argon2";
import * as Effect from "effect/Effect";
import * as Arr from "effect/Array";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { hashWasmFixtures } from "./HashWasm.fixtures.ts";
import * as Argon2 from "./index.ts";
import { hashArgon2id, verifyArgon2 } from "./Wasm.ts";
import { WASM_BASE64, WASM_SHA256, WASM_SOURCE_VERSION } from "./WasmBinary.ts";

const run = <A, E>(effect: Effect.Effect<A, E>) => effect;

const cheap = { memoryCost: 256, timeCost: 1, parallelism: 1 } as const;

/** The `m`/`t`/`p` a PHC header carries. */
const costsOf = (hash: string): Argon2.Common.Argon2Profile => {
  const [, m, t, p] = /\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(hash) ?? [];
  return { memoryCost: Number(m), timeCost: Number(t), parallelism: Number(p) };
};

/**
 * The source of `src/WasmBinary.ts`: the installed devDependency at the exact
 * catalog pin, and the file in it that holds the wasm as `WASM_BASE64`.
 */
const SOURCE = new URL("../node_modules/@thomasfosterau/argon2/", import.meta.url);
const SOURCE_FILE = "dist/index.js";
const REGENERATE = "regenerate it with `vpx scripts/generate-argon2-wasm.ts`";

const Manifest = Schema.fromJsonString(Schema.Struct({ version: Schema.String }));

describe(`the embedded binary (@thomasfosterau/argon2/${SOURCE_FILE} @ ${WASM_SOURCE_VERSION})`, () => {
  it.effect("records the installed devDependency's version", () =>
    Effect.gen(function* () {
      const manifest = Schema.decodeSync(Manifest)(
        yield* Effect.promise(() => readFile(new URL("package.json", SOURCE), "utf8")),
      );
      expect(manifest.version, `src/WasmBinary.ts is stale: ${REGENERATE}`).toBe(
        WASM_SOURCE_VERSION,
      );
    }),
  );

  it.effect("holds that release's bytes, with the recorded SHA-256", () =>
    Effect.gen(function* () {
      const source = yield* Effect.promise(() => readFile(new URL(SOURCE_FILE, SOURCE), "utf8"));
      const published = /const WASM_BASE64 = "([A-Za-z0-9+/=]+)";/.exec(source)?.[1];
      assert(published !== undefined, `${SOURCE_FILE} holds a WASM_BASE64 constant`);
      const installed = Buffer.from(published, "base64");
      const embedded = Buffer.from(WASM_BASE64, "base64");

      expect(createHash("sha256").update(installed).digest("hex")).toBe(WASM_SHA256);
      expect(createHash("sha256").update(embedded).digest("hex")).toBe(WASM_SHA256);
      expect(embedded.equals(installed), `src/WasmBinary.ts differs: ${REGENERATE}`).toBe(true);
    }),
  );
});

describe("hashes written by hash-wasm (0.1.x)", () => {
  const hasher = Argon2.Argon2.argon2Hasher();

  it.each(hashWasmFixtures)("verify: $label", async ({ password, hash }) => {
    expect(await Effect.runPromise(run(hasher.verify(password, hash)))).toBe(true);
    expect(await Effect.runPromise(run(hasher.verify(`${password}!`, hash)))).toBe(false);
  });

  it.each(hashWasmFixtures.filter((fixture) => fixture.derivable))(
    "are what the kernel derives from the same salt: $label",
    ({ password, salt, hash }) => {
      const derived = hashArgon2id(password, new TextEncoder().encode(salt), costsOf(hash));
      expect(derived).toEqual(Result.succeed(hash));
    },
  );
});

describe("interoperability with @thomasfosterau/argon2", () => {
  it.effect("its hashes verify here", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.promise(() => hashPassword("correct horse battery staple"));
      expect(hash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
      const hasher = Argon2.Argon2.argon2Hasher();
      expect(yield* run(hasher.verify("correct horse battery staple", hash))).toBe(true);
      expect(yield* run(hasher.verify("wrong", hash))).toBe(false);
    }),
  );

  it.each([
    ["the default profile", Argon2.Common.defaultProfile],
    ["custom costs", { memoryCost: 1024, timeCost: 3, parallelism: 2 }],
  ] as const)("hashes written here with %s verify there", async (_, costs) => {
    const { hash } = await Effect.runPromise(
      run(Argon2.Argon2.argon2Hasher(costs).hash("pässwörd ✓")),
    );
    expect(hash).toContain(`$m=${costs.memoryCost},t=${costs.timeCost},p=${costs.parallelism}$`);
    expect(await verifyPassword({ hash, password: "pässwörd ✓" })).toBe(true);
    expect(await verifyPassword({ hash, password: "wrong" })).toBe(false);
  });
});

describe("the kernel's limits", () => {
  it.effect("emits a 16-byte salt and a 32-byte digest", () =>
    Effect.gen(function* () {
      const { hash } = yield* run(Argon2.Argon2.argon2Hasher(cheap).hash("lengths"));
      const [, , , , salt = "", digest = ""] = hash.split("$");
      expect(atob(salt)).toHaveLength(Argon2.Common.SALT_LENGTH);
      expect(atob(digest)).toHaveLength(Argon2.Common.HASH_LENGTH);
    }),
  );

  it.effect("fails a hash whose costs it rejects", () =>
    Effect.gen(function* () {
      // Argon2 needs at least 8 KiB per lane.
      const error = yield* run(
        Effect.flip(Argon2.Argon2.argon2Hasher({ memoryCost: 8, parallelism: 2 }).hash("x")),
      );
      expect(error._tag).toBe("HashingError");
    }),
  );

  const digest = hashWasmFixtures[0]?.hash.split("$")[5] ?? "";

  it.each([
    ["a one-byte salt, below the PHC minimum", `$argon2id$v=19$m=19456,t=2,p=1$YQ$${digest}`],
    ["fewer than 8 KiB per lane", `$argon2id$v=19$m=8,t=2,p=2$MDEyMzQ1Njc4OWFiY2RlZg$${digest}`],
    ["a digest that is not base64", "$argon2id$v=19$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$!!!!"],
  ])("fails, never returns false, on a stored hash with %s", async (_, hash) => {
    expect(verifyArgon2("x", hash)).toEqual(Result.succeed("unverifiable"));
    const error = await Effect.runPromise(
      run(Effect.flip(Argon2.Argon2.argon2Hasher().verify("x", hash))),
    );
    expect(error.message).toMatch(/Invalid Argon2 hash/);
  });

  it.effect("recovers from a trap: the next call runs on a fresh instance", () =>
    Effect.gen(function* () {
      // 4 GiB of blocks cannot be allocated in 32-bit linear memory, so the
      // Rust side aborts (a wasm trap) rather than returning an error.
      // Raise the verify ceiling with it, or the hasher refuses the costs.
      const memoryCost = 4 * 1024 * 1024 - 8;
      const huge = Argon2.Argon2.argon2Hasher({
        memoryCost,
        timeCost: 1,
        maxMemoryKiB: memoryCost,
      });
      const error = yield* run(Effect.flip(huge.hash("trap")));
      expect(error._tag).toBe("HashingError");

      const hasher = Argon2.Argon2.argon2Hasher(cheap);
      const { hash } = yield* run(hasher.hash("after the trap"));
      expect(yield* run(hasher.verify("after the trap", hash))).toBe(true);
    }),
  );
});

describe("concurrency", () => {
  // One instance serves every fiber; each kernel call runs from `alloc` to
  // `dealloc` without yielding, so concurrent fibers can only interleave
  // between calls, never inside one.
  const hasher = Argon2.Argon2.argon2Hasher(cheap);
  const passwords = Arr.makeBy(24, (index) => `password-${index} ✓`);

  it.effect("concurrent hashes and verifies all come out right", () =>
    Effect.gen(function* () {
      const hashed = yield* run(
        Effect.all(
          Arr.map(passwords, (password) => hasher.hash(password)),
          { concurrency: "unbounded" },
        ),
      );
      expect(Arr.dedupe(Arr.map(hashed, ({ hash }) => hash))).toHaveLength(passwords.length);

      const verdicts = yield* run(
        Effect.all(
          Arr.flatMap(Arr.zip(passwords, hashed), ([password, { hash }]) => [
            hasher.verify(password, hash),
            hasher.verify(`${password}!`, hash),
          ]),
          { concurrency: "unbounded" },
        ),
      );
      expect(verdicts).toEqual(Arr.flatMap(passwords, () => [true, false]));
    }),
  );

  it.effect("interleaved hashes and fixture verifies do not disturb each other", () =>
    Effect.gen(function* () {
      const verifier = Argon2.Argon2.argon2Hasher();
      const results = yield* run(
        Effect.all(
          Arr.flatMap(hashWasmFixtures, ({ password, hash }, index) => [
            verifier.verify(password, hash),
            Effect.flatMap(hasher.hash(`${password}-${index}`), (hashed) =>
              hasher.verify(`${password}-${index}`, hashed.hash),
            ),
          ]),
          { concurrency: "unbounded" },
        ),
      );
      expect(results).toEqual(
        Arr.map(
          Arr.flatMap(hashWasmFixtures, () => [0, 1]),
          () => true,
        ),
      );
    }),
  );
});
