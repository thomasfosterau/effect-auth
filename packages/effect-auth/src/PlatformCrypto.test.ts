import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import { Hex } from "effect/encoding";
import { Digest, SecureRandom } from "effect/crypto";
import { readdir, readFile } from "node:fs/promises";
import * as path from "node:path";
import { layer } from "./PlatformCrypto.ts";

describe("PlatformCrypto", () => {
  it.effect("generates non-deterministic random bytes of the requested length", () =>
    Effect.gen(function* () {
      yield* Effect.provide(
        Effect.gen(function* () {
          const crypto = yield* SecureRandom.SecureRandom;
          const a = yield* crypto.randomBytes(32);
          const b = yield* crypto.randomBytes(32);
          expect(a.length).toBe(32);
          expect(b.length).toBe(32);
          expect(Hex.encode(a)).not.toBe(Hex.encode(b));
        }),
        layer,
      );
    }),
  );

  it.effect("computes a correct SHA-256 digest", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.provide(
        Effect.gen(function* () {
          const digest = yield* Digest.Digest;
          return yield* digest.digest(Digest.sha256, new TextEncoder().encode("abc"));
        }),
        layer,
      );
      // Known SHA-256("abc") test vector.
      expect(Hex.encode(hash)).toBe(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      );
    }),
  );

  it.effect("generates a valid random UUIDv4", () =>
    Effect.gen(function* () {
      const uuid = yield* Effect.provide(
        Effect.gen(function* () {
          const crypto = yield* SecureRandom.SecureRandom;
          return yield* crypto.uuidV4();
        }),
        layer,
      );
      expect(uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    }),
  );

  it.effect("is drawn on directly only as a fallback for a SecureRandom the context lacks", () =>
    Effect.gen(function* () {
      // Everything else resolves `SecureRandom` from context, so an application's
      // or a test's generator is never bypassed.
      const allowed = [
        path.join("password", "Argon2.ts"),
        path.join("password", "Password.ts"),
        path.join("sql", "Stores.ts"),
      ];
      const root = import.meta.dirname;
      const sources = (yield* Effect.promise(() => readdir(root, { recursive: true }))).filter(
        (file) =>
          file.endsWith(".ts") &&
          !file.endsWith(".test.ts") &&
          !file.startsWith(`testing${path.sep}`) &&
          file !== "PlatformCrypto.ts",
      );
      const texts = yield* Effect.promise(() =>
        Promise.all(sources.map((file) => readFile(path.join(root, file), "utf8"))),
      );
      const users = sources.filter((_, index) =>
        /PlatformCrypto\.instance\b/.test(texts[index] ?? ""),
      );
      expect(sources.length).toBeGreaterThan(50);
      expect(users.toSorted()).toEqual(allowed.toSorted());
    }),
  );
});
