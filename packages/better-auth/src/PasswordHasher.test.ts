import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as P from "effect/Predicate";
import * as Auth from "@thomasfosterau/effect-auth";
import { makeAuth, rowOf, signUp } from "./testing/Fixtures.ts";
import { ALGORITHM, betterAuthHasher } from "./PasswordHasher.ts";

const hasher = betterAuthHasher();

describe("betterAuthHasher", () => {
  it.effect("verifies the hash BetterAuth stored in its account table, bare or prefixed", () =>
    Effect.gen(function* () {
      const { auth, db } = makeAuth();
      const { password } = yield* Effect.promise(() => signUp(auth));
      const stored = rowOf(db, "account")["password"];
      assert(P.isString(stored), "BetterAuth stored a hash");
      expect(yield* hasher.verify(password, stored)).toBe(true);
      expect(yield* hasher.verify("wrong password", stored)).toBe(false);
      expect(yield* hasher.verify(password, `${ALGORITHM}$${stored}`)).toBe(true);
    }),
  );

  it.effect("writes a hash BetterAuth's own verifier accepts", () =>
    Effect.gen(function* () {
      const { auth } = makeAuth();
      const { hash } = yield* hasher.hash("correct horse battery");
      const context = yield* Effect.promise(() => auth.$context);
      expect(
        yield* Effect.promise(() =>
          context.password.verify({ hash, password: "correct horse battery" }),
        ),
      ).toBe(true);
    }),
  );

  it.effect("routes prefixed hashes through MultiAlgorithmVerifier beside the core's own", () =>
    Effect.gen(function* () {
      const verifier = Auth.Password.multiAlgorithmVerifier([
        Auth.Password.pbkdf2Hasher({ iterations: 1000 }),
        hasher,
      ]);
      const { hash } = yield* hasher.hash("correct horse battery");
      expect(yield* verifier.verify("correct horse battery", `${ALGORITHM}$${hash}`)).toBe(true);
    }),
  );

  it.effect(
    "fails on a hash that is not BetterAuth's, and refuses empty or oversized passwords",
    () =>
      Effect.gen(function* () {
        const malformed = yield* Effect.exit(hasher.verify("pw", "$argon2id$v=19$m=1"));
        expect(Exit.isFailure(malformed)).toBe(true);
        const { hash } = yield* hasher.hash("pw-long-enough");
        expect(yield* hasher.verify("", hash)).toBe(false);
        expect(yield* hasher.verify("x".repeat(1025), hash)).toBe(false);
        expect(Exit.isFailure(yield* Effect.exit(hasher.hash("")))).toBe(true);
        expect(Exit.isFailure(yield* Effect.exit(hasher.hash("x".repeat(1025))))).toBe(true);
      }),
  );
});
