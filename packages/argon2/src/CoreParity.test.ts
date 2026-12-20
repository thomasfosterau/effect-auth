import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Redacted from "effect/Redacted";
import { Password as CryptoPassword } from "effect/crypto";
import { verify as verifyKernel } from "@thomasfosterau/argon2";
import type { HashingError } from "@thomasfosterau/effect-auth/Errors";
import * as Password from "@thomasfosterau/effect-auth/Password";
import { hashWasmFixtures } from "./HashWasm.fixtures.ts";
import * as Argon2 from "./index.ts";

const passwords = CryptoPassword.Password.of({
  hash: () => Effect.die("hashing is not used by this suite"),
  verify: (password, hash) =>
    Effect.sync(() =>
      verifyKernel(
        Redacted.isRedacted(password) ? Redacted.value(password) : password,
        hash,
        Password.argon2DefaultVerifyLimits,
      ),
    ),
  needsRehash: () => Effect.succeed(false),
});

const core = Password.argon2idHasher(passwords);
const wasm = Argon2.Argon2.argon2Hasher();

const verdict = (effect: Effect.Effect<boolean, HashingError>) =>
  Effect.match(effect, {
    onSuccess: (value) => ({ ok: true as const, value }),
    onFailure: (error) => ({ ok: false as const, tag: error._tag, message: error.message }),
  });

const expectSameVerdict = (password: string, hash: string) =>
  Effect.gen(function* () {
    const coreResult = yield* verdict(core.verify(password, hash));
    const wasmResult = yield* verdict(wasm.verify(password, hash));
    expect(wasmResult).toEqual(coreResult);
  });

const password = "correct horse battery staple";
const salt = "MDEyMzQ1Njc4OWFiY2RlZg";
const digest = "gy5SuVm5Z7Vw7keB9se9p87QGcomaseB/S2U1OhTsM0";
const valid = `$argon2id$v=19$m=19456,t=2,p=1$${salt}$${digest}`;
const withParameters = (parameters: string) => `$argon2id$v=19$${parameters}$${salt}$${digest}`;

const sharedCases: ReadonlyArray<readonly [string, string, string]> = [
  ["a valid hash", password, valid],
  ["a wrong password", "wrong", valid],
  ["reordered costs", password, withParameters("t=2,p=1,m=19456")],
  ["costs over the ceiling", password, withParameters("m=131073,t=2,p=1")],
  ["zero costs", password, withParameters("m=0,t=2,p=1")],
  ["a repeated parameter", password, withParameters("m=19456,m=19456,t=2,p=1")],
  ["an unknown variant", password, valid.replace("$argon2id$", "$bcrypt$")],
  ["a short salt", password, `$argon2id$v=19$m=19456,t=2,p=1$c2hvcnQ$${digest}`],
  ["a long digest", password, `$argon2id$v=19$m=19456,t=2,p=1$${salt}$${"A".repeat(128)}`],
  ["a stored hash over 512 characters", password, `${valid}${"A".repeat(512)}`],
  ["an empty password", "", valid],
  ["an empty hash", password, ""],
  ["a password over the byte cap", "x".repeat(Password.MAX_PASSWORD_BYTES + 1), valid],
];

describe("core and effect-auth-argon2 parity", () => {
  it("aliases the core profiles, ceiling and password bound", () => {
    expect(Argon2.Common.defaultProfile).toBe(Password.argon2DefaultProfile);
    expect(Argon2.Common.serverProfile).toBe(Password.argon2ServerProfile);
    expect(Argon2.Common.defaultVerifyLimits).toBe(Password.argon2DefaultVerifyLimits);
    expect(Argon2.Common.MAX_PASSWORD_BYTES).toBe(Password.MAX_PASSWORD_BYTES);
  });

  it.effect.each(sharedCases)("has the same verify verdict for %s", ([, candidate, hash]) =>
    expectSameVerdict(candidate, hash),
  );

  it.effect.each([
    ["an empty", ""],
    ["an over-cap", "x".repeat(Password.MAX_PASSWORD_BYTES + 1)],
  ] as const)("has the same hash guard for %s password", ([, candidate]) =>
    Effect.gen(function* () {
      const coreError = yield* Effect.flip(core.hash(candidate));
      const wasmError = yield* Effect.flip(wasm.hash(candidate));
      expect(wasmError.message).toBe(coreError.message);
    }),
  );

  it.effect.each([
    ["a valid hash", valid],
    ["reordered costs", withParameters("t=2,p=1,m=19456")],
    ["costs over the ceiling", withParameters("m=131073,t=2,p=1")],
    ["a repeated parameter", withParameters("m=19456,m=19456,t=2,p=1")],
    ["a short salt", `$argon2id$v=19$m=19456,t=2,p=1$c2hvcnQ$${digest}`],
    ["a long digest", `$argon2id$v=19$m=19456,t=2,p=1$${salt}$${"A".repeat(128)}`],
  ] as const)("has the same needsRehash verdict for %s", ([, hash]) =>
    Effect.gen(function* () {
      const coreResult = yield* core.needsRehash?.(hash) ?? Effect.succeed(false);
      const wasmResult = yield* wasm.needsRehash?.(hash) ?? Effect.succeed(false);
      expect(wasmResult).toBe(coreResult);
    }),
  );

  it.each([
    { memoryCost: 0 },
    { timeCost: 1.5 },
    { maxParallelism: 0 },
    { memoryCost: 262144 },
    { timeCost: 3, maxIterations: 2 },
  ] satisfies ReadonlyArray<Password.Argon2Options>)(
    "has the same configuration error for %j",
    (options) => {
      const coreAttempt = Result.try({
        try: () => Password.argon2idHasher(passwords, options),
        catch: (error) => error,
      });
      const wasmAttempt = Result.try({
        try: () => Argon2.Argon2.argon2Hasher(options),
        catch: (error) => error,
      });
      assert(Result.isFailure(coreAttempt), "core construction fails");
      assert(Result.isFailure(wasmAttempt), "wasm construction fails");
      const coreError = coreAttempt.failure;
      const wasmError = wasmAttempt.failure;
      assert(coreError instanceof Password.Argon2ConfigError);
      assert(wasmError instanceof Password.Argon2ConfigError);
      expect(wasmError.message).toBe(coreError.message);
    },
  );

  it.effect.each(hashWasmFixtures.filter((fixture) => !fixture.hash.startsWith("$argon2id$")))(
    "keeps the intentional legacy-variant exception: $label",
    (fixture) =>
      Effect.gen(function* () {
        const coreResult = yield* verdict(core.verify(fixture.password, fixture.hash));
        const wasmResult = yield* verdict(wasm.verify(fixture.password, fixture.hash));
        expect(coreResult.ok).toBe(false);
        expect(wasmResult).toEqual({ ok: true, value: true });
      }),
  );
});
