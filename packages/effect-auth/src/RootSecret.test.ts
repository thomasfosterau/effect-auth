import { createHash, createHmac } from "node:crypto";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Redacted from "effect/Redacted";
import * as Arr from "effect/Array";
import { Hex } from "effect/encoding";
import * as Cipher from "./Cipher.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  MIN_ROOT_SECRET_BYTES,
  pepperCandidates,
  pepperHasher,
  pepperMatcher,
  pkceVerifier,
  type Encryption,
  type Purpose,
  RootSecret,
  type RootSecretError,
  sealerFor,
} from "./RootSecret.ts";
import { testRootSecret } from "./testing/RootSecret.ts";
import { testCryptoLayer, testKey, testPepper } from "./testing/TestCrypto.ts";

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services | RootSecret>) =>
  effect.pipe(Effect.provide(testCryptoLayer));

const keyOf = (secret: string, purpose: Purpose) =>
  RootSecret.use((root) => root.key(purpose)).pipe(Effect.provide(RootSecret.layer(secret)));

const withEnv = (env: Record<string, string>) =>
  Effect.exit(
    RootSecret.use((root) => root.key("otp-pepper")).pipe(
      Effect.provide(
        RootSecret.layerConfig.pipe(
          Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))),
        ),
      ),
    ),
  );

describe("RootSecret", () => {
  it.effect("refuses a secret shorter than the minimum", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          RootSecret.use(Effect.succeed),
          RootSecret.layer("x".repeat(MIN_ROOT_SECRET_BYTES - 1)),
        ),
      );
      assert(Exit.isFailure(exit));
      expect(String(exit.cause)).toMatch(/RootSecretError/);
    }),
  );

  it.each([
    ["thirty-two spaces", " ".repeat(MIN_ROOT_SECRET_BYTES)],
    ["a short secret padded with whitespace", `  ${"0123456789abcdef".repeat(1)}${" ".repeat(20)}`],
    ["one character repeated", "x".repeat(64)],
    ["seven distinct characters", "abcdefg".repeat(10)],
  ])("refuses %s", async (_label, secret) => {
    const exit = await Effect.runPromiseExit(
      Effect.provide(RootSecret.use(Effect.succeed), RootSecret.layer(secret)),
    );
    assert(Exit.isFailure(exit));
    expect(String(exit.cause)).toMatch(/RootSecretError/);
  });

  it("builds synchronously, so a services build can finish before its first request", () => {
    const root = Effect.runSync(
      Effect.provide(RootSecret.use(Effect.succeed), RootSecret.layer(testRootSecret)),
    );
    expect(root.key).toBeTypeOf("function");
  });

  it("derives each purpose's key with HKDF-SHA256 under its own info string", async () => {
    const purposes: ReadonlyArray<Purpose> = [
      "otp-pepper",
      "pkce-verifier",
      "totp-secret",
      "oauth-tokens",
      "jwt-private-key",
    ];
    const derived = await Promise.all(
      purposes.map(async (purpose) => [
        await Effect.runPromise(keyOf(testRootSecret, purpose)),
        testKey(purpose),
      ]),
    );
    expect(derived.map(([key]) => key)).toEqual(derived.map(([, expected]) => expected));
    const hexes = derived.map(([key]) => Hex.encode(key ?? new Uint8Array(0)));
    expect(Arr.dedupe(hexes)).toHaveLength(purposes.length);
  });

  it.effect("reads the secret from AUTH_SECRET, which is required", () =>
    Effect.gen(function* () {
      const exit = yield* withEnv({ AUTH_SECRET: testRootSecret });
      assert(Exit.isSuccess(exit));
      expect(exit.value).toEqual(testKey("otp-pepper"));
      expect(Exit.isFailure(yield* withEnv({}))).toBe(true);
    }),
  );
});

describe("pepperHasher", () => {
  it.effect("is HMAC-SHA256 under the pepper key, not a bare digest", () =>
    Effect.gen(function* () {
      const hash = yield* run(Effect.flatMap(pepperHasher, (pepper) => pepper("123456")));
      expect(hash).toBe(testPepper("123456"));
      expect(hash).not.toBe(createHash("sha256").update("123456").digest("hex"));
    }),
  );

  it.effect("differs under another root secret", () =>
    Effect.gen(function* () {
      const other = "fedcba9876543210".repeat(4);
      const hash = yield* Effect.flatMap(pepperHasher, (pepper) => pepper("123456")).pipe(
        Effect.provide(Layer.merge(PlatformCrypto.layer, Layer.orDie(RootSecret.layer(other)))),
      );
      expect(hash).not.toBe(testPepper("123456"));
    }),
  );
});

describe("pkceVerifier", () => {
  it.effect("is a 43-character base64url HMAC of the state under its own key", () =>
    Effect.gen(function* () {
      const verifier = yield* run(Effect.flatMap(pkceVerifier, (derive) => derive("state-1")));
      expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(verifier).toBe(
        createHmac("sha256", testKey("pkce-verifier")).update("state-1").digest("base64url"),
      );
    }),
  );
});

const seal = (purpose: Purpose, plaintext: string, row: string, encryption?: Encryption) =>
  Effect.runPromise(
    run(Effect.flatMap(sealerFor(purpose, encryption), (sealer) => sealer.seal(plaintext, row))),
  );

const open = (purpose: Purpose, stored: string, row: string, encryption?: Encryption) =>
  Effect.runPromise(
    run(Effect.flatMap(sealerFor(purpose, encryption), (sealer) => sealer.open(stored, row))),
  );

/** Seal and open under an override `secret`, returning the warnings logged. */
const warningsFor = async (secret: string) => {
  const warnings: Array<string> = [];
  const collector = Logger.make((options) => {
    if (options.logLevel === "Warn") warnings.push(Logger.formatJson.log(options));
  });
  const sealed = await Effect.runPromise(
    run(
      Effect.flatMap(sealerFor("oauth-tokens", { secret: Redacted.make(secret) }), (sealer) =>
        sealer.seal("at-1", "row"),
      ).pipe(Effect.provide(Logger.layer([collector]))),
    ),
  );
  expect(await open("oauth-tokens", sealed, "row", { secret: Redacted.make(secret) })).toBe("at-1");
  return warnings;
};

describe("sealerFor", () => {
  it.effect("seals in the current format and opens only for the same purpose and row", () =>
    Effect.gen(function* () {
      const sealed = yield* Effect.promise(() => seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1"));
      expect(sealed.startsWith(Cipher.SEALED_PREFIX)).toBe(true);
      expect(yield* Effect.promise(() => open("totp-secret", sealed, "user-1"))).toBe(
        "JBSWY3DPEHPK3PXP",
      );
      yield* Effect.promise(() =>
        expect(open("totp-secret", sealed, "user-2")).rejects.toThrow(/Decryption failed/),
      );
      yield* Effect.promise(() =>
        expect(open("oauth-tokens", sealed, "user-1")).rejects.toThrow(/Decryption failed/),
      );
    }),
  );

  it.effect("reads a value stored before encryption as plaintext", () =>
    Effect.gen(function* () {
      expect(yield* Effect.promise(() => open("totp-secret", "JBSWY3DPEHPK3PXP", "user-1"))).toBe(
        "JBSWY3DPEHPK3PXP",
      );
    }),
  );

  it.effect(
    "opens an override secret's legacy ciphertext, and seals new values under a key derived from it",
    () =>
      Effect.gen(function* () {
        const secret = "override-secret-for-totp";
        const encryption = { secret: Redacted.make(secret) };
        const legacy = yield* run(
          Effect.flatMap(Cipher.aes256GcmCipher(secret), (cipher) =>
            cipher.encrypt("JBSWY3DPEHPK3PXP"),
          ),
        );
        expect(yield* Effect.promise(() => open("totp-secret", legacy, "user-1", encryption))).toBe(
          "JBSWY3DPEHPK3PXP",
        );

        const sealed = yield* Effect.promise(() =>
          seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1", encryption),
        );
        expect(sealed.startsWith(Cipher.SEALED_PREFIX)).toBe(true);
        expect(yield* Effect.promise(() => open("totp-secret", sealed, "user-1", encryption))).toBe(
          "JBSWY3DPEHPK3PXP",
        );
        // The override's key is not the root secret's.
        yield* Effect.promise(() =>
          expect(open("totp-secret", sealed, "user-1")).rejects.toThrow(/Decryption failed/),
        );
      }),
  );

  it.effect("warns about a weak override secret, and still opens what it sealed", () =>
    Effect.gen(function* () {
      const weak = yield* Effect.promise(() => warningsFor("hunter2"));
      expect(weak).toHaveLength(1);
      expect(weak[0]).toContain("oauth-tokens override secret must be at least 32 bytes");
      expect(weak[0]).not.toContain("hunter2");
      expect(yield* Effect.promise(() => warningsFor("9b1f0c7e4a2d58b6e3c1f9a07d4b2e8c"))).toEqual(
        [],
      );
    }),
  );

  it.effect("hands a custom cipher the value unchanged, in its own format", () =>
    Effect.gen(function* () {
      const cipher: Cipher.TokenCipher = {
        encrypt: (plaintext) => Effect.succeed(`custom:${plaintext}`),
        decrypt: (ciphertext) => Effect.succeed(ciphertext.slice("custom:".length)),
      };
      expect(yield* Effect.promise(() => seal("oauth-tokens", "at-1", "row", { cipher }))).toBe(
        "custom:at-1",
      );
      expect(
        yield* Effect.promise(() => open("oauth-tokens", "custom:at-1", "row", { cipher })),
      ).toBe("at-1");
    }),
  );
});

describe("sealerFor with allowLegacyPlaintext: false", () => {
  const strict = Layer.merge(
    RootSecret.layer(testRootSecret, { allowLegacyPlaintext: false }),
    PlatformCrypto.layer,
  );
  const runStrict = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services | RootSecret>) =>
    effect.pipe(Effect.provide(strict));
  const openStrict = (stored: string, encryption?: Encryption) =>
    Effect.runPromise(
      runStrict(
        Effect.flatMap(sealerFor("totp-secret", encryption), (sealer) =>
          sealer.open(stored, "user-1"),
        ),
      ),
    );

  it.effect("refuses a value stored unsealed, so a planted secret never opens", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        expect(openStrict("JBSWY3DPEHPK3PXP")).rejects.toThrow(/not sealed/),
      );
      const encryption = { secret: Redacted.make("override-secret-for-totp") };
      yield* Effect.promise(() =>
        expect(openStrict("JBSWY3DPEHPK3PXP", encryption)).rejects.toThrow(/not sealed/),
      );
    }),
  );

  it.effect("still opens what it sealed and an override secret's legacy ciphertext", () =>
    Effect.gen(function* () {
      const sealed = yield* runStrict(
        Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
          sealer.seal("JBSWY3DPEHPK3PXP", "user-1"),
        ),
      );
      expect(yield* Effect.promise(() => openStrict(sealed))).toBe("JBSWY3DPEHPK3PXP");
      const secret = "override-secret-for-totp";
      const legacy = yield* run(
        Effect.flatMap(Cipher.aes256GcmCipher(secret), (cipher) =>
          cipher.encrypt("JBSWY3DPEHPK3PXP"),
        ),
      );
      expect(
        yield* Effect.promise(() => openStrict(legacy, { secret: Redacted.make(secret) })),
      ).toBe("JBSWY3DPEHPK3PXP");
    }),
  );
});

const runUnder = <A, E>(
  layer: Layer.Layer<RootSecret, RootSecretError>,
  effect: Effect.Effect<A, E, PlatformCrypto.Services | RootSecret>,
) => effect.pipe(Effect.provide(Layer.merge(PlatformCrypto.layer, Layer.orDie(layer))));

describe("rotation", () => {
  const rotated = "fedcba9876543210".repeat(4);
  const current = RootSecret.layer(rotated, { previous: [testRootSecret] });
  const forgotten = RootSecret.layer(rotated);

  it.effect("refuses a weak previous secret", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          RootSecret.use(Effect.succeed),
          RootSecret.layer(rotated, { previous: ["x".repeat(64)] }),
        ),
      );
      assert(Exit.isFailure(exit));
      expect(String(exit.cause)).toMatch(/AUTH_SECRET_PREVIOUS/);
    }),
  );

  it.effect("reads the previous secrets from AUTH_SECRET_PREVIOUS, newest first", () =>
    Effect.gen(function* () {
      const older = "00112233445566778899aabbccddeeff".repeat(2);
      const exit = yield* Effect.exit(
        RootSecret.use((root) => root.previousKeys?.("otp-pepper") ?? Effect.succeed([])).pipe(
          Effect.provide(
            RootSecret.layerConfig.pipe(
              Layer.provide(
                ConfigProvider.layer(
                  ConfigProvider.fromEnv({
                    env: {
                      AUTH_SECRET: rotated,
                      AUTH_SECRET_PREVIOUS: `${testRootSecret}, ${older}`,
                    },
                  }),
                ),
              ),
            ),
          ),
        ),
      );
      assert(Exit.isSuccess(exit));
      expect(exit.value).toEqual([testKey("otp-pepper"), yield* keyOf(older, "otp-pepper")]);
      const empty = yield* Effect.exit(
        RootSecret.use(Effect.succeed).pipe(
          Effect.provide(
            RootSecret.layerConfig.pipe(
              Layer.provide(
                ConfigProvider.layer(
                  ConfigProvider.fromEnv({
                    env: { AUTH_SECRET: rotated, AUTH_SECRET_PREVIOUS: " " },
                  }),
                ),
              ),
            ),
          ),
        ),
      );
      expect(Exit.isFailure(empty)).toBe(true);
    }),
  );

  it.effect("takes the secrets from an effect run at layer build, held to the same checks", () =>
    Effect.gen(function* () {
      const fetched = RootSecret.layerEffect(
        Effect.succeed({ secret: Redacted.make(rotated), previous: [testRootSecret] }),
      );
      const sealed = yield* Effect.promise(() => seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1"));
      expect(
        yield* runUnder(
          fetched,
          Effect.flatMap(sealerFor("totp-secret"), (sealer) => sealer.open(sealed, "user-1")),
        ),
      ).toBe("JBSWY3DPEHPK3PXP");
      const weak = yield* Effect.exit(
        Effect.provide(
          RootSecret.use(Effect.succeed),
          RootSecret.layerEffect(Effect.succeed({ secret: "x".repeat(64) })),
        ),
      );
      assert(Exit.isFailure(weak));
      expect(String(weak.cause)).toMatch(/AUTH_SECRET/);
    }),
  );

  it.effect(
    "opens a value sealed under a previous secret, and seals only under the current one",
    () =>
      Effect.gen(function* () {
        const sealed = yield* Effect.promise(() =>
          seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1"),
        );
        const openUnder = (
          layer: Layer.Layer<RootSecret, RootSecretError>,
          stored: string,
          row = "user-1",
        ) =>
          Effect.runPromise(
            runUnder(
              layer,
              Effect.flatMap(sealerFor("totp-secret"), (sealer) => sealer.open(stored, row)),
            ),
          );
        expect(yield* Effect.promise(() => openUnder(current, sealed))).toBe("JBSWY3DPEHPK3PXP");
        yield* Effect.promise(() =>
          expect(openUnder(current, sealed, "user-2")).rejects.toThrow(/Decryption failed/),
        );
        yield* Effect.promise(() =>
          expect(openUnder(forgotten, sealed)).rejects.toThrow(/Decryption failed/),
        );

        const resealed = yield* runUnder(
          current,
          Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
            sealer.seal("JBSWY3DPEHPK3PXP", "user-1"),
          ),
        );
        expect(yield* Effect.promise(() => openUnder(forgotten, resealed))).toBe(
          "JBSWY3DPEHPK3PXP",
        );
        yield* Effect.promise(() =>
          expect(open("totp-secret", resealed, "user-1")).rejects.toThrow(/Decryption failed/),
        );
      }),
  );

  it.effect("reports a value as stale unless the current key opened it", () =>
    Effect.gen(function* () {
      const underPrevious = yield* Effect.promise(() =>
        seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1"),
      );
      const status = (stored: string) =>
        runUnder(
          current,
          Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
            Effect.flatMap(Effect.fromNullishOr(sealer.openWithStatus), (openWithStatus) =>
              openWithStatus(stored, "user-1"),
            ),
          ),
        );
      const underCurrent = yield* runUnder(
        current,
        Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
          sealer.seal("JBSWY3DPEHPK3PXP", "user-1"),
        ),
      );
      expect(yield* status(underCurrent)).toEqual({
        plaintext: "JBSWY3DPEHPK3PXP",
        stale: false,
      });
      expect(yield* status(underPrevious)).toEqual({
        plaintext: "JBSWY3DPEHPK3PXP",
        stale: true,
      });
      expect(yield* status("JBSWY3DPEHPK3PXP")).toEqual({
        plaintext: "JBSWY3DPEHPK3PXP",
        stale: true,
      });
    }),
  );

  it.effect("matches a code peppered under a previous secret only while it is listed", () =>
    Effect.gen(function* () {
      const stored = testPepper("123456");
      const matches = (layer: Layer.Layer<RootSecret, RootSecretError>, code: string) =>
        runUnder(
          layer,
          Effect.flatMap(pepperMatcher, (match) => match(code, stored)),
        );
      expect(yield* matches(current, "123456")).toBe(true);
      expect(yield* matches(current, "654321")).toBe(false);
      expect(yield* matches(forgotten, "123456")).toBe(false);

      const candidates = yield* runUnder(
        current,
        Effect.flatMap(pepperCandidates, (all) => all("123456")),
      );
      const fresh = yield* runUnder(
        current,
        Effect.flatMap(pepperHasher, (pepper) => pepper("123456")),
      );
      expect(candidates).toEqual([fresh, stored]);
    }),
  );
});
