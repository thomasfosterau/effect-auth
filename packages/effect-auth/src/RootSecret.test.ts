import { createHash, createHmac } from "node:crypto";
import { assert, describe, expect, it } from "vite-plus/test";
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
  Effect.runPromise(effect.pipe(Effect.provide(testCryptoLayer)));

const keyOf = (secret: string, purpose: Purpose) =>
  Effect.runPromise(
    RootSecret.use((root) => root.key(purpose)).pipe(Effect.provide(RootSecret.layer(secret))),
  );

const withEnv = (env: Record<string, string>) =>
  Effect.runPromiseExit(
    RootSecret.use((root) => root.key("otp-pepper")).pipe(
      Effect.provide(
        RootSecret.layerConfig.pipe(
          Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))),
        ),
      ),
    ),
  );

describe("RootSecret", () => {
  it("refuses a secret shorter than the minimum", async () => {
    const exit = await Effect.runPromiseExit(
      Effect.provide(
        RootSecret.use(Effect.succeed),
        RootSecret.layer("x".repeat(MIN_ROOT_SECRET_BYTES - 1)),
      ),
    );
    assert(Exit.isFailure(exit));
    expect(String(exit.cause)).toMatch(/RootSecretError/);
  });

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
      purposes.map(async (purpose) => [await keyOf(testRootSecret, purpose), testKey(purpose)]),
    );
    expect(derived.map(([key]) => key)).toEqual(derived.map(([, expected]) => expected));
    const hexes = derived.map(([key]) => Hex.encode(key ?? new Uint8Array(0)));
    expect(Arr.dedupe(hexes)).toHaveLength(purposes.length);
  });

  it("reads the secret from AUTH_SECRET, which is required", async () => {
    const exit = await withEnv({ AUTH_SECRET: testRootSecret });
    assert(Exit.isSuccess(exit));
    expect(exit.value).toEqual(testKey("otp-pepper"));
    expect(Exit.isFailure(await withEnv({}))).toBe(true);
  });
});

describe("pepperHasher", () => {
  it("is HMAC-SHA256 under the pepper key, not a bare digest", async () => {
    const hash = await run(Effect.flatMap(pepperHasher, (pepper) => pepper("123456")));
    expect(hash).toBe(testPepper("123456"));
    expect(hash).not.toBe(createHash("sha256").update("123456").digest("hex"));
  });

  it("differs under another root secret", async () => {
    const other = "fedcba9876543210".repeat(4);
    const hash = await Effect.runPromise(
      Effect.flatMap(pepperHasher, (pepper) => pepper("123456")).pipe(
        Effect.provide(Layer.merge(PlatformCrypto.layer, Layer.orDie(RootSecret.layer(other)))),
      ),
    );
    expect(hash).not.toBe(testPepper("123456"));
  });
});

describe("pkceVerifier", () => {
  it("is a 43-character base64url HMAC of the state under its own key", async () => {
    const verifier = await run(Effect.flatMap(pkceVerifier, (derive) => derive("state-1")));
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(verifier).toBe(
      createHmac("sha256", testKey("pkce-verifier")).update("state-1").digest("base64url"),
    );
  });
});

const seal = (purpose: Purpose, plaintext: string, row: string, encryption?: Encryption) =>
  run(Effect.flatMap(sealerFor(purpose, encryption), (sealer) => sealer.seal(plaintext, row)));

const open = (purpose: Purpose, stored: string, row: string, encryption?: Encryption) =>
  run(Effect.flatMap(sealerFor(purpose, encryption), (sealer) => sealer.open(stored, row)));

/** Seal and open under an override `secret`, returning the warnings logged. */
const warningsFor = async (secret: string) => {
  const warnings: Array<string> = [];
  const collector = Logger.make((options) => {
    if (options.logLevel === "Warn") warnings.push(Logger.formatJson.log(options));
  });
  const sealed = await run(
    Effect.flatMap(sealerFor("oauth-tokens", { secret: Redacted.make(secret) }), (sealer) =>
      sealer.seal("at-1", "row"),
    ).pipe(Effect.provide(Logger.layer([collector]))),
  );
  expect(await open("oauth-tokens", sealed, "row", { secret: Redacted.make(secret) })).toBe("at-1");
  return warnings;
};

describe("sealerFor", () => {
  it("seals in the current format and opens only for the same purpose and row", async () => {
    const sealed = await seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1");
    expect(sealed.startsWith(Cipher.SEALED_PREFIX)).toBe(true);
    expect(await open("totp-secret", sealed, "user-1")).toBe("JBSWY3DPEHPK3PXP");
    await expect(open("totp-secret", sealed, "user-2")).rejects.toThrow(/Decryption failed/);
    await expect(open("oauth-tokens", sealed, "user-1")).rejects.toThrow(/Decryption failed/);
  });

  it("reads a value stored before encryption as plaintext", async () => {
    expect(await open("totp-secret", "JBSWY3DPEHPK3PXP", "user-1")).toBe("JBSWY3DPEHPK3PXP");
  });

  it("opens an override secret's legacy ciphertext, and seals new values under a key derived from it", async () => {
    const secret = "override-secret-for-totp";
    const encryption = { secret: Redacted.make(secret) };
    const legacy = await run(
      Effect.flatMap(Cipher.aes256GcmCipher(secret), (cipher) =>
        cipher.encrypt("JBSWY3DPEHPK3PXP"),
      ),
    );
    expect(await open("totp-secret", legacy, "user-1", encryption)).toBe("JBSWY3DPEHPK3PXP");

    const sealed = await seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1", encryption);
    expect(sealed.startsWith(Cipher.SEALED_PREFIX)).toBe(true);
    expect(await open("totp-secret", sealed, "user-1", encryption)).toBe("JBSWY3DPEHPK3PXP");
    // The override's key is not the root secret's.
    await expect(open("totp-secret", sealed, "user-1")).rejects.toThrow(/Decryption failed/);
  });

  it("warns about a weak override secret, and still opens what it sealed", async () => {
    const weak = await warningsFor("hunter2");
    expect(weak).toHaveLength(1);
    expect(weak[0]).toContain("oauth-tokens override secret must be at least 32 bytes");
    expect(weak[0]).not.toContain("hunter2");
    expect(await warningsFor("9b1f0c7e4a2d58b6e3c1f9a07d4b2e8c")).toEqual([]);
  });

  it("hands a custom cipher the value unchanged, in its own format", async () => {
    const cipher: Cipher.TokenCipher = {
      encrypt: (plaintext) => Effect.succeed(`custom:${plaintext}`),
      decrypt: (ciphertext) => Effect.succeed(ciphertext.slice("custom:".length)),
    };
    expect(await seal("oauth-tokens", "at-1", "row", { cipher })).toBe("custom:at-1");
    expect(await open("oauth-tokens", "custom:at-1", "row", { cipher })).toBe("at-1");
  });
});

describe("sealerFor with allowLegacyPlaintext: false", () => {
  const strict = Layer.merge(
    RootSecret.layer(testRootSecret, { allowLegacyPlaintext: false }),
    PlatformCrypto.layer,
  );
  const runStrict = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services | RootSecret>) =>
    Effect.runPromise(effect.pipe(Effect.provide(strict)));
  const openStrict = (stored: string, encryption?: Encryption) =>
    runStrict(
      Effect.flatMap(sealerFor("totp-secret", encryption), (sealer) =>
        sealer.open(stored, "user-1"),
      ),
    );

  it("refuses a value stored unsealed, so a planted secret never opens", async () => {
    await expect(openStrict("JBSWY3DPEHPK3PXP")).rejects.toThrow(/not sealed/);
    const encryption = { secret: Redacted.make("override-secret-for-totp") };
    await expect(openStrict("JBSWY3DPEHPK3PXP", encryption)).rejects.toThrow(/not sealed/);
  });

  it("still opens what it sealed and an override secret's legacy ciphertext", async () => {
    const sealed = await runStrict(
      Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
        sealer.seal("JBSWY3DPEHPK3PXP", "user-1"),
      ),
    );
    expect(await openStrict(sealed)).toBe("JBSWY3DPEHPK3PXP");
    const secret = "override-secret-for-totp";
    const legacy = await run(
      Effect.flatMap(Cipher.aes256GcmCipher(secret), (cipher) =>
        cipher.encrypt("JBSWY3DPEHPK3PXP"),
      ),
    );
    expect(await openStrict(legacy, { secret: Redacted.make(secret) })).toBe("JBSWY3DPEHPK3PXP");
  });
});

const runUnder = <A, E>(
  layer: Layer.Layer<RootSecret, RootSecretError>,
  effect: Effect.Effect<A, E, PlatformCrypto.Services | RootSecret>,
) =>
  Effect.runPromise(
    effect.pipe(Effect.provide(Layer.merge(PlatformCrypto.layer, Layer.orDie(layer)))),
  );

describe("rotation", () => {
  const rotated = "fedcba9876543210".repeat(4);
  const current = RootSecret.layer(rotated, { previous: [testRootSecret] });
  const forgotten = RootSecret.layer(rotated);

  it("refuses a weak previous secret", async () => {
    const exit = await Effect.runPromiseExit(
      Effect.provide(
        RootSecret.use(Effect.succeed),
        RootSecret.layer(rotated, { previous: ["x".repeat(64)] }),
      ),
    );
    assert(Exit.isFailure(exit));
    expect(String(exit.cause)).toMatch(/AUTH_SECRET_PREVIOUS/);
  });

  it("reads the previous secrets from AUTH_SECRET_PREVIOUS, newest first", async () => {
    const older = "00112233445566778899aabbccddeeff".repeat(2);
    const exit = await Effect.runPromiseExit(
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
    expect(exit.value).toEqual([testKey("otp-pepper"), await keyOf(older, "otp-pepper")]);
    const empty = await Effect.runPromiseExit(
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
  });

  it("takes the secrets from an effect run at layer build, held to the same checks", async () => {
    const fetched = RootSecret.layerEffect(
      Effect.succeed({ secret: Redacted.make(rotated), previous: [testRootSecret] }),
    );
    const sealed = await seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1");
    expect(
      await runUnder(
        fetched,
        Effect.flatMap(sealerFor("totp-secret"), (sealer) => sealer.open(sealed, "user-1")),
      ),
    ).toBe("JBSWY3DPEHPK3PXP");
    const weak = await Effect.runPromiseExit(
      Effect.provide(
        RootSecret.use(Effect.succeed),
        RootSecret.layerEffect(Effect.succeed({ secret: "x".repeat(64) })),
      ),
    );
    assert(Exit.isFailure(weak));
    expect(String(weak.cause)).toMatch(/AUTH_SECRET/);
  });

  it("opens a value sealed under a previous secret, and seals only under the current one", async () => {
    const sealed = await seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1");
    const openUnder = (
      layer: Layer.Layer<RootSecret, RootSecretError>,
      stored: string,
      row = "user-1",
    ) =>
      runUnder(
        layer,
        Effect.flatMap(sealerFor("totp-secret"), (sealer) => sealer.open(stored, row)),
      );
    expect(await openUnder(current, sealed)).toBe("JBSWY3DPEHPK3PXP");
    await expect(openUnder(current, sealed, "user-2")).rejects.toThrow(/Decryption failed/);
    await expect(openUnder(forgotten, sealed)).rejects.toThrow(/Decryption failed/);

    const resealed = await runUnder(
      current,
      Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
        sealer.seal("JBSWY3DPEHPK3PXP", "user-1"),
      ),
    );
    expect(await openUnder(forgotten, resealed)).toBe("JBSWY3DPEHPK3PXP");
    await expect(open("totp-secret", resealed, "user-1")).rejects.toThrow(/Decryption failed/);
  });

  it("reports a value as stale unless the current key opened it", async () => {
    const underPrevious = await seal("totp-secret", "JBSWY3DPEHPK3PXP", "user-1");
    const status = (stored: string) =>
      runUnder(
        current,
        Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
          Effect.flatMap(Effect.fromNullishOr(sealer.openWithStatus), (openWithStatus) =>
            openWithStatus(stored, "user-1"),
          ),
        ),
      );
    const underCurrent = await runUnder(
      current,
      Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
        sealer.seal("JBSWY3DPEHPK3PXP", "user-1"),
      ),
    );
    expect(await status(underCurrent)).toEqual({ plaintext: "JBSWY3DPEHPK3PXP", stale: false });
    expect(await status(underPrevious)).toEqual({ plaintext: "JBSWY3DPEHPK3PXP", stale: true });
    expect(await status("JBSWY3DPEHPK3PXP")).toEqual({
      plaintext: "JBSWY3DPEHPK3PXP",
      stale: true,
    });
  });

  it("matches a code peppered under a previous secret only while it is listed", async () => {
    const stored = testPepper("123456");
    const matches = (layer: Layer.Layer<RootSecret, RootSecretError>, code: string) =>
      runUnder(
        layer,
        Effect.flatMap(pepperMatcher, (match) => match(code, stored)),
      );
    expect(await matches(current, "123456")).toBe(true);
    expect(await matches(current, "654321")).toBe(false);
    expect(await matches(forgotten, "123456")).toBe(false);

    const candidates = await runUnder(
      current,
      Effect.flatMap(pepperCandidates, (all) => all("123456")),
    );
    const fresh = await runUnder(
      current,
      Effect.flatMap(pepperHasher, (pepper) => pepper("123456")),
    );
    expect(candidates).toEqual([fresh, stored]);
  });
});
