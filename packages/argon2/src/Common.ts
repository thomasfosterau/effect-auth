/**
 * Shared Argon2id vocabulary: the PHC algorithm identifier, the cost-parameter
 * interface, the recommended cost profiles, the verify ceiling, and the input
 * guards the hasher applies before running a KDF.
 *
 * This module intentionally depends on nothing but `effect` and
 * `@thomasfosterau/effect-auth`.
 *
 * @module argon2/common
 */
import * as Effect from "effect/Effect";
import type { SecureRandom } from "effect/crypto";
import * as P from "effect/Predicate";
import * as Str from "effect/String";
import { HashingError } from "@thomasfosterau/effect-auth/Errors";

/** PHC/`parseAlgorithm` identifier for the hashes this package produces. */
export const ARGON2ID = "argon2id";

/**
 * The verify ceiling: the largest costs `verify` will run for a **stored**
 * hash. Names and defaults match `@thomasfosterau/argon2`'s
 * `verify(password, hash, { maxMemoryKiB, maxIterations, maxParallelism })`.
 */
export interface Argon2VerifyLimits {
  /** Largest stored `m`, in KiB. Default `131072` (128 MiB). */
  readonly maxMemoryKiB: number;
  /** Largest stored `t`. Default `10`. */
  readonly maxIterations: number;
  /** Largest stored `p`. Default `8`. */
  readonly maxParallelism: number;
}

/**
 * Argon2id cost parameters, plus the verify ceiling. The cost names match
 * `@node-rs/argon2` and previous releases of this package, so a configuration
 * object written for either still works unchanged; the ceiling's match
 * `@thomasfosterau/argon2`'s `verify` options.
 *
 * Unset cost fields fall back to {@link defaultProfile}, unset limits to
 * {@link defaultVerifyLimits}. The hasher throws an `Argon2ConfigError` when it is
 * built with a cost or limit that is not a positive integer, or with costs over
 * its own ceiling, since it would write hashes it then refuses to verify.
 */
export interface Argon2Options {
  /** Memory cost in KiB. Default `19456` (19 MiB). */
  readonly memoryCost?: number;
  /** Time cost (iterations). Default `2`. */
  readonly timeCost?: number;
  /** Degree of parallelism (lanes). Default `1`. */
  readonly parallelism?: number;
  /**
   * Refuse to verify a stored hash whose `m` exceeds this many KiB. Default
   * `131072` (128 MiB); on Cloudflare Workers `65536` (64 MiB, half the
   * isolate), or `memoryCost` when that is higher.
   */
  readonly maxMemoryKiB?: number;
  /** Refuse to verify a stored hash whose `t` exceeds this. Default `10`. */
  readonly maxIterations?: number;
  /** Refuse to verify a stored hash whose `p` exceeds this. Default `8`. */
  readonly maxParallelism?: number;
  /**
   * Where salts are drawn from. Default: `argon2HasherLayer` uses the
   * `SecureRandom` in context where it is built, and otherwise (and
   * `argon2Hasher` always) the core's `PlatformCrypto.instance` (Web Crypto).
   */
  readonly random?: typeof SecureRandom.SecureRandom.Service;
  /**
   * How many hashes and verifies `argon2HasherLayer` runs at once (the core's
   * `Password.withConcurrency`); the rest wait. Default the runtime's reported
   * parallelism (`Password.defaultHashingConcurrency()`); `false` leaves them
   * unbounded. The WebAssembly kernel runs one call at a time per isolate
   * anyway, so this matters only where calls would otherwise pile up.
   */
  readonly concurrency?: number | false;
}

/** A fully-resolved set of Argon2id cost parameters — an {@link Argon2Options} with no holes. */
export interface Argon2Profile {
  /** Memory cost in KiB. */
  readonly memoryCost: number;
  /** Time cost (iterations). */
  readonly timeCost: number;
  /** Degree of parallelism (lanes). */
  readonly parallelism: number;
}

/**
 * The default profile: OWASP's **low-memory** Argon2id recommendation
 * (m = 19 MiB, t = 2, p = 1).
 *
 * Chosen so the defaults are safe everywhere the package can run, including
 * Cloudflare Workers (128 MiB isolate limit) and other constrained serverless
 * runtimes. On a plain Node server prefer {@link serverProfile}.
 */
export const defaultProfile: Argon2Profile = {
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
};

/**
 * A stronger profile for plain-Node deployments with memory to spare
 * (m = 64 MiB, t = 3, p = 1). Roughly 5× the work of {@link defaultProfile};
 * measure it against your own latency budget before adopting it, and do not
 * use it on Cloudflare Workers.
 *
 * @example
 * ```ts
 * import { argon2HasherLayer } from "@thomasfosterau/effect-auth-argon2/Argon2";
 * import { serverProfile } from "@thomasfosterau/effect-auth-argon2/Common";
 *
 * const layer = argon2HasherLayer(serverProfile);
 * ```
 */
export const serverProfile: Argon2Profile = {
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
};

/** Fill in any unset {@link Argon2Options} field from {@link defaultProfile}. */
export const resolveOptions = (options?: Argon2Options): Argon2Profile => ({
  memoryCost: options?.memoryCost ?? defaultProfile.memoryCost,
  timeCost: options?.timeCost ?? defaultProfile.timeCost,
  parallelism: options?.parallelism ?? defaultProfile.parallelism,
});

/**
 * The default verify ceiling (m ≤ 128 MiB, t ≤ 10, p ≤ 8). It sits above
 * {@link serverProfile}, so every hash this package writes with either
 * profile verifies, and it keeps a corrupt or attacker-written stored hash
 * from demanding gigabytes of memory or billions of iterations, which on
 * Workers would exceed the isolate's 128 MiB and kill it for every request it
 * serves.
 */
export const defaultVerifyLimits: Argon2VerifyLimits = {
  maxMemoryKiB: 131072,
  maxIterations: 10,
  maxParallelism: 8,
};

/**
 * The verify ceiling on Cloudflare Workers (m ≤ 64 MiB, t ≤ 10, p ≤ 8). A
 * Workers isolate has 128 MiB in all, so a verify at the general default's
 * 128 MiB would exhaust it; 64 MiB still covers {@link serverProfile} and
 * leaves the isolate half its memory. A configured `memoryCost` above it
 * raises it to that cost, so the hasher's own hashes always verify.
 */
export const workerdVerifyLimits: Argon2VerifyLimits = {
  maxMemoryKiB: 65536,
  maxIterations: 10,
  maxParallelism: 8,
};

/** True inside workerd, the Cloudflare Workers runtime, which names itself in `navigator.userAgent`. */
const isWorkerd = (): boolean =>
  P.hasProperty(globalThis, "navigator") &&
  P.hasProperty(globalThis.navigator, "userAgent") &&
  globalThis.navigator.userAgent === "Cloudflare-Workers";

/**
 * Fill in any unset verify limit from {@link defaultVerifyLimits}, or on
 * Cloudflare Workers from {@link workerdVerifyLimits}, whose `maxMemoryKiB`
 * is raised to a configured `memoryCost` above it.
 */
export const resolveVerifyLimits = (options?: Argon2Options): Argon2VerifyLimits => {
  const workerd = isWorkerd();
  const defaults = workerd ? workerdVerifyLimits : defaultVerifyLimits;
  const memoryCost = options?.memoryCost ?? defaultProfile.memoryCost;
  return {
    maxMemoryKiB:
      options?.maxMemoryKiB ??
      (workerd ? Math.max(defaults.maxMemoryKiB, memoryCost) : defaults.maxMemoryKiB),
    maxIterations: options?.maxIterations ?? defaults.maxIterations,
    maxParallelism: options?.maxParallelism ?? defaults.maxParallelism,
  };
};

/** Salt length in bytes. Matches `@node-rs/argon2`'s default. */
export const SALT_LENGTH = 16;

/** Derived key length in bytes. Matches `@node-rs/argon2`'s default. */
export const HASH_LENGTH = 32;

/**
 * Anti-DoS ceiling: reject inputs longer than this before running any KDF.
 * Same value core `effect-auth` uses; legitimate passwords are far below it.
 */
export const MAX_PASSWORD_BYTES = 1024;

const encoder = new TextEncoder();

/** True when `password` is short enough to be worth running the KDF on. */
export const isWithinMaxLength = (password: string): boolean =>
  encoder.encode(password).length <= MAX_PASSWORD_BYTES;

/** Fails unless `password` is a non-empty string. */
export const requireNonEmptyPassword = (password: string): Effect.Effect<void, HashingError> =>
  P.isString(password) && Str.isNonEmpty(password)
    ? Effect.void
    : Effect.fail(new HashingError({ message: "Password must be a non-empty string" }));

/** Fails unless `hash` is a non-empty string. */
export const requireNonEmptyHash = (hash: string): Effect.Effect<void, HashingError> =>
  P.isString(hash) && Str.isNonEmpty(hash)
    ? Effect.void
    : Effect.fail(new HashingError({ message: "Hash must be a non-empty string" }));

/** Fails unless `password` is a non-empty string within {@link MAX_PASSWORD_BYTES}. */
export const requireHashablePassword = (password: string): Effect.Effect<void, HashingError> =>
  Effect.flatMap(requireNonEmptyPassword(password), () =>
    isWithinMaxLength(password)
      ? Effect.void
      : Effect.fail(new HashingError({ message: "Password exceeds maximum length" })),
  );
