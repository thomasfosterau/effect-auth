/**
 * Shared Argon2id vocabulary, aliases for the core's profiles, verify ceiling
 * and input guards, and this package's Workers-specific limit resolution.
 *
 * This module intentionally depends on nothing but `effect` and
 * `@thomasfosterau/effect-auth`.
 *
 * @module argon2/common
 */
import * as Predicate from "effect/Predicate";
import type { SecureRandom } from "effect/crypto";
import * as Password from "@thomasfosterau/effect-auth/Password";

/** PHC/`parseAlgorithm` identifier for the hashes this package produces. */
export const ARGON2ID = Password.ARGON2ID;

/** The largest costs `verify` runs for a stored hash. */
export type Argon2VerifyLimits = Password.Argon2VerifyLimits;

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

/** A fully-resolved set of Argon2id cost parameters. */
export type Argon2Profile = Password.Argon2Profile;

/**
 * The default profile: OWASP's **low-memory** Argon2id recommendation
 * (m = 19 MiB, t = 2, p = 1), shared with the core.
 *
 * Chosen so the defaults are safe everywhere the package can run, including
 * Cloudflare Workers (128 MiB isolate limit) and other constrained serverless
 * runtimes. On a plain Node server prefer {@link serverProfile}.
 */
export const defaultProfile: Argon2Profile = Password.argon2DefaultProfile;

/**
 * A stronger profile for plain-Node deployments with memory to spare
 * (m = 64 MiB, t = 3, p = 1), shared with the core. Roughly 5× the work of
 * {@link defaultProfile}; measure it against your own latency budget before
 * adopting it, and do not use it on Cloudflare Workers.
 *
 * @example
 * ```ts
 * import { argon2HasherLayer } from "@thomasfosterau/effect-auth-argon2/Argon2";
 * import { serverProfile } from "@thomasfosterau/effect-auth-argon2/Common";
 *
 * const layer = argon2HasherLayer(serverProfile);
 * ```
 */
export const serverProfile: Argon2Profile = Password.argon2ServerProfile;

/** Fill in any unset {@link Argon2Options} field from {@link defaultProfile}. */
export const resolveOptions = (options?: Argon2Options): Argon2Profile => ({
  memoryCost: options?.memoryCost ?? defaultProfile.memoryCost,
  timeCost: options?.timeCost ?? defaultProfile.timeCost,
  parallelism: options?.parallelism ?? defaultProfile.parallelism,
});

/**
 * The default verify ceiling (m ≤ 128 MiB, t ≤ 10, p ≤ 8), shared with the
 * core. It sits above {@link serverProfile}, so every hash this package writes
 * with either profile verifies.
 */
export const defaultVerifyLimits: Argon2VerifyLimits = Password.argon2DefaultVerifyLimits;

/**
 * The verify ceiling on Cloudflare Workers (m ≤ 64 MiB, t ≤ 10, p ≤ 8). A
 * Workers isolate has 128 MiB in all, so a verify at the general default's
 * 128 MiB would exhaust it; 64 MiB still covers {@link serverProfile} and
 * leaves the isolate half its memory. A configured `memoryCost` above it
 * raises it to that cost, so the hasher's own hashes always verify.
 */
export const workerdVerifyLimits: Argon2VerifyLimits = {
  ...Password.argon2DefaultVerifyLimits,
  maxMemoryKiB: 65536,
};

/** True inside workerd, the Cloudflare Workers runtime, which names itself in `navigator.userAgent`. */
const isWorkerd = (): boolean =>
  Predicate.hasProperty(globalThis, "navigator") &&
  Predicate.hasProperty(globalThis.navigator, "userAgent") &&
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

/** The core's anti-DoS ceiling for UTF-8 password bytes. */
export const MAX_PASSWORD_BYTES = Password.MAX_PASSWORD_BYTES;

/** True when `password` is short enough to be worth running the KDF on. */
export const isWithinMaxLength = (password: string): boolean =>
  !Password.exceedsPasswordCap(password);

/** Fails unless `password` is a non-empty string. */
export const requireNonEmptyPassword = Password.refuseEmptyPassword;

/** Fails unless `hash` is a non-empty string. */
export const requireNonEmptyHash = Password.refuseEmptyHash;

/** Fails unless `password` is a non-empty string within {@link MAX_PASSWORD_BYTES}. */
export const requireHashablePassword = Password.refuseUnhashablePassword;
