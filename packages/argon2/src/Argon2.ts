/**
 * Argon2id over WebAssembly (the RustCrypto crate built by
 * `@thomasfosterau/argon2`), compiled once at module scope, so it runs on Node,
 * Bun, Deno and Workers. `verify` reads the costs from the stored PHC string,
 * so older hashes keep verifying, and refuses one over the verify ceiling
 * before hashing.
 *
 * @module argon2/argon2
 */
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { SecureRandom } from "effect/crypto";
import { HashingError } from "@thomasfosterau/effect-auth/Errors";
import * as Password from "@thomasfosterau/effect-auth/Password";
import * as PlatformCrypto from "@thomasfosterau/effect-auth/PlatformCrypto";
import {
  ARGON2ID,
  HASH_LENGTH,
  SALT_LENGTH,
  isWithinMaxLength,
  resolveVerifyLimits,
  requireHashablePassword,
  requireNonEmptyHash,
  requireNonEmptyPassword,
  resolveOptions,
  type Argon2Options,
  type Argon2Profile,
  type Argon2VerifyLimits,
} from "./Common.ts";
import { hashArgon2id, verifyArgon2 } from "./Wasm.ts";

// A member access, not destructuring: destructuring a namespace makes bundlers keep all of it.
const PasswordHasher = Password.PasswordHasher;
type HashedPassword = Password.HashedPassword;
type PasswordHasherService = typeof Password.PasswordHasher.Service;

const invalidHash = (detail: string): Effect.Effect<never, HashingError> =>
  Effect.fail(new HashingError({ message: `Invalid Argon2 hash: ${detail}` }));

/** What a stored PHC string's header states, once the shared reader accepts it. */
interface StoredHash {
  readonly variant: Password.Argon2Variant;
  readonly costs: Argon2Profile;
  readonly saltBytes: number;
  readonly digestBytes: number;
}

const readHash = (
  hash: string,
  limits: Argon2VerifyLimits,
): Effect.Effect<StoredHash, HashingError> =>
  Effect.map(Password.readArgon2Header(hash, limits), ({ variant, costs, decoded }) => ({
    variant,
    costs,
    saltBytes: decoded.salt.length,
    digestBytes: decoded.hash.length,
  }));

const checkHash = (hash: string, limits: Argon2VerifyLimits): Effect.Effect<void, HashingError> =>
  Effect.asVoid(readHash(hash, limits));

/**
 * True when `stored` is weaker than what the hasher writes now: another
 * variant, or a lower `m`, `t` or `p`, or a shorter salt or digest. A stored
 * set stronger in every respect is kept; one weaker in any is replaced,
 * even where it was stronger in another.
 */
const isWeaker = (stored: StoredHash, costs: Argon2Profile): boolean =>
  stored.variant !== ARGON2ID ||
  stored.costs.memoryCost < costs.memoryCost ||
  stored.costs.timeCost < costs.timeCost ||
  stored.costs.parallelism < costs.parallelism ||
  stored.saltBytes < SALT_LENGTH ||
  stored.digestBytes < HASH_LENGTH;

/**
 * Create an Argon2id {@link Password.PasswordHasher} backed by WebAssembly.
 *
 * Defaults to OWASP's low-memory profile (m = 19 MiB, t = 2, p = 1) so the
 * hasher is safe to run on Cloudflare Workers; pass `serverProfile` (or your
 * own numbers) on a plain Node deployment.
 *
 * `verify` refuses, with a `HashingError` and before running the KDF, a
 * stored hash whose costs exceed the verify ceiling (`maxMemoryKiB` 131072,
 * `maxIterations` 10, `maxParallelism` 8 unless configured). Throws a
 * {@link Password.Argon2ConfigError} when a limit is not a positive integer, or when the configured
 * costs exceed the ceiling, since their hashes would not verify.
 *
 * `needsRehash` is true for a stored hash `verify` refuses, and for one weaker
 * than the configured costs: another variant (argon2i, argon2d), a lower `m`,
 * `t` or `p`, or a shorter salt or digest. The core's sign-in flows call it
 * after a successful verify and store a fresh hash, so raising the costs
 * upgrades each user on their next sign-in. A hash at least as strong in
 * every parameter is kept.
 *
 * @example
 * ```ts
 * import { argon2Hasher, argon2HasherLayer } from "@thomasfosterau/effect-auth-argon2/Argon2";
 * import { serverProfile } from "@thomasfosterau/effect-auth-argon2/Common";
 *
 * const hasher = argon2Hasher();               // OWASP low-memory defaults
 * const layer = argon2HasherLayer(serverProfile); // 64 MiB, t = 3 on Node
 * ```
 */
export const argon2Hasher = (options?: Argon2Options): PasswordHasherService => {
  const costs = resolveOptions(options);
  const limits = resolveVerifyLimits(options);
  Password.requireUsableConfig(costs, limits);
  const random = options?.random ?? PlatformCrypto.instance;

  return Password.normalizingHasher({
    algorithm: ARGON2ID,

    needsRehash: (hash: string) =>
      Effect.match(readHash(hash, limits), {
        onFailure: () => true,
        onSuccess: (stored) => isWeaker(stored, costs),
      }),

    hash: Effect.fn("effect-auth.password.hash", {
      attributes: { algorithm: ARGON2ID },
    })(function* (password: string) {
      yield* requireHashablePassword(password);

      const salt = yield* random.randomBytes(SALT_LENGTH);
      const phc = yield* Effect.mapError(
        Effect.suspend(() => Effect.fromResult(hashArgon2id(password, salt, costs))),
        (cause) => new HashingError({ message: "Failed to hash password with Argon2id", cause }),
      );

      return { hash: phc, algorithm: ARGON2ID } satisfies HashedPassword;
    }),

    verify: Effect.fn("effect-auth.password.verify", {
      attributes: { algorithm: ARGON2ID },
    })(function* (password: string, hash: string) {
      yield* requireNonEmptyPassword(password);
      yield* requireNonEmptyHash(hash);

      // Anti-DoS: bail out before the expensive KDF for absurdly long inputs.
      if (!isWithinMaxLength(password)) return false;

      // Cost parameters come from the stored hash, never from `options`, so
      // hashes written under a different configuration still verify; only the
      // ceiling comes from `options`.
      yield* checkHash(hash, limits);

      const verdict = yield* Effect.mapError(
        Effect.suspend(() => Effect.fromResult(verifyArgon2(password, hash, limits))),
        (cause) =>
          new HashingError({ message: "Failed to verify password against Argon2 hash", cause }),
      );
      if (verdict === "unverifiable") {
        return yield* invalidHash("its costs, salt or digest cannot be recomputed");
      }

      return verdict === "match";
    }),
  });
};

/**
 * A `Layer` providing {@link Password.PasswordHasher} backed by the WASM
 * Argon2id hasher. Use in place of `PasswordHasher.layer()` to make Argon2id
 * the default hasher for new passwords. Like {@link argon2Hasher}, it throws
 * a {@link Password.Argon2ConfigError} when the configured costs exceed the verify ceiling.
 * At most `options.concurrency` calls run at once (see {@link Argon2Options}).
 */
export const argon2HasherLayer = (
  options?: Argon2Options,
): Layer.Layer<Password.PasswordHasher> => {
  const concurrency = options?.concurrency;
  const bounded = (hasher: PasswordHasherService) =>
    concurrency === false
      ? hasher
      : concurrency === undefined
        ? Password.withConcurrency(hasher)
        : Password.withConcurrency(hasher, concurrency);
  // Built here so an invalid configuration throws when the layer is made.
  const pinned = bounded(argon2Hasher(options));
  return Layer.effect(
    PasswordHasher,
    // Salts come from `options.random`, else the SecureRandom in context, else Web Crypto.
    Effect.serviceOption(SecureRandom.SecureRandom).pipe(
      Effect.map((ambient) =>
        options?.random === undefined && Option.isSome(ambient)
          ? bounded(argon2Hasher({ ...options, random: ambient.value }))
          : pinned,
      ),
    ),
  );
};
