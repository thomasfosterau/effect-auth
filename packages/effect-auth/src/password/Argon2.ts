/**
 * Argon2id over `effect/crypto`'s `Password` service, which writes and reads
 * the PHC strings. Only a `Kdf` with Argon2id (`NodeCrypto.layerKdf`, Node.js
 * 24.7+ or Bun 1.4+) derives it; on Workers use effect-auth-argon2.
 */
import * as Schema from "effect/Schema";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Result from "effect/Result";
import { CryptoError, Kdf, Password as CryptoPassword, SecureRandom } from "effect/crypto";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import {
  exceedsPasswordCap,
  normalizingHasher,
  PasswordHasher,
  refuseEmptyHash,
  refuseEmptyPassword,
  refuseUnhashablePassword,
  withConcurrency,
} from "./Password.ts";

/** The PHC identifier of the hashes {@link argon2idHasher} writes and verifies. */
export const ARGON2ID = "argon2id";

/**
 * Argon2id cost parameters: `memoryCost` in KiB, `timeCost` passes and
 * `parallelism` lanes.
 */
export interface Argon2Profile {
  readonly memoryCost: number;
  readonly timeCost: number;
  readonly parallelism: number;
}

/**
 * The largest costs `verify` runs for a stored hash, so a corrupt or crafted
 * one cannot demand gigabytes of memory or billions of passes.
 */
export interface Argon2VerifyLimits {
  readonly maxMemoryKiB: number;
  readonly maxIterations: number;
  readonly maxParallelism: number;
}

/**
 * Options for {@link argon2idHasher}: costs for new hashes (unset ones from
 * {@link argon2DefaultProfile}) and the verify ceiling (unset ones from
 * {@link argon2DefaultVerifyLimits}).
 */
export interface Argon2Options extends Partial<Argon2Profile>, Partial<Argon2VerifyLimits> {
  /**
   * How many hashes and verifies {@link argon2idHasherLayer} runs at once
   * (`Password.withConcurrency`); the rest wait. Default
   * `defaultHashingConcurrency()`, the runtime's reported parallelism; `false`
   * leaves them unbounded. Each one holds `memoryCost` KiB while it runs.
   */
  readonly concurrency?: number | false;
}

/** OWASP's low-memory Argon2id profile: m = 19 MiB, t = 2, p = 1. */
export const argon2DefaultProfile: Argon2Profile = {
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
};

/**
 * A stronger profile for servers with memory to spare: m = 64 MiB, t = 3,
 * p = 1, about five times the work of {@link argon2DefaultProfile}.
 */
export const argon2ServerProfile: Argon2Profile = {
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
};

/** The default verify ceiling (m ≤ 128 MiB, t ≤ 10, p ≤ 8), above {@link argon2ServerProfile}. */
export const argon2DefaultVerifyLimits: Argon2VerifyLimits = {
  maxMemoryKiB: 131072,
  maxIterations: 10,
  maxParallelism: 8,
};

// `Password.decode` bounds none of these: a multi-megabyte stored value is
// refused before it is parsed, a salt or digest out of range before the KDF.
/** The longest stored PHC string read before decoding. */
export const MAX_STORED_HASH_LENGTH = 512;
/** The shortest accepted salt, in bytes. */
export const MIN_SALT_BYTES = 8;
/** The longest accepted salt, in bytes. */
export const MAX_SALT_BYTES = 64;
/** The shortest accepted digest, in bytes. */
export const MIN_HASH_BYTES = 4;
/** The longest accepted digest, in bytes. */
export const MAX_HASH_BYTES = 64;

const fail = (message: string, cause?: unknown): Effect.Effect<never, Errors.HashingError> =>
  Effect.fail(new Errors.HashingError(cause === undefined ? { message } : { message, cause }));

const isPositiveInteger = (value: number): boolean => Number.isSafeInteger(value) && value > 0;

const resolveCosts = (options?: Argon2Options): Argon2Profile => ({
  memoryCost: options?.memoryCost ?? argon2DefaultProfile.memoryCost,
  timeCost: options?.timeCost ?? argon2DefaultProfile.timeCost,
  parallelism: options?.parallelism ?? argon2DefaultProfile.parallelism,
});

const resolveLimits = (options?: Argon2Options): Argon2VerifyLimits => ({
  maxMemoryKiB: options?.maxMemoryKiB ?? argon2DefaultVerifyLimits.maxMemoryKiB,
  maxIterations: options?.maxIterations ?? argon2DefaultVerifyLimits.maxIterations,
  maxParallelism: options?.maxParallelism ?? argon2DefaultVerifyLimits.maxParallelism,
});

/** Why stored costs are over the ceiling, or `None` when they are within it. */
const overCeiling = (costs: Argon2Profile, limits: Argon2VerifyLimits): Option.Option<string> => {
  if (costs.memoryCost > limits.maxMemoryKiB) {
    return Option.some(`m=${costs.memoryCost} is over maxMemoryKiB=${limits.maxMemoryKiB}`);
  }
  if (costs.timeCost > limits.maxIterations) {
    return Option.some(`t=${costs.timeCost} is over maxIterations=${limits.maxIterations}`);
  }
  if (costs.parallelism > limits.maxParallelism) {
    return Option.some(`p=${costs.parallelism} is over maxParallelism=${limits.maxParallelism}`);
  }
  return Option.none();
};

/**
 * An Argon2id hasher configured so it could not verify its own hashes: a cost
 * or limit that is not a positive integer, or costs over the verify ceiling.
 * Thrown when the hasher is built.
 */
export class Argon2ConfigError extends Schema.TaggedError<
  Argon2ConfigError,
  { readonly brand: unique symbol }
>()("Argon2ConfigError", {
  message: Schema.String,
}) {}

/**
 * Check that costs and limits are positive integers and costs fit within the
 * ceiling. Returns an error when the hasher would write hashes its own `verify`
 * refuses.
 */
export const checkArgon2Config = (
  costs: Argon2Profile,
  limits: Argon2VerifyLimits,
): Result.Result<void, Argon2ConfigError> => {
  const invalid = Array.findFirst(
    [
      ["memoryCost", costs.memoryCost],
      ["timeCost", costs.timeCost],
      ["parallelism", costs.parallelism],
      ["maxMemoryKiB", limits.maxMemoryKiB],
      ["maxIterations", limits.maxIterations],
      ["maxParallelism", limits.maxParallelism],
    ] as const,
    ([, value]) => !isPositiveInteger(value),
  );
  if (Option.isSome(invalid)) {
    const [name, value] = invalid.value;
    return Result.fail(
      new Argon2ConfigError({
        message: `Argon2 ${name} must be a positive integer, got ${value}`,
      }),
    );
  }
  const checks = [
    ["memoryCost", costs.memoryCost, "maxMemoryKiB", limits.maxMemoryKiB],
    ["timeCost", costs.timeCost, "maxIterations", limits.maxIterations],
    ["parallelism", costs.parallelism, "maxParallelism", limits.maxParallelism],
  ] as const;
  const over = Array.findFirst(checks, ([, value, , max]) => value > max);
  if (Option.isSome(over)) {
    const [cost, value, limit, max] = over.value;
    return Result.fail(
      new Argon2ConfigError({
        message: `Argon2 ${cost}=${value} is over ${limit}=${max}: its hashes would not verify`,
      }),
    );
  }
  return Result.succeed(undefined);
};

/** Throw the configuration error returned by {@link checkArgon2Config}, if any. @internal */
export const requireUsableConfig = (costs: Argon2Profile, limits: Argon2VerifyLimits): void => {
  const checked = checkArgon2Config(costs, limits);
  if (Result.isFailure(checked)) throw checked.failure;
};

/** The Argon2 variants a stored PHC string can name. */
export type Argon2Variant = "argon2d" | "argon2i" | "argon2id";

/** A decoded Argon2 PHC header, with its original variant and normalized costs. */
export interface Argon2Header {
  readonly variant: Argon2Variant;
  readonly costs: Argon2Profile;
  /** The `effect/crypto` decode, normalized to canonical argon2id. */
  readonly decoded: CryptoPassword.PasswordHash;
}

const argon2Variant = (name: string): Option.Option<Argon2Variant> =>
  name === "argon2d" || name === "argon2i" || name === ARGON2ID ? Option.some(name) : Option.none();

// `effect/crypto` fixes the cost order. Trying the six permutations keeps that
// decoder as the only cost and Base64 parser while accepting any PHC order.
const permutations = (values: ReadonlyArray<string>): ReadonlyArray<ReadonlyArray<string>> =>
  values.length < 2
    ? [values]
    : Array.flatMap(values, (value, index) =>
        Array.map(permutations([...values.slice(0, index), ...values.slice(index + 1)]), (rest) => [
          value,
          ...rest,
        ]),
      );

interface DecodedHeader {
  readonly variant: Argon2Variant;
  readonly decoded: CryptoPassword.PasswordHash;
}

const decodeHeader = (
  hash: string,
): Effect.Effect<Option.Option<DecodedHeader>, CryptoError.CryptoError> => {
  const segments = hash.split("$");
  if (segments.length !== 6 || segments[0] !== "" || segments[2] !== "v=19") {
    return Effect.succeedNone;
  }
  const parts = Option.all({
    variant: Array.get(segments, 1),
    parameters: Array.get(segments, 3),
    salt: Array.get(segments, 4),
    digest: Array.get(segments, 5),
  });
  if (Option.isNone(parts)) return Effect.succeedNone;
  const variant = argon2Variant(parts.value.variant);
  if (Option.isNone(variant)) return Effect.succeedNone;
  const parameters = parts.value.parameters.split(",");
  if (parameters.length !== 3) return Effect.succeedNone;
  const { salt, digest } = parts.value;
  return Effect.map(
    Effect.firstSuccessOf(
      Array.map(permutations(parameters), (ordered) =>
        CryptoPassword.decode(`$argon2id$v=19$${ordered.join(",")}$${salt}$${digest}`),
      ),
    ),
    (decoded) => Option.some({ variant: variant.value, decoded }),
  );
};

const invalidHeader = "Invalid Argon2 hash: expected $argon2id$v=19$m=...,t=...,p=...$salt$hash";

/**
 * Decode an Argon2 PHC string and check its costs, salt and digest before a
 * KDF runs. Legacy variants are returned for the caller to accept or refuse.
 */
export const readArgon2Header = (
  hash: string,
  limits: Argon2VerifyLimits,
): Effect.Effect<Argon2Header, Errors.HashingError> =>
  Effect.gen(function* () {
    if (hash.length > MAX_STORED_HASH_LENGTH) {
      return yield* fail(`Invalid Argon2 hash: longer than ${MAX_STORED_HASH_LENGTH} characters`);
    }
    const read = yield* decodeHeader(hash).pipe(
      Effect.catchTag("CryptoError", (error) => fail(invalidHeader, error)),
    );
    if (Option.isNone(read)) return yield* fail(invalidHeader);
    const { variant, decoded } = read.value;
    const { algorithm } = decoded;
    if (!Predicate.isTagged(algorithm, "Argon2id")) {
      return yield* fail(`Invalid Argon2 hash: unsupported algorithm "${algorithm.name}"`);
    }
    const costs = {
      memoryCost: algorithm.memory,
      timeCost: algorithm.passes,
      parallelism: algorithm.parallelism,
    };
    if (!Array.every([costs.memoryCost, costs.timeCost, costs.parallelism], isPositiveInteger)) {
      return yield* fail("Invalid Argon2 hash: costs must be positive integers");
    }
    const over = overCeiling(costs, limits);
    if (Option.isSome(over)) {
      return yield* fail(`Argon2 hash exceeds the verify ceiling: ${over.value}`);
    }
    if (decoded.salt.length < MIN_SALT_BYTES || decoded.salt.length > MAX_SALT_BYTES) {
      return yield* fail(
        `Invalid Argon2 hash: salt must be ${MIN_SALT_BYTES} to ${MAX_SALT_BYTES} bytes`,
      );
    }
    if (decoded.hash.length < MIN_HASH_BYTES || decoded.hash.length > MAX_HASH_BYTES) {
      return yield* fail(
        `Invalid Argon2 hash: digest must be ${MIN_HASH_BYTES} to ${MAX_HASH_BYTES} bytes`,
      );
    }

    return { variant, costs, decoded };
  });

/** Read an argon2id hash and return its canonical PHC string for `effect/crypto`. */
const readStored = (
  hash: string,
  limits: Argon2VerifyLimits,
): Effect.Effect<string, Errors.HashingError> =>
  Effect.gen(function* () {
    const header = yield* readArgon2Header(hash, limits);
    if (header.variant !== ARGON2ID) {
      return yield* fail(`Invalid Argon2 hash: unsupported algorithm "${header.variant}"`);
    }

    return CryptoPassword.encode(header.decoded);
  });

const kdfFailure = (action: string) => (error: CryptoError.CryptoError) =>
  fail(
    Predicate.isTagged(error.reason, "Unsupported")
      ? "Argon2id is not available on this Kdf layer (it needs NodeCrypto.layerKdf on Node.js 24.7+ or Bun 1.4+)"
      : `Failed to ${action} with Argon2id`,
    error,
  );

/**
 * Adapts an `effect/crypto` {@link CryptoPassword.Password} service that
 * hashes with Argon2id into a {@link PasswordHasher}, adding what the seam
 * promises on top of it.
 *
 * Hashes are standard PHC strings (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`),
 * so hashes written by any other Argon2id implementation, effect-auth-argon2
 * included, verify. `verify` reads every cost from the stored hash; from
 * `options` it reads only the ceiling, and a stored hash over it fails with a
 * `HashingError` before the KDF runs (`Password.verify` itself trusts stored
 * costs). A malformed or non-argon2id hash fails too; a wrong password is
 * `false`; a password over 1,024 UTF-8 bytes is `false` without the KDF.
 * `needsRehash` is true for a hash `hash` would not write now, or one
 * `verify` refuses.
 *
 * `passwords` must hash with `Kdf.argon2id` at the costs in `options`; use
 * {@link argon2idHasherLayer}, which builds it. Throws an {@link Argon2ConfigError} when a
 * cost or limit is not a positive integer, or a cost is over the ceiling.
 */
export const argon2idHasher = (
  passwords: typeof CryptoPassword.Password.Service,
  options?: Argon2Options,
): typeof PasswordHasher.Service => {
  const costs = resolveCosts(options);
  const limits = resolveLimits(options);
  requireUsableConfig(costs, limits);

  return normalizingHasher({
    algorithm: ARGON2ID,

    needsRehash: (hash: string) =>
      Effect.gen(function* () {
        const read = yield* Effect.exit(readStored(hash, limits));
        if (Exit.isFailure(read)) return true;
        return yield* Effect.orElseSucceed(passwords.needsRehash(read.value), () => true);
      }),

    hash: Effect.fn("effect-auth.password.hash", { attributes: { algorithm: ARGON2ID } })(
      function* (password: string) {
        yield* refuseUnhashablePassword(password);
        const hash = yield* passwords
          .hash(password)
          .pipe(Effect.catchTag("CryptoError", kdfFailure("hash")));

        return { hash, algorithm: ARGON2ID };
      },
    ),

    verify: Effect.fn("effect-auth.password.verify", { attributes: { algorithm: ARGON2ID } })(
      function* (password: string, hash: string) {
        yield* refuseEmptyPassword(password);
        yield* refuseEmptyHash(hash);
        // Anti-DoS: an absurdly long password never reaches the KDF.
        if (exceedsPasswordCap(password)) return false;
        const stored = yield* readStored(hash, limits);
        return yield* passwords
          .verify(password, stored)
          .pipe(Effect.catchTag("CryptoError", kdfFailure("verify")));
      },
    ),
  });
};

/**
 * A layer providing {@link argon2idHasher} as the {@link PasswordHasher}: an
 * `effect/crypto` `Password` service hashing with `Kdf.argon2id` at the
 * configured costs, over the `Kdf` the application provides
 * (`NodeCrypto.layerKdf` from `@effect/platform-node` or `@effect/platform-bun`).
 * Salts are drawn from the `SecureRandom` in context where the layer is
 * built, else from Web Crypto.
 * At most `options.concurrency` hashes and verifies run at once (default the
 * runtime's reported parallelism; see {@link Argon2Options.concurrency}).
 *
 * @example
 * ```ts
 * import { Effect, Layer } from "effect"
 * import { Kdf } from "effect/crypto"
 * import { Password } from "@thomasfosterau/effect-auth"
 *
 * // In an application: Layer.provide(NodeCrypto.layerKdf) from @effect/platform-node.
 * const HasherLive = Password.argon2idHasherLayer(Password.argon2ServerProfile)
 *
 * const program = Effect.gen(function* () {
 *   const hasher = yield* Password.PasswordHasher
 *   return hasher.algorithm
 * }).pipe(Effect.provide(HasherLive.pipe(Layer.provide(Kdf.layerWebCrypto))))
 *
 * console.log(await Effect.runPromise(program)) // "argon2id"
 * ```
 */
export const argon2idHasherLayer = (
  options?: Argon2Options,
): Layer.Layer<PasswordHasher, never, Kdf.Kdf> => {
  const costs = resolveCosts(options);
  return Layer.effect(
    PasswordHasher,
    Effect.gen(function* () {
      const hasher = argon2idHasher(yield* CryptoPassword.Password, options);

      const concurrency = options?.concurrency;
      if (concurrency === false) return hasher;
      return concurrency === undefined
        ? withConcurrency(hasher)
        : withConcurrency(hasher, concurrency);
    }),
  ).pipe(
    Layer.provide(
      CryptoPassword.layer({
        algorithm: Kdf.argon2id({
          memory: costs.memoryCost,
          passes: costs.timeCost,
          parallelism: costs.parallelism,
        }),
      }),
    ),
    // Salts come from the application's SecureRandom when it provides one.
    Layer.provide(
      Layer.effect(
        SecureRandom.SecureRandom,
        Effect.serviceOption(SecureRandom.SecureRandom).pipe(
          Effect.map(Option.getOrElse(() => PlatformCrypto.instance)),
        ),
      ),
    ),
  );
};
