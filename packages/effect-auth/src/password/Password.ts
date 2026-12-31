/**
 * Password Hashing Traits and Multi-Algorithm Support
 *
 * Inspired by Rust's password_hash crate, this module provides:
 * - Trait-based API (PasswordHasher interface) for algorithm-agnostic hashing
 * - PHC string format support (algorithm$params$salt$hash)
 * - Multi-algorithm verification for seamless migration
 * - Extensible design for custom algorithms
 */

import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import { Digest, Kdf, SecureRandom } from "effect/crypto";
import { Hex } from "effect/encoding";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import type * as Types from "../Types.ts";
import * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { timingSafeEqualBytes } from "../TokenHash.ts";

/**
 * Tag for PasswordHasher service
 *
 * Core password hashing interface (trait)
 * Implement this interface to support custom password hashing algorithms
 */
export class PasswordHasher extends Context.Service<
  PasswordHasher,
  {
    /**
     * Unique identifier for this algorithm (used in PHC format)
     */
    readonly algorithm: string;

    /**
     * For a hasher that wraps another (`Password.pepperedHasher`), the wrapped
     * hasher's `algorithm`, which a crypto profile judges too.
     */
    readonly wraps?: string;

    /**
     * Hash a password using this algorithm
     */
    readonly hash: (password: string) => Effect.Effect<Types.HashedPassword, Errors.HashingError>;

    /**
     * Verify a password against a hash using this algorithm
     */
    readonly verify: (
      password: string,
      hash: string,
    ) => Effect.Effect<boolean, Errors.HashingError>;

    /**
     * Returns true when the stored hash should be re-hashed using the current
     * algorithm and parameters (e.g. after upgrading iteration count or switching
     * algorithm). When present in `signIn`, the stored hash is silently upgraded
     * on a successful login so users are migrated without any downtime.
     */
    readonly needsRehash?: (hash: string) => Effect.Effect<boolean, Errors.HashingError>;

    /**
     * Verify like `verify`, and also say whether the stored hash should be
     * replaced: `needsRehash`, or the password matched only in the form it was
     * typed, not its NFC form (a hash written before passwords were
     * normalised). The password sign-ins read it to upgrade the stored hash.
     * {@link normalizingHasher} provides it; without it they fall back to
     * `verify` and `needsRehash`.
     */
    readonly check?: (
      password: string,
      hash: string,
    ) => Effect.Effect<PasswordCheck, Errors.HashingError>;
  }
>()("@effect-auth/PasswordHasher") {
  /**
   * Layer providing the default hasher: PBKDF2-SHA256 with OWASP parameters
   * (see {@link pbkdf2Hasher}). `options.iterations` overrides the 600,000
   * default, e.g. a cheap count in tests; production should keep the default.
   */
  static readonly layer = (options?: { readonly iterations?: number }) =>
    Layer.succeed(PasswordHasher, pbkdf2Hasher(options));
}

/**
 * A {@link withConcurrency} bound that is not a positive integer. Thrown when
 * the hasher is built.
 */
export class HashingConcurrencyConfigError extends Schema.TaggedError<
  HashingConcurrencyConfigError,
  { readonly brand: unique symbol }
>()("HashingConcurrencyConfigError", {
  message: Schema.String,
}) {}

/**
 * How many hashes {@link withConcurrency} lets run at once by default: the
 * parallelism the runtime reports (`navigator.hardwareConcurrency`, which
 * Node.js 21+, Bun, Deno and Workers define; Workers report 1), or 4 where it
 * reports none.
 */
export const defaultHashingConcurrency = (): number => {
  const reported: unknown = globalThis.navigator?.hardwareConcurrency;
  return Predicate.isNumber(reported) && Number.isSafeInteger(reported) && reported > 0
    ? reported
    : 4;
};

/**
 * Bound how many `hash`, `verify` and `check` calls of `hasher` run at once: each
 * waits for one of `permits` permits (an `effect/Semaphore`), so a burst of
 * sign-ins queues rather than holding a memory-hard KDF's memory for every
 * attempt at once. The decoy verify an unknown account's sign-in runs goes
 * through the same `verify`, so it waits its turn too. `needsRehash` is not
 * bounded. Each call makes a new semaphore: share one wrapped hasher.
 *
 * `permits` defaults to {@link defaultHashingConcurrency}. Throws a
 * {@link HashingConcurrencyConfigError} when it is not a positive integer.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { Password } from "@thomasfosterau/effect-auth"
 *
 * const hasher = Password.withConcurrency(Password.pbkdf2Hasher({ iterations: 1000 }), 2)
 *
 * const program = Effect.gen(function* () {
 *   const { hash } = yield* hasher.hash("correct horse battery staple")
 *   assert.equal(yield* hasher.verify("correct horse battery staple", hash), true)
 * })
 *
 * await Effect.runPromise(program)
 * ```
 */
export const withConcurrency = (
  hasher: typeof PasswordHasher.Service,
  permits: number = defaultHashingConcurrency(),
): typeof PasswordHasher.Service => {
  if (!Number.isSafeInteger(permits) || permits < 1) {
    throw new HashingConcurrencyConfigError({
      message: `Hashing concurrency must be a positive integer, got ${permits}`,
    });
  }
  const semaphore = Semaphore.makeUnsafe(permits);
  const check = hasher.check;
  return {
    ...hasher,
    hash: (password) => semaphore.withPermit(hasher.hash(password)),
    verify: (password, hash) => semaphore.withPermit(hasher.verify(password, hash)),
    ...(check !== undefined && {
      check: (password: string, hash: string) => semaphore.withPermit(check(password, hash)),
    }),
  };
};

/**
 * Tag for MultiAlgorithmVerifier service
 *
 * Multi-algorithm password verifier
 * Supports verifying passwords against different hash formats,
 * enabling seamless migration between algorithms
 */
export class MultiAlgorithmVerifier extends Context.Service<
  MultiAlgorithmVerifier,
  {
    /**
     * Verify a password against a hash, automatically detecting the algorithm
     * from the PHC format string
     */
    readonly verify: (
      password: string,
      hash: string,
    ) => Effect.Effect<boolean, Errors.HashingError>;

    /**
     * `verify`, also reporting the matching hasher's {@link PasswordCheck}.
     * Without it, a sign-in reads `rehash` as `false` and relies on the
     * current hasher's `needsRehash`.
     */
    readonly check?: (
      password: string,
      hash: string,
    ) => Effect.Effect<PasswordCheck, Errors.HashingError>;
  }
>()("@effect-auth/MultiAlgorithmVerifier") {
  /**
   * Layer that verifies passwords against any of the given hashers, sniffing
   * the algorithm from the PHC-format hash (see {@link multiAlgorithmVerifier}).
   */
  static readonly layer = (hashers: readonly (typeof PasswordHasher.Service)[]) =>
    Layer.succeed(MultiAlgorithmVerifier, multiAlgorithmVerifier(hashers));
}

/** What {@link checkPassword} answers: whether the password matched, and whether to rehash it. */
export interface PasswordCheck {
  readonly valid: boolean;
  /** The stored hash should be replaced by a fresh `hash` of the password. */
  readonly rehash: boolean;
}

/**
 * The form a password is hashed in: Unicode NFC, so a password typed with
 * composed characters (`é`) and one typed with decomposed ones (`e` and a
 * combining accent, as some keyboards emit) are one password.
 */
export const normalizePassword = (password: string): string => password.normalize("NFC");

/**
 * Wrap a hasher so it hashes the NFC form of a password
 * ({@link normalizePassword}). `verify` and `check` try the NFC form first and,
 * when that fails and the password is not already in NFC, the form as typed,
 * so a hash written before normalisation still verifies; `check` then reports
 * `rehash`, and the next sign-in stores the normalised hash. Every hasher this
 * library builds is wrapped already.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { Password } from "@thomasfosterau/effect-auth"
 *
 * const hasher = Password.pbkdf2Hasher({ iterations: 1000 })
 *
 * const program = Effect.gen(function* () {
 *   const { hash } = yield* hasher.hash("caf\u00e9-latte-please")
 *   // The same password typed with a combining accent verifies.
 *   assert.equal(yield* hasher.verify("cafe\u0301-latte-please", hash), true)
 * })
 *
 * await Effect.runPromise(program)
 * ```
 */
export const normalizingHasher = (
  inner: typeof PasswordHasher.Service,
): typeof PasswordHasher.Service => {
  const check = (
    password: string,
    hash: string,
  ): Effect.Effect<PasswordCheck, Errors.HashingError> =>
    Effect.gen(function* () {
      const normalized = normalizePassword(password);
      if (yield* inner.verify(normalized, hash)) {
        const rehash = inner.needsRehash !== undefined ? yield* inner.needsRehash(hash) : false;
        return { valid: true, rehash };
      }
      if (normalized === password) return { valid: false, rehash: false };
      const valid = yield* inner.verify(password, hash);

      return { valid, rehash: valid };
    });
  return {
    ...inner,
    hash: (password) => inner.hash(normalizePassword(password)),
    verify: (password, hash) => Effect.map(check(password, hash), (result) => result.valid),
    check,
  };
};

/**
 * Check `password` against `hash` with `hasher`: its `check` when it has one,
 * else `verify` and `needsRehash`.
 */
export const checkPassword = (
  hasher: Pick<typeof PasswordHasher.Service, "verify" | "needsRehash" | "check">,
  password: string,
  hash: string,
): Effect.Effect<PasswordCheck, Errors.HashingError> =>
  hasher.check !== undefined
    ? hasher.check(password, hash)
    : Effect.gen(function* () {
        const valid = yield* hasher.verify(password, hash);
        const rehash =
          valid && hasher.needsRehash !== undefined ? yield* hasher.needsRehash(hash) : false;

        return { valid, rehash };
      });

/**
 * Parse a PHC format string to extract the algorithm identifier
 */
const parseAlgorithm = (hash: string): Effect.Effect<string, Errors.HashingError> =>
  Effect.sync(() => {
    const [first, second] = hash.split("$");
    if (first === undefined || second === undefined) {
      return Effect.fail(
        new Errors.HashingError({
          message: "Invalid hash format: missing algorithm identifier",
        }),
      );
    }
    // PHC-string hashes (e.g. Argon2's `$argon2id$v=19$...`) begin with `$`,
    // so the algorithm id is the second segment; the library's own
    // `algo$...` format (pbkdf2/scrypt) carries it in the first.
    return Effect.succeed(first === "" ? second : first);
  }).pipe(Effect.flatten);

/**
 * Create a multi-algorithm verifier that supports multiple password hashers
 * This allows you to verify passwords that were hashed with different algorithms,
 * which is useful during algorithm migration
 *
 * @example
 * ```typescript
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { Password } from "@thomasfosterau/effect-auth"
 * import { scryptHasher } from "@thomasfosterau/effect-auth/scrypt"
 *
 * // During a migration, one verifier accepts hashes from both algorithms.
 * const verifier = Password.multiAlgorithmVerifier([Password.pbkdf2Hasher(), scryptHasher()])
 *
 * const program = Effect.gen(function* () {
 *   // A hash written by the old algorithm still verifies.
 *   const legacy = yield* Password.pbkdf2Hasher().hash("correct horse battery")
 *   // Will automatically detect which algorithm was used.
 *   assert.equal(yield* verifier.verify("correct horse battery", legacy.hash), true)
 *   assert.equal(yield* verifier.verify("wrong password", legacy.hash), false)
 * })
 *
 * await Effect.runPromise(program)
 * ```
 */
export const multiAlgorithmVerifier = (
  hashers: readonly (typeof PasswordHasher.Service)[],
): typeof MultiAlgorithmVerifier.Service => {
  // The last hasher registered for an algorithm wins; the error lists each
  // algorithm once, in first-registered order.
  const findHasher = (algorithm: string) =>
    Array.findLast(hashers, (h) => h.algorithm === algorithm).pipe(Option.getOrUndefined);
  const available = Array.dedupe(Array.map(hashers, (h) => h.algorithm));

  const check = (password: string, hash: string) =>
    Effect.gen(function* () {
      const algorithm = yield* parseAlgorithm(hash);
      const hasher = findHasher(algorithm);

      if (!hasher) {
        return yield* new Errors.HashingError({
          message: `Unsupported algorithm: ${algorithm}. Available: ${available.join(", ")}`,
        });
      }

      return yield* checkPassword(hasher, password, hash);
    });

  return {
    verify: (password, hash) => Effect.map(check(password, hash), (result) => result.valid),
    check,
  };
};

const encoder = new TextEncoder();

/** The UTF-8 byte length of `text`. */
const utf8Length = (text: string): number => encoder.encode(text).length;

// Anti-DoS: reject inputs longer than this before running any KDF.
// Legitimate passwords are always well below this threshold.
/** Parses a stored decimal parameter. Anything else (sign, hex, exponent, empty) is NaN. */
/** @internal */
export const parseStoredParam = (text: string): number =>
  /^[0-9]+$/.test(text) ? Number(text) : NaN;

/** The largest UTF-8 password every hasher accepts before running its KDF. */
export const MAX_PASSWORD_BYTES = 1024;

/** The `$`-separated fields of a stored hash, when there are exactly four. */
const hashFields4 = (hash: string): Option.Option<readonly [string, string, string, string]> => {
  const [left, right, character, digits, ...rest] = hash.split("$");
  return left !== undefined &&
    right !== undefined &&
    character !== undefined &&
    digits !== undefined &&
    Array.isReadonlyArrayEmpty(rest)
    ? Option.some([left, right, character, digits])
    : Option.none();
};

/**
 * The `$`-separated fields of a stored hash, when there are exactly six.
 *
 * @internal
 */
export const hashFields6 = (
  hash: string,
): Option.Option<readonly [string, string, string, string, string, string]> => {
  const [left, right, character, digits, entry, field, ...rest] = hash.split("$");
  return left !== undefined &&
    right !== undefined &&
    character !== undefined &&
    digits !== undefined &&
    entry !== undefined &&
    field !== undefined &&
    Array.isReadonlyArrayEmpty(rest)
    ? Option.some([left, right, character, digits, entry, field])
    : Option.none();
};

/**
 * Whether `password` is over the byte cap every hasher refuses to run its KDF past.
 *
 * @internal
 */
export const exceedsPasswordCap = (password: string): boolean =>
  utf8Length(password) > MAX_PASSWORD_BYTES;

/** Refuse an empty or non-string password. @internal */
export const refuseEmptyPassword = (password: string): Effect.Effect<void, Errors.HashingError> =>
  !password || !Predicate.isString(password)
    ? Effect.fail(new Errors.HashingError({ message: "Password must be a non-empty string" }))
    : Effect.void;

/** Refuse an empty or non-string stored hash. @internal */
export const refuseEmptyHash = (hash: string): Effect.Effect<void, Errors.HashingError> =>
  !hash || !Predicate.isString(hash)
    ? Effect.fail(new Errors.HashingError({ message: "Hash must be a non-empty string" }))
    : Effect.void;

/**
 * Refuse a password `hash` will not hash: empty, not a string, or over the byte cap.
 *
 * @internal
 */
export const refuseUnhashablePassword = (
  password: string,
): Effect.Effect<void, Errors.HashingError> =>
  Effect.flatMap(refuseEmptyPassword(password), () =>
    exceedsPasswordCap(password)
      ? Effect.fail(new Errors.HashingError({ message: "Password exceeds maximum length" }))
      : Effect.void,
  );

/**
 * The checks every `verify` runs before its KDF: both inputs are non-empty
 * strings, the stored hash splits into the expected fields and names
 * `algorithm`. `None` means the password is over the byte cap, which
 * verifies as `false` without running the KDF (anti-DoS).
 */
const verifiableFields = <Fields extends ReadonlyArray<string>>(
  password: string,
  hash: string,
  algorithm: string,
  splitFields: (hash: string) => Option.Option<Fields>,
): Effect.Effect<Option.Option<Fields>, Errors.HashingError> =>
  Effect.gen(function* () {
    yield* refuseEmptyPassword(password);
    yield* refuseEmptyHash(hash);

    // Anti-DoS: bail out before the expensive KDF for absurdly long inputs.
    if (exceedsPasswordCap(password)) return Option.none();

    const split = splitFields(hash);
    if (Option.isNone(split)) {
      return yield* new Errors.HashingError({
        message: "Invalid hash format",
      });
    }
    const fields = split.value;

    if (fields[0] !== algorithm) {
      return yield* new Errors.HashingError({
        message: `Unsupported algorithm: ${fields[0]}`,
      });
    }

    return Option.some(fields);
  });

/** Compare a derived key with the stored one in constant time. */
const derivedKeyMatches = (derivedKey: Uint8Array, expectedHash: Uint8Array): boolean =>
  timingSafeEqualBytes(derivedKey, expectedHash);

/** Hex-decoded bytes, or `None` when `text` is not hex. */
const hexBytes = (text: string): Option.Option<Uint8Array> => Result.getSuccess(Hex.decode(text));

/**
 * A hasher's `hash`: refuse an unhashable password, then let `encode` derive
 * the key and format the stored hash string.
 */
/** @internal */
export const kdfHash = (
  algorithm: string,
  encode: (password: string) => Effect.Effect<string, Errors.HashingError>,
) =>
  Effect.fn("effect-auth.password.hash", {
    attributes: { algorithm },
  })(function* (password: string) {
    yield* refuseUnhashablePassword(password);
    const hash = yield* encode(password);

    return { hash, algorithm };
  });

/**
 * What a `verify` reads from a stored hash's fields before running its KDF.
 *
 * @internal
 */
export interface StoredHash<Params> {
  /** The KDF parameters the hash was written with. */
  readonly params: Params;
  /** Why the parameters are refused, or `None` when they are within the caps. */
  readonly refused: Option.Option<string>;
  readonly saltHex: string;
  readonly hashHex: string;
}

/**
 * A hasher's `verify`: run the shared pre-KDF checks, refuse out-of-range
 * stored parameters before the KDF, re-derive the key with `deriveKey`, and
 * compare in constant time.
 */
/** @internal */
export const kdfVerify = <Fields extends ReadonlyArray<string>, Params>(
  algorithm: string,
  splitFields: (hash: string) => Option.Option<Fields>,
  readStored: (fields: Fields) => StoredHash<Params>,
  deriveKey: (
    password: string,
    salt: Uint8Array,
    keyLength: number,
    params: Params,
  ) => Effect.Effect<Uint8Array, Errors.HashingError>,
) =>
  Effect.fn("effect-auth.password.verify", {
    attributes: { algorithm },
  })(function* (password: string, hash: string) {
    const fields = yield* verifiableFields(password, hash, algorithm, splitFields);
    if (Option.isNone(fields)) return false;
    const stored = readStored(fields.value);
    if (Option.isSome(stored.refused)) {
      return yield* new Errors.HashingError({
        message: `Invalid hash parameters: ${stored.refused.value}`,
      });
    }
    const saltBytes = hexBytes(stored.saltHex);
    const expectedBytes = hexBytes(stored.hashHex);
    if (Option.isNone(saltBytes) || Option.isNone(expectedBytes)) {
      return yield* new Errors.HashingError({ message: "Invalid hash format" });
    }
    const salt = saltBytes.value;
    const expectedHash = expectedBytes.value;
    if (expectedHash.byteLength === 0) {
      return yield* new Errors.HashingError({ message: "Invalid hash format" });
    }
    const derivedKey = yield* deriveKey(password, salt, expectedHash.length, stored.params);

    // A substituted KDF that answers a shorter (or empty) key never verifies.
    return derivedKey.length === expectedHash.length && derivedKeyMatches(derivedKey, expectedHash);
  });

export type {
  /** Re-export of {@link Types.HashedPassword} for convenience. */
  HashedPassword,
} from "../Types.ts";

// The largest iteration count a hasher is configured with: an int32, as Node's
// `crypto.pbkdf2` took, which every hash written before WebCrypto kept to.
const PBKDF2_MAX_ITERATIONS = 2 ** 31 - 1;
// Floor of the cap `verify` enforces on the iteration count read from a stored
// hash (about 8x the 600,000 default). The effective cap is this or the
// hasher's configured count, whichever is higher (see pbkdf2Hasher).
const PBKDF2_ITERATIONS_CAP = 5000000;
// Bounds on what `verify` reads from a stored hash, checked before the KDF:
// PBKDF2's cost grows with the digest length (one pass per 32 bytes), and a
// short digest is guessable, so the digest is held to 16 to 64 bytes. The
// hasher writes 32-byte digests and 16-byte salts.
const PBKDF2_MAX_STORED_HASH_LENGTH = 512;
const PBKDF2_MIN_SALT_BYTES = 8;
const PBKDF2_MAX_SALT_BYTES = 64;
const PBKDF2_MIN_HASH_BYTES = 16;
const PBKDF2_MAX_HASH_BYTES = 64;

/** Why a stored PBKDF2 salt or digest is refused, or `None` when its length is within bounds. */
const refusedPbkdf2Lengths = (saltHex: string, hashHex: string): Option.Option<string> => {
  if (saltHex.length < 2 * PBKDF2_MIN_SALT_BYTES || saltHex.length > 2 * PBKDF2_MAX_SALT_BYTES) {
    return Option.some(`salt must be ${PBKDF2_MIN_SALT_BYTES} to ${PBKDF2_MAX_SALT_BYTES} bytes`);
  }
  if (hashHex.length < 2 * PBKDF2_MIN_HASH_BYTES || hashHex.length > 2 * PBKDF2_MAX_HASH_BYTES) {
    return Option.some(`digest must be ${PBKDF2_MIN_HASH_BYTES} to ${PBKDF2_MAX_HASH_BYTES} bytes`);
  }
  return Option.none();
};

/** The stored hash's four fields, or `None` when it is longer than any hash `verify` accepts. */
const pbkdf2Fields = (hash: string): Option.Option<readonly [string, string, string, string]> =>
  hash.length > PBKDF2_MAX_STORED_HASH_LENGTH ? Option.none() : hashFields4(hash);

/**
 * PBKDF2 Password Hasher implementing the PasswordHasher trait.
 * Following OWASP guidelines for secure password hashing.
 *
 * Hashes are `pbkdf2-sha256$iterations$salt$hash` (`pbkdf2-sha512$…` with
 * `hash: "sha512"`). `verify` reads the
 * iteration count from the stored hash, so hashes made at any count still verify,
 * up to the cap described below.
 *
 * `iterations` defaults to 600,000, the OWASP figure for PBKDF2-HMAC-SHA256.
 * Lower it only where the cost is not the point (such as in tests); the default
 * is the production setting. On Cloudflare Workers the default costs about
 * 75 ms of CPU per hash or verify, more than the Free plan's 10 ms per request.
 * It must be an integer from 1 to 2147483647.
 * `hash` refuses any other value with a
 * `HashingError`, so a hasher never writes a hash its own `verify` would refuse.
 *
 * `verify` refuses, with a `HashingError` and before running PBKDF2, a stored
 * count above max(5,000,000, the configured count), so a crafted stored hash
 * cannot make it burn minutes of CPU. The configured count itself always
 * verifies, even above 5,000,000. A non-finite or otherwise unusable `iterations`
 * option does not raise the cap. A hash written at more than 5,000,000
 * iterations verifies only on a hasher configured at that count or higher, so
 * lowering `iterations` below such a count makes those hashes unverifiable.
 * It also refuses, before the KDF, a stored digest outside 16 to 64 bytes (the
 * digest length multiplies PBKDF2's work, and a short one is guessable), a salt
 * outside 8 to 64 bytes and a stored hash longer than 512 characters.
 *
 * `needsRehash` returns true for a stored hash with fewer iterations than the
 * configured count, so a hash made at a lower count is upgraded on the next
 * successful sign-in, and for a hash `verify` would refuse.
 *
 * The key is derived with `effect/crypto`'s `Kdf` (WebCrypto PBKDF2 by default,
 * so it runs on Workers and in the browser) and the salt drawn from
 * `SecureRandom`; `options.kdf` and `options.random` substitute either.
 */
export const pbkdf2Hasher = (options?: {
  readonly iterations?: number;
  /**
   * The PRF's hash: `sha256` (the default, `pbkdf2-sha256`) or `sha512`
   * (`pbkdf2-sha512`, 64-byte keys, 210,000 iterations by default), which the
   * `cnsa2` crypto profile requires.
   */
  readonly hash?: "sha256" | "sha512";
  readonly kdf?: typeof Kdf.Kdf.Service;
  readonly random?: typeof SecureRandom.SecureRandom.Service;
}): typeof PasswordHasher.Service => {
  const kdf = options?.kdf ?? PlatformCrypto.kdf();
  const random = options?.random ?? PlatformCrypto.instance;
  const prf = options?.hash ?? "sha256";
  const ALGORITHM = `pbkdf2-${prf}`;
  const HASH = prf === "sha512" ? Digest.sha512 : Digest.sha256;
  // OWASP recommended minimums: 600,000 iterations for SHA-256, 210,000 for SHA-512 (2023)
  const ITERATIONS = options?.iterations ?? (prf === "sha512" ? 210000 : 600000);
  const iterationsUsable =
    Number.isSafeInteger(ITERATIONS) && ITERATIONS >= 1 && ITERATIONS <= PBKDF2_MAX_ITERATIONS;
  // Only a usable configured count may raise the cap: a NaN, Infinity or
  // out-of-range option (which `hash` refuses anyway) must not lift it.
  const MAX_ITERATIONS = Math.max(PBKDF2_ITERATIONS_CAP, iterationsUsable ? ITERATIONS : 0);
  // One digest's length: using more bytes adds nothing and reduces cost for
  // the defender while an attacker can crack block-by-block.
  const KEY_LENGTH = prf === "sha512" ? 64 : 32;
  const SALT_LENGTH = 16;

  /**
   * Why a stored iteration count is refused, or `None` when it is within
   * the cap. It runs before the KDF, so a crafted hash never makes PBKDF2 run
   * past the cap.
   */
  const refusedIterations = (iters: number): Option.Option<string> => {
    if (!Number.isSafeInteger(iters) || iters < 1) {
      return Option.some("iterations must be a positive integer");
    }
    if (iters > MAX_ITERATIONS) return Option.some(`iterations exceeds ${MAX_ITERATIONS}`);
    return Option.none();
  };

  const derive = (
    password: string,
    salt: Uint8Array,
    iterations: number,
    length: number,
    operation: "hash" | "verify",
  ): Effect.Effect<Uint8Array, Errors.HashingError> =>
    kdf
      .derive(Kdf.pbkdf2({ hash: HASH, iterations }), encoder.encode(password), {
        salt,
        length,
      })
      .pipe(
        Effect.mapError(
          (cause) =>
            new Errors.HashingError({
              message: `Failed to ${operation} password`,
              cause,
            }),
        ),
      );

  return normalizingHasher({
    algorithm: ALGORITHM,

    needsRehash: (hash: string) =>
      Effect.sync(() => {
        const fields = pbkdf2Fields(hash);
        if (Option.isNone(fields)) return true;
        const [algorithm, iterationsStr, saltHex, hashHex] = fields.value;
        if (algorithm !== ALGORITHM) return true;
        const iters = parseStoredParam(iterationsStr);
        // verify refuses this hash, so it has to be replaced.
        if (Option.isSome(refusedIterations(iters)) || iters < ITERATIONS) return true;
        if (Option.isSome(refusedPbkdf2Lengths(saltHex, hashHex))) return true;
        // Stored key length must match current KEY_LENGTH.
        return !Option.exists(hexBytes(hashHex), (bytes) => bytes.length === KEY_LENGTH);
      }),

    hash: kdfHash(ALGORITHM, (password) =>
      Effect.gen(function* () {
        // Never write a hash this hasher's own verify would refuse.
        if (!iterationsUsable) {
          return yield* new Errors.HashingError({
            message: `Invalid PBKDF2 configuration: iterations must be an integer from 1 to ${PBKDF2_MAX_ITERATIONS}`,
          });
        }

        const salt = yield* random.randomBytes(SALT_LENGTH);
        const derivedKey = yield* derive(password, salt, ITERATIONS, KEY_LENGTH, "hash");

        // Format: algorithm$iterations$salt$hash
        return `${ALGORITHM}$${ITERATIONS}$${Hex.encode(salt)}$${Hex.encode(derivedKey)}`;
      }),
    ),

    verify: kdfVerify(
      ALGORITHM,
      pbkdf2Fields,
      ([, iterationsStr, saltHex, hashHex]) => {
        // Strict decimal parse, as for scrypt's N, r and p: `parseInt` would read
        // "1e9" as 1 and "600000abc" as 600000. Refused before the KDF, above the cap.
        const iterCount = parseStoredParam(iterationsStr);
        const refused = Option.orElse(refusedIterations(iterCount), () =>
          refusedPbkdf2Lengths(saltHex, hashHex),
        );
        return { params: iterCount, refused, saltHex, hashHex };
      },
      // Derive using the stored key length so hashes produced with an older
      // KEY_LENGTH value still verify correctly (needsRehash detects and
      // upgrades them on the next successful login).
      (password, salt, keyLength, iterCount) =>
        derive(password, salt, iterCount, keyLength, "verify"),
    ),
  });
};
