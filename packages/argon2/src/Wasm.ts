/**
 * The Argon2 kernel: `@thomasfosterau/argon2`'s `hash` and `verify`, as
 * `Result`s. That package compiles its wasm once at module scope (workerd
 * forbids compiling inside a request), wipes the password and salt from linear
 * memory after each call, and replaces its instance after a trap.
 *
 * @module argon2/wasm
 * @internal
 */
import * as Schema from "effect/Schema";
import * as Result from "effect/Result";
import { Argon2Error, hash, verify } from "@thomasfosterau/argon2";
import type { Argon2VerifyLimits } from "./Common.ts";

/**
 * The kernel could not run: it `"rejected"` the costs or salt, or it
 * `"trapped"` (an allocation the runtime could not make). The hasher wraps it
 * in a `HashingError`.
 */
export class KernelError extends Schema.TaggedError<
  KernelError,
  { readonly brand: unique symbol }
>()("KernelError", {
  reason: Schema.Literals(["rejected", "trapped"]),
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/** Argon2id cost parameters handed to the kernel. */
export interface KernelCosts {
  readonly memoryCost: number;
  readonly timeCost: number;
  readonly parallelism: number;
}

/** Digest length in bytes, as `HASH_LENGTH` in `Common.ts`. */
const DIGEST_BYTES = 32;

/** The largest values `verify`'s limits accept; a hash past them cannot be computed anyway. */
const MAX_MEMORY_KIB = 4194303;
const MAX_ITERATIONS = 4294967295;
const MAX_PARALLELISM = 16777215;

/**
 * The kernel refuses a lone surrogate. Replace each with U+FFFD, as UTF-8
 * encoding does in the core's hasher, so the two accept the same passwords.
 */
const wellFormed = (password: string): string => password.toWellFormed();

const kernelError = (cause: unknown): KernelError =>
  new KernelError({
    reason: cause instanceof Argon2Error && cause.code !== "internal" ? "rejected" : "trapped",
    cause,
  });

/**
 * Derive an argon2id (v=19, 32-byte digest) PHC string for `password` and
 * `salt`. Fails when the kernel rejects the parameters or salt, or traps.
 */
export const hashArgon2id = (
  password: string,
  salt: Uint8Array,
  costs: KernelCosts,
): Result.Result<string, KernelError> => {
  // A copy, wiped after: the salt is the caller's.
  const copy = salt.slice();
  const result = Result.try({
    try: () =>
      hash(wellFormed(password), {
        variant: "argon2id",
        memoryKiB: costs.memoryCost,
        iterations: costs.timeCost,
        parallelism: costs.parallelism,
        hashLength: DIGEST_BYTES,
        salt: copy,
      }),
    catch: kernelError,
  });
  copy.fill(0);
  return result;
};

/** What the kernel's `verify` concluded. */
type Verdict = "match" | "mismatch" | "unverifiable";

/**
 * Recompute a stored PHC string for `password`, within `limits`.
 * `"unverifiable"` means the kernel could not or would not recompute it
 * (costs, salt or digest outside the crate's bounds or the limits, or
 * malformed encoding). Fails only on a trap.
 */
export const verifyArgon2 = (
  password: string,
  stored: string,
  limits: Argon2VerifyLimits,
): Result.Result<Verdict, KernelError> => {
  const options = {
    maxMemoryKiB: Math.min(limits.maxMemoryKiB, MAX_MEMORY_KIB),
    maxIterations: Math.min(limits.maxIterations, MAX_ITERATIONS),
    maxParallelism: Math.min(limits.maxParallelism, MAX_PARALLELISM),
  };
  return Result.try({
    try: (): Verdict => (verify(wellFormed(password), stored, options) ? "match" : "mismatch"),
    catch: (cause) => cause,
  }).pipe(
    // A malformed, foreign or over-limit stored hash: not a wrong password.
    Result.orElse((cause) =>
      cause instanceof Argon2Error && cause.code !== "internal"
        ? Result.succeed<Verdict>("unverifiable")
        : Result.fail(kernelError(cause)),
    ),
  );
};
