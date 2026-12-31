/**
 * bcrypt verification over WebAssembly (`@thomasfosterau/bcrypt`, an optional
 * peer, hence its own subpath), for users imported from an older system. Put
 * the hashers beside the current one in a `multiAlgorithmVerifier`, and
 * sign-in rehashes each imported hash.
 *
 * @module bcrypt
 */

import { verify } from "@thomasfosterau/bcrypt";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as Errors from "../Errors.ts";
import {
  exceedsPasswordCap,
  normalizingHasher,
  type PasswordHasher,
  refuseEmptyHash,
  refuseEmptyPassword,
} from "./Password.ts";

/** bcrypt's own range of cost factors. */
const MIN_COST = 4;
const MAX_COST = 31;
const DEFAULT_MAX_COST = 14;

/** The hash prefixes verified, as `multiAlgorithmVerifier` reads them from `$2b$…`. */
const VARIANTS = ["2a", "2b", "2y"] as const;

/**
 * A {@link bcryptHashers} `maxCost` that is not an integer from 4 to 31.
 * Thrown when the hashers are built.
 */
export class BcryptConfigError extends Schema.TaggedError<
  BcryptConfigError,
  { readonly brand: unique symbol }
>()("BcryptConfigError", {
  message: Schema.String,
}) {}

/**
 * Verify-only hashers for stored bcrypt hashes, one for each prefix (`$2a$`,
 * `$2b$`, `$2y$`), to spread into `Password.multiAlgorithmVerifier` beside the
 * hasher that writes new hashes. `needsRehash` is always true, so a user's
 * next sign-in replaces their bcrypt hash. `hash` always fails: bcrypt is
 * never the hasher for new passwords.
 *
 * `verify` refuses, with a `HashingError` and before doing any work, a stored
 * cost above `maxCost` (14 unless given; each step doubles the work) and a
 * malformed hash. As in every bcrypt, only the first 72 bytes of a password
 * count. Throws a {@link BcryptConfigError} when `maxCost` is not an integer
 * from 4 to 31.
 *
 * On Cloudflare Workers this needs a compatibility date of 2025-06-01 or
 * later, or the `allow_eval_during_startup` flag.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { Password } from "@thomasfosterau/effect-auth"
 * import { bcryptHashers } from "@thomasfosterau/effect-auth/bcrypt"
 *
 * const verifier = Password.multiAlgorithmVerifier([Password.pbkdf2Hasher(), ...bcryptHashers()])
 *
 * const program = Effect.gen(function* () {
 *   const imported = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie"
 *   assert.equal(yield* verifier.verify("correctbatteryhorsestapler", imported), true)
 *   assert.equal(yield* verifier.verify("wrong password", imported), false)
 * })
 *
 * await Effect.runPromise(program)
 * ```
 */
export const bcryptHashers = (options?: {
  readonly maxCost?: number;
}): ReadonlyArray<typeof PasswordHasher.Service> => {
  const maxCost = options?.maxCost ?? DEFAULT_MAX_COST;
  if (!Number.isInteger(maxCost) || maxCost < MIN_COST || maxCost > MAX_COST) {
    throw new BcryptConfigError({
      message: `bcrypt maxCost must be an integer from ${MIN_COST} to ${MAX_COST}, got ${maxCost}`,
    });
  }
  return Array.map(VARIANTS, (algorithm) =>
    normalizingHasher({
      algorithm,
      needsRehash: () => Effect.succeed(true),
      hash: () =>
        Effect.fail(
          new Errors.HashingError({
            message: "bcrypt is verify-only: hash new passwords with another hasher",
          }),
        ),
      verify: Effect.fn("effect-auth.password.verify", { attributes: { algorithm } })(function* (
        password: string,
        hash: string,
      ) {
        yield* refuseEmptyPassword(password);
        yield* refuseEmptyHash(hash);
        if (exceedsPasswordCap(password)) return false;
        return yield* Effect.try({
          try: () => verify(password, hash, { maxCost }),
          catch: (cause) =>
            new Errors.HashingError({ message: "Failed to verify bcrypt hash", cause }),
        });
      }),
    }),
  );
};
