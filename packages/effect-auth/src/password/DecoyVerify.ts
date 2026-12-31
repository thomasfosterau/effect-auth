/**
 * Constant-work password verification shared by the password sign-in flows
 * (`EmailPassword`, `Username`). Internal: not exported from any barrel.
 */

import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type * as Errors from "../Errors.ts";
import {
  checkPassword,
  MultiAlgorithmVerifier,
  type PasswordCheck,
  type PasswordHasher,
} from "./Password.ts";

/**
 * A getter for a decoy hash, computed with `passwordHasher` on first use and
 * cached, so an attempt against a missing account does the same hashing work
 * as one against a real account.
 */
export const lazyDecoyHash = (
  passwordHasher: typeof PasswordHasher.Service,
  spanName: string,
): (() => Effect.Effect<string, Errors.HashingError>) => {
  let cachedDecoyHash = Option.none<string>();
  return Effect.fn(spanName)(function* (): Effect.fn.Return<string, Errors.HashingError> {
    if (Option.isSome(cachedDecoyHash)) return cachedDecoyHash.value;
    const result = yield* passwordHasher.hash("effect-auth-decoy");

    cachedDecoyHash = Option.some(result.hash);
    return result.hash;
  });
};

/**
 * Verify `password` against the stored hash, or against the decoy hash when
 * there is none, so timing is constant whether or not the account exists.
 * Routes through `MultiAlgorithmVerifier` when present so a hasher switch does
 * not lock out existing users, and reads a `HashingError` from the verifier as
 * a mismatch so sign-in answers invalid credentials, never a 500. `rehash` is
 * the verifying hasher's {@link PasswordCheck} or the current hasher's
 * `needsRehash`: the caller replaces the stored hash when it is set.
 */
export const verifyPasswordOrDecoy = (
  passwordHasher: typeof PasswordHasher.Service,
  password: string,
  passwordHash: Option.Option<string>,
  decoyHash: () => Effect.Effect<string, Errors.HashingError>,
): Effect.Effect<PasswordCheck, Errors.HashingError> =>
  Effect.gen(function* () {
    const hashToVerify = Option.isSome(passwordHash) ? passwordHash.value : yield* decoyHash();
    const multiVerifier = yield* Effect.serviceOption(MultiAlgorithmVerifier);
    const checked = yield* (
      Option.isSome(multiVerifier)
        ? checkPassword(multiVerifier.value, password, hashToVerify)
        : checkPassword(passwordHasher, password, hashToVerify)
    ).pipe(Effect.catchTag("HashingError", () => Effect.succeed({ valid: false, rehash: false })));
    const extraRehash =
      checked.valid && !checked.rehash && passwordHasher.needsRehash !== undefined
        ? yield* passwordHasher.needsRehash(hashToVerify)
        : false;

    return {
      valid: checked.valid,
      rehash: checked.valid && (checked.rehash || extraRehash),
    };
  });

/**
 * The check for a password against a user's stored hash, resolved once where
 * the caller resolves its other services: `MultiAlgorithmVerifier` when it is
 * in context, so a hash written by a previous hasher still verifies after a
 * switch, else `passwordHasher`.
 */
export const storedPasswordVerifier = (
  passwordHasher: typeof PasswordHasher.Service,
): Effect.Effect<(password: string, hash: string) => Effect.Effect<boolean, Errors.HashingError>> =>
  Effect.map(Effect.serviceOption(MultiAlgorithmVerifier), (multiVerifier) =>
    Option.match(multiVerifier, {
      onNone: () => passwordHasher.verify,
      onSome: (verifier) => verifier.verify,
    }),
  );
