/**
 * An opt-in pepper for password hashes: the hasher hashes an HMAC of the
 * password under a key derived from the root secret, so a database leaked
 * without `AUTH_SECRET` cannot be cracked offline.
 */
import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableRef from "effect/MutableRef";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Str from "effect/String";
import type { Mac } from "effect/crypto";
import { Base64Url } from "effect/encoding";
import * as Errors from "../Errors.ts";
import * as RootSecret from "../RootSecret.ts";
import { exceedsPasswordCap, PasswordHasher, refuseUnhashablePassword } from "./Password.ts";

/**
 * The algorithm id of a peppered hash: `$pepper-v1$<key id>$<inner hash>`.
 *
 * @since 0.13.0
 */
export const PEPPERED_ALGORITHM = "pepper-v1";

const PREFIX = `$${PEPPERED_ALGORITHM}$`;

const encoder = new TextEncoder();

/** The key id and inner hash of a peppered hash, or `None` when it is malformed. */
const parsePeppered = (
  hash: string,
): Option.Option<{ readonly keyId: string; readonly inner: string }> => {
  const rest = hash.slice(PREFIX.length);
  const end = rest.indexOf("$");
  return end > 0
    ? Option.some({ keyId: rest.slice(0, end), inner: rest.slice(end + 1) })
    : Option.none();
};

/** What the inner hasher hashes: the base64url HMAC of `password` under `key`. */
const pepper = (key: RootSecret.PasswordPepperKey, password: string) =>
  Effect.map(key.mac(encoder.encode(password)), (digest) => Base64Url.encode(digest));

const isPeppered = (hash: string): boolean => P.isString(hash) && Str.startsWith(PREFIX)(hash);

/**
 * Wrap `inner` so it hashes `HMAC-SHA256(pepperKey, password)` instead of the
 * password, the key derived from the root secret's `password-pepper`
 * purpose. A peppered hash is `$pepper-v1$<key id>$<inner hash>`; the id
 * names which secret peppered it, so a hash written before a rotation is
 * checked under that previous secret (`AUTH_SECRET_PREVIOUS`) alone.
 *
 * `verify` hands a hash without the prefix to `inner` as it is, so hashes
 * written before the pepper keep verifying; `needsRehash` is true for them and
 * for a hash peppered under a previous secret, so a successful sign-in
 * re-hashes it under the current one. A hash whose secret is no longer
 * configured fails with `HashingError`: dropping a secret from the previous
 * list before its users signed in again locks them out until they reset.
 *
 * @example
 * ```typescript
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { Password, PlatformCrypto, RootSecret } from "@thomasfosterau/effect-auth"
 *
 * const program = Effect.gen(function* () {
 *   const hasher = yield* Password.pepperedHasher(Password.pbkdf2Hasher({ iterations: 1000 }))
 *   const { hash } = yield* hasher.hash("correct horse battery")
 *   assert.ok(hash.startsWith("$pepper-v1$"))
 *   assert.equal(yield* hasher.verify("correct horse battery", hash), true)
 *   assert.equal(yield* hasher.verify("wrong password", hash), false)
 * })
 *
 * await Effect.runPromise(
 *   Effect.provide(
 *     program,
 *     Layer.merge(
 *       RootSecret.RootSecret.layer("an example root secret, 32 bytes or longer"),
 *       PlatformCrypto.layer,
 *     ),
 *   ),
 * )
 * ```
 *
 * @since 0.13.0
 */
export const pepperedHasher = (
  inner: typeof PasswordHasher.Service,
): Effect.Effect<typeof PasswordHasher.Service, never, RootSecret.RootSecret | Mac.Mac> =>
  Effect.map(RootSecret.passwordPepperKeys, (pepperKeys) => {
    // The current key's id, known once the keys were first read; a sign-in
    // verifies before it asks `needsRehash`, so it is known by then.
    const currentId = MutableRef.make(Option.none<string>());
    const keys = Effect.tap(pepperKeys, (all) =>
      Effect.sync(() => MutableRef.set(currentId, Option.some(Arr.headNonEmpty(all).id))),
    );

    return {
      algorithm: PEPPERED_ALGORITHM,
      wraps: inner.algorithm,

      needsRehash: (hash: string): boolean =>
        Option.match(isPeppered(hash) ? parsePeppered(hash) : Option.none(), {
          onNone: () => true,
          onSome: (peppered) =>
            Option.exists(MutableRef.get(currentId), (id) => id !== peppered.keyId) ||
            (inner.needsRehash?.(peppered.inner) ?? false),
        }),

      hash: Effect.fn("effect-auth.password.pepper")(function* (password: string) {
        yield* refuseUnhashablePassword(password);
        const key = Arr.headNonEmpty(yield* keys);
        const hashed = yield* inner.hash(yield* pepper(key, password));
        return { hash: `${PREFIX}${key.id}$${hashed.hash}`, algorithm: PEPPERED_ALGORITHM };
      }),

      verify: Effect.fn("effect-auth.password.pepper.verify")(function* (
        password: string,
        hash: string,
      ) {
        if (!isPeppered(hash)) return yield* inner.verify(password, hash);
        if (!password || !P.isString(password)) {
          return yield* new Errors.HashingError({
            message: "Password must be a non-empty string",
          });
        }
        // Anti-DoS, as in the hashers themselves: no KDF for an absurdly long input.
        if (exceedsPasswordCap(password)) return false;
        const peppered = parsePeppered(hash);
        if (Option.isNone(peppered)) {
          return yield* new Errors.HashingError({ message: "Invalid hash format" });
        }
        const keyId = peppered.value.keyId;
        const key = Arr.findFirst(yield* keys, (candidate) => candidate.id === keyId);
        if (Option.isNone(key)) {
          return yield* new Errors.HashingError({
            message: "Password peppered under a root secret that is no longer configured",
          });
        }
        return yield* inner.verify(yield* pepper(key.value, password), peppered.value.inner);
      }),
    };
  });

/**
 * A `PasswordHasher` layer over {@link pepperedHasher}.
 *
 * @since 0.13.0
 */
export const pepperedHasherLayer = (
  inner: typeof PasswordHasher.Service,
): Layer.Layer<PasswordHasher, never, RootSecret.RootSecret | Mac.Mac> =>
  Layer.effect(PasswordHasher, pepperedHasher(inner));
