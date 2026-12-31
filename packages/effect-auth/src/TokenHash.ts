/**
 * Token hashing: bearer secrets are stored as their digest and looked up by it,
 * so a stolen database cannot replay them. The raw token goes only to the user.
 * A SHA-256 digest is bare hex; under the `cnsa2` crypto profile a SHA-384
 * digest is written `sha384:<hex>` and looked up before the bare form (ADR-0026).
 *
 * @module token-hash
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import { Digest, Mac } from "effect/crypto";
import { Hex } from "effect/encoding";
import * as CryptoProfile from "./CryptoProfile.ts";

const encoder = new TextEncoder();

/** The SHA-256 hex digest of `token` under the given `Digest` service. */
const digestToken =
  (digest: typeof Digest.Digest.Service) =>
  (token: string): Effect.Effect<string> =>
    digest.digestHex(Digest.sha256, encoder.encode(token));

/**
 * SHA-256 hex digest of a token string.
 *
 * Use for any high-entropy secret that must be stored at rest (bearer tokens,
 * API keys, OIDC codes). The same input always produces the same output, so
 * this can be used as a deterministic store key.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect } from "effect"
 * import { Digest } from "effect/crypto"
 * import { hashToken } from "@thomasfosterau/effect-auth/TokenHash"
 *
 * const digest = await Effect.runPromise(
 *   hashToken("abc").pipe(Effect.provide(Digest.layerWebCrypto)),
 * )
 * assert.equal(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
 * ```
 */
export const hashToken = (token: string): Effect.Effect<string, never, Digest.Digest> =>
  Digest.Digest.use((digest) => digestToken(digest)(token));

/**
 * {@link hashToken} bound to the `Digest` service in context: the bare SHA-256
 * digest whatever the crypto profile, for values stored in that form before
 * a successor (backup codes before they were peppered).
 */
export const sha256TokenHasher: Effect.Effect<
  (token: string) => Effect.Effect<string>,
  never,
  Digest.Digest
> = Digest.Digest.useSync(digestToken);

/**
 * A digest suite: `sha256` writes bare hex, `sha384` writes `sha384:<hex>`.
 *
 * @since 0.13.0
 */
export type DigestSuite = "sha256" | "sha384";

const SHA384_PREFIX = "sha384:";

/** The suite a stored digest was written under, read from its prefix. */
const suiteOf = (stored: string): DigestSuite =>
  stored.startsWith(SHA384_PREFIX) ? "sha384" : "sha256";

/**
 * The digest suite a crypto profile writes: `sha384` under `cnsa2` (CNSA 2.0
 * requires SHA-384 or stronger), `sha256` otherwise.
 *
 * @since 0.13.0
 */
export const digestSuite = (profile: CryptoProfile.Profile): DigestSuite =>
  profile === "cnsa2" ? "sha384" : "sha256";

const digestIn =
  (digest: typeof Digest.Digest.Service, suite: DigestSuite) =>
  (token: string): Effect.Effect<string> =>
    suite === "sha256"
      ? digestToken(digest)(token)
      : Effect.map(
          digest.digestHex(Digest.sha384, encoder.encode(token)),
          (hex) => `${SHA384_PREFIX}${hex}`,
        );

/**
 * The digests a token may be stored under, the one written first: under
 * `cnsa2` the SHA-384 digest and then the bare SHA-256 one, which rows written
 * before the profile was set still carry; under any other profile only the
 * SHA-256 one.
 */
const candidatesIn =
  (digest: typeof Digest.Digest.Service, suite: DigestSuite) =>
  (token: string): Effect.Effect<Array.NonEmptyReadonlyArray<string>> =>
    suite === "sha256"
      ? Effect.map(digestToken(digest)(token), Array.of)
      : Effect.zipWith(
          digestIn(digest, "sha384")(token),
          digestToken(digest)(token),
          (left, right) => [left, right],
        );

/**
 * The token digest the crypto profile in context writes ({@link digestSuite}),
 * bound to the `Digest` service, for a service's `make` to resolve once so its
 * methods carry `R = never`. Under the default profile it is {@link hashToken}.
 * Look a presented token up with {@link tokenDigests}, never with this alone.
 */
export const tokenHasher: Effect.Effect<
  (token: string) => Effect.Effect<string>,
  never,
  Digest.Digest
> = Effect.zipWith(Digest.Digest, CryptoProfile.CryptoProfile, (digest, profile) =>
  digestIn(digest, digestSuite(profile)),
);

/**
 * The digests a presented token may be stored under, under the crypto profile
 * in context, the one {@link tokenHasher} writes first. A lookup tries each in
 * turn ({@link findByDigest}), so rows written before the profile changed are
 * still found until they expire.
 *
 * @since 0.13.0
 */
export const tokenDigests: Effect.Effect<
  (token: string) => Effect.Effect<Array.NonEmptyReadonlyArray<string>>,
  never,
  Digest.Digest
> = Effect.zipWith(Digest.Digest, CryptoProfile.CryptoProfile, (digest, profile) =>
  candidatesIn(digest, digestSuite(profile)),
);

/**
 * Every digest a token may be stored under, whatever the profile: the bare
 * SHA-256 one and the SHA-384 one. For code that compares a presented token
 * with an id it holds and has no profile to read (the HTTP tier).
 *
 * @since 0.13.0
 */
export const allTokenDigests = (
  token: string,
): Effect.Effect<Array.NonEmptyReadonlyArray<string>, never, Digest.Digest> =>
  Digest.Digest.use((digest) => candidatesIn(digest, "sha384")(token));

/**
 * The first `Some` `lookup` answers over `digests`, tried in order, with the
 * digest it was found under.
 *
 * @since 0.13.0
 */
export const findByDigest = <A, E, R>(
  digests: ReadonlyArray<string>,
  lookup: (digest: string) => Effect.Effect<Option.Option<A>, E, R>,
): Effect.Effect<Option.Option<{ readonly digest: string; readonly value: A }>, E, R> =>
  Array.match(digests, {
    onEmpty: () => Effect.succeedNone,
    onNonEmpty: (all) =>
      Effect.flatMap(lookup(Array.headNonEmpty(all)), (found) =>
        Option.match(found, {
          onSome: (value) => Effect.succeedSome({ digest: Array.headNonEmpty(all), value }),
          onNone: () => findByDigest(Array.tailNonEmpty(all), lookup),
        }),
      ),
  });

/**
 * The digests a token may be stored under, the one written first (see
 * {@link tokenDigests}).
 *
 * @since 0.13.0
 */
export type TokenDigests = (token: string) => Effect.Effect<Array.NonEmptyReadonlyArray<string>>;

/** `hash`'s one digest as a {@link TokenDigests}, for a caller that knows no other. */
export const onlyDigest =
  (hash: (token: string) => Effect.Effect<string>): TokenDigests =>
  (token) =>
    Effect.map(hash(token), Array.of);

/**
 * `lookup`'s first `Some` over the digests of `token`: a read (or an atomic
 * take) of a record by its token, whichever digest it was written under.
 *
 * @since 0.13.0
 */
export const lookupByToken =
  <A, E, R>(
    digests: TokenDigests,
    lookup: (digest: string) => Effect.Effect<Option.Option<A>, E, R>,
  ) =>
  (token: string): Effect.Effect<Option.Option<A>, E, R> =>
    Effect.flatMap(digests(token), (all) =>
      Effect.map(
        findByDigest(all, lookup),
        Option.map(({ value }) => value),
      ),
    );

/**
 * {@link lookupByToken} that also answers the digest the record was found
 * under, or the one written first when none was found, for the writes that
 * follow the read (an expired record's delete, the atomic spend).
 *
 * @since 0.13.0
 */
export const locateByToken =
  <A, E, R>(
    digests: TokenDigests,
    lookup: (digest: string) => Effect.Effect<Option.Option<A>, E, R>,
  ) =>
  (token: string): Effect.Effect<readonly [digest: string, found: Option.Option<A>], E, R> =>
    Effect.flatMap(digests(token), (all) =>
      Effect.map(findByDigest(all, lookup), (found) =>
        Option.match(found, {
          onNone: () => [Array.headNonEmpty(all), Option.none<A>()] as const,
          onSome: ({ digest, value }) => [digest, Option.some(value)] as const,
        }),
      ),
    );

/**
 * `write` at the digest of `token` the record is stored under
 * ({@link storedDigest}, found through `exists`).
 *
 * @since 0.13.0
 */
export const atStoredDigest =
  <A, E, R, E2, R2>(
    digests: TokenDigests,
    exists: (digest: string) => Effect.Effect<Option.Option<unknown>, E2, R2>,
    write: (digest: string) => Effect.Effect<A, E, R>,
  ) =>
  (token: string): Effect.Effect<A, E | E2, R | R2> =>
    Effect.flatMap(digests(token), (all) => Effect.flatMap(storedDigest(all, exists), write));

/**
 * The one of `digests` a record is stored under, for a write keyed on it (a
 * delete): the first when there is only one, without a read, and otherwise
 * the first `exists` finds, or the first when none is found.
 *
 * @since 0.13.0
 */
export const storedDigest = <E, R>(
  digests: Array.NonEmptyReadonlyArray<string>,
  exists: (digest: string) => Effect.Effect<Option.Option<unknown>, E, R>,
): Effect.Effect<string, E, R> =>
  digests.length === 1
    ? Effect.succeed(Array.headNonEmpty(digests))
    : Effect.map(findByDigest(digests, exists), (found) =>
        Option.match(found, {
          onNone: () => Array.headNonEmpty(digests),
          onSome: ({ digest }) => digest,
        }),
      );

/**
 * Whether `token` is the token `stored` is the digest of, hashed under the
 * suite `stored` names and compared in constant time.
 *
 * @since 0.13.0
 */
export const digestMatches = (
  token: string,
  stored: string,
): Effect.Effect<boolean, never, Digest.Digest> =>
  Digest.Digest.use((digest) => matchesIn(digest)(token, stored));

const matchesIn =
  (digest: typeof Digest.Digest.Service) =>
  (token: string, stored: string): Effect.Effect<boolean> =>
    Effect.map(digestIn(digest, suiteOf(stored))(token), (computed) =>
      constantTimeHashEqual(computed, stored),
    );

/**
 * {@link digestMatches} bound to the `Digest` service in context, for a
 * service's `make` to resolve once.
 *
 * @since 0.13.0
 */
export const tokenMatcher: Effect.Effect<
  (token: string, stored: string) => Effect.Effect<boolean>,
  never,
  Digest.Digest
> = Digest.Digest.useSync(matchesIn);

/**
 * Constant-time comparison of two byte sequences (raw digests, HMACs,
 * signatures). Sequences of different lengths are unequal.
 */
export const timingSafeEqualBytes = (left: Uint8Array, right: Uint8Array): boolean =>
  Mac.timingSafeEqual(left, right);

/**
 * Constant-time comparison of two hex-encoded digests, bare or carrying a
 * suite prefix (`sha384:<hex>`); digests of different suites are unequal.
 *
 * Always compare hashes with this function rather than `===` to prevent
 * timing side-channels. A value that is not hex equals nothing.
 */
export const constantTimeHashEqual = (first: string, second: string): boolean => {
  const left = Hex.decode(hexOf(first));
  const right = Hex.decode(hexOf(second));
  return (
    suiteOf(first) === suiteOf(second) &&
    Result.isSuccess(left) &&
    Result.isSuccess(right) &&
    timingSafeEqualBytes(left.success, right.success)
  );
};

/** A digest's hex, without its suite prefix. */
const hexOf = (stored: string): string =>
  suiteOf(stored) === "sha384" ? stored.slice(SHA384_PREFIX.length) : stored;
