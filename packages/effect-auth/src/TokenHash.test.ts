import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import * as CryptoProfile from "./CryptoProfile.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import {
  constantTimeHashEqual,
  digestMatches,
  findByDigest,
  hashToken,
  timingSafeEqualBytes,
  tokenDigests,
  tokenHasher,
} from "./TokenHash.ts";

const matches = (token: string, stored: string) =>
  digestMatches(token, stored).pipe(Effect.provide(Digest.layerWebCrypto));

const digest = (token: string) => hashToken(token).pipe(Effect.provide(Digest.layerWebCrypto));

describe("hashToken", () => {
  it.effect("is the SHA-256 hex digest of the token's UTF-8 bytes", () =>
    Effect.gen(function* () {
      expect(yield* digest("abc")).toBe(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      );
      expect(yield* digest("é-token")).toBe(sha256Hex("é-token"));
    }),
  );
});

describe("timingSafeEqualBytes", () => {
  it("is false for sequences of different lengths", () => {
    expect(timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 0]))).toBe(false);
  });
});

/** A token is hashed as UTF-8, where every lone surrogate is U+FFFD. */
const utf8 = (text: string) => new TextDecoder().decode(new TextEncoder().encode(text));

describe("constantTimeHashEqual", () => {
  it("is true for the same digest and false for another", () => {
    expect(constantTimeHashEqual(sha256Hex("a"), sha256Hex("a"))).toBe(true);
    expect(constantTimeHashEqual(sha256Hex("a"), sha256Hex("b"))).toBe(false);
  });

  it("equates nothing that is not hex, not even two equal strings", () => {
    expect(constantTimeHashEqual("not-hex", "not-hex")).toBe(false);
    expect(constantTimeHashEqual("zz", "yy")).toBe(false);
    expect(constantTimeHashEqual(sha256Hex("a"), `${sha256Hex("a")}z`)).toBe(false);
  });

  it.effect.prop(
    "agrees with hashToken: two digests are equal exactly when their tokens are",
    [Schema.String, Schema.String],
    ([left, right]) =>
      Effect.gen(function* () {
        const same = constantTimeHashEqual(yield* digest(left), yield* digest(left));
        const other = constantTimeHashEqual(yield* digest(left), yield* digest(right));

        return same && other === (utf8(left) === utf8(right));
      }),
  );
});

const underProfile = <A>(
  profile: CryptoProfile.Profile,
  program: Effect.Effect<A, never, Digest.Digest>,
) =>
  Effect.runPromise(
    program.pipe(
      Effect.provideService(CryptoProfile.CryptoProfile, profile),
      Effect.provide(Digest.layerWebCrypto),
    ),
  );

const hashedUnder = (profile: CryptoProfile.Profile, token: string) =>
  underProfile(
    profile,
    Effect.flatMap(tokenHasher, (hash) => hash(token)),
  );

const candidatesUnder = (profile: CryptoProfile.Profile, token: string) =>
  underProfile(
    profile,
    Effect.flatMap(tokenDigests, (digests) => digests(token)),
  );

describe("digest suites", () => {
  it.effect("writes bare SHA-256 under the default profile and sha384:<hex> under cnsa2", () =>
    Effect.gen(function* () {
      expect(yield* Effect.promise(() => hashedUnder("classic", "abc"))).toBe(sha256Hex("abc"));
      expect(yield* Effect.promise(() => hashedUnder("fips", "abc"))).toBe(sha256Hex("abc"));
      // FIPS 180-4's SHA-384 test vector for "abc".
      expect(yield* Effect.promise(() => hashedUnder("cnsa2", "abc"))).toBe(
        "sha384:cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
      );
    }),
  );

  it.effect(
    "looks a token up under the digest written first, then the SHA-256 one, only under cnsa2",
    () =>
      Effect.gen(function* () {
        expect(yield* Effect.promise(() => candidatesUnder("classic", "abc"))).toEqual([
          sha256Hex("abc"),
        ]);
        expect(yield* Effect.promise(() => candidatesUnder("cnsa2", "abc"))).toEqual([
          yield* Effect.promise(() => hashedUnder("cnsa2", "abc")),
          sha256Hex("abc"),
        ]);
      }),
  );

  it.effect("matches a token against a stored digest of either suite, and nothing else", () =>
    Effect.gen(function* () {
      const sha384 = yield* Effect.promise(() => hashedUnder("cnsa2", "abc"));
      expect(yield* matches("abc", sha256Hex("abc"))).toBe(true);
      expect(yield* matches("abc", sha384)).toBe(true);
      expect(yield* matches("abd", sha384)).toBe(false);
      expect(yield* matches("abc", `sha384:${sha256Hex("abc")}`)).toBe(false);
    }),
  );

  it.effect("never equates digests of different suites", () =>
    Effect.gen(function* () {
      const sha384 = yield* Effect.promise(() => hashedUnder("cnsa2", "abc"));
      expect(constantTimeHashEqual(sha384, sha384)).toBe(true);
      expect(constantTimeHashEqual(sha384, sha384.slice("sha384:".length))).toBe(false);
    }),
  );

  it.effect("tries each digest in turn and answers the one a record was found under", () =>
    Effect.gen(function* () {
      const found = yield* findByDigest(["a", "b", "c"], (candidate) =>
        Effect.succeed(candidate === "a" ? Option.none() : Option.some(candidate.toUpperCase())),
      );
      expect(found).toEqual(Option.some({ digest: "b", value: "B" }));
    }),
  );
});
