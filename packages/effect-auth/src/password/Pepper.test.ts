import { describe, expect, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { RootSecret, type RootSecretError } from "../RootSecret.ts";
import { pbkdf2Hasher, type PasswordHasher } from "./Password.ts";
import { pepperedHasher } from "./Pepper.ts";
import { expectFailTag } from "../testing/ResultAssertions.ts";

const OLD_SECRET = "0123456789abcdef".repeat(4);
const NEW_SECRET = "fedcba9876543210".repeat(4);
const OTHER_SECRET = "a1b2c3d4e5f6a7b8".repeat(4);

const inner = pbkdf2Hasher({ iterations: 1000 });

const under = (secret: string, previous: ReadonlyArray<string> = []) =>
  Layer.merge(RootSecret.layer(secret, { previous }), PlatformCrypto.layer);

/** Run `transform` with the peppered hasher built under `secret` (and `previous`). */
const withHasher = <A, E>(
  layer: Layer.Layer<RootSecret | PlatformCrypto.Services, RootSecretError>,
  transform: (hasher: typeof PasswordHasher.Service) => Effect.Effect<A, E>,
  over: typeof PasswordHasher.Service = inner,
) => Effect.exit(Effect.provide(Effect.flatMap(pepperedHasher(over), transform), layer));

const peppered = async (secret: string, password: string): Promise<string> => {
  const exit = await Effect.runPromise(
    withHasher(under(secret), (hasher) => hasher.hash(password)),
  );
  assert(Exit.isSuccess(exit));
  return exit.value.hash;
};

describe("pepperedHasher", () => {
  it.effect("hashes the peppered password and verifies only the right one", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.promise(() => peppered(NEW_SECRET, "correct horse"));
      expect(hash).toMatch(/^\$pepper-v1\$[0-9a-f]{8}\$pbkdf2-sha256\$/);
      const exit = yield* withHasher(under(NEW_SECRET), (hasher) =>
        Effect.all([hasher.verify("correct horse", hash), hasher.verify("wrong horse", hash)], {
          concurrency: 1,
        }),
      );
      assert(Exit.isSuccess(exit));
      expect(exit.value).toEqual([true, false]);
    }),
  );

  it.effect("stores nothing the inner hasher verifies without the pepper key", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.promise(() => peppered(NEW_SECRET, "correct horse"));
      const innerHash = hash.slice(hash.indexOf("$pbkdf2") + 1);
      expect(yield* inner.verify("correct horse", innerHash)).toBe(false);
    }),
  );

  it.effect("refuses a hash peppered under a secret it does not hold", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.promise(() => peppered(OTHER_SECRET, "correct horse"));
      const exit = yield* withHasher(under(NEW_SECRET), (hasher) =>
        hasher.verify("correct horse", hash),
      );
      expectFailTag(exit, "HashingError");
    }),
  );

  it.effect("verifies an unpeppered hash and asks for it to be rehashed", () =>
    Effect.gen(function* () {
      const legacy = (yield* inner.hash("correct horse")).hash;
      const exit = yield* withHasher(under(NEW_SECRET), (hasher) =>
        Effect.gen(function* () {
          const ok = yield* hasher.verify("correct horse", legacy);
          const rehash =
            hasher.needsRehash !== undefined ? yield* hasher.needsRehash(legacy) : false;

          return [ok, rehash];
        }),
      );
      assert(Exit.isSuccess(exit));
      expect(exit.value).toEqual([true, true]);
    }),
  );

  it.effect("verifies a hash peppered under a previous secret and asks for a rehash", () =>
    Effect.gen(function* () {
      const old = yield* Effect.promise(() => peppered(OLD_SECRET, "correct horse"));
      const exit = yield* withHasher(under(NEW_SECRET, [OLD_SECRET]), (hasher) =>
        Effect.gen(function* () {
          const ok = yield* hasher.verify("correct horse", old);
          const wrong = yield* hasher.verify("wrong horse", old);
          const fresh = yield* hasher.hash("correct horse");

          assert(hasher.needsRehash !== undefined, "the hasher reports rehashing");
          const nr = hasher.needsRehash;
          return [ok, wrong, yield* nr(old), yield* nr(fresh.hash)];
        }),
      );
      assert(Exit.isSuccess(exit));
      expect(exit.value).toEqual([true, false, true, false]);
    }),
  );

  it.effect("asks for a rehash when the inner hasher would", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.promise(() => peppered(NEW_SECRET, "correct horse"));
      const exit = yield* withHasher(
        under(NEW_SECRET),
        (hasher) =>
          Effect.gen(function* () {
            yield* hasher.verify("correct horse", hash);

            return hasher.needsRehash !== undefined ? yield* hasher.needsRehash(hash) : false;
          }),
        pbkdf2Hasher({ iterations: 2000 }),
      );
      assert(Exit.isSuccess(exit));
      expect(exit.value).toBe(true);
    }),
  );

  it.effect("refuses an empty password and answers false past the length cap without a KDF", () =>
    Effect.gen(function* () {
      const hash = yield* Effect.promise(() => peppered(NEW_SECRET, "correct horse"));
      const exit = yield* withHasher(under(NEW_SECRET), (hasher) =>
        Effect.all(
          [
            Effect.exit(hasher.hash("")),
            Effect.exit(hasher.verify("", hash)),
            hasher.verify("x".repeat(2000), hash),
            Effect.exit(hasher.verify("correct horse", "$pepper-v1$nokeyid")),
          ],
          { concurrency: 1 },
        ),
      );
      assert(Exit.isSuccess(exit));
      const [emptyHash, emptyVerify, long, malformed] = exit.value;
      expectFailTag(emptyHash, "HashingError");
      expectFailTag(emptyVerify, "HashingError");
      expect(long).toBe(false);
      expectFailTag(malformed, "HashingError");
    }),
  );
});
