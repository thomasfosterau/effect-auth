import { describe, it, expect, assert } from "vite-plus/test";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { RootSecret, type RootSecretError } from "../RootSecret.ts";
import { pbkdf2Hasher, type PasswordHasher } from "./Password.ts";
import { pepperedHasher } from "./Pepper.ts";

const OLD_SECRET = "0123456789abcdef".repeat(4);
const NEW_SECRET = "fedcba9876543210".repeat(4);
const OTHER_SECRET = "a1b2c3d4e5f6a7b8".repeat(4);

const inner = pbkdf2Hasher({ iterations: 1000 });

const under = (secret: string, previous: ReadonlyArray<string> = []) =>
  Layer.merge(RootSecret.layer(secret, { previous }), PlatformCrypto.layer);

/** Run `f` with the peppered hasher built under `secret` (and `previous`). */
const withHasher = <A, E>(
  layer: Layer.Layer<RootSecret | PlatformCrypto.Services, RootSecretError>,
  f: (hasher: typeof PasswordHasher.Service) => Effect.Effect<A, E>,
  over: typeof PasswordHasher.Service = inner,
) => Effect.runPromiseExit(Effect.provide(Effect.flatMap(pepperedHasher(over), f), layer));

const peppered = async (secret: string, password: string): Promise<string> => {
  const exit = await withHasher(under(secret), (hasher) => hasher.hash(password));
  assert(Exit.isSuccess(exit));
  return exit.value.hash;
};

describe("pepperedHasher", () => {
  it("hashes the peppered password and verifies only the right one", async () => {
    const hash = await peppered(NEW_SECRET, "correct horse");
    expect(hash).toMatch(/^\$pepper-v1\$[0-9a-f]{8}\$pbkdf2-sha256\$/);
    const exit = await withHasher(under(NEW_SECRET), (hasher) =>
      Effect.all([hasher.verify("correct horse", hash), hasher.verify("wrong horse", hash)], {
        concurrency: 1,
      }),
    );
    assert(Exit.isSuccess(exit));
    expect(exit.value).toEqual([true, false]);
  });

  it("stores nothing the inner hasher verifies without the pepper key", async () => {
    const hash = await peppered(NEW_SECRET, "correct horse");
    const innerHash = hash.slice(hash.indexOf("$pbkdf2") + 1);
    expect(await Effect.runPromise(inner.verify("correct horse", innerHash))).toBe(false);
  });

  it("refuses a hash peppered under a secret it does not hold", async () => {
    const hash = await peppered(OTHER_SECRET, "correct horse");
    const exit = await withHasher(under(NEW_SECRET), (hasher) =>
      hasher.verify("correct horse", hash),
    );
    expect(Exit.isFailure(exit)).toBe(true);
  });

  it("verifies an unpeppered hash and asks for it to be rehashed", async () => {
    const legacy = (await Effect.runPromise(inner.hash("correct horse"))).hash;
    const exit = await withHasher(under(NEW_SECRET), (hasher) =>
      Effect.map(hasher.verify("correct horse", legacy), (ok) => [
        ok,
        hasher.needsRehash?.(legacy),
      ]),
    );
    assert(Exit.isSuccess(exit));
    expect(exit.value).toEqual([true, true]);
  });

  it("verifies a hash peppered under a previous secret and asks for a rehash", async () => {
    const old = await peppered(OLD_SECRET, "correct horse");
    const exit = await withHasher(under(NEW_SECRET, [OLD_SECRET]), (hasher) =>
      Effect.gen(function* () {
        const ok = yield* hasher.verify("correct horse", old);
        const wrong = yield* hasher.verify("wrong horse", old);
        const fresh = yield* hasher.hash("correct horse");
        return [ok, wrong, hasher.needsRehash?.(old), hasher.needsRehash?.(fresh.hash)];
      }),
    );
    assert(Exit.isSuccess(exit));
    expect(exit.value).toEqual([true, false, true, false]);
  });

  it("asks for a rehash when the inner hasher would", async () => {
    const hash = await peppered(NEW_SECRET, "correct horse");
    const exit = await withHasher(
      under(NEW_SECRET),
      (hasher) =>
        Effect.map(hasher.verify("correct horse", hash), () => hasher.needsRehash?.(hash)),
      pbkdf2Hasher({ iterations: 2000 }),
    );
    assert(Exit.isSuccess(exit));
    expect(exit.value).toBe(true);
  });

  it("refuses an empty password and answers false past the length cap without a KDF", async () => {
    const hash = await peppered(NEW_SECRET, "correct horse");
    const exit = await withHasher(under(NEW_SECRET), (hasher) =>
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
    expect(Exit.isFailure(emptyHash)).toBe(true);
    expect(Exit.isFailure(emptyVerify)).toBe(true);
    expect(long).toBe(false);
    expect(Exit.isFailure(malformed)).toBe(true);
  });
});
