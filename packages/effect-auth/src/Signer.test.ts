import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import { Jwk, Jwks as JoseJwks, Jwt as JoseJwt } from "effect/jose";
import * as Errors from "./Errors.ts";
import * as Jwt from "./Jwt.ts";
import * as Signer from "./Signer.ts";
import { testCryptoContext } from "./testing/TestCrypto.ts";
import * as Types from "./Types.ts";
import { expectFailTagResult } from "./testing/ResultAssertions.ts";

const user: Types.User = {
  id: "user-1",
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  attributes: {},
};

const config: Jwt.JwtConfig = { issuer: "https://auth.example.com", expiresIn: 60_000 };

/** A key pair as a remote signer would hold it: the private half only inside the signer. */
const remoteKey = (algorithm: Jwk.AsymmetricAlgorithm, id: string, retiredAt?: DateTime.Utc) =>
  Effect.gen(function* () {
    const pair = yield* Jwk.generateKeyPair({ algorithm, kid: id });

    return {
      key: {
        id,
        algorithm,
        publicKey: pair.publicKey,
        ...(retiredAt !== undefined && { retiredAt }),
      },
      privateKey: yield* Jwk.importPrivate(pair.privateKey, algorithm),
    };
  });

/** A signer over `keys` that records every key id it is asked to sign with. */
const recordingSigner = (
  keys: ReadonlyArray<{ readonly key: Signer.SignerKey; readonly privateKey: Jwk.PrivateKey }>,
  calls: Array<string>,
) =>
  Effect.map(Signer.fromPrivateKeys(keys), (signer) =>
    Signer.Signer.of({
      ...signer,
      sign: (keyId, data) => {
        calls.push(keyId);
        return signer.sign(keyId, data);
      },
    }),
  );

const run = <A, E>(
  program: Effect.Effect<A, E, Jwt.JwtService>,
  signer: Layer.Layer<Signer.Signer>,
) =>
  program.pipe(Effect.provide(Jwt.JwtService.layerWithSigner(config).pipe(Layer.provide(signer))));

/** What `sign` and `rotateKey` fail with over a signer whose `sign` fails with `failure`. */
const failuresOver = (failure: Signer.SignerError | Errors.AuthError) =>
  Effect.gen(function* () {
    const key = yield* remoteKey("ES256", "k");
    const jwt = yield* Jwt.makeWithSigner(config).pipe(
      Effect.provideService(
        Signer.Signer,
        Signer.Signer.of({
          activeKey: Effect.succeed(key.key),
          keys: Effect.succeed([key.key]),
          sign: () => Effect.fail(failure),
          rotate: Effect.fail(new Signer.SignerError({ message: "Rotate keys in the KMS" })),
        }),
      ),
    );

    return {
      sign: yield* Effect.flip(jwt.sign(user)),
      rotate: yield* Effect.flip(jwt.rotateKey),
    };
  }).pipe(Effect.provideContext(testCryptoContext()), Effect.runPromise);

describe("JwtService over a Signer", () => {
  it.effect(
    "signs access tokens and id_tokens through the signer, which verify against the JWKS",
    () =>
      Effect.gen(function* () {
        const calls: Array<string> = [];
        const keys = yield* Effect.provideContext(remoteKey("ES384", "kms-1"), testCryptoContext());
        const signer = Layer.effect(
          Signer.Signer,
          Effect.orDie(Effect.provideContext(recordingSigner([keys], calls), testCryptoContext())),
        );
        const { idToken, jwks, claims } = yield* run(
          Effect.gen(function* () {
            const jwt = yield* Jwt.JwtService;
            const access = yield* jwt.sign(user);
            const signedIdToken = yield* jwt.signIdToken({
              iss: config.issuer,
              sub: "user-1",
              aud: "rp",
            });

            return {
              access,
              idToken: signedIdToken,
              jwks: yield* jwt.getJwks,
              claims: yield* jwt.verify(access.token),
            };
          }),
          signer,
        );
        expect(calls).toEqual(["kms-1", "kms-1"]);
        expect(claims["sub"]).toBe("user-1");
        expect(jwks.keys).toEqual([
          { ...keys.key.publicKey, kid: "kms-1", alg: "ES384", use: "sig" },
        ]);
        // A relying party that has only the published JWKS verifies the id_token.
        const verified = yield* Effect.gen(function* () {
          const keySet = yield* JoseJwks.makeLocal(jwks);
          return yield* JoseJwt.verifyWithKeySet(Types.JsonObject, idToken.token, {
            typ: "JWT",
            algorithms: ["ES384"],
            issuer: config.issuer,
          }).pipe(Effect.provideService(JoseJwks.Jwks, keySet));
        }).pipe(Effect.provideContext(testCryptoContext()));
        expect(verified.protectedHeader.kid).toBe("kms-1");
      }),
  );

  it.effect("verifies a retired key's tokens only until they have expired", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const now = yield* DateTime.now;
        const old = yield* remoteKey("ES256", "old");
        const current = yield* remoteKey("ES256", "current");

        const recent = {
          ...old,
          key: { ...old.key, retiredAt: DateTime.subtract(now, { milliseconds: 1_000 }) },
        };
        const stale = {
          ...old,
          key: { ...old.key, retiredAt: DateTime.subtract(now, { milliseconds: 120_000 }) },
        };
        const jwksWith = (retired: typeof recent) =>
          Effect.gen(function* () {
            const signer = yield* Signer.fromPrivateKeys([current, retired]);
            const jwt = yield* Jwt.makeWithSigner(config).pipe(
              Effect.provideService(Signer.Signer, signer),
            );

            return Array.map((yield* jwt.getJwks).keys, (key) => key.kid);
          });
        return { recent: yield* jwksWith(recent), stale: yield* jwksWith(stale) };
      }).pipe(Effect.provideContext(testCryptoContext()));
      expect(result.recent).toEqual(["current", "old"]);
      expect(result.stale).toEqual(["current"]);
    }),
  );

  it.effect("reports a signer's refusal as a JwtError and its fault as an AuthError", () =>
    Effect.gen(function* () {
      const refused = yield* Effect.promise(() =>
        failuresOver(new Signer.SignerError({ message: "Key disabled" })),
      );
      expect(refused.sign).toBeInstanceOf(Jwt.JwtError);
      expect(refused.sign.message).toBe("Key disabled");
      expect(refused.sign.code).toBe("JWT_SIGNER_FAILED");
      expect(refused.rotate.message).toBe("Rotate keys in the KMS");
      const fault = yield* Effect.promise(() =>
        failuresOver(new Errors.AuthError({ message: "KMS unreachable" })),
      );
      expect(fault.sign).toBeInstanceOf(Errors.AuthError);
    }),
  );
});

/** A DER INTEGER holding the unsigned big-endian `bytes`. */
const derInteger = (bytes: Uint8Array) => {
  const trimmed = Array.dropWhile(bytes, (byte) => byte === 0);
  const padded = (trimmed[0] ?? 0) & 0x80 ? [0, ...trimmed] : trimmed;
  return [0x02, padded.length, ...padded];
};

/** `r || s` as a DER `ECDSA-Sig-Value`, the form a KMS answers. */
const toDer = (signature: Uint8Array): Uint8Array => {
  const half = signature.length / 2;
  const body = [
    ...derInteger(signature.subarray(0, half)),
    ...derInteger(signature.subarray(half)),
  ];
  return Uint8Array.from(
    body.length > 0x7f ? [0x30, 0x81, body.length, ...body] : [0x30, body.length, ...body],
  );
};

describe("ecdsaDerToJose", () => {
  it.each(["ES256", "ES384", "ES512"] as const)(
    "turns a KMS's DER %s signature into one JWS verifies",
    async (algorithm) => {
      const verified = await Effect.runPromise(
        Effect.gen(function* () {
          const { key, privateKey } = yield* remoteKey(algorithm, "kms");
          const kms = yield* Signer.fromPrivateKeys([{ key, privateKey }]);
          // The KMS signs and answers DER; the adapter converts.
          const adapter = Signer.Signer.of({
            ...kms,
            sign: (keyId, data) =>
              Effect.flatMap(kms.sign(keyId, data), (raw) =>
                Signer.ecdsaDerToJose(toDer(raw), algorithm),
              ),
          });
          const token = yield* Signer.signCompact(adapter, key, { sub: "user-1" });
          const keySet = yield* JoseJwks.makeLocal({ keys: [Signer.publicJwk(key)] });
          return yield* JoseJwt.verifyWithKeySet(Types.JsonObject, token, {
            algorithms: [algorithm],
          }).pipe(Effect.provideService(JoseJwks.Jwks, keySet));
        }).pipe(Effect.provideContext(testCryptoContext())),
      );
      expect(verified.claims["sub"]).toBe("user-1");
    },
  );

  it.effect("refuses what is not one DER signature at the curve's width", () =>
    Effect.gen(function* () {
      const bytes = new Uint8Array(32).fill(0x11);
      const valid = toDer(Uint8Array.from([...bytes, ...bytes]));
      const cases = [
        Uint8Array.from([0x31, ...valid.subarray(1)]),
        Uint8Array.from([...valid, 0x00]),
        valid.subarray(0, valid.length - 1),
        toDer(
          Uint8Array.from([...new Uint8Array(48).fill(0x11), ...new Uint8Array(48).fill(0x11)]),
        ),
      ];
      const results = yield* Effect.forEach(
        cases,
        (der) => Effect.result(Signer.ecdsaDerToJose(der, "ES256")),
        {
          concurrency: 1,
        },
      );
      expect(results.map((result) => Result.isFailure(result))).toEqual([true, true, true, true]);
      const refusedAlgorithm = yield* Effect.result(Signer.ecdsaDerToJose(valid, "EdDSA"));
      expectFailTagResult(refusedAlgorithm, "SignerError");
    }),
  );
});
