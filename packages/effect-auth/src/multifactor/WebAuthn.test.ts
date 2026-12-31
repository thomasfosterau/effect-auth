import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Struct from "effect/Struct";
import {
  type AuthenticateAttempt,
  Hooks,
  makePlugin,
  type MultiFactorChangeEvent,
} from "../Hooks.ts";
import { authenticateGate } from "../testing/AuthenticateGate.ts";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { Digest, Signature } from "effect/crypto";
import * as Cipher from "../Cipher.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { memoryCredentialStore } from "../testing/MemoryStores.ts";
import * as CryptoProfile from "../CryptoProfile.ts";
import {
  applyCredentialUse,
  base64UrlDecode,
  ChallengeStore,
  CredentialStore,
} from "./WebAuthn.ts";
import * as WebAuthn from "./WebAuthn.ts";
import type {
  WebAuthnChallenge,
  WebAuthnCredential,
  WebAuthnCredentialUse,
  WebAuthnConfig,
  WebAuthnUser,
  RegistrationResponse,
} from "./WebAuthn.ts";
import {
  ChallengeNotFoundError,
  ChallengeExpiredError,
  WebAuthnVerificationError,
  CredentialNotFoundError,
  AuthError,
  PasskeyLimitError,
} from "../Errors.ts";
import * as Metric from "effect/Metric";
import * as Obs from "../Observability.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { expectFailTagResult } from "../testing/ResultAssertions.ts";

// Mock implementations for testing
const mockChallengeStore = {
  challenges: MutableHashMap.empty<string, WebAuthnChallenge>(),

  create: (challenge: WebAuthnChallenge) =>
    Effect.sync(() => {
      const key = Buffer.from(challenge.challenge).toString("hex");
      MutableHashMap.set(mockChallengeStore.challenges, key, challenge);
      return challenge;
    }),

  get: (challenge: Uint8Array) =>
    Effect.sync(() => {
      const key = Buffer.from(challenge).toString("hex");
      return MutableHashMap.get(mockChallengeStore.challenges, key);
    }),

  delete: (challenge: Uint8Array) =>
    Effect.sync(() => {
      const key = Buffer.from(challenge).toString("hex");
      MutableHashMap.remove(mockChallengeStore.challenges, key);
    }),

  consume: (challenge: Uint8Array) =>
    Effect.sync(() => {
      const key = Buffer.from(challenge).toString("hex");
      const found = MutableHashMap.get(mockChallengeStore.challenges, key);
      MutableHashMap.remove(mockChallengeStore.challenges, key);
      return found;
    }),
};

const mockCredentialStore = {
  credentials: MutableHashMap.empty<string, WebAuthnCredential>(),

  create: (credential: WebAuthnCredential) =>
    Effect.sync(() => {
      MutableHashMap.set(mockCredentialStore.credentials, credential.id, credential);
      return credential;
    }),

  get: (credentialId: string) =>
    Effect.sync(() => MutableHashMap.get(mockCredentialStore.credentials, credentialId)),

  getByCredentialId: (credentialId: string) =>
    Effect.sync(() => MutableHashMap.get(mockCredentialStore.credentials, credentialId)),

  update: (credential: WebAuthnCredential) =>
    Effect.sync(() => {
      MutableHashMap.set(mockCredentialStore.credentials, credential.id, credential);
      return credential;
    }),

  rename: (credentialId: string, name: string) =>
    memoryCredentialStore(mockCredentialStore.credentials).rename(credentialId, name),

  recordAuthentication: (credentialId: string, use: WebAuthnCredentialUse) =>
    Effect.sync(() =>
      Option.flatMap(MutableHashMap.get(mockCredentialStore.credentials, credentialId), (stored) =>
        Option.map(applyCredentialUse(stored, use), (updated) => {
          MutableHashMap.set(mockCredentialStore.credentials, credentialId, updated);
          return updated;
        }),
      ),
    ),

  delete: (credentialId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(mockCredentialStore.credentials, credentialId);
    }),

  listByUserId: (userId: string) =>
    Effect.sync(() => {
      const credentials = globalThis.Array.from(
        MutableHashMap.values(mockCredentialStore.credentials),
      ).filter((webAuthnCredential) => webAuthnCredential.userId === userId);
      return credentials;
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      globalThis.Array.from(MutableHashMap.values(mockCredentialStore.credentials))
        .filter((webAuthnCredential) => webAuthnCredential.userId === userId)
        .forEach(
          (webAuthnCredential) =>
            void MutableHashMap.remove(mockCredentialStore.credentials, webAuthnCredential.id),
        );
    }),
};

const config: WebAuthnConfig = {
  relyingPartyId: "example.com",
  relyingPartyName: "Example Corp",
  expectedOrigin: "https://example.com",
  challengeExpiresIn: "5 minutes",
};

const testUser: WebAuthnUser = {
  id: "user-123",
  name: "test@example.com",
  displayName: "Test User",
};

// `Digest.layerWebCrypto` builds synchronously, from the `WebCrypto` reference.
const platformDigest = Effect.runSync(
  Effect.provide(Effect.service(Digest.Digest), Digest.layerWebCrypto),
);

/** The `Hooks` a layer builds, as a value to put in a `Context`. */
const hooksOf = (layer: Layer.Layer<Hooks>): typeof Hooks.Service =>
  Effect.runSync(Effect.provide(Hooks, layer));

/** The stores and crypto every test uses, with `hooks` (no plugins by default). */
const dependenciesWith = (hooks: typeof Hooks.Service) =>
  Context.merge(
    Context.merge(
      Context.make(ChallengeStore, mockChallengeStore),
      Context.make(CredentialStore, mockCredentialStore),
    ),
    Context.merge(
      Context.merge(PlatformCrypto.context(), Context.make(Digest.Digest, platformDigest)),
      Context.make(Hooks, hooks),
    ),
  );

const dependencies = dependenciesWith(hooksOf(Hooks.Default));

/** ML-DSA needs Node 24.7 or later; on an older runtime its cases are skipped. */
const mlDsaAvailable = await Effect.runPromise(
  PlatformCrypto.provide(Cipher.supportsMlDsa("ML-DSA-65")),
);

describe("WebAuthn Service", () => {
  beforeEach(() => {
    // Clear mocks before each test
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("should generate a registration challenge", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const result = yield* service.generateRegistrationChallenge(testUser);

        expect(result.challenge).toBeInstanceOf(Uint8Array);
        expect(result.challenge.length).toBe(32); // 256 bits
        expect(DateTime.toEpochMillis(result.expiresAt)).toBeGreaterThan(
          yield* Clock.currentTimeMillis,
        );

        // Verify challenge was stored
        expect(MutableHashMap.size(mockChallengeStore.challenges)).toBe(1);
      }),
      dependencies,
    ),
  );

  it.effect("should generate unique challenges", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const result1 = yield* service.generateRegistrationChallenge(testUser);
        const result2 = yield* service.generateRegistrationChallenge(testUser);

        expect(result1.challenge).not.toEqual(result2.challenge);
        expect(MutableHashMap.size(mockChallengeStore.challenges)).toBe(2);
      }),
      dependencies,
    ),
  );

  it.effect("should generate an authentication challenge", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const result = yield* service.generateAuthenticationChallenge(testUser.id);

        expect(result.challenge).toBeInstanceOf(Uint8Array);
        expect(result.challenge.length).toBe(32);
        expect(DateTime.toEpochMillis(result.expiresAt)).toBeGreaterThan(
          yield* Clock.currentTimeMillis,
        );

        // Verify challenge was stored with userId
        const stored = globalThis.Array.from(
          MutableHashMap.values(mockChallengeStore.challenges),
        )[0];
        assert(stored !== undefined);
        expect(stored.userId).toBe(testUser.id);
      }),
      dependencies,
    ),
  );

  it.effect("should generate a usernameless authentication challenge (no userId)", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const result = yield* service.generateAuthenticationChallenge();

        expect(result.challenge).toBeInstanceOf(Uint8Array);
        expect(result.challenge.length).toBe(32);

        // Verify challenge was stored WITHOUT userId
        const stored = globalThis.Array.from(
          MutableHashMap.values(mockChallengeStore.challenges),
        )[0];
        assert(stored !== undefined);
        expect(stored.userId).toBeUndefined();
      }),
      dependencies,
    ),
  );

  it.effect("should fail to verify with expired challenge", () =>
    Effect.gen(function* () {
      const expiredConfig: WebAuthnConfig = {
        ...config,
        challengeExpiresIn: "1 millis", // Expired by the time it is verified
      };

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(expiredConfig);
          const { challenge } = yield* service.generateRegistrationChallenge(testUser);
          yield* TestClock.adjust("10 millis");

          // Try to verify with expired challenge
          const mockResponse: RegistrationResponse = {
            credentialId: globalThis.crypto.getRandomValues(new Uint8Array(16)),
            attestationObject: new Uint8Array([]),
            clientDataJSON: new Uint8Array([]),
          };

          yield* service.verifyRegistration(testUser.id, challenge, mockResponse);
        }),
        dependencies,
      ).pipe(Effect.flip);

      expect(result).toBeInstanceOf(ChallengeExpiredError);
    }),
  );

  it.effect("should fail to verify with non-existent challenge", () =>
    Effect.gen(function* () {
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const fakeChallenge = globalThis.crypto.getRandomValues(new Uint8Array(32));

          const mockResponse: RegistrationResponse = {
            credentialId: globalThis.crypto.getRandomValues(new Uint8Array(16)),
            attestationObject: new Uint8Array([]),
            clientDataJSON: new Uint8Array([]),
          };

          yield* service.verifyRegistration(testUser.id, fakeChallenge, mockResponse);
        }),
        dependencies,
      ).pipe(Effect.flip);

      expect(result).toBeInstanceOf(ChallengeNotFoundError);
    }),
  );

  it("should handle base64url encoding/decoding", () => {
    const original = new Uint8Array([1, 2, 3, 4, 5, 255, 254, 253]);
    const encoded = Buffer.from(original)
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=/g, "");

    const decoded = base64UrlDecode(encoded);
    expect(decoded).toEqual(original);
  });

  it.effect("should handle challenge cleanup after expiration", () =>
    Effect.gen(function* () {
      const expiredConfig: WebAuthnConfig = {
        ...config,
        challengeExpiresIn: "1 millis",
      };

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(expiredConfig);
          const { challenge } = yield* service.generateRegistrationChallenge(testUser);
          yield* TestClock.adjust("10 millis");

          expect(MutableHashMap.size(mockChallengeStore.challenges)).toBe(1);

          // Try to verify with expired challenge - should fail
          const mockResponse: RegistrationResponse = {
            credentialId: globalThis.crypto.getRandomValues(new Uint8Array(16)),
            attestationObject: new Uint8Array([]),
            clientDataJSON: new Uint8Array([]),
          };

          // Expect this to fail with ChallengeExpiredError
          const result = yield* Effect.flip(
            service.verifyRegistration(testUser.id, challenge, mockResponse),
          );

          expect(result).toBeInstanceOf(ChallengeExpiredError);
          // Challenge should be deleted after expiration check
          expect(MutableHashMap.size(mockChallengeStore.challenges)).toBe(0);
        }),
        dependencies,
      );
    }),
  );

  it.effect("should store credential with correct user ID", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        yield* service.generateRegistrationChallenge(testUser);

        // Create a mock credential
        const mockCredential: WebAuthnCredential = {
          id: "test-credential-id",
          userId: testUser.id,
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7, // ES256
          counter: 0,
          createdAt: yield* DateTime.now,
        };

        yield* mockCredentialStore.create(mockCredential);

        const stored = yield* mockCredentialStore.get("test-credential-id");
        expect(Option.getOrUndefined(stored)?.userId).toBe(testUser.id);
      }),
      dependencies,
    ),
  );

  it.effect("should support multiple credentials per user", () =>
    Effect.provide(
      Effect.gen(function* () {
        const credentials: WebAuthnCredential[] = [
          {
            id: "cred-1",
            userId: testUser.id,
            publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
            algorithm: -7,
            counter: 0,
            createdAt: yield* DateTime.now,
          },
          {
            id: "cred-2",
            userId: testUser.id,
            publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
            algorithm: -7,
            counter: 0,
            createdAt: yield* DateTime.now,
          },
        ];

        yield* Effect.forEach(credentials, (cred) => mockCredentialStore.create(cred), {
          concurrency: 1,
          discard: true,
        });

        const userCredentials = yield* mockCredentialStore.listByUserId(testUser.id);
        expect(userCredentials.length).toBe(2);
      }),
      dependencies,
    ),
  );

  it.effect("should update credential counter", () =>
    Effect.provide(
      Effect.gen(function* () {
        const mockCredential: WebAuthnCredential = {
          id: "test-cred",
          userId: testUser.id,
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7,
          counter: 5,
          createdAt: yield* DateTime.now,
        };

        yield* mockCredentialStore.create(mockCredential);

        const updated = { ...mockCredential, counter: 6 };
        yield* mockCredentialStore.update(updated);

        const retrieved = yield* mockCredentialStore.get("test-cred");
        expect(Option.getOrUndefined(retrieved)?.counter).toBe(6);
      }),
      dependencies,
    ),
  );

  it.effect("advertises ML-DSA ahead of ES256, RS256 and EdDSA in the registration challenge", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const result = yield* service.generateRegistrationChallenge(testUser);
        expect(result.pubKeyCredParams.map((pubKeyCredParam) => pubKeyCredParam.alg)).toEqual(
          mlDsaAvailable ? [-49, -48, -50, -7, -257, -8] : [-7, -257, -8],
        );
        expect(result.authenticatorSelection).toEqual({
          residentKey: "required",
          requireResidentKey: true,
          userVerification: "required",
        });
        expect(result.extensions).toEqual({
          credentialProtectionPolicy: "userVerificationRequired",
          enforceCredentialProtectionPolicy: false,
        });
        expect(result.excludeCredentials).toEqual([]);
        expect(result.attestation).toBe("none");
      }),
      dependencies,
    ),
  );

  // Attestation statements are never verified, so asking for one is refused
  // at build rather than implying a guarantee.
  it.for(["indirect", "direct", "enterprise"] as const)(
    "dies at build with WebAuthnConfigError for attestation %s",
    async (attestation) => {
      const exit = await Effect.runPromiseExit(
        Effect.provide(WebAuthn.make({ ...config, attestation }), dependencies),
      );
      assert(Exit.isFailure(exit));
      const defect = Cause.squash(exit.cause);
      assert(defect instanceof WebAuthn.WebAuthnConfigError);
      expect(defect.message).toContain(attestation);
    },
  );

  it.effect("accepts attestation none", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(WebAuthn.make({ ...config, attestation: "none" }), dependencies),
      );
      expect(Exit.isSuccess(exit)).toBe(true);
    }),
  );

  // --- Credential management tests ------------------------------------------

  it.effect("listCredentials returns all passkeys for a user", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);

        // Pre-populate two credentials for testUser and one for another user.
        const cred1: WebAuthnCredential = {
          id: "cred-a",
          userId: testUser.id,
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7,
          counter: 0,
          createdAt: yield* DateTime.now,
        };
        const cred2: WebAuthnCredential = {
          id: "cred-b",
          userId: testUser.id,
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7,
          counter: 0,
          createdAt: yield* DateTime.now,
        };
        const other: WebAuthnCredential = {
          id: "cred-c",
          userId: "other-user",
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7,
          counter: 0,
          createdAt: yield* DateTime.now,
        };
        yield* mockCredentialStore.create(cred1);
        yield* mockCredentialStore.create(cred2);
        yield* mockCredentialStore.create(other);

        const list = yield* service.listCredentials(testUser.id);
        expect(list.length).toBe(2);
        expect(
          Array.sort(
            list.map((webAuthnCredential) => webAuthnCredential.id),
            Order.String,
          ),
        ).toEqual(["cred-a", "cred-b"]);
      }),
      dependencies,
    ),
  );

  it.effect("deleteCredential removes the passkey when the owner calls it", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const cred: WebAuthnCredential = {
          id: "del-cred",
          userId: testUser.id,
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7,
          counter: 0,
          createdAt: yield* DateTime.now,
        };
        yield* mockCredentialStore.create(cred);

        yield* service.deleteCredential(testUser.id, cred.id);

        const after = yield* mockCredentialStore.get(cred.id);
        expect(Option.isNone(after)).toBe(true);
      }),
      dependencies,
    ),
  );

  it.effect("deleteCredential fails with CredentialNotFoundError for an unknown id", () =>
    Effect.gen(function* () {
      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          return yield* Effect.flip(service.deleteCredential(testUser.id, "nonexistent"));
        }),
        dependencies,
      );
      expect(err).toBeInstanceOf(CredentialNotFoundError);
    }),
  );

  it.effect("deleteCredential fails with AuthError when another user tries to delete", () =>
    Effect.gen(function* () {
      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const cred: WebAuthnCredential = {
            id: "other-owned",
            userId: "owner-user",
            publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
            algorithm: -7,
            counter: 0,
            createdAt: yield* DateTime.now,
          };
          yield* mockCredentialStore.create(cred);

          return yield* Effect.flip(service.deleteCredential(testUser.id, cred.id));
        }),
        dependencies,
      );
      expect(err).toBeInstanceOf(AuthError);
    }),
  );

  it.effect("renameCredential updates the name when the owner calls it", () =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(config);
        const cred: WebAuthnCredential = {
          id: "rename-cred",
          userId: testUser.id,
          publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
          algorithm: -7,
          counter: 0,
          createdAt: yield* DateTime.now,
        };
        yield* mockCredentialStore.create(cred);

        const updated = yield* service.renameCredential(testUser.id, cred.id, "My YubiKey");
        expect(updated.name).toBe("My YubiKey");

        const stored = yield* mockCredentialStore.get(cred.id);
        expect(Option.getOrUndefined(stored)?.name).toBe("My YubiKey");
      }),
      dependencies,
    ),
  );

  it.effect("renameCredential keeps a sign-in recorded after it read the passkey", () =>
    Effect.gen(function* () {
      const credentials = MutableHashMap.empty<string, WebAuthnCredential>();
      const memory = memoryCredentialStore(credentials);
      const use = { counter: 9, backupEligible: true, backupState: true };
      const store: typeof CredentialStore.Service = {
        ...memory,
        get: (id) => Effect.tap(memory.get(id), () => memory.recordAuthentication(id, use)),
      };
      yield* memory.create({
        id: "rename-race",
        userId: testUser.id,
        publicKey: new Uint8Array(65),
        algorithm: -7,
        counter: 4,
        createdAt: yield* DateTime.now,
      });
      const service = yield* WebAuthn.make(config).pipe(
        Effect.provide(Context.merge(dependencies, Context.make(CredentialStore, store))),
      );
      const renamed = yield* service.renameCredential(testUser.id, "rename-race", "Laptop");
      expect(renamed).toMatchObject({ name: "Laptop", ...use });
    }),
  );

  it.effect("renameCredential fails with AuthError when another user tries to rename", () =>
    Effect.gen(function* () {
      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const cred: WebAuthnCredential = {
            id: "rename-protected",
            userId: "owner-user",
            publicKey: globalThis.crypto.getRandomValues(new Uint8Array(65)),
            algorithm: -7,
            counter: 0,
            createdAt: yield* DateTime.now,
          };
          yield* mockCredentialStore.create(cred);

          return yield* Effect.flip(service.renameCredential(testUser.id, cred.id, "Hijacked"));
        }),
        dependencies,
      );
      expect(err).toBeInstanceOf(AuthError);
    }),
  );
});

// --- Multi-algorithm registration + authentication round trips ---------------

/** Minimal deterministic CBOR encoder (enough for COSE keys + attestation). */
const cborHead = (major: number, count: number): number[] => {
  const type = major << 5;
  if (count < 24) return [type | count];
  if (count < 256) return [type | 24, count];
  if (count < 65536) return [type | 25, (count >> 8) & 0xff, count & 0xff];
  return [
    type | 26,
    (count >>> 24) & 0xff,
    (count >>> 16) & 0xff,
    (count >>> 8) & 0xff,
    count & 0xff,
  ];
};
const cborUint = (count: number): number[] => cborHead(0, count);
const cborNegInt = (count: number): number[] => cborHead(1, -1 - count);
const cborBytes = (bytes: Uint8Array): number[] => [...cborHead(2, bytes.length), ...bytes];
const cborText = (text: string): number[] => {
  const buffer = Buffer.from(text, "utf8");
  return [...cborHead(3, buffer.length), ...buffer];
};
const cborMap = (entries: ReadonlyArray<readonly [number[], number[]]>): number[] => {
  return [
    ...cborHead(5, entries.length),
    ...Array.flatMap(entries, ([key, value]) => [...key, ...value]),
  ];
};

const concatBytes = (...arrays: Uint8Array[]): Uint8Array => {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const out = new Uint8Array(total);
  Array.reduce(arrays, 0, (offset, array) => {
    out.set(array, offset);
    return offset + array.length;
  });
  return out;
};

type MlDsaAlg = -48 | -49 | -50;
type Alg = -7 | -257 | -8 | MlDsaAlg;

const ML_DSA_NAMES = { [-48]: "ML-DSA-44", [-49]: "ML-DSA-65", [-50]: "ML-DSA-87" } as const;
const ML_DSA_PUBLIC_KEY_BYTES = { [-48]: 1312, [-49]: 1952, [-50]: 2592 } as const;

const isMlDsa = (alg: Alg): alg is MlDsaAlg => alg === -48 || alg === -49 || alg === -50;

const keyGenParams = (alg: Alg) =>
  isMlDsa(alg)
    ? { name: ML_DSA_NAMES[alg] }
    : alg === -7
      ? { name: "ECDSA", namedCurve: "P-256" }
      : alg === -257
        ? {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          }
        : { name: "Ed25519" };

// The public JWK members each key type exports.
const Ec2Jwk = Schema.Struct({ x: Schema.String, y: Schema.String });
const RsaJwk = Schema.Struct({ n: Schema.String, e: Schema.String });
const OkpJwk = Schema.Struct({ x: Schema.String });

/**
 * Generate a keypair and its COSE-key CBOR bytes for the given algorithm.
 * `algorithmLabel` overrides the advertised COSE `alg` value, for tests that
 * need a key labelled with an algorithm effect-auth does not support, and
 * `curve` the advertised EC2 `crv` (P-256, 1, by default).
 */
const buildKey = async (
  alg: Alg,
  algorithmLabel: number = alg,
  curve = 1,
): Promise<{ privateKey: CryptoKey; cose: number[] }> => {
  const keyPair = await globalThis.crypto.subtle.generateKey(keyGenParams(alg), true, [
    "sign",
    "verify",
  ]);
  // Every algorithm `keyGenParams` names is asymmetric, so the result is a pair.
  assert("privateKey" in keyPair, `${alg} generates a key pair`);
  const { publicKey, privateKey } = keyPair;

  if (isMlDsa(alg)) {
    // The SPKI of an ML-DSA key ends with the raw FIPS 204 public key.
    const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", publicKey));
    const pub = spki.slice(-ML_DSA_PUBLIC_KEY_BYTES[alg]);
    return {
      privateKey,
      cose: cborMap([
        [cborUint(1), cborUint(7)],
        [cborUint(3), cborNegInt(algorithmLabel)],
        [cborNegInt(-1), cborBytes(pub)],
      ]),
    };
  }
  if (alg === -7) {
    const jwk = Schema.decodeUnknownSync(Ec2Jwk)(
      await globalThis.crypto.subtle.exportKey("jwk", publicKey),
    );
    const firstBytes = new Uint8Array(Buffer.from(jwk.x, "base64url"));
    const secondBytes = new Uint8Array(Buffer.from(jwk.y, "base64url"));
    return {
      privateKey,
      cose: cborMap([
        [cborUint(1), cborUint(2)],
        [cborUint(3), cborNegInt(algorithmLabel)],
        [cborNegInt(-1), cborUint(curve)],
        [cborNegInt(-2), cborBytes(firstBytes)],
        [cborNegInt(-3), cborBytes(secondBytes)],
      ]),
    };
  }
  if (alg === -257) {
    const jwk = Schema.decodeUnknownSync(RsaJwk)(
      await globalThis.crypto.subtle.exportKey("jwk", publicKey),
    );
    const firstBytes = new Uint8Array(Buffer.from(jwk.n, "base64url"));
    const secondBytes = new Uint8Array(Buffer.from(jwk.e, "base64url"));
    return {
      privateKey,
      cose: cborMap([
        [cborUint(1), cborUint(3)],
        [cborUint(3), cborNegInt(algorithmLabel)],
        [cborNegInt(-1), cborBytes(firstBytes)],
        [cborNegInt(-2), cborBytes(secondBytes)],
      ]),
    };
  }
  const jwk = Schema.decodeUnknownSync(OkpJwk)(
    await globalThis.crypto.subtle.exportKey("jwk", publicKey),
  );
  const bytes = new Uint8Array(Buffer.from(jwk.x, "base64url"));
  return {
    privateKey,
    cose: cborMap([
      [cborUint(1), cborUint(1)],
      [cborUint(3), cborNegInt(algorithmLabel)],
      [cborNegInt(-1), cborUint(6)],
      [cborNegInt(-2), cborBytes(bytes)],
    ]),
  };
};

/** SHA-256 of the relying party id, memoized since it never changes. */
let rpIdHashCache = Option.none<Uint8Array>();
const getRpIdHash = async (): Promise<Uint8Array> => {
  if (Option.isSome(rpIdHashCache)) return rpIdHashCache.value;
  const hash = new Uint8Array(
    await globalThis.crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(config.relyingPartyId),
    ),
  );
  rpIdHashCache = Option.some(hash);
  return hash;
};

/** `signAssertion` rejected; a test-setup failure, surfaced as a defect. */
class SignAssertionError extends Schema.TaggedError<
  SignAssertionError,
  { readonly brand: unique symbol }
>()("SignAssertionError", {
  cause: Schema.Unknown,
}) {}

const encodeClientDataJSON = Schema.encodeSync(
  Schema.fromJsonString(
    Schema.Struct({
      type: Schema.String,
      challenge: Schema.String,
      origin: Schema.String,
      crossOrigin: Schema.optional(Schema.Boolean),
    }),
  ),
);

const clientDataJSON = (
  type: "webauthn.create" | "webauthn.get",
  challenge: Uint8Array,
  crossOrigin?: boolean,
  origin = "https://example.com",
): Uint8Array =>
  new Uint8Array(
    Buffer.from(
      encodeClientDataJSON({
        type,
        challenge: Buffer.from(challenge).toString("base64url"),
        origin,
        ...definedKeys({ crossOrigin }),
      }),
      "utf8",
    ),
  );

/** Authenticator-data flag bits (WebAuthn §6.1). */
const UP = 0x01;
const UV = 0x04;
const BE = 0x08;
const BS = 0x10;
const AT = 0x40;

/**
 * Assemble a `none`-format attestation object embedding the COSE key, with the
 * authenticator-data `flags` (UP | UV | AT by default).
 */
const attestationObject = async (
  cose: number[],
  credentialId: Uint8Array,
  flags = UP | UV | AT,
  aaguid = new Uint8Array(16),
): Promise<Uint8Array> => {
  const acd = concatBytes(
    aaguid,
    new Uint8Array([(credentialId.length >> 8) & 0xff, credentialId.length & 0xff]),
    credentialId,
    new Uint8Array(cose),
  );
  const authData = concatBytes(
    await getRpIdHash(),
    new Uint8Array([flags]),
    new Uint8Array([0, 0, 0, 0]), // counter 0
    acd,
  );
  return new Uint8Array(
    cborMap([
      [cborText("fmt"), cborText("none")],
      [cborText("attStmt"), cborMap([])],
      [cborText("authData"), cborBytes(authData)],
    ]),
  );
};

const signCounter = (counter: number): Uint8Array =>
  new Uint8Array([
    (counter >>> 24) & 0xff,
    (counter >>> 16) & 0xff,
    (counter >>> 8) & 0xff,
    counter & 0xff,
  ]);

/**
 * DER-encode an unsigned big-endian integer (adds a leading 0x00 if the high
 * bit is set, so it isn't misread as negative).
 */
const derInteger = (bytes: Uint8Array): Uint8Array => {
  const firstNonZero = bytes.findIndex((byte) => byte !== 0);
  const start = Math.max(0, firstNonZero === -1 ? bytes.length - 1 : firstNonZero);
  const trimmed = bytes.subarray(start);
  const needsPad = ((trimmed[0] ?? 0) & 0x80) !== 0;
  const content = needsPad ? concatBytes(new Uint8Array([0]), trimmed) : trimmed;
  return concatBytes(new Uint8Array([0x02, content.length]), content);
};

/**
 * Real WebAuthn authenticators emit DER-encoded ECDSA signatures (which is
 * what `WebAuthn.ts` verifies against). Web Crypto's ECDSA `sign` emits raw
 * IEEE-P1363 `r || s`, so convert P-256 signatures (64 bytes: r[32] || s[32]).
 */
const p1363ToDer = (signature: Uint8Array): Uint8Array => {
  const firstBytes = derInteger(signature.subarray(0, 32));
  const secondBytes = derInteger(signature.subarray(32, 64));
  const body = concatBytes(firstBytes, secondBytes);
  return concatBytes(new Uint8Array([0x30, body.length]), body);
};

const signAssertion = async (
  alg: Alg,
  privateKey: CryptoKey,
  authenticatorData: Uint8Array,
  clientData: Uint8Array,
): Promise<Uint8Array> => {
  const clientDataHash = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new Uint8Array(clientData),
  );
  const message = concatBytes(authenticatorData, new Uint8Array(clientDataHash));
  // ES256/RS256 hash with SHA-256; Ed25519 and ML-DSA hash internally.
  const signature = await globalThis.crypto.subtle.sign(
    isMlDsa(alg)
      ? ML_DSA_NAMES[alg]
      : alg === -8
        ? "Ed25519"
        : alg === -7
          ? { name: "ECDSA", hash: "SHA-256" }
          : "RSASSA-PKCS1-v1_5",
    privateKey,
    new Uint8Array(message),
  );
  // ES256 (Web Crypto emits raw r||s; authenticators/WebAuthn.ts expect DER).
  return alg === -7 ? p1363ToDer(new Uint8Array(signature)) : new Uint8Array(signature);
};

describe.each<{ name: string; alg: Alg }>([
  { name: "ES256", alg: -7 },
  { name: "RS256", alg: -257 },
  { name: "EdDSA", alg: -8 },
  ...(mlDsaAvailable
    ? ([
        { name: "ML-DSA-44", alg: -48 },
        { name: "ML-DSA-65", alg: -49 },
        { name: "ML-DSA-87", alg: -50 },
      ] as const)
    : []),
])("WebAuthn $name round trip", ({ alg }) => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("registers a credential and verifies an assertion", () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(alg));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));
      const rpIdHash = yield* Effect.promise(() => getRpIdHash());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);

          // Registration.
          const reg = yield* service.generateRegistrationChallenge(testUser);
          const registration = yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });
          expect(registration.credential.algorithm).toBe(alg);
          expect(registration.userVerified).toBe(true);

          // Authentication with a fresh (incremented) counter.
          const auth = yield* service.generateAuthenticationChallenge(testUser.id);
          const authenticatorData = concatBytes(rpIdHash, new Uint8Array([0x05]), signCounter(1));
          const clientData = clientDataJSON("webauthn.get", auth.challenge);
          const signature = yield* Effect.tryPromise({
            try: () => signAssertion(alg, privateKey, authenticatorData, clientData),
            catch: (cause) => new SignAssertionError({ cause }),
          }).pipe(Effect.orDie);
          const result = yield* service.verifyAuthentication(auth.challenge, {
            credentialId,
            authenticatorData,
            clientDataJSON: clientData,
            signature,
          });

          expect(result.newCounter).toBe(1);
          return result;
        }),
        dependencies,
      );
    }),
  );

  it.effect("rejects an assertion signed by the wrong key", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(alg));
      const wrong = yield* Effect.promise(() => buildKey(alg));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));
      const rpIdHash = yield* Effect.promise(() => getRpIdHash());

      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const reg = yield* service.generateRegistrationChallenge(testUser);
          yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });

          const auth = yield* service.generateAuthenticationChallenge(testUser.id);
          const authenticatorData = concatBytes(rpIdHash, new Uint8Array([0x05]), signCounter(1));
          const clientData = clientDataJSON("webauthn.get", auth.challenge);
          // Sign with an unrelated private key.
          const signature = yield* Effect.tryPromise({
            try: () => signAssertion(alg, wrong.privateKey, authenticatorData, clientData),
            catch: (cause) => new SignAssertionError({ cause }),
          }).pipe(Effect.orDie);
          return yield* Effect.flip(
            service.verifyAuthentication(auth.challenge, {
              credentialId,
              authenticatorData,
              clientDataJSON: clientData,
              signature,
            }),
          );
        }),
        dependencies,
      );
      expect(err).toBeInstanceOf(WebAuthnVerificationError);
    }),
  );

  it.effect("completes a usernameless (discoverable) register+login round trip", () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(alg));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));
      const rpIdHash = yield* Effect.promise(() => getRpIdHash());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);

          // Registration (bound challenge — userId known at registration time).
          const reg = yield* service.generateRegistrationChallenge(testUser);
          const registration = yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });
          expect(registration.credential.userId).toBe(testUser.id);

          // Usernameless authentication — no userId passed.
          const auth = yield* service.generateAuthenticationChallenge();
          const storedChallenge = globalThis.Array.from(
            MutableHashMap.values(mockChallengeStore.challenges),
          )[0];
          expect(storedChallenge?.userId).toBeUndefined();

          const authenticatorData = concatBytes(rpIdHash, new Uint8Array([0x05]), signCounter(1));
          const clientData = clientDataJSON("webauthn.get", auth.challenge);
          const signature = yield* Effect.tryPromise({
            try: () => signAssertion(alg, privateKey, authenticatorData, clientData),
            catch: (cause) => new SignAssertionError({ cause }),
          }).pipe(Effect.orDie);
          const result = yield* service.verifyAuthentication(auth.challenge, {
            credentialId,
            authenticatorData,
            clientDataJSON: clientData,
            signature,
          });

          // The service resolves the user from the stored credential.
          expect(result.credential.userId).toBe(testUser.id);
          expect(result.newCounter).toBe(1);
        }),
        dependencies,
      );
    }),
  );

  it.effect("rejects a usernameless assertion when the credential is from a different user", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(alg));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));
      const rpIdHash = yield* Effect.promise(() => getRpIdHash());
      const otherKey = yield* Effect.promise(() => buildKey(alg));

      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);

          // Register under testUser, then try a bound challenge for a DIFFERENT user.
          const reg = yield* service.generateRegistrationChallenge(testUser);
          yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });

          // Bound challenge for a different user.
          const auth = yield* service.generateAuthenticationChallenge("other-user-999");
          const authenticatorData = concatBytes(rpIdHash, new Uint8Array([0x05]), signCounter(1));
          const clientData = clientDataJSON("webauthn.get", auth.challenge);
          const signature = yield* Effect.tryPromise({
            try: () => signAssertion(alg, otherKey.privateKey, authenticatorData, clientData),
            catch: (cause) => new SignAssertionError({ cause }),
          }).pipe(Effect.orDie);
          return yield* Effect.flip(
            service.verifyAuthentication(auth.challenge, {
              credentialId,
              authenticatorData,
              clientDataJSON: clientData,
              signature,
            }),
          );
        }),
        dependencies,
      );
      expect(err).toBeInstanceOf(WebAuthnVerificationError);
    }),
  );
});

/** Register `cose` under `make(serviceConfig)` and return the refusal. */
const refusedRegistration = async (cose: number[], serviceConfig: WebAuthnConfig) => {
  const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
  const attestationObj = await attestationObject(cose, credentialId);
  return Effect.runPromise(
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make(serviceConfig);
        const reg = yield* service.generateRegistrationChallenge(testUser);
        return yield* Effect.flip(
          service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          }),
        );
      }),
      dependencies,
    ),
  );
};

describe("WebAuthn algorithm support", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("rejects registration of a credential using an unsupported COSE algorithm", () =>
    Effect.gen(function* () {
      // A P-256 key advertised as ES384 (-35), which effect-auth does not support.
      const { cose } = yield* Effect.promise(() => buildKey(-7, -35));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
        dependencies,
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toContain("Unsupported algorithm: -35");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );

  it.skipIf(!mlDsaAvailable)(
    "offers and accepts only the classical algorithms when postQuantum is off",
    async () => {
      const offered = await Effect.runPromise(
        Effect.provide(
          Effect.map(
            Effect.flatMap(WebAuthn.make({ ...config, postQuantum: false }), (service) =>
              service.generateRegistrationChallenge(testUser),
            ),
            (challenge) => challenge.pubKeyCredParams.map((pubKeyCredParam) => pubKeyCredParam.alg),
          ),
          dependencies,
        ),
      );
      expect(offered).toEqual([-7, -257, -8]);
      const { cose } = await buildKey(-49);
      const err = await refusedRegistration(cose, { ...config, postQuantum: false });
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toContain("Unsupported algorithm: -49");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    },
  );

  it.effect("offers only the classical algorithms on a runtime that cannot verify ML-DSA", () =>
    Effect.gen(function* () {
      const signer = Context.get(PlatformCrypto.context(), Signature.Signature);
      const offered = yield* WebAuthn.offeredCoseAlgorithms({}).pipe(
        Effect.provideService(Signature.Signature, {
          ...signer,
          verify: () => Effect.succeed(false),
        }),
      );
      expect(offered).toEqual([-7, -257, -8]);
    }),
  );

  it.skipIf(!mlDsaAvailable)(
    "refuses an ML-DSA key whose size does not match its algorithm",
    async () => {
      // An ML-DSA-44 public key (1312 bytes) labelled ML-DSA-65 (1952 bytes).
      const { cose } = await buildKey(-48, -49);
      const err = await refusedRegistration(cose, config);
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    },
  );

  it.effect("rejects a registration whose attestation object is not valid CBOR", () =>
    Effect.gen(function* () {
      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId: globalThis.crypto.getRandomValues(new Uint8Array(20)),
              attestationObject: new Uint8Array([0xff, 0xff, 0xff]),
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
        dependencies,
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Failed to parse attestation object");
    }),
  );

  it.effect("rejects an assertion whose authenticator data is truncated", () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const reg = yield* service.generateRegistrationChallenge(testUser);
          yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });

          const auth = yield* service.generateAuthenticationChallenge(testUser.id);
          const authenticatorData = new Uint8Array(36); // one byte short of the minimum
          const clientData = clientDataJSON("webauthn.get", auth.challenge);
          const signature = yield* Effect.tryPromise({
            try: () => signAssertion(-7, privateKey, authenticatorData, clientData),
            catch: (cause) => new SignAssertionError({ cause }),
          }).pipe(Effect.orDie);
          return yield* Effect.flip(
            service.verifyAuthentication(auth.challenge, {
              credentialId,
              authenticatorData,
              clientDataJSON: clientData,
              signature,
            }),
          );
        }),
        dependencies,
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Failed to parse authenticator data");
    }),
  );
});
// --- Ceremony binding, user verification and the stored credential ----

/** Run `program` over a fresh service with `overrides` on the shared config. */
const withService = <A, E>(
  program: (service: typeof WebAuthn.WebAuthnService.Service) => Effect.Effect<A, E>,
  overrides: Partial<WebAuthnConfig> = {},
) =>
  Effect.provide(Effect.flatMap(WebAuthn.make({ ...config, ...overrides }), program), dependencies);

/** A signed assertion over `challenge` with authenticator-data `flags`. */
const assertion = (
  privateKey: CryptoKey,
  credentialId: Uint8Array,
  challenge: Uint8Array,
  options: { readonly flags?: number; readonly counter?: number; readonly origin?: string } = {},
) =>
  Effect.gen(function* () {
    const rpIdHash = yield* Effect.tryPromise({
      try: getRpIdHash,
      catch: (cause) => new SignAssertionError({ cause }),
    });
    const authenticatorData = concatBytes(
      rpIdHash,
      new Uint8Array([options.flags ?? UP | UV]),
      signCounter(options.counter ?? 1),
    );
    const clientData = clientDataJSON("webauthn.get", challenge, undefined, options.origin);
    const signature = yield* Effect.tryPromise({
      try: () => signAssertion(-7, privateKey, authenticatorData, clientData),
      catch: (cause) => new SignAssertionError({ cause }),
    });

    return { credentialId, authenticatorData, clientDataJSON: clientData, signature };
  }).pipe(Effect.orDie);

describe("WebAuthn ceremony binding", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("refuses an authentication challenge redeemed as a registration, and keeps it", () =>
    Effect.gen(function* () {
      // The attack: a login challenge bound to the victim, answered with an
      // attestation over the attacker's own key.
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const login = yield* service.generateAuthenticationChallenge(testUser.id);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, login.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", login.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Challenge was issued for authentication, not registration");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
      expect(MutableHashMap.size(mockChallengeStore.challenges)).toBe(1);
    }),
  );

  it.effect("refuses a registration challenge redeemed as an authentication", () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });
          const second = yield* service.generateRegistrationChallenge(testUser);
          const response = yield* assertion(privateKey, credentialId, second.challenge);
          return yield* Effect.flip(service.verifyAuthentication(second.challenge, response));
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Challenge was issued for registration, not authentication");
    }),
  );

  it.effect("files the credential under the signed-in user only on that user's challenge", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration("attacker-456", reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Challenge was not issued to this user");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );

  it.effect("refuses a cross-origin ceremony", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge, true),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Cross-origin ceremonies are not accepted");
    }),
  );
});

describe("WebAuthn user verification", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect('refuses a registration without UV when userVerification is "required"', () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationObject(cose, credentialId, UP | AT),
      );

      const err = yield* withService(
        (service) =>
          Effect.gen(function* () {
            const reg = yield* service.generateRegistrationChallenge(testUser);
            expect(reg.authenticatorSelection.userVerification).toBe("required");
            return yield* Effect.flip(
              service.verifyRegistration(testUser.id, reg.challenge, {
                credentialId,
                attestationObject: attestationObj,
                clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
              }),
            );
          }),
        { userVerification: "required" },
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("User verification is required");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );

  it.effect('refuses an assertion without UV when userVerification is "required"', () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* withService(
        (service) =>
          Effect.gen(function* () {
            const reg = yield* service.generateRegistrationChallenge(testUser);
            yield* service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            });
            const login = yield* service.generateAuthenticationChallenge(testUser.id);
            const response = yield* assertion(privateKey, credentialId, login.challenge, {
              flags: UP,
            });
            return yield* Effect.flip(service.verifyAuthentication(login.challenge, response));
          }),
        { userVerification: "required" },
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("User verification is required");
    }),
  );

  it.effect('reports UV and the backup flags under "preferred"', () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationObject(cose, credentialId, UP | BE | AT),
      );

      const result = yield* withService(
        (service) =>
          Effect.gen(function* () {
            const reg = yield* service.generateRegistrationChallenge(testUser);
            const registration = yield* service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            });
            const login = yield* service.generateAuthenticationChallenge();
            const response = yield* assertion(privateKey, credentialId, login.challenge, {
              flags: UP | UV | BE | BS,
            });
            const authentication = yield* service.verifyAuthentication(login.challenge, response);

            return { registration, authentication };
          }),
        { userVerification: "preferred" },
      );
      expect(result.registration).toMatchObject({
        userVerified: false,
        backupEligible: true,
        backupState: false,
      });
      expect(result.authentication).toMatchObject({
        userVerified: true,
        backupEligible: true,
        backupState: true,
      });
    }),
  );

  it.effect("refuses a backup state on a credential that is not backup eligible", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationObject(cose, credentialId, UP | UV | BS | AT),
      );

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Backup state set on a credential that is not backup eligible");
    }),
  );
});

/** Register a passkey with registration flags `flags`; answers its key and id. */
const register = async (flags: number, aaguid?: Uint8Array<ArrayBuffer>) => {
  const { privateKey, cose } = await buildKey(-7);
  const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
  const attestationObj = await attestationObject(cose, credentialId, flags, aaguid);
  const registration = await Effect.runPromise(
    withService((service) =>
      Effect.gen(function* () {
        const reg = yield* service.generateRegistrationChallenge(testUser);
        return yield* service.verifyRegistration(testUser.id, reg.challenge, {
          credentialId,
          attestationObject: attestationObj,
          clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
        });
      }),
    ),
  );
  return { privateKey, credentialId, registration };
};

const signIn = (privateKey: CryptoKey, credentialId: Uint8Array, flags: number, counter = 1) =>
  withService((service) =>
    Effect.gen(function* () {
      const login = yield* service.generateAuthenticationChallenge();
      const response = yield* assertion(privateKey, credentialId, login.challenge, {
        flags,
        counter,
      });
      return yield* Effect.result(service.verifyAuthentication(login.challenge, response));
    }),
  );

describe("WebAuthn backup flags and AAGUID", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("stores BE, BS and the AAGUID at registration", () =>
    Effect.gen(function* () {
      const aaguid = new Uint8Array([
        0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7,
        0xbd,
      ]);
      const { registration } = yield* Effect.promise(() =>
        register(UP | UV | BE | BS | AT, aaguid),
      );
      expect(registration.credential).toMatchObject({
        backupEligible: true,
        backupState: true,
        aaguid: "fbfc3007-154e-4ecc-8c0b-6e020557d7bd",
      });
      const stored = Option.getOrNull(
        MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
      );
      expect(stored).toMatchObject({
        backupEligible: true,
        backupState: true,
        aaguid: "fbfc3007-154e-4ecc-8c0b-6e020557d7bd",
      });
    }),
  );

  it.effect("stores the all-zero AAGUID of an authenticator that reports none", () =>
    Effect.gen(function* () {
      const { registration } = yield* Effect.promise(() => register(UP | UV | AT));
      expect(registration.credential.aaguid).toBe("00000000-0000-0000-0000-000000000000");
      expect(registration.credential.backupEligible).toBe(false);
    }),
  );

  it.for([
    ["gains", UP | UV | AT, UP | UV | BE],
    ["loses", UP | UV | BE | AT, UP | UV],
  ] as const)(
    "refuses an assertion whose credential %s backup eligibility, and keeps the record",
    async ([, registrationFlags, assertionFlags]) => {
      const { privateKey, credentialId, registration } = await register(registrationFlags);
      const result = await Effect.runPromise(signIn(privateKey, credentialId, assertionFlags));
      assert(Result.isFailure(result));
      assert.instanceOf(result.failure, WebAuthnVerificationError);
      expect(result.failure.message).toBe("Backup eligibility changed for this credential");
      const stored = Option.getOrNull(
        MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
      );
      expect(stored).toEqual(registration.credential);
    },
  );

  it.effect("records the backup state each sign-in reports", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId, registration } = yield* Effect.promise(() =>
        register(UP | UV | BE | AT),
      );
      const backedUp = yield* signIn(privateKey, credentialId, UP | UV | BE | BS, 1);
      assert(Result.isSuccess(backedUp));
      expect(backedUp.success.credential.backupState).toBe(true);
      const lost = yield* signIn(privateKey, credentialId, UP | UV | BE, 2);
      assert(Result.isSuccess(lost));
      const stored = Option.getOrNull(
        MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
      );
      expect(stored).toMatchObject({ backupEligible: true, backupState: false, counter: 2 });
    }),
  );

  it.effect(
    "records the flags of a credential stored before they were, then holds BE to them",
    () =>
      Effect.gen(function* () {
        const { privateKey, credentialId, registration } = yield* Effect.promise(() =>
          register(UP | UV | BE | AT),
        );
        const legacy = Struct.omit(registration.credential, ["backupEligible", "backupState"]);
        MutableHashMap.set(mockCredentialStore.credentials, legacy.id, legacy);

        const first = yield* signIn(privateKey, credentialId, UP | UV, 1);
        assert(Result.isSuccess(first));
        const stored = Option.getOrNull(
          MutableHashMap.get(mockCredentialStore.credentials, legacy.id),
        );
        expect(stored).toMatchObject({ backupEligible: false, backupState: false });

        const changed = yield* signIn(privateKey, credentialId, UP | UV | BE, 2);
        assert(Result.isFailure(changed));
        expect(changed.failure.message).toBe("Backup eligibility changed for this credential");
      }),
  );
});

describe("WebAuthn spends each challenge and counter once", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  /**
   * The shared stores with reads that yield, as a database round trip does:
   * every concurrent request reads the challenge and the credential before
   * any of them writes.
   */
  const yieldingDependencies = Context.merge(
    dependencies,
    Context.merge(
      Context.make(ChallengeStore, {
        ...mockChallengeStore,
        get: (challenge) => Effect.tap(mockChallengeStore.get(challenge), () => Effect.yieldNow),
      }),
      Context.make(CredentialStore, {
        ...mockCredentialStore,
        get: (id) => Effect.tap(mockCredentialStore.get(id), () => Effect.yieldNow),
        getByCredentialId: (id) =>
          Effect.tap(mockCredentialStore.getByCredentialId(id), () => Effect.yieldNow),
      }),
    ),
  );

  const raceSignIns = (
    privateKey: CryptoKey,
    credentialId: Uint8Array,
    signIns: number,
    sharedChallenge: boolean,
    overrides: Partial<WebAuthnConfig> = {},
  ) =>
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* WebAuthn.make({ ...config, ...overrides });
        const shared = yield* service.generateAuthenticationChallenge();
        const attempts = yield* Effect.forEach(
          Array.range(1, signIns),
          () =>
            Effect.gen(function* () {
              const { challenge } = sharedChallenge
                ? shared
                : yield* service.generateAuthenticationChallenge();
              const response = yield* assertion(privateKey, credentialId, challenge);

              return { challenge, response };
            }),
          { concurrency: 1 },
        );
        return yield* Effect.forEach(
          attempts,
          ({ challenge, response }) =>
            Effect.result(service.verifyAuthentication(challenge, response)),
          { concurrency: "unbounded" },
        );
      }),
      yieldingDependencies,
    );

  it.effect("signs in exactly one of concurrent requests presenting one assertion", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
      const results = yield* raceSignIns(privateKey, credentialId, 5, true);
      expect(results.filter(Result.isSuccess)).toHaveLength(1);
      expect(
        Array.filterMap(results, (result) =>
          Result.isFailure(result) ? Result.succeed(result.failure._tag) : Result.failVoid,
        ),
      ).toEqual(Array.makeBy(4, () => "ChallengeNotFoundError"));
    }),
  );

  it.effect(
    'signs in exactly one of concurrent assertions reporting one counter under "refuse"',
    () =>
      Effect.gen(function* () {
        // A cloned authenticator: two challenges, one counter value.
        const { privateKey, credentialId, registration } = yield* Effect.promise(() =>
          register(UP | UV | AT),
        );
        const results = yield* raceSignIns(privateKey, credentialId, 2, false, {
          onCounterRegression: "refuse",
        });
        expect(results.filter(Result.isSuccess)).toHaveLength(1);
        const failure = results.find(Result.isFailure);
        assert(failure !== undefined);
        assert.instanceOf(failure.failure, WebAuthnVerificationError);
        expect(failure.failure.message).toBe(
          "Invalid counter value (possible cloned authenticator)",
        );
        expect(
          Option.getOrNull(
            MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
          ),
        ).toMatchObject({ counter: 1 });
      }),
  );

  it.effect("signs in concurrent assertions reporting one counter, and records it once", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId, registration } = yield* Effect.promise(() =>
        register(UP | UV | AT),
      );
      const results = yield* raceSignIns(privateKey, credentialId, 2, false);
      expect(results.filter(Result.isSuccess)).toHaveLength(2);
      expect(
        Option.getOrNull(
          MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
        ),
      ).toMatchObject({ counter: 1 });
    }),
  );

  it.effect("spends the challenge of a failed verification", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
      const [failed, retried] = yield* withService((service) =>
        Effect.gen(function* () {
          const login = yield* service.generateAuthenticationChallenge();
          const response = yield* assertion(privateKey, credentialId, login.challenge);

          const tampered = { ...response, signature: new Uint8Array(response.signature.length) };
          return [
            yield* Effect.result(service.verifyAuthentication(login.challenge, tampered)),
            yield* Effect.result(service.verifyAuthentication(login.challenge, response)),
          ] as const;
        }),
      );
      expectFailTagResult(failed, "WebAuthnVerificationError");
      expect(Result.isFailure(retried) && retried.failure._tag).toBe("ChallengeNotFoundError");
    }),
  );
});

describe("WebAuthn registration stores the attested credential", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("refuses a response whose credential id is not the attested one", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const attestedId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, attestedId));

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId: globalThis.crypto.getRandomValues(new Uint8Array(20)),
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Credential ID does not match the attested credential");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );

  it.effect("stores the credential under the attested id", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const registration = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });
        }),
      );
      expect(registration.credential.id).toBe(Buffer.from(credentialId).toString("base64url"));
      expect(
        Option.isSome(
          MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
        ),
      ).toBe(true);
    }),
  );

  it.effect(
    "refuses an id already registered to another user, leaving that user's credential",
    () =>
      Effect.gen(function* () {
        // The attacker replays the victim's credential id with their own key: in a
        // set-style store (a Map, a KV) the create would overwrite the victim's row.
        const victimKey = yield* Effect.promise(() => buildKey(-7));
        const attackerKey = yield* Effect.promise(() => buildKey(-7));
        const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
        const victimAttestation = yield* Effect.promise(() =>
          attestationObject(victimKey.cose, credentialId),
        );
        const attackerAttestation = yield* Effect.promise(() =>
          attestationObject(attackerKey.cose, credentialId),
        );
        const attacker: WebAuthnUser = {
          id: "attacker-456",
          name: "a@example.com",
          displayName: "A",
        };

        const outcome = yield* withService((service) =>
          Effect.gen(function* () {
            const reg = yield* service.generateRegistrationChallenge(testUser);
            const registered = yield* service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: victimAttestation,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            });
            const attackerReg = yield* service.generateRegistrationChallenge(attacker);
            const refusal = yield* Effect.flip(
              service.verifyRegistration(attacker.id, attackerReg.challenge, {
                credentialId,
                attestationObject: attackerAttestation,
                clientDataJSON: clientDataJSON("webauthn.create", attackerReg.challenge),
              }),
            );

            return { registered, refusal };
          }),
        );
        assert.instanceOf(outcome.refusal, WebAuthnVerificationError);
        expect(outcome.refusal.message).toBe("Credential is already registered");
        const stored = Option.getOrUndefined(
          MutableHashMap.get(mockCredentialStore.credentials, outcome.registered.credential.id),
        );
        expect(stored?.userId).toBe(testUser.id);
        expect(stored?.publicKey).toEqual(outcome.registered.credential.publicKey);
      }),
  );

  it.effect("refuses an ES256 key on a curve other than P-256", () =>
    Effect.gen(function* () {
      // A P-256 key advertised on P-384 (COSE crv 2).
      const { cose } = yield* Effect.promise(() => buildKey(-7, -7, 2));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Invalid credential public key");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );
});

/** A test-setup promise; a rejection is a defect. */
const setUp = <A>(promise: () => Promise<A>) =>
  Effect.tryPromise({ try: promise, catch: (cause) => new SignAssertionError({ cause }) }).pipe(
    Effect.orDie,
  );

describe("passkey sign-in runs beforeAuthenticate", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  /** Register an ES256 passkey for the test user, then sign an assertion for a fresh challenge. */
  const registerAndAssert = Effect.fn("registerAndAssert")(function* (
    service: typeof WebAuthn.WebAuthnService.Service,
  ) {
    const { privateKey, cose } = yield* setUp(() => buildKey(-7));
    const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
    const attestationObj = yield* setUp(() => attestationObject(cose, credentialId));
    const rpIdHash = yield* setUp(getRpIdHash);
    const reg = yield* service.generateRegistrationChallenge(testUser);
    yield* service.verifyRegistration(testUser.id, reg.challenge, {
      credentialId,
      attestationObject: attestationObj,
      clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
    });
    const auth = yield* service.generateAuthenticationChallenge(testUser.id);
    const authenticatorData = concatBytes(rpIdHash, new Uint8Array([0x05]), signCounter(1));
    const clientData = clientDataJSON("webauthn.get", auth.challenge);
    const signature = yield* setUp(() =>
      signAssertion(-7, privateKey, authenticatorData, clientData),
    );

    return {
      challenge: auth.challenge,
      response: { credentialId, authenticatorData, clientDataJSON: clientData, signature },
    };
  });

  it.effect("runs the gate for the credential's user before the signature is checked", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticateAttempt> = [];
      const refused = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const { challenge, response } = yield* registerAndAssert(service);
          return yield* Effect.flip(service.verifyAuthentication(challenge, response));
        }),
        dependenciesWith(hooksOf(authenticateGate(seen, true))),
      );
      expect(refused._tag).toBe("RateLimitError");
      expect(seen).toEqual([
        {
          method: "passkey",
          identifier: { type: "user", value: testUser.id },
          userId: testUser.id,
        },
      ]);
      // Refused before anything was spent: the counter is unchanged and the
      // authentication challenge is still stored.
      const [credential] = MutableHashMap.values(mockCredentialStore.credentials);
      expect(credential?.counter).toBe(0);
      expect(MutableHashMap.size(mockChallengeStore.challenges)).toBe(1);
    }),
  );

  it.effect("signs in through a gate that lets the attempt through", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticateAttempt> = [];
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const { challenge, response } = yield* registerAndAssert(service);
          return yield* service.verifyAuthentication(challenge, response);
        }),
        dependenciesWith(hooksOf(authenticateGate(seen, false))),
      );
      expect(result.credential.userId).toBe(testUser.id);
      expect(seen.map((attempt) => attempt.method)).toEqual(["passkey"]);
    }),
  );

  it.effect("runs the gate unkeyed for an unknown challenge", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticateAttempt> = [];
      const refused = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          return yield* Effect.flip(
            service.verifyAuthentication(new Uint8Array(32), {
              credentialId: new Uint8Array(20),
              authenticatorData: new Uint8Array(37),
              clientDataJSON: new Uint8Array(0),
              signature: new Uint8Array(0),
            }),
          );
        }),
        dependenciesWith(hooksOf(authenticateGate(seen, true))),
      );
      // The gate's refusal wins over the not-found answer, so the per-IP limit
      // can stop a caller guessing challenges.
      expect(refused._tag).toBe("RateLimitError");
      expect(seen).toEqual([{ method: "passkey" }]);
    }),
  );
});

describe("WebAuthn passkey changes reach afterMultiFactorChange", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("reports a registered and a deleted passkey", () =>
    Effect.gen(function* () {
      const changes: Array<MultiFactorChangeEvent> = [];
      const spy = makePlugin({
        afterMultiFactorChange: Hooks.tap((event) => Effect.sync(() => void changes.push(event))),
      });
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(cose, credentialId));

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* WebAuthn.make(config);
          const reg = yield* service.generateRegistrationChallenge(testUser);
          const { credential } = yield* service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
          });
          yield* service.deleteCredential(testUser.id, credential.id);
        }),
        dependenciesWith(hooksOf(spy.pipe(Layer.provide(Hooks.Default)))),
      );
      expect(changes).toEqual([
        { userId: testUser.id, kind: "passkey", change: "added" },
        { userId: testUser.id, kind: "passkey", change: "removed" },
      ]);
    }),
  );
});

describe("WebAuthn algorithm allow-list", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("refuses a stored passkey of an algorithm it no longer accepts", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
      const result = yield* withService(
        (service) =>
          Effect.gen(function* () {
            const login = yield* service.generateAuthenticationChallenge();
            const response = yield* assertion(privateKey, credentialId, login.challenge);
            return yield* Effect.flip(service.verifyAuthentication(login.challenge, response));
          }),
        { algorithms: [-257] },
      );
      assert.instanceOf(result, WebAuthnVerificationError);
      expect(result.message).toContain("Unsupported algorithm: -7");
    }),
  );

  it.effect("dies at build when the profile and the allow-list leave nothing to offer", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          WebAuthn.make({ ...config, algorithms: [-8] }).pipe(
            Effect.provideService(CryptoProfile.CryptoProfile, "fips"),
          ),
          dependencies,
        ),
      );
      assert(Exit.isFailure(exit));
      expect(Cause.squash(exit.cause)).toBeInstanceOf(WebAuthn.WebAuthnConfigError);
    }),
  );
});

/** One usernameless passkey sign-in whose assertion reports `counter`. */
const signInWithCounter = (
  service: typeof WebAuthn.WebAuthnService.Service,
  privateKey: CryptoKey,
  credentialId: Uint8Array,
  counter: number,
) =>
  Effect.gen(function* () {
    const login = yield* service.generateAuthenticationChallenge();
    const response = yield* assertion(privateKey, credentialId, login.challenge, { counter });
    return yield* Effect.result(service.verifyAuthentication(login.challenge, response));
  });

describe("WebAuthn passkey defaults", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  const regressions = Effect.map(
    Metric.value(Obs.webauthnCounterRegressions),
    (state) => state.count,
  );

  /** Signs in with `counter` after a sign-in at `first`, answering the second result and the metric's growth. */
  const signInAfter =
    (first: number, counter: number, overrides: Partial<WebAuthnConfig> = {}) =>
    async (privateKey: CryptoKey, credentialId: Uint8Array) =>
      Effect.runPromise(
        withService(
          (service) =>
            Effect.gen(function* () {
              assert(
                Result.isSuccess(
                  yield* signInWithCounter(service, privateKey, credentialId, first),
                ),
              );
              const before = yield* regressions;
              const result = yield* signInWithCounter(service, privateKey, credentialId, counter);

              return { result, counted: (yield* regressions) - before };
            }),
          overrides,
        ),
      );

  it.effect("signs in a counter that went backwards, logs it and keeps the higher counter", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId, registration } = yield* Effect.promise(() =>
        register(UP | UV | AT),
      );
      const { result, counted } = yield* Effect.promise(() =>
        signInAfter(5, 3)(privateKey, credentialId),
      );
      assert(Result.isSuccess(result));
      expect(result.success.credential.counter).toBe(5);
      expect(counted).toBe(1);
      expect(
        Option.getOrNull(
          MutableHashMap.get(mockCredentialStore.credentials, registration.credential.id),
        ),
      ).toMatchObject({ counter: 5 });
    }),
  );

  it.effect('refuses a counter that went backwards under onCounterRegression: "refuse"', () =>
    Effect.gen(function* () {
      const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
      const { result, counted } = yield* Effect.promise(() =>
        signInAfter(5, 3, { onCounterRegression: "refuse" })(privateKey, credentialId),
      );
      assert(Result.isFailure(result));
      assert.instanceOf(result.failure, WebAuthnVerificationError);
      expect(result.failure.message).toBe("Invalid counter value (possible cloned authenticator)");
      expect(counted).toBe(0);
    }),
  );

  it.effect("refuses a user verification-less registration by default", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationObject(cose, credentialId, UP | AT),
      );
      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("User verification is required");
    }),
  );

  it.effect("leaves credProtect out unless user verification is required", () =>
    Effect.gen(function* () {
      const reg = yield* withService((service) => service.generateRegistrationChallenge(testUser), {
        userVerification: "preferred",
        residentKey: "preferred",
      });
      expect(reg.extensions).toBeUndefined();
      expect(reg.authenticatorSelection).toEqual({
        residentKey: "preferred",
        requireResidentKey: false,
        userVerification: "preferred",
      });
    }),
  );

  it.effect("refuses a registration challenge for a user at the passkey limit", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() => register(UP | UV | AT));
      const err = yield* withService(
        (service) => Effect.flip(service.generateRegistrationChallenge(testUser)),
        {
          maxCredentialsPerUser: 1,
        },
      );
      assert.instanceOf(err, PasskeyLimitError);
      expect(err.limit).toBe(1);
      expect(err.code).toBe("PASSKEY_LIMIT_REACHED");
    }),
  );

  it.effect("refuses a registration that reaches the limit after its challenge was issued", () =>
    Effect.gen(function* () {
      const keys = yield* Effect.promise(() => Promise.all([buildKey(-7), buildKey(-7)]));
      const ids = keys.map(() => globalThis.crypto.getRandomValues(new Uint8Array(20)));
      const attestations = yield* Effect.promise(() =>
        Promise.all(
          keys.map(({ cose }, index) => attestationObject(cose, Array.getUnsafe(ids, index))),
        ),
      );
      const results = yield* withService(
        (service) =>
          Effect.gen(function* () {
            const challenges = [
              yield* service.generateRegistrationChallenge(testUser),
              yield* service.generateRegistrationChallenge(testUser),
            ];
            return yield* Effect.forEach(
              Array.zip(challenges, Array.zip(ids, attestations)),
              ([reg, [credentialId, attestationObj]]) =>
                Effect.result(
                  service.verifyRegistration(testUser.id, reg.challenge, {
                    credentialId,
                    attestationObject: attestationObj,
                    clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
                  }),
                ),
              { concurrency: 1 },
            );
          }),
        { maxCredentialsPerUser: 1 },
      );
      assert(Result.isSuccess(Array.getUnsafe(results, 0)));
      const second = Array.getUnsafe(results, 1);
      assert(Result.isFailure(second));
      assert.instanceOf(second.failure, PasskeyLimitError);
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(1);
    }),
  );

  it.for([0, -1, 1.5, Number.POSITIVE_INFINITY])(
    "dies at build with WebAuthnConfigError for maxCredentialsPerUser %s",
    async (maxCredentialsPerUser) => {
      const exit = await Effect.runPromiseExit(
        Effect.provide(WebAuthn.make({ ...config, maxCredentialsPerUser }), dependencies),
      );
      assert(Exit.isFailure(exit));
      expect(Cause.squash(exit.cause)).toBeInstanceOf(WebAuthn.WebAuthnConfigError);
    },
  );

  it.effect("sets no limit under maxCredentialsPerUser: false", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() => register(UP | UV | AT));
      const reg = yield* withService((service) => service.generateRegistrationChallenge(testUser), {
        maxCredentialsPerUser: false,
      });
      expect(reg.excludeCredentials).toHaveLength(1);
    }),
  );

  it.effect("names a new passkey from its AAGUID", () =>
    Effect.gen(function* () {
      const aaguid = new Uint8Array(16).fill(0xab);
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationObject(cose, credentialId, UP | UV | AT, aaguid),
      );
      const seen: Array<string> = [];
      const registration = yield* withService(
        (service) =>
          Effect.gen(function* () {
            const reg = yield* service.generateRegistrationChallenge(testUser);
            return yield* service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            });
          }),
        {
          aaguidName: (id) => {
            seen.push(id);
            return Option.some("Test Key");
          },
        },
      );
      expect(seen).toEqual(["abababab-abab-abab-abab-abababababab"]);
      expect(registration.credential.name).toBe("Test Key");
    }),
  );

  it.effect("refuses an RS256 key whose exponent is not 65537", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-257));
      // The key ends with its 3-byte exponent 01 00 01; make it 3.
      const weak = [...cose.slice(0, -3), 0, 0, 3];
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() => attestationObject(weak, credentialId));
      const err = yield* withService((service) =>
        Effect.gen(function* () {
          const reg = yield* service.generateRegistrationChallenge(testUser);
          return yield* Effect.flip(
            service.verifyRegistration(testUser.id, reg.challenge, {
              credentialId,
              attestationObject: attestationObj,
              clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            }),
          );
        }),
      );
      assert.instanceOf(err, WebAuthnVerificationError);
      expect(err.message).toBe("Invalid credential public key");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );
});

const ED = 0x80;
const extensionMap = (name: string) => new Uint8Array(cborMap([[cborText(name), cborUint(2)]]));

/** An attestation object whose authenticator data carries `extensions`. */
const attestationWithExtensions = async (
  cose: number[],
  credentialId: Uint8Array,
  extensions: Uint8Array,
) => {
  const authData = concatBytes(
    await getRpIdHash(),
    new Uint8Array([UP | UV | AT | ED]),
    new Uint8Array([0, 0, 0, 0]),
    new Uint8Array(16),
    new Uint8Array([(credentialId.length >> 8) & 0xff, credentialId.length & 0xff]),
    credentialId,
    new Uint8Array(cose),
    extensions,
  );
  return new Uint8Array(
    cborMap([
      [cborText("fmt"), cborText("none")],
      [cborText("attStmt"), cborMap([])],
      [cborText("authData"), cborBytes(authData)],
    ]),
  );
};

const registerWith = (
  attestationObj: Uint8Array,
  credentialId: Uint8Array,
  overrides: Partial<WebAuthnConfig> = {},
  reported: Pick<RegistrationResponse, "mediation" | "prfEnabled"> = {},
) =>
  withService(
    (service) =>
      Effect.gen(function* () {
        const reg = yield* service.generateRegistrationChallenge(testUser);
        return yield* Effect.result(
          service.verifyRegistration(testUser.id, reg.challenge, {
            credentialId,
            attestationObject: attestationObj,
            clientDataJSON: clientDataJSON("webauthn.create", reg.challenge),
            ...reported,
          }),
        );
      }),
    overrides,
  );

describe("WebAuthn extension outputs and authenticator policy", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("registers a passkey that answers credProtect", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationWithExtensions(cose, credentialId, extensionMap("credProtect")),
      );
      expect(Result.isSuccess(yield* registerWith(attestationObj, credentialId))).toBe(true);
    }),
  );

  it.effect("refuses a registration carrying an extension output it did not ask for", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const attestationObj = yield* Effect.promise(() =>
        attestationWithExtensions(cose, credentialId, extensionMap("hmac-secret")),
      );
      const result = yield* registerWith(attestationObj, credentialId);
      assert(Result.isFailure(result));
      expect(result.failure.message).toBe(
        "Unrequested authenticator extension output: hmac-secret",
      );
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );

  it.effect("refuses an assertion carrying any extension output", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
      const result = yield* withService((service) =>
        Effect.gen(function* () {
          const login = yield* service.generateAuthenticationChallenge();
          const response = yield* assertion(privateKey, credentialId, login.challenge, {
            flags: UP | UV | ED,
          });
          // Append the extension map after the counter, then sign over it.
          const authenticatorData = concatBytes(
            response.authenticatorData,
            extensionMap("credProtect"),
          );
          const signed = yield* Effect.tryPromise({
            try: () => signAssertion(-7, privateKey, authenticatorData, response.clientDataJSON),
            catch: (cause) => new SignAssertionError({ cause }),
          }).pipe(Effect.orDie);
          return yield* Effect.result(
            service.verifyAuthentication(login.challenge, {
              ...response,
              authenticatorData,
              signature: signed,
            }),
          );
        }),
      );
      assert(Result.isFailure(result));
      expect(result.failure.message).toBe(
        "Unrequested authenticator extension output: credProtect",
      );
    }),
  );

  it.effect(
    "refuses a synced passkey under allowBackupEligible: false, at registration and sign-in",
    () =>
      Effect.gen(function* () {
        const { cose } = yield* Effect.promise(() => buildKey(-7));
        const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
        const attestationObj = yield* Effect.promise(() =>
          attestationObject(cose, credentialId, UP | UV | BE | AT),
        );
        const policy = { authenticatorPolicy: { allowBackupEligible: false } };
        const refused = yield* registerWith(attestationObj, credentialId, policy);
        assert(Result.isFailure(refused));
        expect(refused.failure.message).toBe("Synced passkeys are not accepted");

        // A synced passkey registered before the policy is shut out too.
        const { privateKey, credentialId: syncedId } = yield* Effect.promise(() =>
          register(UP | UV | BE | AT),
        );
        const syncedSignIn = yield* withService(
          (service) =>
            Effect.gen(function* () {
              const login = yield* service.generateAuthenticationChallenge();
              const response = yield* assertion(privateKey, syncedId, login.challenge, {
                flags: UP | UV | BE,
              });
              return yield* Effect.result(service.verifyAuthentication(login.challenge, response));
            }),
          policy,
        );
        assert(Result.isFailure(syncedSignIn));
        expect(syncedSignIn.failure.message).toBe("Synced passkeys are not accepted");

        // A device-bound one still registers.
        const bound = yield* Effect.promise(() => buildKey(-7));
        const boundId = globalThis.crypto.getRandomValues(new Uint8Array(20));
        const boundObj = yield* Effect.promise(() =>
          attestationObject(bound.cose, boundId, UP | UV | AT),
        );
        expect(Result.isSuccess(yield* registerWith(boundObj, boundId, policy))).toBe(true);
      }),
  );

  const MODEL = "abababab-abab-abab-abab-abababababab";
  const ZERO_AAGUID = "00000000-0000-0000-0000-000000000000";
  const modelAaguid = new Uint8Array(16).fill(0xab);

  it.for([
    ["admits a listed AAGUID", { allowedAaguids: [MODEL] }, true],
    ["refuses an AAGUID off the allow-list", { allowedAaguids: [ZERO_AAGUID] }, false],
    ["refuses a denied AAGUID", { deniedAaguids: [MODEL] }, false],
    ["denies over allows", { allowedAaguids: [MODEL], deniedAaguids: [MODEL] }, false],
  ] as const)("%s", async ([, authenticatorPolicy, admitted]) => {
    const { cose } = await buildKey(-7);
    const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
    const attestationObj = await attestationObject(cose, credentialId, UP | UV | AT, modelAaguid);
    const result = await Effect.runPromise(
      registerWith(attestationObj, credentialId, { authenticatorPolicy }),
    );
    expect(Result.isFailure(result) ? result.failure.message : "admitted").toBe(
      admitted ? "admitted" : "This authenticator is not accepted",
    );
  });

  it.effect("refuses a passkey stored without an AAGUID under an allow-list", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId, registration } = yield* Effect.promise(() =>
        register(UP | UV | AT),
      );
      const legacy = Struct.omit(registration.credential, ["aaguid"]);
      MutableHashMap.set(mockCredentialStore.credentials, legacy.id, legacy);
      const result = yield* withService(
        (service) => signInWithCounter(service, privateKey, credentialId, 1),
        {
          authenticatorPolicy: { allowedAaguids: [ZERO_AAGUID] },
        },
      );
      assert(Result.isFailure(result));
      expect(result.failure.message).toBe("This authenticator is not accepted");
    }),
  );

  it.effect("dies at build for an AAGUID that is not a lowercase hyphenated UUID", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          WebAuthn.make({
            ...config,
            authenticatorPolicy: { deniedAaguids: ["ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB"] },
          }),
          dependencies,
        ),
      );
      assert(Exit.isFailure(exit));
      expect(Cause.squash(exit.cause)).toBeInstanceOf(WebAuthn.WebAuthnConfigError);
    }),
  );
});

const RELATED = "https://example.com.au";

const signInFrom = (origin: string, overrides: Partial<WebAuthnConfig>) =>
  Effect.gen(function* () {
    const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
    return yield* withService(
      (service) =>
        Effect.gen(function* () {
          const login = yield* service.generateAuthenticationChallenge();
          const response = yield* assertion(privateKey, credentialId, login.challenge, {
            origin,
          });
          return yield* Effect.result(service.verifyAuthentication(login.challenge, response));
        }),
      overrides,
    );
  });

const optionsOf = (overrides: Partial<WebAuthnConfig>) =>
  withService(
    (service) =>
      Effect.all(
        [
          service.generateRegistrationChallenge(testUser),
          service.generateAuthenticationChallenge(),
        ],
        { concurrency: 1 },
      ),
    overrides,
  );

const created = (flags: number) =>
  Effect.promise(async () => {
    const { cose } = await buildKey(-7);
    const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
    return { credentialId, object: await attestationObject(cose, credentialId, flags) };
  });

const recorded = (reported: Pick<RegistrationResponse, "prfEnabled">) =>
  Effect.gen(function* () {
    const { credentialId, object } = yield* created(UP | UV | AT);
    const result = yield* registerWith(object, credentialId, { prf: true }, reported);

    assert(Result.isSuccess(result));
    return result.success.credential.prfEnabled;
  });

/** The message a ceremony was refused with. */
const refusalMessage = <A>(result: Result.Result<A, { readonly message: string }>): string => {
  assert(Result.isFailure(result), "the ceremony was accepted");
  return result.failure.message;
};

// Unit: the service against signed fixtures, over the in-memory stores.
describe("WebAuthn Level 3 options", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockChallengeStore.challenges);
    MutableHashMap.clear(mockCredentialStore.credentials);
  });

  it.effect("accepts an assertion from a related origin, and from no other", () =>
    Effect.gen(function* () {
      const overrides = { relatedOrigins: [RELATED] };
      expect(Result.isSuccess(yield* signInFrom(RELATED, overrides))).toBe(true);
      expect(Result.isSuccess(yield* signInFrom("https://example.com", overrides))).toBe(true);
      expect(refusalMessage(yield* signInFrom("https://example.net", overrides))).toBe(
        "Invalid origin: https://example.net",
      );
      expect(refusalMessage(yield* signInFrom(RELATED, {}))).toBe(`Invalid origin: ${RELATED}`);
    }),
  );

  it.effect.each(["http://example.org", "https://example.org/", "https://example.org/a", "org"])(
    "refuses to build with the related origin %s",
    (origin) =>
      Effect.gen(function* () {
        const exit = yield* Effect.exit(
          withService(() => Effect.void, { relatedOrigins: [RELATED, origin] }),
        );
        assert(Exit.isFailure(exit));
        const defect = Cause.squash(exit.cause);
        assert.instanceOf(defect, WebAuthn.WebAuthnConfigError);
        expect(defect.message).toContain(origin);
        expect(defect.message).not.toContain(RELATED);
      }),
  );

  it.effect("sends the hints in both ceremonies, and none by default", () =>
    Effect.gen(function* () {
      const hints = ["security-key", "hybrid"] as const;
      expect(Array.map(yield* optionsOf({ hints }), (options) => options.hints)).toStrictEqual([
        hints,
        hints,
      ]);
      expect(Array.some(yield* optionsOf({}), (options) => "hints" in options)).toBe(false);
    }),
  );

  it.effect("accepts a registration without UP or UV only when it was conditional", () =>
    Effect.gen(function* () {
      const { credentialId, object } = yield* created(AT);
      expect(refusalMessage(yield* registerWith(object, credentialId))).toBe("User not present");
      expect(
        Result.isSuccess(
          yield* registerWith(object, credentialId, {}, { mediation: "conditional" }),
        ),
      ).toBe(true);
    }),
  );

  it.effect("still verifies the user when a conditionally created passkey signs in", () =>
    Effect.gen(function* () {
      const { privateKey, cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const object = yield* Effect.promise(() => attestationObject(cose, credentialId, AT));
      yield* registerWith(object, credentialId, {}, { mediation: "conditional" });

      expect(refusalMessage(yield* signIn(privateKey, credentialId, 0))).toBe("User not present");
      expect(refusalMessage(yield* signIn(privateKey, credentialId, UP))).toBe(
        "User verification is required",
      );
      expect(Result.isSuccess(yield* signIn(privateKey, credentialId, UP | UV))).toBe(true);
    }),
  );

  it.effect("asks for PRF and records whether the passkey supports it", () =>
    Effect.gen(function* () {
      const asked = yield* withService(
        (service) => service.generateRegistrationChallenge(testUser),
        { prf: true },
      );
      expect(asked.extensions).toMatchObject({ prf: {} });

      expect(yield* recorded({ prfEnabled: true })).toBe(true);
      expect(yield* recorded({ prfEnabled: false })).toBe(false);
      expect(yield* recorded({})).toBe(false);
    }),
  );

  it.effect("records PRF support the authenticator reports itself", () =>
    Effect.gen(function* () {
      const { cose } = yield* Effect.promise(() => buildKey(-7));
      const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
      const cborTrue = [0xf5];
      const object = yield* Effect.promise(() =>
        attestationWithExtensions(
          cose,
          credentialId,
          new Uint8Array(cborMap([[cborText("hmac-secret"), cborTrue]])),
        ),
      );
      const result = yield* registerWith(object, credentialId, { prf: true });
      assert(Result.isSuccess(result));
      expect(result.success.credential.prfEnabled).toBe(true);
    }),
  );

  it.effect("refuses a PRF result it did not ask for", () =>
    Effect.gen(function* () {
      const { credentialId, object } = yield* created(UP | UV | AT);
      const result = yield* registerWith(object, credentialId, {}, { prfEnabled: true });
      assert(Result.isFailure(result));
      expect(result.failure.message).toBe("Unrequested client extension output: prf");
      expect(MutableHashMap.size(mockCredentialStore.credentials)).toBe(0);
    }),
  );

  it.effect("accepts an hmac-secret output on an assertion only under prf", () =>
    Effect.gen(function* () {
      const { privateKey, credentialId } = yield* Effect.promise(() => register(UP | UV | AT));
      const signInWithOutput = (overrides: Partial<WebAuthnConfig>) =>
        withService(
          (service) =>
            Effect.gen(function* () {
              const login = yield* service.generateAuthenticationChallenge();
              const response = yield* assertion(privateKey, credentialId, login.challenge, {
                flags: UP | UV | ED,
              });
              const authenticatorData = concatBytes(
                response.authenticatorData,
                extensionMap("hmac-secret"),
              );
              const signature = yield* Effect.promise(() =>
                signAssertion(-7, privateKey, authenticatorData, response.clientDataJSON),
              );
              return yield* Effect.result(
                service.verifyAuthentication(login.challenge, {
                  ...response,
                  authenticatorData,
                  signature,
                }),
              );
            }),
          overrides,
        );
      expect(refusalMessage(yield* signInWithOutput({}))).toBe(
        "Unrequested authenticator extension output: hmac-secret",
      );
      expect(Result.isSuccess(yield* signInWithOutput({ prf: true }))).toBe(true);
    }),
  );
});
