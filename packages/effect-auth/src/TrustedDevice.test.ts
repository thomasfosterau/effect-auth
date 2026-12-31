import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as Exit from "effect/Exit";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import { Hex } from "effect/encoding";
import { AuthError } from "./Errors.ts";
import type { SecondFactorGate } from "./email/EmailPassword.ts";
import { Hooks } from "./Hooks.ts";
import * as Cipher from "./Cipher.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  TrustedDeviceCookieRef,
  TrustedDeviceStore,
  type TrustedDeviceRecord,
} from "./TrustedDevice.ts";
import * as TrustedDevice from "./TrustedDevice.ts";
import type { User } from "./Types.ts";

// ---------------------------------------------------------------------------
// In-memory store
// ---------------------------------------------------------------------------

const deviceRecords = MutableHashMap.empty<string, TrustedDeviceRecord>(); // key: tokenHash

const deviceStore = {
  upsert: (record: TrustedDeviceRecord) =>
    Effect.sync(() => {
      MutableHashMap.set(deviceRecords, record.tokenHash, record);
      return record;
    }),

  getByTokenHash: (tokenHash: string) =>
    Effect.sync(() => MutableHashMap.get(deviceRecords, tokenHash)),

  delete: (tokenHash: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(deviceRecords, tokenHash);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(deviceRecords, (record, hash) => {
        if (record.userId === userId) {
          MutableHashMap.remove(deviceRecords, hash);
        }
      });
    }),
};

const storeCtx = Context.merge(
  Context.make(TrustedDeviceStore, deviceStore),
  PlatformCrypto.context(),
);

const testConfig = { secret: Redacted.make("test-hmac-secret-32bytes-exactly!!") };

const testUser: User = {
  id: "user-td-1",
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  attributes: {},
};

beforeEach(() => {
  MutableHashMap.clear(deviceRecords);
});

// ---------------------------------------------------------------------------
// TrustedDeviceService
// ---------------------------------------------------------------------------

describe("TrustedDeviceService", () => {
  it.each([
    ["shorter than 32 bytes", "too-short-secret"],
    ["thirty-two spaces", " ".repeat(32)],
    ["one character repeated", "a".repeat(64)],
  ])("dies at build with TrustedDeviceConfigError for a secret %s", async (_label, secret) => {
    const exit = await Effect.runPromiseExit(
      Effect.provide(TrustedDevice.make({ secret: Redacted.make(secret) }), storeCtx),
    );
    assert(Exit.isFailure(exit));
    expect(String(exit.cause)).toMatch(/TrustedDeviceConfigError/);
  });

  it.effect("dies at build with LifetimeConfigError for a NaN maxAge", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(TrustedDevice.make({ ...testConfig, maxAge: Number.NaN }), storeCtx),
      );
      assert(Exit.isFailure(exit));
      expect(String(exit.cause)).toMatch(/LifetimeConfigError.*TrustedDeviceConfig\.maxAge/s);
    }),
  );

  it.effect("issues a cookie and verifies it successfully", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue, expiresAt } = yield* service.issue(testUser.id);
        const verifiedId = yield* service.verify(cookieValue);

        return { cookieValue, expiresAt, verifiedId };
      }).pipe(Effect.provide(storeCtx));

      const { cookieValue, expiresAt, verifiedId } = yield* Effect.provide(program, Hooks.Default);

      expect(cookieValue).toContain(".");
      expect(DateTime.toEpochMillis(expiresAt)).toBeGreaterThan(
        DateTime.toEpochMillis(yield* DateTime.now),
      );
      expect(verifiedId).toEqual(Option.some(testUser.id));
      expect(MutableHashMap.size(deviceRecords)).toBe(1);
    }),
  );

  it.effect("stores only the hash, not the raw token", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue } = yield* service.issue(testUser.id);

        return cookieValue;
      }).pipe(Effect.provide(storeCtx));

      const cookieValue = yield* Effect.provide(program, Hooks.Default);
      const rawToken = cookieValue.split(".").slice(0, -1).join(".");

      // The raw token must never appear in the stored record
      Array.forEach(MutableHashMap.values(deviceRecords), (record) => {
        expect(record.tokenHash).not.toBe(rawToken);
      });
      expect(MutableHashMap.size(deviceRecords)).toBe(1);
    }),
  );

  it.effect("returns null for a tampered HMAC", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue } = yield* service.issue(testUser.id);
        // Flip a character in the HMAC (last segment), ensuring it actually changes
        const parts = cookieValue.split(".");
        const lastIdx = parts.length - 1;
        const lastPart = parts[lastIdx];
        assert(lastPart !== undefined);
        const lastChar = lastPart.slice(-1);
        const newChar = lastChar === "0" ? "1" : "0";
        parts[lastIdx] = lastPart.slice(0, -1) + newChar;

        const tampered = parts.join(".");
        return yield* service.verify(tampered);
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(Option.isNone(result)).toBe(true);
    }),
  );

  it.effect(
    "names its signature scheme, and still verifies a cookie issued before the scheme",
    () =>
      Effect.gen(function* () {
        const program = Effect.gen(function* () {
          const service = yield* TrustedDevice.make(testConfig);
          const { cookieValue } = yield* service.issue(testUser.id);
          const [scheme, rawToken = "", hmac] = cookieValue.split(".");
          const legacyHmac = Hex.encode(
            yield* Cipher.hmac("sha256", Redacted.value(testConfig.secret), rawToken),
          );

          return {
            scheme,
            legacy: yield* service.verify(`${rawToken}.${legacyHmac}`),
            // The v1 HMAC covers the scheme, so it does not verify as a legacy cookie.
            stripped: yield* service.verify(`${rawToken}.${hmac}`),
            unknown: yield* service.verify(`v2.${rawToken}.${hmac}`),
          };
        }).pipe(Effect.provide(storeCtx));

        const result = yield* Effect.provide(program, Hooks.Default);
        expect(result.scheme).toBe("v1");
        expect(Option.getOrUndefined(result.legacy)).toBe(testUser.id);
        expect(Option.isNone(result.stripped)).toBe(true);
        expect(Option.isNone(result.unknown)).toBe(true);
      }),
  );

  it.effect("returns null for an expired token", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        // maxAge = 1 ms → already expired
        const service = yield* TrustedDevice.make({ ...testConfig, maxAge: 1 });
        const { cookieValue } = yield* service.issue(testUser.id);
        // Small wait to ensure expiry
        yield* TestClock.adjust("5 millis");
        return yield* service.verify(cookieValue);
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(Option.isNone(result)).toBe(true);
      // Expired record must be eagerly deleted
      expect(MutableHashMap.size(deviceRecords)).toBe(0);
    }),
  );

  it.effect("revoke removes a specific token", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue } = yield* service.issue(testUser.id);
        yield* service.revoke(cookieValue);
        return yield* service.verify(cookieValue);
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(Option.isNone(result)).toBe(true);
      expect(MutableHashMap.size(deviceRecords)).toBe(0);
    }),
  );

  it.effect("revokeAll removes every token for a user", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue: c1 } = yield* service.issue(testUser.id);
        const { cookieValue: c2 } = yield* service.issue(testUser.id);
        // Different user's token should survive
        const { cookieValue: c3 } = yield* service.issue("other-user");
        yield* service.revokeAll(testUser.id);

        return {
          v1: yield* service.verify(c1),
          v2: yield* service.verify(c2),
          v3: yield* service.verify(c3),
        };
      }).pipe(Effect.provide(storeCtx));

      const { v1, v2, v3 } = yield* Effect.provide(program, Hooks.Default);
      expect(Option.isNone(v1)).toBe(true);
      expect(Option.isNone(v2)).toBe(true);
      expect(v3).toEqual(Option.some("other-user"));
    }),
  );

  it.effect("ignores an unrecognised cookie format gracefully", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);

        return {
          empty: yield* service.verify(""),
          noSeparator: yield* service.verify("noseparatorhere"),
          revoke: yield* service.revoke("invalid-cookie"),
        };
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(Option.isNone(result.empty)).toBe(true);
      expect(Option.isNone(result.noSeparator)).toBe(true);
      // revoke with bad cookie should not throw
    }),
  );
});

// ---------------------------------------------------------------------------
// TrustedDevice.gate
// ---------------------------------------------------------------------------

describe("TrustedDevice.gate", () => {
  const innerRequired: typeof SecondFactorGate.Service = {
    required: (_user: User) => Effect.succeed(true),
    begin: (_user: User) => Effect.fail(new AuthError({ message: "not exercised" })),
  };

  it.effect("required returns false when a valid device token is in TrustedDeviceCookieRef", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue } = yield* service.issue(testUser.id);

        const gate = TrustedDevice.gate(service, innerRequired);

        return yield* gate
          .required(testUser)
          .pipe(Effect.provide(Context.make(TrustedDeviceCookieRef, Option.some(cookieValue))));
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(result).toBe(false);
    }),
  );

  it.effect("required delegates to inner gate when TrustedDeviceCookieRef is empty", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const gate = TrustedDevice.gate(service, innerRequired);

        // Default FiberRef value is undefined — no cookie
        return yield* gate.required(testUser);
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      // inner gate returns true
      expect(result).toBe(true);
    }),
  );

  it.effect("required delegates to inner gate when device token is expired", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make({ ...testConfig, maxAge: 1 });
        const { cookieValue } = yield* service.issue(testUser.id);
        yield* TestClock.adjust("5 millis");

        const gate = TrustedDevice.gate(service, innerRequired);
        return yield* gate
          .required(testUser)
          .pipe(Effect.provide(Context.make(TrustedDeviceCookieRef, Option.some(cookieValue))));
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(result).toBe(true);
    }),
  );

  it.effect("required delegates to inner gate when device token is revoked", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        const { cookieValue } = yield* service.issue(testUser.id);
        yield* service.revokeAll(testUser.id);

        const gate = TrustedDevice.gate(service, innerRequired);
        return yield* gate
          .required(testUser)
          .pipe(Effect.provide(Context.make(TrustedDeviceCookieRef, Option.some(cookieValue))));
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(result).toBe(true);
    }),
  );

  it.effect("required delegates when the token belongs to a different user", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const service = yield* TrustedDevice.make(testConfig);
        // Issue for a different user
        const { cookieValue } = yield* service.issue("other-user-id");

        const gate = TrustedDevice.gate(service, innerRequired);
        // testUser.id !== "other-user-id"
        return yield* gate
          .required(testUser)
          .pipe(Effect.provide(Context.make(TrustedDeviceCookieRef, Option.some(cookieValue))));
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(result).toBe(true);
    }),
  );
});

/** An HMAC of `signed` under the test secret. */
const forge = (algorithm: "sha256" | "sha384", signed: string) =>
  Cipher.hmac(algorithm, Redacted.value(testConfig.secret), signed).pipe(
    Effect.map(Hex.encode),
    Effect.provide(PlatformCrypto.context()),
  );

describe("TrustedDeviceService under the cnsa2 profile", () => {
  it.effect("signs with HMAC-SHA384 under v2, and either profile reads both schemes", () =>
    Effect.gen(function* () {
      const program = Effect.gen(function* () {
        const classic = yield* TrustedDevice.make(testConfig);
        const cnsa2 = yield* Effect.provideService(
          TrustedDevice.make(testConfig),
          CryptoProfile.CryptoProfile,
          "cnsa2",
        );
        const v1 = (yield* classic.issue(testUser.id)).cookieValue;
        const v2 = (yield* cnsa2.issue(testUser.id)).cookieValue;
        // A v2 cookie carrying an HMAC-SHA256 is a downgrade, not a v2 cookie.
        const [, token = ""] = v2.split(".");
        const downgraded = `v2.${token}.${yield* forge("sha256", `v2.${token}`)}`;
        // The classic profile stores the device token's SHA-256 digest, so a v2
        // cookie it reads is signed here over a token it issued.
        const [, classicToken = ""] = v1.split(".");
        const v2OverClassic = `v2.${classicToken}.${yield* forge("sha384", `v2.${classicToken}`)}`;

        return {
          v1,
          v2,
          v2ByClassic: yield* classic.verify(v2OverClassic),
          cnsa2RowByClassic: yield* classic.verify(v2),
          v1ByCnsa2: yield* cnsa2.verify(v1),
          downgraded: yield* cnsa2.verify(downgraded),
        };
      }).pipe(Effect.provide(storeCtx));

      const result = yield* Effect.provide(program, Hooks.Default);
      expect(result.v1).toMatch(/^v1\.[^.]+\.[0-9a-f]{64}$/);
      expect(result.v2).toMatch(/^v2\.[^.]+\.[0-9a-f]{96}$/);
      expect(result.v2ByClassic).toEqual(Option.some(testUser.id));
      // A device trusted under cnsa2 is stored by its SHA-384 digest, which the
      // classic profile does not look up.
      expect(result.cnsa2RowByClassic).toEqual(Option.none());
      expect(result.v1ByCnsa2).toEqual(Option.some(testUser.id));
      expect(result.downgraded).toEqual(Option.none());
    }),
  );
});
