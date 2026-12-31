/**
 * The WebCrypto-backed primitives: AES-GCM sealing, HMAC, and the WebAuthn
 * signature check, with Node's `node:crypto` as the independent reference.
 */
import * as crypto from "node:crypto";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Array from "effect/Array";
import * as Cipher from "./Cipher.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services>) =>
  PlatformCrypto.provide(effect);

const enc = (text: string): Uint8Array => new TextEncoder().encode(text);

const flipLast = (bytes: Uint8Array): Uint8Array => {
  const copy = new Uint8Array(bytes);
  const index = copy.length - 1;
  const last = copy[index];
  assert(last !== undefined);
  copy[index] = last ^ 1;
  return copy;
};

describe("hmac and sha256", () => {
  it.effect("match node:crypto", () =>
    Effect.gen(function* () {
      const reference = crypto.createHmac("sha256", "key").update("data").digest();
      expect(yield* run(Cipher.hmac("sha256", "key", "data"))).toEqual(new Uint8Array(reference));
      const digest = crypto.createHash("sha256").update("data").digest();
      expect(yield* run(Cipher.sha256("data"))).toEqual(new Uint8Array(digest));
    }),
  );

  it.effect("refuses an empty key", () =>
    Effect.gen(function* () {
      const result = yield* run(Effect.result(Cipher.hmac("sha256", "", "data")));
      expect(result._tag).toBe("Failure");
    }),
  );
});

describe("aes256GcmSeal / aes256GcmOpen", () => {
  it.effect("opens what it sealed, and nothing under another key or tampered", () =>
    Effect.gen(function* () {
      const key = yield* run(Cipher.sha256("key"));
      const other = yield* run(Cipher.sha256("other"));
      const sealed = yield* run(Cipher.aes256GcmSeal(key, "payload"));
      expect(yield* run(Cipher.aes256GcmOpen(key, sealed))).toEqual(Option.some("payload"));
      expect(Option.isNone(yield* run(Cipher.aes256GcmOpen(other, sealed)))).toBe(true);
      const tampered = Buffer.from(sealed, "base64url");
      const index = tampered.length - 1;
      const last = tampered[index];
      assert(last !== undefined);
      tampered[index] = last ^ 1;
      expect(
        Option.isNone(yield* run(Cipher.aes256GcmOpen(key, tampered.toString("base64url")))),
      ).toBe(true);
      expect(Option.isNone(yield* run(Cipher.aes256GcmOpen(key, "dG9vc2hvcnQ")))).toBe(true);
      const empty = yield* run(Cipher.aes256GcmSeal(key, ""));
      expect(yield* run(Cipher.aes256GcmOpen(key, empty))).toEqual(Option.some(""));
    }),
  );

  it.effect.prop("opens any text it sealed, under its own key only", [Schema.String], ([text]) =>
    Effect.gen(function* () {
      const key = yield* run(Cipher.sha256("key"));
      const other = yield* run(Cipher.sha256("other"));
      const sealed = yield* run(Cipher.aes256GcmSeal(key, text));
      // Sealing writes UTF-8, which carries no lone surrogate: U+FFFD stands in for one.
      const written = Buffer.from(text, "utf8").toString("utf8");
      expect(yield* run(Cipher.aes256GcmOpen(key, sealed))).toEqual(Option.some(written));
      expect(Option.isNone(yield* run(Cipher.aes256GcmOpen(other, sealed)))).toBe(true);
    }),
  );

  it.effect("stores iv || tag || ciphertext, which node:crypto opens", () =>
    Effect.gen(function* () {
      const key = yield* run(Cipher.sha256("key"));
      const sealed = Buffer.from(yield* run(Cipher.aes256GcmSeal(key, "payload")), "base64url");
      const decipher = crypto.createDecipheriv("aes-256-gcm", key, sealed.subarray(0, 12));
      decipher.setAuthTag(sealed.subarray(12, 28));
      const opened = Buffer.concat([decipher.update(sealed.subarray(28)), decipher.final()]);
      expect(opened.toString("utf8")).toBe("payload");
    }),
  );

  it.effect("opens what node:crypto sealed in that layout", () =>
    Effect.gen(function* () {
      const key = yield* run(Cipher.sha256("key"));
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
      const ct = Buffer.concat([cipher.update("from-node", "utf8"), cipher.final()]);
      const sealed = Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64url");
      expect(yield* run(Cipher.aes256GcmOpen(key, sealed))).toEqual(Option.some("from-node"));
    }),
  );
});

describe("derToP1363", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

  it("gives an r || s that node:crypto verifies as ieee-p1363", () => {
    // Enough signatures that some r or s has its high bit set or is short.
    Array.forEach(Array.range(0, 63), (index) => {
      const message = enc(`message-${index}`);
      const p1363 = Cipher.derToP1363(crypto.sign("sha256", message, privateKey), 32);
      assert(Option.isSome(p1363) && p1363.value.length === 64);
      expect(
        crypto.verify(
          "sha256",
          message,
          { key: publicKey, dsaEncoding: "ieee-p1363" },
          p1363.value,
        ),
      ).toBe(true);
    });
  });

  it.each([
    ["an empty input", []],
    ["a non-SEQUENCE tag", [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]],
    ["a length that disagrees with the input", [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]],
    ["trailing bytes after s", [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]],
    ["a negative r", [0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x01]],
    ["a non-minimal leading zero", [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]],
    ["an empty integer", [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]],
    [
      "an r longer than the curve",
      [0x30, 0x26, 0x02, 0x21, ...Array.replicate(0x11, 33), 0x02, 0x01, 0x01],
    ],
  ])("refuses %s", (_label, bytes) => {
    expect(Cipher.derToP1363(new Uint8Array(bytes), 32)).toEqual(Option.none());
  });
});

describe("verifySpkiSignature", () => {
  const message = enc("authenticator-data || client-data-hash");

  it.effect("verifies an ES256 DER signature and refuses a tampered one or the raw form", () =>
    Effect.gen(function* () {
      const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const spki = new Uint8Array(publicKey.export({ format: "der", type: "spki" }));
      const der = new Uint8Array(crypto.sign("sha256", message, privateKey));
      const raw = new Uint8Array(
        crypto.sign("sha256", message, { key: privateKey, dsaEncoding: "ieee-p1363" }),
      );
      expect(yield* run(Cipher.verifySpkiSignature("ES256", spki, message, der))).toBe(true);
      expect(yield* run(Cipher.verifySpkiSignature("ES256", spki, flipLast(message), der))).toBe(
        false,
      );
      expect(yield* run(Cipher.verifySpkiSignature("ES256", spki, message, raw))).toBe(false);
    }),
  );

  const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const ed = crypto.generateKeyPairSync("ed25519");

  it.each([
    {
      algorithm: "RS256" as const,
      spki: rsa.publicKey.export({ format: "der", type: "spki" }),
      signature: crypto.sign("sha256", message, rsa.privateKey),
    },
    {
      algorithm: "EdDSA" as const,
      spki: ed.publicKey.export({ format: "der", type: "spki" }),
      signature: crypto.sign(null, message, ed.privateKey),
    },
  ])(
    "verifies $algorithm and refuses a tampered signature",
    async ({ algorithm, spki, signature }) => {
      const key = new Uint8Array(spki);
      const sig = new Uint8Array(signature);
      expect(
        await Effect.runPromise(run(Cipher.verifySpkiSignature(algorithm, key, message, sig))),
      ).toBe(true);
      expect(
        await Effect.runPromise(
          run(Cipher.verifySpkiSignature(algorithm, key, message, flipLast(sig))),
        ),
      ).toBe(false);
    },
  );

  it.effect("builds the same SPKI from a JWK as node:crypto", () =>
    Effect.gen(function* () {
      const { publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      const { x: firstText, y: secondText } = publicKey.export({ format: "jwk" });
      assert(firstText !== undefined && secondText !== undefined);
      const spki = yield* run(
        Cipher.jwkToSpkiDer("ES256", { kty: "EC", crv: "P-256", x: firstText, y: secondText }),
      );
      expect(spki).toEqual(new Uint8Array(publicKey.export({ format: "der", type: "spki" })));
    }),
  );
});
