// Integration tests: the statement verifiers and the service's attestation
// handling, over certificates built in-process (`testing/X509Builder.ts`) and
// the platform's crypto, with in-memory stores.
import * as Array from "effect/Array";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { Digest, KeyFormat, Signature } from "effect/crypto";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Errors from "../Errors.ts";
import { Hooks } from "../Hooks.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { memoryChallengeStore, memoryCredentialStore } from "../testing/MemoryStores.ts";
import {
  basicConstraints,
  certificate,
  derParts as der,
  distinguishedName,
  extendedKeyUsage,
  type Extension,
  keyUsage,
  makeSigner,
  pem,
  type Signer,
  signDer,
} from "../testing/X509Builder.ts";
import { profileSignedBy, readCertificate } from "../X509.ts";
import * as AuthenticatorMetadata from "./AuthenticatorMetadata.ts";
import * as WebAuthn from "./WebAuthn.ts";
import { anchoredChain, type StatementInput, verifyStatement } from "./WebAuthnAttestation.ts";
import { type CBORMap, type CBORValue, decodeCOSEPublicKey } from "./WebAuthnCodec.ts";

const DAY = 24 * 60 * 60 * 1000;
const NOW = DateTime.toEpochMillis(DateTime.nowUnsafe());
const VALID = { notBefore: NOW - DAY, notAfter: NOW + 365 * DAY };
const AAGUID = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
const AAGUID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10";

// `Digest.layerWebCrypto` builds synchronously, from the `WebCrypto` reference.
const platformDigest = Effect.runSync(
  Effect.provide(Effect.service(Digest.Digest), Digest.layerWebCrypto),
);

const crypto = Context.merge(PlatformCrypto.context(), Context.make(Digest.Digest, platformDigest));

const run = <A, E>(effect: Effect.Effect<A, E, Signature.Signature | Digest.Digest>) =>
  Effect.provide(effect, crypto);

const concat = der.concat;

// --- CBOR -------------------------------------------------------------------

type Cbor = CBORValue | ReadonlyArray<Cbor> | ReadonlyMap<string | number, Cbor>;

const head = (major: number, count: number): Uint8Array => {
  const type = major << 5;
  if (count < 24) return Uint8Array.of(type | count);
  if (count < 256) return Uint8Array.of(type | 24, count);
  if (count < 65536) return Uint8Array.of(type | 25, count >> 8, count & 0xff);
  return Uint8Array.of(
    type | 26,
    count >>> 24,
    (count >>> 16) & 0xff,
    (count >>> 8) & 0xff,
    count & 0xff,
  );
};

const isCborArray = (value: Cbor): value is ReadonlyArray<Cbor> => globalThis.Array.isArray(value);

const cbor = (value: Cbor): Uint8Array => {
  if (Predicate.isNumber(value)) return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Predicate.isBigInt(value)) return cbor(Number(value));
  if (Predicate.isString(value)) {
    const bytes = new TextEncoder().encode(value);
    return concat(head(3, bytes.length), bytes);
  }
  if (Predicate.isBoolean(value)) return Uint8Array.of(value ? 0xf5 : 0xf4);
  if (Predicate.isNull(value)) return Uint8Array.of(0xf6);
  if (Predicate.isUndefined(value)) return Uint8Array.of(0xf7);
  if (Predicate.isUint8Array(value)) return concat(head(2, value.length), value);
  if (isCborArray(value)) return concat(head(4, value.length), ...Array.map(value, cbor));
  return concat(
    head(5, value.size),
    ...globalThis.Array.from(value, ([key, item]) => concat(cbor(key), cbor(item))),
  );
};

/** A statement map as the codec decodes it: string keys, byte strings and arrays as they are. */
const statementOf = (entries: ReadonlyArray<readonly [string, CBORValue]>): CBORMap =>
  new Map(entries);

// --- Keys and authenticator data --------------------------------------------

const EcJwk = Schema.Struct({ x: Schema.String, y: Schema.String });

/** A P-256 signer's key as an ES256 COSE key, with its raw coordinates. */
const coseKeyOf = (signer: Signer) =>
  Effect.gen(function* () {
    const jwk = yield* Schema.decodeUnknownEffect(EcJwk)(
      yield* Effect.orDie(KeyFormat.encode(KeyFormat.jwk, signer.keys.publicKey)),
    );

    const firstBytes = new Uint8Array(Buffer.from(jwk.x, "base64url"));
    const secondBytes = new Uint8Array(Buffer.from(jwk.y, "base64url"));
    const encoded = cbor(
      new Map<number, Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, firstBytes],
        [-3, secondBytes],
      ]),
    );
    return { encoded, x: firstBytes, y: secondBytes };
  });

const RP_ID_HASH = new Uint8Array(32).fill(7);
const authenticatorDataFor = (
  coseKey: Uint8Array,
  aaguid: Uint8Array,
  rpIdHash: Uint8Array,
  credentialId: Uint8Array,
) =>
  concat(
    rpIdHash,
    Uint8Array.of(0x45),
    new Uint8Array(4),
    aaguid,
    Uint8Array.of(0, credentialId.length),
    credentialId,
    coseKey,
  );

const sha256 = (bytes: Uint8Array) =>
  Effect.flatMap(Digest.Digest, (digest) => digest.digest(Digest.sha256, bytes));

/** A credential (a P-256 signer), its COSE key and SPKI, and the data a statement covers. */
const credentialFixture = (
  aaguid: Uint8Array = AAGUID,
  rpIdHash: Uint8Array = RP_ID_HASH,
  clientData: Uint8Array = new TextEncoder().encode("client data"),
) =>
  Effect.gen(function* () {
    const signer = yield* makeSigner("credential");
    const key = yield* coseKeyOf(signer);
    const credentialId = globalThis.crypto.getRandomValues(new Uint8Array(20));
    const authenticatorData = authenticatorDataFor(key.encoded, aaguid, rpIdHash, credentialId);
    const clientDataHash = yield* sha256(clientData);

    return { signer, key, credentialId, authenticatorData, clientDataHash, aaguid };
  });

type Fixture = Effect.Success<ReturnType<typeof credentialFixture>>;

const inputFor = (
  fixture: Fixture,
  format: string,
  statement: CBORMap,
): Effect.Effect<StatementInput> =>
  Effect.map(
    Effect.orDie(Effect.fromResult(decodeCOSEPublicKey(fixture.key.encoded))),
    ([credentialKey]) => ({
      format,
      statement,
      authenticatorData: fixture.authenticatorData,
      clientDataHash: fixture.clientDataHash,
      credentialId: fixture.credentialId,
      credentialKey,
      credentialAlgorithm: -7,
      credentialSpki: fixture.signer.spki,
      aaguid: fixture.aaguid,
      allowsAlgorithm: () => true,
    }),
  );

const verify = (input: StatementInput) => Effect.result(verifyStatement(input));

// --- A PKI for attestation certificates --------------------------------------

const ATTESTATION_SUBJECT = distinguishedName([
  ["2.5.4.6", "AU"],
  ["2.5.4.10", "Example Authenticators"],
  ["2.5.4.11", "Authenticator Attestation"],
  ["2.5.4.3", "Example Key Batch 1"],
]);

const aaguidExtension = (aaguid: Uint8Array, critical = false): Extension => ({
  id: "1.3.6.1.4.1.45724.1.1.4",
  critical,
  value: der.octets(aaguid),
});

const makePki = Effect.fn("makePki")(function* () {
  const root = yield* makeSigner("Example Attestation Root");
  const intermediate = yield* makeSigner("Example Attestation CA");
  const rootDer = yield* certificate({
    subject: root,
    issuer: root,
    ...VALID,
    extensions: [basicConstraints(true), keyUsage(5, 6)],
  });
  const intermediateDer = yield* certificate({
    subject: intermediate,
    issuer: root,
    ...VALID,
    extensions: [basicConstraints(true, 0), keyUsage(5, 6)],
  });

  return { root, intermediate, rootDer, intermediateDer };
});

type Pki = Effect.Success<ReturnType<typeof makePki>>;

const attestationCertificate = (
  authority: Pki,
  subject: Signer,
  options: {
    readonly subjectName?: Uint8Array;
    readonly extensions?: ReadonlyArray<Extension>;
    readonly notAfter?: number;
  } = {},
) =>
  certificate({
    subject,
    issuer: authority.intermediate,
    subjectName: options.subjectName ?? ATTESTATION_SUBJECT,
    notBefore: VALID.notBefore,
    notAfter: options.notAfter ?? VALID.notAfter,
    extensions: options.extensions ?? [basicConstraints(false), aaguidExtension(AAGUID)],
  });

/** A `packed` statement with an attestation certificate chain. */
const packedStatement = (
  authority: Pki,
  fixture: Fixture,
  options: Parameters<typeof attestationCertificate>[2] & { readonly signWith?: Signer } = {},
) =>
  Effect.gen(function* () {
    const attester = yield* makeSigner("attester");
    const leaf = yield* attestationCertificate(authority, attester, options);
    const sig = yield* signDer(
      options.signWith ?? attester,
      concat(fixture.authenticatorData, fixture.clientDataHash),
    );

    return statementOf([
      ["alg", -7],
      ["sig", sig],
      ["x5c", [leaf, authority.intermediateDer]],
    ]);
  });

const reasonOf = (
  result: { readonly _tag: string } & (
    | { readonly failure: string }
    | { readonly success: unknown }
  ),
) => ("failure" in result ? result.failure : "verified");

// --- tpm ---

const u16 = (value: number) => Uint8Array.of(value >> 8, value & 0xff);
const sized = (bytes: Uint8Array) => concat(u16(bytes.length), bytes);

const pubAreaOf = (left: Uint8Array, right: Uint8Array) =>
  concat(
    u16(0x0023),
    u16(0x000b),
    new Uint8Array(4),
    sized(new Uint8Array(0)),
    u16(0x0010),
    u16(0x0010),
    u16(0x0003),
    u16(0x0010),
    sized(left),
    sized(right),
  );

const tpmStatement = (
  authority: Pki,
  fixture: Fixture,
  options: { readonly pubArea?: Uint8Array; readonly extraData?: Uint8Array } = {},
) =>
  Effect.gen(function* () {
    const pubArea = options.pubArea ?? pubAreaOf(fixture.key.x, fixture.key.y);
    const extraData =
      options.extraData ??
      (yield* sha256(concat(fixture.authenticatorData, fixture.clientDataHash)));
    const certInfo = concat(
      Uint8Array.of(0xff, 0x54, 0x43, 0x47),
      u16(0x8017),
      sized(new Uint8Array(0)),
      sized(extraData),
      new Uint8Array(17 + 8),
      sized(concat(u16(0x000b), yield* sha256(pubArea))),
      sized(new Uint8Array(0)),
    );
    const aik = yield* makeSigner("aik");
    const aikCertificate = yield* attestationCertificate(authority, aik, {
      subjectName: der.sequence(),
      extensions: [
        basicConstraints(false),
        extendedKeyUsage("2.23.133.8.3"),
        aaguidExtension(AAGUID),
      ],
    });

    return statementOf([
      ["ver", "2.0"],
      ["alg", -7],
      ["x5c", [aikCertificate, authority.intermediateDer]],
      ["sig", yield* signDer(aik, certInfo)],
      ["certInfo", certInfo],
      ["pubArea", pubArea],
    ]);
  });

// --- android-key ---

/** An explicit `[number]` context tag, in high-tag form past 30. */
const explicit = (number: number, ...parts: ReadonlyArray<Uint8Array>) => {
  const body = der.concat(...parts);
  const length = body.length < 0x80 ? Uint8Array.of(body.length) : Uint8Array.of(0x81, body.length);
  const tag =
    number < 31
      ? Uint8Array.of(0xa0 | number)
      : Uint8Array.of(0xbf, ...(number >= 128 ? [0x80 | (number >> 7)] : []), number & 0x7f);
  return der.concat(tag, length, body);
};
const enumerated = (value: number) => der.tlv(0x0a, Uint8Array.of(value));
const signPurpose = explicit(1, der.tlv(0x31, der.integer("02")));
const generated = explicit(702, der.integer("00"));

const description = (
  challenge: Uint8Array,
  lists: {
    readonly software?: ReadonlyArray<Uint8Array>;
    readonly hardware?: ReadonlyArray<Uint8Array>;
  },
  securityLevel = 1,
): Extension => ({
  id: "1.3.6.1.4.1.11129.2.1.17",
  value: der.sequence(
    der.integer("03"),
    enumerated(securityLevel),
    der.integer("04"),
    enumerated(securityLevel),
    der.octets(challenge),
    der.octets(new Uint8Array(0)),
    der.sequence(...(lists.software ?? [])),
    der.sequence(...(lists.hardware ?? [])),
  ),
});

const androidStatement = (authority: Pki, fixture: Fixture, keyDescription: Extension) =>
  Effect.gen(function* () {
    const leaf = yield* attestationCertificate(authority, fixture.signer, {
      subjectName: distinguishedName([["2.5.4.3", "Android Keystore Key"]]),
      extensions: [keyDescription],
    });

    return statementOf([
      ["alg", -7],
      [
        "sig",
        yield* signDer(fixture.signer, concat(fixture.authenticatorData, fixture.clientDataHash)),
      ],
      ["x5c", [leaf, authority.intermediateDer]],
    ]);
  });

const nonceExtension = (nonce: Uint8Array): Extension => ({
  id: "1.2.840.113635.100.8.2",
  value: der.sequence(der.tlv(0xa1, der.octets(nonce))),
});

describe("WebAuthn attestation statements", () => {
  it.effect("verifies a packed statement with a certificate chain", () =>
    Effect.gen(function* () {
      const result = yield* run(
        Effect.gen(function* () {
          const authority = yield* makePki();
          const fixture = yield* credentialFixture();
          return yield* verify(
            yield* inputFor(fixture, "packed", yield* packedStatement(authority, fixture)),
          );
        }),
      );
      assert.ok("success" in result);
      expect(result.success.kind).toBe("certified");
    }),
  );

  it.effect(
    "refuses a packed statement signed by another key, or with a subject that is not an attestation subject",
    () =>
      Effect.gen(function* () {
        const reasons = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const fixture = yield* credentialFixture();
            const stranger = yield* makeSigner("stranger");
            const cases = [
              yield* packedStatement(authority, fixture, { signWith: stranger }),
              yield* packedStatement(authority, fixture, {
                subjectName: distinguishedName([["2.5.4.3", "No OU"]]),
              }),
              yield* packedStatement(authority, fixture, {
                extensions: [basicConstraints(false), aaguidExtension(new Uint8Array(16))],
              }),
              yield* packedStatement(authority, fixture, {
                extensions: [basicConstraints(true), aaguidExtension(AAGUID)],
              }),
            ];
            return yield* Effect.forEach(
              cases,
              (statement) =>
                Effect.flatMap(inputFor(fixture, "packed", statement), (input) =>
                  Effect.map(verify(input), reasonOf),
                ),
              { concurrency: 1 },
            );
          }),
        );
        expect(reasons).toEqual([
          "'packed' statement: the attestation signature does not verify",
          "'packed' statement: the attestation certificate's subject is not an attestation subject",
          "'packed' statement: the attestation certificate names another AAGUID",
          "'packed' statement: the attestation certificate is a CA",
        ]);
      }),
  );

  it.effect(
    "verifies a self-signed packed statement only under the credential's own algorithm",
    () =>
      Effect.gen(function* () {
        const [self, mismatched] = yield* run(
          Effect.gen(function* () {
            const fixture = yield* credentialFixture();
            const sig = yield* signDer(
              fixture.signer,
              concat(fixture.authenticatorData, fixture.clientDataHash),
            );
            const ok = yield* verify(
              yield* inputFor(
                fixture,
                "packed",
                statementOf([
                  ["alg", -7],
                  ["sig", sig],
                ]),
              ),
            );
            const other = yield* verify(
              yield* inputFor(
                fixture,
                "packed",
                statementOf([
                  ["alg", -257],
                  ["sig", sig],
                ]),
              ),
            );

            return [ok, other] as const;
          }),
        );
        assert.ok("success" in self);
        expect(self.success.kind).toBe("self");
        expect(reasonOf(mismatched)).toBe(
          "'packed' statement: a self attestation names another algorithm than the credential",
        );
      }),
  );

  it.effect(
    "reads none only when its statement is empty, and refuses a format it does not verify",
    () =>
      Effect.gen(function* () {
        const [empty, filled, safetyNet] = yield* run(
          Effect.gen(function* () {
            const fixture = yield* credentialFixture();

            return [
              yield* verify(yield* inputFor(fixture, "none", statementOf([]))),
              yield* verify(
                yield* inputFor(fixture, "none", statementOf([["sig", new Uint8Array(1)]])),
              ),
              yield* verify(yield* inputFor(fixture, "android-safetynet", statementOf([]))),
            ] as const;
          }),
        );
        assert.ok("success" in empty);
        expect(empty.success.kind).toBe("none");
        expect(reasonOf(filled)).toBe("'none' statement: a 'none' statement is not empty");
        expect(reasonOf(safetyNet)).toBe("attestation format 'android-safetynet' is not supported");
      }),
  );

  it.effect(
    "verifies a fido-u2f statement over the U2F registration data, from one certificate",
    () =>
      Effect.gen(function* () {
        const [single, chained] = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const fixture = yield* credentialFixture(new Uint8Array(16));
            const attester = yield* makeSigner("u2f");
            const leaf = yield* attestationCertificate(authority, attester);
            const sig = yield* signDer(
              attester,
              concat(
                Uint8Array.of(0),
                RP_ID_HASH,
                fixture.clientDataHash,
                fixture.credentialId,
                Uint8Array.of(4),
                fixture.key.x,
                fixture.key.y,
              ),
            );

            return [
              yield* verify(
                yield* inputFor(
                  fixture,
                  "fido-u2f",
                  statementOf([
                    ["sig", sig],
                    ["x5c", [leaf]],
                  ]),
                ),
              ),
              yield* verify(
                yield* inputFor(
                  fixture,
                  "fido-u2f",
                  statementOf([
                    ["sig", sig],
                    ["x5c", [leaf, authority.intermediateDer]],
                  ]),
                ),
              ),
            ] as const;
          }),
        );
        assert.ok("success" in single);
        expect(single.success.kind).toBe("certified");
        expect(reasonOf(chained)).toBe(
          "'fido-u2f' statement: a 'fido-u2f' statement holds more than one certificate",
        );
      }),
  );

  describe("tpm", () => {
    it.effect("verifies a TPM certification of the credential's key over this registration", () =>
      Effect.gen(function* () {
        const result = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const fixture = yield* credentialFixture();
            return yield* verify(
              yield* inputFor(fixture, "tpm", yield* tpmStatement(authority, fixture)),
            );
          }),
        );
        assert.ok("success" in result);
        expect(result.success.kind).toBe("certified");
      }),
    );

    it.effect("refuses a certification of another key or of another registration", () =>
      Effect.gen(function* () {
        const reasons = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const fixture = yield* credentialFixture();
            const other = yield* coseKeyOf(yield* makeSigner("other"));
            const cases = [
              yield* tpmStatement(authority, fixture, { pubArea: pubAreaOf(other.x, other.y) }),
              yield* tpmStatement(authority, fixture, { extraData: new Uint8Array(32) }),
            ];
            return yield* Effect.forEach(
              cases,
              (statement) =>
                Effect.flatMap(inputFor(fixture, "tpm", statement), (input) =>
                  Effect.map(verify(input), reasonOf),
                ),
              { concurrency: 1 },
            );
          }),
        );
        expect(reasons).toEqual([
          "'tpm' statement: pubArea holds another key than the credential",
          "'tpm' statement: certInfo was not made for this registration",
        ]);
      }),
    );
  });

  describe("android-key", () => {
    it.effect(
      "verifies a key the trusted environment generated for signing for this challenge",
      () =>
        Effect.gen(function* () {
          const result = yield* run(
            Effect.gen(function* () {
              const authority = yield* makePki();
              const fixture = yield* credentialFixture();
              const statement = yield* androidStatement(
                authority,
                fixture,
                description(fixture.clientDataHash, { hardware: [signPurpose, generated] }),
              );
              return yield* verify(yield* inputFor(fixture, "android-key", statement));
            }),
          );
          assert.ok("success" in result);
          expect(result.success.kind).toBe("certified");
        }),
    );

    it.effect("refuses a software key, another challenge and a key for all applications", () =>
      Effect.gen(function* () {
        const reasons = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const fixture = yield* credentialFixture();
            const descriptions = [
              description(fixture.clientDataHash, { software: [signPurpose, generated] }),
              description(fixture.clientDataHash, { hardware: [signPurpose, generated] }, 0),
              description(new Uint8Array(32), { hardware: [signPurpose, generated] }),
              description(fixture.clientDataHash, {
                software: [explicit(600, der.tlv(0x05, new Uint8Array(0)))],
                hardware: [signPurpose, generated],
              }),
            ];
            return yield* Effect.forEach(
              descriptions,
              (keyDescription) =>
                Effect.gen(function* () {
                  const statement = yield* androidStatement(authority, fixture, keyDescription);

                  return reasonOf(
                    yield* verify(yield* inputFor(fixture, "android-key", statement)),
                  );
                }),
              { concurrency: 1 },
            );
          }),
        );
        expect(reasons).toEqual(
          Array.replicate(
            "'android-key' statement: the key description does not describe a hardware key for this challenge",
            4,
          ),
        );
      }),
    );
  });

  it.effect("verifies an apple statement whose nonce covers this registration", () =>
    Effect.gen(function* () {
      const [good, bad] = yield* run(
        Effect.gen(function* () {
          const authority = yield* makePki();
          const fixture = yield* credentialFixture();
          const statementWith = (nonce: Uint8Array) =>
            Effect.map(
              attestationCertificate(authority, fixture.signer, {
                subjectName: distinguishedName([["2.5.4.3", "Apple credential"]]),
                extensions: [nonceExtension(nonce)],
              }),
              (leaf) => statementOf([["x5c", [leaf, authority.intermediateDer]]]),
            );
          const nonce = yield* sha256(concat(fixture.authenticatorData, fixture.clientDataHash));

          return [
            yield* verify(yield* inputFor(fixture, "apple", yield* statementWith(nonce))),
            yield* verify(
              yield* inputFor(fixture, "apple", yield* statementWith(new Uint8Array(32))),
            ),
          ] as const;
        }),
      );
      assert.ok("success" in good);
      expect(good.success.kind).toBe("certified");
      expect(reasonOf(bad)).toBe("'apple' statement: the attestation nonce does not match");
    }),
  );
});

/** Certificates read for a test, which built them to parse. */
const certificatesOf = (items: ReadonlyArray<Uint8Array>) =>
  Array.map(items, (item) => {
    const read = readCertificate(item);
    assert.ok(Result.isSuccess(read));
    return read.success;
  });

const chainOf = (items: readonly [Uint8Array, ...ReadonlyArray<Uint8Array>]) => {
  const [leaf, ...rest] = certificatesOf(items);
  assert.ok(leaf !== undefined);
  return [leaf, ...rest] as const;
};

const chainCheck = (anchors: ReadonlyArray<Uint8Array>) => ({
  anchors: certificatesOf(anchors),
  now: NOW,
  toleranceMs: 60_000,
  minRsaModulusBits: 2048,
  maxPathLength: 6,
  signedBy: profileSignedBy("classic", PlatformCrypto.context()),
});

describe("WebAuthn attestation chains", () => {
  it.effect("anchors a chain only at a configured root, with every certificate valid", () =>
    Effect.gen(function* () {
      const outcomes = yield* run(
        Effect.gen(function* () {
          const authority = yield* makePki();
          const other = yield* makePki();
          const leafDer = yield* attestationCertificate(authority, yield* makeSigner("attester"));
          const shortLived = yield* attestationCertificate(
            authority,
            yield* makeSigner("attester"),
            {
              notAfter: NOW - 2 * 60_000,
            },
          );

          const chain = chainOf([leafDer, authority.intermediateDer]);
          return [
            yield* anchoredChain(chain, chainCheck([authority.rootDer])),
            yield* anchoredChain(chain, chainCheck([other.rootDer])),
            yield* anchoredChain(
              chainOf([shortLived, authority.intermediateDer]),
              chainCheck([authority.rootDer]),
            ),
            yield* anchoredChain(chain, chainCheck([leafDer])),
          ];
        }),
      );
      expect(outcomes).toEqual([true, false, false, true]);
    }),
  );
});

// --- The service -------------------------------------------------------------

const RP_ID = "example.com";
const user = { id: "user-1", name: "ada@example.com", displayName: "Ada" };

const baseConfig: WebAuthn.WebAuthnConfig = {
  relyingPartyId: RP_ID,
  relyingPartyName: "Example",
  expectedOrigin: "https://example.com",
};

const hooks = Effect.runSync(Effect.provide(Hooks, Hooks.Default));

/** A service over fresh in-memory stores, and the store it writes passkeys to. */
const serviceWith = (config: Partial<WebAuthn.WebAuthnConfig>) =>
  Effect.gen(function* () {
    const credentials = memoryCredentialStore();
    const service = yield* WebAuthn.make({ ...baseConfig, ...config }).pipe(
      Effect.provideService(WebAuthn.ChallengeStore, memoryChallengeStore()),
      Effect.provideService(WebAuthn.CredentialStore, credentials),
      Effect.provideService(Hooks, hooks),
      Effect.provide(crypto),
    );

    return { service, credentials };
  });

const encodeClientData = Schema.encodeSync(
  Schema.fromJsonString(
    Schema.Struct({ type: Schema.String, challenge: Schema.String, origin: Schema.String }),
  ),
);

const clientDataFor = (type: string, challenge: Uint8Array) =>
  new TextEncoder().encode(
    encodeClientData({
      type,
      challenge: Buffer.from(challenge).toString("base64url"),
      origin: "https://example.com",
    }),
  );

/**
 * Register a passkey whose attestation `statementFor` builds over the
 * registration's own data; the outcome and the fixture.
 */
const registerWith = (
  service: typeof WebAuthn.WebAuthnService.Service,
  statementFor: (
    fixture: Fixture,
  ) => Effect.Effect<readonly [string, CBORMap], never, Signature.Signature | Digest.Digest>,
  aaguid = AAGUID,
) =>
  Effect.gen(function* () {
    const registration = yield* service.generateRegistrationChallenge(user);
    const clientDataJSON = clientDataFor("webauthn.create", registration.challenge);
    const fixture = yield* credentialFixture(
      aaguid,
      yield* sha256(new TextEncoder().encode(RP_ID)),
      clientDataJSON,
    );
    const [format, statement] = yield* statementFor(fixture);
    const attestationObject = cbor(
      new Map<string, Cbor>([
        ["fmt", format],
        ["attStmt", statement],
        ["authData", fixture.authenticatorData],
      ]),
    );
    const outcome = yield* Effect.exit(
      service.verifyRegistration(user.id, registration.challenge, {
        credentialId: fixture.credentialId,
        attestationObject,
        clientDataJSON,
      }),
    );

    return { outcome, fixture, registration };
  });

const selfStatement = (fixture: Fixture) =>
  Effect.map(
    signDer(fixture.signer, concat(fixture.authenticatorData, fixture.clientDataHash)),
    (sig) =>
      [
        "packed",
        statementOf([
          ["alg", -7],
          ["sig", sig],
        ]),
      ] as const,
  );

const messageOf = (exit: Exit.Exit<unknown, unknown>) =>
  Exit.match(exit, {
    onSuccess: () => "registered",
    onFailure: (cause) => {
      const failure = Cause.findErrorOption(cause);
      return Option.match(failure, {
        onNone: () => "defect",
        onSome: (error) =>
          error instanceof Errors.WebAuthnVerificationError ? error.message : "other failure",
      });
    },
  });

describe("WebAuthnService attestation", () => {
  it.live("asks for the configured conveyance and records an anchored attestation", () =>
    Effect.gen(function* () {
      const { conveyance, stored } = yield* run(
        Effect.gen(function* () {
          const authority = yield* makePki();
          const { service, credentials } = yield* serviceWith({
            attestation: "direct",
            attestationTrust: { roots: [pem(authority.rootDer)] },
          });
          const { outcome, registration } = yield* registerWith(service, (fixture) =>
            Effect.map(
              packedStatement(authority, fixture),
              (statement) => ["packed", statement] as const,
            ),
          );

          assert.ok(Exit.isSuccess(outcome));
          return {
            conveyance: registration.attestation,
            stored: yield* credentials.get(outcome.value.credential.id),
          };
        }),
      );
      expect(conveyance).toBe("direct");
      expect(Option.map(stored, (credential) => credential.attestation)).toEqual(
        Option.some({ format: "packed", trust: "anchored" }),
      );
    }),
  );

  it.effect(
    "records an unanchored or self attestation, and refuses both under requireAttestation",
    () =>
      Effect.gen(function* () {
        const outcomes = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const stranger = yield* makePki();
            const trust = { roots: [stranger.rootDer] };
            const lenient = yield* serviceWith({
              attestation: "direct",
              attestationTrust: trust,
            });
            const strict = yield* serviceWith({
              attestation: "direct",
              attestationTrust: trust,
              authenticatorPolicy: { requireAttestation: true },
            });

            const packed = (fixture: Fixture) =>
              Effect.map(
                packedStatement(authority, fixture),
                (statement) => ["packed", statement] as const,
              );
            const recorded = (exit: Exit.Exit<WebAuthn.RegistrationResult, unknown>) =>
              Exit.isSuccess(exit) ? exit.value.credential.attestation : messageOf(exit);
            return [
              recorded((yield* registerWith(lenient.service, packed)).outcome),
              recorded((yield* registerWith(lenient.service, selfStatement)).outcome),
              messageOf((yield* registerWith(strict.service, packed)).outcome),
              messageOf((yield* registerWith(strict.service, selfStatement)).outcome),
            ];
          }),
        );
        expect(outcomes).toEqual([
          { format: "packed", trust: "unanchored" },
          { format: "packed", trust: "self" },
          "This passkey's attestation is not trusted",
          "This passkey's attestation is not trusted",
        ]);
      }),
  );

  it.effect("refuses a statement that does not verify, and leaves it unverified under none", () =>
    Effect.gen(function* () {
      const outcomes = yield* run(
        Effect.gen(function* () {
          const authority = yield* makePki();
          const broken = (fixture: Fixture) =>
            Effect.map(
              packedStatement(authority, fixture, { signWith: fixture.signer }),
              (statement) => ["packed", statement] as const,
            );
          const direct = yield* serviceWith({
            attestation: "direct",
            attestationTrust: { roots: [authority.rootDer] },
          });
          const none = yield* serviceWith({});
          const noneOutcome = (yield* registerWith(none.service, broken)).outcome;

          return [
            messageOf((yield* registerWith(direct.service, broken)).outcome),
            Exit.isSuccess(noneOutcome)
              ? noneOutcome.value.credential.attestation
              : messageOf(noneOutcome),
          ];
        }),
      );
      expect(outcomes).toEqual([
        "Invalid attestation statement: 'packed' statement: the attestation signature does not verify",
        { format: "packed", trust: "none" },
      ]);
    }),
  );

  it.effect(
    "refuses at sign-in a passkey not recorded as anchored once requireAttestation is set",
    () =>
      Effect.gen(function* () {
        const message = yield* run(
          Effect.gen(function* () {
            const authority = yield* makePki();
            const credentials = memoryCredentialStore();
            const build = (config: Partial<WebAuthn.WebAuthnConfig>) =>
              WebAuthn.make({ ...baseConfig, ...config }).pipe(
                Effect.provideService(WebAuthn.ChallengeStore, memoryChallengeStore()),
                Effect.provideService(WebAuthn.CredentialStore, credentials),
                Effect.provideService(Hooks, hooks),
                Effect.provide(crypto),
              );
            const trust = { roots: [authority.rootDer] };
            const before = yield* build({});
            const { fixture } = yield* registerWith(before, selfStatement);
            const after = yield* build({
              attestation: "direct",
              attestationTrust: trust,
              authenticatorPolicy: { requireAttestation: true },
            });
            const challenge = yield* after.generateAuthenticationChallenge(user.id);
            const authenticatorData = concat(
              yield* sha256(new TextEncoder().encode(RP_ID)),
              Uint8Array.of(0x05),
              Uint8Array.of(0, 0, 0, 1),
            );
            const clientDataJSON = clientDataFor("webauthn.get", challenge.challenge);
            const signature = yield* signDer(
              fixture.signer,
              concat(authenticatorData, yield* sha256(clientDataJSON)),
            );

            return messageOf(
              yield* Effect.exit(
                after.verifyAuthentication(challenge.challenge, {
                  credentialId: fixture.credentialId,
                  authenticatorData,
                  clientDataJSON,
                  signature,
                }),
              ),
            );
          }),
        );
        expect(message).toBe("This passkey's attestation is not trusted");
      }),
  );

  it.effect("dies at build without attestationTrust, or with requireAttestation under none", () =>
    Effect.gen(function* () {
      const exits = yield* run(
        Effect.all(
          [
            Effect.exit(serviceWith({ attestation: "direct" })),
            Effect.exit(serviceWith({ authenticatorPolicy: { requireAttestation: true } })),
            Effect.exit(
              serviceWith({
                attestation: "direct",
                attestationTrust: { roots: ["not a certificate"] },
              }),
            ),
          ],
          { concurrency: 1 },
        ),
      );
      expect(
        exits.map(
          (exit) =>
            Exit.isFailure(exit) &&
            Cause.squash(exit.cause) instanceof WebAuthn.WebAuthnConfigError,
        ),
      ).toEqual([true, true, true]);
    }),
  );
});

// --- FIDO metadata -------------------------------------------------------------

const base64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
const base64url = (text: string) => Buffer.from(text).toString("base64url");
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const p1363 = (signer: Signer, message: Uint8Array) =>
  Effect.flatMap(Signature.Signature, (signature) =>
    Effect.orDie(signature.sign(signer.keys.privateKey, message)),
  );

/** An MDS3 BLOB signed ES256 by a signing certificate under `authority`'s intermediate. */
const metadataBlob = (authority: Pki, payload: ReturnType<typeof payloadWith>) =>
  Effect.gen(function* () {
    const signer = yield* makeSigner("FIDO Metadata Signer");
    const signerDer = yield* certificate({
      subject: signer,
      issuer: authority.intermediate,
      ...VALID,
      extensions: [basicConstraints(false), keyUsage(0)],
    });
    const header = base64url(
      encodeJson({
        alg: "ES256",
        typ: "JWT",
        x5c: [base64(signerDer), base64(authority.intermediateDer)],
      }),
    );
    const body = base64url(encodeJson(payload));
    const signature = yield* p1363(signer, new TextEncoder().encode(`${header}.${body}`));

    return `${header}.${body}.${Buffer.from(signature).toString("base64url")}`;
  });

const payloadWith = (entries: ReadonlyArray<unknown>, nextUpdate = "2999-01-01") => ({
  legalHeader: "test",
  no: 7,
  nextUpdate,
  entries,
});

const readMetadata = (blob: string, root: Uint8Array) =>
  Effect.result(AuthenticatorMetadata.read(blob, { root: pem(root) }));

describe("AuthenticatorMetadata", () => {
  it.live("reads a BLOB signed under the root, and refuses another root or a changed payload", () =>
    Effect.gen(function* () {
      const [read, foreign, tampered] = yield* run(
        Effect.gen(function* () {
          const fido = yield* makePki();
          const other = yield* makePki();
          const blob = yield* metadataBlob(
            fido,
            payloadWith([
              {
                aaguid: AAGUID_TEXT.toUpperCase(),
                metadataStatement: {
                  description: "Example Key",
                  attestationRootCertificates: [base64(fido.rootDer)],
                },
                statusReports: [
                  { status: "FIDO_CERTIFIED", effectiveDate: "2024-01-01" },
                  { status: "REVOKED", effectiveDate: "2025-01-01" },
                ],
              },
            ]),
          );

          const [header, , signature] = blob.split(".");
          const forged = `${header}.${base64url(encodeJson(payloadWith([])))}.${signature}`;
          return [
            yield* readMetadata(blob, fido.rootDer),
            yield* readMetadata(blob, other.rootDer),
            yield* readMetadata(forged, fido.rootDer),
          ] as const;
        }),
      );
      assert.ok(Result.isSuccess(read));
      expect(read.success.serial).toBe(7);
      expect(read.success.entries).toEqual([
        {
          aaguid: Option.some(AAGUID_TEXT),
          attestationCertificateKeyIdentifiers: [],
          description: Option.some("Example Key"),
          attestationRootCertificates: [expect.any(Uint8Array)],
          status: Option.some("REVOKED"),
        },
      ]);
      expect(Result.isFailure(foreign) && foreign.failure.message).toBe(
        "FIDO metadata signing certificate does not chain to the root",
      );
      expect(Result.isFailure(tampered) && tampered.failure.message).toBe(
        "FIDO metadata signature does not verify",
      );
    }),
  );

  it.live(
    "anchors a model at its metadata roots while the BLOB is usable, and refuses a compromised model",
    () =>
      Effect.gen(function* () {
        const outcomes = yield* run(
          Effect.gen(function* () {
            const vendor = yield* makePki();
            const fido = yield* makePki();

            const entry = (status: string) => ({
              aaguid: AAGUID_TEXT,
              metadataStatement: { attestationRootCertificates: [base64(vendor.rootDer)] },
              statusReports: [{ status }],
            });
            const metadataFor = (status: string, nextUpdate?: string) =>
              Effect.flatMap(metadataBlob(fido, payloadWith([entry(status)], nextUpdate)), (blob) =>
                Effect.orDie(AuthenticatorMetadata.read(blob, { root: fido.rootDer })),
              );
            const packed = (fixture: Fixture) =>
              Effect.map(
                packedStatement(vendor, fixture),
                (statement) => ["packed", statement] as const,
              );
            const outcomeWith = (metadata: AuthenticatorMetadata.AuthenticatorMetadata) =>
              Effect.gen(function* () {
                const { service } = yield* serviceWith({
                  attestation: "direct",
                  attestationTrust: { metadata },
                });
                const { outcome } = yield* registerWith(service, packed);

                return Exit.isSuccess(outcome)
                  ? outcome.value.credential.attestation
                  : messageOf(outcome);
              });
            return [
              yield* outcomeWith(yield* metadataFor("FIDO_CERTIFIED_L1")),
              yield* outcomeWith(yield* metadataFor("FIDO_CERTIFIED_L1", "2000-01-01")),
              yield* outcomeWith(yield* metadataFor("ATTESTATION_KEY_COMPROMISE")),
            ];
          }),
        );
        expect(outcomes).toEqual([
          { format: "packed", trust: "anchored" },
          { format: "packed", trust: "unanchored" },
          "This authenticator is not accepted",
        ]);
      }),
  );
});
