import { describe, expect, it } from "vite-plus/test";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { Jwk } from "effect/jose";
import { Signature } from "effect/crypto";
import * as ClientCertificate from "./ClientCertificate.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as X509 from "./testing/X509Builder.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import { EmailPasswordService } from "./email/EmailPassword.ts";
import { Hooks } from "./Hooks.ts";
import { JwtService, makeWithSigner } from "./Jwt.ts";
import * as WebAuthn from "./multifactor/WebAuthn.ts";
import { PasswordHasher, pbkdf2Hasher } from "./password/Password.ts";
import { SessionService } from "./SessionService.ts";
import * as Signer from "./Signer.ts";
import * as Testing from "./testing/index.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import * as Types from "./Types.ts";

const user: Types.User = {
  id: "user-1",
  createdAt: DateTime.toDateUtc(DateTime.makeUnsafe(0)),
  updatedAt: DateTime.toDateUtc(DateTime.makeUnsafe(0)),
  attributes: {},
};

/** The `CryptoProfileError` a build died with, if it did. */
const profileError = <A, E>(exit: Exit.Exit<A, E>) =>
  Exit.isFailure(exit)
    ? Option.filter(
        Option.fromNullishOr(Cause.squash(exit.cause)),
        (defect) => defect instanceof CryptoProfile.CryptoProfileError,
      )
    : Option.none();

const underProfile = <A, E>(
  profile: CryptoProfile.Profile,
  program: Effect.Effect<A, E, Layer.Success<typeof stores>>,
) =>
  Effect.runPromiseExit(
    program.pipe(Effect.provide(Layer.merge(stores, CryptoProfile.layer(profile)))),
  );

const stores = Layer.mergeAll(Testing.memoryStores, Hooks.Default, testCryptoLayer);

const sessionConfig: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: 60 * 60 * 1000, idlePeriod: 60 * 60 * 1000 },
};

/** Build `EmailPasswordService` over `hasher` under `profile`. */
const emailPasswordUnder = (
  profile: CryptoProfile.Profile,
  hasher: typeof PasswordHasher.Service,
) =>
  underProfile(
    profile,
    Effect.asVoid(
      Effect.provide(
        EmailPasswordService.use(Effect.succeed),
        EmailPasswordService.layer().pipe(
          Layer.provide(SessionService.layer(sessionConfig)),
          Layer.provide(Layer.succeed(PasswordHasher, hasher)),
        ),
      ),
    ),
  );

/** A hasher named `algorithm`; the profile reads only the name. */
const named = (algorithm: string, wraps?: string): typeof PasswordHasher.Service => ({
  ...pbkdf2Hasher({ iterations: 1 }),
  algorithm,
  ...(wraps !== undefined && { wraps }),
});

describe("crypto profiles: password hashers", () => {
  it("fips refuses Argon2id and scrypt at layer build, and accepts PBKDF2", async () => {
    const refused = await Promise.all(
      ["argon2id", "scrypt"].map((algorithm) => emailPasswordUnder("fips", named(algorithm))),
    );
    expect(refused.map((exit) => Option.map(profileError(exit), (error) => error.message))).toEqual(
      [
        Option.some(expect.stringContaining("argon2id")),
        Option.some(expect.stringContaining("scrypt")),
      ],
    );
    expect(Exit.isSuccess(await emailPasswordUnder("fips", pbkdf2Hasher({ iterations: 1 })))).toBe(
      true,
    );
    expect(Exit.isSuccess(await emailPasswordUnder("classic", named("argon2id")))).toBe(true);
  });

  it("fips judges a peppered hasher by the hasher it wraps", async () => {
    expect(
      Option.isSome(profileError(await emailPasswordUnder("fips", named("pepper-v1", "argon2id")))),
    ).toBe(true);
    expect(
      Exit.isSuccess(await emailPasswordUnder("fips", named("pepper-v1", "pbkdf2-sha256"))),
    ).toBe(true);
  });

  it("cnsa2 accepts only PBKDF2-SHA512, peppered or not", async () => {
    expect(
      Option.isSome(
        profileError(await emailPasswordUnder("cnsa2", pbkdf2Hasher({ iterations: 1 }))),
      ),
    ).toBe(true);
    expect(
      Option.isSome(
        profileError(await emailPasswordUnder("cnsa2", named("pepper-v1", "pbkdf2-sha256"))),
      ),
    ).toBe(true);
    expect(
      Exit.isSuccess(await emailPasswordUnder("cnsa2", named("pepper-v1", "pbkdf2-sha512"))),
    ).toBe(true);
    expect(
      Exit.isSuccess(
        await emailPasswordUnder("cnsa2", pbkdf2Hasher({ iterations: 1, hash: "sha512" })),
      ),
    ).toBe(true);
  });
});

/** Sign an access token and verify it, under the profile in context. */
const signAndVerify = (algorithm?: "ES256" | "ES384" | "EdDSA") =>
  Effect.gen(function* () {
    const jwt = yield* JwtService;
    const { token } = yield* jwt.sign(user);
    return yield* jwt.verify(token);
  }).pipe(
    Effect.provide(
      JwtService.layer({
        issuer: "https://auth.example.com",
        ...(algorithm !== undefined && { algorithm }),
      }),
    ),
  );

/** Sign an access token through a signer whose one key is `algorithm`, under the profile in context. */
const signThroughSigner = (algorithm: Jwk.AsymmetricAlgorithm) =>
  Effect.gen(function* () {
    const pair = yield* Jwk.generateKeyPair({ algorithm, kid: "kms-1" });
    const signer = yield* Signer.fromPrivateKeys([
      {
        key: { id: "kms-1", algorithm, publicKey: pair.publicKey },
        privateKey: yield* Jwk.importPrivate(pair.privateKey, algorithm),
      },
    ]);
    const jwt = yield* makeWithSigner({ issuer: "https://auth.example.com" }).pipe(
      Effect.provideService(Signer.Signer, signer),
    );
    return yield* jwt.sign(user);
  });

describe("crypto profiles: JWT", () => {
  it("refuses to sign through a signer whose key the profile does not allow", async () => {
    const refused = await underProfile("fips", signThroughSigner("EdDSA"));
    expect(
      Exit.isFailure(refused) &&
        Option.exists(Cause.findErrorOption(refused.cause), (error) =>
          error.message.includes("fips crypto profile"),
        ),
    ).toBe(true);
    expect(Exit.isSuccess(await underProfile("fips", signThroughSigner("ES256")))).toBe(true);
    expect(Exit.isSuccess(await underProfile("classic", signThroughSigner("EdDSA")))).toBe(true);
  });

  it("refuses an algorithm the profile does not allow when the layer is built", async () => {
    expect(Option.isSome(profileError(await underProfile("fips", signAndVerify("EdDSA"))))).toBe(
      true,
    );
    // ES256, the default, is not CNSA.
    expect(Option.isSome(profileError(await underProfile("cnsa2", signAndVerify())))).toBe(true);
    const cnsa = await underProfile("cnsa2", signAndVerify("ES384"));
    expect(Exit.isSuccess(cnsa) && cnsa.value["sub"]).toBe("user-1");
  });

  it("narrows a verifier's algorithms to the profile's, and dies when none is left", async () => {
    const narrowed = await underProfile(
      "fips",
      CryptoProfile.allowedJwsAlgorithms("RemoteJwksConfig.algorithms", ["EdDSA", "RS256"]),
    );
    expect(Exit.isSuccess(narrowed) && narrowed.value).toEqual(["RS256"]);
    const none = await underProfile(
      "cnsa2",
      CryptoProfile.allowedJwsAlgorithms("RemoteJwksConfig.algorithms", ["RS256"]),
    );
    expect(Option.isSome(profileError(none))).toBe(true);
  });
});

/** The COSE algorithms the WebAuthn service accepts under `profile`. */
const accepted = (profile: CryptoProfile.Profile, algorithms?: ReadonlyArray<number>) =>
  underProfile(
    profile,
    WebAuthn.acceptedCoseAlgorithms(algorithms === undefined ? {} : { algorithms }),
  );

describe("crypto profiles: passkeys", () => {
  it("accepts the profile's COSE algorithms, narrowed by the allow-list", async () => {
    const fips = await accepted("fips");
    expect(Exit.isSuccess(fips) && fips.value).not.toContain(-8);
    const cnsa = await accepted("cnsa2");
    expect(Exit.isSuccess(cnsa) && cnsa.value).toEqual([-50]);
    const listed = await accepted("classic", [-50, -7]);
    expect(Exit.isSuccess(listed) && listed.value).toEqual([-50, -7]);
    // The allow-list never widens the profile.
    const widened = await accepted("fips", [-8, -7]);
    expect(Exit.isSuccess(widened) && widened.value).toEqual([-7]);
  });
});

/** Whether a one-step path signed on `curve` verifies under `profile`. */
const verifiesUnder = (profile: CryptoProfile.Profile, curve: Signature.Ecdsa) =>
  Effect.gen(function* () {
    const root = yield* X509.makeSigner("Root", curve);
    const leaf = yield* X509.makeSigner("Leaf", curve);
    const now = yield* Clock.currentTimeMillis;
    const valid = { notBefore: now - 60_000, notAfter: now + 3_600_000 };
    const anchor = yield* X509.certificate({
      subject: root,
      issuer: root,
      ...valid,
      extensions: [X509.basicConstraints(true), X509.keyUsage(5, 6)],
    });
    const card = yield* X509.certificate({
      subject: leaf,
      issuer: root,
      ...valid,
      extensions: [X509.basicConstraints(false), X509.keyUsage(0)],
    });
    const verifier = yield* ClientCertificate.make({
      trustAnchors: [anchor],
      forwarded: { trustNetwork: true },
      revocation: "none",
    });
    return yield* verifier.verify([card]).pipe(
      Effect.as(true),
      Effect.catchTag("ClientCertificateError", () => Effect.succeed(false)),
    );
  }).pipe(Effect.provide(CryptoProfile.layer(profile)), PlatformCrypto.provide, Effect.runPromise);

describe("crypto profiles: client certificates", () => {
  it("cnsa2 accepts a P-384 path and refuses a P-256 one; classic accepts both", async () => {
    expect(await verifiesUnder("cnsa2", Signature.ecdsaP384)).toBe(true);
    expect(await verifiesUnder("cnsa2", Signature.ecdsaP256)).toBe(false);
    expect(await verifiesUnder("classic", Signature.ecdsaP256)).toBe(true);
  });
});
