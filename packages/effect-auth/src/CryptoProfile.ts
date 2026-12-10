/**
 * Crypto profiles: which algorithms a deployment allows, checked when each
 * service's layer is built. `classic` (the default) allows everything the
 * library supports; `fips` only what FIPS 140-3 approves; `cnsa2` only what
 * CNSA 2.0 (or its transitional CNSA 1.0 suite, where the library has no
 * CNSA 2.0 option yet) allows. A profile does not make the runtime's crypto
 * validated: run on a FIPS-validated module as well (the crypto profiles
 * guide).
 *
 * @since 0.13.0
 */
import * as Arr from "effect/Array";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import type { Jwk } from "effect/jose";

/**
 * The profiles: `classic`, `fips` and `cnsa2`.
 *
 * @since 0.13.0
 */
export type Profile = "classic" | "fips" | "cnsa2";

/**
 * The profile in force. Provide it once for every service, with
 * {@link layer}; unprovided, it is `classic`.
 *
 * @since 0.13.0
 */
export const CryptoProfile: Context.Reference<Profile> = Context.Reference<Profile>(
  "@effect-auth/CryptoProfile",
  { defaultValue: () => "classic" },
);

/**
 * Set the profile for every service built under it:
 * `Layer.provide(services, CryptoProfile.layer("fips"))`.
 *
 * @since 0.13.0
 */
export const layer = (profile: Profile): Layer.Layer<never> =>
  Layer.succeedContext(Context.make(CryptoProfile, profile));

/**
 * A service was configured with an algorithm its crypto profile does not
 * allow. The layer build dies with it, naming the profile and the choice, so
 * the app fails to start.
 *
 * @since 0.13.0
 */
export class CryptoProfileError extends Schema.TaggedError<
  CryptoProfileError,
  { readonly brand: unique symbol }
>()("CryptoProfileError", {
  profile: Schema.Literals(["classic", "fips", "cnsa2"]),
  message: Schema.String,
}) {}

/**
 * The JWS algorithms each profile signs and verifies with. `fips` leaves out
 * EdDSA, which validated OpenSSL FIPS providers before 3.5 do not approve;
 * `cnsa2` is ES384 alone until ML-DSA-87 reaches `effect/jose` (CNSA 1.0's
 * transitional suite).
 *
 * @since 0.13.0
 */
export const JWS_ALGORITHMS: Record<Profile, ReadonlyArray<Jwk.AsymmetricAlgorithm>> = {
  classic: [
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "RS256",
    "RS384",
    "RS512",
    "EdDSA",
  ],
  fips: ["ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "RS256", "RS384", "RS512"],
  cnsa2: ["ES384"],
};

/**
 * The passkey COSE algorithms each profile accepts: `fips` drops EdDSA (-8);
 * `cnsa2` is ML-DSA-87 (-50) alone. `classic` is every algorithm the
 * WebAuthn service supports.
 *
 * @since 0.13.0
 */
export const COSE_ALGORITHMS: Record<Profile, ReadonlyArray<number>> = {
  classic: [-49, -48, -50, -7, -257, -8],
  fips: [-49, -48, -50, -7, -257],
  cnsa2: [-50],
};

/**
 * The password hashing algorithms (`PasswordHasher.algorithm`, or the one a
 * peppered hasher wraps) each profile accepts: `fips` only PBKDF2 (SP
 * 800-132), so not Argon2id or scrypt; `cnsa2` only PBKDF2 over SHA-512.
 * `classic` accepts any.
 *
 * @since 0.13.0
 */
export const PASSWORD_ALGORITHMS: Record<Exclude<Profile, "classic">, ReadonlyArray<string>> = {
  fips: ["pbkdf2-sha256", "pbkdf2-sha512"],
  cnsa2: ["pbkdf2-sha512"],
};

/**
 * Whether `profile` allows signing or verifying with `algorithm`. `classic`
 * allows every algorithm, a signer's key outside the built-in list included.
 *
 * @since 0.13.0
 */
export const allowsJwsAlgorithm = (profile: Profile, algorithm: Jwk.AsymmetricAlgorithm): boolean =>
  profile === "classic" || Arr.contains(JWS_ALGORITHMS[profile], algorithm);

const refuse = (profile: Profile, message: string) =>
  Effect.die(new CryptoProfileError({ profile, message }));

/**
 * Die with {@link CryptoProfileError} unless the profile in force allows the
 * JWS algorithm `algorithm`; `what` names the option for the message.
 *
 * @since 0.13.0
 */
export const requireJwsAlgorithm = (
  what: string,
  algorithm: Jwk.AsymmetricAlgorithm,
): Effect.Effect<void> =>
  Effect.flatMap(CryptoProfile, (profile) =>
    Arr.contains(JWS_ALGORITHMS[profile], algorithm)
      ? Effect.void
      : refuse(
          profile,
          `${what} is ${algorithm}, which the ${profile} crypto profile does not allow (allowed: ${JWS_ALGORITHMS[profile].join(", ")})`,
        ),
  );

/**
 * The JWS algorithms in `algorithms` the profile in force allows. Dies with
 * {@link CryptoProfileError} when there are none.
 *
 * @since 0.13.0
 */
export const allowedJwsAlgorithms = (
  what: string,
  algorithms: ReadonlyArray<Jwk.AsymmetricAlgorithm>,
): Effect.Effect<ReadonlyArray<Jwk.AsymmetricAlgorithm>> =>
  Effect.flatMap(CryptoProfile, (profile) => {
    const allowed = Arr.filter(algorithms, (algorithm) =>
      Arr.contains(JWS_ALGORITHMS[profile], algorithm),
    );
    return Arr.isReadonlyArrayNonEmpty(allowed)
      ? Effect.succeed(allowed)
      : refuse(profile, `${what} allows none of the ${profile} crypto profile's algorithms`);
  });

/**
 * Die with {@link CryptoProfileError} unless the profile in force allows
 * `hasher`: its `algorithm`, or for a peppered hasher the one it wraps. The
 * pepper is HMAC-SHA256, so `cnsa2` refuses a peppered hasher.
 *
 * @since 0.13.0
 */
export const requirePasswordHasher = (hasher: {
  readonly algorithm: string;
  readonly wraps?: string;
}): Effect.Effect<void> =>
  Effect.flatMap(CryptoProfile, (profile) => {
    if (profile === "classic") return Effect.void;
    const allowed = PASSWORD_ALGORITHMS[profile];
    if (hasher.wraps !== undefined && profile === "cnsa2") {
      return refuse(
        profile,
        "The password pepper is HMAC-SHA256, which the cnsa2 crypto profile does not allow",
      );
    }
    const algorithm = hasher.wraps ?? hasher.algorithm;
    return Arr.contains(allowed, algorithm)
      ? Effect.void
      : refuse(
          profile,
          `The password hasher is ${algorithm}, which the ${profile} crypto profile does not allow (allowed: ${allowed.join(", ")})`,
        );
  });
