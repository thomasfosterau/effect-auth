import * as Schema from "effect/Schema";

/**
 * Why a wallet presentation was refused, or a verifier could not be built.
 *
 * - `config`: the configuration does not parse or contradicts itself.
 * - `request`: no such request policy, or one that can't serve this purpose.
 * - `state`: the request state is forged, expired, already spent, or was
 *   issued for another purpose, user or origin.
 * - `protocol`: the response is not the protocol's, or answers another one.
 * - `decryption`: the response does not decrypt under the request's key.
 * - `malformed`: the credential does not parse.
 * - `format`: the credential is not of the requested format or type.
 * - `untrusted`: no trusted issuer issued it.
 * - `algorithm`: a signature algorithm the crypto profile or this library refuses.
 * - `signature`: the issuer's signature does not verify.
 * - `digest`: a disclosed claim is not one the issuer signed.
 * - `not-yet-valid`, `expired`: outside the credential's or certificate's validity.
 * - `device-binding`: the presenter did not prove the credential's key.
 * - `audience`, `nonce`: the presentation was made for another verifier or request.
 * - `claims`: a requested claim is missing or has another value.
 * - `revoked`, `revocation-unknown`: the configured revocation check refused it.
 * - `unbound`: a valid credential that no account is linked to.
 * - `linked`: a valid credential that another account holds.
 *
 * @since 0.21.0
 * @category errors
 */
export const DigitalCredentialErrorReason = Schema.Literals([
  "config",
  "request",
  "state",
  "protocol",
  "decryption",
  "malformed",
  "format",
  "untrusted",
  "algorithm",
  "signature",
  "digest",
  "not-yet-valid",
  "expired",
  "device-binding",
  "audience",
  "nonce",
  "claims",
  "revoked",
  "revocation-unknown",
  "unbound",
  "linked",
]);
/** @since 0.21.0 */
export type DigitalCredentialErrorReason = typeof DigitalCredentialErrorReason.Type;

/**
 * A wallet presentation that was refused. `message` never quotes a claim.
 *
 * @since 0.21.0
 * @category errors
 */
export class DigitalCredentialError extends Schema.TaggedError<
  DigitalCredentialError,
  { readonly brand: unique symbol }
>()("DigitalCredentialError", {
  reason: DigitalCredentialErrorReason,
  message: Schema.String,
}) {}

/**
 * A {@link DigitalCredentialError} from its parts.
 *
 * @internal
 */
export const fail = (reason: DigitalCredentialErrorReason, message: string) =>
  new DigitalCredentialError({ reason, message });
