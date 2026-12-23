/**
 * Wallet credentials: ask for a mobile driving licence (ISO mdoc) or an
 * SD-JWT VC through the browser's Digital Credentials API, verify it against
 * your trust list ({@link DigitalCredentialVerifier}), and sign in or step up
 * the account it is linked to ({@link WalletSignInService}).
 *
 * @module digital-credentials
 */
export {
  type ClaimPath,
  type ClaimRequest,
  type CredentialAccount,
  type CredentialOptions,
  type CredentialRequest,
  MDL_DOCTYPE,
  MDL_NAMESPACE,
  mdocCredential,
  type RequestPolicy,
  sdJwtVcCredential,
} from "./CredentialRequest.ts";
export {
  type CertificateInput,
  claimAt,
  type CredentialFormat,
  type CredentialRevocation,
  type CredentialStatus,
  type PresentationBinding,
  type VerifiedClaim,
  type VerifiedCredential,
} from "./CredentialFormat.ts";
export { DigitalCredentialError, DigitalCredentialErrorReason } from "./DigitalCredentialError.ts";
export { MDL_DOCUMENT_SIGNER, mdoc, type MdocConfig, type MdocIssuer } from "./Mdoc.ts";
export { sdJwtVc, type SdJwtVcConfig, type SdJwtVcIssuer } from "./SdJwtVc.ts";
export * from "./DigitalCredentialVerifier.ts";
export * from "./WalletSignIn.ts";
