/**
 * Identity verification (KYC): send a user to a vendor that checks their
 * identity document, learn the outcome from its webhook, and gate operations
 * on it. {@link IdentityVerificationService} is the flow, {@link stripeIdentity}
 * and {@link persona} are the vendors, and {@link IdentityVerificationProvider}
 * is the seam for another.
 *
 * @module identity-verification
 */
export * from "./Provider.ts";
export { verifyWebhookSignature, type WebhookSignatureOptions } from "./WebhookSignature.ts";
export * from "./StripeIdentity.ts";
export * from "./Persona.ts";
export * from "./IdentityVerification.ts";
