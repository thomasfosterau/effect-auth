import type * as Effect from "effect/Effect";
import type * as Option from "effect/Option";
import type * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import type { Mac } from "effect/crypto";
import type { Headers, HttpClient } from "effect/http";
import type * as Errors from "../Errors.ts";
import type * as Types from "../Types.ts";

/**
 * Where a verification stands, in the same words for every vendor.
 *
 * - `pending`: the user has still to submit something.
 * - `processing`: submitted, and no decision yet.
 * - `review`: a person has to decide.
 * - `approved`: the vendor confirmed the identity.
 * - `failed`: the checks did not pass; the user may try again.
 * - `declined`: the vendor, or someone using it, refused the identity.
 * - `expired`, `canceled`: closed without a decision.
 *
 * @since 0.22.0
 * @category models
 */
export const IdentityVerificationStatus = Schema.Literals([
  "pending",
  "processing",
  "review",
  "approved",
  "failed",
  "declined",
  "expired",
  "canceled",
]);
/** @since 0.22.0 */
export type IdentityVerificationStatus = typeof IdentityVerificationStatus.Type;

/**
 * A verification as the vendor reports it now.
 *
 * @since 0.22.0
 * @category models
 */
export interface VerificationSnapshot {
  /** The vendor's id for the verification. */
  readonly id: string;
  /** The user id the verification was created with. */
  readonly userId: Option.Option<string>;
  readonly status: IdentityVerificationStatus;
  /** The vendor's code for a failed check, such as `document_expired`. */
  readonly reason: Option.Option<string>;
  /** Whether the vendor has erased the personal data, or is doing so. */
  readonly redacted: boolean;
}

/**
 * How the browser continues a verification.
 *
 * @since 0.22.0
 * @category models
 */
export interface VerificationHandoff {
  /** The vendor's id for the verification. */
  readonly id: string;
  /** The vendor's hosted page. Single-use and short-lived: redirect to it at once, and never store or log it. */
  readonly url: Redacted.Redacted;
  /** The secret the vendor's embedded flow takes instead of {@link url} (Stripe's `client_secret`). */
  readonly clientSecret: Option.Option<Redacted.Redacted>;
}

/**
 * The person an approved verification confirmed, read from the vendor on
 * demand and never stored by this library.
 *
 * @since 0.22.0
 * @category models
 */
export interface VerifiedPerson {
  readonly firstName: Option.Option<string>;
  readonly lastName: Option.Option<string>;
  /** `YYYY-MM-DD`. */
  readonly birthDate: Option.Option<string>;
  /** Everything the vendor answered: Stripe's `verified_outputs`, Persona's `fields`. */
  readonly raw: Types.JsonObject;
}

/**
 * What a verification is created with.
 *
 * @since 0.22.0
 * @category models
 */
export interface CreateVerificationInput {
  readonly userId: string;
  /**
   * Where the vendor sends the browser afterwards. Choose it on the server,
   * and read nothing into the user's arrival there: only the webhook or
   * `IdentityVerificationService.refresh` says how the verification went.
   */
  readonly returnUrl?: string;
}

/**
 * A webhook request: its headers and its body, exactly as received.
 *
 * @since 0.22.0
 * @category models
 */
export interface WebhookDelivery {
  readonly headers: Headers.Input;
  /** The raw text. A body parsed and written out again no longer matches its signature. */
  readonly body: string;
}

/**
 * Why an identity-verification operation was refused.
 *
 * - `already-verified`, `in-progress`, `declined`: `start` would open (and
 *   usually bill) another verification; pass `restart: true` to do it anyway.
 * - `not-verified`: the user has no approved verification, or one too old.
 * - `webhook-signature`: the webhook is not the vendor's, or is stale. Answer `400`.
 * - `webhook-payload`: a signed webhook whose body does not parse. Answer `400`.
 *
 * @since 0.22.0
 * @category errors
 */
export class IdentityVerificationError extends Schema.TaggedError<
  IdentityVerificationError,
  { readonly brand: unique symbol }
>()("IdentityVerificationError", {
  reason: Schema.Literals([
    "already-verified",
    "in-progress",
    "declined",
    "not-verified",
    "webhook-signature",
    "webhook-payload",
  ]),
  message: Schema.String,
}) {}

/**
 * The seam for an identity-verification vendor. {@link IdentityVerificationService}
 * supplies the `HttpClient` (within `OutboundHttp`'s limits) and `Mac`.
 *
 * @since 0.22.0
 * @category models
 */
export interface IdentityVerificationProvider {
  /** A stable name, stored with each user's verification. */
  readonly id: string;
  /** Create a verification that carries the user's id. */
  readonly create: (
    input: CreateVerificationInput,
  ) => Effect.Effect<VerificationHandoff, Errors.AuthError, HttpClient.HttpClient>;
  /** A fresh handoff for a verification the user can still act on, else `None`. */
  readonly resume: (
    snapshot: VerificationSnapshot,
  ) => Effect.Effect<Option.Option<VerificationHandoff>, Errors.AuthError, HttpClient.HttpClient>;
  /** The verification as it stands, or `None` when the vendor has none with that id. */
  readonly retrieve: (
    id: string,
  ) => Effect.Effect<Option.Option<VerificationSnapshot>, Errors.AuthError, HttpClient.HttpClient>;
  /** The person an approved verification confirmed, or `None` when the vendor has none with that id. */
  readonly person: (
    id: string,
  ) => Effect.Effect<Option.Option<VerifiedPerson>, Errors.AuthError, HttpClient.HttpClient>;
  /** Erase the personal data the vendor holds for the verification. Irreversible. One the vendor no longer has succeeds. */
  readonly redact: (id: string) => Effect.Effect<void, Errors.AuthError, HttpClient.HttpClient>;
  /**
   * Authenticate a webhook and answer the id of the verification it is about,
   * or `None` for an event about something else.
   */
  readonly webhook: (
    delivery: WebhookDelivery,
  ) => Effect.Effect<Option.Option<string>, IdentityVerificationError | Errors.AuthError, Mac.Mac>;
}
