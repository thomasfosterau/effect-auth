import type * as Duration from "effect/Duration";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { HttpClientRequest } from "effect/http";
import * as Errors from "../Errors.ts";
import { JsonObject } from "../Types.ts";
import {
  type IdentityVerificationProvider,
  type IdentityVerificationStatus,
  type VerificationHandoff,
  type VerificationSnapshot,
  type VerifiedPerson,
} from "./Provider.ts";
import { callVendor, decodeEvent, nullish } from "./Vendor.ts";
import { verifyWebhookSignature } from "./WebhookSignature.ts";

const API = "https://api.stripe.com/v1/identity/verification_sessions";

const sessionUrl = (id: string) => `${API}/${encodeURIComponent(id)}`;

/**
 * The checks a Stripe session runs on the document.
 *
 * @since 0.22.0
 * @category models
 */
export interface StripeDocumentOptions {
  /** Default: every type Stripe supports. */
  readonly allowedTypes?: ReadonlyArray<"driving_license" | "id_card" | "passport">;
  /** Also collect an ID number and check it against the document. */
  readonly requireIdNumber?: boolean;
  /** Refuse an uploaded image: the user must photograph the document. */
  readonly requireLiveCapture?: boolean;
  /** Compare the document's photo with a selfie. Without it, anyone holding the document passes. */
  readonly requireMatchingSelfie?: boolean;
}

/**
 * How to reach Stripe Identity, and what to ask it to check.
 *
 * @since 0.22.0
 * @category models
 */
export interface StripeIdentityConfig {
  /**
   * The API key. Prefer a restricted key with write access to Identity only;
   * {@link birthDate} needs one that can read detailed results.
   */
  readonly apiKey: Redacted.Redacted;
  /** The webhook endpoint's signing secret (`whsec_…`), or several during a rotation. */
  readonly webhookSecret: Redacted.Redacted | ReadonlyArray<Redacted.Redacted>;
  /** A verification flow (`vf_…`) made in the Dashboard. It replaces {@link document}. */
  readonly verificationFlow?: string;
  /** Default: a document check with a matching selfie. */
  readonly document?: StripeDocumentOptions;
  /** Ask for the date of birth in `person`. Stripe refuses it to an ordinary secret key. Default `false`. */
  readonly birthDate?: boolean;
  /** How old a webhook signature may be. Default 5 minutes, as in Stripe's libraries. */
  readonly webhookTolerance?: Duration.Input;
  /** The `Stripe-Version` sent. Default `2026-12-16.endive`. */
  readonly apiVersion?: string;
}

const Session = Schema.Struct({
  id: Schema.String,
  status: Schema.String,
  client_reference_id: nullish(Schema.String),
  client_secret: nullish(Schema.String),
  url: nullish(Schema.String),
  last_error: nullish(Schema.Struct({ code: nullish(Schema.String) })),
  redaction: nullish(Schema.Struct({ status: Schema.String })),
  verified_outputs: nullish(JsonObject),
});
type Session = typeof Session.Type;

const Outputs = Schema.Struct({
  first_name: nullish(Schema.String),
  last_name: nullish(Schema.String),
  dob: nullish(
    Schema.Struct({
      day: nullish(Schema.Int),
      month: nullish(Schema.Int),
      year: nullish(Schema.Int),
    }),
  ),
});

const decodeOutputs = Schema.decodeUnknownEffect(Outputs);

const Event = Schema.Struct({
  type: Schema.String,
  data: Schema.Struct({ object: Schema.Struct({ id: Schema.optionalKey(Schema.String) }) }),
});

const STATUSES: Record.ReadonlyRecord<string, IdentityVerificationStatus> = {
  verified: "approved",
  processing: "processing",
  canceled: "canceled",
};

/**
 * A session waits for input both before the first attempt and after a failed
 * one. A status Stripe adds later is undecided.
 */
const statusOf = (session: Session): IdentityVerificationStatus => {
  if (session.status !== "requires_input") {
    return Option.getOrElse(Record.get(STATUSES, session.status), () => "processing" as const);
  }
  return Predicate.isNotNullish(session.last_error) ? "failed" : "pending";
};

const snapshotOf = (session: Session): VerificationSnapshot => ({
  id: session.id,
  userId: Option.fromNullishOr(session.client_reference_id),
  status: statusOf(session),
  reason: Option.fromNullishOr(session.last_error?.code),
  redacted: Predicate.isNotNullish(session.redaction),
});

const handoffOf = (session: Session): Option.Option<VerificationHandoff> =>
  Option.map(Option.fromNullishOr(session.url), (url) => ({
    id: session.id,
    url: Redacted.make(url),
    clientSecret: Option.map(Option.fromNullishOr(session.client_secret), (secret) =>
      Redacted.make(secret),
    ),
  }));

const isoDate = (dob: typeof Outputs.Type.dob): Option.Option<string> =>
  Option.map(
    Option.all([
      Option.fromNullishOr(dob?.year),
      Option.fromNullishOr(dob?.month),
      Option.fromNullishOr(dob?.day),
    ]),
    ([year, month, day]) =>
      `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`,
  );

const flag = (name: string, value?: boolean): ReadonlyArray<readonly [string, string]> =>
  value === undefined ? [] : [[`options[document][${name}]`, String(value)]];

const checksOf = (config: StripeIdentityConfig): ReadonlyArray<readonly [string, string]> => {
  if (config.verificationFlow !== undefined)
    return [["verification_flow", config.verificationFlow]];
  const document = config.document ?? {};
  return [
    ["type", "document"],
    ...Array.map(
      document.allowedTypes ?? [],
      (type) => ["options[document][allowed_types][]", type] as const,
    ),
    ...flag("require_id_number", document.requireIdNumber),
    ...flag("require_live_capture", document.requireLiveCapture),
    ...flag("require_matching_selfie", document.requireMatchingSelfie ?? true),
  ];
};

/**
 * [Stripe Identity](https://docs.stripe.com/identity) as an
 * {@link IdentityVerificationProvider}: a VerificationSession per
 * verification, carrying the user's id as its `client_reference_id`. Send the
 * webhook endpoint the `identity.verification_session.*` events.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Redacted } from "effect"
 * import { IdentityVerification } from "@thomasfosterau/effect-auth"
 *
 * const provider = IdentityVerification.stripeIdentity({
 *   apiKey: Redacted.make("rk_live_…"),
 *   webhookSecret: Redacted.make("whsec_…"),
 *   document: { allowedTypes: ["passport"], requireLiveCapture: true },
 * })
 * assert.equal(provider.id, "stripe-identity")
 * ```
 *
 * @since 0.22.0
 * @category providers
 */
export const stripeIdentity = (config: StripeIdentityConfig): IdentityVerificationProvider => {
  const call = callVendor("Stripe Identity", Session, (request) =>
    request.pipe(
      HttpClientRequest.bearerToken(config.apiKey),
      HttpClientRequest.setHeader("Stripe-Version", config.apiVersion ?? "2026-12-16.endive"),
    ),
  );

  return {
    id: "stripe-identity",

    create: Effect.fn("StripeIdentity.create")(function* (input) {
      const session = yield* call.required(
        HttpClientRequest.post(API).pipe(
          HttpClientRequest.bodyUrlParams([
            ...checksOf(config),
            ["client_reference_id", input.userId],
            ...(input.returnUrl === undefined ? [] : [["return_url", input.returnUrl] as const]),
          ]),
        ),
      );
      return yield* Effect.fromOption(handoffOf(session)).pipe(
        Effect.mapError(
          () => new Errors.AuthError({ message: "Stripe Identity answered no session URL" }),
        ),
      );
    }),

    resume: Effect.fn("StripeIdentity.resume")(function* (snapshot) {
      if (snapshot.status !== "pending" && snapshot.status !== "failed") return Option.none();
      // Each read of a session that waits for input answers a fresh URL.
      return Option.flatMap(
        yield* call.optional(HttpClientRequest.get(sessionUrl(snapshot.id))),
        handoffOf,
      );
    }),

    retrieve: Effect.fn("StripeIdentity.retrieve")((id: string) =>
      Effect.map(call.optional(HttpClientRequest.get(sessionUrl(id))), Option.map(snapshotOf)),
    ),

    person: Effect.fn("StripeIdentity.person")(function* (id) {
      const session = yield* call.optional(
        HttpClientRequest.get(sessionUrl(id)).pipe(
          HttpClientRequest.setUrlParams([
            ["expand[]", "verified_outputs"],
            ...(config.birthDate === true ? [["expand[]", "verified_outputs.dob"] as const] : []),
          ]),
        ),
      );
      if (Option.isNone(session)) return Option.none();
      const raw = session.value.verified_outputs ?? {};
      const outputs = yield* decodeOutputs(raw).pipe(
        // The schema error would quote the person's data.
        Effect.mapError(
          () => new Errors.AuthError({ message: "Stripe Identity answered unexpected outputs" }),
        ),
      );

      return Option.some<VerifiedPerson>({
        firstName: Option.fromNullishOr(outputs.first_name),
        lastName: Option.fromNullishOr(outputs.last_name),
        birthDate: isoDate(outputs.dob),
        raw,
      });
    }),

    redact: Effect.fn("StripeIdentity.redact")((id: string) =>
      Effect.asVoid(call.optional(HttpClientRequest.post(`${sessionUrl(id)}/redact`))),
    ),

    webhook: Effect.fn("StripeIdentity.webhook")(function* (delivery) {
      yield* verifyWebhookSignature(delivery, {
        header: "stripe-signature",
        secret: config.webhookSecret,
        tolerance: config.webhookTolerance ?? "5 minutes",
      });
      const event = yield* decodeEvent(Event)(delivery.body);

      return event.type.startsWith("identity.verification_session.")
        ? Option.fromUndefinedOr(event.data.object.id)
        : Option.none();
    }),
  };
};
