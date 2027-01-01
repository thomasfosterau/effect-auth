import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { HttpClientRequest } from "effect/http";
import * as Errors from "../Errors.ts";
import { JsonObject } from "../Types.ts";
import type {
  IdentityVerificationProvider,
  IdentityVerificationStatus,
  VerificationHandoff,
  VerificationSnapshot,
  VerifiedPerson,
} from "./Provider.ts";
import { callVendor, decodeEvent, nullish } from "./Vendor.ts";
import { verifyWebhookSignature } from "./WebhookSignature.ts";

const API = "https://api.withpersona.com/api/v1/inquiries";

const inquiryUrl = (id: string) => `${API}/${encodeURIComponent(id)}`;

/**
 * How to reach Persona, and which template its inquiries use.
 *
 * @since 0.22.0
 * @category models
 */
export interface PersonaConfig {
  readonly apiKey: Redacted.Redacted;
  /** The webhook's secret (`wbhsec_…`), or several during a rotation. */
  readonly webhookSecret: Redacted.Redacted | ReadonlyArray<Redacted.Redacted>;
  /** The inquiry template (`itmpl_…`). */
  readonly templateId: string;
  /**
   * What a `completed` inquiry counts as. It means only that the user reached
   * the last screen; a workflow or a reviewer then approves or declines it.
   * Say `"approved"` only for a template whose last screen nobody reaches
   * without passing every check, and which no workflow decides. Default
   * `"processing"`.
   */
  readonly completedAs?: "processing" | "approved";
  /**
   * How old a webhook signature may be. Persona does not document whether a
   * retry, up to a day later, is signed again, so by default any age passes.
   * A replay gains nothing: the inquiry is read again from Persona.
   */
  readonly webhookTolerance?: Duration.Input;
  /** The `Persona-Version` sent. Default `2026-09-29`. */
  readonly apiVersion?: string;
}

const Inquiry = Schema.Struct({
  data: Schema.Struct({
    id: Schema.String,
    attributes: Schema.Struct({
      status: Schema.String,
      "reference-id": nullish(Schema.String),
      "redacted-at": nullish(Schema.String),
      fields: nullish(JsonObject),
    }),
  }),
  meta: nullish(Schema.Struct({ "one-time-link": nullish(Schema.String) })),
});
type Inquiry = typeof Inquiry.Type;

const Event = Schema.Struct({
  data: Schema.Struct({
    attributes: Schema.Struct({
      payload: Schema.Struct({
        data: nullish(Schema.Struct({ type: Schema.String, id: Schema.String })),
      }),
    }),
  }),
});

const STATUSES: Record.ReadonlyRecord<string, IdentityVerificationStatus> = {
  created: "pending",
  pending: "pending",
  needs_review: "review",
  approved: "approved",
  declined: "declined",
  failed: "failed",
  expired: "expired",
};

const handoffOf = (inquiry: Inquiry): Effect.Effect<VerificationHandoff, Errors.AuthError> =>
  Effect.fromOption(Option.fromNullishOr(inquiry.meta?.["one-time-link"])).pipe(
    Effect.mapBoth({
      onFailure: () => new Errors.AuthError({ message: "Persona answered no one-time link" }),
      onSuccess: (url) => ({
        id: inquiry.data.id,
        url: Redacted.make(url),
        clientSecret: Option.none(),
      }),
    }),
  );

/** `fields.<name>.value`, when it is a string. */
const fieldOf = (fields: JsonObject, name: string): Option.Option<string> =>
  Record.get(fields, name).pipe(
    Option.filter(Predicate.hasProperty("value")),
    Option.map((field) => field.value),
    Option.filter(Predicate.isString),
  );

/**
 * [Persona](https://docs.withpersona.com) as an
 * {@link IdentityVerificationProvider}: an inquiry per verification, carrying
 * the user's id as its `reference-id`, opened through a one-time link to the
 * hosted flow. Send the webhook the `inquiry.*` events, `inquiry.approved` and
 * `inquiry.declined` at least.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Redacted } from "effect"
 * import { IdentityVerification } from "@thomasfosterau/effect-auth"
 *
 * const provider = IdentityVerification.persona({
 *   apiKey: Redacted.make("persona_production_…"),
 *   webhookSecret: Redacted.make("wbhsec_…"),
 *   templateId: "itmpl_…",
 * })
 * assert.equal(provider.id, "persona")
 * ```
 *
 * @since 0.22.0
 * @category providers
 */
export const persona = (config: PersonaConfig): IdentityVerificationProvider => {
  const call = callVendor("Persona", Inquiry, (request) =>
    request.pipe(
      HttpClientRequest.acceptJson,
      HttpClientRequest.bearerToken(config.apiKey),
      HttpClientRequest.setHeaders({
        "Persona-Version": config.apiVersion ?? "2026-09-29",
        "Key-Inflection": "kebab",
      }),
    ),
  );

  // Persona says the list of statuses may grow: an unknown one is undecided.
  const statusOf = (status: string): IdentityVerificationStatus =>
    status === "completed"
      ? (config.completedAs ?? "processing")
      : Option.getOrElse(Record.get(STATUSES, status), () => "processing" as const);

  const snapshotOf = ({ data: { id, attributes } }: Inquiry): VerificationSnapshot => ({
    id,
    userId: Option.fromNullishOr(attributes["reference-id"]),
    status: statusOf(attributes.status),
    reason: Option.none(),
    redacted: Predicate.isNotNullish(attributes["redacted-at"]),
  });

  return {
    id: "persona",

    create: Effect.fn("Persona.create")((input) =>
      call
        .required(
          HttpClientRequest.post(API).pipe(
            HttpClientRequest.bodyJsonUnsafe({
              data: {
                attributes: {
                  "inquiry-template-id": config.templateId,
                  "reference-id": input.userId,
                  ...(input.returnUrl !== undefined && { "redirect-uri": input.returnUrl }),
                },
              },
              meta: { "auto-create-one-time-link": true },
            }),
          ),
        )
        .pipe(Effect.flatMap(handoffOf)),
    ),

    resume: Effect.fn("Persona.resume")(function* (snapshot) {
      if (snapshot.status !== "pending") return Option.none();
      const inquiry = yield* call.optional(
        HttpClientRequest.post(`${inquiryUrl(snapshot.id)}/generate-one-time-link`).pipe(
          HttpClientRequest.bodyJsonUnsafe({}),
        ),
      );
      if (Option.isNone(inquiry)) return Option.none();
      const handoff = yield* handoffOf(inquiry.value);

      return Option.some(handoff);
    }),

    retrieve: Effect.fn("Persona.retrieve")((id: string) =>
      Effect.map(call.optional(HttpClientRequest.get(inquiryUrl(id))), Option.map(snapshotOf)),
    ),

    person: Effect.fn("Persona.person")((id: string) =>
      Effect.map(
        call.optional(HttpClientRequest.get(inquiryUrl(id))),
        Option.map((inquiry): VerifiedPerson => {
          const raw = inquiry.data.attributes.fields ?? {};
          return {
            firstName: fieldOf(raw, "name-first"),
            lastName: fieldOf(raw, "name-last"),
            birthDate: fieldOf(raw, "birthdate"),
            raw,
          };
        }),
      ),
    ),

    redact: Effect.fn("Persona.redact")((id: string) =>
      Effect.asVoid(call.optional(HttpClientRequest.delete(inquiryUrl(id)))),
    ),

    webhook: Effect.fn("Persona.webhook")(function* (delivery) {
      yield* verifyWebhookSignature(delivery, {
        header: "persona-signature",
        secret: config.webhookSecret,
        ...(config.webhookTolerance !== undefined && { tolerance: config.webhookTolerance }),
      });
      const event = yield* decodeEvent(Event)(delivery.body);

      return Option.fromNullishOr(event.data.attributes.payload.data).pipe(
        Option.filter((subject) => subject.type === "inquiry"),
        Option.map((subject) => subject.id),
      );
    }),
  };
};
