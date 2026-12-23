import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Aggregate from "@thomasfosterau/effect-domain/Aggregate";
import * as Decision from "@thomasfosterau/effect-domain/Decision";
import {
  type ApiKey as ApiKeyRecord,
  type ApiKeyChanges,
  applyApiKeyChanges,
  applyApiKeyUse,
} from "../ApiKey.ts";
import * as Types from "../Types.ts";
import * as Model from "./Model.ts";

const ApiKeyState: Schema.Codec<ApiKeyRecord, unknown> = Schema.Struct({
  id: Schema.String,
  name: Schema.optionalKey(Schema.String),
  prefix: Schema.optionalKey(Schema.String),
  start: Schema.String,
  keyHash: Schema.String,
  userId: Schema.String,
  enabled: Schema.Boolean,
  expiresAt: Schema.optionalKey(Schema.DateTimeUtc),
  lastUsedAt: Schema.optionalKey(Schema.DateTimeUtc),
  permissions: Schema.optionalKey(Schema.Record(Schema.String, Schema.Array(Schema.String))),
  metadata: Types.JsonObject,
  remaining: Schema.optionalKey(Schema.Finite),
  refillAmount: Schema.optionalKey(Schema.Finite),
  refillInterval: Schema.optionalKey(Schema.Finite),
  refillMax: Schema.optionalKey(Schema.Finite),
  lastRefillAt: Schema.optionalKey(Schema.DateTimeUtc),
  rateLimit: Schema.optionalKey(
    Schema.Struct({ maxRequests: Schema.Finite, windowMs: Schema.Finite }),
  ),
  createdAt: Schema.DateTimeUtc,
  updatedAt: Schema.DateTimeUtc,
});

const ApiKeyChangesFields: Schema.Codec<ApiKeyChanges, unknown> = Schema.Struct({
  name: Schema.optionalKey(Schema.String),
  enabled: Schema.optionalKey(Schema.Boolean),
  expiresAt: Schema.optionalKey(Schema.DateTimeUtc),
  permissions: Schema.optionalKey(Schema.Record(Schema.String, Schema.Array(Schema.String))),
  metadata: Schema.optionalKey(Types.JsonObject),
  remaining: Schema.optionalKey(Schema.Finite),
  refillAmount: Schema.optionalKey(Schema.Finite),
  refillInterval: Schema.optionalKey(Schema.Finite),
  refillMax: Schema.optionalKey(Schema.Finite),
  lastRefillAt: Schema.optionalKey(Schema.DateTimeUtc),
  rateLimit: Schema.optionalKey(
    Schema.Struct({ maxRequests: Schema.Finite, windowMs: Schema.Finite }),
  ),
  updatedAt: Schema.DateTimeUtc,
});

/** Issue a key. */
export class IssueApiKey extends Schema.TaggedClass<
  IssueApiKey,
  { readonly brand: unique symbol }
>()("IssueApiKey", { key: ApiKeyState }) {}

/** Write the fields an owner's edit names, over the key as it now is. */
export class EditApiKey extends Schema.TaggedClass<EditApiKey, { readonly brand: unique symbol }>()(
  "EditApiKey",
  { changes: ApiKeyChangesFields },
) {}

/** Spend one use of a key, after the quota refill due (see `ApiKeyUse`). */
export class SpendApiKey extends Schema.TaggedClass<
  SpendApiKey,
  { readonly brand: unique symbol }
>()("SpendApiKey", {
  usedAt: Schema.DateTimeUtc,
  refill: Schema.optionalKey(
    Schema.Struct({
      from: Schema.DateTimeUtc,
      to: Schema.DateTimeUtc,
      amount: Schema.Finite,
      max: Schema.optionalKey(Schema.Finite),
    }),
  ),
}) {}

/** A key was issued to a user. The event never carries the key or its digest. */
export class ApiKeyIssued extends Schema.TaggedClass<
  ApiKeyIssued,
  { readonly brand: unique symbol }
>()("ApiKeyIssued", { userId: Schema.String }) {}

/** A key's owner edited it. Uses emit no event: there is one per request. */
export class ApiKeyEdited extends Schema.TaggedClass<
  ApiKeyEdited,
  { readonly brand: unique symbol }
>()("ApiKeyEdited", { enabled: Schema.Boolean }) {}

/** The key may not be spent: disabled, expired, exhausted, or refilled since the caller read it. */
export class ApiKeyNotSpendable extends Schema.TaggedError<
  ApiKeyNotSpendable,
  { readonly brand: unique symbol }
>()("ApiKeyNotSpendable", { message: Schema.String }) {}

const unique = { "ApiKey.key_hash": ["keyHash"] } as const;

const aggregate = Aggregate.make("ApiKey", {
  id: Schema.String,
  state: ApiKeyState,
  events: [ApiKeyIssued, ApiKeyEdited],
})
  .creates(IssueApiKey, ({ key }) =>
    Effect.succeed(Decision.accept(key, [new ApiKeyIssued({ userId: key.userId })])),
  )
  .handles(EditApiKey, (stored, { changes }) => {
    const key = applyApiKeyChanges(stored, changes);
    return Effect.succeed(Decision.accept(key, [new ApiKeyEdited({ enabled: key.enabled })]));
  })
  .handles(SpendApiKey, (key, use) =>
    Option.match(applyApiKeyUse(key, use), {
      onNone: () => Effect.fail(new ApiKeyNotSpendable({ message: "The key may not be spent" })),
      onSome: (spent) => Effect.succeed(Decision.accept(spent)),
    }),
  );

/** The API key aggregate. */
export const ApiKey = Model.make(Model.withUnique(aggregate, unique), {
  lookups: ["id", "keyHash", "userId"],
  unique,
});
