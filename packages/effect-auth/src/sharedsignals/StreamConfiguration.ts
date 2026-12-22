/**
 * The JSON documents of SSF 1.0's discovery and stream management (§7, §8).
 */
import * as Schema from "effect/Schema";

/**
 * The transmitter's discovery document (SSF 1.0 §7).
 *
 * @since 0.20.0
 */
export const SsfConfigurationDocument = Schema.Struct({
  spec_version: Schema.String,
  issuer: Schema.String,
  jwks_uri: Schema.String,
  delivery_methods_supported: Schema.Array(Schema.String),
  configuration_endpoint: Schema.String,
  status_endpoint: Schema.String,
  add_subject_endpoint: Schema.String,
  remove_subject_endpoint: Schema.String,
  verification_endpoint: Schema.String,
  authorization_schemes: Schema.Array(Schema.Struct({ spec_urn: Schema.String })),
  default_subjects: Schema.Literals(["ALL", "NONE"]),
});
export type SsfConfigurationDocument = typeof SsfConfigurationDocument.Type;

/**
 * A stream's configuration as its receiver reads it (SSF 1.0 §8.1.1). The
 * push `authorization_header` is never answered.
 *
 * @since 0.20.0
 */
export const SsfStreamConfiguration = Schema.Struct({
  stream_id: Schema.String,
  iss: Schema.String,
  aud: Schema.String,
  events_supported: Schema.Array(Schema.String),
  events_requested: Schema.optionalKey(Schema.Array(Schema.String)),
  events_delivered: Schema.Array(Schema.String),
  delivery: Schema.Struct({ method: Schema.String, endpoint_url: Schema.String }),
  min_verification_interval: Schema.Int,
  description: Schema.optionalKey(Schema.String),
});
export type SsfStreamConfiguration = typeof SsfStreamConfiguration.Type;

const boundedText = (max: number) => Schema.String.check(Schema.isMaxLength(max));

/**
 * What a receiver sets on a stream. The members the transmitter supplies are
 * accepted where the specification lets a receiver repeat them, and must then
 * match.
 *
 * @since 0.20.0
 */
export const SsfStreamInput = Schema.Struct({
  iss: Schema.optionalKey(boundedText(2048)),
  aud: Schema.optionalKey(
    Schema.Union([
      boundedText(2048),
      Schema.Array(boundedText(2048)).check(Schema.isMaxLength(10)),
    ]),
  ),
  events_requested: Schema.optionalKey(
    Schema.Array(boundedText(512)).check(Schema.isMaxLength(100)),
  ),
  delivery: Schema.optionalKey(
    Schema.Struct({
      method: boundedText(100),
      endpoint_url: Schema.optionalKey(boundedText(2048)),
      authorization_header: Schema.optionalKey(boundedText(4096)),
    }),
  ),
  description: Schema.optionalKey(boundedText(1024)),
});
export type SsfStreamInput = typeof SsfStreamInput.Type;

/**
 * A stream's status as its receiver reads it (SSF 1.0 §8.1.2).
 *
 * @since 0.20.0
 */
export const SsfStatusView = Schema.Struct({
  stream_id: Schema.String,
  status: Schema.Literals(["enabled", "paused", "disabled"]),
  reason: Schema.optionalKey(Schema.String),
});
export type SsfStatusView = typeof SsfStatusView.Type;
