/**
 * The Shared Signals events this package reads and sends (CAEP, RISC and the
 * framework's own), the RFC 9493 subject identifiers they name, and the
 * claims of the Security Event Token (SET, RFC 8417) that carries one.
 *
 * Members keep the specifications' spelling, so an event is its JSON payload
 * with the event-type URI as its `_tag`.
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";
import type * as Types from "../Types.ts";

// ---------------------------------------------------------------------------
// Event types
// ---------------------------------------------------------------------------

/**
 * The event-type URIs, by the event's short name.
 *
 * @since 0.20.0
 */
export const EventType = {
  CaepSessionRevoked: "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
  CaepCredentialChange: "https://schemas.openid.net/secevent/caep/event-type/credential-change",
  CaepAssuranceLevelChange:
    "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
  RiscAccountDisabled: "https://schemas.openid.net/secevent/risc/event-type/account-disabled",
  RiscAccountEnabled: "https://schemas.openid.net/secevent/risc/event-type/account-enabled",
  RiscCredentialChangeRequired:
    "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required",
  RiscCredentialCompromise:
    "https://schemas.openid.net/secevent/risc/event-type/credential-compromise",
  SsfVerification: "https://schemas.openid.net/secevent/ssf/event-type/verification",
  SsfStreamUpdated: "https://schemas.openid.net/secevent/ssf/event-type/stream-updated",
} as const;

/** A reason in one or more languages, by BCP 47 language tag. */
const LocalizedReason = Schema.Record(Schema.String, Schema.String);

/** The optional claims every CAEP event may carry (CAEP 1.0 §2). */
const caepClaims = {
  /** When the event happened, in seconds since the epoch. */
  event_timestamp: Schema.optionalKey(Schema.Finite),
  initiating_entity: Schema.optionalKey(Schema.Literals(["admin", "user", "policy", "system"])),
  reason_admin: Schema.optionalKey(LocalizedReason),
  reason_user: Schema.optionalKey(LocalizedReason),
};

/**
 * CAEP `session-revoked`: the subject's session, or every session of the
 * subject when it names no session, has ended.
 *
 * @since 0.20.0
 */
export const CaepSessionRevoked = Schema.TaggedStruct(EventType.CaepSessionRevoked, caepClaims);
export type CaepSessionRevoked = typeof CaepSessionRevoked.Type;

/**
 * CAEP `credential-change`. `credential_type` is one of the specification's
 * (`password`, `pin`, `x509`, `fido2-platform`, `fido2-roaming`, `fido-u2f`,
 * `verifiable-credential`, `phone-voice`, `phone-sms`, `app`) or another the
 * two parties agreed on.
 *
 * @since 0.20.0
 */
export const CaepCredentialChange = Schema.TaggedStruct(EventType.CaepCredentialChange, {
  ...caepClaims,
  credential_type: Schema.String,
  change_type: Schema.Literals(["create", "revoke", "update", "delete"]),
  friendly_name: Schema.optionalKey(Schema.String),
  x509_issuer: Schema.optionalKey(Schema.String),
  x509_serial: Schema.optionalKey(Schema.String),
  fido2_aaguid: Schema.optionalKey(Schema.String),
});
export type CaepCredentialChange = typeof CaepCredentialChange.Type;

/**
 * CAEP `assurance-level-change`: the subject's authentication assurance under
 * `namespace` (`NIST-AAL`, `RFC8176`, …) is now `current_level`.
 *
 * @since 0.20.0
 */
export const CaepAssuranceLevelChange = Schema.TaggedStruct(EventType.CaepAssuranceLevelChange, {
  ...caepClaims,
  namespace: Schema.String,
  current_level: Schema.String,
  previous_level: Schema.optionalKey(Schema.String),
  change_direction: Schema.optionalKey(Schema.Literals(["increase", "decrease"])),
});
export type CaepAssuranceLevelChange = typeof CaepAssuranceLevelChange.Type;

/**
 * RISC `account-disabled`. `reason` is `hijacking` or `bulk-account` when given.
 *
 * @since 0.20.0
 */
export const RiscAccountDisabled = Schema.TaggedStruct(EventType.RiscAccountDisabled, {
  reason: Schema.optionalKey(Schema.String),
  event_timestamp: Schema.optionalKey(Schema.Finite),
});
export type RiscAccountDisabled = typeof RiscAccountDisabled.Type;

/**
 * RISC `account-enabled`.
 *
 * @since 0.20.0
 */
export const RiscAccountEnabled = Schema.TaggedStruct(EventType.RiscAccountEnabled, {
  event_timestamp: Schema.optionalKey(Schema.Finite),
});
export type RiscAccountEnabled = typeof RiscAccountEnabled.Type;

/**
 * RISC `account-credential-change-required`.
 *
 * @since 0.20.0
 */
export const RiscCredentialChangeRequired = Schema.TaggedStruct(
  EventType.RiscCredentialChangeRequired,
  {},
);
export type RiscCredentialChangeRequired = typeof RiscCredentialChangeRequired.Type;

/**
 * RISC `credential-compromise`: a credential of the subject's is known to
 * someone else. `credential_type` as in {@link CaepCredentialChange}.
 *
 * @since 0.20.0
 */
export const RiscCredentialCompromise = Schema.TaggedStruct(EventType.RiscCredentialCompromise, {
  credential_type: Schema.String,
  event_timestamp: Schema.optionalKey(Schema.Finite),
  reason_admin: Schema.optionalKey(LocalizedReason),
  reason_user: Schema.optionalKey(LocalizedReason),
});
export type RiscCredentialCompromise = typeof RiscCredentialCompromise.Type;

/**
 * SSF `verification`: proves a stream works. `state` is what the receiver sent
 * when it asked for the event; absent when the transmitter sent it unasked.
 *
 * @since 0.20.0
 */
export const SsfVerification = Schema.TaggedStruct(EventType.SsfVerification, {
  state: Schema.optionalKey(Schema.String),
});
export type SsfVerification = typeof SsfVerification.Type;

/**
 * SSF `stream-updated`: the transmitter changed the stream's status.
 *
 * @since 0.20.0
 */
export const SsfStreamUpdated = Schema.TaggedStruct(EventType.SsfStreamUpdated, {
  status: Schema.Literals(["enabled", "paused", "disabled"]),
  reason: Schema.optionalKey(Schema.String),
});
export type SsfStreamUpdated = typeof SsfStreamUpdated.Type;

/**
 * Every event the receiver acts on and the transmitter can send, told apart
 * by `_tag`, the event-type URI.
 *
 * @since 0.20.0
 */
export const SecurityEvent = Schema.Union([
  CaepSessionRevoked,
  CaepCredentialChange,
  CaepAssuranceLevelChange,
  RiscAccountDisabled,
  RiscAccountEnabled,
  RiscCredentialChangeRequired,
  RiscCredentialCompromise,
  SsfVerification,
  SsfStreamUpdated,
]);
export type SecurityEvent = typeof SecurityEvent.Type;

// ---------------------------------------------------------------------------
// Subject identifiers (RFC 9493)
// ---------------------------------------------------------------------------

const EmailSubject = Schema.Struct({ format: Schema.Literal("email"), email: Schema.String });
const IssSubSubject = Schema.Struct({
  format: Schema.Literal("iss_sub"),
  iss: Schema.String,
  sub: Schema.String,
});
const OpaqueSubject = Schema.Struct({ format: Schema.Literal("opaque"), id: Schema.String });

/** A subject named one way. */
const SingleSubject = Schema.Union([
  EmailSubject,
  IssSubSubject,
  OpaqueSubject,
  Schema.Struct({ format: Schema.Literal("phone_number"), phone_number: Schema.String }),
  Schema.Struct({ format: Schema.Literal("account"), uri: Schema.String }),
  Schema.Struct({ format: Schema.Literal("did"), url: Schema.String }),
  Schema.Struct({ format: Schema.Literal("uri"), uri: Schema.String }),
]);

/**
 * A subject that is one thing: a single identifier, or `aliases`, several
 * identifiers of the same thing.
 *
 * @since 0.20.0
 */
export const SimpleSubject = Schema.Union([
  ...SingleSubject.members,
  Schema.Struct({ format: Schema.Literal("aliases"), identifiers: Schema.Array(SingleSubject) }),
]);
export type SimpleSubject = typeof SimpleSubject.Type;

/**
 * A subject described by its parts (SSF 1.0 §3.2): a user, one of their
 * sessions, a device.
 *
 * @since 0.20.0
 */
export const ComplexSubject = Schema.Struct({
  format: Schema.Literal("complex"),
  user: Schema.optionalKey(SimpleSubject),
  session: Schema.optionalKey(SimpleSubject),
  device: Schema.optionalKey(SimpleSubject),
  application: Schema.optionalKey(SimpleSubject),
  tenant: Schema.optionalKey(SimpleSubject),
  org_unit: Schema.optionalKey(SimpleSubject),
  group: Schema.optionalKey(SimpleSubject),
});
export type ComplexSubject = typeof ComplexSubject.Type;

/**
 * Any RFC 9493 subject identifier, or SSF's `complex` one.
 *
 * @since 0.20.0
 */
export const SubjectIdentifier = Schema.Union([...SimpleSubject.members, ComplexSubject]);
export type SubjectIdentifier = typeof SubjectIdentifier.Type;

// ---------------------------------------------------------------------------
// The SET's claims
// ---------------------------------------------------------------------------

/** The `typ` header of a SET. */
export const SET_TYPE = "secevent+jwt";

/** The media type a SET is pushed as (RFC 8935 §2). */
export const SET_CONTENT_TYPE = "application/secevent+jwt";

/** The claims a received SET must carry under the SSF profile. */
export const SetClaims = Schema.Struct({
  iss: Schema.String,
  aud: Schema.Union([Schema.String, Schema.Array(Schema.String)]),
  iat: Schema.Finite,
  jti: Schema.NonEmptyString,
  sub_id: SubjectIdentifier,
  events: Schema.Record(Schema.String, Schema.JsonObject),
});
export type SetClaims = typeof SetClaims.Type;

const eventTypes: ReadonlyArray<string> = Record.values(EventType);

/** Whether `uri` is an event type {@link SecurityEvent} has. */
const isKnownEventType = (uri: string): boolean => Array.contains(eventTypes, uri);

const decodeSecurityEvent = Schema.decodeUnknownEffect(SecurityEvent);

/**
 * The event `payload` describes under `uri`, or `None` for a type
 * {@link SecurityEvent} does not have. A known type whose payload is not what
 * its specification says fails.
 */
export const decodeEvent = (
  uri: string,
  payload: Types.JsonObject,
): Effect.Effect<Option.Option<SecurityEvent>, Schema.SchemaError> =>
  isKnownEventType(uri)
    ? Effect.asSome(decodeSecurityEvent({ ...payload, _tag: uri }))
    : Effect.succeedNone;

/** The `events` claim holding `event`. */
export const encodeEvent = (event: SecurityEvent): Types.JsonObject => ({
  [event._tag]: Struct.omit(event, ["_tag"]),
});
