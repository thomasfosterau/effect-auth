/**
 * The Shared Signals transmitter: streams the configured receivers manage
 * (SSF 1.0 §8), the events sent on them, and their delivery by push (RFC
 * 8935) with retries, off the request that caused them.
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Redacted from "effect/Redacted";
import * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";
import { type Digest, SecureRandom } from "effect/crypto";
import { type HttpClient, HttpClientRequest } from "effect/http";
import * as DeliveryScheduler from "../DeliveryScheduler.ts";
import * as Errors from "../Errors.ts";
import { IdentifierStore } from "../Identifier.ts";
import { internalHost } from "../IdpUrlPolicy.ts";
import { JwtService } from "../Jwt.ts";
import { lifetime } from "../Lifetime.ts";
import { EmailPolicy } from "../Normalize.ts";
import * as OutboundHttp from "../OutboundHttp.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { type RootSecret, sealerFor } from "../RootSecret.ts";
import { sha256TokenHasher, tokenMatcher } from "../TokenHash.ts";
import { UserStore } from "../UserStore.ts";
import { SsfConfigError } from "./Receiver.ts";
import * as Event from "./SecurityEvent.ts";
import type {
  SsfConfigurationDocument,
  SsfStatusView,
  SsfStreamConfiguration,
  SsfStreamInput,
} from "./StreamConfiguration.ts";
import {
  type SsfPendingSet,
  type SsfStream,
  type SsfStreamStatus,
  SsfStreamStore,
} from "./StreamStore.ts";
import { isComplex, subjectUsers } from "./SubjectResolver.ts";

/** The one delivery method this transmitter has: push (RFC 8935). */
const PUSH_DELIVERY = "urn:ietf:rfc:8935";

/** The most streams one receiver may hold, so a leaked token cannot fill the store. */
const MAX_STREAMS_PER_RECEIVER = 10;

/** How many SETs one claim of `flush` takes, and how many it delivers at a time. */
const FLUSH_BATCH = 50;
const FLUSH_CONCURRENCY = 5;

/** How long a delivery run holds a SET before another worker may take it. */
const LEASE_MS = 60_000;

/** The wait before a failed SET's next `flush` attempt: doubled per failure, at most an hour. */
const FLUSH_BACKOFF_MS = 60_000;
const MAX_FLUSH_BACKOFF_MS = 3_600_000;

/**
 * Why a stream management call was refused.
 *
 * @since 0.20.0
 */
export class SsfStreamError extends Schema.TaggedError<
  SsfStreamError,
  { readonly brand: unique symbol }
>()("SsfStreamError", {
  code: Schema.Literals([
    "invalid_request",
    "stream_not_found",
    "stream_limit_reached",
    "too_many_requests",
  ]),
  message: Schema.String,
}) {}

/**
 * A receiver allowed to manage streams, authenticated by a bearer token the
 * application handed it out of band.
 *
 * @since 0.20.0
 */
export interface SsfStreamReceiver {
  /** Names the receiver in the store. Changing it orphans its streams. */
  readonly id: string;
  /** The `aud` of every SET sent to it. */
  readonly audience: string;
  readonly token: Redacted.Redacted;
}

/**
 * Options for {@link SsfTransmitter.layer}.
 *
 * @since 0.20.0
 */
export interface SsfTransmitterConfig {
  /**
   * The `iss` of every SET, an `https` URL with no query or fragment. The HTTP
   * tier's routes are advertised under it, so with a `prefix` it is the origin
   * plus the prefix; its key set is `jwksUri`.
   */
  readonly issuer: string;
  readonly receivers: ReadonlyArray<SsfStreamReceiver>;
  /**
   * Where the JWKS of the `JwtService` that signs the SETs is served. Default
   * `<issuer>/jwks`, the HTTP tier's route.
   */
  readonly jwksUri?: string;
  /**
   * The event types a stream can ask for, by URI (`EventType`). Default:
   * `session-revoked` and `credential-change`, which `SharedSignalsPlugin`
   * sends. Add the ones the application passes to `emit` itself.
   */
  readonly events?: ReadonlyArray<Event.SecurityEvent["_tag"]>;
  /**
   * `"NONE"` (the default) sends a stream events only about the users its
   * receiver added; `"ALL"` about every user but those it removed, named by
   * this issuer and their user id.
   */
  readonly defaultSubjects?: "ALL" | "NONE";
  /**
   * How a delivery is retried in the background before it is left to `flush`.
   * Default: up to 5 more attempts, 1 second apart at first and doubling.
   */
  readonly retry?: Schedule.Schedule<unknown>;
  /** How long an undelivered SET is kept (default 7 days). */
  readonly maxAge?: Duration.Input;
  /** The least time between two verification events of a stream (default 1 minute). */
  readonly minVerificationInterval?: Duration.Input;
  /**
   * Accept receiver endpoints on `http` or on private, loopback and internal
   * hosts, for development or receivers on a private network. Off by default,
   * since a receiver chooses the URL this server then calls.
   */
  readonly allowPrivateEndpoints?: boolean;
}

/**
 * The user an emitted event is about, and the session it ended.
 *
 * @since 0.20.0
 */
export interface SsfEmitSubject {
  readonly userId: string;
  /** The session's stored id (`Session.id`). */
  readonly sessionId?: string;
}

/**
 * What one `SsfTransmitter.flush` did.
 *
 * @since 0.20.0
 */
export interface SsfFlushResult {
  readonly delivered: number;
  /** Failed, and due again later. */
  readonly deferred: number;
  /** Given up on: refused for good, on a deleted or disabled stream, or past `maxAge`. */
  readonly dropped: number;
}

type StreamResult<A> = Effect.Effect<A, SsfStreamError | Errors.AuthError>;

/**
 * Sends security events to the configured receivers.
 *
 * Add `SharedSignalsPlugin` to the hooks to send `session-revoked` and
 * `credential-change`; call `emit` for anything else, such as
 * `account-disabled` on a ban.
 *
 * @since 0.20.0
 * @category services
 */
export class SsfTransmitter extends Context.Service<
  SsfTransmitter,
  {
    /**
     * Send `event` about a user on every stream that takes it. The SETs are
     * stored before this returns and pushed in the background (through the
     * `DeliveryScheduler` of the calling request, if any), so a receiver that
     * is slow or down never delays the caller.
     */
    readonly emit: (
      event: Event.SecurityEvent,
      subject: SsfEmitSubject,
    ) => Effect.Effect<void, Errors.AuthError>;
    /**
     * Push every SET that is due: those whose background retries ran out or
     * whose process ended, and those held while their stream was paused. Run
     * it on a schedule (every minute, say); concurrent runs share the work.
     */
    readonly flush: Effect.Effect<SsfFlushResult, Errors.AuthError>;

    /** The discovery document, for `/.well-known/ssf-configuration`. */
    readonly configuration: SsfConfigurationDocument;
    /** The receiver a management request's bearer token belongs to. */
    readonly authenticate: (token: string) => Effect.Effect<Option.Option<SsfStreamReceiver>>;
    readonly createStream: (
      receiver: SsfStreamReceiver,
      input: SsfStreamInput,
    ) => StreamResult<SsfStreamConfiguration>;
    /** The receiver's own streams. */
    readonly listStreams: (
      receiver: SsfStreamReceiver,
    ) => Effect.Effect<ReadonlyArray<SsfStreamConfiguration>, Errors.AuthError>;
    /** Another receiver's stream answers as an unknown one does, here and below. */
    readonly getStream: (
      receiver: SsfStreamReceiver,
      streamId: string,
    ) => StreamResult<SsfStreamConfiguration>;
    /** Change the members `input` names. */
    readonly updateStream: (
      receiver: SsfStreamReceiver,
      streamId: string,
      input: SsfStreamInput,
    ) => StreamResult<SsfStreamConfiguration>;
    /** Replace every member a receiver sets; one `input` leaves out is removed. */
    readonly replaceStream: (
      receiver: SsfStreamReceiver,
      streamId: string,
      input: SsfStreamInput,
    ) => StreamResult<SsfStreamConfiguration>;
    readonly deleteStream: (receiver: SsfStreamReceiver, streamId: string) => StreamResult<void>;
    readonly getStatus: (
      receiver: SsfStreamReceiver,
      streamId: string,
    ) => StreamResult<SsfStatusView>;
    /**
     * Set a stream's status. A paused stream holds its SETs until it is
     * enabled again; disabling one deletes them.
     */
    readonly setStatus: (
      receiver: SsfStreamReceiver,
      input: SsfStatusView,
    ) => StreamResult<SsfStatusView>;
    /**
     * Add the user `subject` names to a stream. It names a user by a verified
     * email address or phone number, or by this issuer and their user id. A
     * subject that names nobody succeeds too, so a receiver cannot learn who
     * has an account.
     */
    readonly addSubject: (
      receiver: SsfStreamReceiver,
      streamId: string,
      subject: Event.SubjectIdentifier,
    ) => StreamResult<void>;
    readonly removeSubject: (
      receiver: SsfStreamReceiver,
      streamId: string,
      subject: Event.SubjectIdentifier,
    ) => StreamResult<void>;
    /** Send a verification event on a stream, carrying the receiver's `state`. */
    readonly requestVerification: (
      receiver: SsfStreamReceiver,
      streamId: string,
      state?: string,
    ) => StreamResult<void>;
  }
>()("@effect-auth/SharedSignals/SsfTransmitter") {
  /**
   * The transmitter over an {@link SsfStreamStore}, signing with the
   * `JwtService`'s keys. Dies with {@link SsfConfigError} on a configuration
   * that cannot work.
   */
  static readonly layer = (
    config: SsfTransmitterConfig,
  ): Layer.Layer<
    SsfTransmitter,
    never,
    SsfStreamStore | JwtService | IdentifierStore | UserStore | RootSecret | HttpClient.HttpClient
  > => Layer.effect(SsfTransmitter, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

/** A push that did not succeed and may later. */
class DeliveryFailed extends Schema.TaggedError<
  DeliveryFailed,
  { readonly brand: unique symbol }
>()("DeliveryFailed", { message: Schema.String, cause: Schema.optionalKey(Schema.Unknown) }) {}

/** What one push attempt came to, short of failing. */
type Outcome = "delivered" | "dropped" | "held";

const PushError = Schema.Struct({ err: Schema.String });
const decodePushError = Schema.decodeUnknownOption(Schema.fromJsonString(PushError));

/** RFC 8935 §2.4 errors the receiver's operator can fix without the SET changing. */
const RETRIABLE_ERRORS: ReadonlyArray<string> = ["authentication_failed", "access_denied"];

const invalid = (message: string): SsfStreamError =>
  new SsfStreamError({ code: "invalid_request", message });

const notFound = (): SsfStreamError =>
  new SsfStreamError({ code: "stream_not_found", message: "No such stream" });

/** Whether `issuer` is one SSF accepts: `https`, with no credentials, query or fragment. */
const isIssuer = (issuer: string): boolean => {
  if (!URL.canParse(issuer)) return false;
  const url = new URL(issuer);
  return (
    url.protocol === "https:" &&
    url.username === "" &&
    url.password === "" &&
    !issuer.includes("?") &&
    !issuer.includes("#")
  );
};

/** Which URLs a receiver may have SETs pushed to. */
const endpointPolicy =
  (allowPrivate: boolean): OutboundHttp.UrlPolicy =>
  (url) => {
    if (!URL.canParse(url)) return Option.some("delivery.endpoint_url is not a URL");
    const parsed = new URL(url);
    if (parsed.username !== "" || parsed.password !== "") {
      return Option.some("delivery.endpoint_url must not carry credentials");
    }
    if (parsed.protocol !== "https:" && !(allowPrivate && parsed.protocol === "http:")) {
      return Option.some("delivery.endpoint_url must be https");
    }
    return allowPrivate
      ? Option.none()
      : Option.map(
          internalHost(parsed.hostname),
          (internal) => `delivery.endpoint_url names ${internal}`,
        );
  };

/** Run `task` after the response, on the calling request's scheduler if it has one. */
const detached = (task: Effect.Effect<void>): Effect.Effect<void> =>
  Effect.flatMap(
    Effect.serviceOption(DeliveryScheduler.DeliveryScheduler),
    Option.match({
      onNone: () => Effect.asVoid(Effect.forkDetach(task)),
      onSome: (scheduler) => scheduler.schedule(task),
    }),
  );

const later = (ms: number) =>
  Effect.map(DateTime.now, (now) => DateTime.add(now, { milliseconds: ms }));

const statusOf = (stream: SsfStream): SsfStatusView => ({
  stream_id: stream.id,
  status: stream.status,
  ...(stream.statusReason !== undefined && { reason: stream.statusReason }),
});

/** The members a receiver sets besides `delivery`. */
const readRest = (input: SsfStreamInput) => ({
  ...(input.events_requested !== undefined && {
    eventsRequested: Array.dedupe(input.events_requested),
  }),
  ...(input.description !== undefined && { description: input.description }),
});

const make = (
  config: SsfTransmitterConfig,
): Effect.Effect<
  typeof SsfTransmitter.Service,
  never,
  | SsfStreamStore
  | JwtService
  | IdentifierStore
  | UserStore
  | RootSecret
  | HttpClient.HttpClient
  | Digest.Digest
  | SecureRandom.SecureRandom
  | Effect.Services<ReturnType<typeof sealerFor>>
> =>
  Effect.gen(function* () {
    if (!isIssuer(config.issuer)) {
      return yield* Effect.die(
        new SsfConfigError({
          message: "SsfTransmitterConfig.issuer must be an https URL without a query or fragment",
        }),
      );
    }
    const receiverIds = Array.map(config.receivers, (receiver) => receiver.id);
    if (
      Array.dedupe(receiverIds).length !== receiverIds.length ||
      Array.some(config.receivers, (receiver) => Redacted.value(receiver.token).trim() === "")
    ) {
      return yield* Effect.die(
        new SsfConfigError({
          message:
            "SsfTransmitterConfig.receivers must each have an id of their own and a non-empty token",
        }),
      );
    }
    const issuer = config.issuer.replace(/\/+$/, "");
    const maxAgeMs = yield* lifetime("SsfTransmitterConfig.maxAge", "7 days", config.maxAge);
    const verificationIntervalMs = yield* lifetime(
      "SsfTransmitterConfig.minVerificationInterval",
      "1 minute",
      config.minVerificationInterval,
      { allowZero: true },
    );
    const eventsSupported: ReadonlyArray<string> = config.events ?? [
      Event.EventType.CaepSessionRevoked,
      Event.EventType.CaepCredentialChange,
    ];
    const defaultSubjects = config.defaultSubjects ?? "NONE";
    const retry =
      config.retry ?? Schedule.exponential("1 second").pipe(Schedule.upTo({ times: 5 }));
    const checkEndpoint = endpointPolicy(config.allowPrivateEndpoints ?? false);

    const store = yield* SsfStreamStore;
    const jwt = yield* JwtService;
    const identifiers = yield* IdentifierStore;
    const users = yield* UserStore;
    const emailPolicy = yield* EmailPolicy;
    const outbound = yield* OutboundHttp.resolve(checkEndpoint);
    const random = yield* SecureRandom.SecureRandom;
    const sealer = yield* sealerFor("ssf-authorization-header");
    const matches = yield* tokenMatcher;
    const digestOf = yield* sha256TokenHasher;
    // --- Delivery ----------------------------------------------------------

    const push = Effect.fnUntraced(function* (stream: SsfStream, set: SsfPendingSet) {
      const token = yield* jwt
        .signSecurityEvent(set.claims)
        .pipe(
          Effect.mapError(
            (cause) => new DeliveryFailed({ message: "Signing the SET failed", cause }),
          ),
        );
      const authorization =
        stream.authorizationHeader === undefined
          ? Option.none()
          : Option.some(yield* sealer.open(stream.authorizationHeader, stream.id));
      const request = HttpClientRequest.post(stream.endpointUrl).pipe(
        HttpClientRequest.acceptJson,
        Option.isSome(authorization)
          ? HttpClientRequest.setHeader("authorization", authorization.value)
          : (self) => self,
        HttpClientRequest.bodyText(token, Event.SET_CONTENT_TYPE),
      );
      return yield* OutboundHttp.send(
        outbound.client,
        request,
        outbound.limits,
        outbound.urlPolicy,
      ).pipe(Effect.mapError((cause) => new DeliveryFailed({ message: "The push failed", cause })));
    });

    /**
     * Push one pending SET once, reading its stream afresh. Fails with
     * `DeliveryFailed` when a later attempt may succeed.
     */
    const attempt = Effect.fnUntraced(function* (set: SsfPendingSet) {
      const stream = Option.filter(
        yield* store.get(set.streamId),
        ({ status }) => status !== "disabled",
      );
      if (Option.isNone(stream)) return "dropped" satisfies Outcome;
      if (stream.value.status === "paused") return "held" satisfies Outcome;
      const annotated = Effect.annotateLogs({ streamId: set.streamId, jti: set.id });
      const response = yield* push(stream.value, set);
      if (OutboundHttp.isOk(response)) return "delivered" satisfies Outcome;
      yield* OutboundHttp.logUpstreamFailure(
        "Shared Signals receiver refused a SET",
        response,
      ).pipe(annotated);

      const refusal = decodePushError(response.body);
      return response.status === 400 &&
        Option.exists(refusal, ({ err }) => !Array.contains(RETRIABLE_ERRORS, err))
        ? ("dropped" satisfies Outcome)
        : yield* new DeliveryFailed({ message: `The receiver answered ${response.status}` });
    });

    /** Delete a SET that is done with; leave a held one for its stream to be enabled. */
    const settle = (set: SsfPendingSet, outcome: Outcome) =>
      Effect.as(outcome === "held" ? Effect.void : store.complete(set.id), outcome);

    /** After a run that failed: when `flush` may try the SET again. */
    const defer = Effect.fnUntraced(function* (set: SsfPendingSet, cause: DeliveryFailed) {
      yield* Effect.logWarning(
        "[effect-auth] delivering a SET failed; it stays queued",
        cause,
      ).pipe(Effect.annotateLogs({ streamId: set.streamId, jti: set.id }));
      const backoff = Math.min(FLUSH_BACKOFF_MS * 2 ** set.attempts, MAX_FLUSH_BACKOFF_MS);
      yield* store.reschedule({
        id: set.id,
        attempts: set.attempts + 1,
        nextAttemptAt: yield* later(backoff),
      });

      return "deferred" as const;
    });

    /** Deliver one just enqueued SET, retrying in place, and never fail. */
    const deliverNow = (set: SsfPendingSet): Effect.Effect<void> =>
      Effect.gen(function* () {
        // Extended before each attempt, so `flush` never sends it at the same time.
        const held = yield* store.reschedule({
          id: set.id,
          attempts: set.attempts,
          nextAttemptAt: yield* later(LEASE_MS),
        });

        return held ? yield* attempt(set) : ("held" satisfies Outcome);
      }).pipe(
        Effect.retry({
          schedule: retry,
          while: (error) => Predicate.isTagged(error, "DeliveryFailed"),
        }),
        Effect.flatMap((outcome) => settle(set, outcome)),
        Effect.catchTag("DeliveryFailed", (cause) => defer(set, cause)),
        Effect.catch((error) =>
          Effect.logError("[effect-auth] delivering a SET failed on the store", error),
        ),
        Effect.withSpan("SsfTransmitter.deliver"),
        Effect.asVoid,
      );

    const flushFrom = (done: SsfFlushResult): Effect.Effect<SsfFlushResult, Errors.AuthError> =>
      Effect.gen(function* () {
        const claimed = yield* store.claimDue({
          now: yield* DateTime.now,
          leaseUntil: yield* later(LEASE_MS),
          limit: FLUSH_BATCH,
        });
        const outcomes = yield* Effect.forEach(
          claimed,
          (set) =>
            attempt(set).pipe(
              Effect.flatMap((outcome) => settle(set, outcome)),
              Effect.catchTag("DeliveryFailed", (cause) => defer(set, cause)),
            ),
          { concurrency: FLUSH_CONCURRENCY },
        );

        const count = (outcome: Outcome | "deferred") =>
          Array.filter(outcomes, (each) => each === outcome).length;
        const total = {
          delivered: done.delivered + count("delivered"),
          deferred: done.deferred + count("deferred"),
          dropped: done.dropped + count("dropped"),
        };
        return claimed.length < FLUSH_BATCH ? total : yield* flushFrom(total);
      });

    const flush = Effect.gen(function* () {
      const now = yield* DateTime.now;
      const expired = yield* store.purgePending(DateTime.subtract(now, { milliseconds: maxAgeMs }));
      if (expired > 0) {
        yield* Effect.logError(
          `[effect-auth] gave up on ${expired} SET(s) no receiver took within maxAge`,
        );
      }
      return yield* flushFrom({ delivered: 0, deferred: 0, dropped: expired });
    }).pipe(Effect.withSpan("SsfTransmitter.flush"));

    // --- Emitting ----------------------------------------------------------

    const deliveredTo = (stream: SsfStream): ReadonlyArray<string> =>
      stream.eventsRequested === undefined
        ? eventsSupported
        : Array.intersection(eventsSupported, stream.eventsRequested);

    /** Store a SET on `stream` and, unless the stream is paused, start pushing it. */
    const enqueue = Effect.fnUntraced(function* (
      stream: SsfStream,
      event: Event.SecurityEvent,
      subject: Event.SubjectIdentifier,
      txn: string,
    ) {
      const now = yield* DateTime.now;
      const id = yield* random.uuidV4();
      const paused = stream.status === "paused";
      const set: SsfPendingSet = {
        id,
        streamId: stream.id,
        claims: {
          iss: issuer,
          aud: stream.audience,
          iat: Math.floor(DateTime.toEpochMillis(now) / 1000),
          jti: id,
          txn,
          sub_id: subject,
          events: Event.encodeEvent(event),
        },
        attempts: 0,
        nextAttemptAt: paused ? now : DateTime.add(now, { milliseconds: LEASE_MS }),
        createdAt: now,
      };
      yield* store.enqueue(set);
      if (!paused) yield* detached(deliverNow(set));
    });

    const ownSubject = (userId: string): Event.SimpleSubject => ({
      format: "iss_sub",
      iss: issuer,
      sub: userId,
    });

    /** The one user `subject` names here, by a verified identifier or this issuer's `sub`. */
    const userNamed = Effect.fnUntraced(function* (subject: Event.SubjectIdentifier) {
      const named = isComplex(subject)
        ? Option.fromUndefinedOr(subject.user)
        : Option.some(subject);
      if (Option.isNone(named)) return Option.none();
      const found = yield* subjectUsers(
        {
          identifiers,
          emailPolicy,
          acceptsEmail: () => true,
          byIssuerSubject: (iss, sub) =>
            iss === issuer
              ? Effect.map(users.get(sub), (user) =>
                  Array.map(Option.toArray(user), ({ id }) => id),
                )
              : Effect.succeed([]),
          byOpaqueId: () => Effect.succeed([]),
        },
        named.value,
      );

      return Option.map(Array.head(found), (userId) => ({ userId, subject: named.value }));
    });

    /**
     * How `stream`'s events name the user, or `None` when it gets none about
     * them. The receiver's own identifier is used while it still names the
     * user: an address can move to someone else.
     */
    const subjectFor = Effect.fnUntraced(function* (stream: SsfStream, userId: string) {
      const row = yield* store.getSubject(stream.id, userId);
      if (Option.isNone(row)) {
        return defaultSubjects === "ALL" ? Option.some(ownSubject(userId)) : Option.none();
      }
      if (!row.value.included) return Option.none();
      const named = yield* userNamed(row.value.subject);

      return Option.some(
        Option.match(
          Option.filter(named, (found) => found.userId === userId),
          { onNone: () => ownSubject(userId), onSome: (found) => found.subject },
        ),
      );
    });

    // --- Stream management -------------------------------------------------

    const configurationOf = (stream: SsfStream): SsfStreamConfiguration => ({
      stream_id: stream.id,
      iss: issuer,
      aud: stream.audience,
      events_supported: eventsSupported,
      ...(stream.eventsRequested !== undefined && { events_requested: stream.eventsRequested }),
      events_delivered: deliveredTo(stream),
      delivery: { method: PUSH_DELIVERY, endpoint_url: stream.endpointUrl },
      min_verification_interval: Math.ceil(verificationIntervalMs / 1000),
      ...(stream.description !== undefined && { description: stream.description }),
    });

    const ownStream = (receiver: SsfStreamReceiver, id: string): StreamResult<SsfStream> =>
      Effect.flatMap(store.get(id), (found) =>
        Effect.fromOption(
          Option.filter(found, (stream) => stream.receiverId === receiver.id),
          notFound,
        ),
      );

    /** Refuse an `iss` or `aud` that is not the stream's own. */
    const checkSupplied = (receiver: SsfStreamReceiver, input: SsfStreamInput) => {
      const audiences = Predicate.isString(input.aud) ? [input.aud] : (input.aud ?? []);
      return (input.iss === undefined || input.iss === issuer) &&
        Array.every(audiences, (aud) => aud === receiver.audience)
        ? Effect.void
        : Effect.fail(invalid("iss and aud are set by the transmitter"));
    };

    /** The delivery members of a stream, checked, the header sealed for `streamId`. */
    const readDelivery = Effect.fnUntraced(function* (
      streamId: string,
      delivery: SsfStreamInput["delivery"],
    ) {
      if (delivery === undefined) {
        return yield* invalid(`delivery is required: only ${PUSH_DELIVERY} is supported`);
      }
      if (delivery.method !== PUSH_DELIVERY) {
        return yield* invalid(`delivery.method must be ${PUSH_DELIVERY}`);
      }
      const { endpoint_url: endpointUrl, authorization_header: header } = delivery;
      if (endpointUrl === undefined) return yield* invalid("delivery.endpoint_url is required");
      const refusal = checkEndpoint(endpointUrl);
      if (Option.isSome(refusal)) return yield* invalid(refusal.value);
      if (header !== undefined && !/^[\x20-\x7e]+$/.test(header)) {
        return yield* invalid("delivery.authorization_header is not a header value");
      }

      return {
        endpointUrl,
        ...(header !== undefined && {
          authorizationHeader: yield* sealer.seal(header, streamId),
        }),
      };
    });

    const save = (stream: SsfStream): StreamResult<SsfStream> =>
      Effect.flatMap(store.update(stream), (saved) => Effect.fromOption(saved, notFound));

    const setSubject = Effect.fnUntraced(function* (
      receiver: SsfStreamReceiver,
      streamId: string,
      subject: Event.SubjectIdentifier,
      included: boolean,
    ) {
      const stream = yield* ownStream(receiver, streamId);
      const named = yield* userNamed(subject);
      if (Option.isSome(named)) {
        yield* store.putSubject({ streamId: stream.id, included, ...named.value });
      }
    });

    return {
      emit: Effect.fn("SsfTransmitter.emit")(function* (
        event: Event.SecurityEvent,
        subject: SsfEmitSubject,
      ) {
        if (!Array.contains(eventsSupported, event._tag)) {
          return yield* Effect.logWarning(
            `[effect-auth] ${event._tag} is not in SsfTransmitterConfig.events, so no stream takes it`,
          );
        }
        const streams = Array.filter(yield* store.listActive, (stream) =>
          Array.contains(deliveredTo(stream), event._tag),
        );
        if (Array.isReadonlyArrayEmpty(streams)) return yield* Effect.void;
        // One transaction id for the SETs of one event (RFC 8417 §2.2).
        const txn = yield* random.uuidV4();
        return yield* Effect.forEach(
          streams,
          (stream) =>
            Effect.flatMap(
              subjectFor(stream, subject.userId),
              Option.match({
                onNone: () => Effect.void,
                onSome: (user) =>
                  enqueue(
                    stream,
                    event,
                    subject.sessionId === undefined
                      ? user
                      : {
                          format: "complex",
                          user,
                          session: { format: "opaque", id: subject.sessionId },
                        },
                    txn,
                  ),
              }),
            ),
          { concurrency: 1, discard: true },
        );
      }),
      flush,

      configuration: {
        spec_version: "1_0",
        issuer,
        jwks_uri: config.jwksUri ?? `${issuer}/jwks`,
        delivery_methods_supported: [PUSH_DELIVERY],
        configuration_endpoint: `${issuer}/ssf/streams`,
        status_endpoint: `${issuer}/ssf/status`,
        add_subject_endpoint: `${issuer}/ssf/subjects/add`,
        remove_subject_endpoint: `${issuer}/ssf/subjects/remove`,
        verification_endpoint: `${issuer}/ssf/verification`,
        authorization_schemes: [{ spec_urn: "urn:ietf:rfc:6750" }],
        default_subjects: defaultSubjects,
      },

      authenticate: Effect.fn("SsfTransmitter.authenticate")((token: string) =>
        // Every token is compared, so the time taken names no receiver.
        // Hashed here, not where the layer is built, which stays synchronous.
        Effect.map(
          Effect.filter(
            config.receivers,
            (receiver) =>
              Effect.flatMap(digestOf(Redacted.value(receiver.token)), (digest) =>
                matches(token, digest),
              ),
            { concurrency: 1 },
          ),
          Array.head,
        ),
      ),

      createStream: Effect.fn("SsfTransmitter.createStream")(function* (receiver, input) {
        yield* checkSupplied(receiver, input);
        const id = yield* random.uuidV4();
        const now = yield* DateTime.now;
        const created = yield* store.create(
          {
            id,
            receiverId: receiver.id,
            audience: receiver.audience,
            status: "enabled",
            ...(yield* readDelivery(id, input.delivery)),
            ...readRest(input),
            createdAt: now,
            updatedAt: now,
          },
          MAX_STREAMS_PER_RECEIVER,
        );
        if (Option.isNone(created)) {
          return yield* new SsfStreamError({
            code: "stream_limit_reached",
            message: `A receiver may hold at most ${MAX_STREAMS_PER_RECEIVER} streams`,
          });
        }

        return configurationOf(created.value);
      }),

      listStreams: Effect.fn("SsfTransmitter.listStreams")((receiver: SsfStreamReceiver) =>
        Effect.map(store.listByReceiver(receiver.id), Array.map(configurationOf)),
      ),

      getStream: Effect.fn("SsfTransmitter.getStream")((receiver: SsfStreamReceiver, id: string) =>
        Effect.map(ownStream(receiver, id), configurationOf),
      ),

      updateStream: Effect.fn("SsfTransmitter.updateStream")(function* (receiver, id, input) {
        yield* checkSupplied(receiver, input);
        const stream = yield* ownStream(receiver, id);

        // A receiver is never shown the header, so one that sends its
        // configuration back without it keeps it, for the same endpoint only.
        const kept =
          input.delivery !== undefined &&
          input.delivery.authorization_header === undefined &&
          input.delivery.endpoint_url === stream.endpointUrl;
        const base =
          input.delivery === undefined || kept
            ? stream
            : Struct.omit(stream, ["authorizationHeader"]);
        return configurationOf(
          yield* save({
            ...base,
            ...(input.delivery !== undefined && (yield* readDelivery(id, input.delivery))),
            ...readRest(input),
            updatedAt: yield* DateTime.now,
          }),
        );
      }),

      replaceStream: Effect.fn("SsfTransmitter.replaceStream")(function* (receiver, id, input) {
        yield* checkSupplied(receiver, input);
        const stream = yield* ownStream(receiver, id);

        return configurationOf(
          yield* save({
            ...Struct.omit(stream, ["authorizationHeader", "eventsRequested", "description"]),
            ...(yield* readDelivery(id, input.delivery)),
            ...readRest(input),
            updatedAt: yield* DateTime.now,
          }),
        );
      }),

      deleteStream: Effect.fn("SsfTransmitter.deleteStream")(
        (receiver: SsfStreamReceiver, id: string) =>
          Effect.flatMap(ownStream(receiver, id), (stream) => store.delete(stream.id)),
      ),

      getStatus: Effect.fn("SsfTransmitter.getStatus")((receiver: SsfStreamReceiver, id: string) =>
        Effect.map(ownStream(receiver, id), statusOf),
      ),

      setStatus: Effect.fn("SsfTransmitter.setStatus")(function* (receiver, input) {
        const stream = yield* ownStream(receiver, input.stream_id);
        const saved = yield* save({
          ...Struct.omit(stream, ["statusReason"]),
          status: input.status satisfies SsfStreamStatus,
          ...(input.reason !== undefined && { statusReason: input.reason }),
          updatedAt: yield* DateTime.now,
        });
        if (saved.status === "disabled") yield* store.dropPending(saved.id);
        if (saved.status === "enabled" && stream.status === "paused") {
          yield* detached(
            Effect.catch(Effect.asVoid(flush), (error) =>
              Effect.logError("[effect-auth] sending a resumed stream's SETs failed", error),
            ),
          );
        }

        return statusOf(saved);
      }),

      addSubject: Effect.fn("SsfTransmitter.addSubject")((receiver, id, subject) =>
        setSubject(receiver, id, subject, true),
      ),

      removeSubject: Effect.fn("SsfTransmitter.removeSubject")((receiver, id, subject) =>
        setSubject(receiver, id, subject, false),
      ),

      requestVerification: Effect.fn("SsfTransmitter.requestVerification")(
        function* (receiver, id, state) {
          const stream = yield* ownStream(receiver, id);
          if (stream.status === "disabled") return yield* invalid("The stream is disabled");
          const nowMs = yield* Clock.currentTimeMillis;
          const recorded = yield* store.recordVerification({
            streamId: stream.id,
            at: DateTime.makeUnsafe(nowMs),
            notAfter: DateTime.makeUnsafe(nowMs - verificationIntervalMs),
          });
          if (!recorded) {
            return yield* new SsfStreamError({
              code: "too_many_requests",
              message: "This stream was verified too recently",
            });
          }
          return yield* enqueue(
            stream,
            {
              _tag: Event.EventType.SsfVerification,
              ...(state !== undefined && { state }),
            },
            { format: "opaque", id: stream.id },
            yield* random.uuidV4(),
          );
        },
      ),
    };
  });
