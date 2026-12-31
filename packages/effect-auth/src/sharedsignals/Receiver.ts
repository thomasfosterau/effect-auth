/**
 * The Shared Signals receiver: verifies Security Event Tokens (SETs) from the
 * configured transmitters, pushed (RFC 8935) or polled (RFC 8936), and acts on
 * the local user each one names.
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Order from "effect/Order";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import type { Digest } from "effect/crypto";
import { type HttpClient, HttpClientRequest } from "effect/http";
import * as CryptoProfile from "../CryptoProfile.ts";
import * as Errors from "../Errors.ts";
import { evictionStores, revokeStandingAccess } from "../Eviction.ts";
import { IdentifierStore } from "../Identifier.ts";
import { isShallowJson } from "../JsonDepth.ts";
import { isIdTokenAlgorithm, jwkSuitsAlgorithm, verifiesWithJwk } from "../JwsSignature.ts";
import { lifetime } from "../Lifetime.ts";
import { emailDomain, EmailPolicy, normalizeDomain } from "../Normalize.ts";
import { OAuthAccountStore } from "../oauth/OAuthAccount.ts";
import * as OutboundHttp from "../OutboundHttp.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import * as RemoteJwks from "../RemoteJwks.ts";
import { SessionService } from "../SessionService.ts";
import { SsoProviderStore } from "../SsoProviderStore.ts";
import { sha256TokenHasher, tokenMatcher } from "../TokenHash.ts";
import type * as Types from "../Types.ts";
import { BAN_ATTRIBUTES, UserServiceStore } from "../User.ts";
import { isBanned } from "../UserStanding.ts";
import { ApplyingReceivedEvent } from "./ReceivedEvent.ts";
import * as Event from "./SecurityEvent.ts";
import { SsfReplayStore } from "./StreamStore.ts";
import { isComplex, type SubjectScope, subjectUsers } from "./SubjectResolver.ts";

/**
 * Why a SET was refused. `code` is the error code the transmitter is told
 * (RFC 8935 §2.4, and SSF's `invalid_state`).
 *
 * @since 0.20.0
 */
export class SsfError extends Schema.TaggedError<SsfError, { readonly brand: unique symbol }>()(
  "SsfError",
  {
    code: Schema.Literals([
      "invalid_request",
      "invalid_key",
      "invalid_issuer",
      "invalid_audience",
      "invalid_state",
      "authentication_failed",
    ]),
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Unknown),
  },
) {}

/**
 * The Shared Signals configuration cannot work: it names no transmitter, one
 * issuer twice, or an issuer that is not an `https` URL.
 *
 * @since 0.20.0
 */
export class SsfConfigError extends Schema.TaggedError<
  SsfConfigError,
  { readonly brand: unique symbol }
>()("SsfConfigError", { message: Schema.String }) {}

/**
 * A transmitter the receiver trusts. Whoever holds its keys can end the
 * sessions of every user its subjects can name, so narrow those with
 * `emailDomains` when it speaks for one organization only.
 *
 * @since 0.20.0
 */
export interface SsfTransmitterTrust {
  /** The `iss` of its SETs, compared exactly. */
  readonly issuer: string;
  readonly jwksUri: string;
  /** The `aud` its SETs name this application by, or several of them. */
  readonly audience: string | ReadonlyArray<string>;
  /**
   * The `OAuthAccountStore` provider names under which its subjects are
   * linked (`"google"`, `"sso:<connection id>"`). Omitted, the OIDC SSO
   * connections whose issuer is the subject's `iss`.
   */
  readonly provider?: string | ReadonlyArray<string>;
  /**
   * The issuers whose `iss_sub` subjects it may speak for. Default: its own
   * `issuer`. Name the IdP's when the transmitter's issuer differs from it.
   */
  readonly subjectIssuers?: ReadonlyArray<string>;
  /**
   * The email domains it may name users in. Default: any, so an `email`
   * subject can name every user who holds that address verified.
   */
  readonly emailDomains?: ReadonlyArray<string>;
  /**
   * The `Authorization` header its pushes must carry: the
   * `authorization_header` given to it when the stream was created. Omitted,
   * a push is authenticated by its signature alone.
   */
  readonly authorizationHeader?: Redacted.Redacted;
  /** Where to fetch SETs from (RFC 8936), for `SsfReceiver.poll`. */
  readonly poll?: {
    readonly endpointUrl: string;
    /** The `Authorization` header each poll carries. */
    readonly authorizationHeader?: Redacted.Redacted;
    /** SETs asked for in one poll (default 100). */
    readonly maxEvents?: number;
  };
}

/**
 * Where an event came from, given to a handler beside the event and the user.
 *
 * @since 0.20.0
 */
export interface SsfEventContext {
  readonly issuer: string;
  readonly jti: string;
  readonly subject: Event.SubjectIdentifier;
}

/**
 * Acts on an event for one user it names. A failure refuses nothing: the SET
 * is not recorded and the transmitter is answered a `500`, so it sends the SET
 * again and the handler runs again.
 *
 * @since 0.20.0
 */
export type SsfHandler<E> = (
  event: E,
  user: Types.User,
  context: SsfEventContext,
) => Effect.Effect<void, Errors.AuthError>;

/**
 * Options for {@link SsfReceiver.layer}.
 *
 * @since 0.20.0
 */
export interface SsfReceiverConfig {
  readonly transmitters: ReadonlyArray<SsfTransmitterTrust>;
  /**
   * Default `"revoke-sessions"`: the session the event names when the user
   * holds it here, else every session of the user. A transmitter usually
   * names its own session, which this application does not know.
   */
  readonly onSessionRevoked?: "revoke-sessions" | SsfHandler<Event.CaepSessionRevoked>;
  /**
   * Default `"revoke-sessions"`: every session of the user. `"ban"` also bans
   * them, administrators included, and revokes their API keys, OIDC tokens
   * and consents and pending grants, until the transmitter sends
   * `account-enabled` or an administrator lifts the ban.
   */
  readonly onAccountDisabled?: "revoke-sessions" | "ban" | SsfHandler<Event.RiscAccountDisabled>;
  /**
   * Default: lift the ban this transmitter's `account-disabled` made, and no
   * other ban.
   */
  readonly onAccountEnabled?: SsfHandler<Event.RiscAccountEnabled>;
  /** Default `"revoke-sessions"`: every session of the user. */
  readonly onCredentialCompromise?:
    | "revoke-sessions"
    | SsfHandler<Event.RiscCredentialCompromise | Event.RiscCredentialChangeRequired>;
  /** Default: nothing, since a changed credential at the IdP ends nothing here. */
  readonly onCredentialChange?: SsfHandler<Event.CaepCredentialChange>;
  /** Default: nothing. */
  readonly onAssuranceLevelChange?: SsfHandler<Event.CaepAssuranceLevelChange>;
  /**
   * A stream's verification event. Answer whether `state` is the one this
   * application sent when it asked for the event; `false` refuses the SET
   * with `invalid_state`. Default: any state is accepted.
   */
  readonly onVerification?: (
    event: Event.SsfVerification,
    context: SsfEventContext,
  ) => Effect.Effect<boolean, Errors.AuthError>;
  /**
   * How old a SET may be, by its `iat`, and so how long its `jti` is
   * remembered (default 7 days).
   */
  readonly maxAge?: Duration.Input;
  /** How far ahead of this clock a SET's `iat` may be (default 1 minute). */
  readonly clockTolerance?: Duration.Input;
}

/**
 * What one `SsfReceiver.poll` did.
 *
 * @since 0.20.0
 */
export interface SsfPollResult {
  /** SETs applied, or applied before, and acknowledged. */
  readonly accepted: number;
  /** SETs refused, each reported to the transmitter with its error. */
  readonly refused: number;
  /** SETs left with the transmitter because this side failed; the next poll gets them again. */
  readonly failed: number;
  /** Whether the transmitter holds more. */
  readonly moreAvailable: boolean;
}

/**
 * Receives security events from the configured transmitters.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { FetchHttpClient } from "effect/http"
 * import { Hooks, SessionService, SharedSignals } from "@thomasfosterau/effect-auth"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * const receiver = SharedSignals.SsfReceiver.layer({
 *   transmitters: [
 *     {
 *       issuer: "https://idp.example",
 *       jwksUri: "https://idp.example/jwks",
 *       audience: "https://app.example",
 *     },
 *   ],
 * }).pipe(
 *   Layer.provide(SessionService.SessionService.layer(Testing.defaultSessionConfig)),
 *   Layer.provide([
 *     Testing.memoryStores,
 *     Hooks.Hooks.Default,
 *     SharedSignals.SsfReplayStore.layerMemory,
 *     FetchHttpClient.layer,
 *   ]),
 * )
 *
 * // What is not a signed token from a configured transmitter is refused.
 * const refused = await Effect.runPromise(
 *   Effect.gen(function* () {
 *     const ssf = yield* SharedSignals.SsfReceiver
 *     return yield* Effect.flip(ssf.receive("not-a-token"))
 *   }).pipe(Effect.provide(receiver)),
 * )
 * assert.equal(refused._tag === "SsfError" && refused.code, "invalid_request")
 * ```
 *
 * @since 0.20.0
 * @category services
 */
export class SsfReceiver extends Context.Service<
  SsfReceiver,
  {
    /**
     * Verify a pushed SET (RFC 8935) and apply it. `authorization` is the
     * push's `Authorization` header, checked for a transmitter configured
     * with one.
     *
     * A SET already applied succeeds again without being applied again, as
     * RFC 8935 §2 has a retry answered; its `jti` on any other SET is refused.
     * An event of an unknown type, or about a subject no user here is, also
     * succeeds: it is logged and nothing else happens.
     */
    readonly receive: (
      set: string,
      authorization?: string,
    ) => Effect.Effect<void, SsfError | Errors.AuthError>;
    /**
     * Fetch a batch of SETs from a transmitter configured with `poll` (RFC
     * 8936), apply each as {@link receive} does, and acknowledge them. Run it
     * on a schedule, again at once while `moreAvailable`.
     */
    readonly poll: (issuer: string) => Effect.Effect<SsfPollResult, SsfError | Errors.AuthError>;
  }
>()("@effect-auth/SharedSignals/SsfReceiver") {
  /**
   * The receiver over the application's stores. `OAuthAccountStore` and
   * `SsoProviderStore` are optional: without them an `iss_sub` or `opaque`
   * subject names nobody. Dies with {@link SsfConfigError} on a configuration
   * that cannot work.
   */
  static readonly layer = (
    config: SsfReceiverConfig,
  ): Layer.Layer<
    SsfReceiver,
    never,
    SessionService | UserServiceStore | IdentifierStore | SsfReplayStore | HttpClient.HttpClient
  > => Layer.effect(SsfReceiver, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

const refuse = (code: SsfError["code"], message: string, cause?: unknown): SsfError =>
  new SsfError({ code, message, ...(cause !== undefined && { cause }) });

const authError = (message: string) => (cause?: unknown) =>
  new Errors.AuthError({ message, ...(cause !== undefined && { cause }) });
const keysFailed = authError("Failed to fetch the Shared Signals transmitter's keys");
const pollFailed = authError("Polling the Shared Signals transmitter failed");

const Jwks = Schema.Struct({ keys: Schema.Array(Schema.JsonObject) });
const decodeJwks = Schema.decodeUnknownEffect(Jwks);
const decodeSegment = Schema.decodeUnknownEffect(
  Schema.StringFromBase64Url.pipe(
    Schema.check(
      Schema.makeFilter(isShallowJson, {
        identifier: "ShallowJson",
        title: "Shallow JSON",
        description: "JSON nested no deeper than the claims are later compared",
      }),
    ),
    Schema.decodeTo(Schema.fromJsonString(Schema.JsonObject)),
  ),
);
const decodeClaims = Schema.decodeUnknownEffect(Event.SetClaims);

const encodeCanonical = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const isJsonObject = (json: Schema.Json): json is Types.JsonObject => Predicate.isObject(json);

/** A JSON value with every object's keys in one order. */
const canonical = (value: Schema.Json): Schema.Json => {
  if (globalThis.Array.isArray(value)) return Array.map(value, canonical);
  if (!isJsonObject(value)) return value;
  return Record.fromEntries(
    Array.sort(
      Record.toEntries(value),
      Order.mapInput(Order.String, ([key]: readonly [string, Schema.Json]) => key),
    ).map(([key, member]) => [key, canonical(member)]),
  );
};

const PollResponse = Schema.Struct({
  sets: Schema.Record(Schema.String, Schema.String),
  moreAvailable: Schema.optionalKey(Schema.Boolean),
});
const decodePollResponse = Schema.decodeUnknownEffect(Schema.fromJsonString(PollResponse));

const toArray = (value: string | ReadonlyArray<string>): ReadonlyArray<string> =>
  Predicate.isString(value) ? [value] : value;

/** The ban reason `account-disabled` writes, so `account-enabled` lifts that ban and no other. */
const banReasonFor = (issuer: string): string => `shared-signals:${issuer}`;

/** When the event behind a ban happened (epoch ms), for an older `account-enabled` not to lift it. */
const BAN_EVENT_AT = "banEventAt";

/**
 * When `event` happened, in epoch ms: its `event_timestamp`, never later than
 * the SET was issued, else that issue time.
 */
const occurredAt = (event: { readonly event_timestamp?: number }, issuedAtMs: number): number =>
  event.event_timestamp === undefined
    ? issuedAtMs
    : Math.min(event.event_timestamp * 1000, issuedAtMs);

/** Whether the ban `user` is under was made by `issuer`'s `account-disabled`. */
const holdsBanBy = (user: Types.User, issuer: string): boolean =>
  user.attributes["banned"] === true && user.attributes["banReason"] === banReasonFor(issuer);

/** When the event behind a transmitter's ban happened; one made before that was recorded has none. */
const banEventAt = (user: Types.User): Option.Option<number> =>
  Option.liftPredicate(user.attributes[BAN_EVENT_AT], Predicate.isNumber);

const isSetType = (typ?: Schema.Json): boolean =>
  Predicate.isString(typ) &&
  (typ.toLowerCase() === Event.SET_TYPE || typ.toLowerCase() === Event.SET_CONTENT_TYPE);

/** A trusted transmitter with what verifying its SETs needs. */
interface Transmitter {
  readonly trust: SsfTransmitterTrust;
  readonly keys: RemoteJwks.KeySet<Errors.AuthError>;
  readonly subjects: SubjectScope;
}

/** A SET whose signature and claims checked out. */
interface VerifiedSet {
  readonly context: SsfEventContext;
  readonly eventType: string;
  readonly event: Option.Option<Event.SecurityEvent>;
  readonly digest: string;
  readonly issuedAtMs: number;
}

/** Log an event that changed nothing here, without its subject. */
const ignored = (set: VerifiedSet, why: string) =>
  Effect.logInfo(`[effect-auth] shared signals event ignored: ${why}`).pipe(
    Effect.annotateLogs({ issuer: set.context.issuer, eventType: set.eventType }),
  );

const make = (
  config: SsfReceiverConfig,
): Effect.Effect<
  typeof SsfReceiver.Service,
  never,
  | SessionService
  | UserServiceStore
  | IdentifierStore
  | SsfReplayStore
  | HttpClient.HttpClient
  | Digest.Digest
> =>
  Effect.gen(function* () {
    const issuers = Array.map(config.transmitters, (transmitter) => transmitter.issuer);
    if (Array.isReadonlyArrayEmpty(issuers) || Array.dedupe(issuers).length !== issuers.length) {
      return yield* Effect.die(
        new SsfConfigError({
          message: "SsfReceiverConfig.transmitters must name at least one issuer, each once",
        }),
      );
    }
    const maxAgeMs = yield* lifetime("SsfReceiverConfig.maxAge", "7 days", config.maxAge);
    const toleranceMs = yield* lifetime(
      "SsfReceiverConfig.clockTolerance",
      "1 minute",
      config.clockTolerance,
      { allowZero: true },
    );
    const sessions = yield* SessionService;
    const users = yield* UserServiceStore;
    const identifiers = yield* IdentifierStore;
    const replays = yield* SsfReplayStore;
    const accounts = yield* Effect.serviceOption(OAuthAccountStore);
    const connections = yield* Effect.serviceOption(SsoProviderStore);
    const eviction = yield* evictionStores;
    const emailPolicy = yield* EmailPolicy;
    const profile = yield* CryptoProfile.CryptoProfile;
    const outbound = yield* OutboundHttp.resolve();
    const digestOf = yield* sha256TokenHasher;
    const matches = yield* tokenMatcher;

    const fetchKeys = (
      jwksUri: string,
    ): Effect.Effect<ReadonlyArray<Types.JsonObject>, Errors.AuthError> => {
      return OutboundHttp.send(
        outbound.client,
        OutboundHttp.getJson(jwksUri),
        outbound.limits,
      ).pipe(
        Effect.mapError(keysFailed),
        Effect.flatMap((response) =>
          OutboundHttp.isOk(response)
            ? OutboundHttp.parseJson(response.body).pipe(
                Effect.flatMap(decodeJwks),
                Effect.map((jwks) => jwks.keys),
                Effect.mapError(keysFailed),
              )
            : Effect.andThen(
                OutboundHttp.logUpstreamFailure(
                  "Shared Signals transmitter's key set request keysFailed",
                  response,
                ),
                Effect.fail(keysFailed()),
              ),
        ),
      );
    };

    /** The users linked to `subject` under any of `providers`. */
    const linkedUsers = (
      providers: ReadonlyArray<string>,
      subject: string,
    ): Effect.Effect<ReadonlyArray<string>, Errors.AuthError> =>
      Option.match(accounts, {
        onNone: () => Effect.succeed([]),
        onSome: (store) =>
          Effect.map(
            Effect.forEach(providers, (provider) => store.get(provider, subject), {
              concurrency: 1,
            }),
            (found) =>
              Array.filter(
                Array.map(Array.getSomes(found), (account) => account.userId),
                (userId) => userId !== "",
              ),
          ),
      });

    /** The provider names of the OIDC SSO connections whose issuer is `issuer`. */
    const connectionsOf = (
      issuer: string,
    ): Effect.Effect<ReadonlyArray<string>, Errors.AuthError> =>
      Option.match(connections, {
        onNone: () => Effect.succeed([]),
        onSome: (store) =>
          Effect.map(store.list, (providers) =>
            Array.map(
              Array.filter(
                providers,
                (provider) => provider.protocol === "oidc" && provider.issuer === issuer,
              ),
              (provider) => `sso:${provider.id}`,
            ),
          ),
      });

    const subjectScope = (trust: SsfTransmitterTrust): SubjectScope => {
      const subjectIssuers = trust.subjectIssuers ?? [trust.issuer];
      const domains = Option.map(Option.fromUndefinedOr(trust.emailDomains), (allowed) =>
        Array.map(allowed, normalizeDomain),
      );
      const bySubject = (issuer: string, subject: string) =>
        Effect.flatMap(
          trust.provider === undefined
            ? connectionsOf(issuer)
            : Effect.succeed(toArray(trust.provider)),
          (providers) => linkedUsers(providers, subject),
        );
      return {
        identifiers,
        emailPolicy,
        acceptsEmail: (email) =>
          Option.isNone(domains) || Array.contains(domains.value, emailDomain(email)),
        byIssuerSubject: (issuer, subject) =>
          Array.contains(subjectIssuers, issuer) ? bySubject(issuer, subject) : Effect.succeed([]),
        byOpaqueId: (id) => bySubject(trust.issuer, id),
      };
    };

    const transmitters = HashMap.fromIterable(
      yield* Effect.forEach(
        config.transmitters,
        (trust) =>
          Effect.map(
            RemoteJwks.make(fetchKeys(trust.jwksUri)),
            (keys): readonly [string, Transmitter] => [
              trust.issuer,
              { trust, keys, subjects: subjectScope(trust) },
            ],
          ),
        { concurrency: 1 },
      ),
    );

    const checkSignature = Effect.fnUntraced(function* (
      transmitter: Transmitter,
      set: string,
      header: Types.JsonObject,
    ) {
      const algorithm = header["alg"];
      if (!isIdTokenAlgorithm(algorithm) || !CryptoProfile.allowsJwsAlgorithm(profile, algorithm)) {
        return yield* refuse("invalid_key", "The SET's signing algorithm is not accepted");
      }
      const kid = header["kid"];
      const key = yield* transmitter.keys.key((keys) => {
        const suitable = Array.filter(keys, (jwk) => jwkSuitsAlgorithm(algorithm, jwk));
        if (kid !== undefined) return Array.findFirst(suitable, (jwk) => jwk["kid"] === kid);
        return suitable.length === 1 ? Array.head(suitable) : Option.none();
      });
      if (Option.isNone(key)) {
        return yield* refuse("invalid_key", "No key of the transmitter's matches the SET");
      }
      const verified = yield* verifiesWithJwk(set, key.value, algorithm).pipe(
        Effect.mapError((cause) =>
          refuse("invalid_key", "The SET's signature could not be checked", cause),
        ),
      );
      if (!verified) return yield* refuse("invalid_key", "The SET's signature does not verify");
      return yield* Effect.void;
    });

    /** Check a decoded SET's signature, header and claims against `transmitter`. */
    const verify = Effect.fnUntraced(function* (
      transmitter: Transmitter,
      set: string,
      parts: { readonly header: Types.JsonObject; readonly payload: Types.JsonObject },
    ) {
      yield* checkSignature(transmitter, set, parts.header);
      // Neither an access token nor an ID token of the same issuer is a SET.
      if (!isSetType(parts.header["typ"])) {
        return yield* refuse("invalid_request", `The SET's typ must be ${Event.SET_TYPE}`);
      }
      if (parts.payload["sub"] !== undefined) {
        return yield* refuse("invalid_request", "A SET names its subject in sub_id, never in sub");
      }
      const claims = yield* decodeClaims(parts.payload).pipe(
        Effect.mapError((cause) =>
          refuse("invalid_request", "The SET lacks a required claim, or one is malformed", cause),
        ),
      );
      const audiences = toArray(transmitter.trust.audience);
      if (!Array.some(toArray(claims.aud), (aud) => Array.contains(audiences, aud))) {
        return yield* refuse("invalid_audience", "The SET is for another audience");
      }
      const issuedAtMs = claims.iat * 1000;
      const now = yield* Clock.currentTimeMillis;
      if (issuedAtMs > now + toleranceMs) {
        return yield* refuse("invalid_request", "The SET was issued in the future");
      }
      if (issuedAtMs < now - maxAgeMs) {
        return yield* refuse("invalid_request", "The SET is too old");
      }
      const [entry, ...others] = Record.toEntries(claims.events);
      if (entry === undefined || Array.isReadonlyArrayNonEmpty(others)) {
        return yield* refuse("invalid_request", "A SET must carry exactly one event");
      }
      const [eventType, payload] = entry;
      const event = yield* Event.decodeEvent(eventType, payload).pipe(
        Effect.mapError((cause) =>
          refuse("invalid_request", `The ${eventType} event is malformed`, cause),
        ),
      );

      return {
        context: { issuer: claims.iss, jti: claims.jti, subject: claims.sub_id },
        eventType,
        event,
        // The claims alone, whatever their key order: a transmitter may sign a
        // redelivery afresh, from claims its database reordered.
        digest: yield* digestOf(encodeCanonical(canonical(parts.payload))),
        issuedAtMs,
      } satisfies VerifiedSet;
    });

    const revokeEverySession = (user: Types.User) => sessions.invalidateUserSessions(user.id);

    /** Revoke the session the subject names when the user holds it, else all of theirs. */
    const revokeNamedSession = (user: Types.User, subject: Event.SubjectIdentifier) =>
      isComplex(subject) && subject.session?.format === "opaque"
        ? Effect.flatMap(sessions.revokeSessionById(user.id, subject.session.id), (revoked) =>
            revoked ? Effect.void : revokeEverySession(user),
          )
        : revokeEverySession(user);

    const ban = Effect.fnUntraced(function* (user: Types.User, issuer: string, at: number) {
      const own = holdsBanBy(user, issuer);
      const known = Option.exists(banEventAt(user), (recorded) => recorded >= at);
      // A ban already in force stays its author's, for `account-enabled` not to lift.
      if (own ? !known : !(yield* isBanned(user))) {
        yield* users.updateAttributes(user.id, {
          remove: BAN_ATTRIBUTES,
          set: { banned: true, banReason: banReasonFor(issuer), [BAN_EVENT_AT]: at },
          updatedAt: yield* DateTime.now,
        });
      }
      yield* revokeEverySession(user);
      yield* revokeStandingAccess(eviction, user.id);
    });

    // Deliveries can arrive out of order: an `account-enabled` older than the
    // event behind the ban says nothing about it.
    const liftBan = (user: Types.User, issuer: string, at: number) =>
      holdsBanBy(user, issuer) && !Option.exists(banEventAt(user), (recorded) => recorded > at)
        ? Effect.flatMap(DateTime.now, (updatedAt) =>
            Effect.asVoid(users.updateAttributes(user.id, { remove: BAN_ATTRIBUTES, updatedAt })),
          )
        : Effect.void;

    /** Act on `event` for one user its subject names. */
    const applyTo = (
      event: Exclude<Event.SecurityEvent, Event.SsfVerification | Event.SsfStreamUpdated>,
      user: Types.User,
      context: SsfEventContext,
      issuedAtMs: number,
    ): Effect.Effect<void, Errors.AuthError> =>
      Match.value(event).pipe(
        Match.tagsExhaustive({
          [Event.EventType.CaepSessionRevoked]: (revoked) => {
            const action = config.onSessionRevoked ?? "revoke-sessions";
            return Predicate.isFunction(action)
              ? action(revoked, user, context)
              : revokeNamedSession(user, context.subject);
          },
          [Event.EventType.RiscAccountDisabled]: (disabled) => {
            const action = config.onAccountDisabled ?? "revoke-sessions";
            if (Predicate.isFunction(action)) return action(disabled, user, context);
            return action === "ban"
              ? ban(user, context.issuer, occurredAt(disabled, issuedAtMs))
              : revokeEverySession(user);
          },
          [Event.EventType.RiscAccountEnabled]: (enabled) =>
            config.onAccountEnabled === undefined
              ? liftBan(user, context.issuer, occurredAt(enabled, issuedAtMs))
              : config.onAccountEnabled(enabled, user, context),
          [Event.EventType.RiscCredentialCompromise]: (compromised) =>
            applyCompromise(compromised, user, context),
          [Event.EventType.RiscCredentialChangeRequired]: (required) =>
            applyCompromise(required, user, context),
          [Event.EventType.CaepCredentialChange]: (changed) =>
            config.onCredentialChange?.(changed, user, context) ?? Effect.void,
          [Event.EventType.CaepAssuranceLevelChange]: (changed) =>
            config.onAssuranceLevelChange?.(changed, user, context) ?? Effect.void,
        }),
      );

    const applyCompromise = (
      event: Event.RiscCredentialCompromise | Event.RiscCredentialChangeRequired,
      user: Types.User,
      context: SsfEventContext,
    ): Effect.Effect<void, Errors.AuthError> => {
      const action = config.onCredentialCompromise ?? "revoke-sessions";
      return Predicate.isFunction(action) ? action(event, user, context) : revokeEverySession(user);
    };

    const applyToSubject = Effect.fnUntraced(function* (
      transmitter: Transmitter,
      set: VerifiedSet,
      event: Exclude<Event.SecurityEvent, Event.SsfVerification | Event.SsfStreamUpdated>,
    ) {
      const { subject } = set.context;
      const named = isComplex(subject)
        ? Option.fromUndefinedOr(subject.user)
        : Option.some(subject);
      const ids = Option.isSome(named)
        ? yield* subjectUsers(transmitter.subjects, named.value)
        : [];
      const found = Array.getSomes(yield* Effect.forEach(ids, users.get, { concurrency: 1 }));
      if (Array.isReadonlyArrayEmpty(found)) {
        return yield* ignored(set, "no user here is its subject");
      }
      return yield* Effect.forEach(
        found,
        (user) => applyTo(event, user, set.context, set.issuedAtMs),
        {
          concurrency: 1,
          discard: true,
        },
      ).pipe(Effect.provideService(ApplyingReceivedEvent, true));
    });

    const apply = (
      transmitter: Transmitter,
      set: VerifiedSet,
    ): Effect.Effect<void, SsfError | Errors.AuthError> => {
      if (Option.isNone(set.event)) return ignored(set, "unknown event type");
      const event = set.event.value;
      if (Predicate.isTagged(event, Event.EventType.SsfVerification)) {
        return config.onVerification === undefined
          ? Effect.void
          : Effect.flatMap(config.onVerification(event, set.context), (accepted) =>
              accepted
                ? Effect.void
                : Effect.fail(refuse("invalid_state", "The verification state is not ours")),
            );
      }
      if (Predicate.isTagged(event, Event.EventType.SsfStreamUpdated)) {
        return Effect.logWarning(
          `[effect-auth] shared signals transmitter set the stream to ${event.status}`,
        ).pipe(Effect.annotateLogs({ issuer: set.context.issuer }));
      }
      return applyToSubject(transmitter, set, event);
    };

    /** Verify and apply a SET from any configured transmitter `authenticated` lets through. */
    const process = Effect.fnUntraced(function* (
      set: string,
      authenticated: (transmitter: Transmitter) => Effect.Effect<boolean>,
    ) {
      const [headerSegment, payloadSegment, signatureSegment, ...rest] = set.split(".");
      if (signatureSegment === undefined || Array.isReadonlyArrayNonEmpty(rest)) {
        return yield* refuse("invalid_request", "The body is not a compact JWS");
      }
      const parts = yield* Effect.all(
        { header: decodeSegment(headerSegment), payload: decodeSegment(payloadSegment) },
        { concurrency: 1 },
      ).pipe(
        Effect.mapError((cause) =>
          refuse("invalid_request", "The SET's header or claims are not JSON", cause),
        ),
      );
      const issuer = parts.payload["iss"];
      const transmitter = Predicate.isString(issuer)
        ? HashMap.get(transmitters, issuer)
        : Option.none();
      if (Option.isNone(transmitter)) {
        return yield* refuse("invalid_issuer", "The SET's issuer is not a trusted transmitter");
      }
      if (!(yield* authenticated(transmitter.value))) {
        return yield* refuse("authentication_failed", "The Authorization header is wrong");
      }
      const verified = yield* verify(transmitter.value, set, parts);
      const { issuer: iss, jti } = verified.context;
      const known = yield* replays.get(iss, jti);
      if (Option.isSome(known)) {
        return known.value === verified.digest
          ? yield* Effect.void
          : yield* refuse("invalid_request", "The SET reuses the jti of another one");
      }
      yield* apply(transmitter.value, verified);
      // Recorded only once applied, so a fault above leaves it to the retry.
      return yield* replays.record({
        issuer: iss,
        jti,
        digest: verified.digest,
        expiresAt: DateTime.makeUnsafe(verified.issuedAtMs + maxAgeMs + toleranceMs),
      });
    });

    const pollRequest = Effect.fnUntraced(function* (
      poll: NonNullable<SsfTransmitterTrust["poll"]>,
      body: Schema.Json,
    ) {
      const response = yield* HttpClientRequest.post(poll.endpointUrl).pipe(
        HttpClientRequest.acceptJson,
        poll.authorizationHeader === undefined
          ? (request) => request
          : HttpClientRequest.setHeader("authorization", Redacted.value(poll.authorizationHeader)),
        HttpClientRequest.bodyJson(body),
        Effect.flatMap((request) => OutboundHttp.send(outbound.client, request, outbound.limits)),
        Effect.mapError(pollFailed),
      );
      if (!OutboundHttp.isOk(response)) {
        yield* OutboundHttp.logUpstreamFailure("Shared Signals poll failed", response);
        return yield* pollFailed();
      }

      return response.body;
    });

    return {
      receive: Effect.fn("SsfReceiver.receive")((set: string, authorization?: string) =>
        process(set, ({ trust }) => {
          if (trust.authorizationHeader === undefined) return Effect.succeed(true);
          const expected = Redacted.value(trust.authorizationHeader);
          return Effect.flatMap(digestOf(expected), (digest) =>
            matches(authorization ?? "", digest),
          );
        }),
      ),

      poll: Effect.fn("SsfReceiver.poll")(function* (issuer: string) {
        const poll = Option.flatMapNullishOr(
          HashMap.get(transmitters, issuer),
          (transmitter) => transmitter.trust.poll,
        );
        if (Option.isNone(poll)) {
          return yield* refuse("invalid_issuer", "No transmitter with this issuer is polled");
        }
        const answer = yield* pollRequest(poll.value, {
          maxEvents: poll.value.maxEvents ?? 100,
          returnImmediately: true,
        });
        const batch = yield* decodePollResponse(answer).pipe(Effect.mapError(pollFailed));
        const outcomes = yield* Effect.forEach(
          Record.toEntries(batch.sets),
          ([jti, set]) =>
            Effect.map(
              Effect.result(process(set, () => Effect.succeed(true))),
              (result) => [jti, result] as const,
            ),
          { concurrency: 1 },
        );
        const accepted = Array.filter(outcomes, ([, result]) => Result.isSuccess(result));
        const refused = Array.filterMap(outcomes, ([jti, result]) =>
          Result.isFailure(result) && Predicate.isTagged(result.failure, "SsfError")
            ? Result.succeed([
                jti,
                { err: result.failure.code, description: result.failure.message },
              ] as const)
            : Result.failVoid,
        );
        yield* Effect.forEach(
          outcomes,
          ([, result]) =>
            Result.isFailure(result) && Predicate.isTagged(result.failure, "AuthError")
              ? Effect.logError("[effect-auth] applying a polled SET failed", result.failure)
              : Effect.void,
          { concurrency: 1, discard: true },
        );
        if (accepted.length + refused.length > 0) {
          yield* pollRequest(poll.value, {
            maxEvents: 0,
            returnImmediately: true,
            ack: Array.map(accepted, ([jti]) => jti),
            setErrs: Record.fromEntries(refused),
          });
        }

        return {
          accepted: accepted.length,
          refused: refused.length,
          failed: outcomes.length - accepted.length - refused.length,
          moreAvailable: batch.moreAvailable ?? false,
        };
      }),
    };
  });
