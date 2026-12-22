/**
 * RP-Initiated Logout and Back-Channel Logout over the pieces `OidcProvider.ts`
 * hands it. Internal to that module.
 */
import * as Arr from "effect/Array";
import * as Cause from "effect/Cause";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import { HttpClientRequest } from "effect/http";
import { definedKeys } from "./DefinedKeys.ts";
import { runDetached } from "./DeliveryScheduler.ts";
import type { AuthError } from "./Errors.ts";
import type { SessionsEndedEvent } from "./Hooks.ts";
import type { JwtService } from "./Jwt.ts";
import {
  type OidcCurrentSession,
  type OidcEndSessionRequest,
  type OidcEndSessionResult,
  type OidcLogoutConfig,
  OidcLogoutDeliveryError,
  OidcLogoutSender,
  type OidcSessionClient,
  type OidcSessionClientStore,
} from "./OidcLogout.ts";
import { buildRedirect } from "./OidcUrls.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import type * as Types from "./Types.ts";

/** How many clients are told of a logout at once. */
const DELIVERY_CONCURRENCY = 10;

/** What the flow reads of a client. */
interface LogoutClient {
  readonly clientId: string;
  readonly disabled: boolean;
  readonly postLogoutRedirectUris?: ReadonlyArray<string>;
  readonly backchannelLogoutUri?: string;
}

/** Posts Logout Tokens through `outbound`, under its URL policy. */
const httpSender = (outbound: OutboundHttp.Outbound): typeof OidcLogoutSender.Service => ({
  send: ({ logoutToken, uri }) =>
    OutboundHttp.send(
      outbound.client,
      HttpClientRequest.post(uri).pipe(
        HttpClientRequest.bodyUrlParams({ logout_token: logoutToken }),
      ),
      outbound.limits,
      outbound.urlPolicy,
    ).pipe(
      Effect.mapError(
        (cause) => new OidcLogoutDeliveryError({ message: "Could not reach the client", cause }),
      ),
      Effect.filterOrFail(
        OutboundHttp.isOk,
        ({ status }) => new OidcLogoutDeliveryError({ message: `The client answered ${status}` }),
      ),
      Effect.asVoid,
    ),
});

/** Why `uri` cannot be a `backchannel_logout_uri` (Back-Channel Logout §2.2), if it can't. */
const refusedLogoutUri = (
  uri: string,
  urlPolicy: OutboundHttp.UrlPolicy,
): Option.Option<string> => {
  if (!URL.canParse(uri) || new URL(uri).protocol !== "https:") {
    return Option.some("it must be an https URL");
  }
  return uri.includes("#") ? Option.some("it must have no fragment") : urlPolicy(uri);
};

const sidInput = (clientId: string, sessionId: string) => `sid:${clientId}:${sessionId}`;

export const make = <Client extends LogoutClient>(options: {
  readonly config: OidcLogoutConfig;
  readonly recordLifetimeMs: number;
  readonly issuer: string;
  readonly jwt: typeof JwtService.Service;
  readonly store: Option.Option<typeof OidcSessionClientStore.Service>;
  readonly outbound: Option.Option<OutboundHttp.Outbound>;
  readonly customSender: Option.Option<typeof OidcLogoutSender.Service>;
  readonly getClient: (clientId: string) => Effect.Effect<Option.Option<Client>, AuthError>;
  /** The `sub` the client sees for a user. */
  readonly subjectFor: (client: Client, userId: string) => Effect.Effect<string, AuthError>;
  readonly hash: (secret: string) => Effect.Effect<string>;
  /** Every digest a value may have been stored under, the current one first. */
  readonly digests: (secret: string) => Effect.Effect<ReadonlyArray<string>>;
  readonly randomToken: () => Effect.Effect<string>;
}) => {
  const { config, issuer, jwt, getClient, subjectFor } = options;

  const sender = Option.orElse(options.customSender, () =>
    Option.map(options.outbound, httpSender),
  );
  const backchannel = Option.all({ store: options.store, sender });

  const page = (status: "confirm" | "signed_out", request: OidcEndSessionRequest) =>
    buildRedirect(config.page, {
      status,
      ...definedKeys({ logout_hint: request.logoutHint, ui_locales: request.uiLocales }),
    });

  /** The client a request's `id_token_hint` was issued to, with the hint's claims. */
  const readHint = (request: OidcEndSessionRequest) =>
    Effect.gen(function* () {
      if (request.idTokenHint === undefined) return Option.none();
      const verified = yield* jwt.verifyIdTokenHint(request.idTokenHint).pipe(
        Effect.asSome,
        Effect.catchTag("JwtError", () => Effect.succeedNone),
      );
      if (Option.isNone(verified)) return Option.none();
      const claims = verified.value;
      const clientId = claims["aud"];
      if (
        !P.isString(clientId) ||
        (request.clientId !== undefined && request.clientId !== clientId)
      ) {
        return Option.none();
      }
      return Option.map(
        Option.filter(yield* getClient(clientId), (client) => !client.disabled),
        (client) => ({ client, claims }),
      );
    });

  /** Whether the hint was issued for the browser's current session. */
  const namesSession = (
    { claims, client }: { readonly client: Client; readonly claims: Types.JsonObject },
    current: OidcCurrentSession,
  ) =>
    Effect.gen(function* () {
      const sids = yield* options.digests(sidInput(client.clientId, current.sessionId));
      const subject = yield* subjectFor(client, current.userId);
      return claims["sub"] === subject && sids.some((sid) => sid === claims["sid"]);
    });

  /** Where a client's own request ends: its registered URI, or `None` for one it did not register. */
  const destination = (
    client: LogoutClient,
    request: OidcEndSessionRequest,
  ): Option.Option<string> => {
    const uri = request.postLogoutRedirectUri;
    if (uri === undefined) return Option.some(page("signed_out", request));
    return (client.postLogoutRedirectUris ?? []).includes(uri)
      ? Option.some(buildRedirect(uri, definedKeys({ state: request.state })))
      : Option.none();
  };

  /**
   * Tell one client its session ended. Nothing waits for this, so nothing
   * escapes it: a failure is logged and handed to `onDeliveryFailure`.
   */
  const tell = (
    record: OidcSessionClient,
    send: (typeof OidcLogoutSender.Service)["send"],
  ): Effect.Effect<void> =>
    Effect.gen(function* () {
      const client = Option.filter(yield* getClient(record.clientId), (c) => !c.disabled);
      if (Option.isNone(client) || client.value.backchannelLogoutUri === undefined) return;
      const { token } = yield* jwt.signLogoutToken({
        iss: issuer,
        sub: yield* subjectFor(client.value, record.userId),
        aud: record.clientId,
        sid: record.sid,
        jti: yield* options.randomToken(),
      });
      yield* send({
        clientId: record.clientId,
        uri: client.value.backchannelLogoutUri,
        logoutToken: token,
      });
    }).pipe(
      Effect.catchCause((failure) =>
        Effect.logWarning("[effect-auth] a client was not told of a logout", failure).pipe(
          Effect.annotateLogs({ clientId: record.clientId }),
          Effect.andThen(
            config.onDeliveryFailure?.({
              clientId: record.clientId,
              sid: record.sid,
              userId: record.userId,
              cause: Cause.squash(failure),
            }) ?? Effect.void,
          ),
        ),
      ),
    );

  return {
    /** Whether clients are told when a session ends. */
    backchannel: Option.isSome(backchannel),

    /** The `sid` a client knows a session by: its own, so clients can't compare theirs. */
    sidFor: (clientId: string, sessionId: string) => options.hash(sidInput(clientId, sessionId)),

    /** Remember that `client` got a grant in a session, if it wants to hear of its end. */
    remember: (client: Client, grant: { readonly userId: string; readonly session: OidcSession }) =>
      Option.isNone(backchannel) || client.backchannelLogoutUri === undefined
        ? Effect.void
        : Effect.flatMap(DateTime.now, (now) =>
            backchannel.value.store.record({
              sid: grant.session.sid,
              sessionId: grant.session.id,
              clientId: client.clientId,
              userId: grant.userId,
              createdAt: now,
              expiresAt: DateTime.add(now, { milliseconds: options.recordLifetimeMs }),
            }),
          ),

    /** Why a client may not register `uri` as its `backchannel_logout_uri`. */
    refusedLogoutUri: (uri: string) =>
      refusedLogoutUri(
        uri,
        // A custom sender decides for itself which hosts it reaches.
        Option.isSome(options.customSender)
          ? OutboundHttp.allowAnyUrl
          : Option.match(options.outbound, {
              onNone: () => OutboundHttp.allowAnyUrl,
              onSome: ({ urlPolicy }) => urlPolicy,
            }),
      ),

    endSession: (
      request: OidcEndSessionRequest,
      current: Option.Option<OidcCurrentSession>,
    ): Effect.Effect<OidcEndSessionResult, AuthError> =>
      Effect.gen(function* () {
        // Unproven, a request gets no redirect and ends nothing by itself:
        // any site can send the browser here.
        const ask: OidcEndSessionResult = {
          endSession: false,
          redirectTo: page(Option.isSome(current) ? "confirm" : "signed_out", request),
        };
        const hint = yield* readHint(request);
        if (Option.isNone(hint)) return ask;
        const redirectTo = destination(hint.value.client, request);
        if (Option.isNone(redirectTo)) return ask;
        if (Option.isSome(current) && !(yield* namesSession(hint.value, current.value))) return ask;
        return { endSession: Option.isSome(current), redirectTo: redirectTo.value };
      }),

    /** Take the ended sessions' records now, and tell their clients off the response path. */
    sessionsEnded: (event: SessionsEndedEvent): Effect.Effect<void, AuthError> =>
      Option.match(backchannel, {
        onNone: () => Effect.void,
        onSome: ({ sender: { send }, store }) =>
          Effect.gen(function* () {
            const taken =
              event.scope === "user"
                ? yield* store.takeByUserId(event.userId)
                : Arr.flatten(
                    yield* Effect.forEach(event.sessionIds, store.takeBySessionId, {
                      concurrency: 1,
                    }),
                  );
            if (Arr.isReadonlyArrayEmpty(taken)) return;
            yield* runDetached(
              Effect.forEach(taken, (record) => tell(record, send), {
                concurrency: DELIVERY_CONCURRENCY,
                discard: true,
              }),
            );
          }),
      }),
  };
};

/** A session as a grant made in it records it. */
export interface OidcSession {
  /** The session's stored id. */
  readonly id: string;
  /** The `sid` of the client's ID tokens. */
  readonly sid: string;
}
