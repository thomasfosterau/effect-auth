/**
 * Logout for the OIDC provider: what a deployment configures and implements
 * for RP-Initiated Logout and Back-Channel Logout. `OidcProviderConfig.logout`
 * turns them on.
 *
 * @module oidc-logout
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Schema from "effect/Schema";
import { amortizedPrune } from "./AmortizedPrune.ts";
import type { AuthError } from "./Errors.ts";

/**
 * A client that holds a grant made in one of a user's sessions, and so is told
 * when that session ends.
 *
 * @since 0.20.0
 */
export interface OidcSessionClient {
  /** The session as the client knows it (the ID token's `sid`), and the record's key. */
  readonly sid: string;
  /** The session's stored id (the token's digest). */
  readonly sessionId: string;
  readonly clientId: string;
  readonly userId: string;
  readonly createdAt: DateTime.Utc;
  /** When the record may be dropped: past the longest a session lives. */
  readonly expiresAt: DateTime.Utc;
}

/**
 * Which clients to tell when a session ends. Providing it, with an
 * `HttpClient` or an {@link OidcLogoutSender}, turns Back-Channel Logout on;
 * `OidcLogoutConfig.frontchannel` needs it too.
 *
 * Not a credential store: deleting a user must leave these records to the
 * sessions' own end, which takes them, or the clients would never be told.
 *
 * @since 0.20.0
 */
export class OidcSessionClientStore extends Context.Service<
  OidcSessionClientStore,
  {
    /** Write the record, replacing the one with its `sid`. */
    readonly record: (client: OidcSessionClient) => Effect.Effect<void, AuthError>;
    /** The session's records, left where they are, for Front-Channel Logout. */
    readonly listBySessionId: (
      sessionId: string,
    ) => Effect.Effect<ReadonlyArray<OidcSessionClient>, AuthError>;
    /**
     * Atomically delete and return the session's records. Of two concurrent
     * callers, only one receives each record (`DELETE … RETURNING`).
     */
    readonly takeBySessionId: (
      sessionId: string,
    ) => Effect.Effect<ReadonlyArray<OidcSessionClient>, AuthError>;
    /** As `takeBySessionId`, for every session of the user. */
    readonly takeByUserId: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<OidcSessionClient>, AuthError>;
  }
>()("@effect-auth/OidcSessionClientStore") {}

/**
 * In-memory {@link OidcSessionClientStore}, for tests and a single process.
 *
 * @since 0.20.0
 */
export const memoryOidcSessionClientStore = (): typeof OidcSessionClientStore.Service => {
  const records = MutableHashMap.empty<string, OidcSessionClient>();
  const prune = amortizedPrune(records);
  const where = (matches: (record: OidcSessionClient) => boolean) =>
    Array.filter(Array.fromIterable(MutableHashMap.values(records)), matches);
  const takeWhere = (matches: (record: OidcSessionClient) => boolean) =>
    Effect.sync(() => {
      const taken = where(matches);
      taken.forEach((record) => MutableHashMap.remove(records, record.sid));
      return taken;
    });
  return {
    record: (client) =>
      Effect.map(DateTime.now, (now) => {
        prune((stored) => DateTime.isGreaterThan(now, stored.expiresAt));
        MutableHashMap.set(records, client.sid, client);
      }),
    listBySessionId: (sessionId) =>
      Effect.sync(() => where((record) => record.sessionId === sessionId)),
    takeBySessionId: (sessionId) => takeWhere((record) => record.sessionId === sessionId),
    takeByUserId: (userId) => takeWhere((record) => record.userId === userId),
  };
};

/**
 * A Logout Token that did not reach its client, or that it refused.
 *
 * @since 0.20.0
 */
export class OidcLogoutDeliveryError extends Schema.TaggedError<
  OidcLogoutDeliveryError,
  { readonly brand: unique symbol }
>()("OidcLogoutDeliveryError", {
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

/**
 * A Logout Token on its way to a client.
 *
 * @since 0.20.0
 */
export interface OidcLogoutNotice {
  readonly clientId: string;
  /** The client's `backchannel_logout_uri`. */
  readonly uri: string;
  /** The signed token, to post as the form parameter `logout_token`. */
  readonly logoutToken: string;
}

/**
 * How Logout Tokens reach the clients. By default they are posted through the
 * `HttpClient` in context, only to public https hosts. Implement it to reach
 * clients on a private network, or to queue and retry: a token is valid for
 * two minutes. With one provided, a client may register any https
 * `backchannel_logout_uri`, so which hosts it may reach is its own to check.
 *
 * @since 0.20.0
 */
export class OidcLogoutSender extends Context.Service<
  OidcLogoutSender,
  {
    readonly send: (notice: OidcLogoutNotice) => Effect.Effect<void, OidcLogoutDeliveryError>;
  }
>()("@effect-auth/OidcLogoutSender") {}

/**
 * A client that was not told of a logout.
 *
 * @since 0.20.0
 */
export interface OidcLogoutFailure {
  readonly clientId: string;
  readonly sid: string;
  readonly userId: string;
  readonly cause: unknown;
}

/**
 * Turns on logout for the OIDC provider (`OidcProviderConfig.logout`).
 *
 * @since 0.20.0
 */
export interface OidcLogoutConfig {
  /**
   * The app's logout page, shown when the user is not sent back to the client.
   * `status=confirm` asks it to have the user confirm, then sign out through
   * the ordinary sign-out (`DELETE /sessions/current`); `status=signed_out`
   * asks it to say they are signed out. With `frontchannel` on, it confirms by
   * posting a form to `/oauth2/end-session/confirm` instead. It also gets the client's
   * `logout_hint` and `ui_locales`. It must refuse to be framed.
   */
  readonly page: string;
  /**
   * How long to remember a session's clients (default `"30 days"`): at least
   * as long as a session can live, or a client may not be told.
   */
  readonly sessionLifetime?: Duration.Input;
  /**
   * Turn on Front-Channel Logout: as the session ends, the browser loads each
   * client's `frontchannel_logout_uri` in a hidden iframe. It needs an
   * {@link OidcSessionClientStore}. Off by default, and unreliable: the client
   * finds its session only by a third-party cookie, which Safari and Firefox
   * block and Chrome may. Prefer Back-Channel Logout.
   */
  readonly frontchannel?: boolean;
  /**
   * Runs when a client could not be told, after the failure is logged: append
   * it to an audit log, or retry. Never on the sign-out's own path.
   */
  readonly onDeliveryFailure?: (failure: OidcLogoutFailure) => Effect.Effect<void>;
}

/**
 * A request to the end-session endpoint (RP-Initiated Logout §2).
 *
 * @since 0.20.0
 */
export interface OidcEndSessionRequest {
  /** An ID token this provider issued to the client, of any age. */
  readonly idTokenHint?: string;
  readonly clientId?: string;
  readonly postLogoutRedirectUri?: string;
  readonly state?: string;
  readonly logoutHint?: string;
  readonly uiLocales?: string;
}

/**
 * The browser's own session, by its stored id.
 *
 * @since 0.20.0
 */
export interface OidcCurrentSession {
  readonly userId: string;
  readonly sessionId: string;
}

/**
 * What to do with an end-session request.
 *
 * @since 0.20.0
 */
export interface OidcEndSessionResult {
  /** End the current session before redirecting. */
  readonly endSession: boolean;
  /** The client's registered post-logout URI, or the logout page. */
  readonly redirectTo: string;
}
