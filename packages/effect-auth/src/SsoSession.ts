/**
 * Which local sessions an SSO connection signed in, so that the identity
 * provider can end them (single logout). Providing {@link SsoSessionStore}
 * turns inbound logout on in `SsoService`.
 *
 * @since 0.20.0
 * @module sso-session
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import { amortizedPrune } from "./AmortizedPrune.ts";
import type { AuthError } from "./Errors.ts";

/**
 * A session, or a sign-in still waiting for its second factor, and who the
 * identity provider says it belongs to.
 *
 * @since 0.20.0
 * @category models
 */
export interface SsoSession {
  /** The session's stored id (the token's digest), or `challenge:` and the challenge token's digest. */
  readonly id: string;
  /** The SSO connection that signed the user in. */
  readonly providerId: string;
  readonly userId: string;
  /** The user at the identity provider: the SAML `NameID` or the OIDC `sub`. */
  readonly subject: string;
  /** The session at the identity provider: the SAML `SessionIndex` or the OIDC `sid`. */
  readonly sid?: string;
  /** The SAML `NameID`'s qualifiers, sent back when this application starts the logout. */
  readonly nameIdFormat?: string;
  readonly nameQualifier?: string;
  readonly spNameQualifier?: string;
  /** The identity provider ended a sign-in still waiting for its second factor, which is then refused. */
  readonly endedAt?: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
  /** When the record may be dropped: past the longest a session lives. */
  readonly expiresAt: DateTime.Utc;
}

/**
 * Whose sessions a logout ends at one connection. Every field given must
 * match.
 *
 * @since 0.20.0
 * @category models
 */
export interface SsoSessionQuery {
  readonly subject?: string;
  readonly sid?: string;
}

/**
 * Persistence for {@link SsoSession}s. The records hold the identity
 * provider's name for the user, which can be an email address, so deleting a
 * user deletes them.
 *
 * @since 0.20.0
 * @category services
 */
export class SsoSessionStore extends Context.Service<
  SsoSessionStore,
  {
    /** Write the record, replacing the one with its `id`. */
    readonly record: (session: SsoSession) => Effect.Effect<void, AuthError>;
    /**
     * The connection's unexpired records that match every field of `query`,
     * compared exactly. A query with neither field finds nothing.
     */
    readonly find: (
      providerId: string,
      query: SsoSessionQuery,
    ) => Effect.Effect<ReadonlyArray<SsoSession>, AuthError>;
    /**
     * Atomically delete the record `id` and return it, or `None` when there
     * is none or it has expired (`DELETE … RETURNING`).
     */
    readonly take: (id: string) => Effect.Effect<Option.Option<SsoSession>, AuthError>;
    /** Delete every record of `userId`. */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, AuthError>;
  }
>()("@effect-auth/SsoSessionStore") {}

const matches = (session: SsoSession, query: SsoSessionQuery): boolean =>
  (query.subject !== undefined || query.sid !== undefined) &&
  (query.subject === undefined || query.subject === session.subject) &&
  (query.sid === undefined || query.sid === session.sid);

/**
 * In-memory {@link SsoSessionStore}, for tests and a single process.
 *
 * @since 0.20.0
 * @category constructors
 */
export const memorySsoSessionStore = (
  records: MutableHashMap.MutableHashMap<string, SsoSession> = MutableHashMap.empty(),
): typeof SsoSessionStore.Service => {
  const prune = amortizedPrune(records);
  const live = (now: DateTime.Utc) => (session: SsoSession) =>
    DateTime.isLessThanOrEqualTo(now, session.expiresAt);
  return {
    record: (session) =>
      Effect.map(DateTime.now, (now) => {
        prune((stored) => !live(now)(stored));
        MutableHashMap.set(records, session.id, session);
      }),
    find: (providerId, query) =>
      Effect.map(DateTime.now, (now) =>
        Array.filter(
          Array.fromIterable(MutableHashMap.values(records)),
          (session) =>
            session.providerId === providerId && matches(session, query) && live(now)(session),
        ),
      ),
    take: (id) =>
      Effect.map(DateTime.now, (now) => {
        const found = MutableHashMap.get(records, id);
        MutableHashMap.remove(records, id);
        return Option.filter(found, live(now));
      }),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        const held = Array.filter(
          Array.fromIterable(MutableHashMap.values(records)),
          (session) => session.userId === userId,
        );
        held.forEach((session) => MutableHashMap.remove(records, session.id));
      }),
  };
};
