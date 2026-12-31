/**
 * Single logout for SSO connections: SAML's `LogoutRequest` and OpenID
 * Connect Back-Channel Logout from the identity provider, and SAML logout
 * started here. `Sso.ts` exposes it.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { Base64Url } from "effect/encoding";
import type { SessionOrChallenge } from "./email/EmailPassword.ts";
import { type AuthError, ErrorCode } from "./Errors.ts";
import { Hooks, notifyAfter, type SsoLogoutEvent } from "./Hooks.ts";
import type { UrlPolicy } from "./OutboundHttp.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import { verifyIdToken } from "./oauth/OAuth.ts";
import { OidcJwtReplayStore } from "./OidcProvider.ts";
import {
  samlReplayKey,
  type SamlError,
  type SamlLogoutMessage,
  type SamlReplayStore,
  type SamlSpSigning,
  type SamlVerifier,
} from "./Saml.ts";
import { SessionService } from "./SessionService.ts";
import { SsoError } from "./SsoError.ts";
import type { OidcSsoProvider, SamlSsoProvider, SsoProvider } from "./SsoProviderStore.ts";
import type { SsoSession, SsoSessionQuery, SsoSessionStore } from "./SsoSession.ts";
import { awaitsSecondFactor, ssoSessionLinks } from "./SsoSessionLinks.ts";
import { tokenHasher } from "./TokenHash.ts";
import * as Types from "./Types.ts";

/** Who the identity provider says signed in, as a later logout will name them. */
export type SsoSessionIdentity = Pick<
  SsoSession,
  "subject" | "sid" | "nameIdFormat" | "nameQualifier" | "spNameQualifier"
>;

/** Where a SAML logout sends the browser, and what it ended. */
export interface SamlLogoutResult {
  /** The identity provider's logout endpoint, carrying this SP's signed `LogoutResponse`. */
  readonly redirectTo: string;
  /** The stored ids of the sessions the request ended; empty when none was left. */
  readonly endedSessions: ReadonlyArray<string>;
}

const notSupported = (message: string) =>
  new SsoError({ code: ErrorCode.SSO_NOT_SUPPORTED, message });

const invalidLogout = (message: string, cause?: unknown) =>
  new SsoError({
    code: ErrorCode.SSO_LOGOUT_INVALID,
    message,
    ...(cause !== undefined && { cause }),
  });

const misconfigured = (cause: SamlError) =>
  new SsoError({ code: ErrorCode.SSO_CONFIGURATION_INVALID, message: cause.message, cause });

const replayedLogout = () =>
  new SsoError({
    code: ErrorCode.SSO_LOGOUT_REPLAYED,
    message: "The logout request has already been used",
  });

// -----------------------------------------------------------------------------
// OpenID Connect Back-Channel Logout 1.0
// -----------------------------------------------------------------------------

const BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

/** The `typ`s a Logout Token may carry. Absent and `JWT` are what older providers send. */
const LOGOUT_TOKEN_TYPES: ReadonlyArray<string> = ["jwt", "logout+jwt", "application/logout+jwt"];

const decodeJsonObject = Schema.decodeUnknownOption(Schema.fromJsonString(Types.JsonObject));

/** One JSON segment of a compact JWS, unverified; `None` when it is not one. */
const jwsSegment = (jws: string, index: 0 | 1): Option.Option<Types.JsonObject> =>
  Array.get(jws.split("."), index).pipe(
    Option.flatMap((segment) => Result.getSuccess(Base64Url.decodeString(segment))),
    Option.flatMap(decodeJsonObject),
  );

/** The `sid` of an ID token already verified. */
export const idTokenSessionId = (idToken: string): Option.Option<string> =>
  jwsSegment(idToken, 1).pipe(
    Option.map((claims) => claims["sid"]),
    Option.filter(Predicate.isString),
    Option.filter((sid) => sid !== ""),
  );

/** What a Logout Token must carry beside the claims an ID token is checked for (section 2.4). */
const LogoutTokenClaims = Schema.Struct({
  iat: Schema.Finite,
  exp: Schema.Finite,
  jti: Schema.NonEmptyString,
  sub: Schema.optionalKey(Schema.NonEmptyString),
  sid: Schema.optionalKey(Schema.NonEmptyString),
  events: Schema.Struct({ [BACKCHANNEL_LOGOUT_EVENT]: Types.JsonObject }),
});

const decodeLogoutTokenClaims = Schema.decodeUnknownEffect(LogoutTokenClaims);

/**
 * The Logout Token's claims, once verified as section 2.6 requires. A `nonce`
 * is refused, so that no ID token can be passed off as one.
 */
const verifyLogoutToken = Effect.fn("SsoService.verifyLogoutToken")(function* (
  provider: OidcSsoProvider,
  jwksEndpoint: string,
  logoutToken: string,
  outbound: OutboundHttp.Outbound,
) {
  const type = Option.flatMap(jwsSegment(logoutToken, 0), (header) =>
    Option.fromUndefinedOr(header["typ"]),
  );
  if (
    Option.exists(
      type,
      (typ) => !Predicate.isString(typ) || !Array.contains(LOGOUT_TOKEN_TYPES, typ.toLowerCase()),
    )
  ) {
    return yield* invalidLogout("The Logout Token has another token type");
  }
  const payload = yield* verifyIdToken(logoutToken, {
    provider: `sso:${provider.id}`,
    jwksEndpoint,
    issuer: provider.issuer,
    audience: provider.clientId,
  }).pipe(
    OutboundHttp.provide(outbound),
    Effect.mapError((cause) => invalidLogout("The Logout Token could not be verified", cause)),
  );
  if (Predicate.hasProperty(payload, "nonce")) {
    return yield* invalidLogout("The Logout Token carries a nonce");
  }
  const claims = yield* decodeLogoutTokenClaims(payload).pipe(
    Effect.mapError((cause) => invalidLogout("The Logout Token's claims are invalid", cause)),
  );
  if (claims.sub === undefined && claims.sid === undefined) {
    return yield* invalidLogout("The Logout Token names neither a user nor a session");
  }

  const expiresAt = DateTime.make(claims.exp * 1000);
  return Option.isNone(expiresAt)
    ? yield* invalidLogout("The Logout Token's exp is out of range")
    : {
        jti: claims.jti,
        expiresAt: expiresAt.value,
        query: {
          ...(claims.sub !== undefined && { subject: claims.sub }),
          ...(claims.sid !== undefined && { sid: claims.sid }),
        } satisfies SsoSessionQuery,
      };
});

// -----------------------------------------------------------------------------
// SAML 2.0 single logout
// -----------------------------------------------------------------------------

/** What a SAML connection needs before it can log out, beside a `SsoSessionStore`. */
const samlLogoutEndpoints = (
  provider: SamlSsoProvider,
  urlPolicy: UrlPolicy,
  signing?: SamlSpSigning,
) => {
  const { sloUrl, spSloUrl } = provider;
  return signing === undefined || sloUrl === undefined || spSloUrl === undefined
    ? Effect.fail(notSupported("Single logout is not configured for this SAML connection"))
    : Option.match(urlPolicy(sloUrl), {
        onNone: () => Effect.succeed({ signing, sloUrl, spSloUrl }),
        onSome: (message) =>
          Effect.fail(new SsoError({ code: ErrorCode.SSO_CONFIGURATION_INVALID, message })),
      });
};

/** The records a `LogoutRequest` names: each `SessionIndex` it lists, or the whole user. */
const samlQueries = (request: {
  readonly nameId: string;
  readonly sessionIndexes: ReadonlyArray<string>;
}): ReadonlyArray<SsoSessionQuery> =>
  Array.isReadonlyArrayEmpty(request.sessionIndexes)
    ? [{ subject: request.nameId }]
    : Array.map(Array.dedupe(request.sessionIndexes), (sid) => ({ subject: request.nameId, sid }));

/** Everything `Sso.ts` hands over, resolved where its layer is built. */
export interface SsoLogoutDependencies {
  readonly urlPolicy: UrlPolicy;
  readonly outbound: OutboundHttp.Outbound;
  readonly clockSkewMs: number;
  /** How long a session's link is kept. */
  readonly linkLifetimeMs: number;
  readonly signing?: SamlSpSigning;
}

/** The SAML services a call resolved. */
interface SamlServices {
  readonly verifier: typeof SamlVerifier.Service;
  readonly replay: typeof SamlReplayStore.Service;
}

/** The logout half of `SsoService`. */
export const ssoLogout = Effect.fn("SsoLogout.make")(function* (deps: SsoLogoutDependencies) {
  const sessions = yield* SessionService;
  const links = yield* ssoSessionLinks();
  const digest = yield* tokenHasher;
  const builtHooks = yield* Effect.serviceOption(Hooks);
  const builtReplay = yield* Effect.serviceOption(OidcJwtReplayStore);
  const hooks = Option.isSome(builtHooks)
    ? Effect.succeed(builtHooks)
    : Effect.serviceOption(Hooks);
  const jwtReplay = Option.isSome(builtReplay)
    ? Effect.succeed(builtReplay)
    : Effect.serviceOption(OidcJwtReplayStore);

  const requireStore = Effect.flatMap(
    links.store,
    Option.match({
      onNone: () =>
        Effect.fail(notSupported("Single logout is not available: provide an SsoSessionStore")),
      onSome: Effect.succeed,
    }),
  );

  /** Tell the hooks what a logout ended, user by user. */
  const notify = Effect.fn("SsoLogout.notify")(function* (
    provider: SsoProvider,
    ended: ReadonlyArray<{ readonly userId: string; readonly sessionId: Option.Option<string> }>,
    initiator: SsoLogoutEvent["initiator"],
  ) {
    const present = yield* hooks;
    if (Option.isNone(present)) return;
    yield* Effect.forEach(
      Record.toEntries(Array.groupBy(ended, (entry) => entry.userId)),
      ([userId, entries]) =>
        notifyAfter(present.value.afterSsoLogout, {
          providerId: provider.id,
          protocol: provider.protocol,
          userId,
          sessionIds: Array.getSomes(Array.map(entries, (entry) => entry.sessionId)),
          initiator,
        }),
      { concurrency: 1, discard: true },
    );
  });

  /** End everything the identity provider named; answers the ended sessions' stored ids. */
  const endNamed = Effect.fn("SsoLogout.endNamed")(function* (
    store: typeof SsoSessionStore.Service,
    provider: SsoProvider,
    queries: ReadonlyArray<SsoSessionQuery>,
  ) {
    const find = Effect.map(
      Effect.forEach(queries, (query) => store.find(provider.id, query), { concurrency: 1 }),
      Array.flatten,
    );
    // Sign-ins awaiting their second factor first, and the sessions read
    // after, so one redeemed meanwhile is found as a session.
    const pending = Array.filter(
      yield* find,
      (link) => awaitsSecondFactor(link) && link.endedAt === undefined,
    );
    const endedAt = yield* DateTime.now;
    yield* Effect.forEach(pending, (link) => store.record({ ...link, endedAt }), {
      concurrency: 1,
      discard: true,
    });
    const named = Array.filter(yield* find, (link) => !awaitsSecondFactor(link));
    const revoked = yield* Effect.forEach(
      named,
      (link) =>
        Effect.map(
          Effect.tap(sessions.revokeSessionById(link.userId, link.id), () => store.take(link.id)),
          (held) => ({ userId: link.userId, sessionId: link.id, held }),
        ),
      { concurrency: 1 },
    );
    const ended = Array.filter(revoked, (entry) => entry.held);
    yield* notify(
      provider,
      [
        ...Array.map(ended, ({ sessionId, userId }) => ({
          userId,
          sessionId: Option.some(sessionId),
        })),
        ...Array.map(pending, ({ userId }) => ({ userId, sessionId: Option.none<string>() })),
      ],
      "identity-provider",
    );
    if (Array.isReadonlyArrayEmpty(ended) && Array.isReadonlyArrayEmpty(pending)) {
      yield* Effect.logInfo("SSO logout named no live session").pipe(
        Effect.annotateLogs({ ssoProviderId: provider.id }),
      );
    }

    return Array.map(ended, (entry) => entry.sessionId);
  });

  /** Where this SP's `LogoutRequest` for the linked session goes. */
  const logoutRequestUrl = Effect.fn("SsoLogout.logoutRequestUrl")(function* (
    provider: SamlSsoProvider,
    link: SsoSession,
    saml: Effect.Effect<SamlServices, SsoError>,
  ) {
    const { signing, sloUrl } = yield* samlLogoutEndpoints(provider, deps.urlPolicy, deps.signing);
    const { verifier } = yield* saml;
    return yield* verifier
      .buildLogoutRequest({
        sloUrl,
        spEntityId: provider.spEntityId,
        nameId: link.subject,
        ...(link.nameIdFormat !== undefined && { nameIdFormat: link.nameIdFormat }),
        ...(link.nameQualifier !== undefined && { nameQualifier: link.nameQualifier }),
        ...(link.spNameQualifier !== undefined && { spNameQualifier: link.spNameQualifier }),
        ...(link.sid !== undefined && { sessionIndex: link.sid }),
        signing,
      })
      .pipe(Effect.mapError(misconfigured));
  });

  return {
    /** Remember who a sign-in belongs to at the identity provider, for a later logout. */
    remember: Effect.fn("SsoLogout.remember")(function* (
      provider: SsoProvider,
      userId: string,
      identity: SsoSessionIdentity,
      issued: SessionOrChallenge,
    ) {
      const now = yield* DateTime.now;
      const link = {
        ...identity,
        providerId: provider.id,
        userId,
        createdAt: now,
        expiresAt: DateTime.add(now, { milliseconds: deps.linkLifetimeMs }),
      };
      return yield* issued.session === undefined
        ? links.toChallenge(link, issued.secondFactor)
        : links.toSession(link, issued.session);
    }),

    samlLogoutRequest: Effect.fn("SsoService.samlLogoutRequest")(function* (
      provider: SamlSsoProvider,
      { replay, verifier }: SamlServices,
      message: SamlLogoutMessage,
    ) {
      const store = yield* requireStore;
      const { signing, sloUrl, spSloUrl } = yield* samlLogoutEndpoints(
        provider,
        deps.urlPolicy,
        deps.signing,
      );
      const request = yield* verifier
        .verifyLogoutRequest({
          message,
          idpCertificates: provider.idpCertificates,
          idpEntityId: provider.entityId,
          spEntityId: provider.spEntityId,
          sloUrl: spSloUrl,
          clockSkew: deps.clockSkewMs,
          ...(provider.signatureAlgorithms !== undefined && {
            allowedSignatureAlgorithms: provider.signatureAlgorithms,
          }),
        })
        .pipe(Effect.mapError((cause) => invalidLogout(cause.message, cause)));
      if (request.issuer !== provider.entityId) {
        return yield* invalidLogout("The LogoutRequest's issuer is not this connection's");
      }

      // Spent before anything ends: replayed later, a request naming no
      // session would end the user's newer ones.
      const spent = yield* replay.create({
        id: samlReplayKey("logout-request", request.issuer, request.id),
        kind: "logout-request",
        providerId: provider.id,
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.makeUnsafe(request.acceptedUntil),
      });
      if (Option.isNone(spent)) return yield* replayedLogout();

      const endedSessions = yield* endNamed(store, provider, samlQueries(request));
      const redirectTo = yield* verifier
        .buildLogoutResponse({
          sloUrl,
          spEntityId: provider.spEntityId,
          inResponseTo: request.id,
          ...(request.relayState !== undefined && { relayState: request.relayState }),
          signing,
        })
        .pipe(Effect.mapError(misconfigured));

      return { redirectTo, endedSessions } satisfies SamlLogoutResult;
    }),

    /**
     * End `session` here, and answer where to send the browser so the
     * identity provider ends its own. Everything after the local revocation
     * can only cost the redirect.
     */
    samlLogout: Effect.fn("SsoService.samlLogout")(function* (
      session: Pick<Types.Session, "id" | "userId">,
      providerOf: (id: string) => Effect.Effect<Option.Option<SsoProvider>, AuthError>,
      saml: Effect.Effect<SamlServices, SsoError>,
    ) {
      const held = yield* sessions.revokeSessionById(session.userId, session.id);
      const store = yield* links.store;
      if (Option.isNone(store)) return Option.none<string>();
      const link = yield* store.value.take(session.id);
      if (Option.isNone(link)) return Option.none<string>();
      const provider = yield* providerOf(link.value.providerId);
      if (Option.isNone(provider)) return Option.none<string>();
      if (held) {
        yield* notify(
          provider.value,
          [{ userId: session.userId, sessionId: Option.some(session.id) }],
          "application",
        );
      }
      if (provider.value.protocol !== "saml" || provider.value.sloUrl === undefined) {
        return Option.none<string>();
      }
      return yield* logoutRequestUrl(provider.value, link.value, saml).pipe(
        Effect.asSome,
        Effect.catchTag("SsoError", (error) =>
          Effect.logError("SAML logout could not reach the identity provider", error).pipe(
            Effect.annotateLogs({ ssoProviderId: link.value.providerId }),
            Effect.as(Option.none<string>()),
          ),
        ),
      );
    }),

    oidcBackchannelLogout: Effect.fn("SsoService.oidcBackchannelLogout")(function* (
      provider: OidcSsoProvider,
      logoutToken: string,
    ) {
      const store = yield* requireStore;
      const replay = yield* jwtReplay;
      if (Option.isNone(replay)) {
        return yield* notSupported(
          "Back-channel logout is not available: provide an OidcJwtReplayStore",
        );
      }
      if (provider.jwksEndpoint === undefined) {
        return yield* notSupported("Back-channel logout needs the connection's jwksEndpoint");
      }
      const token = yield* verifyLogoutToken(
        provider,
        provider.jwksEndpoint,
        logoutToken,
        deps.outbound,
      );
      const fresh = yield* replay.value.claim({
        key: `sso-logout:${provider.id}:${yield* digest(token.jti)}`,
        expiresAt: token.expiresAt,
      });
      if (!fresh) return yield* replayedLogout();
      return yield* endNamed(store, provider, [token.query]);
    }),
  };
});
