/**
 * What the token endpoint's machine grants (`client_credentials` and RFC 8693
 * token exchange) decide without a store. Internal to `OidcProvider`.
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import { definedKeys } from "./DefinedKeys.ts";
import * as Entity from "./Entity.ts";
import * as Policy from "./Policy.ts";

/** Every grant type the token endpoint serves. */
export const OIDC_GRANT_TYPES = [
  "authorization_code",
  "refresh_token",
  "client_credentials",
  "urn:ietf:params:oauth:grant-type:token-exchange",
] as const;
/** One of {@link OIDC_GRANT_TYPES}. */
export type OidcGrantType = (typeof OIDC_GRANT_TYPES)[number];

/** Whether `grantType` is one the token endpoint serves. */
export const isGrantType = (grantType: string): grantType is OidcGrantType =>
  OIDC_GRANT_TYPES.some((served) => served === grantType);

/** The RFC 8693 grant type. */
const TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";

/** The one token type exchanged and issued: an access token of this provider. */
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

/**
 * The most exchanges between a token and the grant it comes from: each costs
 * a store read when the token is presented and may add an `act` level.
 */
export const MAX_EXCHANGE_DEPTH = 8;

/** The action `OidcProviderConfig.tokenExchangePolicy` decides. */
export const OIDC_TOKEN_EXCHANGE_ACTION = "oauth:token-exchange";
/** The entity type of a client acting for itself: `OidcClient::"<client id>"`. */
export const OIDC_CLIENT_ENTITY = "OidcClient";
/** The entity type of a protected resource in a token-exchange decision. */
export const OIDC_RESOURCE_ENTITY = "OidcResource";

/**
 * The party acting for a token's subject, as the token records it: a user or
 * a client, and in `actor` the one that acted before it.
 */
export interface OidcActor {
  readonly principal: Entity.EntityRef;
  readonly actor?: OidcActor;
}

/** The `act` claim (RFC 8693 §4.1): who acts for the subject, and in `act` who acted before. */
export interface OidcActClaim {
  readonly sub: string;
  readonly act?: OidcActClaim;
}

/** An OAuth error to answer with. */
export interface Refusal {
  readonly error: string;
  readonly description: string;
}

/** Whether `grantType` is given only to a client registered for it by name. */
export const isMachineGrant = (grantType: string): boolean =>
  grantType === "client_credentials" || grantType === TOKEN_EXCHANGE_GRANT;

/** Who a token acts for: its user, or, without one, its client. */
export const principalOf = (token: {
  readonly userId?: string;
  readonly clientId: string;
}): Entity.EntityRef =>
  token.userId === undefined
    ? Entity.ref(OIDC_CLIENT_ENTITY, token.clientId)
    : Entity.ref("User", token.userId);

/** The `act` claim of `actor`, each party named by `subjectOf`. */
export const actClaim = <E>(
  actor: OidcActor,
  subjectOf: (principal: Entity.EntityRef) => Effect.Effect<string, E>,
): Effect.Effect<OidcActClaim, E> =>
  Effect.gen(function* () {
    const sub = yield* subjectOf(actor.principal);

    const { actor: previous } = actor;
    return previous === undefined ? { sub } : { sub, act: yield* actClaim(previous, subjectOf) };
  });

/** The token-exchange parameters of a token request. */
export interface ExchangeRequest {
  readonly subjectToken?: string;
  readonly subjectTokenType?: string;
  readonly actorToken?: string;
  readonly actorTokenType?: string;
  readonly requestedTokenType?: string;
  readonly audience?: string;
  readonly resource?: string;
}

const invalidRequest = (description: string): Refusal => ({
  error: "invalid_request",
  description,
});

/** What is wrong with a request's actor parameters (RFC 8693 §2.1), if anything is. */
const actorProblem = (request: ExchangeRequest): Option.Option<string> => {
  if (request.actorToken === undefined) {
    return request.actorTokenType === undefined
      ? Option.none()
      : Option.some("actor_token_type needs an actor_token");
  }
  return request.actorTokenType === ACCESS_TOKEN_TYPE
    ? Option.none()
    : Option.some("Only an access_token can be the actor token");
};

const typeProblem = (request: ExchangeRequest): Option.Option<string> => {
  if (request.subjectTokenType !== ACCESS_TOKEN_TYPE) {
    return Option.some("Only an access_token can be exchanged");
  }
  return (request.requestedTokenType ?? ACCESS_TOKEN_TYPE) === ACCESS_TOKEN_TYPE
    ? actorProblem(request)
    : Option.some("Only an access_token can be requested");
};

/** The subject token and the audience asked for, or why the request is malformed. */
export const readExchange = (
  request: ExchangeRequest,
): Result.Result<{ readonly subjectToken: string; readonly target: string }, Refusal> => {
  if (request.subjectToken === undefined) {
    return Result.fail(invalidRequest("Missing subject_token"));
  }
  const problem = typeProblem(request);
  if (Option.isSome(problem)) return Result.fail(invalidRequest(problem.value));
  const target = request.resource ?? request.audience;
  if (target === undefined) return Result.fail(invalidRequest("Missing resource or audience"));
  // A token has one audience, so the two may only name the same one.
  return (request.audience ?? target) === target
    ? Result.succeed({ subjectToken: request.subjectToken, target })
    : Result.fail({ error: "invalid_target", description: "One audience at a time" });
};

/** What a token-exchange decision is about. */
export interface ExchangeDecision {
  readonly clientId: string;
  readonly target: string;
  readonly scopes: ReadonlyArray<string>;
  readonly subject: {
    readonly userId?: string;
    readonly clientId: string;
    readonly audience?: string;
    /** The key the subject token is bound to (RFC 9449). */
    readonly jkt?: string;
  };
  /** The key the request's own DPoP proof proved. */
  readonly provedKey: Option.Option<string>;
  readonly actor: Option.Option<Entity.EntityRef>;
}

/** Whether `policy` lets the client make the exchange; without one, no client may. */
export const mayExchange = (
  policy: Option.Option<Policy.Policy>,
  { actor, clientId, provedKey, scopes, subject, target }: ExchangeDecision,
): Effect.Effect<boolean> =>
  Policy.check(
    Option.toArray(policy),
    Policy.request({
      principal: Entity.ref(OIDC_CLIENT_ENTITY, clientId),
      action: Entity.ref("Action", OIDC_TOKEN_EXCHANGE_ACTION),
      resource: Entity.ref(OIDC_RESOURCE_ENTITY, target),
      context: {
        scopes: Array.fromIterable(scopes),
        subject: Entity.entityValue(principalOf(subject)),
        subjectClient: Entity.entityValue(Entity.ref(OIDC_CLIENT_ENTITY, subject.clientId)),
        credentialClass: "machine",
        subjectBound: subject.jkt !== undefined,
        subjectKeyProved: subject.jkt !== undefined && Option.contains(provedKey, subject.jkt),
        ...definedKeys({
          subjectAudience: subject.audience,
          actor: Option.getOrUndefined(Option.map(actor, Entity.entityValue)),
        }),
      },
    }),
  );
