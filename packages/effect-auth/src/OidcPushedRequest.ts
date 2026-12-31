/**
 * Pushed authorization requests (RFC 9126) and the checks of the FAPI 2.0
 * profile that need no store. `OidcProvider` re-exports the public part.
 */
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import { amortizedPrune } from "./AmortizedPrune.ts";
import type { AuthError } from "./Errors.ts";

/** What a client asks of the authorization endpoint, in the URL or pushed beforehand. */
export interface OidcAuthorizationParameters {
  readonly responseType: string;
  /**
   * `response_mode`: `query`, `fragment` or `form_post`. Omitted, the response
   * type's default: the query for `code`, the fragment for the others.
   */
  readonly responseMode?: string;
  readonly redirectUri: string;
  /** Space-separated scope list. */
  readonly scope?: string;
  readonly state?: string;
  readonly codeChallenge?: string;
  readonly codeChallengeMethod?: string;
  readonly nonce?: string;
  /**
   * Space-separated `prompt` values: `none`, `login`, `consent`,
   * `select_account`, `create`. An unknown one is ignored.
   */
  readonly prompt?: string;
  /** `max_age`: the longest since the user last signed in, in seconds. */
  readonly maxAge?: number;
  /**
   * The `claims` parameter (OIDC Core §5.5), as the JSON text sent. Claims
   * about the user need the consent, and the client's right to ask, that the
   * scope covering them needs. An essential `acr` the sign-in does not reach
   * sends the user to sign in once, then answers
   * `unmet_authentication_requirements`.
   */
  readonly claims?: string;
  /** An ID token this provider issued to the client, naming the user it expects. */
  readonly idTokenHint?: string;
  /** Passed to the login page as `login_hint`. */
  readonly loginHint?: string;
  /** Space-separated `acr_values`, passed to the login page. */
  readonly acrValues?: string;
  /** Space-separated `ui_locales`, passed to the login page. */
  readonly uiLocales?: string;
  /** RFC 8707: the protected resource the tokens are for, one of `config.resources`. */
  readonly resource?: string;
  /**
   * RFC 9449 §10 `dpop_jkt`: the thumbprint of the DPoP key the code is bound
   * to, so only its holder can redeem it. Ignored without DPoP support.
   */
  readonly dpopJkt?: string;
}

/** A pushed request, kept until it is answered or expires. */
export interface OidcPushedRequest {
  /** Digest of the `request_uri`, never the value itself. */
  readonly requestUriHash: string;
  readonly clientId: string;
  /** Strings and one number, so it stores as JSON. */
  readonly parameters: OidcAuthorizationParameters;
  /** When the client must have sent the browser with it (`expires_in`). */
  readonly presentBy: DateTime.Utc;
  /** When the record is of no use: `presentBy` and the time a user has to sign in. */
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
}

/**
 * The pushed authorization requests (RFC 9126) that have not been answered.
 * Required by `OidcProviderConfig.par`. Records past `expiresAt` are garbage
 * the store may delete.
 *
 * @since 0.20.0
 */
export class OidcPushedRequestStore extends Context.Service<
  OidcPushedRequestStore,
  {
    readonly create: (request: OidcPushedRequest) => Effect.Effect<void, AuthError>;
    /** Read without spending: a page load must not use the request up. */
    readonly get: (
      requestUriHash: string,
    ) => Effect.Effect<Option.Option<OidcPushedRequest>, AuthError>;
    /**
     * Atomically delete and return the record. Of two concurrent callers at
     * most one receives it (`DELETE … RETURNING`), never a `get` then a delete.
     */
    readonly consume: (
      requestUriHash: string,
    ) => Effect.Effect<Option.Option<OidcPushedRequest>, AuthError>;
  }
>()("@effect-auth/OidcPushedRequestStore") {}

/**
 * In-memory {@link OidcPushedRequestStore}, for tests and a single process.
 *
 * @since 0.20.0
 */
export const memoryOidcPushedRequestStore = (): typeof OidcPushedRequestStore.Service => {
  const records = MutableHashMap.empty<string, OidcPushedRequest>();
  const prune = amortizedPrune(records);
  return {
    create: (request) =>
      Effect.map(DateTime.now, (now) => {
        prune((stored) => DateTime.isGreaterThan(now, stored.expiresAt));
        MutableHashMap.set(records, request.requestUriHash, request);
      }),
    get: (requestUriHash) => Effect.sync(() => MutableHashMap.get(records, requestUriHash)),
    consume: (requestUriHash) =>
      Effect.sync(() => {
        const found = MutableHashMap.get(records, requestUriHash);
        MutableHashMap.remove(records, requestUriHash);
        return found;
      }),
  };
};

/** What every `request_uri` this provider issues starts with (RFC 9126 §2.2). */
export const REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";

const PARAMETERS = [
  "responseType",
  "responseMode",
  "redirectUri",
  "scope",
  "state",
  "codeChallenge",
  "codeChallengeMethod",
  "nonce",
  "prompt",
  "maxAge",
  "claims",
  "idTokenHint",
  "loginHint",
  "acrValues",
  "uiLocales",
  "resource",
  "dpopJkt",
] as const satisfies ReadonlyArray<keyof OidcAuthorizationParameters>;

/** Whether `sent`, beside the `request_uri`, says anything the pushed request does not. */
export const conflicts = (
  sent: Partial<OidcAuthorizationParameters>,
  pushed: OidcAuthorizationParameters,
): boolean =>
  Array.some(PARAMETERS, (name) => sent[name] !== undefined && sent[name] !== pushed[name]);

/** Whether `jkt` is a SHA-256 thumbprint, base64url. */
export const isThumbprint = (jkt: string): boolean => /^[A-Za-z0-9_-]{43}$/.test(jkt);

/** The JWS algorithms FAPI 2.0 §5.4 leaves a JWT, of those the provider verifies. */
export const FAPI2_ALGORITHMS = ["ES256", "EdDSA"] as const;
/** The JWS algorithms FAPI 2.0 §5.4 lets an ID token be signed with. */
const FAPI2_ID_TOKEN_ALGORITHMS: ReadonlyArray<string> = ["PS256", ...FAPI2_ALGORITHMS];

/** The longest a code may live under FAPI 2.0 §5.3.2.1. */
export const FAPI2_CODE_LIFETIME_MS = 60_000;

/** What decides whether a provider can hold to FAPI 2.0. */
export interface Fapi2Facts {
  readonly codeExpiresIn: number;
  readonly requirePKCE: boolean;
  /** The implicit and hybrid response types are on. */
  readonly legacyResponseTypes: boolean;
  readonly parRequired: boolean;
  /** An `OidcJwtReplayStore` is provided, so DPoP and `private_key_jwt` work. */
  readonly replayStore: boolean;
  readonly idTokenAlgorithms: ReadonlyArray<string>;
  /** The trusted clients with no `jwks`: public ones, and those with a secret. */
  readonly clientsWithoutKeys: ReadonlyArray<string>;
  /** A trusted client has an `http` redirect URI that is no native app's loopback one (RFC 8252 §7.3). */
  readonly plainHttpRedirect: boolean;
}

/** Everything that keeps a configuration from FAPI 2.0 Security Profile §5.3.2 and §5.4. */
export const fapi2Problems = (facts: Fapi2Facts): ReadonlyArray<string> =>
  Array.getSomes([
    Option.liftPredicate(
      `clients without jwks (only private_key_jwt is allowed): ${facts.clientsWithoutKeys.join(", ")}`,
      () => Array.isReadonlyArrayNonEmpty(facts.clientsWithoutKeys),
    ),
    Option.liftPredicate(
      "an http redirect URI that is not a loopback address",
      () => facts.plainHttpRedirect,
    ),
    Option.liftPredicate(
      "no OidcJwtReplayStore, which DPoP and private_key_jwt need",
      () => !facts.replayStore,
    ),
    Option.liftPredicate(
      "codeExpiresIn over 60 seconds",
      () => facts.codeExpiresIn > FAPI2_CODE_LIFETIME_MS,
    ),
    Option.liftPredicate("requirePKCE: false", () => !facts.requirePKCE),
    Option.liftPredicate("legacyResponseTypes: true", () => facts.legacyResponseTypes),
    Option.liftPredicate("par.required: false", () => !facts.parRequired),
    Option.liftPredicate(
      "a JwtService that signs with none of PS256, ES256 and EdDSA",
      () =>
        !Array.some(facts.idTokenAlgorithms, (alg) =>
          Array.contains(FAPI2_ID_TOKEN_ALGORITHMS, alg),
        ),
    ),
  ]);
