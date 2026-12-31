/**
 * An `OidcProviderService` over in-memory stores and one user, with helpers to
 * register a client and run the authorization-code flow. Test support only,
 * so excluded from the build.
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import type { HttpClient } from "effect/http";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { IdentifierStore, memoryIdentifierStore } from "../Identifier.ts";
import { type JwtAlgorithm, JwtKeyStore, JwtService } from "../Jwt.ts";
import { generatePKCE } from "../oauth/OAuth.ts";
import {
  memoryOidcSessionClientStore,
  OidcLogoutSender,
  OidcSessionClientStore,
} from "../OidcLogout.ts";
import * as OidcProvider from "../OidcProvider.ts";
import {
  memoryJwtKeyStore,
  memoryOidcClientStore,
  memoryOidcCodeStore,
  memoryOidcConsentStore,
  memoryOidcTokenStore,
} from "./MemoryStores.ts";
import { testCryptoLayer } from "./TestCrypto.ts";
import { UserStore } from "../UserStore.ts";
import type * as Types from "../Types.ts";

export const ISSUER = "https://idp.test/api/auth";
export const TOKEN_ENDPOINT = `${ISSUER}/oauth2/token`;
export const USERINFO_ENDPOINT = `${ISSUER}/oauth2/userinfo`;
export const REDIRECT_URI = "https://rp.test/cb";

export const user: Types.User = {
  id: "u1",
  name: "Ada",
  createdAt: DateTime.makeUnsafe(0),
  updatedAt: DateTime.makeUnsafe(0),
  attributes: {},
};

export type Service = typeof OidcProvider.OidcProviderService.Service;

/**
 * The provider, with an `OidcJwtReplayStore` unless `replayStore` is `false`
 * and an `OidcPushedRequestStore` unless `pushedRequests` is, dynamic registration on and `config` merged over the defaults.
 */
export const oidcProvider = (options: OidcProviderOptions = {}): Service =>
  Effect.runSync(makeOidcProvider(options));

interface OidcProviderOptions {
  readonly replayStore?: boolean;
  readonly pushedRequests?: boolean;
  /** The JWS algorithm of the ID tokens; default the `JwtService`'s own. */
  readonly jwtAlgorithm?: JwtAlgorithm;
  readonly config?: Partial<OidcProvider.OidcProviderConfig>;
  readonly http?: Layer.Layer<HttpClient.HttpClient>;
  /** Default an in-memory one; it does nothing without `config.logout`. */
  readonly sessionClients?: typeof OidcSessionClientStore.Service;
  readonly logoutSender?: typeof OidcLogoutSender.Service;
  /** Default an in-memory one. */
  readonly consents?: typeof OidcProvider.OidcConsentStore.Service;
}

/** {@link oidcProvider} as an effect, for a configuration that hashes secrets when built. */
export const makeOidcProvider = (options: OidcProviderOptions = {}) => {
  const stores = Layer.mergeAll(
    Layer.succeed(OidcProvider.OidcClientStore, memoryOidcClientStore()),
    Layer.succeed(OidcProvider.OidcCodeStore, memoryOidcCodeStore()),
    Layer.succeed(OidcProvider.OidcTokenStore, memoryOidcTokenStore()),
    Layer.succeed(OidcProvider.OidcConsentStore, options.consents ?? memoryOidcConsentStore()),
    Layer.succeed(UserStore, {
      get: (id) => Effect.succeed(Option.liftPredicate(user, () => id === user.id)),
    }),
    Layer.succeed(IdentifierStore, memoryIdentifierStore()),
    JwtService.layer({
      issuer: ISSUER,
      ...(options.jwtAlgorithm !== undefined && { algorithm: options.jwtAlgorithm }),
    }).pipe(
      Layer.provide(Layer.merge(Layer.succeed(JwtKeyStore, memoryJwtKeyStore()), testCryptoLayer)),
    ),
    testCryptoLayer,
    options.replayStore === false
      ? Layer.empty
      : Layer.succeed(OidcProvider.OidcJwtReplayStore, OidcProvider.memoryOidcJwtReplayStore()),
    options.pushedRequests === false
      ? Layer.empty
      : Layer.succeed(
          OidcProvider.OidcPushedRequestStore,
          OidcProvider.memoryOidcPushedRequestStore(),
        ),
    options.http ?? Layer.empty,
    Layer.succeed(OidcSessionClientStore, options.sessionClients ?? memoryOidcSessionClientStore()),
    options.logoutSender === undefined
      ? Layer.empty
      : Layer.succeed(OidcLogoutSender, options.logoutSender),
  );
  return OidcProvider.make({
    issuer: ISSUER,
    loginPage: "https://idp.test/login",
    dynamicRegistration: { skipConsent: true },
    ...options.config,
  }).pipe(Effect.provide(stores));
};

/** Register a public client (unless `metadata` says otherwise) for codes and refreshes. */
export const registerClient = (
  service: Service,
  metadata: Partial<OidcProvider.OidcClientMetadata> = {},
) =>
  Effect.runPromise(
    service.registerDynamicClient({
      redirectUris: [REDIRECT_URI],
      tokenEndpointAuthMethod: "none",
      grantTypes: ["authorization_code", "refresh_token"],
      scope: "openid offline_access",
      ...metadata,
    }),
  );

/**
 * Authorize `clientId` with PKCE (`authorize` adds to the request) and hand
 * back the redirect and a token request for its code (`request`, then the
 * call's own fields, add to it), which may be sent more than once.
 */
export const exchangeCode = (
  service: Service,
  clientId: string,
  request: Partial<OidcProvider.OidcTokenRequest>,
  authorize: Partial<OidcProvider.OidcAuthorizeRequest> = {},
) =>
  Effect.gen(function* () {
    const pkce = yield* generatePKCE.pipe(Effect.provide(testCryptoLayer));
    const authorized = yield* service.authorize(user, {
      responseType: "code",
      clientId,
      redirectUri: REDIRECT_URI,
      scope: "openid offline_access",
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: "S256",
      ...authorize,
    });

    const redirect = new URL(authorized.redirectTo);
    const token = (more: Partial<OidcProvider.OidcTokenRequest>) =>
      service.token({
        grantType: "authorization_code",
        code: redirect.searchParams.get("code") ?? "",
        redirectUri: REDIRECT_URI,
        codeVerifier: pkce.codeVerifier,
        clientId,
        ...request,
        ...more,
      });
    return { redirect, token };
  });

/** Exchange a fresh code once, with `request` added to the token request. */
export const exchange = (
  service: Service,
  clientId: string,
  request: Partial<OidcProvider.OidcTokenRequest>,
  authorize: Partial<OidcProvider.OidcAuthorizeRequest> = {},
) => Effect.flatMap(exchangeCode(service, clientId, request, authorize), ({ token }) => token({}));

/** The OAuth error code (or provider message) a refused call fails with, or `succeeded`. */
export const outcome = <A, E>(effect: Effect.Effect<A, E>) =>
  Effect.runPromise(
    Effect.match(effect, {
      onSuccess: () => "succeeded",
      onFailure: (error) =>
        Predicate.hasProperty(error, "error") && Predicate.isString(error.error)
          ? error.error
          : Predicate.hasProperty(error, "message") && Predicate.isString(error.message)
            ? error.message
            : "other",
    }),
  );
