/**
 * SSO connections and the start of an SSO sign-in.
 *
 * @internal
 */
import * as Clock from "effect/Clock";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import type { AuthError } from "../../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import { noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import {
  type RegisterProviderInput,
  type RegisterSamlProviderInput,
  samlCertificateWarnings,
  type SsoError,
  type SsoProvider,
  type SsoSignInSelector,
} from "../../Sso.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import { detailedBadRequestFor, internalServerError } from "../Failures.ts";
import { HttpCookieConfig, setResponseCookie } from "../CookieConfig.ts";
import { requireAdminCaller } from "../AdminCaller.ts";
import { resolveSso } from "../OptionalServices.ts";
import { ssoStateCookieName, ssoStateCookieOptions } from "../SsoStateCookie.ts";

/** How long the pre-login cookie lives: as long as the SAML request and OAuth state do. */
const SSO_STATE_COOKIE_MAX_AGE_SECONDS = 10 * 60;

/**
 * The fields of a SAML connection that its registration and its stored record
 * share, each optional one left out when absent.
 */
const samlConnection = <Algorithm extends string>(part: {
  readonly domain: string;
  readonly entityId: string;
  readonly ssoUrl: string;
  readonly idpCertificates: ReadonlyArray<string>;
  readonly spEntityId: string;
  readonly acsUrl: string;
  readonly sloUrl?: string;
  readonly spSloUrl?: string;
  readonly signatureAlgorithms?: ReadonlyArray<Algorithm>;
  readonly wantAssertionsSigned?: boolean;
  readonly wantAuthnResponseSigned?: boolean;
  readonly forceAuthn?: boolean;
}) => ({
  protocol: "saml" as const,
  domain: part.domain,
  entityId: part.entityId,
  ssoUrl: part.ssoUrl,
  idpCertificates: part.idpCertificates,
  spEntityId: part.spEntityId,
  acsUrl: part.acsUrl,
  ...(part.sloUrl !== undefined && { sloUrl: part.sloUrl }),
  ...(part.spSloUrl !== undefined && { spSloUrl: part.spSloUrl }),
  ...(part.signatureAlgorithms !== undefined && { signatureAlgorithms: part.signatureAlgorithms }),
  ...(part.wantAssertionsSigned !== undefined && {
    wantAssertionsSigned: part.wantAssertionsSigned,
  }),
  ...(part.wantAuthnResponseSigned !== undefined && {
    wantAuthnResponseSigned: part.wantAuthnResponseSigned,
  }),
  ...(part.forceAuthn !== undefined && { forceAuthn: part.forceAuthn }),
});

/**
 * The attributes of an SSO connection's `sso-providers` resource, one arm of
 * the `protocol` union at a time. Neither arm carries a secret: the OIDC arm
 * drops `clientSecret`, and both drop the registrar's `userId`.
 */
const ssoProviderAttributes = (
  ssoProvider: SsoProvider,
  now: number,
): R.SsoProvider["attributes"] =>
  ssoProvider.protocol === "saml"
    ? {
        ...samlConnection(ssoProvider),
        certificateWarnings: samlCertificateWarnings(ssoProvider, now),
        createdAt: DateTime.toEpochMillis(ssoProvider.createdAt),
      }
    : {
        issuer: ssoProvider.issuer,
        domain: ssoProvider.domain,
        protocol: ssoProvider.protocol,
        clientId: ssoProvider.clientId,
        redirectUri: ssoProvider.redirectUri,
        authorizationEndpoint: ssoProvider.authorizationEndpoint,
        tokenEndpoint: ssoProvider.tokenEndpoint,
        ...(ssoProvider.userInfoEndpoint !== undefined && {
          userInfoEndpoint: ssoProvider.userInfoEndpoint,
        }),
        ...(ssoProvider.jwksEndpoint !== undefined && { jwksEndpoint: ssoProvider.jwksEndpoint }),
        scopes: ssoProvider.scopes,
        createdAt: DateTime.toEpochMillis(ssoProvider.createdAt),
      };

/** The `sso-providers` resource of a connection, its `organizationId` as a relationship. */
const ssoProviderResource = (provider: SsoProvider, now: number): R.SsoProvider =>
  R.SsoProvider.make({
    id: provider.id,
    attributes: ssoProviderAttributes(provider, now),
    relationships: {
      organization: {
        data:
          provider.organizationId === undefined
            ? null
            : R.Organization.ref(provider.organizationId),
      },
    },
  });

/** A SAML registration document's attributes, as the SSO service's input. */
const samlRegistration = (
  part: S.SsoRegisterSamlAttributes,
  organizationId?: string,
): RegisterSamlProviderInput => ({
  ...samlConnection(definedKeys(part)),
  ...(organizationId !== undefined && { organizationId }),
});

/** An OIDC registration document's attributes, as the SSO service's input. */
const oidcRegistration = (
  part: S.SsoRegisterOidcAttributes,
  organizationId?: string,
): RegisterProviderInput => ({
  issuer: part.issuer,
  domain: part.domain,
  clientId: part.clientId,
  clientSecret: part.clientSecret,
  redirectUri: part.redirectUri,
  ...(part.discover !== undefined && { discover: part.discover }),
  ...(part.authorizationEndpoint !== undefined && {
    authorizationEndpoint: part.authorizationEndpoint,
  }),
  ...(part.tokenEndpoint !== undefined && { tokenEndpoint: part.tokenEndpoint }),
  ...(part.userInfoEndpoint !== undefined && { userInfoEndpoint: part.userInfoEndpoint }),
  ...(part.jwksEndpoint !== undefined && { jwksEndpoint: part.jwksEndpoint }),
  ...(part.scopes !== undefined && { scopes: part.scopes }),
  ...(part.usePKCE !== undefined && { usePKCE: part.usePKCE }),
  ...(part.requireEmailVerified !== undefined && {
    requireEmailVerified: part.requireEmailVerified,
  }),
  ...(organizationId !== undefined && { organizationId }),
});

/** A sign-in document's selector (`email`, `domain` or `providerId`), as the SSO service's. */
const ssoSelector = (part: S.SsoSignInPayload): SsoSignInSelector => ({
  ...(part.email !== undefined && { email: part.email }),
  ...(part.domain !== undefined && { domain: part.domain }),
  ...(part.providerId !== undefined && { providerId: part.providerId }),
});

/** An SSO call's failures: a refusal is `400`, a store failure `500`. */
const asSsoRequest = <A, R>(
  self: Effect.Effect<A, SsoError | AuthError, R>,
): Effect.Effect<A, S.BadRequest | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    SsoError: detailedBadRequestFor,
    AuthError: (error) => internalServerError(error),
  });

/**
 * Layer implementing the `sso-providers` group: register, rotate or remove an
 * enterprise SSO connection (see `ssoProvidersGroup` in `HttpApi.ts`).
 */
export const ssoProvidersGroupLayer = HttpApiBuilder.group(AuthApi, "sso-providers", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const user = yield* requireAdminCaller(request, cfg);
          const sso = yield* resolveSso;
          // The attributes are a union discriminated on `protocol`; without one
          // they are an OIDC registration.
          const attributes = payload.data.attributes;
          const organizationId = payload.data.relationships?.organization?.data?.id;
          const provider =
            attributes.protocol === "saml"
              ? yield* asSsoRequest(
                  sso.service.registerSamlProvider(
                    user.id,
                    samlRegistration(attributes, organizationId),
                  ),
                )
              : yield* asSsoRequest(
                  sso.service.registerProvider(
                    user.id,
                    oidcRegistration(attributes, organizationId),
                  ),
                );

          return Handlers.data(ssoProviderResource(provider, yield* Clock.currentTimeMillis));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          yield* requireAdminCaller(request, cfg);
          const sso = yield* resolveSso;
          const provider = yield* asSsoRequest(
            sso.service.updateProvider(params.id, definedKeys(payload.data.attributes)),
          );

          return Handlers.data(ssoProviderResource(provider, yield* Clock.currentTimeMillis));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          yield* requireAdminCaller(request, cfg);
          const sso = yield* resolveSso;
          yield* asSsoRequest(sso.service.deleteProvider(params.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);

/**
 * Layer implementing the `sso-authorizations` group: start an SSO sign-in
 * (see `ssoAuthorizationsGroup` in `HttpApi.ts`).
 *
 * The answer sets the pre-login cookie (`<name>_sso_state`, `HttpOnly`,
 * `SameSite=None; Secure`, ten minutes) holding the round-trip state, which
 * `POST /sso/callback` and the SAML ACS require: a sign-in finishes only in
 * the browser that started it. Pass the same `config` as `authGroupLayer`'s,
 * so both name the same cookie.
 */
export const ssoAuthorizationsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "sso-authorizations",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers.handle("create", ({ payload }) =>
        Effect.gen(function* () {
          const sso = yield* resolveSso;
          // The single-use callback state is this caller's alone: a cached
          // answer would hand it to the next caller.
          yield* noStore;
          const result = yield* asSsoRequest(
            sso.service.signIn(ssoSelector(payload.data.attributes)),
          );
          yield* setResponseCookie(
            ssoStateCookieName(cfg),
            result.state,
            ssoStateCookieOptions(cfg, SSO_STATE_COOKIE_MAX_AGE_SECONDS),
          );

          return Handlers.data(
            R.SsoAuthorization.make({ id: result.state, attributes: { url: result.url } }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
    }),
);
