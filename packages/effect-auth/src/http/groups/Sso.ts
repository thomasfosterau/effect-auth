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
const samlConnection = <Algorithm extends string>(p: {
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
  domain: p.domain,
  entityId: p.entityId,
  ssoUrl: p.ssoUrl,
  idpCertificates: p.idpCertificates,
  spEntityId: p.spEntityId,
  acsUrl: p.acsUrl,
  ...(p.sloUrl !== undefined && { sloUrl: p.sloUrl }),
  ...(p.spSloUrl !== undefined && { spSloUrl: p.spSloUrl }),
  ...(p.signatureAlgorithms !== undefined && { signatureAlgorithms: p.signatureAlgorithms }),
  ...(p.wantAssertionsSigned !== undefined && { wantAssertionsSigned: p.wantAssertionsSigned }),
  ...(p.wantAuthnResponseSigned !== undefined && {
    wantAuthnResponseSigned: p.wantAuthnResponseSigned,
  }),
  ...(p.forceAuthn !== undefined && { forceAuthn: p.forceAuthn }),
});

/**
 * The attributes of an SSO connection's `sso-providers` resource, one arm of
 * the `protocol` union at a time. Neither arm carries a secret: the OIDC arm
 * drops `clientSecret`, and both drop the registrar's `userId`.
 */
const ssoProviderAttributes = (p: SsoProvider, now: number): R.SsoProvider["attributes"] =>
  p.protocol === "saml"
    ? {
        ...samlConnection(p),
        certificateWarnings: samlCertificateWarnings(p, now),
        createdAt: DateTime.toEpochMillis(p.createdAt),
      }
    : {
        issuer: p.issuer,
        domain: p.domain,
        protocol: p.protocol,
        clientId: p.clientId,
        redirectUri: p.redirectUri,
        authorizationEndpoint: p.authorizationEndpoint,
        tokenEndpoint: p.tokenEndpoint,
        ...(p.userInfoEndpoint !== undefined && { userInfoEndpoint: p.userInfoEndpoint }),
        ...(p.jwksEndpoint !== undefined && { jwksEndpoint: p.jwksEndpoint }),
        scopes: p.scopes,
        createdAt: DateTime.toEpochMillis(p.createdAt),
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
  p: S.SsoRegisterSamlAttributes,
  organizationId?: string,
): RegisterSamlProviderInput => ({
  ...samlConnection(definedKeys(p)),
  ...(organizationId !== undefined && { organizationId }),
});

/** An OIDC registration document's attributes, as the SSO service's input. */
const oidcRegistration = (
  p: S.SsoRegisterOidcAttributes,
  organizationId?: string,
): RegisterProviderInput => ({
  issuer: p.issuer,
  domain: p.domain,
  clientId: p.clientId,
  clientSecret: p.clientSecret,
  redirectUri: p.redirectUri,
  ...(p.discover !== undefined && { discover: p.discover }),
  ...(p.authorizationEndpoint !== undefined && {
    authorizationEndpoint: p.authorizationEndpoint,
  }),
  ...(p.tokenEndpoint !== undefined && { tokenEndpoint: p.tokenEndpoint }),
  ...(p.userInfoEndpoint !== undefined && { userInfoEndpoint: p.userInfoEndpoint }),
  ...(p.jwksEndpoint !== undefined && { jwksEndpoint: p.jwksEndpoint }),
  ...(p.scopes !== undefined && { scopes: p.scopes }),
  ...(p.usePKCE !== undefined && { usePKCE: p.usePKCE }),
  ...(p.requireEmailVerified !== undefined && { requireEmailVerified: p.requireEmailVerified }),
  ...(organizationId !== undefined && { organizationId }),
});

/** A sign-in document's selector (`email`, `domain` or `providerId`), as the SSO service's. */
const ssoSelector = (p: S.SsoSignInPayload): SsoSignInSelector => ({
  ...(p.email !== undefined && { email: p.email }),
  ...(p.domain !== undefined && { domain: p.domain }),
  ...(p.providerId !== undefined && { providerId: p.providerId }),
});

/** An SSO call's failures: a refusal is `400`, a store failure `500`. */
const asSsoRequest = <A, R>(
  self: Effect.Effect<A, SsoError | AuthError, R>,
): Effect.Effect<A, S.BadRequest | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    SsoError: detailedBadRequestFor,
    AuthError: (e) => internalServerError(e),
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
