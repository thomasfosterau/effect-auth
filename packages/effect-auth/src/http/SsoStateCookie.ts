/**
 * The cookie that binds an SSO sign-in's `state` to the browser that began it.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as String from "effect/String";
import { HttpServerRequest, HttpServerResponse } from "effect/http";
import { constantTimeHashEqual } from "../TokenHash.ts";
import type { ResolvedCookieConfig } from "./CookieConfig.ts";
import { digestToken } from "./RequestSession.ts";

/**
 * Name of the pre-login cookie that binds an SSO sign-in to the browser that
 * started it (`<name>_sso_state`).
 */
export const ssoStateCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_sso_state`;

/**
 * Options for the pre-login cookie. The IdP posts the SAML response to the
 * ACS from its own site, a cross-site request, so the cookie is
 * `SameSite=None`, which browsers accept only on a `Secure` cookie: it is
 * `Secure` whatever `cfg.secure` says (browsers treat `http://localhost` as
 * secure).
 */
export const ssoStateCookieOptions = (cfg: ResolvedCookieConfig, maxAge: number) =>
  ({
    httpOnly: true,
    sameSite: "none",
    secure: true,
    path: cfg.path,
    maxAge,
  }) as const;

/** The pre-login cookie the request carries, if any. */
export const readSsoStateCookie = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Option.Option<string> =>
  Option.filter(
    Option.fromUndefinedOr(request.cookies[ssoStateCookieName(cfg)]),
    String.isNonEmpty,
  );

/** Whether the pre-login cookie names exactly `state`, compared in constant time. */
export const ssoStateMatches = (
  cookie: Option.Option<string>,
  state: string,
): Effect.Effect<boolean> =>
  Option.match(cookie, {
    onNone: () => Effect.succeed(false),
    onSome: (value) =>
      Effect.zipWith(digestToken(value), digestToken(state), constantTimeHashEqual),
  });

/** `response` clearing the pre-login cookie: a finished sign-in leaves none behind. */
export const clearSsoStateCookie = (
  response: HttpServerResponse.HttpServerResponse,
  cfg: ResolvedCookieConfig,
) =>
  HttpServerResponse.setCookie(
    response,
    ssoStateCookieName(cfg),
    "",
    ssoStateCookieOptions(cfg, 0),
  ).pipe(Effect.orDie);
