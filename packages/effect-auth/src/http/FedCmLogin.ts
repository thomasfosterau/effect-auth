/**
 * What a FedCM identity provider tells the browser as its user signs in and
 * out: the `Set-Login` status, and the cookie its FedCM endpoints read. The
 * browser calls those from another site's page, so the `SameSite=Lax` session
 * cookie never reaches them.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { HttpEffect, type HttpServerRequest, HttpServerResponse } from "effect/http";
import { OidcProviderService } from "../OidcProvider.ts";
import * as Types from "../Types.ts";
import { withNoStore } from "./CacheControl.ts";
import type { ResolvedCookieConfig } from "./CookieConfig.ts";

/** The session a browser now holds, and how long its cookie should last. */
interface BrowserSession {
  readonly session: Types.Session;
  readonly token: string;
  /** The cookie outlives the browser: what `rememberMe: false` turns off. */
  readonly persistent: boolean;
}

/** Name of the cookie that carries the session to the FedCM endpoints, which alone read it. */
export const fedCmCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_fedcm`;

/** Whether FedCM may sign `session`'s user in elsewhere: never a device's session, or an impersonator's. */
export const isFedCmSession = (session: Types.Session): boolean =>
  Types.sessionCredentialClass(session) === "interactive" && !Types.isImpersonationSession(session);

const fedCmCookieOptions = (cfg: ResolvedCookieConfig) =>
  ({ httpOnly: true, sameSite: "none", secure: true, path: cfg.path }) as const;

const fedCmEnabled = Effect.map(
  Effect.serviceOption(OidcProviderService),
  Option.exists(({ fedCm }) => Option.isSome(fedCm)),
);

const setStatus = (
  response: HttpServerResponse.HttpServerResponse,
  status: "logged-in" | "logged-out",
) => HttpServerResponse.setHeader(response, "set-login", status);

/**
 * `response` with the browser's FedCM sign-in made `login`'s, or ended; as it
 * is when the application is no FedCM identity provider.
 */
export const withFedCmLogin = (
  response: HttpServerResponse.HttpServerResponse,
  cfg: ResolvedCookieConfig,
  login: Option.Option<BrowserSession>,
) =>
  Effect.gen(function* () {
    if (!(yield* fedCmEnabled)) return response;
    const offered = Option.filter(login, ({ session }) => isFedCmSession(session));
    const next = yield* Option.match(offered, {
      onNone: () =>
        HttpServerResponse.setCookie(response, fedCmCookieName(cfg), "", {
          ...fedCmCookieOptions(cfg),
          maxAge: 0,
        }),
      onSome: ({ persistent, session, token }) =>
        HttpServerResponse.setCookie(response, fedCmCookieName(cfg), token, {
          ...fedCmCookieOptions(cfg),
          ...(persistent && { expires: DateTime.toDateUtc(session.expiresAt) }),
        }),
    });

    return withNoStore(setStatus(next, Option.isSome(offered) ? "logged-in" : "logged-out"));
  }).pipe(Effect.orDie);

/** {@link withFedCmLogin} for whatever the handler goes on to answer. */
export const renewFedCmLogin = (
  cfg: ResolvedCookieConfig,
  login: Option.Option<BrowserSession>,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Effect.flatMap(Effect.serviceOption(OidcProviderService), (provider) =>
    HttpEffect.appendPreResponseHandler((_request, response) => {
      const answer = withFedCmLogin(response, cfg, login);
      return Option.match(provider, {
        onNone: () => Effect.succeed(response),
        onSome: (service) => Effect.provideService(answer, OidcProviderService, service),
      });
    }),
  );

/**
 * Tell the browser its user is still signed in, and give it the cookie when it
 * has none for this session, as one signed in before FedCM was turned on. A
 * page can't tell how long the session cookie lasts, so this one ends with the browser.
 */
export const confirmFedCmLogin = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  { session, token }: Pick<BrowserSession, "session" | "token">,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Effect.flatMap(fedCmEnabled, (enabled) => {
    if (!enabled || request.cookies[cfg.name] !== token || !isFedCmSession(session)) {
      return Effect.void;
    }
    return request.cookies[fedCmCookieName(cfg)] === token
      ? HttpEffect.appendPreResponseHandler((_request, response) =>
          Effect.succeed(setStatus(response, "logged-in")),
        )
      : renewFedCmLogin(cfg, Option.some({ session, token, persistent: false }));
  });
