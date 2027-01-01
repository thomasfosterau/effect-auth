/**
 * What `Http.make` configures for the group layers, as references an app that mounts them itself can provide.
 *
 * @internal
 */
import * as Context from "effect/Context";
import * as Option from "effect/Option";
import {
  BAN_ATTRIBUTES,
  IDENTITY_VERIFICATION_ATTRIBUTE,
  PASSWORD_COMPROMISED_ATTRIBUTE,
} from "../User.ts";

/**
 * The attribute keys a user's `users` resource leaves out by default: the ban
 * state (`banned`, `banReason`, `banExpires`) and the SCIM provisioning keys
 * (`scimUserName`, `scimExternalId`, `scimDeactivated`), the breached-password
 * mark (`passwordCompromised`) and the identity verification under way
 * (`identityVerification`). Server-side state the
 * account holder has no use for, which an admin reads through `/admin/users`
 * and `/user-bans`. `isAnonymous` and `role` stay visible: the client and the
 * browser `Ladder` read them.
 *
 * @since 0.9.0
 * @category constants
 */
export const CLIENT_HIDDEN_ATTRIBUTES: ReadonlyArray<string> = [
  ...BAN_ATTRIBUTES,
  PASSWORD_COMPROMISED_ATTRIBUTE,
  IDENTITY_VERIFICATION_ATTRIBUTE,
  "scimUserName",
  "scimExternalId",
  "scimDeactivated",
];

/**
 * The attribute keys every `users` resource and user view this tier answers
 * with leaves out, except on the admin endpoints. `Http.make` provides
 * {@link AuthWebHandlerOptions.clientHiddenAttributes} here per request; the
 * exported group layers, served some other way, read the default,
 * {@link CLIENT_HIDDEN_ATTRIBUTES}.
 *
 * @since 0.9.0
 * @category services
 */
export const ClientHiddenAttributes: Context.Reference<ReadonlyArray<string>> = Context.Reference<
  ReadonlyArray<string>
>("@effect-auth/http/ClientHiddenAttributes", { defaultValue: () => CLIENT_HIDDEN_ATTRIBUTES });

/**
 * The API-key attributes that carry authority: what a key may do
 * (`permissions`), how often (`rateLimit`) and how many times (`remaining`).
 *
 * @since 0.13.0
 * @category models
 */
export type ApiKeyAuthorityAttribute = "permissions" | "remaining" | "rateLimit";

/**
 * Every {@link ApiKeyAuthorityAttribute}: pass it as
 * {@link AuthWebHandlerOptions.apiKeyClientAttributes} to let a key's owner
 * set all three.
 *
 * @since 0.13.0
 * @category constants
 */
export const API_KEY_AUTHORITY_ATTRIBUTES: ReadonlyArray<ApiKeyAuthorityAttribute> = [
  "permissions",
  "remaining",
  "rateLimit",
];

/**
 * A `Clear-Site-Data` directive
 * ([W3C Clear Site Data](https://www.w3.org/TR/clear-site-data/)).
 *
 * @since 0.13.0
 * @category models
 */
export type ClearSiteDataDirective =
  | "cache"
  | "cookies"
  | "storage"
  | "executionContexts"
  | "clientHints"
  | "*";

/**
 * What signing out (`DELETE /sessions/current`) asks the browser to clear by
 * default: its HTTP cache, cookies and storage, so authenticated pages and
 * client-side data do not outlive the session on a shared device.
 *
 * @since 0.13.0
 * @category constants
 */
export const DEFAULT_SIGN_OUT_CLEAR_SITE_DATA: ReadonlyArray<ClearSiteDataDirective> = [
  "cache",
  "cookies",
  "storage",
];

/**
 * The `Clear-Site-Data` directives signing out sends. `Http.make` provides
 * {@link AuthWebHandlerOptions.signOutClearSiteData} here per request; the
 * exported group layers, served some other way, read the default,
 * {@link DEFAULT_SIGN_OUT_CLEAR_SITE_DATA}.
 *
 * @since 0.13.0
 * @category services
 */
export const SignOutClearSiteData: Context.Reference<ReadonlyArray<ClearSiteDataDirective>> =
  Context.Reference<ReadonlyArray<ClearSiteDataDirective>>(
    "@effect-auth/http/SignOutClearSiteData",
    { defaultValue: () => DEFAULT_SIGN_OUT_CLEAR_SITE_DATA },
  );

/**
 * The attribute keys `POST /users` accepts, read where the `users` group layer
 * is built: {@link AuthWebHandlerOptions.signUpAttributes}. Default none.
 *
 * @since 0.21.0
 * @category services
 */
export const SignUpAttributes: Context.Reference<ReadonlyArray<string>> = Context.Reference<
  ReadonlyArray<string>
>("@effect-auth/http/SignUpAttributes", { defaultValue: () => [] });

/**
 * Where the SAML endpoints send the browser, read where the `auth` group layer
 * is built: {@link AuthWebHandlerOptions.sso}. Default `"/"` for everything.
 *
 * @since 0.21.0
 * @category services
 */
export const SsoRedirect: Context.Reference<SsoRedirectConfig> =
  Context.Reference<SsoRedirectConfig>("@effect-auth/http/SsoRedirect", {
    defaultValue: () => ({}),
  });

/**
 * The `Cache-Control` of the public documents (JWKS, discovery), read where the
 * `auth` group layer is built:
 * {@link AuthWebHandlerOptions.publicDocumentCacheControl}. Default none.
 *
 * @since 0.21.0
 * @category services
 */
export const PublicDocumentCacheControl: Context.Reference<Option.Option<string>> =
  Context.Reference<Option.Option<string>>("@effect-auth/http/PublicDocumentCacheControl", {
    defaultValue: () => Option.none(),
  });

/**
 * The {@link ApiKeyAuthorityAttribute}s a key's owner may set through
 * `POST /api-keys` and `PATCH /api-keys/:id`. `Http.make` provides
 * {@link AuthWebHandlerOptions.apiKeyClientAttributes} here per request; the
 * exported group layers, served some other way, read the default: none.
 *
 * @since 0.13.0
 * @category services
 */
export const ApiKeyClientAttributes: Context.Reference<ReadonlyArray<ApiKeyAuthorityAttribute>> =
  Context.Reference<ReadonlyArray<ApiKeyAuthorityAttribute>>(
    "@effect-auth/http/ApiKeyClientAttributes",
    { defaultValue: () => [] },
  );

/**
 * Where the SAML assertion consumer service and single logout endpoint send
 * the browser once they have judged the IdP's message. Both are top-level
 * navigations, so they answer
 * with a `303` redirect, never a body.
 */
export interface SsoRedirectConfig {
  /** Where a signed-in browser goes: an absolute URL or a root-relative path. Default `"/"`. */
  readonly redirectTo?: string;
  /**
   * Where a refused response sends the browser, with an `error` query
   * parameter: `access_denied` (the response was refused),
   * `temporarily_unavailable` (rate limited) or `server_error`. Default
   * {@link redirectTo}.
   */
  readonly errorRedirectTo?: string;
  /**
   * Where a sign-in that needs a second factor sends the browser, with no
   * session cookie. The challenge rides in the URL fragment, which the browser
   * never sends to a server or in a `Referer`: `#second_factor=<token>&expires_at=<ms>`.
   * Redeem the token with a code at `POST /second-factor-challenges/verifications`
   * (the client's second-factor continuation). Default {@link redirectTo}.
   */
  readonly secondFactorRedirectTo?: string;
  /**
   * Where the browser goes once the IdP has answered a logout this
   * application started (`SsoService.samlLogout`). Default {@link redirectTo}.
   *
   * @since 0.20.0
   */
  readonly logoutRedirectTo?: string;
}

/**
 * `Http.make`'s `deviceBoundSessions`, as its handlers read it: the path the
 * browser registers at (the mount prefix included) and the bound cookie's
 * lifetime in seconds. `None` when it is off.
 */
export interface DeviceBoundSessionsSettings {
  readonly path: string;
  readonly boundCookieMaxAge: number;
  /** Under `required`, the registration window in milliseconds. */
  readonly required: Option.Option<number>;
}

export const DeviceBoundSessions: Context.Reference<Option.Option<DeviceBoundSessionsSettings>> =
  Context.Reference<Option.Option<DeviceBoundSessionsSettings>>(
    "@effect-auth/http/DeviceBoundSessions",
    { defaultValue: () => Option.none() },
  );
