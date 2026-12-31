/**
 * `Cache-Control: no-store` for responses that carry session state: every
 * `Set-Cookie` response `Http.make` serves or `RemoteSession` relays, and every
 * body that hands a credential over. The merge keeps existing directives and
 * appends `no-store`. Internal to the HTTP tier.
 *
 * @module cache-control
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as String from "effect/String";
import * as Option from "effect/Option";
import { HttpEffect, HttpServerRequest, HttpServerResponse } from "effect/http";

/** The directive every session-bearing response carries. */
const NO_STORE = "no-store";

/** Whether a `Cache-Control` value already holds the `no-store` directive. */
const hasNoStore = (value: string): boolean =>
  value.split(",").some((directive) => directive.trim().toLowerCase() === NO_STORE);

/**
 * The `Cache-Control` value to send in place of `existing`: `no-store` when
 * there is none (or it is blank), `existing` when it already has `no-store`, else `existing`
 * with `no-store` appended.
 */
export const mergeNoStore = (existing: Option.Option<string>): string => {
  const trimmed = Option.getOrElse(Option.map(existing, String.trim), () => "");
  if (trimmed === "") return NO_STORE;
  return hasNoStore(trimmed) ? trimmed : `${trimmed}, ${NO_STORE}`;
};

/**
 * `response` with `no-store` merged into its `Cache-Control` when it carries
 * `Set-Cookie`; otherwise `response` itself. Web `Response`s are rebuilt
 * rather than mutated, since a fetched response's headers are immutable.
 */
export const noStoreWithSetCookie = (response: Response): Response => {
  if (Array.isReadonlyArrayEmpty(response.headers.getSetCookie())) return response;
  const existing = response.headers.get("cache-control");
  const merged = mergeNoStore(Option.fromNullishOr(existing));
  if (merged === existing) return response;
  const headers = new Headers(response.headers);
  headers.set("cache-control", merged);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
};

/**
 * `response` with `no-store` merged into its `Cache-Control`: kept as
 * it is when it already has `no-store`, else with `no-store` appended.
 */
export const withNoStore = (
  response: HttpServerResponse.HttpServerResponse,
): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.setHeader(
    response,
    "cache-control",
    mergeNoStore(Option.fromUndefinedOr(response.headers["cache-control"])),
  );

/**
 * Mark the response a handler is about to send `no-store`, whatever it turns
 * out to be: for the bodies that hand a credential over.
 */
export const noStore: Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =
  HttpEffect.appendPreResponseHandler((_request, response) =>
    Effect.succeed(withNoStore(response)),
  );

/**
 * `Referrer-Policy: no-referrer` on whatever the handler answers, for the
 * endpoints that redeem a bearer token taken from an emailed link, so the
 * token never travels on in a `Referer`.
 */
export const noReferrer: Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =
  HttpEffect.appendPreResponseHandler((_request, response) =>
    Effect.succeed(HttpServerResponse.setHeader(response, "referrer-policy", "no-referrer")),
  );
