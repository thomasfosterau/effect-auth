/**
 * `Cache-Control: no-store` for responses that carry session state: every
 * `Set-Cookie` response `Http.make` serves or `RemoteSession` relays, and every
 * body that hands a credential over. The merge keeps existing directives and
 * appends `no-store`. Internal to the HTTP tier.
 *
 * @module cache-control
 */
import * as Arr from "effect/Array";
import * as Str from "effect/String";
import * as Option from "effect/Option";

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
  const trimmed = Option.getOrElse(Option.map(existing, Str.trim), () => "");
  if (trimmed === "") return NO_STORE;
  return hasNoStore(trimmed) ? trimmed : `${trimmed}, ${NO_STORE}`;
};

/**
 * `response` with `no-store` merged into its `Cache-Control` when it carries
 * `Set-Cookie`; otherwise `response` itself. Web `Response`s are rebuilt
 * rather than mutated, since a fetched response's headers are immutable.
 */
export const noStoreWithSetCookie = (response: Response): Response => {
  if (Arr.isReadonlyArrayEmpty(response.headers.getSetCookie())) return response;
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
