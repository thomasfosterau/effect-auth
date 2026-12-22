/**
 * The page that posts an OAuth authorization response to the client (OAuth 2.0
 * Form Post Response Mode). Internal to the HTTP tier.
 */
import * as Arr from "effect/Array";
import * as R from "effect/Record";
import { HttpServerResponse } from "effect/http";
import type { OidcFormPost } from "../OidcResponseTypes.ts";

/** The page's one script, which its policy admits by hash. */
export const SCRIPT = "document.forms[0].submit()";
const SCRIPT_HASH = "sha256-ePniVEkSivX/c7XWBGafqh8tSpiRrKiqYeqbG7N1TOE=";

const escapeHtml = (text: string): string =>
  text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

/** `200` with a page that posts `form` at once, or on a click without scripts. */
export const formPostResponse = ({
  action,
  fields,
}: OidcFormPost): HttpServerResponse.HttpServerResponse => {
  const inputs = Arr.map(
    R.toEntries(fields),
    ([name, value]) =>
      `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`,
  ).join("");
  return HttpServerResponse.html(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Continue</title></head>` +
      `<body><form method="post" action="${escapeHtml(action)}">${inputs}` +
      `<noscript><button>Continue</button></noscript></form><script>${SCRIPT}</script></body></html>`,
  ).pipe(
    HttpServerResponse.setHeaders({
      "cache-control": "no-store",
      // No `form-action`: browsers hold it against the client's own redirect too.
      "content-security-policy": `default-src 'none'; script-src '${SCRIPT_HASH}'; base-uri 'none'; frame-ancestors 'none'`,
      // The URL holds the request; the client may still check the `Origin`.
      "referrer-policy": "strict-origin",
      "x-content-type-options": "nosniff",
    }),
  );
};
