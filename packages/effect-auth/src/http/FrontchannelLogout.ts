/**
 * The page that has the browser tell the clients of a session it ended
 * (OpenID Connect Front-Channel Logout). Internal to the HTTP tier.
 */
import * as Array from "effect/Array";
import { HttpServerResponse } from "effect/http";
import { escapeHtml } from "./Html.ts";

/** Goes on once every client has loaded, or after 5 seconds for one that hangs. */
export const SCRIPT =
  '(function(){var next=document.body.getAttribute("data-next");' +
  "function go(){location.replace(next)}" +
  'addEventListener("load",go);setTimeout(go,5000)})()';
const SCRIPT_HASH = "sha256-qwEFKg19x5oJeKnHw4qviaQk+mZnv/wiX2+RwvxYlA0=";

/** `200` with a page that loads each of `uris` out of sight, then goes on to `next`. */
export const frontchannelLogoutResponse = (
  uris: ReadonlyArray<string>,
  next: string,
): HttpServerResponse.HttpServerResponse => {
  const target = escapeHtml(next);
  const frames = Array.map(
    uris,
    (uri) =>
      `<iframe hidden title="Signing out" sandbox="allow-scripts allow-same-origin allow-forms" src="${escapeHtml(uri)}"></iframe>`,
  ).join("");
  const origins = Array.dedupe(Array.map(uris, (uri) => new URL(uri).origin)).join(" ");
  return HttpServerResponse.html(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Signing out</title>` +
      `<noscript><meta http-equiv="refresh" content="5;url=${target}"></noscript></head>` +
      `<body data-next="${target}"><p>Signing out… <a href="${target}">Continue</a></p>` +
      `${frames}<script>${SCRIPT}</script></body></html>`,
  ).pipe(
    HttpServerResponse.setHeaders({
      "cache-control": "no-store",
      "content-security-policy": `default-src 'none'; script-src '${SCRIPT_HASH}'; frame-src ${origins}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      // The URL holds the `id_token_hint`.
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
    }),
  );
};
