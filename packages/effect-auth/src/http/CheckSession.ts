/**
 * The page a client polls from a hidden iframe to learn whether the browser's
 * session changed (OpenID Connect Session Management §3.2). Internal to the
 * HTTP tier.
 */
import { HttpServerResponse } from "effect/http";
import { escapeHtml } from "./Html.ts";

/**
 * Computes `session_state` again, as `OidcSessionState.ts` made it. A cookie it
 * can't read, as where third-party cookies are blocked, is an `error`: a
 * client told `changed` would ask the provider again, and be told so for ever.
 */
export const SCRIPT =
  '(function(){var name=document.documentElement.getAttribute("data-cookie")+"=";' +
  'addEventListener("message",function(event){var source=event.source,origin=event.origin;' +
  "if(!source||!/^https?:/.test(origin))return;" +
  "function reply(status){source.postMessage(status,origin)}" +
  'var sent=/^(.+) ([0-9a-f]{64})\\.([^ .]+)$/.exec(typeof event.data==="string"?event.data:"");' +
  'var cookie=document.cookie.split("; ").filter(function(c){return c.indexOf(name)===0})[0];' +
  'if(!sent||!cookie)return reply("error");' +
  'crypto.subtle.digest("SHA-256",new TextEncoder().encode(' +
  '[sent[1],origin,cookie.slice(name.length),sent[3]].join(" "))).then(function(hash){' +
  'var hex=Array.from(new Uint8Array(hash),function(b){return("0"+b.toString(16)).slice(-2)}).join("");' +
  'reply(hex===sent[2]?"unchanged":"changed")},function(){reply("error")})})})()';
const SCRIPT_HASH = "sha256-ZOaabPJxIXoYk5TFR+bJuOQo5Sndyy6rU8YrH1QsTqM=";

/** `200` with the page, which reads the browser's state from `cookieName`. Any site may frame it. */
export const checkSessionResponse = (cookieName: string): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.html(
    `<!doctype html><html lang="en" data-cookie="${escapeHtml(cookieName)}"><head>` +
      `<meta charset="utf-8"><title>Session</title><script>${SCRIPT}</script></head></html>`,
  ).pipe(
    HttpServerResponse.setHeaders({
      "content-security-policy": `default-src 'none'; script-src '${SCRIPT_HASH}'; base-uri 'none'`,
      "x-content-type-options": "nosniff",
    }),
  );
