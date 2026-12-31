/**
 * The two protocols that reach a client through the user's browser:
 * Front-Channel Logout and Session Management, over the HTTP handler.
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { it } from "@effect/vitest";
import { Digest } from "effect/crypto";
import { Base64 } from "effect/encoding";
import { HttpServerResponse } from "effect/http";
import { describe, expect } from "vite-plus/test";
import { makeCookieJarFetch, makeServerFixture } from "../client/testing/fixture.ts";
import type { OidcProviderConfig, TrustedOidcClient } from "../OidcProvider.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { checkSessionResponse, SCRIPT as CHECK_SCRIPT } from "./CheckSession.ts";
import { frontchannelLogoutResponse, SCRIPT as LOGOUT_SCRIPT } from "./FrontchannelLogout.ts";

const ISSUER = "https://op.test";
const LOGGED_OUT = "https://rp.test/logged-out";
const STATE_COOKIE = /_browser_state=([^;]+)/;

const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const client = (clientId: string, more: Partial<TrustedOidcClient> = {}): TrustedOidcClient => ({
  clientId,
  name: clientId,
  redirectUris: [`https://${clientId}.test/cb`],
  postLogoutRedirectUris: [LOGGED_OUT],
  responseTypes: ["code", "id_token"],
  ...more,
});

const CLIENTS = [
  client("rp", {
    frontchannelLogoutUri: "https://rp.test/logout?a=1&b=2",
    frontchannelLogoutSessionRequired: true,
  }),
  client("second", { frontchannelLogoutUri: "https://second.test/logout" }),
  client("deaf"),
];

const setup = (config: Partial<OidcProviderConfig> = {}) => {
  const server = makeServerFixture({
    oidcProvider: {
      issuer: ISSUER,
      loginPage: `${ISSUER}/login`,
      consentPage: `${ISSUER}/consent`,
      trustedClients: CLIENTS,
      legacyResponseTypes: true,
      formPostResponseMode: true,
      sessionManagement: true,
      logout: { page: `${ISSUER}/logout`, frontchannel: true },
      ...config,
    },
  });
  const browser = makeCookieJarFetch(server.handler);
  const get = (path: string) => Effect.promise(() => browser(`${ISSUER}${path}`));
  const postJson = (path: string, body: Schema.Json, contentType = "application/vnd.api+json") =>
    Effect.promise(() =>
      browser(`${ISSUER}${path}`, {
        method: "POST",
        headers: { "content-type": contentType },
        body: toJson(body),
      }),
    );
  const signUp = postJson("/users", {
    data: {
      type: "users",
      attributes: { email: "ada@example.com", password: "password-123-strong" },
    },
  });
  /** The answer to an authorization request of `clientId`'s. */
  const authorize = (clientId: string, more: Record<string, string> = {}) =>
    get(
      `/oauth2/authorize?${new URLSearchParams({
        response_type: "id_token",
        client_id: clientId,
        redirect_uri: `https://${clientId}.test/cb`,
        scope: "openid",
        nonce: "n",
        ...more,
      })}`,
    );
  const idToken = (clientId: string) =>
    Effect.map(authorize(clientId), (answer) => fragmentOf(answer).get("id_token") ?? "");
  return { authorize, browser, get, idToken, postJson, signUp };
};

const locationOf = (answer: Response) => answer.headers.get("location") ?? "";
const fragmentOf = (answer: Response) =>
  new URLSearchParams(new URL(locationOf(answer)).hash.slice(1));
const textOf = (answer: Response) => Effect.promise(() => answer.text());
const stateCookieOf = (answer: Response) =>
  STATE_COOKIE.exec(answer.headers.get("set-cookie") ?? "")?.[1];

const claimsOf = (jwt: string) =>
  Schema.decodeEffect(
    Schema.fromJsonString(Schema.Struct({ iss: Schema.String, sid: Schema.String })),
  )(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString());

/** The `src` of every iframe on a page, as the browser reads it. */
const framesOf = (page: string) =>
  Array.map(Array.fromIterable(page.matchAll(/<iframe [^>]*src="([^"]*)"/g)), ([, src = ""]) =>
    src.replaceAll("&amp;", "&"),
  );

describe("Front-Channel Logout", () => {
  it.live("loads each client of the session as a client's logout ends it", () =>
    Effect.gen(function* () {
      const { get, idToken, signUp } = setup();
      yield* signUp;
      const hint = yield* idToken("rp");
      yield* idToken("second");
      yield* idToken("deaf");

      const answer = yield* get(
        `/oauth2/end-session?${new URLSearchParams({
          id_token_hint: hint,
          post_logout_redirect_uri: LOGGED_OUT,
          state: `"><script>`,
        })}`,
      );

      expect(answer.status).toBe(200);
      expect(answer.headers.get("cache-control")).toContain("no-store");
      expect(answer.headers.get("referrer-policy")).toBe("no-referrer");
      expect(answer.headers.get("content-security-policy")).toContain(
        "frame-src https://rp.test https://second.test;",
      );
      const page = yield* textOf(answer);
      const { sid } = yield* claimsOf(hint);
      expect(framesOf(page).toSorted()).toEqual([
        `https://rp.test/logout?a=1&b=2&iss=${encodeURIComponent(ISSUER)}&sid=${sid}`,
        "https://second.test/logout",
      ]);
      expect(page).toContain(`data-next="${LOGGED_OUT}?state=%22%3E%3Cscript%3E"`);
      expect((yield* get("/sessions/current")).status).toBe(401);

      // The records went with the session.
      const again = yield* get(`/oauth2/end-session?id_token_hint=${hint}`);
      expect(again.status).toBe(302);
    }),
  );

  it.live("ends the session when the logout page confirms, only for the app itself", () =>
    Effect.gen(function* () {
      const { browser, get, idToken, signUp } = setup();
      yield* signUp;
      yield* idToken("second");
      const confirm = (headers: Record<string, string>) =>
        Effect.promise(() =>
          browser(`${ISSUER}/oauth2/end-session/confirm`, { method: "POST", headers }),
        );

      const forged = yield* confirm({
        origin: "https://evil.test",
        "sec-fetch-site": "cross-site",
      });
      expect(forged.status).toBe(403);
      expect((yield* get("/sessions/current")).status).toBe(200);

      const page = yield* textOf(yield* confirm({}));
      expect(framesOf(page)).toEqual(["https://second.test/logout"]);
      expect(page).toContain(`data-next="${ISSUER}/logout?status=signed_out"`);
      expect((yield* get("/sessions/current")).status).toBe(401);

      const signedOut = yield* confirm({});
      expect(signedOut.status).toBe(303);
      expect(locationOf(signedOut)).toBe(`${ISSUER}/logout?status=signed_out`);
    }),
  );

  it.live("is off, and unannounced, by default", () =>
    Effect.gen(function* () {
      const { get, idToken, signUp } = setup({ logout: { page: `${ISSUER}/logout` } });
      yield* signUp;
      const hint = yield* idToken("rp");
      expect((yield* get(`/oauth2/end-session?id_token_hint=${hint}`)).status).toBe(302);
      const metadata = (config?: Partial<OidcProviderConfig>) =>
        Effect.flatMap(setup(config).get("/.well-known/openid-configuration"), textOf);
      expect(yield* metadata({ logout: { page: "https://op.test/logout" } })).not.toContain(
        "frontchannel",
      );
      const on = yield* metadata();
      expect(on).toContain(`"frontchannel_logout_supported":true`);
      expect(on).toContain(`"frontchannel_logout_session_supported":true`);
    }),
  );
});

type Listener = (event: {
  readonly data: unknown;
  readonly origin: string;
  readonly source: { readonly postMessage: (status: string, origin: string) => void };
}) => void;

const stateCookie = (value: string) => `other=1; s_browser_state=${value}`;

/** What the iframe's page, with `cookie`, answers `data` from `origin`; `None` for silence. */
const check = (cookie: string, data: Schema.Json, origin = "https://rp.test") =>
  Effect.promise(async () => {
    const listeners: Array<Listener> = [];
    const page = { cookie, documentElement: { getAttribute: () => "s_browser_state" } };
    // oxlint-disable-next-line typescript/no-implied-eval -- runs the page's own script as a browser would
    new Function("document", "addEventListener", CHECK_SCRIPT)(
      page,
      (_type: string, listener: Listener) => listeners.push(listener),
    );
    const answers: Array<string> = [];
    const source = { postMessage: (status: string) => void answers.push(status) };
    listeners.forEach((listener) => listener({ data, origin, source }));
    await new Promise((resolve) => setTimeout(resolve, 20));
    return Array.head(answers);
  });

describe("Session Management", () => {
  it.live("binds session_state to the browser's state, which sign-out changes", () =>
    Effect.gen(function* () {
      const { authorize, browser, signUp } = setup();
      const state = stateCookieOf(yield* signUp) ?? "";
      const sessionState = fragmentOf(yield* authorize("rp")).get("session_state") ?? "";
      expect(sessionState).toMatch(/^[0-9a-f]{64}\.\S+$/);
      const message = `rp ${sessionState}`;

      expect(yield* check(stateCookie(state), message)).toEqual(Option.some("unchanged"));
      expect(yield* check(stateCookie(state), message, "https://evil.test")).toEqual(
        Option.some("changed"),
      );
      expect(yield* check(stateCookie(state), `second ${sessionState}`)).toEqual(
        Option.some("changed"),
      );

      const signedOut = yield* Effect.promise(() =>
        browser(`${ISSUER}/sessions/current`, { method: "DELETE" }),
      );
      const after = stateCookieOf(signedOut) ?? "";
      expect(after).not.toBe("");
      expect(yield* check(stateCookie(after), message)).toEqual(Option.some("changed"));

      // Never `changed` for what it can't judge: a client would ask again for ever.
      const unjudged = yield* Effect.forEach(
        [
          check("", message),
          check(stateCookie(state), "rp"),
          check(stateCookie(state), { client: "rp" }),
          check(stateCookie(state), `rp ${sessionState} x`),
        ],
        (answer) => answer,
        { concurrency: 1 },
      );
      expect(unjudged).toEqual(Array.replicate(Option.some("error"), 4));
      expect(yield* check(stateCookie(state), message, "null")).toEqual(Option.none());
    }),
  );

  it.live("adds session_state in every response mode, to errors and after consent", () =>
    Effect.gen(function* () {
      const { authorize, postJson, signUp } = setup({
        trustedClients: [client("rp", { skipConsent: false })],
        requirePKCE: false,
      });
      const code = { response_type: "code" };
      // Nobody signed in: the browser gets its state here.
      const anonymous = yield* authorize("rp", { ...code, prompt: "none" });
      expect(stateCookieOf(anonymous)).toBeDefined();
      const refused = new URL(locationOf(anonymous)).searchParams;
      expect(refused.get("error")).toBe("login_required");
      expect(refused.get("session_state")).toMatch(/^\S+\.\S+$/);

      yield* signUp;
      const consentPage = new URL(locationOf(yield* authorize("rp", code)));
      expect(consentPage.searchParams.has("session_state")).toBe(false);
      const consented = yield* postJson(
        "/oauth2/consent",
        { consentCode: consentPage.searchParams.get("consent_code"), accept: true },
        "application/json",
      );
      expect(yield* textOf(consented)).toMatch(/code=[^"]*session_state=/);

      const posted = yield* authorize("rp", { ...code, response_mode: "form_post" });
      expect(yield* textOf(posted)).toMatch(/name="session_state" value="[0-9a-f]{64}\./);
    }),
  );

  it.live("serves the iframe to any site, and nothing at all when it is off", () =>
    Effect.gen(function* () {
      const { get } = setup();
      const frame = yield* get("/oauth2/check-session");
      expect(frame.status).toBe(200);
      expect(frame.headers.get("x-frame-options")).toBeNull();
      expect(frame.headers.get("content-security-policy")).not.toContain("frame-ancestors");
      expect(yield* textOf(yield* get("/.well-known/openid-configuration"))).toContain(
        `"check_session_iframe":"${ISSUER}/oauth2/check-session"`,
      );

      const off = setup({ sessionManagement: false });
      const signedUp = yield* off.signUp;
      expect(stateCookieOf(signedUp)).toBeUndefined();
      expect(fragmentOf(yield* off.authorize("rp")).has("session_state")).toBe(false);
      expect((yield* off.get("/oauth2/check-session")).status).toBe(404);
      expect(yield* textOf(yield* off.get("/.well-known/openid-configuration"))).not.toContain(
        "check_session_iframe",
      );
    }),
  );
});

it.effect("each page's policy admits its own script", () =>
  Effect.gen(function* () {
    const digest = yield* Digest.Digest;
    yield* Effect.forEach(
      [
        { script: CHECK_SCRIPT, page: checkSessionResponse("s") },
        { script: LOGOUT_SCRIPT, page: frontchannelLogoutResponse([LOGGED_OUT], LOGGED_OUT) },
      ],
      ({ page, script }) =>
        Effect.map(digest.digest(Digest.sha256, new TextEncoder().encode(script)), (hash) => {
          const policy = HttpServerResponse.toWeb(page).headers.get("content-security-policy");
          expect(policy).toContain(`script-src 'sha256-${Base64.encode(hash)}'`);
        }),
      { concurrency: 1, discard: true },
    );
  }).pipe(Effect.provide(testCryptoLayer)),
);
