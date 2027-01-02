import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { sha256Hex } from "../testing/Sha256.ts";
import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { Base64Url } from "effect/encoding";
import { BEARER_TOKEN_HEADER } from "./HttpServer.ts";
import {
  makeFixture,
  handlerFor,
  signUp,
  getRequest,
  CURRENT_SESSION,
  asCookie,
  sessionBody,
  deleteRequest,
  authRequest,
  PW,
  jsonRequest,
  jsonBody,
  deviceDecisionRequest,
  authBody,
  UserIdBody,
  UserEmailBody,
  sessionIdFromSetCookie,
  parseJson,
  SessionDocumentBody,
  CollectionBody,
  metaBody,
  previousTotpFor,
  totpFor,
} from "../testing/HttpFixture.ts";

const UserIdEmailBody = Schema.Struct({
  user: Schema.Struct({ id: Schema.String, email: Schema.optional(Schema.String) }),
});

const dataCookieFromSetCookie = (response: Response): Option.Option<string> =>
  Option.fromUndefinedOr(
    /conduit_session_data=([^;]+)/.exec(response.headers.get("set-cookie") ?? "")?.[1],
  );

const bothCookies = (sid: string, data: string) => ({
  cookie: `conduit_session=${sid}; conduit_session_data=${data}`,
});

describe("HTTP session cookie cache", () => {
  const SECRET = "cache-secret-cache-secret-1234567";

  it.effect("serves /session from the cache cookie, avoiding a store read", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { cache: { secret: SECRET } });
      const sid = yield* Effect.promise(() => signUp(handler, "cache@example.com"));

      // First /session: cache miss -> store read + issues the data cookie. The
      // store-served response carries the derived email fields.
      const before = fixture.sessionStoreReads();
      const first = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      expect(first.status).toBe(200);
      const firstBody = yield* Effect.promise(() => sessionBody(first, UserIdEmailBody));
      expect(firstBody.user.email).toBe("cache@example.com");
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the store-served response issues the data cookie");
      const data = dataCookie.value;
      const afterFirst = fixture.sessionStoreReads();
      expect(afterFirst).toBeGreaterThan(before);

      // Second /session with the data cookie: cache hit -> no store read. The
      // cache-served response skips the identifier lookup, so the derived
      // email fields are omitted.
      const second = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(sid, data))),
      );
      expect(second.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(second, UserIdEmailBody));
      expect(body.user.id).toBe(firstBody.user.id);
      expect(body.user.email).toBeUndefined();
      expect(fixture.sessionStoreReads()).toBe(afterFirst);
    }),
  );

  it.effect("falls back to store validation when the signature is tampered", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { cache: { secret: SECRET } });
      const sid = yield* Effect.promise(() => signUp(handler, "tamper@example.com"));
      const first = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the first /session issues the data cookie");
      const data = dataCookie.value;

      const before = fixture.sessionStoreReads();
      const tampered = data.slice(0, -1) + (data.endsWith("A") ? "B" : "A");
      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(sid, tampered))),
      );
      expect(res.status).toBe(200);
      expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
    }),
  );

  it.effect("falls back to store validation once the cache window has elapsed", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      // maxAge 0 -> the cache cookie is already expired on the next request.
      const handler = handlerFor(fixture, { cache: { secret: SECRET, maxAge: 0 } });
      const sid = yield* Effect.promise(() => signUp(handler, "expire@example.com"));
      const first = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(sid))),
      );
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the first /session issues the data cookie");
      const data = dataCookie.value;

      const before = fixture.sessionStoreReads();
      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(sid, data))),
      );
      expect(res.status).toBe(200);
      expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
    }),
  );

  it.effect(
    "never caches a user holding a server-only attribute, so each request reads the store",
    () =>
      Effect.gen(function* () {
        // Every user this store creates holds `role`, the default server-only attribute.
        const fixture = makeFixture({
          emailPasswordStore: (base) => ({
            ...base,
            createUser: (input) => base.createUser({ ...input, attributes: { role: "admin" } }),
          }),
        });
        const handler = handlerFor(fixture, { cache: { secret: SECRET } });
        const sid = yield* Effect.promise(() => signUp(handler, "admin@example.com"));

        const first = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, asCookie(sid))),
        );
        expect(first.status).toBe(200);
        const body = yield* Effect.promise(() =>
          sessionBody(
            first,
            Schema.Struct({
              user: Schema.Struct({ attributes: Schema.Record(Schema.String, Schema.Unknown) }),
            }),
          ),
        );
        expect(body.user.attributes["role"]).toBe("admin");
        expect(dataCookieFromSetCookie(first)).toEqual(Option.none());

        const before = fixture.sessionStoreReads();
        yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
        expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
      }),
  );

  it.effect("rejects every outstanding cache cookie when the epoch changes", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const v1 = handlerFor(fixture, { cache: { secret: SECRET, version: "v1" } });
      const sid = yield* Effect.promise(() => signUp(v1, "epoch@example.com"));
      const first = yield* Effect.promise(() => v1(getRequest(CURRENT_SESSION, asCookie(sid))));
      const dataCookie = dataCookieFromSetCookie(first);
      assert(Option.isSome(dataCookie), "the first /session issues the data cookie");
      const data = dataCookie.value;

      const v2 = handlerFor(fixture, { cache: { secret: SECRET, version: "v2" } });
      const before = fixture.sessionStoreReads();
      const res = yield* Effect.promise(() =>
        v2(getRequest(CURRENT_SESSION, bothCookies(sid, data))),
      );
      expect(res.status).toBe(200);
      expect(fixture.sessionStoreReads()).toBeGreaterThan(before);
    }),
  );

  it.effect("clears both the session and cache cookies on sign-out", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { cache: { secret: SECRET } });
      const sid = yield* Effect.promise(() => signUp(handler, "out@example.com"));
      yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid)))); // seed the data cookie

      const out = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions/current", asCookie(sid))),
      );
      expect(out.status).toBe(204);
      const setCookie = out.headers.get("set-cookie") ?? "";
      expect(setCookie).toContain("conduit_session=");
      expect(setCookie).toContain("conduit_session_data=");
    }),
  );
});

/** The `Cache-Control` a response carries, `null` without one. */
const cacheControl = (res: Response) => res.headers.get("cache-control");

describe("every response carrying Set-Cookie is no-store", () => {
  it.effect("a sign-up and a sign-in that set the session cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "ns@test.com", password: PW })),
      );
      expect(up.headers.getSetCookie().length).toBeGreaterThan(0);
      expect(cacheControl(up)).toBe("no-store");

      const signedIn = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "ns@test.com", password: PW })),
      );
      expect(signedIn.headers.getSetCookie().length).toBeGreaterThan(0);
      expect(cacheControl(signedIn)).toBe("no-store");
    }),
  );

  it.effect("a sign-out that clears the cookies", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        cache: { secret: "cache-secret-cache-secret-1234567" },
      });
      const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
      const out = yield* Effect.promise(() =>
        handler(deleteRequest("/sessions/current", asCookie(sid))),
      );
      expect(out.status).toBe(204);
      expect(out.headers.getSetCookie().length).toBeGreaterThan(0);
      expect(cacheControl(out)).toBe("no-store");
    }),
  );

  it.effect("a GET /sessions/current that refreshes the cache cookie", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        cache: { secret: "cache-secret-cache-secret-1234567" },
      });
      const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
      const res = yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(sid))));
      expect(res.status).toBe(200);
      assert(Option.isSome(dataCookieFromSetCookie(res)), "issues the data cookie");
      expect(cacheControl(res)).toBe("no-store");
    }),
  );

  it.effect("a device token response is no-store, a malformed poll included", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { features: true });
      const issued = yield* Effect.promise(() =>
        handler(jsonRequest("/device/code", { client_id: "cli" })),
      );
      // The device code is the secret the device polls with.
      expect(cacheControl(issued)).toBe("no-store");
      const code = yield* Effect.promise(() =>
        jsonBody(issued, Schema.Struct({ device_code: Schema.String, user_code: Schema.String })),
      );
      // A malformed poll's 400 is no-store too.
      const malformed = yield* Effect.promise(() => handler(jsonRequest("/device/token", {})));
      expect(malformed.status).toBe(400);
      expect(cacheControl(malformed)).toBe("no-store");
      const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
      yield* Effect.promise(() =>
        handler(deviceDecisionRequest(code.user_code, "approved", asCookie(sid))),
      );
      const token = yield* Effect.promise(() =>
        handler(
          jsonRequest("/device/token", {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: code.device_code,
            client_id: "cli",
          }),
        ),
      );
      expect(token.status).toBe(200);
      expect(cacheControl(token)).toBe("no-store");
    }),
  );

  it.effect(
    "credential bodies without a cookie: the current session over bearer, the MFA secret",
    () =>
      Effect.gen(function* () {
        const fixture = makeFixture();
        const handler = handlerFor(fixture, { features: true });
        const sid = yield* Effect.promise(() => signUp(handler, "ns@test.com"));
        fixture.verifyAddress("ns@test.com");

        const current = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${sid}` })),
        );
        expect(current.status).toBe(200);
        expect(current.headers.getSetCookie()).toStrictEqual([]);
        expect(cacheControl(current)).toBe("no-store");

        const enable = yield* Effect.promise(() =>
          handler(authRequest("enable-mfa", { password: PW }, asCookie(sid))),
        );
        expect(enable.status).toBe(201);
        expect(cacheControl(enable)).toBe("no-store");

        const codes = yield* Effect.promise(() =>
          handler(authRequest("regenerate-backup-codes", { password: PW }, asCookie(sid))),
        );
        expect(cacheControl(codes)).toBe("no-store");
      }),
  );

  it.each(["/sessions", "/identifiers", "/device-sessions"])(
    "an authenticated read of %s is no-store, though it sets no cookie",
    async (path) => {
      const handler = handlerFor(makeFixture(), { multiSession: { maximumSessions: 5 } });
      const sid = await signUp(handler, "ns@test.com");
      const res = await handler(getRequest(path, asCookie(sid)));
      expect(res.status).toBe(200);
      expect(res.headers.getSetCookie()).toStrictEqual([]);
      expect(cacheControl(res)).toBe("no-store");
    },
  );

  it.effect("leaves a response with neither a cookie nor a credential alone", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "ns@test.com" })),
      );
      expect(res.status).toBe(404);
      expect(cacheControl(res)).toBeNull();
    }),
  );
});

// Parse the Set-Cookie header for a named cookie and return its directives.
/** A `Set-Cookie` line's attributes by lower-cased name; a bare flag is `true`. */
interface CookieDirectives {
  [directive: string]: string | true;
}

const parseCookieDirectives = (res: Response, name: string): CookieDirectives => {
  const found = Array.findFirst(
    Array.map(res.headers.getSetCookie(), (header) => header.split(/;\s*/)),
    ([pair]) => pair !== undefined && pair.startsWith(`${name}=`),
  );
  const out: CookieDirectives = {};
  if (Option.isNone(found)) return out;
  const [, ...directives] = found.value;
  Array.forEach(directives, (directive) => {
    const eq = directive.indexOf("=");
    if (eq === -1) out[directive.toLowerCase()] = true;
    else out[directive.slice(0, eq).toLowerCase()] = directive.slice(eq + 1);
  });
  return out;
};

describe("rememberMe cookie behaviour", () => {
  it.effect("sign-in without rememberMe emits a persistent cookie with Expires", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );

  it.effect("sign-in with rememberMe:true emits a persistent cookie with Expires", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "a@b.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "a@b.com", password: PW, rememberMe: true })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );

  it.effect(
    "sign-in with rememberMe:false emits a browser-session cookie (no Expires, no Max-Age)",
    () =>
      Effect.gen(function* () {
        const handler = handlerFor();
        yield* Effect.promise(() => signUp(handler, "a@b.com"));
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "a@b.com", password: PW, rememberMe: false })),
        );
        expect(res.status).toBe(201);
        const directives = parseCookieDirectives(res, "conduit_session");
        expect(directives["expires"]).toBeUndefined();
        expect(directives["max-age"]).toBeUndefined();
      }),
  );

  it.effect("sign-up always emits a persistent cookie regardless of rememberMe", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "b@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );

  it.effect("username sign-in with rememberMe:false emits a browser-session cookie", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u@b.com", password: PW })),
      );
      expect(up.status).toBe(201);
      const userId = (yield* Effect.promise(() => authBody(up, UserIdBody))).user.id;
      fixture.registerUsername(userId, "testuser");

      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "testuser", password: PW, rememberMe: false })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeUndefined();
      expect(directives["max-age"]).toBeUndefined();
    }),
  );

  it.effect("username sign-in with rememberMe:true emits a persistent cookie", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });

      const up = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "u2@b.com", password: PW })),
      );
      expect(up.status).toBe(201);
      const userId = (yield* Effect.promise(() => authBody(up, UserIdBody))).user.id;
      fixture.registerUsername(userId, "testuser2");

      const res = yield* Effect.promise(() =>
        handler(authRequest("username", { username: "testuser2", password: PW, rememberMe: true })),
      );
      expect(res.status).toBe(201);
      const directives = parseCookieDirectives(res, "conduit_session");
      expect(directives["expires"]).toBeDefined();
    }),
  );
});

describe("bearer mode", () => {
  it.effect("opt-in: sign-in without x-use-bearer does NOT emit set-auth-token", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "bearer@test.com", password: PW })),
      );
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "bearer@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBeNull();
      // Cookie still set in opt-in mode when x-use-bearer absent
      expect(res.headers.get("set-cookie")).toContain("conduit_session=");
    }),
  );

  it.effect("opt-in: sign-in with x-use-bearer: 1 emits set-auth-token header", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "bearer@test.com", password: PW })),
      );
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "password",
            { email: "bearer@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(res.status).toBe(201);
      const token = res.headers.get(BEARER_TOKEN_HEADER);
      expect(Predicate.isString(token)).toBe(true);
      expect(token?.length).toBeGreaterThan(0);
    }),
  );

  it.effect("opt-in: token from set-auth-token can be used as Authorization: Bearer", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "bearer@test.com", password: PW })),
      );
      const signInRes = yield* Effect.promise(() =>
        handler(
          authRequest(
            "password",
            { email: "bearer@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(signInRes.status).toBe(201);
      const rawToken = signInRes.headers.get(BEARER_TOKEN_HEADER);
      assert(rawToken !== null, "opt-in sign-in sets the bearer token header");

      const sessionRes = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${rawToken}` })),
      );
      expect(sessionRes.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sessionRes, UserEmailBody));
      expect(body.user.email).toBe("bearer@test.com");
    }),
  );

  it.effect("opt-in: sign-up with x-use-bearer: 1 also emits set-auth-token", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "bearer2@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(res.status).toBe(201);
      const token = res.headers.get(BEARER_TOKEN_HEADER);
      expect(Predicate.isString(token)).toBe(true);
      expect(token?.length).toBeGreaterThan(0);
    }),
  );

  it.effect("always mode: every session-issuing response carries set-auth-token", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: true });

      const signUpRes = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "always@test.com", password: PW })),
      );
      expect(signUpRes.status).toBe(201);
      const signUpToken = signUpRes.headers.get(BEARER_TOKEN_HEADER);
      expect(Predicate.isString(signUpToken)).toBe(true);
      expect(signUpToken?.length).toBeGreaterThan(0);

      // Token from sign-up is usable as a bearer token
      const sessionRes = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${signUpToken}` })),
      );
      expect(sessionRes.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sessionRes, UserEmailBody));
      expect(body.user.email).toBe("always@test.com");
    }),
  );

  it.effect("always mode: set-auth-token is present without x-use-bearer header", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "always2@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      // No x-use-bearer sent — header still present in "always" mode
      expect(res.headers.get(BEARER_TOKEN_HEADER)).not.toBeNull();
    }),
  );

  it.effect("bearerMode false (default): no set-auth-token header even with x-use-bearer", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture());
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "nobear@test.com", password: PW },
            { "x-use-bearer": "1" },
          ),
        ),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBeNull();
    }),
  );

  it.effect("opt-in: magic-link verify with x-use-bearer emits set-auth-token", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true, bearerMode: "opt-in" });

      // Register user
      yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "ml@test.com", password: PW })),
      );
      // Send magic link
      yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "ml@test.com" })),
      );
      const token = fixture.sentMagicLinkTokens.at(-1);
      assert(token !== undefined);

      // Verify with x-use-bearer
      const verifyRes = yield* Effect.promise(() =>
        handler(authRequest("magic-link", { token }, { "x-use-bearer": "1" })),
      );
      expect(verifyRes.status).toBe(201);
      const bearerToken = verifyRes.headers.get(BEARER_TOKEN_HEADER);
      expect(Predicate.isString(bearerToken)).toBe(true);
      expect(bearerToken?.length).toBeGreaterThan(0);

      // Use the bearer token to fetch session
      const sessionRes = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${bearerToken}` })),
      );
      expect(sessionRes.status).toBe(200);
      const body = yield* Effect.promise(() => sessionBody(sessionRes, UserEmailBody));
      expect(body.user.email).toBe("ml@test.com");
    }),
  );
});

/**
 * Read a session-issuing response: the raw token its `Set-Cookie` carries, the
 * serialized body, and the primary resource's id. The body is searched as
 * text, so a token anywhere in it (an id, an attribute, `meta`, `included`)
 * is caught.
 */
const issuedResponse = async (res: Response) => {
  const token = sessionIdFromSetCookie(res);
  const text = await res.text();
  const id = Schema.decodeUnknownSync(
    Schema.Struct({ data: Schema.Struct({ id: Schema.String }) }),
  )(parseJson(text)).data.id;
  return { token, text, id };
};

/** No trace of `token` in `text`; the session is named by its digest. */
const expectNoToken = (issued: { token: string; text: string; id: string }) => {
  expect(issued.token.length).toBeGreaterThan(0);
  expect(issued.text).not.toContain(issued.token);
  expect(issued.id).toBe(sha256Hex(issued.token));
};

describe("the session token never reaches a response body", () => {
  it.effect("cookie mode: a sign-up answers the session by its digest only", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "leak@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBeNull();
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it.effect("cookie mode: a password sign-in answers the session by its digest only", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "leak@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it.effect("GET /sessions/current, its id route and the list name the session by its digest", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const token = yield* Effect.promise(() => signUp(handler, "leak@test.com"));

      const current = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(token))),
      );
      expect(current.status).toBe(200);
      const text = yield* Effect.promise(() => current.text());
      expect(text).not.toContain(token);
      const read = yield* Schema.decodeUnknownEffect(SessionDocumentBody)(parseJson(text));
      expect(read.data.id).toBe(sha256Hex(token));

      // The digest is the session's one id: the list, `GET /sessions/:id` and
      // `DELETE /sessions/:id` all take it.
      const list = yield* Effect.promise(() => handler(getRequest("/sessions", asCookie(token))));
      const listText = yield* Effect.promise(() => list.text());
      expect(listText).not.toContain(token);
      expect(
        (yield* Schema.decodeUnknownEffect(CollectionBody)(parseJson(listText))).data[0]?.id,
      ).toBe(read.data.id);
      const byId = yield* Effect.promise(() =>
        handler(getRequest(`/sessions/${read.data.id}`, asCookie(token))),
      );
      expect(byId.status).toBe(200);
      expect(yield* Effect.promise(() => byId.text())).not.toContain(token);

      const signOut = yield* Effect.promise(() =>
        handler(deleteRequest(`/sessions/${read.data.id}`, asCookie(token))),
      );
      expect(signOut.status).toBe(204);
      expect(signOut.headers.get("set-cookie")).toMatch(/conduit_session=;/);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(token))))).status,
      ).toBe(401);
    }),
  );

  it.effect("the digest in a body is not a credential", () =>
    Effect.gen(function* () {
      const handler = handlerFor();
      const token = yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      const digest = sha256Hex(token);
      expect(
        (yield* Effect.promise(() => handler(getRequest(CURRENT_SESSION, asCookie(digest)))))
          .status,
      ).toBe(401);
      expect(
        (yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${digest}` })),
        )).status,
      ).toBe(401);
    }),
  );

  it.effect("an email-verification redemption that signs in answers the digest only", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ emailPassword: { requireEmailVerification: true } });
      const handler = handlerFor(fixture);
      const signedUp = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "leak@test.com", password: PW })),
      );
      expect(signedUp.status).toBe(202);
      const verificationToken = fixture.sentVerificationTokens.at(-1);
      assert(verificationToken !== undefined, "sign-up sent a verification");

      const res = yield* Effect.promise(() =>
        handler(authRequest("verify-email", { token: verificationToken })),
      );
      expect(res.status).toBe(201);
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it.effect("a magic-link sign-in answers the digest only", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const handler = handlerFor(fixture, { features: true });
      yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "leak@test.com" })),
      );
      const link = fixture.sentMagicLinkTokens.at(-1);
      assert(link !== undefined, "a magic link was sent");

      const res = yield* Effect.promise(() => handler(authRequest("magic-link", { token: link })));
      expect(res.status).toBe(201);
      expectNoToken(yield* Effect.promise(() => issuedResponse(res)));
    }),
  );

  it("a second-factor redemption answers the digest only", async () => {
    const fixture = makeFixture();
    const handler = handlerFor(fixture, { features: true });
    const sid = await signUp(handler, "leak@test.com");
    fixture.verifyAddress("leak@test.com");
    const enable = await handler(authRequest("enable-mfa", { password: PW }, asCookie(sid)));
    const { secret } = await metaBody(enable, Schema.Struct({ secret: Schema.String }));
    const confirm = await handler(
      authRequest("confirm-mfa", { code: await previousTotpFor(secret) }, asCookie(sid)),
    );
    expect(confirm.status).toBe(200);
    const gated = await handler(authRequest("password", { email: "leak@test.com", password: PW }));
    expect(gated.status).toBe(202);
    const { secondFactor } = await authBody(
      gated,
      Schema.Struct({ secondFactor: Schema.Struct({ token: Schema.String }) }),
    );

    const res = await handler(
      authRequest("verify-totp", { token: secondFactor.token, code: await totpFor(secret) }),
    );
    expect(res.status).toBe(201);
    expectNoToken(await issuedResponse(res));
  });

  it.effect("a cache-served session read carries no token, and the cache cookie holds none", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        cache: { secret: "cache-secret-cache-secret-1234567" },
      });
      const token = yield* Effect.promise(() => signUp(handler, "leak@test.com"));
      const miss = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, asCookie(token))),
      );
      expect(miss.status).toBe(200);
      expect(yield* Effect.promise(() => miss.text())).not.toContain(token);
      const dataCookie = dataCookieFromSetCookie(miss);
      assert(Option.isSome(dataCookie), "a store read issues the cache cookie");
      const data = dataCookie.value;
      // The signed (unencrypted) payload is base64url JSON: no token in it.
      const [, payload = ""] = data.split(".");
      const decoded = Base64Url.decodeString(payload);
      assert(Result.isSuccess(decoded), "the cache payload is base64url");
      expect(decoded.success).not.toContain(token);

      const hit = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, bothCookies(token, data))),
      );
      expect(hit.status).toBe(200);
      const hitText = yield* Effect.promise(() => hit.text());
      expect(hitText).not.toContain(token);
      expect(
        (yield* Schema.decodeUnknownEffect(SessionDocumentBody)(parseJson(hitText))).data.id,
      ).toBe(sha256Hex(token));
    }),
  );

  it.effect(
    "bearer mode: the token is in the set-auth-token header only, and it is the credential",
    () =>
      Effect.gen(function* () {
        const handler = handlerFor(makeFixture(), { bearerMode: "opt-in" });
        const res = yield* Effect.promise(() =>
          handler(
            authRequest(
              "sign-up",
              { email: "leak@test.com", password: PW },
              { "x-use-bearer": "1" },
            ),
          ),
        );
        expect(res.status).toBe(201);
        const issued = yield* Effect.promise(() => issuedResponse(res));
        expectNoToken(issued);
        // The header carries the same token the cookie does, and nothing else does.
        expect(res.headers.get(BEARER_TOKEN_HEADER)).toBe(issued.token);

        const current = yield* Effect.promise(() =>
          handler(getRequest(CURRENT_SESSION, { authorization: `Bearer ${issued.token}` })),
        );
        expect(current.status).toBe(200);
        const text = yield* Effect.promise(() => current.text());
        expect(text).not.toContain(issued.token);
        expect(
          (yield* Schema.decodeUnknownEffect(SessionDocumentBody)(parseJson(text))).data.id,
        ).toBe(issued.id);
      }),
  );

  it.effect("bearer mode always: the header is set, the body still names the digest", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { bearerMode: true });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "leak@test.com", password: PW })),
      );
      expect(res.status).toBe(201);
      const issued = yield* Effect.promise(() => issuedResponse(res));
      expectNoToken(issued);
      expect(res.headers.get(BEARER_TOKEN_HEADER)).toBe(issued.token);
    }),
  );

  it.effect("multi-session: the device list names each account by its digest", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { multiSession: {} });
      const first = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "one@test.com", password: PW })),
      );
      const firstToken = sessionIdFromSetCookie(first);
      const list = /conduit_session_multi=([^;]+)/.exec(first.headers.get("set-cookie") ?? "")?.[1];
      assert(list !== undefined, "sign-up writes the device list");
      const res = yield* Effect.promise(() =>
        handler(
          getRequest("/device-sessions", {
            cookie: `conduit_session=${firstToken}; conduit_session_multi=${list}`,
          }),
        ),
      );
      expect(res.status).toBe(200);
      const text = yield* Effect.promise(() => res.text());
      expect(text).not.toContain(firstToken);
      const listed = (yield* Schema.decodeUnknownEffect(CollectionBody)(parseJson(text))).data;
      expect(listed.map((resource) => resource.id)).toEqual([sha256Hex(firstToken)]);
      expect(listed[0]?.attributes["active"]).toBe(true);
    }),
  );
});
