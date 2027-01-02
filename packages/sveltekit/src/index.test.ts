import { assert, describe, expect, expectTypeOf, it } from "vite-plus/test";
import { type ActionFailure, fail, isActionFailure, redirect } from "@sveltejs/kit";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { createHash } from "node:crypto";
import type { SessionWithUser } from "@thomasfosterau/effect-auth/Types";
import { makeServerFixture } from "@thomasfosterau/effect-auth/client/testing";
import * as Http from "@thomasfosterau/effect-auth/http";
import {
  type ActionEvent,
  type CookieOptions,
  type CredentialFailure,
  type CredentialPending,
  type CredentialRequestOptions,
  type SignOutFailure,
  credentialAction,
  credentialCommand,
  credentialForm,
  parseSetCookie,
  signOutAction,
  submitCredential,
} from "./Actions.ts";
import { handle, type LocalsAuth, PRIVATE_CACHE_CONTROL } from "./Handle.ts";

/** The `locals` a hook fills. */
interface Locals {
  auth?: LocalsAuth;
}

const now = DateTime.makeUnsafe("2026-10-23T00:00:00.000Z");
const signedIn: SessionWithUser = {
  session: {
    id: "session-hash",
    userId: "u-1",
    expiresAt: DateTime.add(now, { milliseconds: 60_000 }),
    createdAt: now,
    lastActivityAt: now,
    attributes: {},
  },
  user: { id: "u-1", createdAt: now, updatedAt: now, attributes: {} },
};

const event = (cookies: Record<string, string> = {}) => {
  const locals: Locals = {};
  return {
    request: new Request("https://app.example/page"),
    getClientAddress: () => "203.0.113.9",
    cookies: { get: (name: string) => cookies[name] },
    locals,
  };
};

const sessionCookie = { "__Host-conduit_session": "token" };

describe("handle", () => {
  it("skips the lookup without a credential and leaves caching alone", async () => {
    let looked = false;
    const hook = handle({
      lookup: () =>
        Effect.sync(() => {
          looked = true;
          return Option.some(signedIn);
        }),
      failure: { mode: "closed" },
    });
    const input = event();
    const response = await hook({
      event: input,
      resolve: () => new Response("page", { headers: { "cache-control": "public, max-age=60" } }),
    });
    expect(looked).toBe(false);
    expect(input.locals.auth).toEqual({ session: null, outcome: "skipped" });
    expect(response.headers.get("cache-control")).toBe("public, max-age=60");
  });

  it("resolves before rendering and forces private caching for a signed-in viewer", async () => {
    const hook = handle({
      lookup: () => Effect.succeedSome(signedIn),
      failure: { mode: "closed" },
    });
    const input = event(sessionCookie);
    let seenByRender: LocalsAuth | undefined;
    const response = await hook({
      event: input,
      resolve: (resolved) => {
        seenByRender = resolved.locals.auth;
        return new Response("page", { headers: { "cache-control": "public, max-age=60" } });
      },
    });
    expect(seenByRender?.session?.user.id).toBe("u-1");
    expect(seenByRender?.outcome).toBe("resolved");
    expect(response.headers.get("cache-control")).toBe(PRIVATE_CACHE_CONTROL);
    expect(await response.text()).toBe("page");
  });

  it("forces private caching even when the rendered response's headers are immutable", async () => {
    const hook = handle({
      lookup: () => Effect.succeedSome(signedIn),
      failure: { mode: "closed" },
    });
    const immutable = Response.redirect("https://app.example/elsewhere", 302);
    const response = await hook({ event: event(sessionCookie), resolve: () => immutable });
    expect(response.headers.get("cache-control")).toBe(PRIVATE_CACHE_CONTROL);
    expect(response.status).toBe(302);
  });

  it("fails open as anonymous, and reports the fault", async () => {
    let degraded = 0;
    const hook = handle({
      lookup: () => Effect.fail("binding unreachable"),
      failure: {
        mode: "open",
        onDegraded: () =>
          Effect.sync(() => {
            degraded++;
          }),
      },
    });
    const input = event(sessionCookie);
    await hook({ event: input, resolve: () => new Response("page") });
    expect(input.locals.auth).toEqual({ session: null, outcome: "degraded" });
    expect(degraded).toBe(1);
  });

  it("fails closed by rejecting", async () => {
    const hook = handle({
      lookup: () => Effect.fail("binding unreachable"),
      failure: { mode: "closed" },
    });
    await expect(
      hook({ event: event(sessionCookie), resolve: () => new Response("page") }),
    ).rejects.toThrow(/binding unreachable/);
  });
});

describe("handle replays the lookup's Set-Cookie", () => {
  const refreshed = "__Host-conduit_session_data=fresh; Path=/; HttpOnly; Secure";
  const lookupWithCookie = () =>
    Effect.succeed({ session: Option.some(signedIn), setCookie: [refreshed] });

  it("appends a refreshed cache cookie, and keeps the response out of shared caches", async () => {
    const hook = handle({ lookup: lookupWithCookie, failure: { mode: "closed" } });
    const input = event(sessionCookie);
    const response = await hook({ event: input, resolve: () => new Response("page") });
    expect(response.headers.getSetCookie()).toEqual([refreshed]);
    expect(response.headers.get("cache-control")).toBe(PRIVATE_CACHE_CONTROL);
    expect(input.locals.auth?.session?.user.id).toBe("u-1");
  });

  it("clears a stale cookie for a viewer the lookup found signed out", async () => {
    const clear = "__Host-conduit_session=; Path=/; Max-Age=0";
    const hook = handle({
      lookup: () => Effect.succeed({ session: Option.none(), setCookie: [clear] }),
      failure: { mode: "closed" },
    });
    const response = await hook({
      event: event(sessionCookie),
      resolve: () => new Response("page", { headers: { "cache-control": "public, max-age=60" } }),
    });
    expect(response.headers.getSetCookie()).toEqual([clear]);
    expect(response.headers.get("cache-control")).toBe(PRIVATE_CACHE_CONTROL);
  });

  it("never hands a cookie to a bearer or API-key caller", async () => {
    const hook = handle({ lookup: lookupWithCookie, failure: { mode: "closed" } });
    const responses = await Promise.all(
      [{ authorization: "Bearer tok" }, { "x-api-key": "k" }].map((headers) =>
        hook({
          event: {
            request: new Request("https://app.example/page", { headers }),
            getClientAddress: () => "203.0.113.9",
            cookies: { get: () => undefined },
            locals: {},
          },
          resolve: () => new Response("page"),
        }),
      ),
    );
    expect(responses.map((response) => response.headers.getSetCookie())).toEqual([[], []]);
  });

  it("hands the lookup the event, for the client address", async () => {
    const seen: Array<string> = [];
    const hook = handle({
      lookup: (_request, requestEvent) =>
        Effect.sync(() => {
          seen.push(requestEvent.getClientAddress());
          return Option.none();
        }),
      failure: { mode: "closed" },
    });
    await hook({ event: event(sessionCookie), resolve: () => new Response("page") });
    expect(seen).toEqual(["203.0.113.9"]);
  });
});

/** What an adapter's `getClientAddress` throws when it cannot tell. */
class NoClientAddress extends Schema.TaggedError<
  NoClientAddress,
  { readonly brand: unique symbol }
>()("NoClientAddress", {}) {}

/** The address options a case overrides. */
type AddressOptions = Pick<
  CredentialRequestOptions<undefined, never>,
  "clientAddress" | "clientAddressHeader" | "forwardClientIpHeaders"
>;

const handleOptions = (extra?: AddressOptions) => ({
  fetch: async () => new Response(null, { status: 401 }),
  endpoint: "https://auth.internal/api/auth/sessions",
  body: () => ({}),
  fields: () => ({}),
  fallback: "/",
  ...extra,
});

const spoofing = (getClientAddress: () => string = () => "203.0.113.9"): ActionEvent => ({
  request: new Request("https://app.example/login", {
    method: "POST",
    headers: { "x-forwarded-for": "198.51.100.66", "cf-connecting-ip": "198.51.100.67" },
  }),
  url: new URL("https://app.example/login"),
  getClientAddress,
  cookies: { set: () => undefined },
});

const sent = async (actionEvent: ActionEvent, extra?: AddressOptions): Promise<Headers> => {
  const seen: Array<Request> = [];
  await submitCredential(actionEvent, undefined, {
    ...handleOptions(extra),
    fetch: async (request: Request) => {
      seen.push(request);
      return new Response(null, { status: 401 });
    },
  });
  const [request] = seen;
  assert(request !== undefined);
  return request.headers;
};

describe("submitCredential's client address", () => {
  it("sends getClientAddress() in one header, never the browser's address headers", async () => {
    const headers = await sent(spoofing());
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.9");
    expect(headers.get("cf-connecting-ip")).toBeNull();
  });

  it("takes a clientAddress function and a custom header", async () => {
    const headers = await sent(spoofing(), {
      clientAddress: () => "2001:db8::1",
      clientAddressHeader: "x-client-ip",
    });
    expect(headers.get("x-client-ip")).toBe("2001:db8::1");
    expect(headers.get("x-forwarded-for")).toBeNull();
  });

  it("forwards the browser's headers only on opt-in, the address header still the app's", async () => {
    const headers = await sent(spoofing(), { forwardClientIpHeaders: true });
    expect(headers.get("cf-connecting-ip")).toBe("198.51.100.67");
    expect(headers.get("x-forwarded-for")).toBe("203.0.113.9");
  });

  it("sends no address when the adapter cannot tell", async () => {
    const headers = await sent(
      spoofing(() => {
        throw new NoClientAddress();
      }),
      { forwardClientIpHeaders: true },
    );
    expect(headers.get("x-forwarded-for")).toBeNull();
  });
});

describe("parseSetCookie", () => {
  it("reads the name, value and attributes", () => {
    const parsed = parseSetCookie(
      "__Host-conduit_session=abc.def; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax",
    );
    assert(Option.isSome(parsed));
    expect(parsed.value).toEqual({
      name: "__Host-conduit_session",
      value: "abc.def",
      options: { path: "/", maxAge: 3600, httpOnly: true, secure: true, sameSite: "lax" },
    });
  });

  it("keeps the handler's choice when HttpOnly or Secure is absent", () => {
    const parsed = parseSetCookie("theme=dark; Path=/settings");
    assert(Option.isSome(parsed));
    expect(parsed.value.options).toEqual({ path: "/settings", httpOnly: false, secure: false });
  });

  it("rejects a header with no name", () => {
    expect(Option.isNone(parseSetCookie("=value; Path=/"))).toBe(true);
  });
});

/** Stands in for SvelteKit's `Redirect`, which `redirect()` throws. */
class Redirect extends Error {
  constructor(
    readonly status: number,
    readonly location: string,
  ) {
    super(`redirect ${status} ${location}`);
  }
}
/** A text field of a submitted form; a missing field or a file reads as empty. */
const formText = (form: FormData, name: string): string => {
  const value = form.get(name);
  return Predicate.isString(value) ? value : "";
};

/** A JSON body for a stubbed handler response. */
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const encodeUnknown = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const kit = {
  redirect: (status: 303, location: string): never => {
    throw new Redirect(status, location);
  },
  fail: <Data>(status: number, data: Data) => ({ status, data }),
};

const submit = (url: string) => {
  const form = new FormData();
  form.set("email", "ada@example.com");
  form.set("password", "hunter2");
  const cookies: Array<[string, string, CookieOptions]> = [];
  return {
    cookies,
    event: {
      request: new Request("https://app.example/login", {
        method: "POST",
        body: form,
        headers: { origin: "https://app.example" },
      }),
      url: new URL(url),
      getClientAddress: () => "203.0.113.9",
      cookies: { set: (name, value, options) => void cookies.push([name, value, options]) },
    } satisfies ActionEvent,
  };
};

const signInWith = (answer: () => Promise<Response>, seen?: Array<Request>) =>
  credentialAction(kit, {
    fetch: async (request) => {
      seen?.push(request);
      return answer();
    },
    endpoint: "https://auth.internal/api/auth/sessions",
    body: (form) => ({
      data: {
        type: "sessions",
        attributes: {
          credential: {
            method: "password",
            email: formText(form, "email"),
            password: formText(form, "password"),
          },
        },
      },
    }),
    fields: (form) => ({ email: formText(form, "email") }),
    fallback: "/home",
  });

describe("credentialAction", () => {
  it("relays Set-Cookie and redirects to the validated target", async () => {
    const seen: Array<Request> = [];
    const { event: input, cookies } = submit("https://app.example/login?redirect=/dashboard");
    const headers = new Headers();
    headers.append(
      "set-cookie",
      "__Host-conduit_session=tok; Path=/; HttpOnly; Secure; SameSite=Lax",
    );
    headers.append("set-cookie", "__Host-conduit_session_data=cache; Path=/; HttpOnly; Secure");
    await expect(
      signInWith(async () => new Response("{}", { headers }), seen)(input),
    ).rejects.toMatchObject({ status: 303, location: "/dashboard" });
    expect(cookies.map(([name]) => name)).toEqual([
      "__Host-conduit_session",
      "__Host-conduit_session_data",
    ]);
    const [request] = seen;
    assert(request !== undefined);
    expect(request.headers.get("origin")).toBe("https://app.example");
    // A JSON:API document, as the auth handler's credential flows accept.
    expect(request.headers.get("content-type")).toBe("application/vnd.api+json");
    expect(await request.json()).toEqual({
      data: {
        type: "sessions",
        attributes: {
          credential: { method: "password", email: "ada@example.com", password: "hunter2" },
        },
      },
    });
  });

  it("relays Set-Cookie and redirects on a 201 that issued a session", async () => {
    const { event: input, cookies } = submit("https://app.example/login?redirect=/dashboard");
    const headers = new Headers({ "content-type": "application/vnd.api+json" });
    headers.append("set-cookie", "__Host-conduit_session=tok; Path=/; HttpOnly; Secure");
    await expect(
      signInWith(async () => new Response("{}", { status: 201, headers }))(input),
    ).rejects.toMatchObject({ status: 303, location: "/dashboard" });
    expect(cookies.map(([name]) => name)).toEqual(["__Host-conduit_session"]);
  });

  it("returns the second-factor challenge on a 202, without redirecting", async () => {
    const { event: input, cookies } = submit("https://app.example/login?redirect=/dashboard");
    const body = {
      data: {
        type: "second-factor-challenges",
        id: "challenge-token",
        attributes: { expiresAt: "2026-10-23T00:05:00.000Z" },
      },
      meta: { needsEmailVerification: false },
    };
    const result = await signInWith(async () => new Response(encodeJson(body), { status: 202 }))(
      input,
    );
    expect(result).toEqual({
      kind: "pending",
      secondFactor: { token: "challenge-token", expiresAt: "2026-10-23T00:05:00.000Z" },
      needsEmailVerification: false,
      fields: { email: "ada@example.com" },
    });
    expect(cookies).toEqual([]);
  });

  it("returns needsEmailVerification on a 202 with no primary data", async () => {
    const { event: input } = submit("https://app.example/login");
    const result = await signInWith(
      async () =>
        new Response(encodeJson({ meta: { needsEmailVerification: true } }), {
          status: 202,
        }),
    )(input);
    expect(result).toEqual({
      kind: "pending",
      secondFactor: null,
      needsEmailVerification: true,
      fields: { email: "ada@example.com" },
    });
  });

  it("reports a 202 whose body is not a pending document as unavailable", async () => {
    const { event: input } = submit("https://app.example/login");
    expect(
      await signInWith(async () => new Response("not json", { status: 202 }))(input),
    ).toMatchObject({ status: 503, data: { kind: "unavailable" } });
  });

  it("refuses an off-site redirect target", async () => {
    const { event: input } = submit("https://app.example/login?redirect=https://evil.example");
    await expect(signInWith(async () => new Response("{}"))(input)).rejects.toMatchObject({
      status: 303,
      location: "/home",
    });
  });

  it("reports wrong credentials (401) as invalid, without echoing the password", async () => {
    const { event: input, cookies } = submit("https://app.example/login");
    const result = await signInWith(async () => new Response(null, { status: 401 }))(input);
    expect(result).toEqual({
      status: 400,
      data: {
        kind: "invalid",
        message: "Invalid email or password.",
        retryAfterSeconds: null,
        fields: { email: "ada@example.com" },
      },
    });
    expect(cookies).toEqual([]);
  });

  it("reports a taken address (409) as a conflict, not an outage", async () => {
    const { event: input } = submit("https://app.example/signup");
    expect(await signInWith(async () => new Response(null, { status: 409 }))(input)).toMatchObject({
      status: 409,
      data: { kind: "conflict", message: "An account with these details already exists." },
    });
  });

  it("reports throttling (429) distinctly, with Retry-After", async () => {
    const { event: input } = submit("https://app.example/login");
    const result = await signInWith(
      async () => new Response(null, { status: 429, headers: { "retry-after": "42" } }),
    )(input);
    expect(result).toMatchObject({
      status: 429,
      data: { kind: "rate-limited", retryAfterSeconds: 42 },
    });
  });

  it("reports a failing service as unavailable", async () => {
    const { event: input } = submit("https://app.example/login");
    expect(await signInWith(async () => new Response(null, { status: 502 }))(input)).toMatchObject({
      status: 503,
      data: { kind: "unavailable" },
    });
    const { event: again } = submit("https://app.example/login");
    expect(
      await signInWith(() => Promise.reject(new TypeError("fetch failed")))(again),
    ).toMatchObject({
      status: 503,
      data: { kind: "unavailable" },
    });
  });
});

/** A remote call's event: its URL is the remote endpoint's, not the page's. */
const remote = () => {
  const cookies: Array<[string, string, CookieOptions]> = [];
  const remoteEvent: ActionEvent = {
    request: new Request("https://app.example/_app/remote/abc/signIn", {
      method: "POST",
      headers: { origin: "https://app.example" },
    }),
    url: new URL("https://app.example/_app/remote/abc/signIn?redirect=/elsewhere"),
    getClientAddress: () => "203.0.113.9",
    cookies: { set: (name, value, options) => void cookies.push([name, value, options]) },
  };
  return { cookies, getRequestEvent: () => remoteEvent };
};

const sessionResponse = () => {
  const headers = new Headers();
  headers.append("set-cookie", "__Host-conduit_session=tok; Path=/; HttpOnly; Secure");
  return new Response("{}", { status: 201, headers });
};

const signOut = async (answer: () => Promise<Response>) => {
  const seen: Array<Request> = [];
  const { event: input, cookies } = submit("https://app.example/account?/signOut");
  input.request.headers.set("cookie", "__Host-conduit_session=tok");
  input.request.headers.set("x-forwarded-for", "198.51.100.1");
  const result = await signOutAction(kit, {
    fetch: async (request) => {
      seen.push(request);
      return answer();
    },
    endpoint: "https://auth.internal/api/auth/sessions/current",
    redirectTo: "/login",
  })(input).catch((thrown: Redirect) => thrown);
  return { result, seen, cookies };
};
const clearing = (status: number) => async () =>
  new Response(null, {
    status,
    headers: { "set-cookie": "__Host-conduit_session=; Path=/; Max-Age=0; HttpOnly; Secure" },
  });

describe("signOutAction", () => {
  it("deletes the current session, clears its cookie and redirects", async () => {
    const { result, seen, cookies } = await signOut(clearing(204));
    expect(result).toMatchObject({ status: 303, location: "/login" });
    expect(cookies).toEqual([
      ["__Host-conduit_session", "", { path: "/", maxAge: 0, httpOnly: true, secure: true }],
    ]);
    const [request] = seen;
    assert(request !== undefined);
    expect(request.method).toBe("DELETE");
    expect(request.headers.get("cookie")).toBe("__Host-conduit_session=tok");
    expect(request.headers.get("origin")).toBe("https://app.example");
    expect(request.headers.get("x-forwarded-for")).toBe("203.0.113.9");
  });

  it("counts a session that is already gone (401) as signed out", async () => {
    const { result, cookies } = await signOut(clearing(401));
    expect(result).toMatchObject({ status: 303, location: "/login" });
    expect(cookies).toHaveLength(1);
  });

  it.each([
    ["a 5xx", clearing(502)],
    ["a CSRF refusal", clearing(403)],
    ["a call that throws", () => Promise.reject(new TypeError("fetch failed"))],
  ])("never claims a sign-out that did not happen: %s", async (_, answer) => {
    const { result, cookies } = await signOut(answer);
    expect(result).toMatchObject({ status: 503, data: { kind: "unavailable" } });
    expect(cookies).toEqual([]);
  });
});

/** The page's `form` for an action's result, as SvelteKit's generated types unwrap it. */
type FormOf<Result> = Result extends ActionFailure<infer Data> ? Data : Result;

describe("with SvelteKit's own redirect and fail", () => {
  const options = {
    fetch: async () => new Response(null, { status: 401 }),
    endpoint: "https://auth.internal/api/auth/sessions",
    redirectTo: "/",
    fallback: "/",
    body: () => null,
    fields: () => ({ email: "ada@example.com" }),
  };

  it("types the failure's data, which the page reads as `form`", async () => {
    const result = await credentialAction(
      { redirect, fail },
      options,
    )(submit("https://app.example/login").event);
    expectTypeOf<FormOf<typeof result>>().toEqualTypeOf<
      CredentialFailure<{ email: string }> | CredentialPending<{ email: string }>
    >();
    expect(isActionFailure(result)).toBe(true);
  });

  it("types a failed sign-out's data", async () => {
    const result = await signOutAction(
      { redirect, fail },
      { ...options, fetch: () => Promise.reject(new TypeError("fetch failed")) },
    )(submit("https://app.example/account").event);
    expectTypeOf<FormOf<typeof result>>().toEqualTypeOf<SignOutFailure>();
    expect(isActionFailure(result)).toBe(true);
  });
});

describe("remote functions", () => {
  type Credential = { readonly email: string; readonly password: string; readonly next: string };
  const input: Credential = { email: "ada@example.com", password: "hunter2", next: "/dashboard" };

  const options = (answer: () => Promise<Response>, seen?: Array<Request>) => ({
    fetch: async (request: Request) => {
      seen?.push(request);
      return answer();
    },
    endpoint: "https://auth.internal/api/auth/sessions",
    body: (credential: Credential) => ({
      data: {
        type: "sessions",
        attributes: {
          credential: {
            method: "password",
            email: credential.email,
            password: credential.password,
          },
        },
      },
    }),
    fields: (credential: Credential) => ({ email: credential.email }),
    target: (credential: Credential) => credential.next,
    fallback: "/home",
  });

  it("form: sets the session cookie and redirects to the validated target from the input", async () => {
    const { cookies, getRequestEvent } = remote();
    const seen: Array<Request> = [];
    await expect(
      credentialForm(
        { getRequestEvent, redirect: kit.redirect },
        options(async () => sessionResponse(), seen),
      )(input),
    ).rejects.toMatchObject({ status: 303, location: "/dashboard" });
    expect(cookies.map(([name, , cookie]) => [name, cookie.httpOnly, cookie.secure])).toEqual([
      ["__Host-conduit_session", true, true],
    ]);
    expect(seen[0]?.headers.get("origin")).toBe("https://app.example");
  });

  it("form: refuses an off-site target from the input", async () => {
    const { getRequestEvent } = remote();
    await expect(
      credentialForm(
        { getRequestEvent, redirect: kit.redirect },
        options(async () => sessionResponse()),
      )({ ...input, next: "https://evil.example" }),
    ).rejects.toMatchObject({ status: 303, location: "/home" });
  });

  it("form: returns 401 and 429 as distinguishable failures, setting no cookie", async () => {
    const { cookies, getRequestEvent } = remote();
    const signIn = (answer: () => Promise<Response>) =>
      credentialForm({ getRequestEvent, redirect: kit.redirect }, options(answer))(input);
    expect(await signIn(async () => new Response(null, { status: 401 }))).toEqual({
      kind: "invalid",
      message: "Invalid email or password.",
      retryAfterSeconds: null,
      fields: { email: "ada@example.com" },
    });
    expect(
      await signIn(
        async () => new Response(null, { status: 429, headers: { "retry-after": "7" } }),
      ),
    ).toEqual({
      kind: "rate-limited",
      message: "Too many attempts. Please wait and try again.",
      retryAfterSeconds: 7,
      fields: { email: "ada@example.com" },
    });
    expect(cookies).toEqual([]);
  });

  it("form: returns the pending step on a 202, without redirecting", async () => {
    const { getRequestEvent } = remote();
    const result = await credentialForm(
      { getRequestEvent, redirect: kit.redirect },
      options(
        async () =>
          new Response(encodeJson({ meta: { needsEmailVerification: true } }), { status: 202 }),
      ),
    )(input);
    expect(result).toEqual({
      kind: "pending",
      secondFactor: null,
      needsEmailVerification: true,
      fields: { email: "ada@example.com" },
    });
  });

  it("command: sets the cookie and answers the target instead of redirecting", async () => {
    const { cookies, getRequestEvent } = remote();
    expect(
      await credentialCommand(
        { getRequestEvent },
        options(async () => sessionResponse()),
      )(input),
    ).toEqual({ kind: "signed-in", location: "/dashboard" });
    expect(cookies.map(([name]) => name)).toEqual(["__Host-conduit_session"]);
  });

  it("command: answers 401, 429 and faults as distinct failures with their statuses", async () => {
    const { getRequestEvent } = remote();
    const signIn = (answer: () => Promise<Response>) =>
      credentialCommand({ getRequestEvent }, options(answer))(input);
    expect(await signIn(async () => new Response(null, { status: 401 }))).toMatchObject({
      kind: "failed",
      status: 400,
      failure: { kind: "invalid" },
    });
    expect(
      await signIn(
        async () => new Response(null, { status: 429, headers: { "retry-after": "3" } }),
      ),
    ).toMatchObject({
      kind: "failed",
      status: 429,
      failure: { kind: "rate-limited", retryAfterSeconds: 3 },
    });
    expect(await signIn(() => Promise.reject(new TypeError("fetch failed")))).toMatchObject({
      kind: "failed",
      status: 503,
      failure: { kind: "unavailable" },
    });
  });

  it("defaults the target to the event URL's redirect parameter", async () => {
    const { getRequestEvent } = remote();
    const { target: _target, ...withoutTarget } = options(async () => sessionResponse());
    expect(await credentialCommand({ getRequestEvent }, withoutTarget)(input)).toEqual({
      kind: "signed-in",
      location: "/elsewhere",
    });
  });
});

describe("against the real auth handler", () => {
  it("relays the token as a cookie only, and locals.auth carries no credential", async () => {
    const server = makeServerFixture();
    const signUp = await server.handler(
      new Request("http://auth.internal/users", {
        method: "POST",
        headers: { "content-type": "application/vnd.api+json" },
        body: encodeJson({
          data: {
            type: "users",
            attributes: { email: "ada@example.com", password: "password-123-strong" },
          },
        }),
      }),
    );
    expect(signUp.status).toBe(201);

    // Sign in through the form action: the session reaches the browser as a cookie.
    const bodies: Array<string> = [];
    const { event: input, cookies } = submit("https://app.example/login?redirect=/dashboard");
    const action = credentialAction(kit, {
      fetch: async (request) => {
        // The app and its auth service share an origin in production; here the
        // handler runs under another, so the app origin is not one it trusts.
        const sameOrigin = new Request(request);
        sameOrigin.headers.delete("origin");
        const response = await server.handler(sameOrigin);
        bodies.push(await response.clone().text());
        return response;
      },
      endpoint: "http://auth.internal/sessions",
      body: (form) => ({
        data: {
          type: "sessions",
          attributes: {
            credential: {
              method: "password",
              email: formText(form, "email"),
              password: "password-123-strong",
            },
          },
        },
      }),
      fields: (form) => ({ email: formText(form, "email") }),
      fallback: "/home",
    });
    await expect(action(input)).rejects.toMatchObject({ status: 303, location: "/dashboard" });
    const relayed = cookies.find(([name]) => name === "conduit_session");
    assert(relayed !== undefined, "the action relayed the session cookie");
    const [, token, cookieOptions] = relayed;
    expect(cookieOptions.httpOnly).toBe(true);
    expect(bodies).toHaveLength(1);
    expect(bodies[0]).not.toContain(token);

    // Resolve it on the next request over the auth service's own session read.
    const remoteSession = Http.RemoteSession.make({
      fetcher: server.handler,
      baseUrl: "http://auth.internal",
      prefix: "",
    });
    const hook = handle({
      cookies: { secure: false },
      lookup: (request, requestEvent) =>
        remoteSession.read(request, { clientAddress: requestEvent.getClientAddress() }),
      failure: { mode: "closed" },
    });
    const locals: Locals = {};
    await hook({
      event: {
        request: new Request("https://app.example/page", {
          headers: { cookie: `conduit_session=${token}` },
        }),
        getClientAddress: () => "203.0.113.9",
        cookies: { get: (name: string) => (name === "conduit_session" ? token : undefined) },
        locals,
      },
      resolve: () => new Response("page"),
    });
    const resolved = locals.auth?.session;
    assert(resolved !== null && resolved !== undefined, "the viewer is signed in");
    expect(resolved.session.id).toBe(createHash("sha256").update(token).digest("hex"));
    // A `load` that returns `locals.auth` serializes no credential into the page.
    expect(encodeUnknown(locals.auth)).not.toContain(token);
  });
});

/** A form post from the app's page, carried to the in-process auth handler. */
const actionEvent = () => {
  const cookies: Array<[string, string, CookieOptions]> = [];
  const actionInput: ActionEvent = {
    request: new Request("https://app.example/login", { method: "POST" }),
    url: new URL("https://app.example/login?redirect=/dashboard"),
    getClientAddress: () => "203.0.113.9",
    cookies: { set: (name, value, options) => void cookies.push([name, value, options]) },
  };
  return { cookies, actionInput };
};

describe("submitCredential against the auth handler", () => {
  const credential = { email: "kit@example.com", password: "correct horse battery staple" };

  it("signs up at POST /users and signs in at POST /sessions, relaying the session cookie", async () => {
    const server = makeServerFixture();
    const post = (path: string, body: (input: typeof credential) => Schema.Json) => {
      const { cookies, actionInput } = actionEvent();
      return submitCredential(actionInput, credential, {
        fetch: server.handler,
        endpoint: `http://localhost${path}`,
        body,
        fields: ({ email }) => ({ email }),
        fallback: "/home",
      }).then((answer) => ({ answer, names: cookies.map(([name]) => name) }));
    };

    const signedUp = await post("/users", (input) => ({
      data: { type: "users", attributes: input },
    }));
    expect(signedUp.answer).toEqual({ kind: "signed-in", location: "/dashboard" });
    expect(signedUp.names).toContain("conduit_session");

    const signIn = (password: string) =>
      post("/sessions", ({ email }) => ({
        data: {
          type: "sessions",
          attributes: { credential: { method: "password", email, password } },
        },
      }));
    const loggedIn = await signIn(credential.password);
    expect(loggedIn.answer).toEqual({ kind: "signed-in", location: "/dashboard" });
    expect(loggedIn.names).toContain("conduit_session");

    // A sign-out through the action ends the session at the handler.
    const live = actionEvent();
    await submitCredential(live.actionInput, credential, {
      fetch: server.handler,
      endpoint: "http://localhost/sessions",
      body: ({ email, password }) => ({
        data: {
          type: "sessions",
          attributes: { credential: { method: "password", email, password } },
        },
      }),
      fields: () => null,
      fallback: "/home",
    });
    const cookie = live.cookies.map(([name, value]) => `${name}=${value}`).join("; ");
    const current = () =>
      server.handler(new Request("http://localhost/sessions/current", { headers: { cookie } }));
    expect((await current()).status).toBe(200);
    const leaving = actionEvent();
    leaving.actionInput.request.headers.set("cookie", cookie);
    leaving.actionInput.request.headers.set("origin", "http://localhost");
    await expect(
      signOutAction(kit, {
        fetch: server.handler,
        endpoint: "http://localhost/sessions/current",
        redirectTo: "/login",
      })(leaving.actionInput),
    ).rejects.toMatchObject({ status: 303, location: "/login" });
    expect(leaving.cookies.find(([name]) => name === "conduit_session")?.[1]).toBe("");
    expect((await current()).status).toBe(401);

    // A refused credential maps the JSON:API error document's status.
    const refused = await signIn("wrong password, entirely");
    expect(refused.answer).toMatchObject({ kind: "failed", failure: { kind: "invalid" } });
    expect(refused.names).toEqual([]);
  });
});
