import { afterAll, assert, beforeAll, describe, expect, expectTypeOf, it } from "vite-plus/test";
import { type ActionFailure, fail, isActionFailure, isRedirect, redirect } from "@sveltejs/kit";
import type { Handle } from "@sveltejs/kit/hooks";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import type { LocalsAuth } from "./Handle.ts";
import * as SvelteKit from "./SvelteKit.ts";

const ORIGIN = "https://app.example";
const PASSWORD = "correct horse battery staple";

const services = Auth.Services.layer({
  sessions: "consumer",
  links: { verifyEmail: `${ORIGIN}/verify`, resetPassword: `${ORIGIN}/reset` },
  hooks: Auth.Hooks.Hooks.Unthrottled,
  rootSecret: Testing.testRootSecretLayer,
}).pipe(Layer.provideMerge(Testing.memoryStores), Layer.provide(Auth.Delivery.EmailSender.logging));

const makeAuth = (
  options: Partial<
    SvelteKit.SvelteKitOptions<Layer.Error<typeof services>, ActionFailure<unknown>>
  > = {},
) =>
  SvelteKit.make({
    redirect,
    fail,
    services,
    origin: ORIGIN,
    onLookupFailure: "fail",
    strict: true,
    ...options,
  });

/** Renders the route. */
const resolve = () => new Response("page");

/** An adapter that knows no address. */
const noAddress = (): string => {
  throw new TypeError("no address while prerendering");
};

/** The `locals` the hook fills. */
interface Locals {
  auth?: LocalsAuth;
}

/** A browser: one cookie jar, and the address its connection comes from. */
const browser = (address: () => string = () => "203.0.113.9") => {
  const jar = MutableHashMap.empty<string, string>();
  const cookies = {
    get: (name: string) => Option.getOrUndefined(MutableHashMap.get(jar, name)),
    set: (name: string, value: string, options: { readonly maxAge?: number }) => {
      if (options.maxAge === 0) MutableHashMap.remove(jar, name);
      else MutableHashMap.set(jar, name, value);
    },
  };
  const event = (path: string, init: RequestInit = {}) => {
    const url = new URL(path, ORIGIN);
    const headers = new Headers(init.headers);
    headers.set("origin", ORIGIN);
    headers.set(
      "cookie",
      Array.join(
        Array.map(Array.fromIterable(jar), ([name, value]) => `${name}=${value}`),
        "; ",
      ),
    );
    const locals: Locals = {};
    return {
      url,
      request: new Request(url, { ...init, headers }),
      getClientAddress: address,
      cookies,
      locals,
    };
  };
  const submit = (path: string, fields: Record<string, string>) =>
    event(path, { method: "POST", body: new URLSearchParams(fields) });
  return { jar, event, submit };
};

/** Where an action redirected to. */
const redirectOf = async (action: Promise<unknown>): Promise<string> => {
  const [settled] = await Promise.allSettled([action]);
  if (settled.status === "fulfilled") return "no redirect";
  return isRedirect(settled.reason) ? settled.reason.location : Promise.reject(settled.reason);
};

describe("SvelteKit.make", () => {
  let auth: SvelteKit.SvelteKitAuth<ActionFailure<unknown>>;
  beforeAll(async () => {
    auth = await makeAuth();
  });
  afterAll(() => auth.dispose());

  const viewerOf = async (visitor: ReturnType<typeof browser>) => {
    const event = visitor.event("/account");
    await auth.handle({ event, resolve });
    return event.locals.auth?.session?.user.id;
  };

  it("signs a visitor up, in and out through the forms", async () => {
    const visitor = browser();
    const ada = { email: "ada@example.com", password: PASSWORD };
    const signUp = auth.actions.signUp({ redirectTo: "/welcome" });
    expect(await redirectOf(signUp(visitor.submit("/signup", { ...ada, name: "Ada" })))).toBe(
      "/welcome",
    );
    const userId = await viewerOf(visitor);
    expect(userId).toBeDefined();

    const signOut = auth.actions.signOut({ redirectTo: "/login" });
    expect(await redirectOf(signOut(visitor.submit("/account?/signOut", {})))).toBe("/login");
    expect(await viewerOf(visitor)).toBeUndefined();

    const signIn = auth.actions.signIn({ redirectTo: "/account" });
    expect(await redirectOf(signIn(visitor.submit("/login?redirect=/inbox", ada)))).toBe("/inbox");
    expect(await viewerOf(visitor)).toBe(userId);
  });

  it("answers a refused sign-in with the form's email and never its password", async () => {
    const signIn = auth.actions.signIn({
      redirectTo: "/account",
      messages: { invalid: "Try again." },
    });
    const result = await signIn(
      browser().submit("/login", { email: "nobody@example.com", password: PASSWORD }),
    );
    expect(isActionFailure(result)).toBe(true);
    assert("data" in result);
    expect(result.status).toBe(400);
    expectTypeOf(result.data.fields).toEqualTypeOf<SvelteKit.SignInFields>();
    expect(result.data).toEqual({
      kind: "invalid",
      message: "Try again.",
      retryAfterSeconds: null,
      fields: { email: "nobody@example.com" },
    });
  });

  it("serves the auth API under the prefix, without rendering the route", async () => {
    const api = await auth.handle({
      event: browser().event("/api/auth/sessions/current"),
      resolve,
    });
    expect(api.status).toBe(401);
    const page = await auth.handle({ event: browser().event("/api/authors"), resolve });
    expect(await page.text()).toBe("page");
  });

  it("refuses the auth API to another site's page", async () => {
    const { request, ...event } = browser().event("/api/auth/sessions/current", {
      method: "DELETE",
    });
    const forged = new Request(request);
    forged.headers.set("origin", "https://evil.example");
    const response = await auth.handle({
      event: { ...event, request: forged },
      resolve,
    });
    expect(response.status).toBe(403);
  });

  it("is SvelteKit's own Handle", () => {
    const handle: Handle = auth.handle;
    expectTypeOf(handle).toBeFunction();
  });
});

/** The statuses of `count` sign-in attempts, each claiming an address of its own. */
const attempts = async (address: () => string, count: number) => {
  const auth = await makeAuth();
  const visitor = browser(address);
  const attempt = (index: number): Promise<number> =>
    auth
      .handle({
        event: visitor.event("/api/auth/sessions", {
          method: "POST",
          headers: {
            "content-type": "application/vnd.api+json",
            "x-forwarded-for": `198.51.100.${index}`,
          },
          body: `{"data":{"type":"sessions","attributes":{"credential":{"method":"password","email":"a${index}@example.com","password":"${PASSWORD}"}}}}`,
        }),
        resolve,
      })
      .then((response) => response.status);
  const statuses = await Effect.runPromise(
    Effect.forEach(Array.range(1, count), (index) => Effect.promise(() => attempt(index)), {
      concurrency: 1,
    }),
  );
  await auth.dispose();
  return statuses;
};

describe("SvelteKit.make's client address", () => {
  it("limits attempts by SvelteKit's address, whatever address the browser claims", async () => {
    const statuses = await attempts(() => "203.0.113.9", 11);
    expect(statuses[0]).toBe(401);
    expect(statuses).toContain(429);
  });

  it("believes no address when the adapter has none", async () => {
    expect(await attempts(noAddress, 1)).toEqual([429]);
  });
});

describe("SvelteKit.make's options", () => {
  it("resolves the session under the handler's own cookie name and prefix", async () => {
    const auth = await makeAuth({
      cookie: { name: "app_session", secure: false },
      prefix: "/auth",
      origin: `${ORIGIN}/`,
    });
    const visitor = browser();
    const signUp = auth.actions.signUp({ redirectTo: "/" });
    const grace = { email: "grace@example.com", password: PASSWORD };
    expect(await redirectOf(signUp(visitor.submit("/signup", grace)))).toBe("/");
    expect(MutableHashMap.has(visitor.jar, "app_session")).toBe(true);
    const event = visitor.event("/account");
    await auth.handle({ event, resolve });
    expect(event.locals.auth?.session).not.toBeNull();
    await auth.dispose();
  });

  it.each(["", "app.example", "ftp://app.example"])("refuses %j as the origin", async (origin) => {
    await expect(makeAuth({ origin })).rejects.toBeInstanceOf(SvelteKit.SvelteKitOriginError);
  });

  const broken = Layer.effect(
    Auth.SessionService.SessionService,
    Effect.map(Auth.SessionService.SessionService, (sessions) => ({
      ...sessions,
      validateSession: () =>
        Effect.fail(new Auth.Errors.AuthError({ message: "database unreachable" })),
    })),
  ).pipe(Layer.provideMerge(services));
  const visit = async (onLookupFailure: "sign-out" | "fail") => {
    const auth = await makeAuth({ services: broken, onLookupFailure });
    const visitor = browser();
    MutableHashMap.set(visitor.jar, "__Host-conduit_session", "token");
    const event = visitor.event("/account");
    return auth
      .handle({ event, resolve })
      .then(() => event.locals.auth)
      .finally(auth.dispose);
  };

  it("renders the page signed out on a lookup fault, or fails, as it was told", async () => {
    expect(await visit("sign-out")).toEqual({ session: null, outcome: "degraded" });
    await expect(visit("fail")).rejects.toThrow(/Session read returned 5/);
  });
});
