import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { KeyValueStore } from "effect/persistence";
import * as Auth from "@thomasfosterau/effect-auth";
import { createAuthClient } from "@thomasfosterau/effect-auth/client";
import { makeCookieJarFetch } from "@thomasfosterau/effect-auth/client/testing";
import * as Http from "@thomasfosterau/effect-auth/http";
import * as Fake from "./FakeWorkOS.fixtures.ts";
import * as Backend from "./index.ts";
import { RevokedSessions } from "./Session.ts";

const BASE = "http://app.test";
const email = "ada@example.com";
const password = "correct horse battery staple";

/** `Http.make` over the WorkOS backend and a fake WorkOS, with a browser. */
const withServer = async (fakeOptions: Fake.FakeOptions = {}) => {
  const fake = await Effect.runPromise(Fake.make(fakeOptions));
  const services = Backend.layerHttpClient(Fake.testConfig({ clockSkewLeeway: 0 })).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        fake.layer,
        Auth.Hooks.Hooks.Default,
        Auth.KeyValueStores.OAuthStateStoreKV.pipe(Layer.provide(KeyValueStore.layerMemory)),
        Auth.RootSecret.RootSecret.layer("a-root-secret-of-at-least-32-bytes-long").pipe(
          Layer.orDie,
        ),
        RevokedSessions.layerMemory,
      ),
    ),
  );
  const { handler } = Http.make({ services, cookie: { secure: false }, ipRateLimit: false });
  const responses: Array<Response> = [];
  const fetch = makeCookieJarFetch(async (request) => {
    const response = await handler(request);
    responses.push(response.clone());
    return response;
  });
  return { fake, responses, client: createAuthClient({ baseUrl: BASE, fetch }) };
};

describe("Http.make over WorkOS", () => {
  it.effect("signs up, signs in, refreshes behind the cookie and signs out", () =>
    Effect.gen(function* () {
      const { fake, responses, client } = yield* Effect.promise(() =>
        withServer({ accessTokenTtl: 2 }),
      );
      yield* Effect.promise(() => client.signUp({ email, password, name: "Ada Lovelace" }));
      const signedIn = yield* Effect.promise(() => client.signIn({ email, password }));
      expect(signedIn.user?.email).toBe(email);
      const session = Option.getOrUndefined(yield* Effect.promise(() => client.getSession()));
      expect(session?.user.id).toBe(signedIn.user?.id);

      const refreshes = () =>
        fake.calls.filter((call) => call.body?.grant_type === "refresh_token").length;
      expect(refreshes()).toBe(0);
      yield* Effect.promise(() => new Promise((resolve) => setTimeout(resolve, 2_100)));
      const before = responses.length;
      const refreshed = Option.getOrUndefined(yield* Effect.promise(() => client.getSession()));
      expect(refreshed?.user.id).toBe(signedIn.user?.id);
      expect(refreshes()).toBe(1);
      const answer = responses[before];
      assert(answer !== undefined);
      const setCookie = answer.headers.getSetCookie().join("\n");
      expect(setCookie).toMatch(/w1~/);
      expect(answer.headers.get("cache-control")).toContain("no-store");
      expect(yield* Effect.promise(() => answer.text())).not.toMatch(/w1~/);
      // The browser now holds the reissued cookie: no second refresh.
      yield* Effect.promise(() => client.getSession());
      expect(refreshes()).toBe(1);

      const current = refreshed?.session.id;
      expect(fake.sessionStatus(current ?? "")).toBe("active");
      yield* Effect.promise(() => client.signOut());
      expect(fake.sessionStatus(current ?? "")).toBe("inactive");
      expect(Option.isNone(yield* Effect.promise(() => client.getSession()))).toBe(true);
    }),
  );
});
