/**
 * Session context and geo-binding over HTTP (integration, real `Http.make`
 * over the in-memory fixture): a sign-in records the client's context, and
 * `SessionGeoBindingPlugin` refuses the session from another country.
 */
import { describe, expect, it } from "vite-plus/test";
import * as Array from "effect/Array";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Schema from "effect/Schema";
import { countryHeader } from "../ClientContext.ts";
import { makeCookieJarFetch, makeServerFixture } from "../client/testing/fixture.ts";
import { composePlugins, Hooks } from "../Hooks.ts";
import { SessionGeoBindingPlugin, type SessionGeoBindingOptions } from "./SessionGeoBinding.ts";

const FIREFOX_MAC =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:133.0) Gecko/20100101 Firefox/133.0";

const toJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

const headersFor = (country?: string) => ({
  "content-type": "application/vnd.api+json",
  "user-agent": FIREFOX_MAC,
  ...(country !== undefined && { "x-country": country }),
});

const CurrentSession = Schema.Struct({
  data: Schema.Struct({
    attributes: Schema.Struct({ attributes: Schema.Record(Schema.String, Schema.Json) }),
  }),
});

/** A fixture with the plugin (unless `binding` is `false`), signed up from `country`. */
const signedUpFrom = async (country?: string, binding: SessionGeoBindingOptions | false = {}) => {
  const server = makeServerFixture({
    clientGeo: countryHeader("x-country"),
    ...(binding !== false && {
      hooks: composePlugins([SessionGeoBindingPlugin(binding)]).pipe(Layer.provide(Hooks.Default)),
    }),
  });
  const browser = makeCookieJarFetch(server.handler);
  const signUp = await browser("http://client.test/users", {
    method: "POST",
    headers: headersFor(country),
    body: toJson({
      data: {
        type: "users",
        attributes: { email: "ada@example.com", password: "password-123-strong" },
      },
    }),
  });
  expect(signUp.status).toBe(201);
  const current = (from?: string) =>
    browser("http://client.test/sessions/current", { headers: headersFor(from) });
  return { server, current };
};

describe("session client context", () => {
  it("records the browser family and country, never the raw user agent", async () => {
    const { server, current } = await signedUpFrom("au", false);

    const [stored] = Array.fromIterable(MutableHashMap.values(server.sessions));
    expect(stored?.attributes["clientContext"]).toEqual({
      userAgent: "Firefox on macOS",
      country: "AU",
    });

    const response = await current("AU");
    expect(response.status).toBe(200);
    const body = Schema.decodeUnknownSync(CurrentSession)(await response.json());
    expect(body.data.attributes.attributes["clientContext"]).toEqual({
      userAgent: "Firefox on macOS",
      country: "AU",
    });
  });
});

describe("SessionGeoBindingPlugin", () => {
  it("serves the session in the country it was issued in", async () => {
    const { current } = await signedUpFrom("AU");
    expect((await current("au")).status).toBe(200);
  });

  it("refuses the session from another country with the plain 401", async () => {
    const { current } = await signedUpFrom("AU");
    const response = await current("NZ");
    expect(response.status).toBe(401);
    expect(await response.text()).not.toContain("NZ");
  });

  it("lets a request with no country through unless told to refuse it", async () => {
    expect((await (await signedUpFrom("AU")).current()).status).toBe(200);
    const strict = await signedUpFrom("AU", { refuseUnknownCountry: true });
    expect((await strict.current()).status).toBe(401);
  });

  it("lets a session that recorded no country through", async () => {
    const { current } = await signedUpFrom(undefined, { refuseUnknownCountry: true });
    expect((await current("NZ")).status).toBe(200);
  });
});
