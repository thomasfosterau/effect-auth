import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Path from "effect/Path";
import * as Array from "effect/Array";
import * as Schema from "effect/Schema";
import * as HttpServer from "./HttpServer.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { Etag, HttpPlatform, HttpRouter } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import type { AuthServices } from "./HttpServer.ts";
import { Hooks } from "../Hooks.ts";
import { AuthApi } from "./HttpApi.ts";
import { RateLimiter, RateLimitStore, type TokenBucketState } from "../RateLimit.ts";
import { memoryRateLimitStore } from "../testing/MemoryStores.ts";
import {
  handlerFor,
  makeFixture,
  authRequest,
  PW,
  getRequest,
  CURRENT_SESSION,
  toJson,
  signUpDocument,
  inSequence,
  sessionIdFromSetCookie,
  PW2,
  asCookie,
  signUp,
  jsonBody,
  writeRequest,
  ErrorDocumentBody,
  type Handler,
  deviceDecisionRequest,
  ipRateLimitHooks,
} from "../testing/HttpFixture.ts";

const MessageBody = Schema.Struct({ message: Schema.String });

describe("CSRF protection (trusted origins)", () => {
  it.effect("rejects state-changing requests from untrusted origins with 403", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        trustedOrigins: ["https://app.example.com"],
        sameOriginBrowser: false,
      });
      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "a@b.com", password: PW },
            { origin: "https://evil.example" },
          ),
        ),
      );
      expect(res.status).toBe(403);
    }),
  );

  it.effect("allows same-origin, trusted-origin, and origin-less requests", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        trustedOrigins: ["https://app.example.com"],
        sameOriginBrowser: false,
      });

      // Same origin as the request URL.
      const same = yield* Effect.promise(() =>
        handler(
          authRequest("sign-up", { email: "s@b.com", password: PW }, { origin: "http://test" }),
        ),
      );
      expect(same.status).toBe(201);

      // Explicitly trusted cross-origin.
      const trusted = yield* Effect.promise(() =>
        handler(
          authRequest(
            "sign-up",
            { email: "t@b.com", password: PW },
            { origin: "https://app.example.com" },
          ),
        ),
      );
      expect(trusted.status).toBe(201);

      // No Origin header (curl / server-to-server).
      const none = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "n@b.com", password: PW })),
      );
      expect(none.status).toBe(201);
    }),
  );

  it.effect("does not block safe methods on origin mismatch", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });
      const res = yield* Effect.promise(() =>
        handler(getRequest(CURRENT_SESSION, { origin: "https://evil.example" })),
      );
      // Passes CSRF (GET) and reaches the handler, which answers 401.
      expect(res.status).toBe(401);
    }),
  );

  it.effect("uses Referer as CSRF fallback when Origin is absent", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });

      // Referer with a matching origin → allowed.
      const sameReferer = yield* Effect.promise(() =>
        handler(
          new Request("http://test/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json", referer: "http://test/page" },
            body: toJson(signUpDocument({ email: "a@b.com", password: PW })),
          }),
        ),
      );
      expect(sameReferer.status).toBe(201);

      // Referer with a cross-origin → blocked.
      const crossReferer = yield* Effect.promise(() =>
        handler(
          new Request("http://test/users", {
            method: "POST",
            headers: {
              "content-type": "application/vnd.api+json",
              referer: "https://evil.example/page",
            },
            body: toJson(signUpDocument({ email: "b@b.com", password: PW })),
          }),
        ),
      );
      expect(crossReferer.status).toBe(403);
    }),
  );

  it("exempts only the cross-site protocol endpoints, in their exact spelling", async () => {
    const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });
    const evil = { origin: "https://evil.example" };
    const postFrom = (path: string) =>
      handler(new Request(`http://test${path}`, { method: "POST", headers: evil }));

    // The token endpoint, dynamic registration, the SAML ACS and SLO endpoints
    // and back-channel logout are posted to cross-site by design and carry their own proof: they reach the router
    // (here `404`, their modules are not configured), never `403`.
    await inSequence(
      [
        "/oauth2/token",
        "/oauth2/revoke",
        "/oauth2/introspect",
        "/oauth2/par",
        "/register",
        "/sso/saml/acs/acme",
        "/sso/saml/slo/acme",
        "/sso/oidc/backchannel-logout/acme",
      ],
      async (path) => {
        expect((await postFrom(path)).status).not.toBe(403);
      },
    );
    // Any other spelling, a neighbouring path or another method meets the gate.
    await inSequence(
      [
        "/OAuth2/Token",
        "/oauth2/token/",
        "/oauth2/revoke/",
        "/oauth2/introspect/",
        "/register/client-1",
        "/sso/saml/acs/acme/",
        "/sso/saml/acs",
        "/sso/saml/slo/acme/",
        "/sso/oidc/backchannel-logout",
        "/sso/callback",
        "/sso-authorizations",
      ],
      async (path) => {
        expect((await postFrom(path)).status).toBe(403);
      },
    );
    const put = await handler(
      new Request("http://test/register", { method: "PUT", headers: evil }),
    );
    expect(put.status).toBe(403);
  });

  it.effect("applies the CSRF check to POST /tokens (JWT issuance)", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { trustedOrigins: [], sameOriginBrowser: false });

      // Minting a JWT from a cross-origin Referer should be blocked.
      const res = yield* Effect.promise(() =>
        handler(
          new Request("http://test/tokens", {
            method: "POST",
            headers: { referer: "https://evil.example/page" },
          }),
        ),
      );
      // Blocked by CSRF (not 401 or 404 — those would mean CSRF was bypassed).
      expect(res.status).toBe(403);
    }),
  );
  it.effect("refuses a write that carries the session cookie and no origin signal", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { sameOriginBrowser: false });
      const up = yield* Effect.promise(() =>
        handler(
          authRequest("sign-up", { email: "a@b.com", password: PW }, { origin: "http://test" }),
        ),
      );
      const sid = sessionIdFromSetCookie(up);
      const change = (headers: Record<string, string>) =>
        handler(authRequest("change-password", { currentPassword: PW, newPassword: PW2 }, headers));

      // A server-side caller that forwards the cookie without the browser's headers.
      expect((yield* Effect.promise(() => change(asCookie(sid)))).status).toBe(403);
      // The browser's own request names where it came from.
      expect(
        (yield* Effect.promise(() => change({ ...asCookie(sid), "sec-fetch-site": "same-origin" })))
          .status,
      ).toBe(204);
      // A bearer caller sends no cookie, so it passes without one.
      const bearer = yield* Effect.promise(() =>
        handler(
          authRequest(
            "change-password",
            { currentPassword: PW2, newPassword: PW },
            { authorization: `Bearer ${sid}` },
          ),
        ),
      );
      expect(bearer.status).not.toBe(403);
    }),
  );

  it.effect("decides by Sec-Fetch-Site before Origin", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), {
        trustedOrigins: ["https://app.example.com"],
        sameOriginBrowser: false,
      });
      const signUpFrom = (email: string, headers: Record<string, string>) =>
        handler(authRequest("sign-up", { email, password: PW }, headers));

      // Cross-site and same-site pass only with a trusted Origin.
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("x@b.com", {
            "sec-fetch-site": "cross-site",
            origin: "https://evil.example",
          }),
        )).status,
      ).toBe(403);
      expect(
        (yield* Effect.promise(() => signUpFrom("y@b.com", { "sec-fetch-site": "cross-site" })))
          .status,
      ).toBe(403);
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("z@b.com", {
            "sec-fetch-site": "cross-site",
            origin: "https://app.example.com",
          }),
        )).status,
      ).toBe(201);
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("s@b.com", {
            "sec-fetch-site": "same-site",
            origin: "https://evil.example",
          }),
        )).status,
      ).toBe(403);
      // A navigation the user started is never a write the page asked for.
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("n@b.com", { "sec-fetch-site": "none", origin: "http://test" }),
        )).status,
      ).toBe(403);
      expect(
        (yield* Effect.promise(() => signUpFrom("u@b.com", { "sec-fetch-site": "sideways" })))
          .status,
      ).toBe(403);
      // Same-origin passes, whatever a Referer says.
      expect(
        (yield* Effect.promise(() =>
          signUpFrom("o@b.com", {
            "sec-fetch-site": "same-origin",
            referer: "https://evil.example/page",
          }),
        )).status,
      ).toBe(201);
    }),
  );

  it.effect(
    "in report mode, logs what Fetch Metadata would refuse and applies only the Origin check",
    () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const handler = handlerFor(makeFixture(), {
          sameOriginBrowser: false,
          csrf: { fetchMetadata: "report" },
          layer: Logger.layer([collector]),
        });
        const up = yield* Effect.promise(() =>
          handler(
            authRequest("sign-up", { email: "a@b.com", password: PW }, { origin: "http://test" }),
          ),
        );
        const sid = sessionIdFromSetCookie(up);
        expect(logs.some((log) => log.message.includes("CSRF"))).toBe(false);

        const change = yield* Effect.promise(() =>
          handler(
            authRequest(
              "change-password",
              { currentPassword: PW, newPassword: PW2 },
              asCookie(sid),
            ),
          ),
        );
        expect(change.status).toBe(204);
        expect(
          logs.some(
            (log) => log.level === "Warn" && log.message.includes("CSRF check (report mode)"),
          ),
        ).toBe(true);

        // What the Origin check refuses is still refused.
        const evil = yield* Effect.promise(() =>
          handler(
            authRequest(
              "sign-up",
              { email: "e@b.com", password: PW },
              { "sec-fetch-site": "cross-site", origin: "https://evil.example" },
            ),
          ),
        );
        expect(evil.status).toBe(403);
      }),
  );

  it("refuses the simple-request content types on a cookie-authenticated JSON:API route", async () => {
    const handler = handlerFor(makeFixture());
    const sid = await signUp(handler, "a@b.com");
    const body = toJson({
      data: {
        type: "user-passwords",
        id: "me",
        attributes: { currentPassword: PW, newPassword: PW2 },
      },
    });
    await inSequence(
      [
        "text/plain",
        "text/plain; application/json",
        "text/plain;charset=UTF-8",
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded; application/vnd.api+json",
        "multipart/form-data; boundary=x",
        "multipart/form-data; boundary=x; application/vnd.api+json",
      ],
      async (contentType) => {
        const res = await handler(
          new Request("http://test/users/me/password", {
            method: "PATCH",
            headers: { ...asCookie(sid), "content-type": contentType },
            body,
          }),
        );
        expect(res.status, contentType).toBe(415);
      },
    );
    // The password is unchanged.
    expect(
      (await handler(authRequest("password", { email: "a@b.com", password: PW }))).status,
    ).toBe(201);
  });
});

/** A body streamed in `chunkSize` pieces with no `Content-Length`, counting what was pulled. */
const streamedBody = (text: string, chunkSize: number) => {
  const bytes = new TextEncoder().encode(text);
  let offset = 0;
  const pulled = { bytes: 0 };
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      const chunk = bytes.slice(offset, offset + chunkSize);
      offset += chunk.length;
      pulled.bytes += chunk.length;
      controller.enqueue(chunk);
    },
  });
  return { stream, pulled };
};

// `duplex` is required for a streamed body but missing from the DOM lib's `RequestInit`.
const streamedRequest = (
  stream: ReadableStream<Uint8Array>,
  headers: Record<string, string>,
): Request => {
  const init: RequestInit & { readonly duplex: "half" } = {
    method: "POST",
    headers: { "content-type": "application/vnd.api+json", ...headers },
    body: stream,
    duplex: "half",
  };
  return new Request("http://test/users", init);
};

const streamedSignUp = (stream: ReadableStream<Uint8Array>) => streamedRequest(stream, {});

describe("request body size limit", () => {
  it.effect("rejects requests whose Content-Length exceeds maxBodySize with 413", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 100 });
      const res = yield* Effect.promise(() =>
        handler(
          new Request("http://test/users", {
            method: "POST",
            headers: { "content-type": "application/vnd.api+json", "content-length": "101" },
            body: toJson(signUpDocument({ email: "a@b.com", password: PW })),
          }),
        ),
      );
      expect(res.status).toBe(413);
      const body = yield* Effect.promise(() => jsonBody(res, MessageBody));
      expect(body.message).toBe("Payload too large");
    }),
  );

  it.effect("allows requests within the body size limit", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 65536 });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(201);
    }),
  );

  it.effect(
    "counts a body without Content-Length and refuses it with 413 at the limit, creating no user",
    () =>
      Effect.gen(function* () {
        const handler = handlerFor(makeFixture(), { maxBodySize: 1024 });
        const document = toJson(
          signUpDocument({ email: "big@b.com", password: PW, name: "x".repeat(1_000_000) }),
        );
        const { stream, pulled } = streamedBody(document, 256);
        const res = yield* Effect.promise(() => handler(streamedSignUp(stream)));
        expect(res.status).toBe(413);
        expect((yield* Effect.promise(() => jsonBody(res, MessageBody))).message).toBe(
          "Payload too large",
        );
        // The read stopped at the limit rather than buffering the whole body.
        // The source runs chunks ahead of the reader before the cancellation
        // propagates, and how many depends on the Node version (Node 26 lets
        // one more 256-byte chunk through than Node 24), so allow that slack.
        expect(pulled.bytes).toBeLessThanOrEqual(1024 + 256 * 4);
        // No user was created: the address is still free.
        const signUpResponse = yield* Effect.promise(() =>
          handler(authRequest("sign-up", { email: "big@b.com", password: PW })),
        );
        expect(signUpResponse.status).toBe(201);
      }),
  );

  it.effect("refuses a body that streams past an understated Content-Length", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 200 });
      const { stream } = streamedBody("x".repeat(1000), 100);
      const res = yield* Effect.promise(() =>
        handler(streamedRequest(stream, { "content-length": "10" })),
      );
      expect(res.status).toBe(413);
    }),
  );

  it.effect("refuses JSON nested past any real document with 400, and other bodies never", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture());
      const deep = `${"[".repeat(9000)}${"]".repeat(9000)}`;
      const post = (path: string, contentType: string, body: string) =>
        Effect.promise(() =>
          handler(
            new Request(`http://test${path}`, {
              method: "POST",
              headers: { "content-type": contentType },
              body,
            }),
          ),
        );
      const attributes = `"attributes":{"email":"a@b.com","password":"${PW}","attributes":{"a":${deep}}}`;
      const document = `{"data":{"type":"users",${attributes}}}`;
      const refused = yield* post("/users", "application/vnd.api+json", document);
      expect(refused.status).toBe(400);
      expect(yield* Effect.promise(() => jsonBody(refused, MessageBody))).toEqual({
        message: "Bad Request",
      });
      const form = yield* post("/users", "application/x-www-form-urlencoded", `a=${deep}`);
      expect(form.status).toBe(415);
    }),
  );

  it.effect("serves a streamed body within the limit", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { maxBodySize: 65536 });
      const { stream } = streamedBody(
        toJson(signUpDocument({ email: "a@b.com", password: PW })),
        16,
      );
      const res = yield* Effect.promise(() => handler(streamedSignUp(stream)));
      expect(res.status).toBe(201);
    }),
  );
});

describe("mount prefix: 404 for out-of-prefix paths", () => {
  it.effect("returns 404 for paths outside the configured prefix", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });
      const res = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW })),
      );
      expect(res.status).toBe(404);
      const body = yield* Effect.promise(() => jsonBody(res, MessageBody));
      expect(body.message).toBe("Not Found");
    }),
  );

  it.effect("returns 404 for completely unrelated paths when prefix is set", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });
      const res = yield* Effect.promise(() => handler(getRequest("/other-service/data")));
      expect(res.status).toBe(404);
    }),
  );

  it.effect("routes prefixed paths correctly and leaves non-prefixed as 404", () =>
    Effect.gen(function* () {
      const handler = handlerFor(makeFixture(), { prefix: "/api/auth" });

      // Correct prefixed path → 201.
      const prefixed = yield* Effect.promise(() =>
        handler(
          writeRequest(
            "POST",
            "/api/auth/users",
            signUpDocument({ email: "a@b.com", password: PW }),
          ),
        ),
      );
      expect(prefixed.status).toBe(201);

      // Same path without prefix → 404.
      const unprefixed = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "b@b.com", password: PW })),
      );
      expect(unprefixed.status).toBe(404);
    }),
  );
});

describe("optional features return 404 when not configured", () => {
  it.effect("answers 404 on feature endpoints with the base fixture", () =>
    Effect.gen(function* () {
      const handler = handlerFor(); // base services: no MagicLink/EmailOtp/MultiFactor layers
      const sid = yield* Effect.promise(() => signUp(handler, "a@b.com"));

      const magicLink = yield* Effect.promise(() =>
        handler(authRequest("send-magic-link", { email: "a@b.com" })),
      );
      expect(magicLink.status).toBe(404);
      expect(
        (yield* Effect.promise(() => jsonBody(magicLink, ErrorDocumentBody))).errors[0]?.status,
      ).toBe("404");

      const emailOtp = yield* Effect.promise(() =>
        handler(authRequest("send-email-otp", { email: "a@b.com", purpose: "sign-in" })),
      );
      expect(emailOtp.status).toBe(404);

      const verifyTotp = yield* Effect.promise(() =>
        handler(authRequest("verify-totp", { token: "x", code: "000000" })),
      );
      expect(verifyTotp.status).toBe(404);

      const enable = yield* Effect.promise(() =>
        handler(authRequest("enable-mfa", { password: PW }, asCookie(sid))),
      );
      expect(enable.status).toBe(404);
    }),
  );
});

/**
 * The auth API composed by hand from the exported group layers, outside
 * `Http.make`: no startup check, no `ClientIP` middleware.
 */
const handBuiltHandler = (services: Layer.Layer<AuthServices>): Handler => {
  const platform = Layer.mergeAll(Etag.layer, Path.layer, HttpPlatform.layer).pipe(
    Layer.provideMerge(FileSystem.layerNoop({})),
  );
  const api = HttpApiBuilder.layer(AuthApi).pipe(
    Layer.provide(HttpServer.groupLayers({ cookie: { secure: false } })),
    Layer.provide(platform),
  );
  return HttpRouter.toWebHandler(api.pipe(Layer.provideMerge(services)), {
    disableLogger: true,
  }).handler;
};

/** Six wrong passwords for a new account; the statuses they got. */
const wrongPasswords = async (handler: Handler) => {
  await signUp(handler, "ada@example.com");
  return Promise.all(
    Array.makeBy(6, () =>
      handler(authRequest("password", { email: "ada@example.com", password: "wrong" })),
    ),
  ).then((responses) => responses.map((res) => res.status));
};

describe("make keeps the default per-account buckets in its RateLimiter", () => {
  it.effect("draws password attempts from the RateLimiter's store", () =>
    Effect.gen(function* () {
      const buckets = MutableHashMap.empty<string, TokenBucketState>();
      const storeLimiter = RateLimiter.layer().pipe(
        Layer.provide(Layer.succeed(RateLimitStore, memoryRateLimitStore(undefined, buckets))),
      );
      const { handler } = HttpServer.make({
        services: Layer.merge(makeFixture({ hooks: Hooks.Default }).services, storeLimiter),
        cookie: { secure: false },
        ipRateLimit: false,
      });
      const statuses = yield* Effect.promise(() => wrongPasswords(handler));
      expect(statuses.filter((status) => status === 429)).toHaveLength(1);
      expect(
        Array.filter(Array.fromIterable(MutableHashMap.keys(buckets)), (key) =>
          key.startsWith("authenticate:password:user:"),
        ),
      ).toHaveLength(1);
    }),
  );

  it.effect("keeps them in the process without a RateLimiter", () =>
    Effect.gen(function* () {
      const { handler } = HttpServer.make({
        services: makeFixture({ hooks: Hooks.Default }).services,
        cookie: { secure: false },
        ipRateLimit: false,
      });
      const statuses = yield* Effect.promise(() => wrongPasswords(handler));
      expect(statuses.filter((status) => status === 429)).toHaveLength(1);
    }),
  );
});

describe("the exported group layers outside make refuse rather than skip", () => {
  it.effect(
    "refuses device lookups and decisions with 429 when no RateLimiter is in scope, and logs it as an error",
    () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const handler = handBuiltHandler(
          Layer.merge(makeFixture().featureServicesWithoutRateLimiter, Logger.layer([collector])),
        );
        const sid = yield* Effect.promise(() => signUp(handler, "device-hand-built@example.com"));
        const res = yield* Effect.promise(() =>
          handler(deviceDecisionRequest("BCDF-GHJK", "denied", asCookie(sid))),
        );
        expect(res.status).toBe(429);
        expect(yield* Effect.promise(() => res.json())).toMatchObject({
          errors: [{ detail: "No RateLimiter in services; this request cannot be rate limited" }],
        });
        // The misconfiguration reaches the server log, not only the response.
        expect(logs).toContainEqual({
          level: "Error",
          message:
            "[effect-auth] the device user-code limit is configured with no RateLimiter in services; the request is refused",
        });
      }),
  );

  it.effect(
    "runs device lookups and decisions without the limit when the device service opts out",
    () =>
      Effect.gen(function* () {
        const handler = handBuiltHandler(
          makeFixture({ deviceAllowMissingRateLimiter: true }).featureServicesWithoutRateLimiter,
        );
        const sid = yield* Effect.promise(() => signUp(handler, "device-opt-out@example.com"));
        const res = yield* Effect.promise(() =>
          handler(deviceDecisionRequest("BCDF-GHJK", "denied", asCookie(sid))),
        );
        expect(res.status).toBe(400);
      }),
  );

  it.effect(
    "refuses a sign-in through IPRateLimitPlugin with 429 when no ClientIP is in scope",
    () =>
      Effect.gen(function* () {
        const handler = handBuiltHandler(makeFixture({ hooks: ipRateLimitHooks() }).services);
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        );
        expect(res.status).toBe(429);
        expect(yield* Effect.promise(() => res.json())).toMatchObject({
          errors: [
            {
              status: "429",
              detail: "No ClientIP service in scope; this request cannot be rate limited",
            },
          ],
        });
      }),
  );
});
