import * as Clock from "effect/Clock";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as HttpServer from "./HttpServer.ts";
import * as Root from "../index.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { RateLimiter as PersistenceRateLimiter } from "effect/persistence";
import { ClientIP, type TrustedProxyConfig } from "../ClientIP.ts";
import { RateLimiterConfigError } from "../Errors.ts";
import { rateLimiterPersistenceLayer } from "../RateLimitPersistence.ts";
import { RateLimiter, RateLimitStore, type RateLimitEntry } from "../RateLimit.ts";
import { memoryRateLimitStore } from "../testing/MemoryStores.ts";
import { definedKeys } from "../DefinedKeys.ts";
import {
  type Handler,
  authRequest,
  PW,
  HOUR,
  makeFixture,
  limitedServices,
  getRequest,
  CURRENT_SESSION,
  ipLimitedHandler,
  fromAddress,
  LIMITED_ENDPOINTS,
  inSequence,
  handlerFor,
  memoryRateLimiterLayer,
} from "../testing/HttpFixture.ts";

/** A sign-in for an unknown account carrying only `X-Forwarded-For`. */
const forwardedAttempt = (handler: Handler, xForwardedFor: string) =>
  handler(
    authRequest(
      "password",
      { email: "nobody@example.com", password: PW },
      { "x-forwarded-for": xForwardedFor },
    ),
  );

/** A rate-limit store call that fails as a down store does. */
const limiterDown = () =>
  Effect.fail(new Root.Errors.AuthError({ message: "rate-limit store down" }));

// A sign-in for an unknown account: the limiter runs before the handler, so
// the response status only shows whether the attempt was refused.
const attempt = (handler: Handler, cfConnectingIp: string, xForwardedFor: string) =>
  handler(
    authRequest(
      "password",
      { email: "nobody@example.com", password: PW },
      {
        "cf-connecting-ip": cfConnectingIp,
        "x-forwarded-for": xForwardedFor,
      },
    ),
  );

describe("client IP at the HTTP boundary", () => {
  // One sign-in attempt per window per resolved client address.
  const signInOncePerHour = {
    rules: [{ path: "/sessions", methods: ["POST"], maxRequests: 1, window: HOUR }],
  };

  // Builds the limited handler and returns every limiter key it touched, so a
  // test can see which bucket (if any) a request was counted under.
  const limitedHandler = (
    options: {
      readonly trustedProxy?: TrustedProxyConfig;
      readonly ipRateLimit?: HttpServer.HttpIPRateLimitConfig;
      /** Fail every rate-limit store call, as a down store does. */
      readonly storeDown?: boolean;
      /** A layer merged into the services, such as a log collector. */
      readonly layer?: Layer.Layer<never>;
    } = {},
  ) => {
    const entries = MutableHashMap.empty<string, RateLimitEntry>();
    const keys = MutableHashSet.empty<string>();
    const workingStore = {
      get: (key: string) =>
        Effect.sync(() => {
          MutableHashSet.add(keys, key);
          return MutableHashMap.get(entries, key);
        }),
      set: (key: string, entry: RateLimitEntry, _ttl: number) =>
        Effect.sync(() => {
          MutableHashSet.add(keys, key);
          MutableHashMap.set(entries, key, entry);
        }),
      takeToken: memoryRateLimitStore().takeToken,
      increment: (key: string, ttl: number) =>
        // Starts a new window when there is none or it has expired, as the
        // RateLimitStore contract requires.
        Effect.flatMap(Clock.currentTimeMillis, (now) =>
          Effect.sync(() => {
            MutableHashSet.add(keys, key);
            const entry = Option.getOrUndefined(MutableHashMap.get(entries, key));
            const next: RateLimitEntry =
              entry === undefined || now >= entry.resetAt
                ? { key, count: 1, resetAt: now + ttl * 1000 }
                : { ...entry, count: entry.count + 1 };
            MutableHashMap.set(entries, key, next);
            return next.count;
          }),
        ),
      delete: (key: string) => Effect.sync(() => void MutableHashMap.remove(entries, key)),
    };
    const store: typeof RateLimitStore.Service =
      options.storeDown === true
        ? {
            get: limiterDown,
            set: limiterDown,
            increment: limiterDown,
            delete: limiterDown,
            takeToken: limiterDown,
          }
        : workingStore;
    const limiter = RateLimiter.layer().pipe(Layer.provide(Layer.succeed(RateLimitStore, store)));
    const services = Layer.mergeAll(makeFixture().services, limiter, options.layer ?? Layer.empty);
    const handler = HttpServer.make({
      services,
      cookie: { secure: false },
      ipRateLimit: options.ipRateLimit ?? signInOncePerHour,
      ...definedKeys({ trustedProxy: options.trustedProxy }),
    }).handler;
    return { handler, keys };
  };

  it.effect(
    "keys the limit on CF-Connecting-IP and ignores X-Forwarded-For under ClientIP.cloudflare",
    () =>
      Effect.gen(function* () {
        const { handler } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1", "6.6.6.6"))).status,
        ).not.toBe(429);
        // A different visitor behind the same edge has a bucket of their own.
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.2", "7.7.7.7"))).status,
        ).not.toBe(429);
        // The same visitor, with a different forged X-Forwarded-For, is still limited.
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1", "8.8.8.8"))).status,
        ).toBe(429);
      }),
  );

  // A Web Request has no socket address, so the header's last entry is the one
  // the trusted proxy wrote.
  describe("under hopCount: 1 with no socket address", () => {
    it.effect("keys an honest client on the address its proxy appended", () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: { hopCount: 1 } });

        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"))).status,
        ).not.toBe(429);
        expect(Array.fromIterable(keys).some((key) => key.endsWith("203.0.113.9"))).toBe(true);
        expect((yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"))).status).toBe(
          429,
        );
      }),
    );

    it("limits a client that prepends a fresh value to every attempt", async () => {
      const { handler } = limitedHandler({ trustedProxy: { hopCount: 1 } });

      expect((await forwardedAttempt(handler, "10.9.9.0, 203.0.113.9")).status).not.toBe(429);
      const statuses = await Array.reduce(
        Array.range(1, 12),
        Promise.resolve<ReadonlyArray<number>>([]),
        async (previous, index) => [
          ...(await previous),
          (await forwardedAttempt(handler, `10.9.9.${index}, 203.0.113.9`)).status,
        ],
      );
      expect(statuses.every((status) => status === 429)).toBe(true);
    });

    it.effect("never keys the limit on a prepended non-address", () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: { hopCount: 1 } });

        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "garbage, 203.0.113.9"))).status,
        ).not.toBe(429);
        expect(Array.fromIterable(keys).some((key) => key.includes("garbage"))).toBe(false);
        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "other, 203.0.113.9"))).status,
        ).toBe(429);
      }),
    );

    it.effect("refuses a request whose selected entry is not an address, without a bucket", () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: { hopCount: 1 } });

        expect(
          (yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9, garbage"))).status,
        ).toBe(429);
        expect(Array.fromIterable(keys)).toEqual([]);
      }),
    );
  });

  // A limiter-store outage, or one an attacker can induce, never removes the
  // limit silently.
  describe("when the rate-limit store errors", () => {
    it.effect("refuses the request with a logged 500 by default", () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const { handler } = limitedHandler({
          trustedProxy: { hopCount: 1 },
          storeDown: true,
          layer: Logger.layer([collector]),
        });

        const res = yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"));
        expect(res.status).toBe(500);
        expect(
          logs.some(
            (log) => log.level === "Error" && log.message.includes("rate-limit store error"),
          ),
        ).toBe(true);
      }),
    );

    it.effect("serves the request unlimited, logged, under onStoreError: fail-open", () =>
      Effect.gen(function* () {
        const logs: Array<{ readonly level: string; readonly message: string }> = [];
        const collector = Logger.make((options) => {
          logs.push({ level: options.logLevel, message: String(options.message) });
        });
        const { handler } = limitedHandler({
          trustedProxy: { hopCount: 1 },
          storeDown: true,
          ipRateLimit: { ...signInOncePerHour, onStoreError: "fail-open" },
          layer: Logger.layer([collector]),
        });

        // The unknown account's refusal, not the limiter's: twice over the limit of one.
        const first = yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"));
        const second = yield* Effect.promise(() => forwardedAttempt(handler, "203.0.113.9"));
        expect([first.status, second.status]).not.toContain(500);
        expect([first.status, second.status]).not.toContain(429);
        expect(logs.some((log) => log.level === "Warn" && log.message.includes("fail-open"))).toBe(
          true,
        );
      }),
    );
  });

  it.effect("counts a pattern rule in one bucket across every path it matches", () =>
    Effect.gen(function* () {
      // Were the bucket keyed on the path, a path that varies (an id in it)
      // would earn a fresh bucket on every request.
      const { handler, keys } = limitedHandler({
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {
          rules: [
            { path: /^\/(sessions|users)$/, methods: ["POST"], maxRequests: 1, window: HOUR },
          ],
        },
      });
      const from = { "cf-connecting-ip": "203.0.113.30" };

      const signInResponse = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW }, from)),
      );
      expect(signInResponse.status).not.toBe(429);
      const signUpResponse = yield* Effect.promise(() =>
        handler(authRequest("sign-up", { email: "a@b.com", password: PW }, from)),
      );
      expect(signUpResponse.status).toBe(429);
      expect(Array.fromIterable(keys).filter((key) => key.includes("203.0.113.30"))).toHaveLength(
        1,
      );
    }),
  );

  it.effect("sends Retry-After in whole seconds, rounded up, with a matching body field", () =>
    Effect.gen(function* () {
      const { handler } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

      expect(
        (yield* Effect.promise(() => attempt(handler, "203.0.113.9", "6.6.6.6"))).status,
      ).not.toBe(429);
      const refused = yield* Effect.promise(() => attempt(handler, "203.0.113.9", "6.6.6.6"));
      expect(refused.status).toBe(429);
      const header = Number(refused.headers.get("retry-after"));
      expect(Number.isInteger(header)).toBe(true);
      // The window is an hour; under a second of it has passed.
      expect(header).toBe(HOUR / 1000);
      expect(yield* Effect.promise(() => refused.json())).toMatchObject({ retryAfter: header });
    }),
  );

  it("fails the build when ipRateLimit has no trustedProxy and no opt-out", () => {
    // A Web Request has no socket address, so the limiter would have nothing to key on.
    expect(() => limitedHandler()).toThrow(HttpServer.ClientAddressConfigError);
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses to start with hopCount %s, which can resolve no address",
    async (hopCount) => {
      expect(() => limitedHandler({ trustedProxy: { hopCount } })).toThrow(
        /trustedProxy\.hopCount must be a non-negative integer/,
      );
      await expect(
        HttpServer.makeAsync({ services: limitedServices(), trustedProxy: { hopCount } }),
      ).rejects.toBeInstanceOf(HttpServer.ClientAddressConfigError);
    },
  );

  it("builds with hopCount 0 and 2", () => {
    expect(() => limitedHandler({ trustedProxy: { hopCount: 0 } })).not.toThrow();
    expect(() => limitedHandler({ trustedProxy: { hopCount: 2 } })).not.toThrow();
  });

  it("builds with a trustedProxy", () => {
    expect(() => limitedHandler({ trustedProxy: ClientIP.cloudflare })).not.toThrow();
  });

  it("refuses an address-less request to a limited endpoint, counts nothing, and leaves other endpoints alone", async () => {
    // Behind Cloudflare, a request without CF-Connecting-IP has no address.
    const { handler, keys } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

    // Two address-less sign-ins: both refused, neither counted under a shared bucket.
    await Array.reduce(Array.range(1, 2), Promise.resolve(), async (previous) => {
      await previous;
      const res = await handler(
        authRequest("password", { email: "nobody@example.com", password: PW }),
      );
      expect(res.status).toBe(429);
      expect(await res.json()).toEqual({
        message: expect.stringContaining("Client address unavailable"),
      });
    });
    expect(Array.fromIterable(keys)).toEqual([]);

    // An endpoint with no rule is not limited, so it needs no address.
    const session = await handler(getRequest(CURRENT_SESSION));
    expect(session.status).not.toBe(429);
  });

  it.effect(
    "refuses a request whose forwarded address is unusable and no socket, without a shared bucket",
    () =>
      Effect.gen(function* () {
        const { handler, keys } = limitedHandler({ trustedProxy: ClientIP.cloudflare });

        // A malformed header, a comma-separated list, and no header at all resolve
        // no address, so each is refused rather than sharing one bucket.
        expect((yield* Effect.promise(() => attempt(handler, "not-an-ip", "6.6.6.6"))).status).toBe(
          429,
        );
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1, 198.51.100.7", "6.6.6.6")))
            .status,
        ).toBe(429);
        const bare = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        );
        expect(bare.status).toBe(429);
        expect(Array.fromIterable(keys)).toEqual([]);

        // A valid address is still keyed on its own: the refusals used no bucket.
        expect(
          (yield* Effect.promise(() => attempt(handler, "203.0.113.1", "6.6.6.6"))).status,
        ).not.toBe(429);
        expect(MutableHashSet.size(keys)).toBeGreaterThan(0);
        Array.forEach(keys, (key) => {
          expect(key.endsWith("203.0.113.1")).toBe(true);
        });
      }),
  );
});

/**
 * The spellings of `path` the router serves as `path`: a trailing
 * slash, other letter cases, a duplicated slash, and a percent-encoded letter.
 */
const pathVariants = (path: string): ReadonlyArray<string> => {
  const first = path.charAt(1);
  const rest = path.slice(2);
  const encoded = `%${first.charCodeAt(0).toString(16)}`;
  return [
    `${path}/`,
    `/${first.toUpperCase()}${rest}`,
    path.toUpperCase(),
    `/${path}`,
    `/${encoded}${rest}`,
    `/${first.toUpperCase()}${rest}/`.replace("/", "//"),
  ];
};

const signInOnce = (ipv6PrefixLength?: number) =>
  ipLimitedHandler({
    rules: [{ path: "/sessions", methods: ["POST"], maxRequests: 1, window: HOUR }],
    ...(ipv6PrefixLength !== undefined && { ipv6PrefixLength }),
  });

describe("the IP limit groups IPv6 clients by prefix", () => {
  it.effect("counts every address of one /64 in one bucket by default", () =>
    Effect.gen(function* () {
      const handler = signInOnce();
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::1"))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::d"))))
          .status,
      ).toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:2::1"))))
          .status,
      ).not.toBe(429);
    }),
  );

  it.effect("keys each address on its own with ipv6PrefixLength: 128", () =>
    Effect.gen(function* () {
      const handler = signInOnce(128);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::1"))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "2001:db8:1:1::d"))))
          .status,
      ).not.toBe(429);
    }),
  );

  it("refuses to start with an ipv6PrefixLength outside 1 to 128", () => {
    expect(() => signInOnce(0)).toThrow(RateLimiterConfigError);
    expect(() => signInOnce(129)).toThrow(RateLimiterConfigError);
  });
});

const ruleWith = (window: Duration.Input, blockDuration?: Duration.Input) => () =>
  ipLimitedHandler({
    rules: [
      {
        path: "/sessions",
        methods: ["POST"],
        maxRequests: 1,
        window,
        ...(blockDuration !== undefined && { blockDuration }),
      },
    ],
  });

describe("an IP limit rule's durations", () => {
  it("refuses to start with a window or block that is not finite and positive", () => {
    expect(ruleWith(Number.NaN)).toThrow(RateLimiterConfigError);
    expect(ruleWith(0)).toThrow(RateLimiterConfigError);
    expect(ruleWith(-1)).toThrow(RateLimiterConfigError);
    expect(ruleWith("Infinity")).toThrow(RateLimiterConfigError);
    expect(ruleWith("1 hour", Number.NaN)).toThrow(RateLimiterConfigError);
  });

  it.effect("reads a duration string as the same window as its milliseconds", () =>
    Effect.gen(function* () {
      const handler = ruleWith("1 hour")();
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "203.0.113.7"))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sessions", "203.0.113.7"))))
          .status,
      ).toBe(429);
    }),
  );
});

describe("the IP limit holds for every spelling of a limited path", () => {
  // The default rules, each allowing one request, so every case is two requests.
  const oncePerRule = {
    rules: HttpServer.defaultEndpointRules.map((rule) => ({ ...rule, maxRequests: 1 })),
  };

  it("refuses each path variant once the limit is spent, on every limited endpoint", async () => {
    const handler = ipLimitedHandler(oncePerRule);
    const cases = LIMITED_ENDPOINTS.flatMap(([method, path], index) =>
      pathVariants(path).map((variant, value) => ({
        method,
        variant,
        ip: `198.18.${index}.${value}`,
      })),
    );
    const outcomes: Array<string> = [];
    await inSequence(cases, async ({ method, variant, ip }) => {
      const first = await handler(fromAddress(method, variant, ip));
      const second = await handler(fromAddress(method, variant, ip));
      outcomes.push(`${method} ${variant}: ${first.status === 429} ${second.status}`);
    });
    expect(outcomes).toEqual(cases.map(({ method, variant }) => `${method} ${variant}: false 429`));
  });

  it("counts every variant in the endpoint's own bucket", async () => {
    // The limit spent on the canonical path refuses every other spelling.
    const handler = ipLimitedHandler(oncePerRule);
    const outcomes: Array<string> = [];
    await inSequence(
      LIMITED_ENDPOINTS.map((endpoint, index) => ({ endpoint, ip: `198.19.0.${index}` })),
      async ({ endpoint: [method, path], ip }) => {
        expect((await handler(fromAddress(method, path, ip))).status).not.toBe(429);
        await inSequence(pathVariants(path), async (variant) => {
          const res = await handler(fromAddress(method, variant, ip));
          outcomes.push(`${method} ${variant}: ${res.status}`);
        });
      },
    );
    expect(outcomes).toEqual(
      LIMITED_ENDPOINTS.flatMap(([method, path]) =>
        pathVariants(path).map((variant) => `${method} ${variant}: 429`),
      ),
    );
  });

  it("refuses the 11th sign-in under the default rules, however the path is spelled", async () => {
    // The issue's reproduction: twelve attempts, each spelling, one address.
    const handler = ipLimitedHandler();
    const spellings = [
      "/sessions/",
      "/Sessions",
      "/SESSIONS",
      "//sessions",
      "/%73essions",
      "/sessions?x=1",
    ];
    await inSequence(
      spellings.map((path, index) => ({ path, ip: `198.51.100.${index + 1}` })),
      async ({ path, ip }) => {
        const signInRequest = authRequest(
          "password",
          { email: "nobody@example.com", password: PW },
          { "cf-connecting-ip": ip },
        );
        const statuses: Array<number> = [];
        await inSequence(Array.range(1, 12), async () => {
          const res = await handler(new Request(`http://test${path}`, signInRequest.clone()));
          statuses.push(res.status);
        });
        expect(statuses.slice(0, 10).includes(429)).toBe(false);
        expect(statuses.slice(10)).toEqual([429, 429]);
      },
    );
  });

  it.effect("matches a rule by the endpoint's path template, not the request path", () =>
    Effect.gen(function* () {
      // `/sso/saml/acs/{providerId}` names every provider's ACS endpoint, so one
      // bucket counts them all, whatever the provider id or its spelling.
      const handler = ipLimitedHandler({
        rules: [
          { path: "/sso/saml/acs/{providerId}", methods: ["POST"], maxRequests: 1, window: HOUR },
        ],
      });
      const ip = "198.51.100.77";
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sso/saml/acs/acme", ip))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/sso/saml/acs/other", ip))))
          .status,
      ).toBe(429);
      expect(
        (yield* Effect.promise(() => handler(fromAddress("POST", "/SSO/saml//ACS/acme/", ip))))
          .status,
      ).toBe(429);
      // The router's `:providerId` form names the same endpoint.
      const routerForm = ipLimitedHandler({
        rules: [
          { path: "/sso/saml/acs/:providerId", methods: ["POST"], maxRequests: 1, window: HOUR },
        ],
      });
      expect(
        (yield* Effect.promise(() => routerForm(fromAddress("POST", "/sso/saml/acs/acme", ip))))
          .status,
      ).not.toBe(429);
      expect(
        (yield* Effect.promise(() => routerForm(fromAddress("POST", "/sso/saml/acs/b", ip))))
          .status,
      ).toBe(429);
    }),
  );

  it("holds the origin gate for every spelling of the JWT endpoint, and mints nothing on a read", async () => {
    // `GET /token` minted a JWT behind an exact-path Origin check; minting is
    // now `POST /tokens`, under the Origin check every write passes.
    const handler = handlerFor(makeFixture());
    const evil = { origin: "https://evil.example" };
    await inSequence(["/tokens", ...pathVariants("/tokens")], async (path) => {
      const res = await handler(
        new Request(`http://test${path}`, { method: "POST", headers: evil }),
      );
      expect(res.status).toBe(403);
    });
    await inSequence(["/token", ...pathVariants("/token")], async (path) => {
      const res = await handler(new Request(`http://test${path}`, { headers: evil }));
      expect(res.status).toBe(404);
    });
  });
});

const readSession = (ip: string): Request => fromAddress("GET", "/sessions/current", ip);

// An anonymous read of the session answers `401`.
const refusalsHandler = (rateLimiter: Layer.Layer<RateLimiter>) =>
  HttpServer.make({
    services: Layer.merge(makeFixture().services, rateLimiter),
    trustedProxy: ClientIP.cloudflare,
    ipRateLimit: {
      rules: [
        {
          path: "/sessions/{id}",
          maxRequests: 2,
          window: "1 minute",
          blockDuration: "1 hour",
          counts: "refusals",
        },
      ],
    },
  }).handler;

const statusesOf = async (handler: Handler, requests: ReadonlyArray<Request>) => {
  const statuses: Array<number> = [];
  await inSequence(requests, async (request) => {
    statuses.push((await handler(request)).status);
  });
  return statuses;
};

describe("an IP limit rule that counts refusals", () => {
  const persistence = rateLimiterPersistenceLayer.pipe(
    Layer.provide(PersistenceRateLimiter.layer),
    Layer.provide(PersistenceRateLimiter.layerStoreMemory),
  );

  it.each([
    ["the core", memoryRateLimiterLayer()],
    ["a persistence", persistence],
  ])("blocks an address after its refusals, over %s limiter", async (_name, rateLimiter) => {
    const handler = refusalsHandler(rateLimiter);
    const guesses = Array.makeBy(3, () => readSession("203.0.113.50"));
    expect(await statusesOf(handler, guesses)).toEqual([401, 401, 429]);
    const blocked = await handler(readSession("203.0.113.50"));
    // The hour's block, not what is left of the minute's window.
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(60);
    expect(await statusesOf(handler, [readSession("203.0.113.51")])).toEqual([401]);
  });

  it("serves a request with no client address, uncounted", async () => {
    const handler = refusalsHandler(memoryRateLimiterLayer());
    const guesses = Array.makeBy(3, () => new Request("http://test/sessions/current"));
    expect(await statusesOf(handler, guesses)).toEqual([401, 401, 401]);
  });
});
