import * as Deferred from "effect/Deferred";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as HttpServer from "./HttpServer.ts";
import * as HttpSubpath from "./index.ts";
import * as Root from "../index.ts";
import { assert, describe, expect, vi, onTestFinished } from "vite-plus/test";
import { it } from "@effect/vitest";
import type { AuthServices } from "./HttpServer.ts";
import { Hooks } from "../Hooks.ts";
import { ClientIP } from "../ClientIP.ts";
import { ApiKeyService, ApiKeyStore } from "../ApiKey.ts";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { type EvictionStores, recordStores } from "../Eviction.ts";
import { PasswordResetService } from "../password/PasswordReset.ts";
import { memoryApiKeyStore, memoryUserStore } from "../testing/MemoryStores.ts";
import { UserStore } from "../UserStore.ts";
import {
  ClientAddressConfigError,
  RateLimiterConfigError,
  RevocationConfigError,
  ServicesBuildPendingError,
  SessionConfigError,
  SignUpAttributesConfigError,
} from "../Errors.ts";
import { asSameOriginBrowser } from "../testing/SameOriginBrowser.ts";
import {
  limitedServices,
  makeFixture,
  inSequence,
  authRequest,
  PW,
  ipLimitedHandler,
  fromAddress,
  HOUR,
  LIMITED_ENDPOINTS,
  signUp,
  deviceDecisionRequest,
  asCookie,
  handlerFor,
  deviceLookupRequest,
  memoryRateLimiterLayer,
  ipRateLimitHooks,
} from "../testing/HttpFixture.ts";

/** A promise that rejected; {@link promiseOrDie} dies with its `cause`. */
class PromiseRejection extends Schema.TaggedError<
  PromiseRejection,
  { readonly brand: unique symbol }
>()("PromiseRejection", {
  cause: Schema.Unknown,
}) {}

/**
 * Run a promise whose rejection is a defect, as `Effect.promise` does: the
 * defect is the rejection value itself.
 */
const promiseOrDie = <A>(evaluate: () => Promise<A>): Effect.Effect<A> =>
  Effect.tryPromise({ try: evaluate, catch: (cause) => new PromiseRejection({ cause }) }).pipe(
    Effect.catchTag("PromiseRejection", (rejection) => Effect.die(rejection.cause)),
  );

/** A test failure raised where a test needs an error value of its own. */
class TestFailure extends Schema.TaggedError<TestFailure, { readonly brand: unique symbol }>()(
  "TestFailure",
  {
    message: Schema.String,
  },
) {}

describe("Http.make refuses to start without the IP limit's dependencies", () => {
  it("throws ClientAddressConfigError when given neither a client address source nor ipRateLimit: false", () => {
    expect(() => HttpServer.make({ services: limitedServices() })).toThrow(
      ClientAddressConfigError,
    );
    expect(() => HttpServer.make({ services: limitedServices() })).toThrow(/ipRateLimit: false/);
  });

  it("throws SessionConfigError for sessionDpop with no OidcJwtReplayStore", () => {
    const services = makeFixture().services;
    expect(() => HttpServer.make({ services, ipRateLimit: false, sessionDpop: true })).toThrow(
      SessionConfigError,
    );
    expect(() =>
      HttpServer.make({ services, ipRateLimit: false, sessionDpop: false }),
    ).not.toThrow();
  });

  it("throws SessionConfigError naming what deviceBoundSessions lacks, and on a bad lifetime", () => {
    const services = makeFixture().services;
    expect(() =>
      HttpServer.make({ services, ipRateLimit: false, deviceBoundSessions: true }),
    ).toThrow(/OidcJwtReplayStore/);
    expect(() =>
      HttpServer.make({
        services,
        ipRateLimit: false,
        deviceBoundSessions: { boundCookieMaxAge: 0 },
      }),
    ).toThrow(SessionConfigError);
  });

  it("throws RateLimiterConfigError when given no RateLimiter and no ipRateLimit: false", () => {
    const services = makeFixture().services;
    expect(() => HttpServer.make({ services, trustedProxy: ClientIP.cloudflare })).toThrow(
      RateLimiterConfigError,
    );
  });

  it.effect("rejects makeAsync with the same errors", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        expect(HttpServer.makeAsync({ services: limitedServices() })).rejects.toBeInstanceOf(
          ClientAddressConfigError,
        ),
      );
      yield* Effect.promise(() =>
        expect(
          HttpServer.makeAsync({
            services: makeFixture().services,
            trustedProxy: ClientIP.cloudflare,
          }),
        ).rejects.toBeInstanceOf(RateLimiterConfigError),
      );
    }),
  );

  it("applies the default rules when ipRateLimit is omitted", async () => {
    const { handler } = HttpServer.make({
      services: limitedServices(),
      trustedProxy: ClientIP.cloudflare,
    });
    const statuses: Array<number> = [];
    await inSequence(Array.range(1, 11), async () => {
      const res = await handler(
        authRequest(
          "password",
          { email: "nobody@example.com", password: PW },
          {
            "cf-connecting-ip": "203.0.113.40",
          },
        ),
      );
      statuses.push(res.status);
    });
    expect(statuses.slice(0, 10).every((status) => status === 401)).toBe(true);
    expect(statuses[10]).toBe(429);
  });

  // A confidential client's backend calls the token endpoint from one address:
  // a rule ahead of the defaults replaces that endpoint's limit only.
  it.effect("lets a rules override placed ahead of the defaults replace one endpoint's limit", () =>
    Effect.gen(function* () {
      const handler = ipLimitedHandler({
        rules: [
          { path: "/oauth2/token", methods: ["POST"], maxRequests: 100, window: 60_000 },
          ...HttpServer.defaultEndpointRules,
        ],
      });
      const statuses = (
        method: string,
        path: string,
        ip: string,
        count: number,
      ): Promise<ReadonlyArray<number>> =>
        Array.reduce(
          Array.range(1, count),
          Promise.resolve<ReadonlyArray<number>>([]),
          async (previous) => [
            ...(await previous),
            (await handler(fromAddress(method, path, ip))).status,
          ],
        );

      // The default allows 60 a minute; the override allows 100, then refuses.
      const token = yield* Effect.promise(() =>
        statuses("POST", "/oauth2/token", "203.0.113.50", 101),
      );
      expect(token.slice(0, 100).includes(429)).toBe(false);
      expect(token[100]).toBe(429);
      // Every other endpoint keeps its default: sign-in still allows 10.
      const signInStatuses = yield* Effect.promise(() =>
        statuses("POST", "/sessions", "203.0.113.50", 11),
      );
      expect(signInStatuses.slice(0, 10).includes(429)).toBe(false);
      expect(signInStatuses[10]).toBe(429);
    }),
  );

  // RFC 6749 §5.2: every token endpoint answer is no-store, the IP limit's
  // 429 included, so the limit must not run outside the marking.
  it.each([
    "/oauth2/token",
    "/oauth2/revoke",
    "/oauth2/introspect",
    "/oauth2/par",
    "/device/token",
  ])("marks a rate-limited %s 429 no-store", async (path) => {
    const handler = ipLimitedHandler({
      rules: [{ path, methods: ["POST"], maxRequests: 1, window: HOUR }],
    });
    await handler(fromAddress("POST", path, "203.0.113.60"));
    const refused = await handler(fromAddress("POST", path, "203.0.113.60"));
    expect(refused.status).toBe(429);
    expect(refused.headers.get("cache-control")).toBe("no-store");
  });

  it("builds with ipRateLimit: false and neither a RateLimiter nor an address source, and limits nothing", async () => {
    const { handler } = HttpServer.make({ services: makeFixture().services, ipRateLimit: false });
    const statuses: Array<number> = [];
    await inSequence(Array.range(1, 12), async () => {
      const res = await handler(
        authRequest("password", { email: "nobody@example.com", password: PW }),
      );
      statuses.push(res.status);
    });
    expect(statuses).toEqual(Array.replicate(401, 12));
  });

  it(
    "limits every endpoint the default rules cover, at its documented limit",
    { timeout: 30_000 },
    async () => {
      const handler = ipLimitedHandler();
      const outcomes: Array<string> = [];
      await inSequence(
        LIMITED_ENDPOINTS.map((endpoint, index) => ({ endpoint, ip: `198.20.0.${index}` })),
        async ({ endpoint: [method, path, max], ip }) => {
          const allowed: Array<number> = [];
          await inSequence(Array.range(1, max), async () => {
            allowed.push((await handler(fromAddress(method, path, ip))).status);
          });
          const refused = await handler(fromAddress(method, path, ip));
          outcomes.push(`${method} ${path}: ${allowed.includes(429)} ${refused.status}`);
        },
      );
      expect(outcomes).toEqual(
        LIMITED_ENDPOINTS.map(([method, path]) => `${method} ${path}: false 429`),
      );
    },
  );
});

describe("rate limits need a RateLimiter when make is called", () => {
  it("throws RateLimiterConfigError from make when ipRateLimit has no RateLimiter", () => {
    const fixture = makeFixture();
    expect(() =>
      HttpServer.make({
        services: fixture.services,
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    expect(() =>
      HttpServer.make({
        services: fixture.services,
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(/ipRateLimit \(on by default\) configured with no RateLimiter/);
  });

  it("throws from make when the device service has no RateLimiter for the user-code limit", () => {
    const fixture = makeFixture();
    expect(() =>
      HttpServer.make({
        ipRateLimit: false,
        services: fixture.featureServicesWithoutRateLimiter,
        cookie: { secure: false },
      }),
    ).toThrow(
      /the device user-code limit \(lookups and decisions\) configured with no RateLimiter/,
    );
  });

  it("builds without a RateLimiter when the device service opts out, and leaves lookups and decisions unlimited", async () => {
    const fixture = makeFixture({ deviceAllowMissingRateLimiter: true });
    const handler = asSameOriginBrowser(
      HttpServer.make({
        ipRateLimit: false,
        services: fixture.featureServicesWithoutRateLimiter,
        cookie: { secure: false },
      }).handler,
    );
    const sid = await signUp(handler, "device-unlimited@example.com");
    // An unknown code is a 400 every time: no limiter, by explicit choice.
    await Array.reduce(Array.range(1, 12), Promise.resolve(), async (previous) => {
      await previous;
      const res = await handler(deviceDecisionRequest("BCDF-GHJK", "denied", asCookie(sid)));
      expect(res.status).toBe(400);
    });
  });

  it("limits device lookups and decisions to 10 per caller, whatever the codes", async () => {
    const handler = handlerFor(makeFixture(), { features: true });
    const sid = await signUp(handler, "device-guesser@example.com");
    // Each guess names a different code: the bucket is the caller's, not the code's.
    await Array.reduce(Array.range(1, 10), Promise.resolve(), async (previous, count) => {
      await previous;
      const guess = `BCDF-${String(count).padStart(4, "0")}`;
      const res = await handler(
        count % 2 === 0
          ? deviceLookupRequest(guess, asCookie(sid))
          : deviceDecisionRequest(guess, "denied", asCookie(sid)),
      );
      expect(res.status).toBe(400);
    });
    const eleventh = await handler(deviceDecisionRequest("BCDF-9999", "approved", asCookie(sid)));
    expect(eleventh.status).toBe(429);
    // Another caller has a bucket of its own.
    const other = await signUp(handler, "device-other@example.com");
    expect((await handler(deviceLookupRequest("BCDF-9999", asCookie(other)))).status).toBe(400);
  });

  it.effect("builds and serves when a RateLimiter is in services", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const { handler } = HttpServer.make({
        services: Layer.merge(fixture.services, memoryRateLimiterLayer()),
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      });

      const res = yield* Effect.promise(() =>
        handler(
          authRequest(
            "password",
            { email: "nobody@example.com", password: PW },
            { "cf-connecting-ip": "203.0.113.5" },
          ),
        ),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect("builds without any rate limit, with no RateLimiter", () =>
    Effect.gen(function* () {
      const fixture = makeFixture();
      const { handler } = HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
      });

      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW })),
      );
      expect(res.status).toBe(401);
    }),
  );

  it.effect(
    "builds services once, for the check and the handler, and releases them on dispose",
    () =>
      Effect.gen(function* () {
        let builds = 0;
        let released = 0;
        const counted = Layer.effectDiscard(
          Effect.acquireRelease(
            Effect.sync(() => {
              builds++;
            }),
            () =>
              Effect.sync(() => {
                released++;
              }),
          ),
        );
        const fixture = makeFixture();
        const { handler, dispose } = HttpServer.make({
          ipRateLimit: false,
          services: Layer.merge(fixture.services, counted),
          cookie: { secure: false },
        });
        expect(builds).toBe(1);
        const res = yield* Effect.promise(() =>
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        );
        expect(res.status).toBe(401);
        expect(builds).toBe(1);
        expect(released).toBe(0);
        yield* Effect.promise(() => dispose());
        expect(released).toBe(1);
      }),
  );

  it("releases the services it built when make throws", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        Effect.sync(() => {
          released++;
        }),
      ),
    );
    const fixture = makeFixture();
    expect(() =>
      HttpServer.make({
        services: Layer.merge(fixture.services, counted),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    expect(released).toBe(1);
  });

  it.effect("fails the handler's build instead when services build asynchronously", () =>
    Effect.gen(function* () {
      // make cannot see services that finish building after it returns, so it
      // cannot throw. The same check then fails the build: every request rejects.
      const fixture = makeFixture();
      const asyncStep = Layer.effectDiscard(promiseOrDie(() => Promise.resolve()));
      const { handler } = HttpServer.make({
        services: Layer.merge(fixture.services, asyncStep),
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      });

      yield* Effect.promise(() =>
        expect(
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        ).rejects.toBeInstanceOf(RateLimiterConfigError),
      );
    }),
  );
});

describe("IPRateLimitPlugin needs a client-address source under make", () => {
  it("throws ClientAddressConfigError from make with no trustedProxy and no opt-out", () => {
    const fixture = makeFixture({ hooks: ipRateLimitHooks() });
    expect(() =>
      HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
      }),
    ).toThrow(ClientAddressConfigError);
    expect(() => HttpServer.make({ ipRateLimit: false, services: fixture.services })).toThrow(
      /IPRateLimitPlugin keys its limits on the client address/,
    );
  });

  it.effect("builds with trustedProxy and keys each address on its own budget", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ hooks: ipRateLimitHooks() });
      const { handler } = HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
      });
      const signInFrom = (ip: string) =>
        handler(
          authRequest(
            "password",
            { email: "nobody@example.com", password: PW },
            { "cf-connecting-ip": ip },
          ),
        );

      expect((yield* Effect.promise(() => signInFrom("203.0.113.20"))).status).toBe(401);
      expect((yield* Effect.promise(() => signInFrom("203.0.113.20"))).status).toBe(429);
      expect((yield* Effect.promise(() => signInFrom("203.0.113.21"))).status).toBe(401);
    }),
  );

  it.effect("refuses an address-less sign-in with 429 under a trustedProxy", () =>
    Effect.gen(function* () {
      const fixture = makeFixture({ hooks: ipRateLimitHooks() });
      const { handler } = HttpServer.make({
        ipRateLimit: false,
        services: fixture.services,
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
      });

      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW })),
      );
      expect(res.status).toBe(429);
      expect(yield* Effect.promise(() => res.json())).toMatchObject({
        errors: [
          {
            status: "429",
            detail: "Client address unavailable; this request cannot be rate limited",
          },
        ],
      });
    }),
  );
});

/** A thrown or rejected value, checked to be the `Error` every refusal here is. */
const thrownError = <A>(thrown: A): A & Error => {
  assert(Predicate.isError(thrown), "expected an Error");
  return thrown;
};

/** What `thunk` throws, or a failed assertion when it returns. */
const thrownBy = (thunk: () => HttpServer.AuthWebHandler): Error =>
  Result.match(Result.try(thunk), {
    onSuccess: () => expect.unreachable("expected a throw"),
    onFailure: thrownError,
  });

/** Let the event loop run a few macrotasks (setImmediate callbacks). */
const macrotasks = async (count: number): Promise<void> => {
  if (count <= 0) return;
  await new Promise((resolve) => setImmediate(resolve));
  await macrotasks(count - 1);
};

class BootError extends Schema.TaggedError<BootError, { readonly brand: unique symbol }>()(
  "BootError",
  {
    reason: Schema.String,
  },
) {}

// The build queues a fork's start (priority 0) and then its own resumption
// at `priority`. Resuming finishes the build, so the fork runs after make
// returns when the build resumes first, and during make otherwise.
const order = (priority: number): Array<string> => {
  const ran: Array<string> = [];
  const queued = Layer.effectDiscard(
    Effect.gen(function* () {
      yield* Effect.forkScoped(Effect.sync(() => void ran.push("fork")));
      yield* Effect.yieldNowWith(priority);
      ran.push("build");
    }),
  );
  HttpServer.make({
    ipRateLimit: false,
    services: queued.pipe(Layer.provideMerge(makeFixture().services)),
    cookie: { secure: false },
  });
  return ran;
};

describe("make builds services synchronously, up to their exit", () => {
  it.effect("returns while a fiber that services forked keeps running, and dispose stops it", () =>
    Effect.gen(function* () {
      // A busy fiber the build forks and never awaits. make must not wait for it.
      // If it did, make would only return once this fiber died at the bound below,
      // so the bound turns a hang into a failed assertion.
      const BOUND = 10_000;
      let returned = false;
      let spins = 0;
      let interrupted = false;
      const busy = Layer.effectDiscard(
        Effect.forkScoped(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.suspend(() => {
                spins++;
                return !returned && spins >= BOUND
                  ? Effect.die(new TestFailure({ message: "make waited on a forked fiber" }))
                  : Effect.void;
              }),
            ),
          ).pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
        ),
      );
      const fixture = makeFixture();

      const { handler, dispose } = HttpServer.make({
        ipRateLimit: false,
        // provideMerge builds `busy` on the build's own fiber, after the rest.
        services: busy.pipe(Layer.provideMerge(fixture.services)),
        cookie: { secure: false },
      });
      returned = true;
      expect(spins).toBeLessThan(BOUND);

      // The fiber runs on after make returns, and the handler is served beside it.
      const res = yield* Effect.promise(() =>
        handler(authRequest("password", { email: "nobody@example.com", password: PW })),
      );
      expect(res.status).toBe(401);
      const running = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(running);
      expect(interrupted).toBe(false);

      yield* Effect.promise(() => dispose());
      expect(interrupted).toBe(true);
      const stopped = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBe(stopped);
    }),
  );

  it.effect("returns when services build asynchronously beside a busy forked fiber", () =>
    Effect.gen(function* () {
      // The build waits on asynchronous work while a forked fiber stays busy. make
      // returns at once and leaves the build to finish later (the fallback below).
      const BOUND = 10_000;
      let returned = false;
      let spins = 0;
      const busy = Layer.effectDiscard(
        Effect.forkScoped(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.suspend(() => {
                spins++;
                return !returned && spins >= BOUND
                  ? Effect.die(new TestFailure({ message: "make waited on a forked fiber" }))
                  : Effect.void;
              }),
            ),
          ),
        ),
      );
      const asyncStep = Layer.effectDiscard(promiseOrDie(() => Promise.resolve()));
      const fixture = makeFixture();

      const { handler, dispose } = HttpServer.make({
        // The yield runs first, so the merge forks `busy` once the build has
        // started: a fiber forked while make starts the build could take another
        // path than one forked by a build that is already running.
        services: Layer.mergeAll(fixture.services, busy, asyncStep).pipe(
          Layer.provide(Layer.effectDiscard(Effect.yieldNow)),
        ),
        cookie: { secure: false },
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      });
      returned = true;
      expect(spins).toBeLessThan(BOUND);
      const atReturn = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(atReturn);

      // The startup check runs when the build finishes, and fails the handler's build.
      yield* Effect.promise(() =>
        expect(
          handler(authRequest("password", { email: "nobody@example.com", password: PW })),
        ).rejects.toBeInstanceOf(RateLimiterConfigError),
      );
      yield* Effect.promise(() => dispose());
    }),
  );

  it("throws for a build whose own fiber runs past Effect's op budget", () => {
    // provideMerge builds on the build's own fiber, which make runs to its exit
    // however many operations that takes, as Effect.runSync does.
    const long = Layer.effectDiscard(
      Effect.forEach(globalThis.Array.from({ length: 3000 }), () => Effect.void, {
        concurrency: 1,
        discard: true,
      }),
    );
    expect(() =>
      HttpServer.make({
        services: long.pipe(Layer.provideMerge(makeFixture().services)),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
  });

  it.effect("runs the tasks the build queued after its last step", () =>
    Effect.gen(function* () {
      // The build forks A, which completes the Deferred, then B, then awaits the
      // Deferred. Both forks queue their start on the build's own queue, and A's
      // start finishes the build before B's has run: B must still run, not be
      // dropped with the build's queue.
      let bRan = false;
      const forks = Layer.effectDiscard(
        Effect.gen(function* () {
          const done = yield* Deferred.make<void>();
          yield* Effect.forkScoped(Deferred.succeed(done, undefined));
          yield* Effect.forkScoped(Effect.sync(() => void (bRan = true)));
          yield* Deferred.await(done);
        }),
      );
      const fixture = makeFixture();

      const { dispose } = HttpServer.make({
        ipRateLimit: false,
        // provideMerge builds `forks` last, on the build's own fiber.
        services: forks.pipe(Layer.provideMerge(fixture.services)),
        cookie: { secure: false },
      });
      yield* Effect.promise(() => macrotasks(3));
      expect(bRan).toBe(true);
      yield* Effect.promise(() => dispose());
    }),
  );

  it.effect("interrupts a forkChild fiber when the build finishes, so it never runs", () =>
    Effect.gen(function* () {
      // Effect.forkChild ties the fiber to the build. The build finishes before
      // make returns, so the fiber is interrupted before its first step.
      let started = false;
      const child = Layer.effectDiscard(Effect.forkChild(Effect.sync(() => void (started = true))));
      const fixture = makeFixture();

      const { dispose } = HttpServer.make({
        ipRateLimit: false,
        services: child.pipe(Layer.provideMerge(fixture.services)),
        cookie: { secure: false },
      });
      yield* Effect.promise(() => macrotasks(3));
      expect(started).toBe(false);
      yield* Effect.promise(() => dispose());
    }),
  );

  it.effect("runs the build's queued tasks by priority, lowest first", () =>
    Effect.gen(function* () {
      const first = order(-1);
      const after = order(1);
      yield* Effect.promise(() => macrotasks(3));
      expect(first).toEqual(["build", "fork"]);
      expect(after).toEqual(["fork", "build"]);
    }),
  );

  it("closes the services and rethrows when the startup check itself throws", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        Effect.sync(() => {
          released++;
        }),
      ),
    );
    const boom = new TestFailure({ message: "unreadable hooks" });
    // A Hooks value whose client-address record throws when the check reads it.
    const throwingHooks = Layer.effect(
      Hooks,
      Effect.gen(function* () {
        const hooks = yield* Hooks;

        return Object.defineProperty(
          { ...hooks },
          Symbol.for("@thomasfosterau/effect-auth/Hooks/clientAddressKeyed"),
          {
            get: () => {
              // The getter runs when the handler reads the hook, outside this generator.
              // oxlint-disable-next-line effect/throw-in-effect-gen
              throw boom;
            },
          },
        );
      }),
    ).pipe(Layer.provide(Hooks.Default));
    const services = Layer.mergeAll(makeFixture().services, counted, throwingHooks);

    expect(
      thrownBy(() =>
        HttpServer.make({ ipRateLimit: false, services: services, cookie: { secure: false } }),
      ),
    ).toBe(boom);
    expect(released).toBe(1);
  });

  it("finishes an asynchronous finalizer after make throws, and logs a failed release", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    let released = false;
    // Releasing waits on a promise, then fails.
    const slowRelease = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        promiseOrDie(() => Promise.resolve()).pipe(
          Effect.andThen(Effect.sync(() => void (released = true))),
          Effect.andThen(Effect.die(new TestFailure({ message: "release failed" }))),
        ),
      ),
    );
    const fixture = makeFixture();

    expect(() =>
      HttpServer.make({
        services: Layer.merge(fixture.services, slowRelease),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    // make threw before the finalizer's promise settled.
    expect(released).toBe(false);
    await macrotasks(3);
    expect(released).toBe(true);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*releasing the services Http\.make or Http\.makeAsync refused failed.*release failed/s,
      ),
    );
  });

  it("logs a release that fails synchronously, and throws the reason it refused the services", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const failingRelease = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        Effect.die(new TestFailure({ message: "release failed" })),
      ),
    );
    const fixture = makeFixture();

    expect(() =>
      HttpServer.make({
        services: Layer.merge(fixture.services, failingRelease),
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
      }),
    ).toThrow(RateLimiterConfigError);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*releasing the services Http\.make or Http\.makeAsync refused failed.*release failed/s,
      ),
    );
  });

  it("throws a typed failure of the services build from make, and releases what it built", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        Effect.sync(() => {
          released++;
        }),
      ),
    );
    const failure = new BootError({ reason: "no database" });
    // provideMerge builds `counted` before the failing layer runs.
    const services = Layer.effectDiscard(Effect.fail(failure)).pipe(
      Layer.provideMerge(Layer.merge(makeFixture().services, counted)),
    );

    expect(
      thrownBy(() => HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false } })),
    ).toBe(failure);
    expect(released).toBe(1);
  });

  it("throws a defect of the services build from make as the defect itself", () => {
    let released = 0;
    const counted = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        Effect.sync(() => {
          released++;
        }),
      ),
    );
    const defect = new TestFailure({ message: "services could not start" });
    const services = Layer.effectDiscard(Effect.die(defect)).pipe(
      Layer.provideMerge(Layer.merge(makeFixture().services, counted)),
    );

    expect(
      thrownBy(() => HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false } })),
    ).toBe(defect);
    expect(released).toBe(1);
  });

  it.effect("hands a fiber the build left running to the default scheduler when make throws", () =>
    Effect.gen(function* () {
      // A detached fiber outlives the services scope that make closes before it
      // throws. It must still run once make has thrown, not wait on make's queue.
      // The bound turns a make that waits on it into a failed assertion.
      const BOUND = 10_000;
      let thrown = false;
      let spins = 0;
      let detached = Option.none<Fiber.Fiber<never>>();
      const spinner = Layer.effectDiscard(
        Effect.forkDetach(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.suspend(() => {
                spins++;
                return !thrown && spins >= BOUND
                  ? Effect.die(new TestFailure({ message: "make waited on a forked fiber" }))
                  : Effect.void;
              }),
            ),
          ),
        ).pipe(Effect.tap((fiber) => Effect.sync(() => void (detached = Option.some(fiber))))),
      );
      const failure = new BootError({ reason: "after the fork" });
      const services = Layer.effectDiscard(Effect.fail(failure)).pipe(
        Layer.provideMerge(spinner),
        Layer.provideMerge(makeFixture().services),
      );

      expect(
        thrownBy(() =>
          HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false } }),
        ),
      ).toBe(failure);
      thrown = true;
      expect(spins).toBeLessThan(BOUND);
      const atThrow = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(atThrow);
      assert(Option.isSome(detached), "the services build forked the spinner");
      yield* Fiber.interrupt(detached.value);
    }),
  );
});

/** What `promise` rejects with, or a failed assertion when it resolves. */
const rejectionOf = (promise: Promise<HttpServer.AuthWebHandler>): Promise<Error> =>
  promise.then(() => expect.unreachable("expected a rejection"), thrownError);

/** A fiber body that yields once per tick and counts its ticks until `stopped`. */
const ticker = () => {
  const state = { ticks: 0, stopped: false };
  const tick: Effect.Effect<void> = Effect.suspend(() => {
    if (state.stopped) return Effect.void;
    state.ticks++;
    return Effect.andThen(Effect.yieldNow, tick);
  });
  return { state, tick };
};

const unknownPasswordSignIn = () =>
  authRequest("password", { email: "nobody@example.com", password: PW });

describe("makeAsync builds services fully before it resolves", () => {
  // `ipRateLimit` with no RateLimiter in services: the startup check refuses it.
  const limitWithoutLimiter = {
    cookie: { secure: false },
    trustedProxy: ClientIP.cloudflare,
    ipRateLimit: {},
  } as const;

  // Services that finish building only after a synchronous call returns, so
  // `make` cannot throw for them and takes the fallback.
  const asynchronous: ReadonlyArray<readonly [string, () => Layer.Layer<AuthServices>]> = [
    [
      "an Effect.promise step, as a database connection makes",
      () =>
        Layer.merge(
          makeFixture().services,
          Layer.effectDiscard(
            promiseOrDie(() => new Promise<void>((resolve) => setTimeout(resolve, 1))),
          ),
        ),
    ],
    [
      "merged layers that yield",
      () =>
        Layer.mergeAll(
          makeFixture().services,
          Layer.effectDiscard(Effect.yieldNow),
          Layer.effectDiscard(Effect.yieldNow),
        ),
    ],
    [
      "a merged layer that runs past Effect's op budget",
      () =>
        Layer.mergeAll(
          makeFixture().services,
          Layer.effectDiscard(
            Effect.forEach(globalThis.Array.from({ length: 3000 }), () => Effect.void, {
              concurrency: 1,
              discard: true,
            }),
          ),
        ),
    ],
    [
      "a provideMerge chain with an asynchronous step",
      () =>
        Layer.effectDiscard(Effect.void).pipe(
          Layer.provideMerge(Layer.effectDiscard(promiseOrDie(() => Promise.resolve()))),
          Layer.provideMerge(makeFixture().services),
        ),
    ],
    [
      "a forkScoped fiber that yields before it completes a Deferred the build awaits",
      () =>
        Layer.effectDiscard(
          Effect.gen(function* () {
            const ready = yield* Deferred.make<void>();
            yield* Effect.forkScoped(
              Effect.yieldNow.pipe(Effect.andThen(Deferred.succeed(ready, undefined))),
            );
            yield* Deferred.await(ready);
          }),
        ).pipe(Layer.provideMerge(makeFixture().services)),
    ],
  ];

  Array.forEach(asynchronous, ([composition, services]) => {
    it.effect(
      `rejects RateLimiterConfigError for ${composition}, where make takes the fallback`,
      () =>
        Effect.gen(function* () {
          const made = HttpServer.make({ services: services(), ...limitWithoutLimiter });
          yield* Effect.promise(() =>
            expect(made.handler(unknownPasswordSignIn())).rejects.toBeInstanceOf(
              RateLimiterConfigError,
            ),
          );
          yield* Effect.promise(() => made.dispose());

          const error = yield* Effect.promise(() =>
            rejectionOf(HttpServer.makeAsync({ services: services(), ...limitWithoutLimiter })),
          );
          expect(error).toBeInstanceOf(RateLimiterConfigError);
          expect(String(error)).toMatch(
            /ipRateLimit \(on by default\) configured with no RateLimiter/,
          );
        }),
    );
  });

  it.effect(
    "rejects ClientAddressConfigError for an IPRateLimitPlugin with no address source, built asynchronously",
    () =>
      Effect.gen(function* () {
        const services = Layer.merge(
          makeFixture({ hooks: ipRateLimitHooks() }).services,
          Layer.effectDiscard(promiseOrDie(() => Promise.resolve())),
        );
        const error = yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({ ipRateLimit: false, services, cookie: { secure: false } }),
          ),
        );
        expect(error).toBeInstanceOf(ClientAddressConfigError);
        expect(String(error)).toMatch(/IPRateLimitPlugin/);
      }),
  );

  it.effect(
    "rejects ClientAddressConfigError for ipRateLimit with no address source, before it builds anything",
    () =>
      Effect.gen(function* () {
        let builds = 0;
        const counted = Layer.effectDiscard(
          Effect.sync(() => {
            builds++;
          }),
        );
        const error = yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({
              services: Layer.merge(makeFixture().services, counted),
              ipRateLimit: {},
            }),
          ),
        );
        expect(error).toBeInstanceOf(ClientAddressConfigError);
        expect(builds).toBe(0);
      }),
  );

  it.effect(
    "rejects with a failure of the services build after its asynchronous finalizers finish, where make takes the fallback",
    () =>
      Effect.gen(function* () {
        let released = 0;
        let finishedAtRejection = -1;
        const slowRelease = Layer.effectDiscard(
          Effect.acquireRelease(Effect.void, () =>
            promiseOrDie(() => new Promise<void>((resolve) => setTimeout(resolve, 1))).pipe(
              Effect.andThen(
                Effect.sync(() => {
                  released++;
                }),
              ),
            ),
          ),
        );
        const failure = new BootError({ reason: "no database" });
        const services = () =>
          Layer.effectDiscard(Effect.fail(failure)).pipe(
            Layer.provideMerge(Layer.merge(makeFixture().services, slowRelease)),
          );

        // Effect releases what the failed build acquired before the build ends, so
        // the asynchronous finalizer keeps make from seeing the failure.
        const made = HttpServer.make({
          ipRateLimit: false,
          services: services(),
          cookie: { secure: false },
        });
        yield* Effect.promise(() =>
          expect(made.handler(unknownPasswordSignIn())).rejects.toBe(failure),
        );
        yield* Effect.promise(() => made.dispose());
        expect(released).toBe(1);

        const error = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            ipRateLimit: false,
            services: services(),
            cookie: { secure: false },
          }).then(
            () => expect.unreachable("expected a rejection"),
            (cause) => {
              finishedAtRejection = released;
              return thrownError(cause);
            },
          ),
        );
        expect(error).toBe(failure);
        expect(finishedAtRejection).toBe(2);
      }),
  );

  it.effect("rejects with a defect of the services build as the defect itself", () =>
    Effect.gen(function* () {
      const defect = new TestFailure({ message: "services could not start" });
      const services = Layer.effectDiscard(
        promiseOrDie(() => Promise.resolve()).pipe(Effect.andThen(Effect.die(defect))),
      ).pipe(Layer.provideMerge(makeFixture().services));
      expect(
        yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({ ipRateLimit: false, services, cookie: { secure: false } }),
          ),
        ),
      ).toBe(defect);
    }),
  );

  it("releases what it built before it rejects, asynchronous finalizers included, and logs a failed release", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    let released = 0;
    let finishedAtRejection = -1;
    const slowFailingRelease = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        promiseOrDie(() => new Promise<void>((resolve) => setTimeout(resolve, 1))).pipe(
          Effect.andThen(
            Effect.sync(() => {
              released++;
            }),
          ),
          Effect.andThen(Effect.die(new TestFailure({ message: "release failed" }))),
        ),
      ),
    );
    const services = Layer.merge(makeFixture().services, slowFailingRelease);

    const error = await HttpServer.makeAsync({ services, ...limitWithoutLimiter }).then(
      () => expect.unreachable("expected a rejection"),
      (cause) => {
        finishedAtRejection = released;
        return thrownError(cause);
      },
    );
    expect(error).toBeInstanceOf(RateLimiterConfigError);
    expect(finishedAtRejection).toBe(1);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*releasing the services Http\.make or Http\.makeAsync refused failed.*release failed/s,
      ),
    );
  });

  it.effect("rejects with what the startup check throws, and releases what it built", () =>
    Effect.gen(function* () {
      let released = 0;
      const counted = Layer.effectDiscard(
        Effect.acquireRelease(Effect.void, () =>
          Effect.sync(() => {
            released++;
          }),
        ),
      );
      const boom = new TestFailure({ message: "unreadable hooks" });
      const throwingHooks = Layer.effect(
        Hooks,
        Effect.gen(function* () {
          const hooks = yield* Hooks;

          return Object.defineProperty(
            { ...hooks },
            Symbol.for("@thomasfosterau/effect-auth/Hooks/clientAddressKeyed"),
            {
              get: () => {
                // The getter runs when the handler reads the hook, outside this generator.
                // oxlint-disable-next-line effect/throw-in-effect-gen
                throw boom;
              },
            },
          );
        }),
      ).pipe(Layer.provide(Hooks.Default));
      const services = Layer.mergeAll(makeFixture().services, counted, throwingHooks);

      expect(
        yield* Effect.promise(() =>
          rejectionOf(
            HttpServer.makeAsync({
              ipRateLimit: false,
              services: services,
              cookie: { secure: false },
            }),
          ),
        ),
      ).toBe(boom);
      expect(released).toBe(1);
    }),
  );

  it.effect(
    "builds services once, asynchronous steps included, serves that build, and releases it on dispose",
    () =>
      Effect.gen(function* () {
        let builds = 0;
        let released = 0;
        const counted = Layer.effectDiscard(
          Effect.acquireRelease(
            promiseOrDie(() => Promise.resolve()).pipe(
              Effect.andThen(
                Effect.sync(() => {
                  builds++;
                }),
              ),
            ),
            () =>
              Effect.sync(() => {
                released++;
              }),
          ),
        );
        const { handler, dispose } = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            services: Layer.mergeAll(makeFixture().services, counted, memoryRateLimiterLayer()),
            ...limitWithoutLimiter,
          }),
        );
        expect(builds).toBe(1);
        const res = yield* Effect.promise(() =>
          handler(
            authRequest(
              "password",
              { email: "nobody@example.com", password: PW },
              { "cf-connecting-ip": "203.0.113.5" },
            ),
          ),
        );
        expect(res.status).toBe(401);
        expect(builds).toBe(1);
        expect(released).toBe(0);
        yield* Effect.promise(() => dispose());
        expect(released).toBe(1);
      }),
  );

  it.effect("resolves while a fiber that services forked keeps running, and dispose stops it", () =>
    Effect.gen(function* () {
      let spins = 0;
      let interrupted = false;
      const busy = Layer.effectDiscard(
        Effect.forkScoped(
          Effect.forever(
            Effect.andThen(
              Effect.yieldNow,
              Effect.sync(() => {
                spins++;
              }),
            ),
          ).pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
        ),
      );
      const { handler, dispose } = yield* Effect.promise(() =>
        HttpServer.makeAsync({
          ipRateLimit: false,
          services: Layer.mergeAll(
            makeFixture().services,
            busy,
            Layer.effectDiscard(promiseOrDie(() => Promise.resolve())),
          ),
          cookie: { secure: false },
        }),
      );
      const res = yield* Effect.promise(() => handler(unknownPasswordSignIn()));
      expect(res.status).toBe(401);
      const running = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBeGreaterThan(running);
      expect(interrupted).toBe(false);
      yield* Effect.promise(() => dispose());
      expect(interrupted).toBe(true);
    }),
  );

  /** Yield to the event loop until `state.ticks` reaches `target`, for at most 1,000 turns. */
  const untilTicks = async (
    state: { ticks: number },
    target: number,
    turns = 1000,
  ): Promise<void> => {
    if (turns <= 0 || state.ticks >= target) return;
    await macrotasks(1);
    await untilTicks(state, target, turns - 1);
  };

  it.effect(
    "interrupts a forkChild loop when the layer that forks it finishes, so its ticks are frozen by the time the promise resolves",
    () =>
      Effect.gen(function* () {
        const counter = ticker();
        let interrupted = false;
        // The forking layer waits until the child has ticked three times, then finishes.
        const forking = Layer.effectDiscard(
          Effect.gen(function* () {
            yield* Effect.forkChild(
              counter.tick.pipe(
                Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true))),
              ),
            );
            const untilThreeTicks: Effect.Effect<void> = Effect.suspend(() =>
              counter.state.ticks >= 3
                ? Effect.void
                : Effect.andThen(Effect.yieldNow, untilThreeTicks),
            );
            yield* untilThreeTicks;
          }),
        );
        onTestFinished(() => {
          counter.state.stopped = true;
        });
        const { dispose } = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            ipRateLimit: false,
            services: Layer.merge(makeFixture().services, forking),
            cookie: { secure: false },
          }),
        );
        const atResolve = counter.state.ticks;
        expect(atResolve).toBeGreaterThanOrEqual(3);
        expect(interrupted).toBe(true);
        yield* Effect.promise(() => macrotasks(3));
        expect(counter.state.ticks).toBe(atResolve);
        yield* Effect.promise(() => dispose());
      }),
  );

  it.effect(
    "keeps a forkDetach loop running after the promise resolves, and dispose does not stop it",
    () =>
      Effect.gen(function* () {
        const counter = ticker();
        const detached = Layer.effectDiscard(Effect.forkDetach(counter.tick));
        onTestFinished(() => {
          counter.state.stopped = true;
        });
        const { dispose } = yield* Effect.promise(() =>
          HttpServer.makeAsync({
            ipRateLimit: false,
            services: Layer.merge(makeFixture().services, detached),
            cookie: { secure: false },
          }),
        );
        const atResolve = counter.state.ticks;
        yield* Effect.promise(() => untilTicks(counter.state, atResolve + 1));
        expect(counter.state.ticks).toBeGreaterThan(atResolve);
        yield* Effect.promise(() => dispose());
        const atDispose = counter.state.ticks;
        yield* Effect.promise(() => untilTicks(counter.state, atDispose + 1));
        expect(counter.state.ticks).toBeGreaterThan(atDispose);
      }),
  );
});

const options = (strict: boolean) => ({
  services: makeFixture().services,
  cookie: { secure: false },
  ipRateLimit: false as const,
  signUpAttributes: ["nickname", "banned", "scimExternalId"],
  strict,
});

describe("signUpAttributes naming a protected attribute", () => {
  it("warns, naming the protected keys, and starts without strict", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const { dispose } = HttpServer.make(options(false));
    onTestFinished(dispose);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(/WARN .*signUpAttributes names "banned", "scimExternalId"/s),
    );
    expect(logged.join("\n")).not.toContain('"nickname"');
  });

  it.effect("refuses to start under strict, in make and makeAsync", () =>
    Effect.gen(function* () {
      const error = thrownBy(() => HttpServer.make(options(true)));
      expect(error).toBeInstanceOf(SignUpAttributesConfigError);
      assert(error instanceof SignUpAttributesConfigError);
      expect(error.attributes).toStrictEqual(["banned", "scimExternalId"]);
      yield* Effect.promise(() =>
        expect(HttpServer.makeAsync(options(true))).rejects.toBeInstanceOf(
          SignUpAttributesConfigError,
        ),
      );
    }),
  );

  it("says nothing about a list of unprotected keys", () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const { dispose } = HttpServer.make({ ...options(true), signUpAttributes: ["nickname"] });
    onTestFinished(dispose);
    expect(log.mock.calls.map(String).join("\n")).not.toContain("signUpAttributes");
  });
});

// A layer whose build records `acquired` and whose release records
// `released`, merged beside the fixture so it builds before `step` (which
// runs on the build's own fiber).
const recordedServices = (
  events: Array<string>,
  step: Layer.Layer<never>,
  names: readonly [acquired: string, released: string] = ["acquired", "released"],
): Layer.Layer<AuthServices> =>
  step.pipe(
    Layer.provideMerge(
      Layer.merge(
        makeFixture().services,
        Layer.effectDiscard(
          Effect.acquireRelease(
            Effect.sync(() => void events.push(names[0])),
            () => Effect.sync(() => void events.push(names[1])),
          ),
        ),
      ),
    ),
  );

describe("make with strict", () => {
  // Services whose build has not finished when make has run it synchronously.
  // Each settles without a timer, so the fallback below finishes deterministically.
  const pending: ReadonlyArray<readonly [string, () => Layer.Layer<AuthServices>]> = [
    [
      "merged layers that yield",
      () =>
        Layer.mergeAll(
          makeFixture().services,
          Layer.effectDiscard(Effect.yieldNow),
          Layer.effectDiscard(Effect.yieldNow),
        ),
    ],
    [
      "an Effect.promise step",
      () =>
        Layer.effectDiscard(promiseOrDie(() => Promise.resolve())).pipe(
          Layer.provideMerge(makeFixture().services),
        ),
    ],
    [
      "a forkScoped fiber that yields before it completes a Deferred the build awaits",
      () =>
        Layer.effectDiscard(
          Effect.gen(function* () {
            const ready = yield* Deferred.make<void>();
            yield* Effect.forkScoped(
              Effect.yieldNow.pipe(Effect.andThen(Deferred.succeed(ready, undefined))),
            );
            yield* Deferred.await(ready);
          }),
        ).pipe(Layer.provideMerge(makeFixture().services)),
    ],
  ];

  Array.forEach(pending, ([composition, services]) => {
    it.effect(
      `throws ServicesBuildPendingError for ${composition}, and takes the fallback without it`,
      () =>
        Effect.gen(function* () {
          const error = thrownBy(() =>
            HttpServer.make({
              ipRateLimit: false,
              services: services(),
              cookie: { secure: false },
              strict: true,
            }),
          );
          expect(error).toBeInstanceOf(ServicesBuildPendingError);
          expect(String(error)).toMatch(/Use Http\.makeAsync/);

          // Without the option, make returns and the handler serves the build once
          // it finishes.
          const { handler, dispose } = HttpServer.make({
            ipRateLimit: false,
            services: services(),
            cookie: { secure: false },
          });
          expect((yield* Effect.promise(() => handler(unknownPasswordSignIn()))).status).toBe(401);
          yield* Effect.promise(() => dispose());

          // An explicit false is the default.
          const off = HttpServer.make({
            ipRateLimit: false,
            services: services(),
            cookie: { secure: false },
            strict: false,
          });
          expect((yield* Effect.promise(() => off.handler(unknownPasswordSignIn()))).status).toBe(
            401,
          );
          yield* Effect.promise(() => off.dispose());
        }),
    );
  });

  it.effect("returns the handler for a synchronous build", () =>
    Effect.gen(function* () {
      const { handler, dispose } = HttpServer.make({
        ipRateLimit: false,
        services: makeFixture().services,
        cookie: { secure: false },
        strict: true,
      });
      expect((yield* Effect.promise(() => handler(unknownPasswordSignIn()))).status).toBe(401);
      yield* Effect.promise(() => dispose());
    }),
  );

  it("throws a synchronous build's own failure, and its startup errors", () => {
    const failure = new BootError({ reason: "no database" });
    const failing = Layer.effectDiscard(Effect.fail(failure)).pipe(
      Layer.provideMerge(makeFixture().services),
    );
    expect(
      thrownBy(() =>
        HttpServer.make({
          ipRateLimit: false,
          services: failing,
          cookie: { secure: false },
          strict: true,
        }),
      ),
    ).toBe(failure);

    expect(() =>
      HttpServer.make({
        services: makeFixture().services,
        trustedProxy: ClientIP.cloudflare,
        ipRateLimit: {},
        strict: true,
      }),
    ).toThrow(RateLimiterConfigError);
  });

  it.effect("interrupts the build and releases what it acquired before it throws", () =>
    Effect.gen(function* () {
      let acquired = 0;
      let released = 0;
      let interrupted = false;
      const counted = Layer.effectDiscard(
        Effect.acquireRelease(
          Effect.sync(() => {
            acquired++;
          }),
          () =>
            Effect.sync(() => {
              released++;
            }),
        ),
      );
      // Never completed: only interruption ends this step.
      const gate = Deferred.makeUnsafe<void>();
      const waiting = Layer.effectDiscard(
        Deferred.await(gate).pipe(
          Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true))),
        ),
      );
      const services = waiting.pipe(
        Layer.provideMerge(Layer.merge(makeFixture().services, counted)),
      );

      const error = thrownBy(() =>
        HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false }, strict: true }),
      );
      expect(error).toBeInstanceOf(ServicesBuildPendingError);
      expect(acquired).toBe(1);
      expect(interrupted).toBe(true);
      expect(released).toBe(1);

      // Nothing runs again once make has thrown.
      yield* Effect.promise(() => macrotasks(3));
      expect(acquired).toBe(1);
      expect(released).toBe(1);
    }),
  );

  it.effect("interrupts a merged layer that keeps yielding", () =>
    Effect.gen(function* () {
      let spins = 0;
      let interrupted = false;
      const spinning = Layer.effectDiscard(
        Effect.forever(
          Effect.andThen(
            Effect.yieldNow,
            Effect.sync(() => {
              spins++;
            }),
          ),
        ).pipe(Effect.onInterrupt(() => Effect.sync(() => void (interrupted = true)))),
      );
      const services = Layer.merge(makeFixture().services, spinning);

      expect(
        thrownBy(() =>
          HttpServer.make({
            ipRateLimit: false,
            services,
            cookie: { secure: false },
            strict: true,
          }),
        ),
      ).toBeInstanceOf(ServicesBuildPendingError);
      expect(interrupted).toBe(true);
      const atThrow = spins;
      yield* Effect.promise(() => macrotasks(3));
      expect(spins).toBe(atThrow);
    }),
  );

  it.effect("finishes an asynchronous finalizer after make throws", () =>
    Effect.gen(function* () {
      let released = false;
      const slowRelease = Layer.effectDiscard(
        Effect.acquireRelease(Effect.void, () =>
          promiseOrDie(() => Promise.resolve()).pipe(
            Effect.andThen(Effect.sync(() => void (released = true))),
          ),
        ),
      );
      const services = Layer.effectDiscard(promiseOrDie(() => Promise.resolve())).pipe(
        Layer.provideMerge(Layer.merge(makeFixture().services, slowRelease)),
      );

      expect(
        thrownBy(() =>
          HttpServer.make({
            ipRateLimit: false,
            services,
            cookie: { secure: false },
            strict: true,
          }),
        ),
      ).toBeInstanceOf(ServicesBuildPendingError);
      expect(released).toBe(false);
      yield* Effect.promise(() => macrotasks(3));
      expect(released).toBe(true);
    }),
  );

  it("interrupts the build before it releases what the build acquired", () => {
    const events: Array<string> = [];
    const gate = Deferred.makeUnsafe<void>();
    const waiting = Layer.effectDiscard(
      Deferred.await(gate).pipe(
        Effect.onInterrupt(() => Effect.sync(() => void events.push("interrupted"))),
      ),
    );

    expect(
      thrownBy(() =>
        HttpServer.make({
          ipRateLimit: false,
          services: recordedServices(events, waiting),
          cookie: { secure: false },
          strict: true,
        }),
      ),
    ).toBeInstanceOf(ServicesBuildPendingError);
    expect(events).toEqual(["acquired", "interrupted", "released"]);
  });

  it.effect(
    "runs the build's unwinding to the end before it throws when the build yields while it unwinds",
    () =>
      Effect.gen(function* () {
        const events: Array<string> = [];
        const gate = Deferred.makeUnsafe<void>();
        // The interrupted build yields before it records the interrupt, so its next
        // step is a task on the build's own dispatcher.
        const waiting = Layer.effectDiscard(
          Deferred.await(gate).pipe(
            Effect.onInterrupt(() =>
              Effect.yieldNow.pipe(
                Effect.andThen(Effect.yieldNow),
                Effect.andThen(Effect.sync(() => void events.push("interrupted"))),
              ),
            ),
          ),
        );

        expect(
          thrownBy(() =>
            HttpServer.make({
              ipRateLimit: false,
              services: recordedServices(events, waiting),
              cookie: { secure: false },
              strict: true,
            }),
          ),
        ).toBeInstanceOf(ServicesBuildPendingError);
        expect(events).toEqual(["acquired", "interrupted", "released"]);
        yield* Effect.promise(() => macrotasks(3));
        expect(events).toEqual(["acquired", "interrupted", "released"]);
      }),
  );

  it.effect(
    "releases after make throws when the build is in an uninterruptible acquire that awaits",
    () =>
      Effect.gen(function* () {
        const events: Array<string> = [];
        // acquireRelease's acquire is uninterruptible, so the interrupt waits for
        // its promise, and the whole release runs after make has thrown.
        const slowAcquire = Layer.effectDiscard(
          Effect.acquireRelease(
            promiseOrDie(() => Promise.resolve()).pipe(
              Effect.andThen(Effect.sync(() => void events.push("acquire 2"))),
            ),
            () => Effect.sync(() => void events.push("release 2")),
          ),
        );

        expect(
          thrownBy(() =>
            HttpServer.make({
              ipRateLimit: false,
              services: recordedServices(events, slowAcquire, ["acquire 1", "release 1"]),
              cookie: { secure: false },
              strict: true,
            }),
          ),
        ).toBeInstanceOf(ServicesBuildPendingError);
        expect(events).toEqual(["acquire 1"]);
        yield* Effect.promise(() => macrotasks(3));
        expect(events).toEqual(["acquire 1", "acquire 2", "release 2", "release 1"]);
      }),
  );

  it("logs the failure of a build whose finalizer is asynchronous, which the thrown error cannot carry", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    let released = false;
    // The step fails, and Effect runs its finalizer, which awaits, before the
    // build ends: the build has no exit when make has run it synchronously.
    const failing = Layer.effectDiscard(
      Effect.acquireRelease(Effect.void, () =>
        promiseOrDie(() => Promise.resolve()).pipe(
          Effect.andThen(Effect.sync(() => void (released = true))),
        ),
      ).pipe(Effect.andThen(Effect.fail(new BootError({ reason: "no database" })))),
    ).pipe(Layer.provideMerge(makeFixture().services));

    expect(
      thrownBy(() =>
        HttpServer.make({
          ipRateLimit: false,
          services: failing,
          cookie: { secure: false },
          strict: true,
        }),
      ),
    ).toBeInstanceOf(ServicesBuildPendingError);
    expect(released).toBe(false);
    await macrotasks(3);
    expect(released).toBe(true);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).toContainEqual(
      expect.stringMatching(
        /ERROR .*refused with ServicesBuildPendingError \(strict\) failed.*BootError/s,
      ),
    );
  });

  it("logs nothing for a build that ends by the interrupt alone", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    onTestFinished(() => {
      log.mockRestore();
    });
    const services = Layer.effectDiscard(promiseOrDie(() => Promise.resolve())).pipe(
      Layer.provideMerge(makeFixture().services),
    );
    expect(
      thrownBy(() =>
        HttpServer.make({ ipRateLimit: false, services, cookie: { secure: false }, strict: true }),
      ),
    ).toBeInstanceOf(ServicesBuildPendingError);
    await macrotasks(3);
    const logged = log.mock.calls.map((args) => args.map(String).join(" "));
    expect(logged).not.toContainEqual(expect.stringMatching(/ServicesBuildPendingError/));
  });

  it("is the same class from the http subpath and from the root", () => {
    expect(HttpServer.ServicesBuildPendingError).toBe(ServicesBuildPendingError);
    expect(HttpSubpath.ServicesBuildPendingError).toBe(ServicesBuildPendingError);
    expect(Root.Errors.ServicesBuildPendingError).toBe(ServicesBuildPendingError);
  });

  it("is ignored by makeAsync, which waits for the build", async () => {
    await Array.reduce(pending, Promise.resolve(), async (previous, [, services]) => {
      await previous;
      const { handler, dispose } = await HttpServer.makeAsync({
        ipRateLimit: false,
        services: services(),
        cookie: { secure: false },
        strict: true,
      });
      expect((await handler(unknownPasswordSignIn())).status).toBe(401);
      await dispose();
    });
  });
});

const apiKeys = () =>
  ApiKeyService.layer().pipe(
    Layer.provide(Layer.succeed(UserStore, memoryUserStore())),
    Layer.provide(memoryRateLimiterLayer()),
  );

/** The fixture with API keys whose store only `ApiKeyService` was given. */
const privateApiKeys = () =>
  apiKeys().pipe(
    Layer.provide(Layer.succeed(ApiKeyStore, memoryApiKeyStore())),
    Layer.provideMerge(makeFixture().services),
  );

/** `services` whose password services were built with `stores`. */
const passwordsBuiltWith = (services: Layer.Layer<AuthServices>, stores: EvictionStores) =>
  Layer.mergeAll(
    Layer.effect(
      EmailPasswordService,
      Effect.map(EmailPasswordService, (service) => recordStores({ ...service }, stores)),
    ),
    Layer.effect(
      PasswordResetService,
      Effect.map(PasswordResetService, (service) => recordStores({ ...service }, stores)),
    ),
  ).pipe(Layer.provideMerge(services));

const logged = (make: () => { readonly dispose: () => Promise<void> }): string => {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  onTestFinished(() => {
    log.mockRestore();
  });
  onTestFinished(make().dispose);
  return log.mock.calls.map((args) => args.map(String).join(" ")).join("\n");
};

const withServices = (services: Layer.Layer<AuthServices>, strict: boolean) => ({
  services,
  cookie: { secure: false },
  ipRateLimit: false as const,
  strict,
});

describe("a store a password change cannot reach", () => {
  it("warns, naming the store, and starts without strict", () => {
    expect(logged(() => HttpServer.make(withServices(privateApiKeys(), false)))).toMatch(
      /WARN .*cannot reach ApiKeyStore/s,
    );
  });

  it.effect("warns from makeAsync too", () =>
    Effect.gen(function* () {
      const log = vi.spyOn(console, "log").mockImplementation(() => {});
      onTestFinished(() => {
        log.mockRestore();
      });
      const { dispose } = yield* Effect.promise(() =>
        HttpServer.makeAsync(withServices(privateApiKeys(), false)),
      );
      onTestFinished(dispose);
      expect(log.mock.calls.map(String).join("\n")).toContain("cannot reach ApiKeyStore");
    }),
  );

  it.effect("refuses to start under strict, in make and makeAsync", () =>
    Effect.gen(function* () {
      const error = thrownBy(() => HttpServer.make(withServices(privateApiKeys(), true)));
      assert(error instanceof RevocationConfigError);
      expect(error.stores).toStrictEqual(["ApiKeyStore"]);
      yield* Effect.promise(() =>
        expect(HttpServer.makeAsync(withServices(privateApiKeys(), true))).rejects.toBeInstanceOf(
          RevocationConfigError,
        ),
      );
    }),
  );

  it("is not one in services, nor one both password services were built with", () => {
    const merged = apiKeys().pipe(
      Layer.provideMerge(Layer.succeed(ApiKeyStore, memoryApiKeyStore())),
      Layer.provideMerge(makeFixture().services),
    );
    const shared = passwordsBuiltWith(privateApiKeys(), { apiKeys: memoryApiKeyStore() });
    expect(logged(() => HttpServer.make(withServices(merged, true)))).not.toContain("reach");
    expect(logged(() => HttpServer.make(withServices(shared, true)))).not.toContain("reach");
  });
});
