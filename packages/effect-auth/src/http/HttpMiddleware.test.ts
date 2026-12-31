import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { expectFailTag } from "../testing/ResultAssertions.ts";
import { HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http";
import { HttpApi, HttpApiEndpoint, HttpApiGroup, OpenApi } from "effect/http-api";
import { cookieNames } from "../SessionCookies.ts";
import type * as Types from "../Types.ts";
import { SessionService } from "../SessionService.ts";
import { Hooks } from "../Hooks.ts";
import * as Errors from "../Errors.ts";
import {
  AuthMiddleware,
  CurrentSession,
  CurrentUser,
  MaybeCurrentSession,
  OptionalAuthMiddleware,
} from "./HttpMiddleware.ts";
import * as HttpMiddleware from "./HttpMiddleware.ts";
import * as SessionContext from "../SessionContext.ts";
import * as Entity from "../Entity.ts";
import * as Policy from "../Policy.ts";
import { Authorizer, CurrentAuthentication, CurrentPrincipal } from "../Authorizer.ts";

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

const RAW_TOKEN = "validrawtoken1234567890abcdef123456";
const USER_ID = "user-42";
const now = DateTime.nowUnsafe();

// `email` is not a first-class `User` field (login handles are `Identifier`
// records); it rides along in `attributes` here purely so the assertions can
// check that a non-trivial user payload survives the middleware.
const testUser: Types.User = {
  id: USER_ID,
  createdAt: now,
  updatedAt: now,
  attributes: { email: "user@example.com", emailVerified: true },
};

const testSession: Types.Session = {
  id: RAW_TOKEN,
  userId: USER_ID,
  expiresAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 60 * 60 * 1000),
  createdAt: now,
  lastActivityAt: now,
  attributes: { authenticationMethods: ["passkey"] },
};

const mockSessionService: typeof SessionService.Service = {
  createSession: () => Effect.die("unused"),
  validateSession: (id: string) =>
    id === RAW_TOKEN
      ? Effect.succeed({ session: testSession, user: testUser })
      : Effect.fail(
          new Errors.SessionNotFoundError({ message: "session not found", sessionId: id }),
        ),
  invalidateSession: () => Effect.die("unused"),
  invalidateUserSessions: () => Effect.die("unused"),
  listSessions: () => Effect.die("unused"),
  revokeSessionById: () => Effect.die("unused"),
  revokeOtherSessions: () => Effect.die("unused"),
  setSessionAttributes: () => Effect.die("unused"),
};

const baseLayer = Layer.mergeAll(Layer.succeed(SessionService, mockSessionService), Hooks.Default);

const makeWebRequest = (opts: { cookie?: string; authorization?: string } = {}) => {
  const headers: Record<string, string> = {};
  if (opts.cookie !== undefined) headers["cookie"] = `conduit_session=${opts.cookie}`;
  if (opts.authorization !== undefined) headers["authorization"] = opts.authorization;
  return HttpServerRequest.fromWeb(new Request("http://localhost/", { headers }));
};

const ok = HttpServerResponse.empty({ status: 200 });

/** A value a handler records, read once the handler has run. */
class Cell<T> {
  private held = Option.none<T>();
  set value(value: T) {
    this.held = Option.some(value);
  }
  get value(): T {
    assert(Option.isSome(this.held), "the handler ran");
    return this.held.value;
  }
}
const cell = <T>(): Cell<T> => new Cell<T>();

const standInRoute = HttpRouter.route("GET", "/", ok);

/**
 * A scheme handler's result requires everything `HttpRouter.Provided` names,
 * as it would inside the router. These unit tests run it outside one, so they
 * provide the request and stand-ins for the rest of the per-request services.
 */
const provideRouterServices =
  (request: HttpServerRequest.HttpServerRequest) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>) =>
    effect.pipe(
      Effect.provideService(HttpServerRequest.HttpServerRequest, request),
      Effect.provideService(HttpServerRequest.ParsedSearchParams, {}),
      Effect.provideService(HttpRouter.RouteContext, { params: {}, route: standInRoute }),
      Effect.scoped,
    );

/**
 * The endpoint and group a middleware is told it wraps. The middleware never
 * reads them, so one stand-in pair serves every call; `HttpApi.reflect` hands
 * them over typed as the middleware's options expect.
 */
const standIn = ((): {
  readonly endpoint: HttpApiEndpoint.Top;
  readonly group: HttpApiGroup.Top;
} => {
  const pairs: Array<{ readonly endpoint: HttpApiEndpoint.Top; readonly group: HttpApiGroup.Top }> =
    [];
  HttpApi.reflect(
    HttpApi.make("standIn").add(
      HttpApiGroup.make("standIn").add(HttpApiEndpoint.get("standIn", "/")),
    ),
    {
      onGroup: () => undefined,
      onEndpoint: ({ endpoint, group }) => pairs.push({ endpoint, group }),
    },
  );
  return Option.match(Array.head(pairs), {
    onNone: () => assert.fail("HttpApi.reflect reported no endpoint"),
    onSome: (pair) => pair,
  });
})();

/** What a test handler may read: whatever `AuthMiddleware` provides. */
type AuthHandler = Effect.Effect<
  typeof ok,
  never,
  CurrentSession | CurrentUser | CurrentPrincipal | MaybeCurrentSession
>;

// ---------------------------------------------------------------------------
// AuthMiddleware – sessionCookie handler
// ---------------------------------------------------------------------------

describe("HttpMiddleware.layer – sessionCookie handler", () => {
  const authLayer = HttpMiddleware.layer({ secure: false });

  const runCookiePath = (request: HttpServerRequest.HttpServerRequest, handler: AuthHandler) =>
    Effect.gen(function* () {
      const svc = yield* AuthMiddleware;
      const applied = svc.sessionCookie(handler, {
        ...standIn,
        credential: Redacted.make(""),
      });
      return yield* applied.pipe(provideRouterServices(request));
    }).pipe(Effect.provide(Layer.mergeAll(authLayer, baseLayer)));

  it.effect("valid session cookie → CurrentSession and CurrentUser are provided", () =>
    Effect.gen(function* () {
      const sessionCell = cell<Types.Session>();
      const userCell = cell<Types.User>();

      const exit = yield* Effect.exit(
        runCookiePath(
          makeWebRequest({ cookie: RAW_TOKEN }),
          Effect.gen(function* () {
            sessionCell.value = yield* CurrentSession;
            userCell.value = yield* CurrentUser;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(sessionCell.value.id).toBe(RAW_TOKEN);
      expect(sessionCell.value.userId).toBe(USER_ID);
      expect(userCell.value.id).toBe(USER_ID);
      expect(userCell.value.attributes.email).toBe("user@example.com");
    }),
  );

  it.effect("no session cookie → Unauthorized failure", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(runCookiePath(makeWebRequest(), Effect.succeed(ok)));
      expectFailTag(exit, "Unauthorized");
    }),
  );

  it.effect("invalid session cookie → Unauthorized failure", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        runCookiePath(makeWebRequest({ cookie: "bad-token-xyz" }), Effect.succeed(ok)),
      );
      expectFailTag(exit, "Unauthorized");
    }),
  );

  it.effect('valid session cookie → CurrentPrincipal is provided as User::"<id>"', () =>
    Effect.gen(function* () {
      const principalCell = cell<Entity.EntityRef>();

      const exit = yield* Effect.exit(
        runCookiePath(
          makeWebRequest({ cookie: RAW_TOKEN }),
          Effect.gen(function* () {
            principalCell.value = yield* CurrentPrincipal;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(principalCell.value).toEqual(Entity.ref("User", USER_ID));
    }),
  );

  it.effect("valid session cookie → CurrentAuthentication carries the session's last proof", () =>
    Effect.gen(function* () {
      const proofCell = cell<Option.Option<Types.SessionAuthentication>>();

      const exit = yield* Effect.exit(
        runCookiePath(
          makeWebRequest({ cookie: RAW_TOKEN }),
          Effect.gen(function* () {
            proofCell.value = yield* CurrentAuthentication;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(proofCell.value).toEqual(
        Option.some({ at: DateTime.toEpochMillis(now), methods: ["passkey"] }),
      );
    }),
  );

  it.effect("the provided principal drives an end-to-end Authorizer.check", () =>
    Effect.gen(function* () {
      const allowedCell = cell<boolean>();
      const deniedCell = cell<boolean>();
      const authorizerLayer = Authorizer.layer({
        policies: [
          Policy.permit({
            id: "self-read",
            action: Policy.eq(Entity.ref("Action", "profile:read")),
            resource: Policy.eq(Entity.ref("User", USER_ID)),
          }),
        ],
      });

      const handler = Effect.gen(function* () {
        const authorizer = yield* Authorizer;
        allowedCell.value = yield* authorizer.check({
          action: "profile:read",
          resource: Entity.ref("User", USER_ID),
        });
        deniedCell.value = yield* authorizer.check({
          action: "profile:read",
          resource: Entity.ref("User", "someone-else"),
        });

        return ok;
        // The policy layer cannot fail to build here; were it to, the test fails all the same.
      }).pipe(Effect.provide(authorizerLayer), Effect.orDie);

      const exit = yield* Effect.exit(
        runCookiePath(makeWebRequest({ cookie: RAW_TOKEN }), handler),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(allowedCell.value).toBe(true);
      expect(deniedCell.value).toBe(false);
    }),
  );

  it.effect("Bearer Authorization header is also checked in sessionCookie path", () =>
    Effect.gen(function* () {
      const userCell = cell<Types.User>();

      const exit = yield* Effect.exit(
        runCookiePath(
          makeWebRequest({ authorization: `Bearer ${RAW_TOKEN}` }),
          Effect.gen(function* () {
            userCell.value = yield* CurrentUser;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(userCell.value.id).toBe(USER_ID);
    }),
  );
});

// ---------------------------------------------------------------------------
// AuthMiddleware – bearer handler
// ---------------------------------------------------------------------------

describe("HttpMiddleware.layer – bearer handler", () => {
  const authLayer = HttpMiddleware.layer({ secure: false });

  const runBearerPath = (token: string, handler: AuthHandler) =>
    Effect.gen(function* () {
      const svc = yield* AuthMiddleware;
      const applied = svc.bearer(handler, {
        ...standIn,
        credential: Redacted.make(token),
      });
      return yield* applied.pipe(provideRouterServices(makeWebRequest()));
    }).pipe(Effect.provide(Layer.mergeAll(authLayer, baseLayer)));

  it.effect("valid Bearer token → CurrentSession and CurrentUser are provided", () =>
    Effect.gen(function* () {
      const sessionCell = cell<Types.Session>();
      const userCell = cell<Types.User>();

      const exit = yield* Effect.exit(
        runBearerPath(
          RAW_TOKEN,
          Effect.gen(function* () {
            sessionCell.value = yield* CurrentSession;
            userCell.value = yield* CurrentUser;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(sessionCell.value.userId).toBe(USER_ID);
      expect(userCell.value.id).toBe(USER_ID);
    }),
  );

  it.effect("valid Bearer token → CurrentPrincipal is provided", () =>
    Effect.gen(function* () {
      const principalCell = cell<Entity.EntityRef>();

      const exit = yield* Effect.exit(
        runBearerPath(
          RAW_TOKEN,
          Effect.gen(function* () {
            principalCell.value = yield* CurrentPrincipal;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(principalCell.value).toEqual(Entity.ref("User", USER_ID));
    }),
  );

  it.effect("valid Bearer token → CurrentAuthentication is provided", () =>
    Effect.gen(function* () {
      const proofCell = cell<Option.Option<Types.SessionAuthentication>>();

      const exit = yield* Effect.exit(
        runBearerPath(
          RAW_TOKEN,
          Effect.gen(function* () {
            proofCell.value = yield* CurrentAuthentication;

            return ok;
          }),
        ),
      );

      expect(Exit.isSuccess(exit)).toBe(true);
      expect(proofCell.value).toEqual(
        Option.some({ at: DateTime.toEpochMillis(now), methods: ["passkey"] }),
      );
    }),
  );

  it.effect("invalid Bearer token → Unauthorized failure", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(runBearerPath("bad-token-xyz", Effect.succeed(ok)));
      expectFailTag(exit, "Unauthorized");
    }),
  );

  it.effect("empty Bearer token → Unauthorized failure", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(runBearerPath("", Effect.succeed(ok)));
      expectFailTag(exit, "Unauthorized");
    }),
  );

  it.effect("a token the session path refused is not validated again by the bearer fallback", () =>
    Effect.gen(function* () {
      let validations = 0;
      const counting: typeof SessionService.Service = {
        ...mockSessionService,
        validateSession: (id: string) =>
          Effect.suspend(() => {
            validations += 1;
            return mockSessionService.validateSession(id);
          }),
      };
      const request = makeWebRequest({ authorization: "Bearer dead-token-xyz" });
      const exits = yield* Effect.gen(function* () {
        const svc = yield* AuthMiddleware;
        const viaSession = yield* Effect.exit(
          svc
            .sessionCookie(Effect.succeed(ok), { ...standIn, credential: Redacted.make("") })
            .pipe(provideRouterServices(request)),
        );
        const viaBearer = yield* Effect.exit(
          svc
            .bearer(Effect.succeed(ok), {
              ...standIn,
              credential: Redacted.make("dead-token-xyz"),
            })
            .pipe(provideRouterServices(request)),
        );

        return [viaSession, viaBearer] as const;
      }).pipe(
        Effect.provide(
          Layer.mergeAll(authLayer, Layer.succeed(SessionService, counting), Hooks.Default),
        ),
      );

      expectFailTag(exits[0], "Unauthorized");
      expectFailTag(exits[1], "Unauthorized");
      expect(validations).toBe(1);
    }),
  );
});

// ---------------------------------------------------------------------------
// OptionalAuthMiddleware
// ---------------------------------------------------------------------------

describe("HttpMiddleware.optionalLayer", () => {
  const optionalLayer = HttpMiddleware.optionalLayer({ secure: false });

  const runOptional = (request: HttpServerRequest.HttpServerRequest) => {
    const maybeCell = cell<Option.Option<Types.SessionWithUser>>();
    const effect = Effect.gen(function* () {
      const svc = yield* OptionalAuthMiddleware;
      const applied = svc(
        Effect.gen(function* () {
          maybeCell.value = yield* MaybeCurrentSession;

          return ok;
        }),
        standIn,
      );
      yield* applied.pipe(provideRouterServices(request));
    }).pipe(Effect.provide(Layer.mergeAll(optionalLayer, baseLayer)));
    return { maybeCell, effect };
  };

  it.effect("valid session cookie → Option.some with session and user", () =>
    Effect.gen(function* () {
      const { maybeCell, effect } = runOptional(makeWebRequest({ cookie: RAW_TOKEN }));
      yield* effect;
      const maybe = maybeCell.value;
      assert(Option.isSome(maybe), "the session resolved");
      const resolved = maybe.value;
      expect(resolved.session.id).toBe(RAW_TOKEN);
      expect(resolved.user.id).toBe(USER_ID);
    }),
  );

  it.effect("valid Authorization Bearer header → Option.some", () =>
    Effect.gen(function* () {
      const { maybeCell, effect } = runOptional(
        makeWebRequest({ authorization: `Bearer ${RAW_TOKEN}` }),
      );
      yield* effect;
      const maybe = maybeCell.value;
      assert(Option.isSome(maybe), "the session resolved");
      const resolved = maybe.value;
      expect(resolved.user.id).toBe(USER_ID);
    }),
  );

  it.effect("no session token → Option.none (unauthenticated, no failure)", () =>
    Effect.gen(function* () {
      const { maybeCell, effect } = runOptional(makeWebRequest());
      yield* effect;
      expect(Option.isNone(maybeCell.value)).toBe(true);
    }),
  );

  it.effect("invalid session token → Option.none (not a failure)", () =>
    Effect.gen(function* () {
      const { maybeCell, effect } = runOptional(makeWebRequest({ cookie: "bad-token-xyz" }));
      const exit = yield* Effect.exit(effect);
      expect(Exit.isSuccess(exit)).toBe(true);
      expect(Option.isNone(maybeCell.value)).toBe(true);
    }),
  );

  // `CurrentPrincipal` is conditional here — present only when a session
  // resolved — so handlers read it with `Effect.serviceOption`.
  const runOptionalPrincipal = (request: HttpServerRequest.HttpServerRequest) => {
    const principalCell = cell<Option.Option<Entity.EntityRef>>();
    const effect = Effect.gen(function* () {
      const svc = yield* OptionalAuthMiddleware;
      const applied = svc(
        Effect.gen(function* () {
          principalCell.value = yield* Effect.serviceOption(CurrentPrincipal);

          return ok;
        }),
        standIn,
      );
      yield* applied.pipe(provideRouterServices(request));
    }).pipe(Effect.provide(Layer.mergeAll(optionalLayer, baseLayer)));
    return { principalCell, effect };
  };

  it.effect("valid session → CurrentPrincipal is in context", () =>
    Effect.gen(function* () {
      const { principalCell, effect } = runOptionalPrincipal(makeWebRequest({ cookie: RAW_TOKEN }));
      yield* effect;
      const principal = principalCell.value;
      assert(Option.isSome(principal), "a principal is in context");
      expect(principal.value).toEqual(Entity.ref("User", USER_ID));
    }),
  );

  it.effect("no session → CurrentPrincipal is absent (anonymous, not a failure)", () =>
    Effect.gen(function* () {
      const { principalCell, effect } = runOptionalPrincipal(makeWebRequest());
      const exit = yield* Effect.exit(effect);
      expect(Exit.isSuccess(exit)).toBe(true);
      expect(Option.isNone(principalCell.value)).toBe(true);
    }),
  );
});

// ---------------------------------------------------------------------------
// One effect, three contexts
// ---------------------------------------------------------------------------

/**
 * A read-path effect written against `MaybeCurrentSession` — the shape an
 * app's zero-IO guard has. The point of the test is that this *exact value*
 * runs under required auth, under optional auth, and under
 * `SessionContext.authenticatedLayer` with no HTTP request in sight.
 */
const viewerRole = Effect.map(
  SessionContext.currentUserOption,
  Option.match({
    onNone: () => "anonymous",
    onSome: (user) =>
      Predicate.isString(user.attributes.email) ? user.attributes.email : "unknown",
  }),
);

describe("MaybeCurrentSession is provided by both middlewares", () => {
  const authLayer = HttpMiddleware.layer({ secure: false });
  const optionalLayer = HttpMiddleware.optionalLayer({ secure: false });

  it.effect(
    "AuthMiddleware provides it as Option.some, so read-path code runs under required auth",
    () =>
      Effect.gen(function* () {
        const roleCell = cell<string>();

        const effect = Effect.gen(function* () {
          const svc = yield* AuthMiddleware;
          const applied = svc.sessionCookie(
            Effect.gen(function* () {
              roleCell.value = yield* viewerRole;

              return ok;
            }),
            {
              ...standIn,
              credential: Redacted.make(""),
            },
          );
          yield* applied.pipe(provideRouterServices(makeWebRequest({ cookie: RAW_TOKEN })));
        }).pipe(Effect.provide(Layer.mergeAll(authLayer, baseLayer)));

        yield* effect;
        expect(roleCell.value).toBe("user@example.com");
      }),
  );

  it.effect("OptionalAuthMiddleware runs the same effect and answers anonymous", () =>
    Effect.gen(function* () {
      const roleCell = cell<string>();

      const effect = Effect.gen(function* () {
        const svc = yield* OptionalAuthMiddleware;
        const applied = svc(
          Effect.gen(function* () {
            roleCell.value = yield* viewerRole;

            return ok;
          }),
          standIn,
        );
        yield* applied.pipe(provideRouterServices(makeWebRequest()));
      }).pipe(Effect.provide(Layer.mergeAll(optionalLayer, baseLayer)));

      yield* effect;
      expect(roleCell.value).toBe("anonymous");
    }),
  );

  it.effect("SessionContext.authenticatedLayer runs the same effect with no request at all", () =>
    Effect.gen(function* () {
      const role = yield* viewerRole.pipe(
        Effect.provide(SessionContext.authenticatedLayer({ session: testSession, user: testUser })),
      );
      expect(role).toBe("user@example.com");
    }),
  );
});

const schemesOf = <Groups extends HttpApiGroup.Constraint>(api: HttpApi.HttpApi<"Api", Groups>) =>
  OpenApi.fromApi(api).components.securitySchemes;

describe("the OpenAPI session cookie scheme", () => {
  const me = HttpApiEndpoint.get("me", "/me");

  it("names the cookie the default configuration sets", () => {
    expect(
      schemesOf(
        HttpApi.make("Api").add(
          HttpApiGroup.make("account").add(me.middleware(HttpMiddleware.AuthMiddleware)),
        ),
      )["sessionCookie"],
    ).toEqual({
      type: "apiKey",
      name: cookieNames().session,
      in: "cookie",
    });
  });

  it("names the cookie a configured server sets", () => {
    Array.forEach(
      [{ name: "app_session" }, { name: "app_session", secure: false }, { hostPrefix: false }],
      (config) => {
        const configured = HttpMiddleware.makeAuthMiddleware(config);
        expect(
          schemesOf(
            HttpApi.make("Api").add(
              HttpApiGroup.make("account").add(me.middleware(configured.AuthMiddleware)),
            ),
          )["sessionCookie"],
        ).toEqual({
          type: "apiKey",
          name: cookieNames(config).session,
          in: "cookie",
        });
      },
    );
  });
});
