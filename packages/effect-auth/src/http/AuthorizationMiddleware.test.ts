import { expectFailTag } from "../testing/ResultAssertions.ts";
import { assert, describe, expect, onTestFinished } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Struct from "effect/Struct";
import * as Types from "effect/Types";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { Etag, HttpPlatform, HttpRouter, HttpServerRequest, HttpServerResponse } from "effect/http";
import { HttpApi, HttpApiBuilder, HttpApiEndpoint, HttpApiGroup } from "effect/http-api";
import * as Entity from "../Entity.ts";
import * as Condition from "../Condition.ts";
import * as Errors from "../Errors.ts";
import * as Policy from "../Policy.ts";
import {
  Authorizer,
  CurrentPrincipal,
  EntityResolver,
  memoryEntityResolver,
  type PolicyValidationError,
} from "../Authorizer.ts";
import {
  makeAuthorizationMiddleware,
  type AuthorizationMiddlewareClass,
} from "./AuthorizationMiddleware.ts";
import * as S from "./HttpApiSchema.ts";
import { AuthMiddleware } from "./HttpMiddleware.ts";

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

const alice = Entity.ref("User", "alice");
const bob = Entity.ref("User", "bob");
const doc1 = Entity.ref("Document", "doc-1");
const doc2 = Entity.ref("Document", "doc-2");
const readDoc = "doc:read";

// `alice` owns `doc-1`; `bob` owns `doc-2`. Read is permitted to the owner
// only, so the same policy set both allows and denies depending on which
// principal asks and which doc is named (the dynamic-input tests vary the
// latter per request).
const ownerPolicy = Policy.permit({
  id: "owner-can-read",
  action: Policy.eq(Entity.ref("Action", readDoc)),
  when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
});

const resolver = memoryEntityResolver([
  Entity.entity(doc1, { attributes: { owner: Entity.entityValue(alice) } }),
  Entity.entity(doc2, { attributes: { owner: Entity.entityValue(bob) } }),
]);

const authorizerLayer = Authorizer.layer({ policies: [ownerPolicy] }).pipe(
  Layer.provide(Layer.succeed(EntityResolver)(resolver)),
);

const ok = HttpServerResponse.empty({ status: 200 });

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

const makeWebRequest = (headers: Record<string, string> = {}) =>
  HttpServerRequest.fromWeb(new Request("http://localhost/docs", { headers }));

/**
 * The no-principal case's stand-in: every read of it is a defect, as reading
 * an unprovided `CurrentPrincipal` is, so the gate must fail closed on it.
 */
/** Anything a guard's result fails with besides its own `Forbidden`. */
const isUnhandled = <E>(error: E | S.Forbidden): error is E => !Schema.is(S.Forbidden)(error);

class PrincipalNotProvided extends Schema.TaggedError<
  PrincipalNotProvided,
  { readonly brand: unique symbol }
>()("PrincipalNotProvided", {}) {}
const unreadablePrincipal: Entity.EntityRef = {
  get type(): string {
    throw new PrincipalNotProvided();
  },
  get id(): string {
    throw new PrincipalNotProvided();
  },
};

/**
 * Run one `makeAuthorizationMiddleware(...)` instance's handler against a fixture
 * request, optionally with a `CurrentPrincipal` already resolved (as
 * `AuthMiddleware` would have provided it) and a custom `Authorizer.layer`.
 */
const runGate = <Id extends string>(
  Guard: AuthorizationMiddlewareClass<never, Id>,
  options: {
    readonly principal?: Entity.EntityRef;
    readonly request?: HttpServerRequest.HttpServerRequest;
    readonly overrideAuthorizerLayer?: Layer.Layer<Authorizer, PolicyValidationError>;
  } = {},
): Effect.Effect<typeof ok, S.Forbidden | Errors.AuthError> => {
  const request = options.request ?? makeWebRequest();
  const program = Effect.gen(function* () {
    const svc = yield* Guard;
    // The guard ignores which endpoint and group it wraps, so a stand-in pair
    // fills the options this unit test, which builds no `HttpApi`, has none of.
    // The annotation keeps what the middleware still needs from context visible.
    const applied: Effect.Effect<
      typeof ok,
      Types.unhandled | S.Forbidden,
      Authorizer | CurrentPrincipal | HttpRouter.Provided
    > = svc(Effect.succeed(ok), standIn);
    // Outside a router, the request and stand-ins for the rest of
    // `HttpRouter.Provided` are provided here. The handler cannot fail, so
    // anything but the guard's own `Forbidden` would be a defect.
    return yield* applied.pipe(
      Effect.catchIf(isUnhandled, Effect.die),
      Effect.provideService(HttpServerRequest.HttpServerRequest, request),
      Effect.provideService(HttpServerRequest.ParsedSearchParams, {}),
      Effect.provideService(HttpRouter.RouteContext, {
        params: {},
        route: HttpRouter.route("GET", "/docs", ok),
      }),
      Effect.scoped,
    );
  }).pipe(
    Effect.provide(
      Layer.mergeAll(Guard.layer, Layer.orDie(options.overrideAuthorizerLayer ?? authorizerLayer)),
    ),
  );

  return program.pipe(CurrentPrincipal.provide(options.principal ?? unreadablePrincipal));
};

// ---------------------------------------------------------------------------
// Allow path
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – allow path", () => {
  it.effect("the resource owner is authorized and the handler runs unchanged", () =>
    Effect.gen(function* () {
      const Guard = makeAuthorizationMiddleware("Guard", { action: readDoc, resource: doc1 });
      const response = yield* runGate(Guard, { principal: alice });
      expect(response.status).toBe(200);
    }),
  );
});

// ---------------------------------------------------------------------------
// Deny path
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – deny path", () => {
  it.effect("a non-owner is refused with 403 Forbidden and a constant message (default-deny)", () =>
    Effect.gen(function* () {
      const Guard = makeAuthorizationMiddleware("Guard", { action: readDoc, resource: doc1 });
      const error = yield* runGate(Guard, { principal: bob }).pipe(Effect.flip);
      expect(error._tag).toBe("Forbidden");
      expect(error.message).toBe("Not authorized");
      expect(error.code).toBeUndefined();
    }),
  );

  it.effect(
    "the wire error carries only message/code — never the policy trace (determining/outcomes)",
    () =>
      Effect.gen(function* () {
        const Guard = makeAuthorizationMiddleware("Guard", { action: readDoc, resource: doc1 });
        const error = yield* runGate(Guard, { principal: bob }).pipe(Effect.flip);
        expect(error._tag).toBe("Forbidden");
        expect(Predicate.isString(error.message)).toBe(true);
        expect(error).not.toHaveProperty("decision");
        expect(error).not.toHaveProperty("determining");
        expect(error).not.toHaveProperty("outcomes");
      }),
  );

  it.effect(
    "an explicit forbid answers exactly as a default deny, so the policy set stays private",
    () =>
      Effect.gen(function* () {
        const forbidPolicy = Policy.forbid({
          id: "no-doc1",
          action: Policy.eq(Entity.ref("Action", readDoc)),
        });
        const layer = Authorizer.layer({ policies: [ownerPolicy, forbidPolicy] }).pipe(
          Layer.provide(Layer.succeed(EntityResolver)(resolver)),
        );
        const Guard = makeAuthorizationMiddleware("Guard", { action: readDoc, resource: doc1 });
        const error = yield* runGate(Guard, {
          principal: alice,
          overrideAuthorizerLayer: layer,
        }).pipe(Effect.flip);
        expect(error._tag).toBe("Forbidden");
        expect(error.message).toBe("Not authorized");
        expect(error.code).toBeUndefined();
      }),
  );
});

// ---------------------------------------------------------------------------
// Composition: must run after CurrentPrincipal is established
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – composition with AuthMiddleware", () => {
  it.effect(
    "without CurrentPrincipal in context (not composed after AuthMiddleware), the gate fails rather than silently allowing",
    () =>
      Effect.gen(function* () {
        const Guard = makeAuthorizationMiddleware("Guard", { action: readDoc, resource: doc1 });
        // No principal resolved (e.g. a route that forgot `AuthMiddleware`): the
        // stand-in's reads are defects, as reading an unprovided `CurrentPrincipal`
        // is, and the request must not reach the handler.
        const exit = yield* Effect.exit(runGate(Guard));
        assert(Exit.isFailure(exit), "the gate did not let the request through");
        expect(Cause.hasDies(exit.cause)).toBe(true);
      }),
  );
});

// ---------------------------------------------------------------------------
// Dynamic (per-request) AuthorizeInput
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – dynamic AuthorizeInput", () => {
  // Resource named by an `x-doc-id` header — stands in for a path param a
  // real route would read via `HttpRouter.params`/`RouteContext`, which is
  // reachable the same way inside an effectful dynamic input (see the
  // "effectful" case below).
  const byHeader = makeAuthorizationMiddleware("byHeader", (request) => ({
    action: readDoc,
    resource: Entity.ref("Document", request.headers["x-doc-id"] ?? "doc-1"),
  }));

  it.effect("sync function-of-request: the resource differs per request (allow)", () =>
    Effect.gen(function* () {
      const response = yield* runGate(byHeader, {
        principal: alice,
        request: makeWebRequest({ "x-doc-id": "doc-1" }),
      });
      expect(response.status).toBe(200);
    }),
  );

  it.effect(
    "sync function-of-request: the resource differs per request (deny — alice does not own doc-2)",
    () =>
      Effect.gen(function* () {
        const error = yield* runGate(byHeader, {
          principal: alice,
          request: makeWebRequest({ "x-doc-id": "doc-2" }),
        }).pipe(Effect.flip);
        expect(error._tag).toBe("Forbidden");
      }),
  );

  it.effect(
    "effectful function-of-request (request) => Effect<AuthorizeInput>: allow and deny both resolve correctly",
    () =>
      Effect.gen(function* () {
        const byHeaderEffectful = makeAuthorizationMiddleware("byHeaderEffectful", (request) =>
          Effect.succeed({
            action: readDoc,
            resource: Entity.ref("Document", request.headers["x-doc-id"] ?? "doc-1"),
          }),
        );

        const allowedResponse = yield* runGate(byHeaderEffectful, {
          principal: bob,
          request: makeWebRequest({ "x-doc-id": "doc-2" }),
        });
        expect(allowedResponse.status).toBe(200);

        const deniedError = yield* runGate(byHeaderEffectful, {
          principal: bob,
          request: makeWebRequest({ "x-doc-id": "doc-1" }),
        }).pipe(Effect.flip);
        expect(deniedError._tag).toBe("Forbidden");
      }),
  );
});

// ---------------------------------------------------------------------------
// Distinct middleware instances do not collide
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – instance isolation", () => {
  it.effect(
    "two instances guarding different resources are independent (no shared tag collision)",
    () =>
      Effect.gen(function* () {
        const GuardDoc1 = makeAuthorizationMiddleware("GuardDoc1", {
          action: readDoc,
          resource: doc1,
        });
        const GuardDoc2 = makeAuthorizationMiddleware("GuardDoc2", {
          action: readDoc,
          resource: doc2,
        });

        const aliceOnDoc1 = yield* Effect.exit(runGate(GuardDoc1, { principal: alice }));
        const aliceOnDoc2 = yield* Effect.exit(runGate(GuardDoc2, { principal: alice }));

        expect(Exit.isSuccess(aliceOnDoc1)).toBe(true);
        expectFailTag(aliceOnDoc2, "Forbidden");
      }),
  );
});

// ---------------------------------------------------------------------------
// Attaching to an HttpApi
// ---------------------------------------------------------------------------

// Both forms must attach with `.middleware(...)`: a fixed input and a
// per-request one that reads `HttpRouter.params`. Before the factory's return
// type named the instance, `.middleware` rejected either with TS2345.
const RequireDocRead = makeAuthorizationMiddleware("RequireDocRead", {
  action: readDoc,
  resource: doc1,
});
const RequireDocReadByParam = makeAuthorizationMiddleware("RequireDocReadByParam", (_request) =>
  Effect.gen(function* () {
    const params = yield* HttpRouter.params;

    return { action: readDoc, resource: Entity.ref("Document", params["docId"] ?? "doc-1") };
  }),
);

describe("makeAuthorizationMiddleware – attaching to an endpoint", () => {
  it("the fixed and per-request forms attach to an endpoint and a group", () => {
    const fixed = HttpApiEndpoint.get("getDoc", "/docs/:docId", {})
      .middleware(AuthMiddleware)
      .middleware(RequireDocRead);
    const perRequest = HttpApiEndpoint.get("getDoc", "/docs/:docId", {})
      .middleware(AuthMiddleware)
      .middleware(RequireDocReadByParam);
    const group = HttpApiGroup.make("docs").middleware(RequireDocRead).add(fixed);

    expect(fixed.middlewares.has(RequireDocRead)).toBe(true);
    expect(perRequest.middlewares.has(RequireDocReadByParam)).toBe(true);
    expect(Struct.keys(group.endpoints)).toEqual(["getDoc"]);
  });
});

describe("makeAuthorizationMiddleware – served through an HttpApi", () => {
  const DocsApi = HttpApi.make("docs").add(
    HttpApiGroup.make("docs").add(
      HttpApiEndpoint.get("getDoc", "/docs/:docId", { success: Schema.String }).middleware(
        RequireDocReadByParam,
      ),
    ),
  );

  // The principal is fixed by the test layer and stands in for `AuthMiddleware`
  // (its own composition is covered in `HttpMiddleware.test.ts`).
  const serveDocs = (principal: Entity.EntityRef) => {
    const platform = Layer.mergeAll(
      Path.layer,
      Etag.layerWeak,
      HttpPlatform.layer.pipe(Layer.provide(FileSystem.layerNoop({}))),
      FileSystem.layerNoop({}),
    );
    const docsGroup = HttpApiBuilder.group(DocsApi, "docs", (handlers) =>
      handlers.handle("getDoc", () => Effect.succeed("ok")),
    );
    const app = HttpApiBuilder.layer(DocsApi).pipe(
      Layer.provide(docsGroup),
      Layer.provide(
        Layer.mergeAll(
          RequireDocReadByParam.layer,
          authorizerLayer,
          Layer.succeed(CurrentPrincipal, principal),
        ),
      ),
      Layer.provide(platform),
    );
    return HttpRouter.toWebHandler(app);
  };

  it.effect(
    "the owner is served the handler for their own doc and refused another's with 403",
    () =>
      Effect.gen(function* () {
        const { handler, dispose } = serveDocs(alice);
        onTestFinished(dispose);
        const own = yield* Effect.promise(() =>
          handler(new Request("http://localhost/docs/doc-1")),
        );
        expect(own.status).toBe(200);
        const other = yield* Effect.promise(() =>
          handler(new Request("http://localhost/docs/doc-2")),
        );
        expect(other.status).toBe(403);
        const body = yield* Effect.promise(() => other.text());
        expect(body).toContain("Not authorized");
        expect(body).not.toContain("default-deny");
      }),
  );

  it.effect(
    "the resource is read per request from the path: a different principal gets the reverse",
    () =>
      Effect.gen(function* () {
        const { handler, dispose } = serveDocs(bob);
        onTestFinished(dispose);
        const denied = yield* Effect.promise(() =>
          handler(new Request("http://localhost/docs/doc-1")),
        );
        expect(denied.status).toBe(403);
        const allowed = yield* Effect.promise(() =>
          handler(new Request("http://localhost/docs/doc-2")),
        );
        expect(allowed.status).toBe(200);
      }),
  );
});

// ---------------------------------------------------------------------------
// Guard identity: a guard's type is its name, so a wrong layer is caught
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – guard identity", () => {
  // Two guards with the same requirements `R` and the same shape. Only their
  // names differ, and the names are their types.
  const RequireDocWrite = makeAuthorizationMiddleware("RequireDocWrite", {
    action: "doc:write",
    resource: doc1,
  });

  const platform = Layer.mergeAll(
    Path.layer,
    Etag.layerWeak,
    HttpPlatform.layer.pipe(Layer.provide(FileSystem.layerNoop({}))),
    FileSystem.layerNoop({}),
  );

  // `GET /docs/:docId` attached to `RequireDocRead`. The handler is trivial:
  // the test is about what the layer graph must provide.
  const DocsApi = HttpApi.make("docs").add(
    HttpApiGroup.make("docs").add(
      HttpApiEndpoint.get("getDoc", "/docs/:docId", { success: Schema.String }).middleware(
        RequireDocRead,
      ),
    ),
  );
  const docsImpl = HttpApiBuilder.group(DocsApi, "docs", (handlers) =>
    handlers.handle("getDoc", () => Effect.succeed("ok")),
  );

  it.effect(
    "attaching RequireDocRead and providing its own layer type-checks, builds and serves a request",
    () =>
      Effect.gen(function* () {
        const app = HttpApiBuilder.layer(DocsApi).pipe(
          Layer.provide(docsImpl),
          Layer.provide(
            Layer.mergeAll(
              RequireDocRead.layer,
              authorizerLayer,
              Layer.succeed(CurrentPrincipal, alice),
            ),
          ),
          Layer.provide(platform),
        );
        const { handler, dispose } = HttpRouter.toWebHandler(app);
        onTestFinished(dispose);
        // `alice` owns doc-1, the resource RequireDocRead guards, so the handler runs.
        const response = yield* Effect.promise(() =>
          handler(new Request("http://localhost/docs/doc-1")),
        );
        expect(response.status).toBe(200);
      }),
  );

  // A plain test: the build's missing requirement is the point, so it cannot be an Effect test's.
  it("attaching RequireDocRead and providing only RequireDocWrite's layer is a type error, and the build names the missing guard", async () => {
    const app = HttpApiBuilder.layer(DocsApi).pipe(
      Layer.provide(docsImpl),
      Layer.provide(
        Layer.mergeAll(
          RequireDocWrite.layer,
          authorizerLayer,
          Layer.succeed(CurrentPrincipal, alice),
        ),
      ),
      Layer.provide(platform),
      Layer.provide(HttpRouter.layer),
    );
    // @ts-expect-error -- RequireDocRead's layer is missing: only RequireDocWrite.layer is provided.
    // @effect-diagnostics-next-line missingEffectContext:off
    const exit = await Effect.runPromiseExit(Effect.scoped(Layer.build(app)));
    // The defect names the guard whose layer is missing (`#<n>` is the factory call count).
    assert(Exit.isFailure(exit) && Cause.hasDies(exit.cause), "expected a defect");
    expect(Cause.pretty(exit.cause)).toMatch(
      /Service not found: @effect-auth\/AuthorizationMiddleware\/RequireDocRead#\d+/,
    );
  });
});

// Each name is typed as the explicit argument says, not as its literal.
const widen = <T extends string>(name: T): T => name;

// ---------------------------------------------------------------------------
// Guard names: a literal, so each guard has its own type
// ---------------------------------------------------------------------------

describe("makeAuthorizationMiddleware – guard names", () => {
  const input = { action: readDoc, resource: doc1 };

  it("a literal name compiles, and the runtime key is the name plus the factory call count", () => {
    const Guard = makeAuthorizationMiddleware("RequireA", input);
    expect(Guard.key).toMatch(/^@effect-auth\/AuthorizationMiddleware\/RequireA#\d+$/);
  });

  it("a widened name is a compile error: string, a template pattern and a union each widen the guard's type", () => {
    const dynamicName = widen<string>("RequireA");
    const patternName = widen<`${string}Guard`>("RequireAGuard");
    const unionName = widen<"RequireA" | "RequireB">("RequireA");
    // Each refused call is still a valid runtime call; only the type check refuses it.
    const keys = [
      // @ts-expect-error -- `string` widens the guard's type.
      makeAuthorizationMiddleware(dynamicName, input).key,
      // @ts-expect-error -- a template pattern widens it too.
      makeAuthorizationMiddleware(patternName, input).key,
      // @ts-expect-error -- a union names several guards at once.
      makeAuthorizationMiddleware(unionName, input).key,
    ];
    expect(keys).toEqual([
      expect.stringMatching(/\/RequireA#\d+$/),
      expect.stringMatching(/\/RequireAGuard#\d+$/),
      expect.stringMatching(/\/RequireA#\d+$/),
    ]);
  });

  it("the empty string is a compile error: it names no guard", () => {
    // @ts-expect-error -- `""` is not a guard name.
    const Guard = makeAuthorizationMiddleware("", input);
    expect(Guard.key).toMatch(/^@effect-auth\/AuthorizationMiddleware\/#\d+$/);
  });

  it("an any-typed name is a compile error, inferred or explicit: any would type the guard as any", () => {
    const anyName: any = "RequireA";
    const keys = [
      // @ts-expect-error -- `any` is not a guard name.
      makeAuthorizationMiddleware(anyName, input).key,
      // @ts-expect-error -- an explicit `any` type argument is not a guard name either.
      makeAuthorizationMiddleware<any>("RequireA", input).key,
    ];
    expect(keys).toEqual([
      expect.stringMatching(/\/RequireA#\d+$/),
      expect.stringMatching(/\/RequireA#\d+$/),
    ]);
  });

  it("a widened name's rejection message is the parameter's type, pinned to its exact text", () => {
    // Fails to type-check if the message is replaced by `never` or any other text.
    const message: Parameters<typeof makeAuthorizationMiddleware<string>>[0] =
      "a guard name must be one non-empty string literal, not string, a template pattern or a union";
    expect(message).toMatch(/non-empty string literal/);
  });

  it("tricky non-empty literals still compile: punctuation and non-ASCII names", () => {
    const slashHash = makeAuthorizationMiddleware("a/b#c", input);
    const dotColon = makeAuthorizationMiddleware("A.B:C", input);
    const nonAscii = makeAuthorizationMiddleware("Lesen-Übersicht", input);
    expect(slashHash.key).toMatch(/^@effect-auth\/AuthorizationMiddleware\/a\/b#c#\d+$/);
    expect(dotColon.key).toMatch(/^@effect-auth\/AuthorizationMiddleware\/A\.B:C#\d+$/);
    expect(nonAscii.key).toMatch(/^@effect-auth\/AuthorizationMiddleware\/Lesen-Übersicht#\d+$/);
  });
});
