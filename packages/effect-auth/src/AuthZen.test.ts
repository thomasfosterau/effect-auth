import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import {
  HttpClient,
  HttpClientError,
  HttpClientRequest,
  HttpClientResponse,
  HttpRouter,
} from "effect/http";
import * as ApiKey from "./ApiKey.ts";
import * as AuthorizationModel from "./AuthorizationModel.ts";
import * as Authorizer from "./Authorizer.ts";
import * as AuthZen from "./AuthZen.ts";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import { AuthError } from "./Errors.ts";
import * as Policy from "./Policy.ts";
import { FUZZ_TIMEOUT_MS, failingJsonSeeds } from "./testing/Fuzz.ts";
import { failureOf } from "./testing/ResultAssertions.ts";

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));
const decodeJson = Schema.decodeSync(Schema.fromJsonString(Schema.Json));

// ---------------------------------------------------------------------------
// The AuthZEN interop "Todo" scenario: its users, policies and decisions
// (https://authzen-interop.net/docs/scenarios/todo-1.1/)
// ---------------------------------------------------------------------------

const RICK = "rick@the-citadel.com";
const MORTY = "morty@the-citadel.com";
const SUMMER = "summer@the-smiths.com";
const BETH = "beth@the-smiths.com";
const JERRY = "jerry@the-smiths.com";

const person = (id: string, roles: ReadonlyArray<string>, docs: ReadonlyArray<string> = []) =>
  Entity.entity(Entity.ref("user", id), {
    attributes: { email: id, role: roles[0] ?? "", docs },
    parents: roles.map((role) => Entity.ref("Role", role)),
  });

const directory = [
  person(RICK, ["admin", "evil_genius"]),
  person(MORTY, ["editor"], ["doc-2", "doc-1", "doc-secret"]),
  person(SUMMER, ["editor"]),
  person(BETH, ["viewer"]),
  person(JERRY, ["viewer"]),
  Entity.entity(Entity.ref("doc", "doc-1"), { attributes: { id: "doc-1", isSecret: false } }),
  Entity.entity(Entity.ref("doc", "doc-2"), { attributes: { id: "doc-2", isSecret: false } }),
  Entity.entity(Entity.ref("doc", "doc-secret"), {
    attributes: { id: "doc-secret", isSecret: true },
  }),
];

const applies = { principal: ["user"], resource: ["user", "todo", "doc"] };
const model = AuthorizationModel.make({
  entities: {
    user: {
      attributes: Schema.Struct({
        email: Schema.String,
        role: Schema.String,
        docs: Schema.Array(Schema.String),
        department: Schema.String,
      }),
      callerSuppliable: ["department", "email"],
    },
    todo: {
      attributes: Schema.Struct({ ownerID: Schema.String }),
      callerSuppliable: ["ownerID"],
    },
    doc: { attributes: Schema.Struct({ id: Schema.String, isSecret: Schema.Boolean }) },
    Role: {},
  },
  actions: {
    can_read_user: { appliesTo: applies },
    can_read_todos: { appliesTo: applies },
    can_create_todo: { appliesTo: applies },
    can_update_todo: { appliesTo: applies },
    can_delete_todo: { appliesTo: applies },
    can_read_doc: { appliesTo: applies },
    can_list_docs: { appliesTo: applies },
    can_share_doc: { appliesTo: applies },
    can_enter: { appliesTo: applies, callerSuppliable: ["door"] },
  },
  callerSuppliableContext: ["site", "guest"],
});

const owns = Condition.eq(
  Condition.attr("resource", "ownerID"),
  Condition.attr("principal", "email"),
);
const act = (id: string) => Policy.eq(Entity.ref("Action", id));

const policies: ReadonlyArray<Policy.DeclarativePolicy> = [
  Policy.action("can_read_user"),
  Policy.action("can_read_todos"),
  Policy.role("admin", { id: "admin-create", action: act("can_create_todo") }),
  Policy.role("editor", { id: "editor-create", action: act("can_create_todo") }),
  Policy.role("evil_genius", { id: "genius-update", action: act("can_update_todo") }),
  Policy.role("editor", { id: "editor-update-own", action: act("can_update_todo"), when: owns }),
  Policy.role("admin", { id: "admin-delete", action: act("can_delete_todo") }),
  Policy.role("editor", { id: "editor-delete-own", action: act("can_delete_todo"), when: owns }),
  Policy.action("can_read_doc", {
    when: Condition.contains(Condition.attr("principal", "docs"), Condition.attr("resource", "id")),
  }),
  Policy.forbid({
    id: "no-secrets",
    action: act("can_read_doc"),
    resource: Policy.isType("doc"),
    when: Condition.eq(Condition.attr("resource", "isSecret"), Condition.lit(true)),
  }),
  Policy.action("can_list_docs"),
  Policy.action("can_share_doc", {
    when: Condition.eq(Condition.attr("resource", "isSecret"), Condition.lit(false)),
  }),
  Policy.action("can_enter", {
    when: Condition.and(
      Condition.eq(Condition.attr("context", "site"), Condition.lit("HQ")),
      Condition.eq(Condition.attr("action", "door"), Condition.lit("front")),
    ),
  }),
];

const gateway = Entity.ref("ApiKey", "gateway");
const PDP = "https://pdp.test";

const Resolver = Layer.succeed(
  Authorizer.EntityResolver,
  Authorizer.memoryEntityResolver(directory),
);

const pdpOptions: AuthZen.PdpOptions = {
  policyDecisionPoint: PDP,
  callerPolicy: Policy.permit({
    id: "gateway-may-ask",
    principal: Policy.eq(gateway),
    resource: Policy.eq(AuthZen.pdpRef(PDP)),
    when: Condition.eq(Condition.attr("context", "credentialClass"), Condition.lit("machine")),
  }),
  model,
  search: [
    {
      binding: { resourceType: "doc", attributes: { id: "Text", isSecret: "Boolean" } },
      idAttribute: "id",
    },
  ],
};

const pdpWith = (options: Partial<AuthZen.PdpOptions> = {}, resolver: typeof Resolver = Resolver) =>
  AuthZen.pdpLayer({ ...pdpOptions, ...options }).pipe(
    Layer.provide(Authorizer.Authorizer.layer({ policies, model })),
    Layer.provide(resolver),
  );

const asGateway = <A, E, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(
    Authorizer.CurrentPrincipal.provide(gateway),
    Authorizer.CurrentCredential.provide("machine"),
  );

type Pdp = typeof AuthZen.AuthZenPdp.Service;

/** `use` the PDP as the admitted caller. */
const ask = <A, E>(
  use: (pdp: Pdp) => Effect.Effect<A, E, Authorizer.CurrentPrincipal>,
  layer: ReturnType<typeof pdpWith> = pdpWith(),
) => asGateway(Effect.flatMap(AuthZen.AuthZenPdp, use)).pipe(Effect.provide(layer));

const todo = (id: string, ownerID?: string) => ({
  type: "todo",
  id,
  ...(ownerID !== undefined && { properties: { ownerID } }),
});

const evaluation = (
  subject: string,
  action: string,
  resource: AuthZen.EvaluationRequest["resource"],
): AuthZen.EvaluationRequest => ({
  subject: { type: "user", id: subject },
  action: { name: action },
  resource,
});

/** The interop's decisions per user: create, update and delete another's, update and delete their own. */
const interop: ReadonlyArray<
  readonly [user: string, create: boolean, others: boolean, own: boolean]
> = [
  [RICK, true, true, true],
  [MORTY, true, false, true],
  [SUMMER, true, false, true],
  [BETH, false, false, false],
  [JERRY, false, false, false],
];

const interopCases = Array.flatMap(interop, ([user, create, others, own]) => {
  const other = user === RICK ? MORTY : RICK;
  return [
    [evaluation(user, "can_read_user", { type: "user", id: BETH }), true],
    [evaluation(user, "can_read_user", { type: "user", id: user }), true],
    [evaluation(user, "can_read_todos", todo("todo-1")), true],
    [evaluation(user, "can_create_todo", todo("todo-1")), create],
    [evaluation(user, "can_update_todo", todo("theirs", other)), others],
    [evaluation(user, "can_update_todo", todo("mine", user)), own],
    [evaluation(user, "can_delete_todo", todo("theirs", other)), others],
    [evaluation(user, "can_delete_todo", todo("mine", user)), own],
  ] as const;
});

// ---------------------------------------------------------------------------
// The HTTP harness
// ---------------------------------------------------------------------------

const authenticate: AuthZen.RoutesOptions<never>["authenticate"] = (request) => {
  const header = request.headers["authorization"];
  return header === "Bearer good" || header === "Bearer stranger"
    ? Effect.succeed({
        principal: header === "Bearer good" ? gateway : Entity.ref("ApiKey", "stranger"),
        credentialClass: "machine",
      })
    : Effect.fail(
        new AuthZen.AuthZenRequestError({ code: "CALLER_UNAUTHENTICATED", message: "no" }),
      );
};

const app = (options: Partial<AuthZen.PdpOptions> = {}, resolver = Resolver) =>
  AuthZen.routes({ authenticate }).pipe(Layer.provide(pdpWith(options, resolver)), Layer.orDie);

const call = (layer: Layer.Layer<never, never, HttpRouter.HttpRouter>, request: Request) =>
  Effect.acquireUseRelease(
    Effect.sync(() => HttpRouter.toWebHandler(layer, { disableLogger: true })),
    ({ handler }) => Effect.promise(() => handler(request)),
    ({ dispose }) => Effect.promise(dispose),
  );

const postText = (
  path: string,
  body: string,
  headers: Record<string, string> = {},
  origin: string = PDP,
) =>
  new Request(`${origin}${path}`, {
    method: "POST",
    headers: { authorization: "Bearer good", "content-type": "application/json", ...headers },
    body,
  });

const post = (
  path: string,
  body: AuthZen.EvaluationRequest | AuthZen.EvaluationsRequest | AuthZen.ResourceSearchRequest,
  headers: Record<string, string> = {},
  origin: string = PDP,
) => postText(path, encodeJson(body), headers, origin);

const json = (message: Response | Request) => Effect.promise(() => message.json());

describe("the AuthZEN interop decisions", () => {
  it.effect("answers every evaluation over HTTP", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.forEach(
        interopCases,
        ([request]) => Effect.flatMap(call(app(), post("/access/v1/evaluation", request)), json),
        { concurrency: 4 },
      );
      expect(answers).toMatchObject(interopCases.map(([, decision]) => ({ decision })));
    }),
  );

  it.effect("answers them as one batch, in order", () =>
    Effect.gen(function* () {
      const answer = yield* ask((pdp) =>
        pdp.evaluations({ evaluations: interopCases.map(([request]) => request) }),
      );
      expect(answer).toMatchObject({
        evaluations: interopCases.map(([, decision]) => ({ decision })),
      });
    }),
  );

  it.effect("answers the published batch, whose top-level resource is an empty default", () =>
    Effect.gen(function* () {
      const response = yield* call(
        app(),
        post("/access/v1/evaluations", {
          subject: { type: "user", id: MORTY },
          action: { name: "can_update_todo" },
          context: {},
          resource: {},
          evaluations: [{ resource: todo("9f", RICK) }, { resource: todo("9e", MORTY) }],
        }),
      );
      expect(yield* json(response)).toMatchObject({
        evaluations: [{ decision: false }, { decision: true }],
      });
    }),
  );
});

const enter = (door: string, site: string) => ({
  ...evaluation(BETH, "can_enter", todo("1")),
  action: { name: "can_enter", properties: { door } },
  context: { site },
});

describe("evaluate", () => {
  it.effect("names the determining policies", () =>
    Effect.gen(function* () {
      const answer = yield* ask((pdp) =>
        pdp.evaluate(evaluation(MORTY, "can_update_todo", todo("9e", MORTY))),
      );
      expect(answer).toEqual({
        decision: true,
        context: { reason: "permit", policies: ["editor-update-own"] },
      });
    }),
  );

  it.effect("accepts declared action properties and context keys", () =>
    Effect.gen(function* () {
      expect(yield* ask((pdp) => pdp.evaluate(enter("front", "HQ")))).toMatchObject({
        decision: true,
      });
      expect(yield* ask((pdp) => pdp.evaluate(enter("front", "elsewhere")))).toMatchObject({
        decision: false,
      });
    }),
  );

  const refusedAttributes: ReadonlyArray<
    readonly [name: string, request: AuthZen.EvaluationRequest]
  > = [
    [
      "a role the model does not let a caller state",
      {
        ...evaluation(BETH, "can_create_todo", todo("1")),
        subject: { type: "user", id: BETH, properties: { role: "admin" } },
      },
    ],
    [
      "an attribute of a type the model does not declare",
      evaluation(BETH, "can_read_user", { type: "ghost", id: "1", properties: { ownerID: BETH } }),
    ],
    [
      "a value of the wrong type",
      evaluation(BETH, "can_update_todo", { type: "todo", id: "1", properties: { ownerID: 7 } }),
    ],
    [
      "an undeclared action property",
      {
        ...evaluation(BETH, "can_read_user", todo("1")),
        action: { name: "can_read_user", properties: { door: "front" } },
      },
    ],
    [
      "an undeclared context key",
      { ...evaluation(BETH, "can_read_user", todo("1")), context: { credentialClass: "machine" } },
    ],
    [
      "a malformed entity value",
      {
        ...evaluation(BETH, "can_read_user", todo("1")),
        context: { guest: [{ __entity: null }] },
      },
    ],
  ];

  it.effect.each(refusedAttributes)("refuses %s", ([, request]) =>
    Effect.gen(function* () {
      const refused = yield* Effect.result(ask((pdp) => pdp.evaluate(request)));
      expect(failureOf(refused)).toMatchObject({ code: "ATTRIBUTE_NOT_ACCEPTED" });
      const response = yield* call(app(), post("/access/v1/evaluation", request));
      expect(response.status).toBe(400);
    }),
  );

  it.effect("refuses every property without a model", () =>
    Effect.gen(function* () {
      const layer = AuthZen.pdpLayer({
        policyDecisionPoint: PDP,
        callerPolicy: pdpOptions.callerPolicy,
      }).pipe(Layer.provide(Authorizer.Authorizer.layer({ policies })));
      const refused = yield* Effect.result(
        ask((pdp) => pdp.evaluate(evaluation(MORTY, "can_update_todo", todo("1", MORTY))), layer),
      );
      expect(failureOf(refused)).toMatchObject({ code: "ATTRIBUTE_NOT_ACCEPTED" });
    }),
  );

  it.effect("never lets a supplied attribute replace the resolver's", () =>
    Effect.gen(function* () {
      const answer = yield* ask((pdp) =>
        pdp.evaluate({
          ...evaluation(MORTY, "can_update_todo", todo("1", RICK)),
          subject: { type: "user", id: MORTY, properties: { email: RICK } },
        }),
      );
      expect(answer.decision).toBe(false);
    }),
  );
});

describe("the caller policy", () => {
  it.effect("refuses a caller it does not admit, whatever it asks", () =>
    Effect.gen(function* () {
      const asStranger = { authorization: "Bearer stranger" };
      const request = evaluation(RICK, "can_read_user", todo("1"));
      const responses = yield* Effect.forEach(
        [
          post("/access/v1/evaluation", request, asStranger),
          post("/access/v1/evaluations", { evaluations: [request] }, asStranger),
          post("/access/v1/search/resource", request, asStranger),
        ],
        (http) => call(app(), http),
        { concurrency: 1 },
      );
      expect(responses.map(({ status }) => status)).toEqual([403, 403, 403]);
    }),
  );

  it.effect("reads the caller's roles from the resolver", () =>
    Effect.gen(function* () {
      const request = evaluation(RICK, "can_read_user", todo("1"));
      const layer = pdpWith(
        { callerPolicy: Policy.role("pep") },
        Layer.succeed(
          Authorizer.EntityResolver,
          Authorizer.memoryEntityResolver([
            Entity.entity(gateway, { parents: [Entity.ref("Role", "pep")] }),
          ]),
        ),
      );
      expect((yield* ask((pdp) => pdp.evaluate(request), layer)).decision).toBe(true);
    }),
  );

  it.effect("admits searching and evaluating apart", () =>
    Effect.gen(function* () {
      const layer = pdpWith({
        callerPolicy: Policy.permit({ id: "ask", action: Policy.eq(AuthZen.evaluateAction) }),
      });
      const refused = yield* Effect.result(
        ask((pdp) => pdp.searchResource(evaluation(MORTY, "can_read_doc", todo("1"))), layer),
      );
      expect(failureOf(refused)).toMatchObject({ code: "CALLER_NOT_ALLOWED" });
    }),
  );
});

const decisions = (request: AuthZen.EvaluationsRequest) =>
  Effect.map(
    ask((pdp) => pdp.evaluations(request)),
    (answer) => ("evaluations" in answer ? answer.evaluations.map(({ decision }) => decision) : []),
  );

describe("evaluations", () => {
  const allowed = { action: { name: "can_read_todos" } };
  const denied = { action: { name: "can_create_todo" } };
  const batch = (
    evaluations: ReadonlyArray<typeof allowed>,
    evaluations_semantic?: AuthZen.EvaluationsSemantic,
  ): AuthZen.EvaluationsRequest => ({
    subject: { type: "user", id: BETH },
    resource: { type: "todo", id: "1" },
    evaluations,
    ...(evaluations_semantic !== undefined && { options: { evaluations_semantic } }),
  });

  it.effect("runs all, or stops after the deciding one", () =>
    Effect.gen(function* () {
      const mixed = [allowed, denied, allowed, denied];
      expect(yield* decisions(batch(mixed))).toEqual([true, false, true, false]);
      expect(yield* decisions(batch(mixed, "execute_all"))).toEqual([true, false, true, false]);
      expect(yield* decisions(batch(mixed, "deny_on_first_deny"))).toEqual([true, false]);
      expect(yield* decisions(batch([denied, allowed, denied], "permit_on_first_permit"))).toEqual([
        false,
        true,
      ]);
      expect(yield* decisions(batch([allowed, allowed], "deny_on_first_deny"))).toEqual([
        true,
        true,
      ]);
    }),
  );

  it.effect("replaces a default whole rather than merging into it", () =>
    Effect.gen(function* () {
      const answer = yield* ask((pdp) =>
        pdp.evaluations({
          subject: { type: "user", id: MORTY },
          action: { name: "can_update_todo" },
          resource: todo("1", MORTY),
          evaluations: [{}, { resource: todo("2") }],
        }),
      );
      expect(answer).toMatchObject({ evaluations: [{ decision: true }, { decision: false }] });
    }),
  );

  it.effect("answers a batch with no evaluations as one evaluation", () =>
    Effect.gen(function* () {
      const single = evaluation(BETH, "can_read_todos", todo("1"));
      expect(yield* ask((pdp) => pdp.evaluations({ ...single, evaluations: [] }))).toMatchObject({
        decision: true,
      });
      expect(yield* ask((pdp) => pdp.evaluations(single))).toMatchObject({ decision: true });
    }),
  );

  it.effect("denies the evaluation it cannot decide and answers the rest", () =>
    Effect.gen(function* () {
      const answer = yield* ask((pdp) =>
        pdp.evaluations({
          ...batch([allowed]),
          evaluations: [
            { ...allowed, subject: { type: "user", id: BETH, properties: { role: "admin" } } },
            allowed,
          ],
        }),
      );
      expect(answer).toMatchObject({
        evaluations: [{ decision: false, context: { error: { status: 400 } } }, { decision: true }],
      });
    }),
  );

  it.effect("denies on a store fault without saying what failed", () =>
    Effect.gen(function* () {
      const broken = Layer.succeed(Authorizer.EntityResolver, {
        resolve: (refs) =>
          refs.some(({ type }) => type === "user")
            ? Effect.fail(new AuthError({ message: "db password rejected" }))
            : Effect.succeed([]),
      });
      const request = evaluation(BETH, "can_read_todos", todo("1"));
      const answer = yield* ask(
        (pdp) => pdp.evaluations({ evaluations: [request] }),
        pdpWith({}, broken),
      );
      expect(answer).toEqual({
        evaluations: [
          { decision: false, context: { error: { status: 500, message: "Internal error" } } },
        ],
      });
      const response = yield* call(app({}, broken), post("/access/v1/evaluation", request));
      expect(response.status).toBe(500);
      expect(yield* Effect.promise(() => response.text())).toBe("Internal error");
    }),
  );

  it.effect("refuses a batch over the limit, or missing a member", () =>
    Effect.gen(function* () {
      const over = yield* Effect.result(
        ask((pdp) => pdp.evaluations(batch([allowed, allowed])), pdpWith({ maxEvaluations: 1 })),
      );
      expect(failureOf(over)).toMatchObject({ code: "INVALID_REQUEST" });
      const missing = yield* Effect.result(
        ask((pdp) => pdp.evaluations({ evaluations: [allowed] })),
      );
      expect(failureOf(missing)).toMatchObject({ code: "INVALID_REQUEST" });
    }),
  );
});

const search = (action: string, options: Partial<AuthZen.PdpOptions> = {}, type = "doc") =>
  Effect.result(
    ask(
      (pdp) =>
        pdp.searchResource({
          subject: { type: "user", id: MORTY },
          action: { name: action },
          resource: { type },
        }),
      pdpWith(options),
    ),
  );

describe("searchResource", () => {
  it.effect("lists the named resources an evaluation would permit", () =>
    Effect.gen(function* () {
      expect(yield* search("can_read_doc")).toEqual(
        Result.succeed({
          results: [
            { type: "doc", id: "doc-1" },
            { type: "doc", id: "doc-2" },
          ],
        }),
      );
      // Nothing permits this one, which is a finite set too.
      expect(yield* search("can_create_doc")).toEqual(Result.succeed({ results: [] }));
    }),
  );

  it.effect("refuses what it cannot enumerate rather than guess", () =>
    Effect.gen(function* () {
      const refusals = yield* Effect.all(
        [
          search("can_list_docs"),
          search("can_share_doc"),
          search("can_read_doc", { maxEvaluations: 2 }),
          search("can_read_todos", {}, "todo"),
        ],
        { concurrency: 1 },
      );
      expect(refusals.map((refusal) => failureOf(refusal))).toMatchObject(
        Array.makeBy(4, () => ({ code: "NOT_ENUMERABLE" })),
      );
      const response = yield* call(
        app(),
        post("/access/v1/search/resource", {
          subject: { type: "user", id: MORTY },
          action: { name: "can_list_docs" },
          resource: { type: "doc" },
        }),
      );
      expect(response.status).toBe(501);
    }),
  );

  it.effect("refuses when a custom policy is configured", () =>
    Effect.gen(function* () {
      const layer = AuthZen.pdpLayer(pdpOptions).pipe(
        Layer.provide(
          Authorizer.Authorizer.layer({
            policies: [
              ...policies,
              Policy.custom({ id: "opaque", predicate: () => Effect.succeed(true) }),
            ],
          }),
        ),
      );
      const refused = yield* Effect.result(
        ask((pdp) => pdp.searchResource(evaluation(MORTY, "can_read_doc", todo("1"))), layer),
      );
      expect(failureOf(refused)).toMatchObject({ code: "NOT_ENUMERABLE" });
    }),
  );
});

describe("routes", () => {
  const request = evaluation(BETH, "can_read_todos", todo("1"));

  it.effect("serves metadata whose endpoints are the ones mounted", () =>
    Effect.gen(function* () {
      const tenant = "https://pdp.test/tenant1";
      const options = {
        policyDecisionPoint: tenant,
        callerPolicy: Policy.permit({ id: "any" }),
      };
      const response = yield* call(
        app(options),
        new Request("https://pdp.test/.well-known/authzen-configuration/tenant1"),
      );
      expect(response.headers.get("content-type")).toContain("application/json");
      const metadata = yield* Effect.flatMap(
        json(response),
        Schema.decodeUnknownEffect(AuthZen.PdpMetadata),
      );
      expect(metadata).toEqual({
        policy_decision_point: tenant,
        access_evaluation_endpoint: `${tenant}/access/v1/evaluation`,
        access_evaluations_endpoint: `${tenant}/access/v1/evaluations`,
        search_resource_endpoint: `${tenant}/access/v1/search/resource`,
      });
      const answer = yield* call(app(options), post("/access/v1/evaluation", request, {}, tenant));
      expect(answer.status).toBe(200);
    }),
  );

  it.effect("neither advertises nor mounts search until it is configured", () =>
    Effect.gen(function* () {
      const metadata = yield* call(
        app({ search: [] }),
        new Request(`${PDP}/.well-known/authzen-configuration`),
      );
      expect(yield* json(metadata)).not.toHaveProperty("search_resource_endpoint");
      const response = yield* call(
        app({ search: [] }),
        post("/access/v1/search/resource", request),
      );
      expect(response.status).toBe(404);
    }),
  );

  it.effect("answers a denial with 200, no-store and the caller's request id", () =>
    Effect.gen(function* () {
      const response = yield* call(
        app(),
        post("/access/v1/evaluation", evaluation(BETH, "can_create_todo", todo("1")), {
          "x-request-id": "req-1",
        }),
      );
      expect(response.status).toBe(200);
      expect(response.headers.get("x-request-id")).toBe("req-1");
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(yield* json(response)).toMatchObject({ decision: false });
    }),
  );

  it.effect("challenges a caller with no valid credential", () =>
    Effect.gen(function* () {
      const response = yield* call(
        app(),
        post("/access/v1/evaluation", request, { authorization: "Bearer bad" }),
      );
      expect(response.status).toBe(401);
      expect(response.headers.get("www-authenticate")).toBe("Bearer");
    }),
  );

  it.effect.each([
    ["not JSON", "{", {}],
    ["missing a member", encodeJson({ subject: request.subject }), {}],
    ["of another media type", encodeJson(request), { "content-type": "text/plain" }],
    [
      "with an unknown batch semantic",
      encodeJson({ ...request, options: { evaluations_semantic: "x" } }),
      {},
    ],
  ] satisfies ReadonlyArray<readonly [string, string, Record<string, string>]>)(
    "refuses a body %s",
    ([, body, headers]) =>
      Effect.gen(function* () {
        const response = yield* call(app(), postText("/access/v1/evaluations", body, headers));
        expect(response.status).toBe(400);
      }),
  );

  it.effect("refuses a body over the limit", () =>
    Effect.gen(function* () {
      const layer = AuthZen.routes({ authenticate, maxBodySize: 10 }).pipe(
        Layer.provide(pdpWith()),
        Layer.orDie,
      );
      expect((yield* call(layer, post("/access/v1/evaluation", request))).status).toBe(400);
    }),
  );
});

const verifying = (result: ApiKey.ApiKeyVerifyResult) =>
  AuthZen.routes({ authenticate: AuthZen.apiKeyCaller() }).pipe(
    Layer.provide(pdpWith()),
    Layer.provide(
      Layer.mock(ApiKey.ApiKeyService, { verifyWithRateLimit: () => Effect.succeed(result) }),
    ),
    Layer.orDie,
  );
const request = post("/access/v1/evaluation", evaluation(BETH, "can_read_todos", todo("1")));

describe("apiKeyCaller", () => {
  it.effect.each([
    ["invalid", 401],
    ["exhausted", 401],
    ["missing-permissions", 403],
    ["rate-limited", 429],
  ] as const)("answers a key refused as %s with %i", ([reason, status]) =>
    Effect.gen(function* () {
      const response = yield* call(verifying({ valid: false, reason }), request.clone());
      expect(response.status).toBe(status);
    }),
  );
});

describe("the configuration", () => {
  it.effect.each<readonly [string, Partial<AuthZen.PdpOptions>]>([
    ["an http identifier", { policyDecisionPoint: "http://pdp.test" }],
    ["a trailing slash", { policyDecisionPoint: "https://pdp.test/" }],
    ["a query", { policyDecisionPoint: "https://pdp.test/?a=b" }],
    ["no evaluations at all", { maxEvaluations: 0 }],
    [
      "a caller-suppliable attribute the type does not declare",
      {
        model: AuthorizationModel.make({
          entities: { todo: { attributes: Schema.Struct({}), callerSuppliable: ["owner"] } },
          actions: {},
        }),
      },
    ],
    [
      "a context key the authorizer sets",
      {
        model: AuthorizationModel.make({
          entities: {},
          actions: {},
          callerSuppliableContext: ["authenticationMethods"],
        }),
      },
    ],
    [
      "a search with no bound id",
      { search: [{ binding: { resourceType: "doc", attributes: {} }, idAttribute: "id" }] },
    ],
  ])("refuses %s", ([, options]) =>
    Effect.gen(function* () {
      const built = yield* Effect.result(Effect.scoped(Layer.build(pdpWith(options))));
      expect(failureOf(built)).toMatchObject({ _tag: "AuthZenConfigError" });
    }),
  );
});

// ---------------------------------------------------------------------------
// The enforcement point
// ---------------------------------------------------------------------------

const REMOTE = "https://remote.test";
const METADATA_URL = `${REMOTE}/.well-known/authzen-configuration`;
const metadataOf = (named: string, endpoint = `${REMOTE}/access/v1/evaluation`) =>
  encodeJson({ policy_decision_point: named, access_evaluation_endpoint: endpoint });

/** An `HttpClient` over canned answers by URL; an unknown URL is unreachable. */
const network = (answers: Readonly<Record<string, readonly [status: number, body: string]>>) => {
  const sent: Array<{ readonly url: string; readonly request: Request }> = [];
  const client = HttpClient.make((sending, url) =>
    Effect.gen(function* () {
      sent.push({
        url: url.href,
        request: yield* Effect.orDie(HttpClientRequest.toWeb(sending)),
      });
      const answer = answers[url.href];
      if (answer === undefined) {
        return yield* new HttpClientError.HttpClientError({
          reason: new HttpClientError.TransportError({
            request: sending,
            description: "unreachable",
          }),
        });
      }

      return HttpClientResponse.fromWeb(sending, new Response(answer[1], { status: answer[0] }));
    }),
  );
  return { sent, layer: Layer.succeed(HttpClient.HttpClient, client) };
};

const answering = (body: string, status = 200) =>
  network({
    [METADATA_URL]: [200, metadataOf(REMOTE)],
    [`${REMOTE}/access/v1/evaluation`]: [status, body],
  });

const remotePolicy = () =>
  AuthZen.remote({ id: "remote", metadataUrl: METADATA_URL, token: Redacted.make("s3cret") });

const localRequest = Policy.request({
  principal: Entity.ref("User", "ada"),
  action: Entity.ref("Action", "doc:read"),
  resource: Entity.ref("Document", "1"),
  context: { site: "HQ" },
});

describe("remote", () => {
  it.effect("asks the PDP the metadata names, with the token, and follows its answer", () =>
    Effect.gen(function* () {
      const { sent, layer } = answering(encodeJson({ decision: true, context: { id: "0" } }));
      const decision = yield* Policy.decide([remotePolicy()], localRequest).pipe(
        Effect.provide(layer),
      );
      expect(decision.allowed).toBe(true);
      const asked = Array.getUnsafe(sent, 1);
      expect(asked.url).toBe(`${REMOTE}/access/v1/evaluation`);
      expect(asked.request.headers.get("authorization")).toBe("Bearer s3cret");
      expect(yield* json(asked.request)).toEqual({
        subject: { type: "User", id: "ada" },
        action: { name: "doc:read" },
        resource: { type: "Document", id: "1" },
        context: { site: "HQ" },
      });

      const denied = yield* Policy.decide([remotePolicy()], localRequest).pipe(
        Effect.provide(answering(encodeJson({ decision: false })).layer),
      );
      expect(denied).toMatchObject({ allowed: false, reason: "default-deny" });
    }),
  );

  it.effect("reuses the metadata until it is five minutes old", () =>
    Effect.gen(function* () {
      const { sent, layer } = answering(encodeJson({ decision: true }));
      const policy = remotePolicy();
      const decide = Policy.decide([policy], localRequest).pipe(Effect.provide(layer));
      const discoveries = () => sent.filter(({ url }) => url === METADATA_URL).length;
      yield* decide;
      yield* decide;
      expect(discoveries()).toBe(1);
      yield* TestClock.adjust("5 minutes");
      yield* decide;
      expect(discoveries()).toBe(2);
    }),
  );

  it.effect.each([
    ["the PDP is unreachable", network({}), "transport"],
    ["it answers an error", answering(encodeJson({}), 500), "status"],
    ["it answers no decision", answering(encodeJson({ decision: "yes" })), "response"],
    [
      "its metadata names another PDP",
      network({ [METADATA_URL]: [200, metadataOf("https://evil.test")] }),
      "metadata",
    ],
    [
      "its endpoint is not https",
      network({ [METADATA_URL]: [200, metadataOf(REMOTE, "http://remote.test/x")] }),
      "metadata",
    ],
  ] as const)("fails closed when %s", ([, { layer }, reason]) =>
    Effect.gen(function* () {
      const failure = yield* Effect.flip(
        remotePolicy().predicate(localRequest, Entity.emptySlice),
      ).pipe(Effect.provide(layer));
      expect(failure).toMatchObject({ _tag: "AuthZenError", reason });
      const decision = yield* Policy.decide([remotePolicy()], localRequest).pipe(
        Effect.provide(layer),
      );
      expect(decision).toMatchObject({ allowed: false, outcomes: [{ result: "error" }] });
      expect(encodeJson(decision)).not.toContain("s3cret");
    }),
  );

  it.effect("denies inside Policy.all when unreachable, though the local permit matches", () =>
    Effect.gen(function* () {
      const both = Policy.all({
        id: "both",
        policies: [Policy.permit({ id: "local" }), remotePolicy()],
      });
      const program = Effect.gen(function* () {
        const authorizer = yield* Authorizer.Authorizer;
        return yield* authorizer.decideRequest(localRequest);
      }).pipe(Effect.provide(Authorizer.Authorizer.layer({ policies: [both] })));
      const down = yield* program.pipe(Effect.provide(network({}).layer));
      expect(down).toMatchObject({ allowed: false, outcomes: [{ result: "error" }] });
      const up = yield* program.pipe(
        Effect.provide(answering(encodeJson({ decision: true })).layer),
      );
      expect(up.allowed).toBe(true);
    }),
  );
});

describe("mutated requests", () => {
  it.live.each<readonly [string, unknown]>([
    ["/access/v1/evaluation", evaluation(MORTY, "can_update_todo", todo("9f", RICK))],
    [
      "/access/v1/evaluations",
      {
        subject: { type: "user", id: MORTY },
        action: { name: "can_update_todo" },
        context: {},
        options: { evaluations_semantic: "deny_on_first_deny" },
        evaluations: [{ resource: todo("9f", RICK) }, { resource: todo("9e", MORTY) }],
      },
    ],
    [
      "/access/v1/search/resource",
      {
        subject: { type: "user", id: MORTY },
        action: { name: "can_read_doc" },
        resource: { type: "doc" },
        page: { size: 2, token: "x" },
      },
    ],
  ])(
    "%s answers without a server error",
    ([path, sample]) =>
      Effect.acquireUseRelease(
        Effect.sync(() => HttpRouter.toWebHandler(app(), { disableLogger: true })),
        ({ handler }) =>
          Effect.gen(function* () {
            expect(
              yield* failingJsonSeeds([decodeJson(encodeJson(sample))], (mutant) =>
                Effect.map(
                  Effect.promise(() => handler(postText(path, encodeJson(mutant)))),
                  // `501`: a type the search is not configured for.
                  ({ status }) => status < 500 || status === 501,
                ),
              ),
            ).toEqual([]);
          }),
        ({ dispose }) => Effect.promise(dispose),
      ),
    FUZZ_TIMEOUT_MS,
  );
});
