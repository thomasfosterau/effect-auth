/**
 * The OpenID AuthZEN Authorization API 1.0, on both sides. {@link pdpLayer}
 * and {@link routes} serve the `Authorizer` as a policy decision point (PDP)
 * for other services; {@link remote} is a policy that asks somebody else's.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { Authorizer, AuthorizationModel, AuthZen, Condition, Entity, Policy } from "@thomasfosterau/effect-auth"
 *
 * const model = AuthorizationModel.make({
 *   entities: { user: {}, doc: { callerSuppliable: ["owner"] } },
 *   actions: { read: { appliesTo: { principal: ["user"], resource: ["doc"] } } },
 * })
 * const ownersRead = Policy.action("read", {
 *   when: Condition.eq(Condition.attr("resource", "owner"), Condition.lit("ada")),
 * })
 * const gateway = Entity.ref("ApiKey", "gateway")
 *
 * const Pdp = AuthZen.pdpLayer({
 *   policyDecisionPoint: "https://pdp.example.com",
 *   callerPolicy: Policy.permit({ id: "gateway", principal: Policy.eq(gateway) }),
 *   model,
 * }).pipe(Layer.provide(Authorizer.Authorizer.layer({ policies: [ownersRead], model })))
 *
 * const answer = await Effect.runPromise(
 *   Effect.gen(function* () {
 *     const pdp = yield* AuthZen.AuthZenPdp
 *     return yield* pdp.evaluate({
 *       subject: { type: "user", id: "ada" },
 *       action: { name: "read" },
 *       resource: { type: "doc", id: "1", properties: { owner: "ada" } },
 *     })
 *   }).pipe(Authorizer.CurrentPrincipal.provide(gateway), Effect.provide(Pdp)),
 * )
 * assert.equal(answer.decision, true)
 * ```
 *
 * @see https://openid.net/specs/authorization-api-1_0-final.html
 * @since 0.20.0
 */
import * as Array from "effect/Array";
import * as ByteSize from "effect/ByteSize";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Order from "effect/Order";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import type * as Redacted from "effect/Redacted";
import * as Ref from "effect/Ref";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import * as Stream from "effect/Stream";
import {
  type HttpClient,
  HttpClientRequest,
  HttpRouter,
  HttpServerRequest,
  HttpServerResponse,
} from "effect/http";
import * as ApiKey from "./ApiKey.ts";
import * as AuthorizationModel from "./AuthorizationModel.ts";
import * as Authorizer from "./Authorizer.ts";
import { definedKeys } from "./DefinedKeys.ts";
import * as Entity from "./Entity.ts";
import type { AuthError } from "./Errors.ts";
import * as OutboundHttp from "./OutboundHttp.ts";
import * as Policy from "./Policy.ts";
import * as ReadScope from "./ReadScope.ts";

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

const Properties = Schema.Record(Schema.String, Schema.Unknown);
type Properties = typeof Properties.Type;

const EntityFields = {
  type: Schema.String,
  id: Schema.String,
  properties: Schema.optionalKey(Properties),
};

/**
 * May `subject` perform `action` on `resource`, given `context`? (§6.1)
 *
 * @since 0.20.0
 * @category models
 */
export const EvaluationRequest = Schema.Struct({
  subject: Schema.Struct(EntityFields),
  action: Schema.Struct({ name: Schema.String, properties: Schema.optionalKey(Properties) }),
  resource: Schema.Struct(EntityFields),
  context: Schema.optionalKey(Properties),
});
export type EvaluationRequest = typeof EvaluationRequest.Type;

/**
 * The decision (§5.5). This PDP's `context` holds `reason` and `policies`, the
 * ids of the policies that determined it, or `error` when it could not decide.
 *
 * @since 0.20.0
 * @category models
 */
export const EvaluationResponse = Schema.Struct({
  decision: Schema.Boolean,
  context: Schema.optionalKey(Properties),
});
export type EvaluationResponse = typeof EvaluationResponse.Type;

/**
 * How a batch runs: every evaluation (the default), or in order up to and
 * including the first denial or the first permit.
 *
 * @since 0.20.0
 * @category models
 */
export const EvaluationsSemantic = Schema.Literals([
  "execute_all",
  "deny_on_first_deny",
  "permit_on_first_permit",
]);
export type EvaluationsSemantic = typeof EvaluationsSemantic.Type;

/** The members one evaluation takes; each may come from the batch's defaults. */
const PartialEvaluation = {
  subject: Schema.optionalKey(Properties),
  action: Schema.optionalKey(Properties),
  resource: Schema.optionalKey(Properties),
  context: Schema.optionalKey(Properties),
};

/**
 * Several evaluations in one request (§7.1). A top-level member is the default
 * for each evaluation that does not name its own, which replaces it whole.
 *
 * @since 0.20.0
 * @category models
 */
export const EvaluationsRequest = Schema.Struct({
  ...PartialEvaluation,
  evaluations: Schema.optionalKey(Schema.Array(Schema.Struct(PartialEvaluation))),
  options: Schema.optionalKey(
    Schema.Struct({ evaluations_semantic: Schema.optionalKey(EvaluationsSemantic) }),
  ),
});
export type EvaluationsRequest = typeof EvaluationsRequest.Type;

/**
 * The decisions of a batch, in request order (§7.2).
 *
 * @since 0.20.0
 * @category models
 */
export interface EvaluationsResponse {
  readonly evaluations: ReadonlyArray<EvaluationResponse>;
}

/**
 * Which resources of a type may `subject` perform `action` on? (§8.5) A
 * resource `id` is ignored.
 *
 * @since 0.20.0
 * @category models
 */
export const ResourceSearchRequest = Schema.Struct({
  subject: EvaluationRequest.fields.subject,
  action: EvaluationRequest.fields.action,
  resource: Schema.Struct({
    type: Schema.String,
    properties: Schema.optionalKey(Properties),
  }),
  context: Schema.optionalKey(Properties),
  page: Schema.optionalKey(Schema.Struct({ token: Schema.optionalKey(Schema.String) })),
});
export type ResourceSearchRequest = typeof ResourceSearchRequest.Type;

/**
 * Every resource found; the answer is never partial, so it has no `page`.
 *
 * @since 0.20.0
 * @category models
 */
export interface ResourceSearchResponse {
  readonly results: ReadonlyArray<Entity.EntityRef>;
}

/**
 * The PDP's metadata document (§9.1), without the signed form.
 *
 * @since 0.20.0
 * @category models
 */
export const PdpMetadata = Schema.Struct({
  policy_decision_point: Schema.String,
  access_evaluation_endpoint: Schema.String,
  access_evaluations_endpoint: Schema.optionalKey(Schema.String),
  search_subject_endpoint: Schema.optionalKey(Schema.String),
  search_resource_endpoint: Schema.optionalKey(Schema.String),
  search_action_endpoint: Schema.optionalKey(Schema.String),
  capabilities: Schema.optionalKey(Schema.Array(Schema.String)),
});
export type PdpMetadata = typeof PdpMetadata.Type;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/**
 * A PDP configuration that cannot be served, raised while the layer is built.
 *
 * @since 0.20.0
 * @category errors
 */
export class AuthZenConfigError extends Schema.TaggedError<
  AuthZenConfigError,
  { readonly brand: unique symbol }
>()("AuthZenConfigError", { message: Schema.String }) {}

/**
 * A request the PDP refuses to decide. It is never a denial, which is a
 * `decision: false`.
 *
 * - `CALLER_UNAUTHENTICATED` (`401`): the caller presented no valid credential.
 * - `CALLER_NOT_ALLOWED` (`403`): `callerPolicy` does not admit the caller.
 * - `CALLER_RATE_LIMITED` (`429`): the caller's API key is over its own limit.
 * - `INVALID_REQUEST` (`400`): the request is malformed.
 * - `ATTRIBUTE_NOT_ACCEPTED` (`400`): it sets an attribute or context key the
 *   model does not let a caller supply, or one of the wrong type.
 * - `NOT_ENUMERABLE` (`501`): the resources searched for cannot be listed.
 *
 * @since 0.20.0
 * @category errors
 */
export class AuthZenRequestError extends Schema.TaggedError<
  AuthZenRequestError,
  { readonly brand: unique symbol }
>()("AuthZenRequestError", {
  code: Schema.Literals([
    "CALLER_UNAUTHENTICATED",
    "CALLER_NOT_ALLOWED",
    "CALLER_RATE_LIMITED",
    "INVALID_REQUEST",
    "ATTRIBUTE_NOT_ACCEPTED",
    "NOT_ENUMERABLE",
  ]),
  message: Schema.String,
  retryAfter: Schema.optionalKey(Schema.Duration),
}) {}

/**
 * A remote PDP that gave no usable decision: its metadata could not be read or
 * names another PDP (`"metadata"`), it could not be reached (`"transport"`),
 * it answered an error status (`"status"`), or its answer is not a decision
 * (`"response"`).
 *
 * @since 0.20.0
 * @category errors
 */
export class AuthZenError extends Schema.TaggedError<
  AuthZenError,
  { readonly brand: unique symbol }
>()("AuthZenError", {
  reason: Schema.Literals(["metadata", "transport", "status", "response"]),
  message: Schema.String,
  cause: Schema.optionalKey(Schema.Unknown),
}) {}

const invalid = (message: string) => new AuthZenRequestError({ code: "INVALID_REQUEST", message });

const callerNotAllowed = () =>
  new AuthZenRequestError({
    code: "CALLER_NOT_ALLOWED",
    message: "The caller may not use this policy decision point",
  });

const notAccepted = (message: string) =>
  new AuthZenRequestError({ code: "ATTRIBUTE_NOT_ACCEPTED", message });

const notEnumerable = (message: string) =>
  new AuthZenRequestError({ code: "NOT_ENUMERABLE", message });

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

const WELL_KNOWN = "/.well-known/authzen-configuration";

const parseUrl = (value: string): Option.Option<URL> =>
  Option.liftThrowable(() => new URL(value))();

/** `identifier` as a URL when it is `https`, with no credentials, query, fragment or trailing slash. */
const parseIdentifier = (identifier: string): Option.Option<URL> =>
  Option.filter(
    parseUrl(identifier),
    (url) =>
      url.protocol === "https:" &&
      identifier === (url.pathname === "/" ? url.origin : url.origin + url.pathname) &&
      !String.endsWith("/")(identifier),
  );

/** The path `path` is served at beneath a PDP's identifier. */
const mountPath = (identifier: URL, path: `/${string}`): `/${string}` =>
  identifier.pathname === "/" ? path : `/${identifier.pathname.slice(1)}${path}`;

// ---------------------------------------------------------------------------
// The decision point
// ---------------------------------------------------------------------------

/**
 * A resource type whose permitted instances can be listed: how its attributes
 * compile, and which of them holds the resource's own id.
 *
 * @since 0.20.0
 * @category models
 */
export interface SearchableResource {
  readonly binding: ReadScope.Binding;
  /** A bound attribute, of kind `"Text"` or an entity, equal to the entity's id. */
  readonly idAttribute: string;
}

/**
 * What {@link pdpLayer} serves, and to whom.
 *
 * @since 0.20.0
 * @category models
 */
export interface PdpOptions {
  /** The PDP's `https` identifier, with no query, fragment or trailing slash. */
  readonly policyDecisionPoint: string;
  /**
   * Who may ask. It is decided apart from the `Authorizer`'s policies, for
   * the {@link Authorizer.CurrentPrincipal} (and its roles, when an
   * `EntityResolver` is in context), on the action {@link evaluateAction} or
   * {@link searchAction} and the resource {@link pdpRef}. A forbid alone
   * admits nobody.
   */
  readonly callerPolicy: Policy.Policy;
  /**
   * The model that names what a caller may supply (`callerSuppliable`,
   * `callerSuppliableContext`): pass the `Authorizer`'s. Without it a request
   * carrying any property or context is refused.
   */
  readonly model?: AuthorizationModel.Model;
  /** The resource types `POST /access/v1/search/resource` answers for. Default none, which leaves the endpoint out. */
  readonly search?: ReadonlyArray<SearchableResource>;
  /** The most decisions one batch or search may ask for (default 256). */
  readonly maxEvaluations?: number;
}

/**
 * The action `callerPolicy` is asked about for an evaluation.
 *
 * @since 0.20.0
 * @category constants
 */
export const evaluateAction: Entity.EntityRef = Entity.ref("Action", "authzen:evaluate");

/**
 * The action `callerPolicy` is asked about for a search.
 *
 * @since 0.20.0
 * @category constants
 */
export const searchAction: Entity.EntityRef = Entity.ref("Action", "authzen:search");

/**
 * The resource `callerPolicy` is asked about: `PolicyDecisionPoint::"<identifier>"`.
 *
 * @since 0.20.0
 * @category constructors
 */
export const pdpRef = (policyDecisionPoint: string): Entity.EntityRef =>
  Entity.ref("PolicyDecisionPoint", policyDecisionPoint);

/** A refusal, or the infrastructure fault that stopped the decision. */
type PdpFailure = AuthZenRequestError | AuthError;

/**
 * The policy decision point. Every operation is asked by the
 * `CurrentPrincipal`, the calling service, whom `callerPolicy` must admit.
 *
 * @effect-expect-leaking CurrentPrincipal
 * @since 0.20.0
 * @category services
 */
export class AuthZenPdp extends Context.Service<
  AuthZenPdp,
  {
    readonly metadata: PdpMetadata;
    readonly evaluate: (
      request: EvaluationRequest,
    ) => Effect.Effect<EvaluationResponse, PdpFailure, Authorizer.CurrentPrincipal>;
    /**
     * A batch. Without evaluations it is one evaluation, answered as one. An
     * evaluation that cannot be decided is a `false` whose context has the
     * error; the others still run.
     */
    readonly evaluations: (
      request: EvaluationsRequest,
    ) => Effect.Effect<
      EvaluationResponse | EvaluationsResponse,
      PdpFailure,
      Authorizer.CurrentPrincipal
    >;
    /**
     * Every resource of a type the subject may act on, when the policies
     * confine it to named ids. Anything else (all of them, or those matching
     * some other attribute) is refused with `NOT_ENUMERABLE`.
     */
    readonly searchResource: (
      request: ResourceSearchRequest,
    ) => Effect.Effect<ResourceSearchResponse, PdpFailure, Authorizer.CurrentPrincipal>;
  }
>()("@effect-auth/AuthZenPdp") {}

/** Whether every `__entity` in a value is a well-formed reference; a stray one would read as an entity. */
const entitiesWellFormed = (value: Entity.AttributeValue): boolean => {
  if (globalThis.Array.isArray(value)) return value.every(entitiesWellFormed);
  if (!Predicate.isObject(value)) return true;
  return Object.hasOwn(value, "__entity")
    ? isEntityValue(value)
    : Record.values<string, Entity.AttributeValue>(value).every(entitiesWellFormed);
};

const isEntityValue = Schema.is(Entity.EntityValue);
const isAttributeValue = Schema.is(Entity.AttributeValue);

const isSupplied = (value: unknown): value is Entity.AttributeValue =>
  isAttributeValue(value) && entitiesWellFormed(value);

/** Keys the authorizer or `DualAuthorization` fills in itself, which no caller may set. */
const RESERVED_CONTEXT_KEYS: ReadonlyArray<string> = [
  "credentialClass",
  ...Authorizer.AUTHENTICATION_CONTEXT_KEYS,
  ...Authorizer.DUAL_AUTHORIZATION_CONTEXT_KEYS,
];

/** `properties` as attributes, or a refusal naming the first one the caller may not supply. */
const accept = (
  what: string,
  properties: Properties = {},
  suppliable: ReadonlyArray<string> = [],
  fields: Schema.Struct.Fields = {},
): Effect.Effect<Readonly<Record<string, Entity.AttributeValue>>, AuthZenRequestError> =>
  Effect.map(
    Effect.forEach(
      Record.toEntries(properties),
      ([name, value]) => {
        if (!suppliable.includes(name)) {
          return Effect.fail(notAccepted(`${what} "${name}" may not be supplied by the caller`));
        }
        const wellTyped = Option.match(Record.get(fields, name), {
          onNone: () => true,
          onSome: (field) => Schema.is(Schema.toEncoded(field))(value),
        });
        return wellTyped && isSupplied(value)
          ? Effect.succeed([name, value] as const)
          : Effect.fail(notAccepted(`${what} "${name}" has the wrong type`));
      },
      { concurrency: 1 },
    ),
    Record.fromEntries,
  );

const configError = (message: string) => new AuthZenConfigError({ message });

const validate = (options: PdpOptions): Effect.Effect<URL, AuthZenConfigError> =>
  Effect.gen(function* () {
    const { model, policyDecisionPoint, search = [], maxEvaluations = 1 } = options;
    const identifier = parseIdentifier(policyDecisionPoint);
    if (Option.isNone(identifier)) {
      return yield* configError(
        "policyDecisionPoint must be an https URL with no credentials, query, fragment or trailing slash",
      );
    }
    if (!Number.isInteger(maxEvaluations) || maxEvaluations < 1) {
      return yield* configError("maxEvaluations must be a positive integer");
    }
    const undeclared = Array.flatMap(Record.toEntries(model?.entities ?? {}), ([type, decl]) => {
      const fields = decl.attributes?.fields;
      return fields === undefined
        ? []
        : (decl.callerSuppliable ?? [])
            .filter((name) => !Object.hasOwn(fields, name))
            .map((name) => `${type}.${name}`);
    });
    if (Array.isReadonlyArrayNonEmpty(undeclared)) {
      return yield* configError(
        `callerSuppliable names undeclared attributes: ${Array.join(undeclared, ", ")}`,
      );
    }
    const reserved = Array.intersection(
      model?.callerSuppliableContext ?? [],
      RESERVED_CONTEXT_KEYS,
    );
    if (Array.isReadonlyArrayNonEmpty(reserved)) {
      return yield* configError(
        `callerSuppliableContext names keys only the authorizer sets: ${Array.join(reserved, ", ")}`,
      );
    }
    const unbound = search.filter(({ binding, idAttribute }) => {
      const kind = Record.get(binding.attributes, idAttribute);
      return !Option.exists(
        kind,
        (is) => is === "Text" || (Predicate.isObject(is) && "entity" in is),
      );
    });
    if (Array.isReadonlyArrayNonEmpty(unbound)) {
      return yield* configError(
        `search needs a bound text or entity idAttribute for: ${Array.join(
          Array.map(unbound, ({ binding }) => binding.resourceType),
          ", ",
        )}`,
      );
    }

    return identifier.value;
  });

/**
 * The ids a predicate confines `idAttribute` to, or `None` when it admits ids
 * it does not name. A superset is enough: each is decided on its own after.
 */
const namedIds = (
  predicate: ReadScope.Predicate,
  idAttribute: string,
): Option.Option<ReadonlyArray<string>> =>
  Match.valueTags(predicate, {
    Eq: ({ attribute, value }) =>
      attribute === idAttribute && Predicate.isString(value.value)
        ? Option.some<ReadonlyArray<string>>([value.value])
        : Option.none(),
    Or: ({ predicates }) =>
      Option.map(
        Option.all(Array.map(predicates, (inner) => namedIds(inner, idAttribute))),
        Array.flatten,
      ),
    And: ({ predicates }) =>
      Array.head(Array.getSomes(Array.map(predicates, (inner) => namedIds(inner, idAttribute)))),
    Not: () => Option.none(),
    Compare: () => Option.none(),
    IsNull: () => Option.none(),
    InSet: () => Option.none(),
    ArrayOp: () => Option.none(),
  });

const decodeEvaluation = Schema.decodeUnknownEffect(EvaluationRequest);

/** One evaluation of a batch, its defaults applied: whole, or the batch is malformed. */
const readEvaluation = (
  request: Schema.Struct.Type<typeof PartialEvaluation>,
): Effect.Effect<EvaluationRequest, AuthZenRequestError> =>
  Effect.mapError(decodeEvaluation(request), (error) => invalid(error.message));

/** A failure inside a batch, as the denial that stands in for it (§7.2.1). */
const errorDecision = (status: number, message: string): EvaluationResponse => ({
  decision: false,
  context: { error: { status, message } },
});

const makePdp = (options: PdpOptions) =>
  Effect.gen(function* () {
    yield* validate(options);
    const authorizer = yield* Authorizer.Authorizer;
    const resolver = yield* Effect.serviceOption(Authorizer.EntityResolver);
    const { callerPolicy, model, policyDecisionPoint, search = [], maxEvaluations = 256 } = options;
    const pdp = pdpRef(policyDecisionPoint);

    /** Fail unless `callerPolicy` admits the calling principal. */
    const admitCaller = Effect.fn("AuthZenPdp.admitCaller")(function* (action: Entity.EntityRef) {
      const request = yield* Authorizer.requestForCurrent({ action, resource: pdp });
      const slice = Option.isSome(resolver)
        ? Entity.slice(
            yield* resolver.value.resolve(Authorizer.requestRefs([callerPolicy], request)),
          )
        : Entity.emptySlice;
      yield* Policy.check([callerPolicy], request, slice).pipe(
        Effect.filterOrFail((admitted) => admitted, callerNotAllowed),
      );
    });

    const acceptEntity = (
      slot: "subject" | "resource",
      entity: { readonly type: string; readonly id: string; readonly properties?: Properties },
    ) => {
      const decl = Option.getOrUndefined(Record.get(model?.entities ?? {}, entity.type));
      return Effect.map(
        accept(
          `${slot} property`,
          entity.properties,
          decl?.callerSuppliable,
          decl?.attributes?.fields,
        ),
        (attributes) => Entity.entity(Entity.ref(entity.type, entity.id), { attributes }),
      );
    };

    const acceptAction = (action: EvaluationRequest["action"]) =>
      Effect.map(
        accept(
          "action property",
          action.properties,
          Option.getOrUndefined(Record.get(model?.actions ?? {}, action.name))?.callerSuppliable,
        ),
        (attributes) => Entity.entity(Entity.ref("Action", action.name), { attributes }),
      );

    const acceptContext = (context?: Properties) =>
      accept("context key", context, model?.callerSuppliableContext);

    const decide = Effect.fn("AuthZenPdp.decide")(function* (request: EvaluationRequest) {
      const principal = yield* acceptEntity("subject", request.subject);
      const action = yield* acceptAction(request.action);
      const resource = yield* acceptEntity("resource", request.resource);
      const context = yield* acceptContext(request.context);
      const decision = yield* authorizer.decideRequest(
        Policy.request({
          principal: principal.ref,
          action: action.ref,
          resource: resource.ref,
          context,
        }),
        { supplied: [principal, action, resource] },
      );

      return {
        decision: decision.allowed,
        context: {
          reason: decision.reason,
          policies: decision.determining.map(({ policyId }) => policyId),
        },
      } satisfies EvaluationResponse;
    });

    const decideInBatch = (request: EvaluationRequest): Effect.Effect<EvaluationResponse> =>
      decide(request).pipe(
        Effect.catchTags({
          AuthZenRequestError: (error) => Effect.succeed(errorDecision(400, error.message)),
          AuthError: (error) =>
            Effect.as(
              Effect.logError("AuthZEN evaluation failed", error),
              errorDecision(500, "Internal error"),
            ),
        }),
      );

    return AuthZenPdp.of({
      metadata: {
        policy_decision_point: policyDecisionPoint,
        access_evaluation_endpoint: `${policyDecisionPoint}/access/v1/evaluation`,
        access_evaluations_endpoint: `${policyDecisionPoint}/access/v1/evaluations`,
        ...(Array.isReadonlyArrayNonEmpty(search) && {
          search_resource_endpoint: `${policyDecisionPoint}/access/v1/search/resource`,
        }),
      },

      evaluate: Effect.fn("AuthZenPdp.evaluate")(function* (request: EvaluationRequest) {
        yield* admitCaller(evaluateAction);
        return yield* decide(request);
      }),

      evaluations: Effect.fn("AuthZenPdp.evaluations")(function* (request: EvaluationsRequest) {
        yield* admitCaller(evaluateAction);
        const { evaluations = [], options: batch, ...defaults } = request;
        if (!Array.isReadonlyArrayNonEmpty(evaluations)) {
          return yield* decide(yield* readEvaluation(defaults));
        }
        if (evaluations.length > maxEvaluations) {
          return yield* invalid(`A request may hold at most ${maxEvaluations} evaluations`);
        }
        const requests = yield* Effect.forEach(
          evaluations,
          (evaluation) => readEvaluation({ ...defaults, ...evaluation }),
          { concurrency: 1 },
        );
        const semantic = batch?.evaluations_semantic ?? "execute_all";
        if (semantic === "execute_all") {
          return {
            evaluations: yield* Effect.forEach(requests, decideInBatch, { concurrency: 8 }),
          };
        }

        const last = semantic === "permit_on_first_permit";
        return {
          evaluations: yield* Stream.fromIterable(requests).pipe(
            Stream.mapEffect(decideInBatch),
            Stream.takeUntil(({ decision }) => decision === last),
            Stream.runCollect,
          ),
        };
      }),

      searchResource: Effect.fn("AuthZenPdp.searchResource")(function* (
        request: ResourceSearchRequest,
      ) {
        yield* admitCaller(searchAction);
        const { type, properties } = request.resource;
        const searchable = Array.findFirst(search, ({ binding }) => binding.resourceType === type);
        if (Option.isNone(searchable)) {
          return yield* notEnumerable("Resources of this type cannot be searched");
        }
        if (request.page?.token !== undefined && String.isNonEmpty(request.page.token)) {
          return yield* invalid("Unknown page token");
        }
        if (properties !== undefined && !Record.isEmptyReadonlyRecord(properties)) {
          return yield* notAccepted("A resource search takes no resource properties");
        }
        const principal = yield* acceptEntity("subject", request.subject);
        const action = yield* acceptAction(request.action);
        const context = yield* acceptContext(request.context);
        const supplied = [principal, action];
        const { binding, idAttribute } = searchable.value;
        const compiled = yield* authorizer.readScope(
          binding,
          { principal: principal.ref, action: action.ref, context },
          { supplied },
        );
        if (Predicate.isTagged(compiled, "Inexact")) {
          yield* Effect.logDebug("AuthZEN search: policies do not compile", compiled.reasons);
          return yield* notEnumerable("The policies for this search cannot be enumerated");
        }
        const ids = Match.valueTags(compiled.scope, {
          Deny: () => Option.some<ReadonlyArray<string>>([]),
          AllowAll: () => Option.none<ReadonlyArray<string>>(),
          // A named set is a fact the decision below would lack, so its rows
          // would go missing from the answer without a word.
          Filter: ({ predicate, sets }) =>
            Array.isReadonlyArrayNonEmpty(sets) ? Option.none() : namedIds(predicate, idAttribute),
        }).pipe(
          Option.map((named) => Array.sort(Array.dedupe(named), Order.String)),
          Option.filter((named) => named.length <= maxEvaluations),
        );
        if (Option.isNone(ids)) {
          return yield* notEnumerable("The permitted resources are not a finite, named set");
        }
        // The kernel has the last word on each, so a search never lists what
        // an evaluation would deny.
        const results = yield* Effect.filter(
          Array.map(ids.value, (id) => Entity.ref(type, id)),
          (resource) =>
            Effect.map(
              authorizer.decideRequest(
                Policy.request({ principal: principal.ref, action: action.ref, resource, context }),
                { supplied },
              ),
              (decision) => decision.allowed,
            ),
          { concurrency: 8 },
        );

        return { results };
      }),
    });
  });

/**
 * Serves the `Authorizer` in context as a policy decision point. Mount
 * {@link routes} to answer over HTTP.
 *
 * @since 0.20.0
 * @category layers
 */
export const pdpLayer = (
  options: PdpOptions,
): Layer.Layer<AuthZenPdp, AuthZenConfigError, Authorizer.Authorizer> =>
  Layer.effect(AuthZenPdp, makePdp(options));

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/**
 * The service calling the PDP.
 *
 * @since 0.20.0
 * @category models
 */
export interface Caller {
  readonly principal: Entity.EntityRef;
  /** What `callerPolicy` reads as `context.credentialClass`. */
  readonly credentialClass: Authorizer.CredentialClass;
}

/**
 * How {@link routes} learns who is calling.
 *
 * @since 0.20.0
 * @category models
 */
export interface RoutesOptions<R> {
  /**
   * Resolve the caller from the request, failing with
   * `CALLER_UNAUTHENTICATED` when it presents no valid credential.
   * {@link apiKeyCaller} does so with this library's API keys.
   */
  readonly authenticate: (
    request: HttpServerRequest.HttpServerRequest,
  ) => Effect.Effect<Caller, PdpFailure, R>;
  /** The largest request body read, in bytes (default 1 MiB). */
  readonly maxBodySize?: number;
}

const unauthenticated = () =>
  new AuthZenRequestError({
    code: "CALLER_UNAUTHENTICATED",
    message: "A valid access token is required",
  });

/** The `Authorization: Bearer` credential; the scheme is case-insensitive (RFC 9110 §11.1). */
const bearerToken = (request: HttpServerRequest.HttpServerRequest): Option.Option<string> =>
  Option.flatMap(Option.fromUndefinedOr(request.headers["authorization"]), (header) => {
    const [scheme, token, ...rest] = header.split(" ");
    return scheme?.toLowerCase() === "bearer" && token && !Array.isReadonlyArrayNonEmpty(rest)
      ? Option.some(token)
      : Option.none();
  });

/**
 * Authenticate the caller by an API key presented as a bearer token. The
 * principal is `ApiKey::"<key id>"`, a machine credential. Each request spends
 * one use of the key; a key without `permissions` is refused with `403`.
 *
 * @since 0.20.0
 * @category authentication
 */
export const apiKeyCaller =
  (options: { readonly permissions?: Record<string, ReadonlyArray<string>> } = {}) =>
  (
    request: HttpServerRequest.HttpServerRequest,
  ): Effect.Effect<Caller, PdpFailure, ApiKey.ApiKeyService> =>
    Effect.gen(function* () {
      const apiKeys = yield* ApiKey.ApiKeyService;
      const token = bearerToken(request);
      if (Option.isNone(token)) return yield* unauthenticated();
      const { apiKey, reason, retryAfter } = yield* apiKeys.verifyWithRateLimit(
        token.value,
        options.permissions,
      );
      if (apiKey !== undefined && reason === undefined) {
        return { principal: Entity.ref("ApiKey", apiKey.id), credentialClass: "machine" } as const;
      }
      if (reason === "missing-permissions") {
        return yield* callerNotAllowed();
      }
      if (reason === "rate-limited") {
        return yield* new AuthZenRequestError({
          code: "CALLER_RATE_LIMITED",
          message: "Rate limit exceeded",
          ...definedKeys({ retryAfter }),
        });
      }
      return yield* unauthenticated();
    });

const STATUS: Readonly<Record<AuthZenRequestError["code"], number>> = {
  CALLER_UNAUTHENTICATED: 401,
  CALLER_NOT_ALLOWED: 403,
  CALLER_RATE_LIMITED: 429,
  INVALID_REQUEST: 400,
  ATTRIBUTE_NOT_ACCEPTED: 400,
  NOT_ENUMERABLE: 501,
};

const refusalResponse = (error: AuthZenRequestError) =>
  HttpServerResponse.text(error.message, {
    status: STATUS[error.code],
    headers: {
      ...(error.code === "CALLER_UNAUTHENTICATED" && { "www-authenticate": "Bearer" }),
      ...(error.retryAfter !== undefined && {
        "retry-after": `${Math.ceil(Duration.toSeconds(error.retryAfter))}`,
      }),
    },
  });

const isJson = (request: HttpServerRequest.HttpServerRequest): boolean =>
  (request.headers["content-type"] ?? "").split(";")[0]?.trim().toLowerCase() ===
  "application/json";

/** `no-store`, with the request's `X-Request-ID` echoed (§10.1.3). */
const finish = (
  request: HttpServerRequest.HttpServerRequest,
  response: HttpServerResponse.HttpServerResponse,
): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.setHeaders(response, {
    "cache-control": "no-store",
    ...definedKeys({ "x-request-id": request.headers["x-request-id"] }),
  });

/**
 * The PDP's endpoints, at the paths its metadata names: `/access/v1/evaluation`,
 * `/access/v1/evaluations`, `/access/v1/search/resource` (when `search` is
 * configured) and `/.well-known/authzen-configuration`. A denial is a `200`;
 * an error status means the request was not decided. Serve them over TLS.
 *
 * @since 0.20.0
 * @category layers
 */
export const routes = <R = never>(
  options: RoutesOptions<R>,
): Layer.Layer<never, never, HttpRouter.HttpRouter | AuthZenPdp | R> =>
  Layer.unwrap(
    Effect.gen(function* () {
      const pdp = yield* AuthZenPdp;
      const services = yield* Effect.context<R>();
      const maxBodySize = ByteSize.fromInputUnsafe(options.maxBodySize ?? 1_048_576);
      const identifier = new URL(pdp.metadata.policy_decision_point);

      const endpoint = <S extends Schema.Decoder<unknown>, A>(
        path: `/${string}`,
        schema: S,
        run: (payload: S["Type"]) => Effect.Effect<A, PdpFailure, Authorizer.CurrentPrincipal>,
      ) =>
        HttpRouter.add("POST", mountPath(identifier, path), (request) =>
          Effect.gen(function* () {
            const caller = yield* options
              .authenticate(request)
              .pipe(
                Effect.updateContext((current: Context.Context<never>) =>
                  Context.merge(services, current),
                ),
              );
            if (!isJson(request)) return yield* invalid("The body must be application/json");
            const payload = yield* HttpServerRequest.schemaBodyJson(schema).pipe(
              Effect.provideService(HttpServerRequest.HttpServerRequest, request),
              Effect.provideService(HttpServerRequest.MaxBodySize, maxBodySize),
              Effect.mapError((error) =>
                invalid(
                  Predicate.isTagged(error, "SchemaError") ? error.message : "Unreadable body",
                ),
              ),
            );
            const answer = yield* run(payload).pipe(
              Authorizer.CurrentPrincipal.provide(caller.principal),
              Authorizer.CurrentCredential.provide(caller.credentialClass),
            );

            return HttpServerResponse.jsonUnsafe(answer);
          }).pipe(
            Effect.catchTags({
              AuthZenRequestError: (error) => Effect.succeed(refusalResponse(error)),
              AuthError: (error) =>
                Effect.as(
                  Effect.logError("AuthZEN request failed", error),
                  HttpServerResponse.text("Internal error", { status: 500 }),
                ),
            }),
            Effect.map((response) => finish(request, response)),
          ),
        );

      return Layer.mergeAll(
        HttpRouter.add(
          "GET",
          `${WELL_KNOWN}${identifier.pathname === "/" ? "" : identifier.pathname}`,
          HttpServerResponse.jsonUnsafe(pdp.metadata, {
            headers: { "cache-control": "public, max-age=3600" },
          }),
        ),
        endpoint("/access/v1/evaluation", EvaluationRequest, pdp.evaluate),
        endpoint("/access/v1/evaluations", EvaluationsRequest, pdp.evaluations),
        pdp.metadata.search_resource_endpoint === undefined
          ? Layer.empty
          : endpoint("/access/v1/search/resource", ResourceSearchRequest, pdp.searchResource),
      );
    }),
  );

// ---------------------------------------------------------------------------
// The enforcement point
// ---------------------------------------------------------------------------

/**
 * The external PDP {@link remote} asks.
 *
 * @since 0.20.0
 * @category models
 */
export interface RemotePdp {
  /** `https://<host>/.well-known/authzen-configuration[/<path>]`. */
  readonly metadataUrl: string;
  /** Presented to the PDP as a bearer token. */
  readonly token: Redacted.Redacted;
  /** The policy's id in the decision trace (default `authzen:<metadataUrl>`). */
  readonly id?: string;
  readonly description?: string;
  /**
   * The request to send. By default the principal, action and resource by type
   * and id, and the request context; no entity attribute leaves the process.
   */
  readonly toRequest?: (
    request: Policy.PolicyRequest,
    slice: Entity.EntitySlice,
  ) => EvaluationRequest;
}

/** How long a remote PDP's metadata is reused. */
const METADATA_TTL_MS = 5 * 60_000;

const decodeMetadata = Schema.decodeUnknownEffect(Schema.fromJsonString(PdpMetadata));
const decodeDecision = Schema.decodeUnknownEffect(Schema.fromJsonString(EvaluationResponse));

const toEvaluationRequest = (request: Policy.PolicyRequest): EvaluationRequest => ({
  subject: { type: request.principal.type, id: request.principal.id },
  action: { name: request.action.id },
  resource: { type: request.resource.type, id: request.resource.id },
  ...(!Record.isEmptyReadonlyRecord(request.context) && { context: request.context }),
});

/** The identifier a metadata URL was built from: the well-known segment taken out. */
const identifierOf = (metadataUrl: string): Option.Option<string> =>
  Option.flatMap(parseUrl(metadataUrl), (url) => {
    const suffix = url.pathname.slice(WELL_KNOWN.length);
    return url.protocol === "https:" &&
      url.search === "" &&
      url.hash === "" &&
      url.pathname.startsWith(WELL_KNOWN) &&
      (suffix === "" || suffix.startsWith("/"))
      ? Option.some(url.origin + suffix)
      : Option.none();
  });

const send = (
  request: HttpClientRequest.HttpClientRequest,
): Effect.Effect<string, AuthZenError, HttpClient.HttpClient> =>
  OutboundHttp.sendWith(request).pipe(
    Effect.mapError(
      (cause) => new AuthZenError({ reason: "transport", message: `PDP: ${cause.message}`, cause }),
    ),
    Effect.flatMap((response) =>
      response.status === 200
        ? Effect.succeed(response.body)
        : Effect.andThen(
            OutboundHttp.logUpstreamFailure("AuthZEN PDP", response),
            Effect.fail(
              new AuthZenError({
                reason: "status",
                message: `The PDP answered ${response.status}`,
              }),
            ),
          ),
    ),
  );

const metadataError = (message: string) => new AuthZenError({ reason: "metadata", message });

const discover = (
  metadataUrl: string,
): Effect.Effect<string, AuthZenError, HttpClient.HttpClient> =>
  Effect.gen(function* () {
    const identifier = identifierOf(metadataUrl);
    if (Option.isNone(identifier)) {
      return yield* metadataError(`metadataUrl must be https://<host>${WELL_KNOWN}[/<path>]`);
    }
    const metadata = yield* Effect.flatMap(send(OutboundHttp.getJson(metadataUrl)), (body) =>
      Effect.mapError(
        decodeMetadata(body),
        (cause) =>
          new AuthZenError({ reason: "metadata", message: "Malformed PDP metadata", cause }),
      ),
    );
    // §9.2.3: a document naming another PDP must not be used. An identifier
    // with no path may be spelt with its slash; both insert to the same URL.
    const named = metadata.policy_decision_point;
    const slashed = named === `${identifier.value}/` && new URL(named).pathname === "/";
    if (named !== identifier.value && !slashed) {
      return yield* metadataError("The PDP metadata names another policy decision point");
    }
    const endpoint = metadata.access_evaluation_endpoint;
    // The token goes there.
    if (!Option.exists(parseUrl(endpoint), (url) => url.protocol === "https:")) {
      return yield* metadataError("The PDP's evaluation endpoint is not an https URL");
    }

    return endpoint;
  });

/**
 * A permit decided by an external AuthZEN PDP (Cedar behind Amazon Verified
 * Permissions, OpenFGA, Topaz): it matches when the PDP answers
 * `decision: true`. It fails closed: any fault is an error in the trace, which
 * grants nothing.
 *
 * In a policy set it is an alternative to the other permits. To grant only
 * when the PDP *and* a local rule agree, combine them with `Policy.all`. Like
 * every custom permit it never reaches a system principal. Requests keep to
 * `OutboundHttp`'s limits, and the PDP's metadata is reused for five minutes.
 *
 * @example
 * ```ts
 * import { Redacted } from "effect"
 * import { AuthZen, Policy } from "@thomasfosterau/effect-auth"
 *
 * const pdp = AuthZen.remote({
 *   metadataUrl: "https://pdp.example.com/.well-known/authzen-configuration",
 *   token: Redacted.make("token"),
 * })
 * export const editorsTheirPdpAllows = Policy.all({
 *   id: "editors-remote",
 *   policies: [Policy.role("editor"), pdp],
 * })
 * ```
 *
 * @since 0.20.0
 * @category policies
 */
export const remote = (
  pdp: RemotePdp,
): Policy.CustomPolicy<AuthZenError, HttpClient.HttpClient> => {
  const discovered = Ref.makeUnsafe(Option.none<{ readonly url: string; readonly at: number }>());
  // Concurrent first decisions may each discover: a lock would queue every
  // decision behind one stalled fetch.
  const evaluationEndpoint = Effect.fn("AuthZen.evaluationEndpoint")(function* () {
    const now = yield* Clock.currentTimeMillis;
    const known = yield* Ref.get(discovered);
    if (Option.isSome(known) && now - known.value.at < METADATA_TTL_MS) return known.value.url;
    const url = yield* discover(pdp.metadataUrl);
    yield* Ref.set(discovered, Option.some({ url, at: now }));

    return url;
  });
  const toRequest = pdp.toRequest ?? toEvaluationRequest;
  return Policy.custom({
    id: pdp.id ?? `authzen:${pdp.metadataUrl}`,
    ...definedKeys({ description: pdp.description }),
    predicate: (request, slice) =>
      Effect.gen(function* () {
        const endpoint = yield* evaluationEndpoint();
        const body = yield* send(
          HttpClientRequest.post(endpoint).pipe(
            HttpClientRequest.acceptJson,
            HttpClientRequest.bearerToken(pdp.token),
            HttpClientRequest.bodyJsonUnsafe(toRequest(request, slice)),
          ),
        );
        const { decision } = yield* Effect.mapError(
          decodeDecision(body),
          (cause) =>
            new AuthZenError({
              reason: "response",
              message: "The PDP's answer is no decision",
              cause,
            }),
        );

        return decision;
      }),
  });
};
