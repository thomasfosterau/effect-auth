/**
 * The Effect shell around the pure kernel: principal context, entity-slice
 * resolution and the `Authorizer` service. Services fetch the slice; the
 * decision over it is `Policy.ts`'s pure function, replayable from the
 * `(request, slice)` pair.
 *
 * @module authorizer
 */
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as Effect from "effect/Effect";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Predicate from "effect/Predicate";
import * as Errors from "./Errors.ts";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import * as AuthorizationModel from "./AuthorizationModel.ts";
import * as Policy from "./Policy.ts";
import * as PolicyEvaluator from "./PolicyEvaluator.ts";
import * as PolicyStore from "./PolicyStore.ts";
import * as ReadScope from "./ReadScope.ts";
import { definedKeys } from "./DefinedKeys.ts";
import type { SessionAuthentication } from "./Types.ts";

// ---------------------------------------------------------------------------
// Principal context
// ---------------------------------------------------------------------------

/**
 * The authenticated principal for the current execution, as an entity
 * reference. Provided per-request (e.g. by the HTTP session middleware:
 * `User::"<userId>"`; an API key works the same way). A background job names
 * itself with `System.provide("<name>")`, which provides `System::"<name>"`.
 * `Authorizer.authorize`/`check` read it from context so call sites only
 * name the action and resource.
 */
export class CurrentPrincipal extends Context.Service<CurrentPrincipal, Entity.EntityRef>()(
  "@effect-auth/CurrentPrincipal",
) {
  /** Provide a principal for a scoped effect. */
  static readonly provide =
    (ref: Entity.EntityRef) =>
    <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, Exclude<R, CurrentPrincipal>> =>
      Effect.provideService(effect, CurrentPrincipal, ref);
}

/**
 * What kind of credential resolved {@link CurrentPrincipal}: an interactive
 * session (a human at a keyboard, cookie or bearer session token) versus a
 * machine credential (an API key, a service-to-service bearer token) acting
 * on the principal's behalf.
 *
 * A principal alone answers *who*; this answers *how they got in* — the
 * distinction a policy needs to say "an API key may act as this user, but
 * may not mint another API key" (a credential changes WHO the
 * request is, never WHAT it may do, unless a policy explicitly extends that
 * trust). Kept as its own service rather than folded into the principal
 * entity or the session record: neither a bare `EntityRef` nor a machine
 * credential (which has no `Types.Session`) has a natural place to carry it,
 * and a separate tag lets non-HTTP callers (a worker, a CLI, an RPC handler)
 * provide it without fabricating either.
 */
export type CredentialClass = "interactive" | "machine";

/**
 * Context service carrying the {@link CredentialClass} of the credential that
 * resolved {@link CurrentPrincipal}. Optional: providers that never set it
 * (existing non-HTTP callers, tests) leave policies that don't ask about it
 * unaffected — `Authorizer.authorize`/`check` merge it into the decision's
 * `context.credentialClass` attribute when present, so declarative policies
 * can condition on it (`Condition.attr("context", "credentialClass")`)
 * without every call site restating it by hand.
 */
export class CurrentCredential extends Context.Service<CurrentCredential, CredentialClass>()(
  "@effect-auth/CurrentCredential",
) {
  /** Provide a credential class for a scoped effect. */
  static readonly provide =
    (credentialClass: CredentialClass) =>
    <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, Exclude<R, CurrentCredential>> =>
      Effect.provideService(effect, CurrentCredential, credentialClass);
}

/**
 * When and how the holder of the credential behind {@link CurrentPrincipal}
 * last proved who they are (ADR-0027): the session's `authenticatedAt` and
 * `authenticationMethods`, as `Types.holderAuthentication` reads them.
 * `None` (the default) when no proof is known, and always for a machine
 * credential or an impersonation, whose proof is not the holder's.
 *
 * The session middlewares and `SessionContext.authenticatedLayer` provide it
 * beside {@link CurrentCredential}. `Authorizer.authorize` / `check` merge it
 * into the decision's context as {@link AUTHENTICATION_CONTEXT_KEYS}, so a
 * declarative policy can ask how and when the caller proved who they are.
 *
 * @since 0.13.0
 * @category principal context
 */
export const CurrentAuthentication: Context.Reference<Option.Option<SessionAuthentication>> =
  Context.Reference<Option.Option<SessionAuthentication>>("@effect-auth/CurrentAuthentication", {
    defaultValue: Option.none,
  });

/**
 * The context attributes `Authorizer` fills from {@link CurrentAuthentication}:
 *
 * - `authenticationMethods`: the methods of the last proof (`"password"`,
 *   `"passkey"`, `"totp"`, …), a string array;
 * - `authenticatedAt`: when it happened, in epoch milliseconds;
 * - `authenticationAge`: milliseconds since then, read from the `Clock` when
 *   the request is built, so a stored policy can say "within 15 minutes"
 *   (`context.authenticationAge <= 900000`).
 *
 * They are the authorizer's alone: a call site's `context` cannot set them,
 * and with no proof they are absent, so a permit that reads one errors and
 * grants nothing.
 *
 * @since 0.13.0
 * @category principal context
 */
export const AUTHENTICATION_CONTEXT_KEYS: ReadonlyArray<string> = [
  "authenticationMethods",
  "authenticatedAt",
  "authenticationAge",
];

/**
 * Provide {@link CurrentAuthentication} for a scoped effect.
 *
 * @since 0.13.0
 * @category principal context
 */
export const provideAuthentication =
  (authentication: Option.Option<SessionAuthentication>) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
    Effect.provideService(effect, CurrentAuthentication, authentication);

const authenticationContext = (
  authentication: Option.Option<SessionAuthentication>,
  now: number,
): Readonly<Record<string, Entity.AttributeValue>> =>
  Option.match(authentication, {
    onNone: () => ({}),
    onSome: ({ at, methods }) => ({
      authenticationMethods: [...methods],
      authenticatedAt: at,
      authenticationAge: Math.max(0, now - at),
    }),
  });

// ---------------------------------------------------------------------------
// Slice resolution
// ---------------------------------------------------------------------------

/**
 * Resolves entities for authorization slices. Implementations MUST return,
 * for each requested reference they know, the entity **and its transitive
 * ancestors** (parents' entities, recursively) — hierarchy (`in`) checks
 * only see parents that made it into the slice. References the resolver
 * does not know are simply omitted (unknown entities have no attributes and
 * no parents).
 */
export class EntityResolver extends Context.Service<
  EntityResolver,
  {
    readonly resolve: (
      refs: ReadonlyArray<Entity.EntityRef>,
    ) => Effect.Effect<ReadonlyArray<Entity.Entity>, Errors.AuthError>;
  }
>()("@effect-auth/EntityResolver") {}

/**
 * An {@link EntityResolver} over a fixed entity collection (tests,
 * config-defined hierarchies). Returns the requested entities plus their
 * transitive ancestors, per the contract.
 */
export const memoryEntityResolver = (
  entities: ReadonlyArray<Entity.Entity>,
): typeof EntityResolver.Service => {
  const byKey = HashMap.fromIterable(
    entities.map((entity) => [Entity.refKey(entity.ref), entity] as const),
  );
  return {
    resolve: (refs) =>
      Effect.sync(() => {
        const seen = MutableHashSet.empty<string>();
        // Depth-first over a stack of pending refs: each step pops one ref and
        // emits its entity the first time it is found, queueing its parents.
        const steps = Array.unfold([...refs], (queue) =>
          Option.map(
            Option.fromUndefinedOr(queue.pop()),
            (ref): readonly [Option.Option<Entity.Entity>, Array<Entity.EntityRef>] => {
              const key = Entity.refKey(ref);
              if (MutableHashSet.has(seen, key)) return [Option.none(), queue];
              const found = HashMap.get(byKey, key);
              if (Option.isNone(found)) return [Option.none(), queue];
              MutableHashSet.add(seen, key);
              queue.push(...found.value.parents);
              return [found, queue];
            },
          ),
        );
        return Array.getSomes(steps);
      }),
  };
};

const operandRefs = (operand: Condition.Operand): ReadonlyArray<Entity.EntityRef> =>
  Predicate.isTagged(operand, "Lit") && Entity.isEntityValue(operand.value)
    ? [operand.value.__entity]
    : [];

const conditionRefs = (condition: Condition.Condition): ReadonlyArray<Entity.EntityRef> =>
  Match.valueTags(condition, {
    And: ({ conditions }) => Array.flatMap(conditions, conditionRefs),
    Or: ({ conditions }) => Array.flatMap(conditions, conditionRefs),
    Not: (not) => conditionRefs(not.condition),
    Eq: ({ left, right }) => [...operandRefs(left), ...operandRefs(right)],
    Compare: ({ left, right }) => [...operandRefs(left), ...operandRefs(right)],
    In: ({ left, right }) => [...operandRefs(left), ...operandRefs(right)],
    Contains: ({ collection, value }) => [...operandRefs(collection), ...operandRefs(value)],
    ContainsAll: ({ collection, values }) => [...operandRefs(collection), ...operandRefs(values)],
    ContainsAny: ({ collection, values }) => [...operandRefs(collection), ...operandRefs(values)],
    Has: (): ReadonlyArray<Entity.EntityRef> => [],
  });

/**
 * The references a decision needs resolved: the request's principal, action
 * and resource, plus every entity a declarative policy names in its scopes
 * or condition literals (custom policies receive the same slice but resolve
 * anything else themselves). Ancestors come from the resolver contract.
 */
export const requestRefs = <E, R>(
  policies: ReadonlyArray<Policy.Policy<E, R>>,
  request: Policy.PolicyRequest,
): ReadonlyArray<Entity.EntityRef> => {
  const refs: ReadonlyArray<Entity.EntityRef> = [
    request.principal,
    request.action,
    request.resource,
    ...Array.flatMap(Policy.declarativePolicies(policies), (policy) => [
      ...Array.filterMap([policy.principal, policy.action, policy.resource], (scope) =>
        Predicate.isTagged(scope, "eq") || Predicate.isTagged(scope, "in")
          ? Result.succeed(scope.ref)
          : Result.failVoid,
      ),
      ...(policy.when !== undefined ? conditionRefs(policy.when) : []),
    ]),
  ];
  const seen = MutableHashSet.empty<string>();
  return refs.filter((ref) => {
    const key = Entity.refKey(ref);
    if (MutableHashSet.has(seen, key)) return false;
    MutableHashSet.add(seen, key);
    return true;
  });
};

// ---------------------------------------------------------------------------
// The Authorizer service
// ---------------------------------------------------------------------------

/** The action/resource pair a call site names; the principal comes from context. */
export interface AuthorizeInput {
  readonly action: Entity.EntityRef | string;
  readonly resource: Entity.EntityRef;
  readonly context?: Readonly<Record<string, Entity.AttributeValue>>;
}

const toActionRef = (action: Entity.EntityRef | string): Entity.EntityRef =>
  Predicate.isString(action) ? Entity.ref("Action", action) : action;

/**
 * The context keys `DualAuthorization` sets on the decisions about a held
 * request. {@link requestForCurrent} drops them from a call site's context,
 * so only a held request's approvals can satisfy a policy that reads them.
 *
 * @since 0.13.0
 */
export const DUAL_AUTHORIZATION_CONTEXT_KEYS = [
  "dualAuthorizationRequest",
  "requester",
  "requestedAction",
  "approvers",
  "approvals",
  "approvalCount",
] as const;

/**
 * The {@link Policy.PolicyRequest} every kernel entry point that decides for
 * the {@link CurrentPrincipal} asks: `Authorizer.authorize` / `check` and the
 * `protectedField` schema guard (`Protected.ts`) build it here, so both see
 * the same principal, action, resource and context. The resource defaults to
 * the principal itself. `CurrentCredential`, when present, is authoritative
 * over a caller's own `context.credentialClass`: it is spread last, so a call
 * site cannot spoof its credential class. The
 * {@link AUTHENTICATION_CONTEXT_KEYS} come only from
 * {@link CurrentAuthentication}: a call site's own are dropped. The
 * {@link DUAL_AUTHORIZATION_CONTEXT_KEYS} are dropped too, so a call site
 * cannot claim approvals it does not hold.
 *
 * @internal
 */
export const requestForCurrent = (input: {
  readonly action: Entity.EntityRef | string;
  readonly resource?: Entity.EntityRef;
  readonly context?: Readonly<Record<string, Entity.AttributeValue>>;
}): Effect.Effect<Policy.PolicyRequest, never, CurrentPrincipal> =>
  Effect.gen(function* () {
    const principal = yield* CurrentPrincipal;
    const credentialClass = yield* Effect.serviceOption(CurrentCredential);
    const authentication = yield* CurrentAuthentication;
    const now = yield* Clock.currentTimeMillis;

    return Policy.request({
      principal,
      action: toActionRef(input.action),
      resource: input.resource ?? principal,
      context: {
        ...Record.filter(
          input.context ?? {},
          (_, key) =>
            !AUTHENTICATION_CONTEXT_KEYS.includes(key) &&
            !Array.contains(DUAL_AUTHORIZATION_CONTEXT_KEYS, key),
        ),
        ...definedKeys({
          credentialClass: Option.getOrUndefined(credentialClass),
        }),
        ...authenticationContext(authentication, now),
      },
    });
  });

/**
 * The audit record of a system principal's decision. A background job has no
 * request or session to log against, so its decisions are logged here, always,
 * with the principal's name and the policies that determined the outcome:
 * allows at info, denies at warning. Human decisions are not logged by this
 * module; the HTTP authorization middleware logs its own.
 *
 * Every kernel entry point that decides for a {@link CurrentPrincipal} calls
 * it: `Authorizer` here, and the `protectedField` schema guard
 * (`Protected.ts`), which passes `"resolver-error"` as the reason when its
 * slice could not be resolved and it denied without deciding. A no-op for any
 * principal that is not a system principal.
 *
 * @internal
 */
export const auditSystemDecision = (
  request: Policy.PolicyRequest,
  outcome: {
    readonly allowed: boolean;
    readonly reason: Policy.Decision["reason"] | "resolver-error";
    readonly determining: ReadonlyArray<Policy.PolicyOutcome>;
  },
): Effect.Effect<void> => {
  if (request.principal.type !== Entity.systemType) return Effect.void;
  const fields = {
    principal: Entity.formatRef(request.principal),
    action: Entity.formatRef(request.action),
    resource: Entity.formatRef(request.resource),
    allowed: outcome.allowed,
    reason: outcome.reason,
    policies: outcome.determining.map((determining) => determining.policyId),
  };
  return outcome.allowed
    ? Effect.logInfo("authorization.decision", fields)
    : Effect.logWarning("authorization.decision", fields);
};

/**
 * Configuration for {@link Authorizer.layer}.
 */
export interface AuthorizerConfig<E = unknown, R = never> {
  /**
   * The static policy set every decision is made against. What a custom policy
   * requires (`R`) becomes a requirement of the layer.
   */
  readonly policies: ReadonlyArray<Policy.Policy<E, R>>;
  /**
   * Optional declared model. When present: declarative policies are
   * validated at layer construction (a layer build failure beats a policy
   * that can never match — or a forbid that always denies), and the model's
   * action entities are merged into every slice so action groups work.
   */
  readonly model?: AuthorizationModel.Model;
  /**
   * Read stored policies (a `PolicyStore`'s {@link effectivePolicies},
   * including instantiated template links) into every decision, on top of
   * the static `policies`. When a `PolicyStore` is in context at layer
   * construction this defaults to `true`; pass `false` to ignore it.
   * Stored policies are fetched per decision (edits apply immediately) and
   * are NOT validated against `model` at decision time — validate on write
   * with `AuthorizationModel.validatePolicies` / `validateTemplates`.
   */
  readonly useStore?: boolean;
  /**
   * Called with every decision `decideRequest` reaches (and so every
   * `authorize` and `check`), after the decision and before it is acted on,
   * so denials can be audited without wrapping each call. It cannot change
   * the decision; a failure inside it is the caller's to handle, so keep it
   * infallible. `auditAuthorizationDecision` (`./Plugins`) logs denials as
   * the OWASP `authz_fail` event. A decision that fails to resolve
   * (`AuthError`) is not reported.
   *
   * @since 0.13.0
   */
  readonly onDecision?: (
    request: Policy.PolicyRequest,
    decision: Policy.Decision,
  ) => Effect.Effect<void>;
}

/**
 * Fails `Authorizer.layer` when its policies do not validate against the
 * model: a configuration error, raised while the layer is built.
 */
export class PolicyValidationError extends Schema.TaggedError<
  PolicyValidationError,
  { readonly brand: unique symbol }
>()("PolicyValidationError", {
  message: Schema.String,
}) {}

/** What a decision may take besides the request. */
export interface DecideOptions {
  /**
   * Attributes the caller asserts about the request's entities, beneath what
   * the `EntityResolver` answers: a resolved attribute always wins, and the
   * parents given here are ignored, so an assertion never adds an entity to a
   * role or group. Pass only attributes the caller is trusted to state.
   */
  readonly supplied?: ReadonlyArray<Entity.Entity>;
}

/** `resolved` with each supplied entity's attributes beneath the resolved ones. */
const withSupplied = (
  resolved: ReadonlyArray<Entity.Entity>,
  supplied: ReadonlyArray<Entity.Entity> = [],
): Entity.EntitySlice =>
  Array.reduce(supplied, Entity.slice(resolved), (slice, { ref, attributes }) => {
    const known = Entity.getEntity(slice, ref);
    const merged = Entity.entity(ref, {
      attributes: {
        ...attributes,
        ...Option.match(known, { onNone: () => ({}), onSome: (found) => found.attributes }),
      },
      parents: Option.match(known, { onNone: () => [], onSome: (found) => found.parents }),
    });
    return { entities: HashMap.set(slice.entities, Entity.refKey(ref), merged) };
  });

/**
 * The authorization service: decides, checks and enforces requests against the configured policies (plus a `PolicyStore`'s, when one is in context).
 *
 * `check` returns a boolean; `authorize` fails with `AuthorizationDeniedError` carrying the decision trace. Build it with {@link Authorizer.layer}, or `Rbac.layer` for role-based policies.
 */
export class Authorizer extends Context.Service<
  Authorizer,
  {
    /** Decide a fully explicit request. Never fails: errors land in the trace. */
    readonly decideRequest: (
      request: Policy.PolicyRequest,
      options?: DecideOptions,
    ) => Effect.Effect<Policy.Decision, Errors.AuthError>;

    /**
     * Compile the effective policies, stored ones included, into the scope of
     * resources `request.principal` may perform `request.action` on
     * (`ReadScope.compile`). `Inexact` when a custom policy is configured,
     * since its predicate cannot be compiled.
     *
     * @since 0.20.0
     */
    readonly readScope: (
      binding: ReadScope.Binding,
      request: Omit<ReadScope.ScopeRequest, "slice">,
      options?: DecideOptions,
    ) => Effect.Effect<ReadScope.Compiled, Errors.AuthError>;

    /**
     * Decide for the {@link CurrentPrincipal}, failing with
     * `AuthorizationDeniedError` (carrying the trace) on deny.
     */
    readonly authorize: (
      input: AuthorizeInput,
    ) => Effect.Effect<
      Policy.Decision,
      Policy.AuthorizationDeniedError | Errors.AuthError,
      CurrentPrincipal
    >;

    /** Boolean form of {@link authorize} (never fails on deny). */
    readonly check: (
      input: AuthorizeInput,
    ) => Effect.Effect<boolean, Errors.AuthError, CurrentPrincipal>;
  }
>()("@effect-auth/Authorizer") {
  /**
   * Construct a Layer providing this service. Requires an `EntityResolver`
   * when one is in context; without one, decisions run over the model's
   * action entities alone (pure-context/ownerless policies still work). A
   * `PolicyEvaluator` in context decides the declarative policies in place of
   * the kernel.
   */
  static readonly layer = <E = unknown, R = never>(config: AuthorizerConfig<E, R>) =>
    Layer.effect(Authorizer, make(config));
}

const make = <E = unknown, R = never>(
  config: AuthorizerConfig<E, R>,
): Effect.Effect<typeof Authorizer.Service, PolicyValidationError, R> =>
  Effect.gen(function* () {
    const services = yield* Effect.context<R>();
    const resolver = yield* Effect.serviceOption(EntityResolver);
    const store = yield* Effect.serviceOption(PolicyStore.PolicyStore);
    const evaluator = yield* Effect.serviceOption(PolicyEvaluator.PolicyEvaluator);
    const useStore = (config.useStore ?? true) && Option.isSome(store);
    const modelEntities =
      config.model !== undefined ? AuthorizationModel.actionEntities(config.model) : [];

    if (config.model !== undefined) {
      const declarative = Policy.declarativePolicies(config.policies);
      const issues = AuthorizationModel.validatePolicies(config.model, declarative);
      if (Array.isReadonlyArrayNonEmpty(issues)) {
        return yield* new PolicyValidationError({
          message: `Policy validation failed: ${issues
            .map((issue) => `[${issue.policyId}] ${issue.message}`)
            .join("; ")}`,
        });
      }
    }

    // Stored policies (template links included) are fetched per decision so
    // edits apply immediately; static policies are appended after them.
    const allPolicies = (): Effect.Effect<ReadonlyArray<Policy.Policy<E, R>>, Errors.AuthError> =>
      useStore && Option.isSome(store)
        ? Effect.map(PolicyStore.effectivePolicies(store.value), (stored) => [
            ...stored,
            ...config.policies,
          ])
        : Effect.succeed(config.policies);

    const sliceFor = (
      policies: ReadonlyArray<Policy.Policy<E, R>>,
      request: Policy.PolicyRequest,
      options?: DecideOptions,
    ): Effect.Effect<Entity.EntitySlice, Errors.AuthError> =>
      Option.isSome(resolver)
        ? resolver.value
            .resolve(requestRefs(policies, request))
            .pipe(
              Effect.map((resolved) =>
                withSupplied([...modelEntities, ...resolved], options?.supplied),
              ),
            )
        : Effect.succeed(withSupplied(modelEntities, options?.supplied));

    const decideRequest = Effect.fn("Authorizer.decideRequest")(function* (
      request: Policy.PolicyRequest,
      options?: DecideOptions,
    ) {
      const policies = yield* allPolicies();
      const slice = yield* sliceFor(policies, request, options);
      // The layer's services sit beneath the call's own, so a custom policy
      // still sees the current request's context.
      const decision = yield* PolicyEvaluator.decide(evaluator, policies, request, slice).pipe(
        Effect.updateContext((current: Context.Context<never>) => Context.merge(services, current)),
      );
      yield* auditSystemDecision(request, decision);
      if (config.onDecision !== undefined) yield* config.onDecision(request, decision);

      return decision;
    });

    return {
      decideRequest,

      readScope: Effect.fn("Authorizer.readScope")(function* (
        binding: ReadScope.Binding,
        request: Omit<ReadScope.ScopeRequest, "slice">,
        options?: DecideOptions,
      ) {
        const policies = yield* allPolicies();
        const custom = policies.filter((policy) => Predicate.isTagged(policy, "CustomPolicy"));
        if (Array.isReadonlyArrayNonEmpty(custom)) {
          return {
            _tag: "Inexact" as const,
            reasons: Array.map(custom, ({ id }) => `policy ${id}: a custom policy`),
          };
        }
        // The resource is unbound: the principal stands in for it, so only the
        // principal's side and what the policies name is resolved.
        const slice = yield* sliceFor(
          policies,
          Policy.request({ ...request, resource: request.principal }),
          options,
        );

        return ReadScope.compile(Policy.declarativePolicies(policies), binding, {
          ...request,
          slice,
        });
      }),

      authorize: Effect.fn("Authorizer.authorize")(function* (input: AuthorizeInput) {
        const request = yield* requestForCurrent(input);
        const decision = yield* decideRequest(request);
        if (!decision.allowed) {
          return yield* new Policy.AuthorizationDeniedError({
            message: `Authorization denied: ${Entity.formatRef(request.principal)} may not ${Entity.formatRef(request.action)} on ${Entity.formatRef(request.resource)} (${decision.reason})`,
            request,
            decision,
          });
        }

        return decision;
      }),

      check: Effect.fn("Authorizer.check")(function* (input: AuthorizeInput) {
        const request = yield* requestForCurrent(input);
        const decision = yield* decideRequest(request);

        return decision.allowed;
      }),
    };
  });
