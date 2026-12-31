/**
 * The policy kernel: declarative and custom `Policy` values, the pure decision
 * procedure and the `enforce` / `check` entry points. Default deny, forbid
 * overrides permit, order does not matter, and errors fail closed both ways: an
 * erroring permit cannot grant and an erroring forbid denies.
 *
 * @module policy
 */
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import type * as Ladder from "./Ladder.ts";
import { type PermissionRef } from "./Permission.ts";
import { definedKeys } from "./DefinedKeys.ts";

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/**
 * The question being decided, Cedar's PARC shape: may `principal` perform
 * `action` on `resource`, given `context`?
 */
export const PolicyRequest = Schema.Struct({
  principal: Entity.EntityRef,
  action: Entity.EntityRef,
  resource: Entity.EntityRef,
  context: Schema.Record(Schema.String, Entity.AttributeValue),
});
export type PolicyRequest = typeof PolicyRequest.Type;

/** Construct a {@link PolicyRequest}; `context` defaults to empty. */
export const request = (input: {
  readonly principal: Entity.EntityRef;
  readonly action: Entity.EntityRef;
  readonly resource: Entity.EntityRef;
  readonly context?: Readonly<Record<string, Entity.AttributeValue>>;
}): PolicyRequest => ({
  principal: input.principal,
  action: input.action,
  resource: input.resource,
  context: input.context ?? {},
});

// ---------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------

/**
 * A PARC scope: which principals / actions / resources a policy applies to.
 * `any` matches everything; `eq` one entity; `in` an entity and its
 * transitive descendants (hierarchy membership, reflexive); `is` every
 * entity of a type.
 *
 * One exception, in a permit's principal position: a system principal
 * (`System::"<name>"`) is matched only by a scope that names the `System` type,
 * so `any`, `is("User")` and `in(Role::"…")` do not reach it (see the module
 * docs).
 */
export const Scope = Schema.Union([
  Schema.TaggedStruct("any", {}),
  Schema.TaggedStruct("eq", { ref: Entity.EntityRef }),
  Schema.TaggedStruct("in", { ref: Entity.EntityRef }),
  Schema.TaggedStruct("is", { entityType: Schema.String }),
]);
export type Scope = typeof Scope.Type;

/** Scope constructors. */
export const any: Scope = { _tag: "any" };
/** Scope matching exactly the referenced entity. */
export const eq = (ref: Entity.EntityRef): Scope => ({ _tag: "eq", ref });
/** Scope matching the referenced entity or any of its descendants in the entity slice. */
export const inScope = (ref: Entity.EntityRef): Scope => ({ _tag: "in", ref });
/** Scope matching any entity of the given type. */
export const isType = (entityType: string): Scope => ({ _tag: "is", entityType });

/**
 * Whether a principal scope names system principals: an `eq`/`in` scope on a
 * `System::"…"` reference, or `is("System")`. Only such a scope lets a permit
 * reach a system principal.
 */
const namesSystem = (scope: Scope): boolean =>
  Match.valueTags(scope, {
    any: () => false,
    eq: ({ ref }) => ref.type === Entity.systemType,
    in: ({ ref }) => ref.type === Entity.systemType,
    is: ({ entityType }) => entityType === Entity.systemType,
  });

/**
 * Whether a permit is barred from a request's principal: the principal is a
 * system principal and the permit cannot name it (a custom permit, or a
 * declarative one whose principal scope does not name `System`). The single
 * place the kernel keeps system principals default-deny under unscoped permits.
 */
const permitBarredFromSystem = (principal: Entity.EntityRef, principalScope?: Scope): boolean =>
  principal.type === Entity.systemType &&
  (principalScope === undefined || !namesSystem(principalScope));

const scopeMatches = (slice: Entity.EntitySlice, scope: Scope, ref: Entity.EntityRef): boolean =>
  Match.valueTags(scope, {
    any: () => true,
    eq: (scoped) => Entity.refEquals(scoped.ref, ref),
    in: (scoped) => Entity.entityIn(slice, ref, scoped.ref),
    // An empty type names no entity: no type scope matches it.
    is: (scoped) => Entity.namesEntity(ref) && ref.type === scoped.entityType,
  });

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/** Whether a policy grants (`permit`) or overridingly revokes (`forbid`). */
export const PolicyEffect = Schema.Literals(["permit", "forbid"]);
export type PolicyEffect = typeof PolicyEffect.Type;

/**
 * The declarative subset: pure data, Schema-validated. This same shape is
 * the body of the stored policy document format (`PolicyStore`).
 */
export const DeclarativePolicy = Schema.TaggedStruct("DeclarativePolicy", {
  id: Schema.String,
  effect: PolicyEffect,
  principal: Scope,
  action: Scope,
  resource: Scope,
  when: Schema.optional(Condition.Condition),
  description: Schema.optional(Schema.String),
});
export type DeclarativePolicy = typeof DeclarativePolicy.Type;

/**
 * The escape hatch: an arbitrary Effect predicate deciding whether this
 * policy matches the request. A failure is recorded as an error outcome and
 * treated fail-closed. Not storable; `E`/`R` surface in `Policy<E, R>`.
 */
export interface CustomPolicy<E = never, R = never> {
  readonly _tag: "CustomPolicy";
  readonly id: string;
  readonly effect: PolicyEffect;
  readonly description?: string;
  readonly predicate: (
    request: PolicyRequest,
    slice: Entity.EntitySlice,
  ) => Effect.Effect<boolean, E, R>;
  /**
   * The declarative policies the predicate evaluates ({@link all}'s), so the
   * `Authorizer` validates them and resolves the entities they name.
   *
   * @since 0.20.0
   */
  readonly declarative?: ReadonlyArray<DeclarativePolicy>;
}

/** A policy value: declarative data, or an opaque custom predicate. */
export type Policy<E = never, R = never> = DeclarativePolicy | CustomPolicy<E, R>;

/** Options shared by the declarative policy constructors. */
export interface MakeOptions {
  readonly id: string;
  readonly principal?: Scope;
  readonly action?: Scope;
  readonly resource?: Scope;
  readonly when?: Condition.Condition;
  readonly description?: string;
}

const makeDeclarative = (effect: PolicyEffect, options: MakeOptions): DeclarativePolicy => ({
  _tag: "DeclarativePolicy",
  id: options.id,
  effect,
  principal: options.principal ?? any,
  action: options.action ?? any,
  resource: options.resource ?? any,
  ...definedKeys({ when: options.when, description: options.description }),
});

/**
 * Build a declarative permit policy (scopes default to `any`). A permit whose
 * principal scope is `any` does not reach a system principal: name it with
 * `System.grant`, `eq(System.ref(…))`, `inScope(System.ref(…))` or
 * `isType("System")`.
 */
export const permit = (options: MakeOptions): DeclarativePolicy =>
  makeDeclarative("permit", options);

/** Build a declarative forbid policy (scopes default to `any`). */
export const forbid = (options: MakeOptions): DeclarativePolicy =>
  makeDeclarative("forbid", options);

/**
 * Build a custom (opaque) policy from an arbitrary Effect predicate. The
 * predicate decides whether the policy *matches* the request; `effect`
 * (default `"permit"`) decides what a match means. A custom permit never
 * reaches a system principal (the kernel cannot see whether its predicate
 * names one); grant a system principal with a declarative `System.grant`.
 */
export const custom = <E = never, R = never>(options: {
  readonly id: string;
  readonly effect?: PolicyEffect;
  readonly description?: string;
  readonly predicate: (
    request: PolicyRequest,
    slice: Entity.EntitySlice,
  ) => Effect.Effect<boolean, E, R>;
}): CustomPolicy<E, R> => ({
  _tag: "CustomPolicy",
  id: options.id,
  effect: options.effect ?? "permit",
  ...definedKeys({ description: options.description }),
  predicate: options.predicate,
});

/**
 * Bridge from the flat `PermissionRef` world: a permit for action
 * `Action::"<action>"` on resources of type `<resource>`. `"*"` wildcards
 * map to `any` scopes, so existing admin/API-key grants translate directly.
 * The principal scope is `any`, which does not reach a system principal, so
 * even `{ action: "*", resource: "*" }` grants a system principal nothing.
 */
export const permission = (
  ref: PermissionRef,
  options?: { readonly id?: string },
): DeclarativePolicy =>
  permit({
    id: options?.id ?? `permission:${ref.resource}:${ref.action}`,
    action: ref.action === "*" ? any : eq(Entity.ref("Action", ref.action)),
    resource: ref.resource === "*" ? any : isType(ref.resource),
  });

/**
 * RBAC as hierarchy: a permit for principals in `Role::"<roleId>"`,
 * optionally narrowed to an action/resource scope. It never reaches a system
 * principal: roles are for users (see `System`).
 */
export const role = (
  roleId: string,
  options?: Omit<MakeOptions, "id" | "principal"> & { readonly id?: string },
): DeclarativePolicy =>
  permit({
    id: options?.id ?? `role:${roleId}`,
    principal: inScope(Entity.ref("Role", roleId)),
    ...definedKeys({
      action: options?.action,
      resource: options?.resource,
      when: options?.when,
      description: options?.description,
    }),
  });

/**
 * A permit for one named action (`Action::"<actionId>"`), optionally
 * narrowed further. The principal scope defaults to `any`, which does not
 * reach a system principal.
 */
export const action = (
  actionId: string,
  options?: Omit<MakeOptions, "id" | "action"> & { readonly id?: string },
): DeclarativePolicy =>
  permit({
    id: options?.id ?? `action:${actionId}`,
    action: eq(Entity.ref("Action", actionId)),
    ...definedKeys({
      principal: options?.principal,
      resource: options?.resource,
      when: options?.when,
      description: options?.description,
    }),
  });

/**
 * The declarative condition "the principal holds `min` or a more privileged
 * rung of `ladder`": `principal.<roleAttribute>` is one of
 * `ladder.atOrAbove(min)`.
 *
 * Written as array membership over the rungs rather than as a numeric
 * comparison on a rank, so the condition needs no rank attribute on the
 * principal and inherits the ladder's fail-closed posture from the kernel's
 * own: a role string off the ladder is simply not a member, and a principal
 * with no role attribute (anonymous, or an entity the resolver did not know)
 * is an evaluation error, which the decision treats fail-closed.
 *
 * @since 0.1.0
 * @category conditions
 */
export const roleAtLeastCondition = <Rung extends string>(
  ladder: Ladder.Ladder<Rung>,
  min: NoInfer<Rung> | Ladder.Axis<NoInfer<Rung>>,
  options?: { readonly roleAttribute?: string },
): Condition.Condition =>
  Condition.contains(
    Condition.lit([...ladder.atOrAbove(min)]),
    Condition.attr("principal", options?.roleAttribute ?? "role"),
  );

/**
 * The ordered-ladder bridge into the kernel: a permit for every principal
 * holding `min` (a rung, or a named axis) or a more privileged rung,
 * optionally narrowed to an action/resource scope. The principal scope
 * defaults to `any`, which does not reach a system principal, whatever `role`
 * attribute the resolver gives it.
 *
 * Because it is an ordinary declarative policy, a ladder comparison is
 * storable in a `PolicyStore` and validated against an `AuthorizationModel`
 * like any other — declare the principal type's `role` attribute in the model
 * and scope the policy to that type (`principal: Policy.isType("User")`) for
 * the attribute to be checked. The zero-IO gates in `Guard.ts` decide the
 * same question from the same `ladder.atOrAbove(min)` set without a slice.
 *
 * @since 0.1.0
 * @category constructors
 */
export const roleAtLeast = <Rung extends string>(
  ladder: Ladder.Ladder<Rung>,
  min: NoInfer<Rung> | Ladder.Axis<NoInfer<Rung>>,
  options?: Omit<MakeOptions, "id"> & {
    readonly id?: string;
    /** The principal attribute holding the rung. Defaults to `"role"`. */
    readonly roleAttribute?: string;
  },
): DeclarativePolicy => {
  const ladderCondition = roleAtLeastCondition(ladder, min, options);
  const name = Predicate.isString(min) ? min : min.name;
  return permit({
    id: options?.id ?? `ladder:${name}`,
    ...definedKeys({
      principal: options?.principal,
      action: options?.action,
      resource: options?.resource,
    }),
    when:
      options?.when === undefined ? ladderCondition : Condition.and(ladderCondition, options.when),
    ...definedKeys({ description: options?.description }),
  });
};

/** Add (AND) a condition onto a declarative policy's `when` clause. */
export const when = (
  policy: DeclarativePolicy,
  condition: Condition.Condition,
): DeclarativePolicy => ({
  ...policy,
  when: policy.when === undefined ? condition : Condition.and(policy.when, condition),
});

// ---------------------------------------------------------------------------
// Decisions and traces
// ---------------------------------------------------------------------------

/** How one policy evaluated against the request. */
export interface PolicyOutcome {
  readonly policyId: string;
  readonly effect: PolicyEffect;
  readonly result: "matched" | "not-matched" | "error";
  readonly error?: string;
}

/**
 * The full decision: `allowed`, why (`reason`), the policies that determined
 * it, and every policy's outcome (the trace fed to audit hooks and spans).
 *
 * `"invalid-request"` is a request that names an entity with an empty id or
 * type (principal, action or resource): it is denied before any policy is
 * evaluated, so `determining` and `outcomes` are empty.
 */
export interface Decision {
  readonly allowed: boolean;
  readonly reason: "forbid" | "permit" | "default-deny" | "invalid-request";
  readonly determining: ReadonlyArray<PolicyOutcome>;
  readonly outcomes: ReadonlyArray<PolicyOutcome>;
}

/** Raised by {@link enforce} when the decision is a deny. */
export class AuthorizationDeniedError extends Schema.TaggedError<
  AuthorizationDeniedError,
  { readonly brand: unique symbol }
>()("AuthorizationDeniedError", {
  message: Schema.String,
  // Carried as decided, not re-checked: an invalid request (an empty entity
  // id or type) is denied too, and `PolicyRequest` would refuse it.
  request: Schema.declare((input): input is PolicyRequest => Predicate.isObject(input)),
  decision: Schema.declare((input): input is Decision => Predicate.isObject(input)),
}) {}

const combineOutcomes = (outcomes: ReadonlyArray<PolicyOutcome>): Decision => {
  // Fail-closed both ways: an errored forbid denies; an errored permit
  // cannot grant (it is simply not a determining permit).
  const denying = outcomes.filter(
    (outcome) =>
      outcome.effect === "forbid" && (outcome.result === "matched" || outcome.result === "error"),
  );
  if (Array.isReadonlyArrayNonEmpty(denying)) {
    return { allowed: false, reason: "forbid", determining: denying, outcomes };
  }
  const permitting = outcomes.filter(
    (outcome) => outcome.effect === "permit" && outcome.result === "matched",
  );
  if (Array.isReadonlyArrayNonEmpty(permitting)) {
    return { allowed: true, reason: "permit", determining: permitting, outcomes };
  }
  return { allowed: false, reason: "default-deny", determining: [], outcomes };
};

/**
 * Whether a request names only entities: no empty id or type in its
 * principal, action or resource. A request that does not is refused outright,
 * so an empty id or type can never stand in for "no user" and
 * still match type-scoped policies.
 */
export const isWellFormed = (req: PolicyRequest): boolean =>
  Entity.namesEntity(req.principal) &&
  Entity.namesEntity(req.action) &&
  Entity.namesEntity(req.resource);

const invalidRequest: Decision = {
  allowed: false,
  reason: "invalid-request",
  determining: [],
  outcomes: [],
};

const evaluateDeclarative = (
  slice: Entity.EntitySlice,
  req: PolicyRequest,
  policy: DeclarativePolicy,
): PolicyOutcome => {
  const barred =
    policy.effect === "permit" && permitBarredFromSystem(req.principal, policy.principal);
  const applies =
    !barred &&
    scopeMatches(slice, policy.principal, req.principal) &&
    scopeMatches(slice, policy.action, req.action) &&
    scopeMatches(slice, policy.resource, req.resource);
  if (!applies) {
    return { policyId: policy.id, effect: policy.effect, result: "not-matched" };
  }
  if (policy.when === undefined) {
    return { policyId: policy.id, effect: policy.effect, result: "matched" };
  }
  const evaluated = Condition.evaluate(slice, req, policy.when);
  if (!evaluated.ok) {
    return {
      policyId: policy.id,
      effect: policy.effect,
      result: "error",
      error: evaluated.error.message,
    };
  }
  return {
    policyId: policy.id,
    effect: policy.effect,
    result: evaluated.value ? "matched" : "not-matched",
  };
};

/**
 * The pure decision procedure over declarative policies: deterministic,
 * total, order-independent, replayable from a logged slice + request. A
 * request that is not {@link isWellFormed} is denied with reason
 * `"invalid-request"`.
 */
export const decidePure = (
  policies: ReadonlyArray<DeclarativePolicy>,
  req: PolicyRequest,
  slice: Entity.EntitySlice = Entity.emptySlice,
): Decision =>
  isWellFormed(req)
    ? combineOutcomes(policies.map((policy) => evaluateDeclarative(slice, req, policy)))
    : invalidRequest;

/**
 * Decide over a mixed policy set (declarative + custom). Custom predicate
 * failures never escape: they become `error` outcomes, treated fail-closed
 * by {@link Decision} combination. Only the custom policies' requirements
 * (`R`) remain. A custom permit is `not-matched` for a system principal
 * without running its predicate, which the kernel cannot see into; a custom forbid runs
 * as usual. A request that is not {@link isWellFormed} is denied with reason
 * `"invalid-request"`, and no predicate runs.
 */
export const decide = <E, R>(
  policies: ReadonlyArray<Policy<E, R>>,
  req: PolicyRequest,
  slice: Entity.EntitySlice = Entity.emptySlice,
): Effect.Effect<Decision, never, R> =>
  isWellFormed(req) ? decideWellFormed(policies, req, slice) : Effect.succeed(invalidRequest);

const decideWellFormed = <E, R>(
  policies: ReadonlyArray<Policy<E, R>>,
  req: PolicyRequest,
  slice: Entity.EntitySlice,
): Effect.Effect<Decision, never, R> =>
  Effect.map(evaluateEach(policies, req, slice), combineOutcomes);

const evaluateEach = <E, R>(
  policies: ReadonlyArray<Policy<E, R>>,
  req: PolicyRequest,
  slice: Entity.EntitySlice,
): Effect.Effect<ReadonlyArray<PolicyOutcome>, never, R> =>
  Effect.forEach(policies, (policy) => evaluatePolicy(policy, req, slice), { concurrency: 1 });

const evaluatePolicy = <E, R>(
  policy: Policy<E, R>,
  req: PolicyRequest,
  slice: Entity.EntitySlice,
): Effect.Effect<PolicyOutcome, never, R> => {
  if (Predicate.isTagged(policy, "DeclarativePolicy")) {
    return Effect.succeed(evaluateDeclarative(slice, req, policy));
  }
  // A custom permit cannot name a system principal in a way the kernel can
  // see, so it never reaches one; its predicate is not run for it.
  if (policy.effect === "permit" && permitBarredFromSystem(req.principal)) {
    return Effect.succeed<PolicyOutcome>({
      policyId: policy.id,
      effect: policy.effect,
      result: "not-matched",
    });
  }
  // An erroring predicate is an outcome of its own, which
  // `combineOutcomes` reads as fail-closed.
  return policy.predicate(req, slice).pipe(
    Effect.match({
      onSuccess: (matched): PolicyOutcome => ({
        policyId: policy.id,
        effect: policy.effect,
        result: matched ? "matched" : "not-matched",
      }),
      onFailure: (error): PolicyOutcome => ({
        policyId: policy.id,
        effect: policy.effect,
        result: "error",
        error: String(error),
      }),
    }),
  );
};

/**
 * Raised inside {@link all} when one of its policies errored or is not a
 * permit; the decision records it as the combined policy's error.
 *
 * @since 0.20.0
 * @category errors
 */
export class CombinedPolicyError extends Schema.TaggedError<
  CombinedPolicyError,
  { readonly brand: unique symbol }
>()("CombinedPolicyError", { message: Schema.String }) {}

/**
 * The conjunction of permits: one permit that matches only when every policy
 * in `policies` does. Policies in a set are alternatives, any of which can
 * grant; `all` is for a grant that needs several at once, such as a local rule
 * and an external decision (`AuthZen.remote`). A policy that errors makes the
 * whole an error, which grants nothing, and so does a forbid among them:
 * forbids belong in the policy set, where they already override.
 *
 * @since 0.20.0
 * @category constructors
 */
export const all = <E = never, R = never>(options: {
  readonly id: string;
  readonly description?: string;
  readonly policies: Array.NonEmptyReadonlyArray<Policy<E, R>>;
}): CustomPolicy<CombinedPolicyError, R> => ({
  _tag: "CustomPolicy",
  id: options.id,
  effect: "permit",
  ...definedKeys({ description: options.description }),
  declarative: declarativePolicies(options.policies),
  predicate: (req, slice) =>
    Effect.flatMap(evaluateEach(options.policies, req, slice), (outcomes) => {
      const failed = outcomes.filter(
        (outcome) => outcome.effect === "forbid" || outcome.result === "error",
      );
      return Array.isReadonlyArrayNonEmpty(failed)
        ? Effect.fail(
            new CombinedPolicyError({
              message: Array.join(
                Array.map(
                  failed,
                  (outcome) =>
                    `policy ${outcome.policyId}: ${outcome.error ?? "a forbid cannot be combined"}`,
                ),
                "; ",
              ),
            }),
          )
        : Effect.succeed(outcomes.every((outcome) => outcome.result === "matched"));
    }),
});

/**
 * Every declarative policy in a set, those combined by {@link all} included.
 *
 * @internal
 */
export const declarativePolicies = <E, R>(
  policies: ReadonlyArray<Policy<E, R>>,
): ReadonlyArray<DeclarativePolicy> =>
  Array.flatMap(policies, (policy) =>
    Predicate.isTagged(policy, "DeclarativePolicy") ? [policy] : (policy.declarative ?? []),
  );

/** Decide and return only whether the request is allowed. */
export const check = <E, R>(
  policies: ReadonlyArray<Policy<E, R>>,
  req: PolicyRequest,
  slice?: Entity.EntitySlice,
): Effect.Effect<boolean, never, R> =>
  Effect.map(decide(policies, req, slice), (decision) => decision.allowed);

/**
 * Decide and fail with {@link AuthorizationDeniedError} (carrying the full
 * decision trace) unless the request is allowed.
 */
export const enforce = <E, R>(
  policies: ReadonlyArray<Policy<E, R>>,
  req: PolicyRequest,
  slice?: Entity.EntitySlice,
): Effect.Effect<Decision, AuthorizationDeniedError, R> =>
  Effect.filterOrFail(
    decide(policies, req, slice),
    (decision) => decision.allowed,
    (decision) =>
      new AuthorizationDeniedError({
        message: `Authorization denied: ${Entity.formatRef(req.principal)} may not ${Entity.formatRef(req.action)} on ${Entity.formatRef(req.resource)} (${decision.reason})`,
        request: req,
        decision,
      }),
  );
