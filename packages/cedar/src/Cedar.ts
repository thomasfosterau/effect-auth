/**
 * The declarative policy subset to and from the
 * [Cedar JSON policy format](https://docs.cedarpolicy.com/policies/json-format.html):
 * policies, templates, and whole policy sets with template links. Pure, with
 * no WebAssembly.
 *
 * Cedar decides differently when a **forbid errors**: the kernel denies, Cedar
 * skips the policy. An exported forbid that reads an attribute which may be
 * absent should test it with `Condition.has` first.
 *
 * @module cedar-json
 */
import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Equal from "effect/Equal";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import type * as Wasm from "@cedar-policy/cedar-wasm";
import { Condition, Entity, Policy, PolicyStore } from "@thomasfosterau/effect-auth";
import { fromCedarExpr, inAny, toCedarExpr } from "./internal/Expression.ts";
import { CedarUnsupported, unsupported } from "./internal/Unsupported.ts";
import { cedarString, cedarType, cedarUid, entityRefOf } from "./internal/Value.ts";

export {
  /**
   * A construct one side cannot express exactly; nothing is dropped or
   * approximated instead.
   *
   * @since 0.20.0
   * @category errors
   */
  CedarUnsupported,
};
type Checked<A> = Result.Result<A, CedarUnsupported>;

// ---------------------------------------------------------------------------
// System principals
// ---------------------------------------------------------------------------

/**
 * A permit reaches a system principal (`System::"<name>"`) only when its scope
 * names one, which Cedar has no rule for. A permit whose scope could match one
 * without naming it carries this clause.
 */
const systemGuard: Wasm.Clause = {
  kind: "unless",
  body: { is: { left: { Var: "principal" }, entity_type: Entity.systemType } },
};

/** Whether a permit with this principal scope grants system principals nothing. */
const excludesSystem = (scope: PolicyStore.TemplateScope): boolean =>
  Match.valueTags(scope, {
    any: () => true,
    // A link may fill it with a system principal, so no clause can be exact.
    eqSlot: () => false,
    inSlot: () => true,
    eq: ({ ref }) => ref.type !== Entity.systemType,
    in: ({ ref }) => ref.type !== Entity.systemType,
    is: ({ entityType }) => entityType !== Entity.systemType,
  });

/** Whether the scope could match a system principal at all. */
const couldMatchSystem = (scope: PolicyStore.TemplateScope): boolean =>
  Predicate.isTagged(scope, "any") ||
  Predicate.isTagged(scope, "in") ||
  Predicate.isTagged(scope, "inSlot");

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

type Position = "principal" | "action" | "resource";

const toScope = (
  slot: "?principal" | "?resource",
  scope: PolicyStore.TemplateScope,
): Checked<Wasm.PrincipalConstraint> =>
  Match.valueTags(scope, {
    any: (): Checked<Wasm.PrincipalConstraint> => Result.succeed({ op: "All" }),
    eq: ({ ref }) =>
      Result.map(cedarUid(ref), (entity): Wasm.PrincipalConstraint => ({ op: "==", entity })),
    in: ({ ref }) =>
      Result.map(cedarUid(ref), (entity): Wasm.PrincipalConstraint => ({ op: "in", entity })),
    is: ({ entityType }) =>
      Result.map(cedarType(entityType), (type): Wasm.PrincipalConstraint => ({
        op: "is",
        entity_type: type,
      })),
    eqSlot: (): Checked<Wasm.PrincipalConstraint> => Result.succeed({ op: "==", slot }),
    inSlot: (): Checked<Wasm.PrincipalConstraint> => Result.succeed({ op: "in", slot }),
  });

const actionUid = (ref: Entity.EntityRef): Checked<Wasm.TypeAndId> =>
  Option.contains(Array.last(String.split(ref.type, "::")), "Action")
    ? cedarUid(ref)
    : unsupported("action scope", `a Cedar action is an \`Action\` entity, not "${ref.type}"`);

const toActionScope = (scope: Policy.Scope): Checked<Wasm.ActionConstraint> =>
  Match.valueTags(scope, {
    any: (): Checked<Wasm.ActionConstraint> => Result.succeed({ op: "All" }),
    eq: ({ ref }) =>
      Result.map(actionUid(ref), (entity): Wasm.ActionConstraint => ({ op: "==", entity })),
    in: ({ ref }) =>
      Result.map(actionUid(ref), (entity): Wasm.ActionConstraint => ({ op: "in", entity })),
    is: () => unsupported("action scope", "Cedar has no `is` in the action scope"),
  });

const toJson = (
  policy: Policy.DeclarativePolicy | PolicyStore.PolicyTemplate,
): Checked<Wasm.PolicyJson> =>
  Result.gen(function* () {
    const guard =
      policy.effect === "permit" &&
      couldMatchSystem(policy.principal) &&
      excludesSystem(policy.principal);
    const when =
      policy.when === undefined
        ? []
        : [{ kind: "when" as const, body: yield* toCedarExpr(policy.when) }];

    return {
      effect: policy.effect,
      principal: yield* toScope("?principal", policy.principal),
      action: yield* toActionScope(policy.action),
      resource: yield* toScope("?resource", policy.resource),
      conditions: guard ? [systemGuard, ...when] : when,
      annotations: {
        id: yield* cedarString(policy.id),
        ...(policy.description !== undefined && {
          description: yield* cedarString(policy.description),
        }),
      },
    };
  });

/**
 * A declarative policy as Cedar JSON. It fails with {@link CedarUnsupported}
 * where Cedar has no exact equivalent: `null`, a number that is not a safe
 * integer, an entity type that is not a Cedar identifier, a literal array
 * compared with `Condition.eq`.
 *
 * A permit whose principal scope is `any`, or `in` a non-system entity, gains
 * `unless { principal is System }`, because the kernel keeps such permits from
 * system principals and Cedar does not. {@link fromCedarJson} removes it.
 *
 * @example
 * ```ts
 * import * as Result from "effect/Result";
 * import { Condition, Entity, Policy } from "@thomasfosterau/effect-auth";
 * import { Cedar } from "@thomasfosterau/effect-auth-cedar";
 *
 * const policy = Policy.permit({
 *   id: "owner-can-read",
 *   principal: Policy.isType("User"),
 *   action: Policy.eq(Entity.ref("Action", "doc:read")),
 *   when: Condition.eq(Condition.attr("resource", "owner"), Condition.principal),
 * });
 *
 * const json = Result.getOrThrow(Cedar.toCedarJson(policy));
 * const back = Result.getOrThrow(Cedar.fromCedarJson(json)); // the same policy
 * ```
 *
 * @since 0.20.0
 * @category conversions
 */
export const toCedarJson = (policy: Policy.DeclarativePolicy): Checked<Wasm.PolicyJson> =>
  toJson(policy);

/**
 * A policy template as Cedar JSON, its slots as `?principal` and `?resource`.
 * Cedar itself refuses a template with no slot.
 *
 * @since 0.20.0
 * @category conversions
 */
export const toCedarTemplateJson = (
  template: PolicyStore.PolicyTemplate,
): Checked<Wasm.PolicyJson> => toJson(template);

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

const ref = Schema.Union([
  Schema.Struct({ type: Schema.String, id: Schema.String }),
  Schema.Struct({ __entity: Schema.Struct({ type: Schema.String, id: Schema.String }) }),
]);

const inTarget = Schema.Union([
  Schema.Struct({ entity: ref }),
  Schema.Struct({ slot: Schema.String }),
]);

const scopeJson = Schema.Union([
  Schema.Struct({ op: Schema.Literal("All") }),
  Schema.Struct({ op: Schema.Literals(["==", "in"]), entity: ref }),
  Schema.Struct({ op: Schema.Literals(["==", "in"]), slot: Schema.String }),
  Schema.Struct({ op: Schema.Literal("in"), entities: Schema.Array(ref) }),
  Schema.Struct({
    op: Schema.Literal("is"),
    entity_type: Schema.NonEmptyString,
    in: Schema.optionalKey(inTarget),
  }),
]);

const policyJson = Schema.Struct({
  effect: Policy.PolicyEffect,
  principal: scopeJson,
  action: scopeJson,
  resource: scopeJson,
  conditions: Schema.Array(
    Schema.Struct({ kind: Schema.Literals(["when", "unless"]), body: Schema.Unknown }),
  ),
  annotations: Schema.optionalKey(Schema.Record(Schema.String, Schema.NullOr(Schema.String))),
});

const policySetJson = Schema.Struct({
  staticPolicies: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  templates: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  templateLinks: Schema.optionalKey(
    Schema.Array(
      Schema.Struct({
        templateId: Schema.String,
        newId: Schema.String,
        values: Schema.Record(Schema.String, ref),
      }),
    ),
  ),
});

const decode = <S extends Schema.ConstraintDecoder<unknown>>(
  schema: S,
  what: string,
): ((json: unknown) => Checked<S["Type"]>) => {
  // An excess key is a construct this module does not know, so never ignored.
  const run = Schema.decodeUnknownResult(schema, { onExcessProperty: "error" });
  return (json) =>
    Result.mapError(
      run(json),
      (error) =>
        new CedarUnsupported({
          construct: what,
          message: `not a Cedar JSON ${what} this module reads: ${error.message}`,
        }),
    );
};

const decodePolicy = decode(policyJson, "policy");
const decodePolicySet = decode(policySetJson, "policy set");

/**
 * An entity a scope names, held to what an export would write: a misspelt type
 * matches nothing, which would leave a `forbid` silently never applying.
 */
const toRef =
  (position: Position) =>
  (json: typeof ref.Type): Checked<Entity.EntityRef> =>
    Option.match(entityRefOf(json), {
      onNone: () => unsupported("entity", "an entity needs a non-empty type and id"),
      onSome: (named) =>
        Result.map((position === "action" ? actionUid : cedarUid)(named), () => named),
    });

/** A scope, and what the kernel's scope cannot hold as conditions of its own. */
interface ImportedScope {
  readonly scope: PolicyStore.TemplateScope;
  readonly also: ReadonlyArray<Condition.Condition>;
}

const scopeOperands = {
  principal: Condition.principal,
  action: Condition.action,
  resource: Condition.resource,
};

const just = (scope: PolicyStore.TemplateScope): ImportedScope => ({ scope, also: [] });

type ScopeJson = typeof scopeJson.Type;

const fromTypeScope = (
  position: Position,
  json: Extract<ScopeJson, { readonly op: "is" }>,
): Checked<ImportedScope> => {
  if (position === "action") {
    return unsupported("action scope", "Cedar has no `is` in the action scope");
  }
  return Result.flatMap(cedarType(json.entity_type), (type): Checked<ImportedScope> => {
    const scope = Policy.isType(type);
    if (json.in === undefined) return Result.succeed(just(scope));
    return "slot" in json.in
      ? unsupported("is … in slot", "a kernel template's slot scope names no type")
      : Result.map(toRef(position)(json.in.entity), (parent) => ({
          scope,
          also: [inAny(scopeOperands[position], [parent])],
        }));
  });
};

const fromEntitiesScope = (
  position: Position,
  entities: Extract<ScopeJson, { readonly entities: unknown }>["entities"],
): Checked<ImportedScope> =>
  Result.map(Result.all(Array.map(entities, toRef(position))), (refs) =>
    refs.length === 1
      ? just(Policy.inScope(Array.getUnsafe(refs, 0)))
      : { scope: Policy.any, also: [inAny(scopeOperands[position], refs)] },
  );

const fromScope = (position: Position, json: ScopeJson): Checked<ImportedScope> => {
  if (json.op === "All") return Result.succeed(just(Policy.any));
  if (json.op === "is") return fromTypeScope(position, json);
  if ("slot" in json) {
    return position !== "action" && json.slot === `?${position}`
      ? Result.succeed(just(json.op === "==" ? PolicyStore.eqSlot : PolicyStore.inSlot))
      : unsupported("slot", `\`${json.slot}\` is not a slot of the ${position} scope`);
  }
  if ("entities" in json) return fromEntitiesScope(position, json.entities);
  return Result.map(toRef(position)(json.entity), (entity) =>
    just(json.op === "==" ? Policy.eq(entity) : Policy.inScope(entity)),
  );
};

const isFixed = (scope: PolicyStore.TemplateScope): scope is Policy.Scope =>
  !PolicyStore.isSlot(scope);

const annotationsOf = (
  annotations: Readonly<Record<string, string | null>>,
  id: Option.Option<string>,
): Checked<{ readonly id: string; readonly description?: string }> => {
  const other = Array.findFirst(
    Record.toEntries(annotations),
    ([name, value]) => (name !== "id" && name !== "description") || value === null,
  );
  if (Option.isSome(other)) {
    return unsupported("annotation", `the kernel has no \`@${other.value[0]}\` annotation`);
  }
  const annotated = Option.filter(Record.get(annotations, "id"), Predicate.isString);
  const conflicting = Option.exists(annotated, (own) => Option.exists(id, (key) => key !== own));
  if (conflicting) {
    return unsupported("annotation", "the policy's `@id` is not the id it is stored under");
  }
  return Option.match(
    Option.orElse(id, () => annotated),
    {
      onNone: () => unsupported("policy id", "a kernel policy needs an id: annotate it with `@id`"),
      onSome: (own) =>
        Result.succeed({
          id: own,
          ...Option.match(
            Option.filter(Record.get(annotations, "description"), Predicate.isString),
            {
              onNone: () => ({}),
              onSome: (description) => ({ description }),
            },
          ),
        }),
    },
  );
};

const isGuard = (clause: { readonly kind: string; readonly body: unknown }): boolean =>
  Equal.equals(clause, systemGuard);

const fromJson = (
  json: unknown,
  id: Option.Option<string>,
): Checked<Omit<PolicyStore.PolicyTemplate, "_tag">> =>
  Result.gen(function* () {
    const policy = yield* decodePolicy(json);
    const { principal, action, resource } = yield* Result.all({
      principal: fromScope("principal", policy.principal),
      action: fromScope("action", policy.action),
      resource: fromScope("resource", policy.resource),
    });
    // The guard says what the kernel does unasked. Anywhere else it means more
    // than that, and is refused below with every other `is`.
    const implied = policy.effect === "permit" && excludesSystem(principal.scope);
    const clauses = Array.filter(policy.conditions, (clause) => !(implied && isGuard(clause)));
    const conditions = [
      ...principal.also,
      ...action.also,
      ...resource.also,
      ...(yield* Result.all(
        Array.map(clauses, ({ kind, body }) =>
          Result.map(fromCedarExpr(body), (condition) =>
            kind === "when" ? condition : Condition.not(condition),
          ),
        ),
      )),
    ];
    const when = conditions.length === 1 ? Array.head(conditions) : Option.none();
    const whole = Array.isReadonlyArrayNonEmpty(conditions)
      ? Option.some(Option.getOrElse(when, () => Condition.and(...conditions)))
      : Option.none<Condition.Condition>();
    if (Option.exists(whole, (condition) => !Condition.isWithinBounds(condition))) {
      return yield* unsupported("depth", "the condition is beyond `Condition.isWithinBounds`");
    }
    const actionScope = action.scope;
    if (!isFixed(actionScope)) return yield* unsupported("slot", "an action scope has no slot");

    return {
      ...(yield* annotationsOf(policy.annotations ?? {}, id)),
      effect: policy.effect,
      principal: principal.scope,
      action: actionScope,
      resource: resource.scope,
      ...Option.match(whole, { onNone: () => ({}), onSome: (condition) => ({ when: condition }) }),
    };
  });

const importPolicy = (
  json: unknown,
  id: Option.Option<string>,
): Checked<Policy.DeclarativePolicy> =>
  Result.flatMap(fromJson(json, id), ({ principal, resource, ...rest }) =>
    isFixed(principal) && isFixed(resource)
      ? Result.succeed({ _tag: "DeclarativePolicy", ...rest, principal, resource })
      : unsupported(
          "slot",
          "a policy with a slot is a template: read it with fromCedarTemplateJson",
        ),
  );

const importTemplate = (
  json: unknown,
  id: Option.Option<string>,
): Checked<PolicyStore.PolicyTemplate> =>
  Result.map(fromJson(json, id), (template) => ({ _tag: "PolicyTemplate", ...template }));

/**
 * Cedar JSON, from this module, cedar-wasm or any other Cedar tool, as a
 * declarative policy. The id is the `@id` annotation, or `options.id`.
 *
 * What the kernel cannot express is a {@link CedarUnsupported}: `like`,
 * arithmetic, `if`, `is` in a condition, tags, extension types, annotations
 * other than `@id` and `@description`, and a bare boolean attribute (write
 * `resource.public == true`). A scope's `is T in E` and `action in [A, B]`
 * become a scope and a condition that mean the same.
 *
 * A permit that does not name a system principal never reaches one in the
 * kernel, whatever the Cedar policy said.
 *
 * @since 0.20.0
 * @category conversions
 */
export const fromCedarJson = (
  json: unknown,
  options?: { readonly id?: string },
): Checked<Policy.DeclarativePolicy> => importPolicy(json, Option.fromUndefinedOr(options?.id));

/**
 * Cedar JSON as a policy template: {@link fromCedarJson}, with `?principal` and
 * `?resource` allowed in their scopes.
 *
 * @since 0.20.0
 * @category conversions
 */
export const fromCedarTemplateJson = (
  json: unknown,
  options?: { readonly id?: string },
): Checked<PolicyStore.PolicyTemplate> => importTemplate(json, Option.fromUndefinedOr(options?.id));

// ---------------------------------------------------------------------------
// Policy sets
// ---------------------------------------------------------------------------

/**
 * What a `PolicyStore` holds: its policies, its templates and their links.
 *
 * @since 0.20.0
 * @category models
 */
export interface PolicySet {
  readonly policies: ReadonlyArray<Policy.DeclarativePolicy>;
  readonly templates: ReadonlyArray<PolicyStore.PolicyTemplate>;
  readonly links: ReadonlyArray<PolicyStore.TemplateLink>;
}

/**
 * Whether a link and its template mean the same on both sides: the kernel
 * instantiates it, and it does not fill an `in ?principal` permit with a
 * system principal, which the kernel grants and the exported guard would not.
 */
const checkLink = (
  templates: ReadonlyArray<PolicyStore.PolicyTemplate>,
  link: PolicyStore.TemplateLink,
): Checked<PolicyStore.TemplateLink> =>
  Option.match(
    Array.findFirst(templates, (template) => template.id === link.templateId),
    {
      onNone: () =>
        unsupported("template link", `link "${link.id}" names no template "${link.templateId}"`),
      onSome: (template) => {
        const instantiated = PolicyStore.instantiate(template, link);
        if (!instantiated.ok) return unsupported("template link", instantiated.error.message);
        return template.effect === "permit" &&
          Predicate.isTagged(template.principal, "inSlot") &&
          link.principal?.type === Entity.systemType
          ? unsupported("template link", "a system principal cannot fill `in ?principal`")
          : Result.succeed(link);
      },
    },
  );

const keyed = <A>(
  entries: ReadonlyArray<readonly [string, A]>,
): Checked<{ readonly [id: string]: A }> =>
  Array.dedupe(Array.map(entries, ([id]) => id)).length === entries.length
    ? Result.succeed(Record.fromEntries(entries))
    : unsupported("duplicate id", "a Cedar policy set holds each id once");

/**
 * Policies, templates and links as cedar-wasm takes them, keyed by id. A link's
 * `newId` is `<templateId>#<linkId>`, the id `PolicyStore.instantiate` gives
 * the linked policy.
 *
 * @since 0.20.0
 * @category models
 */
export interface CedarPolicySet {
  readonly staticPolicies: Record<string, Wasm.PolicyJson>;
  readonly templates: Record<string, Wasm.PolicyJson>;
  readonly templateLinks: Array<Wasm.TemplateLink>;
}

const hasSlot = (template: PolicyStore.PolicyTemplate): boolean =>
  PolicyStore.isSlot(template.principal) || PolicyStore.isSlot(template.resource);

const exported = (all: ReadonlyArray<Policy.DeclarativePolicy | PolicyStore.PolicyTemplate>) =>
  Result.map(
    Result.all(
      Array.map(all, (policy) => Result.map(toJson(policy), (json) => [policy.id, json] as const)),
    ),
    Record.fromEntries,
  );

/**
 * Policies, templates and links as one Cedar JSON policy set. It refuses a
 * repeated id, a template with no slot, and a link its template does not fit.
 *
 * @since 0.20.0
 * @category conversions
 */
export const toCedarPolicySet = (set: PolicySet): Checked<CedarPolicySet> =>
  Result.gen(function* () {
    const slotless = Array.findFirst(set.templates, (template) => !hasSlot(template));
    if (Option.isSome(slotless)) {
      return yield* unsupported(
        "template",
        `Cedar templates have a slot, and "${slotless.value.id}" has none`,
      );
    }
    const links = yield* Result.all(Array.map(set.links, (link) => checkLink(set.templates, link)));
    const templateLinks = yield* Result.all(
      Array.map(links, (link) =>
        Result.map(
          Result.all(
            Array.map(
              Array.getSomes([
                Option.map(
                  Option.fromUndefinedOr(link.principal),
                  (filled) => ["?principal", filled] as const,
                ),
                Option.map(
                  Option.fromUndefinedOr(link.resource),
                  (filled) => ["?resource", filled] as const,
                ),
              ]),
              ([slot, filled]) => Result.map(cedarUid(filled), (uid) => [slot, uid] as const),
            ),
          ),
          (values): Wasm.TemplateLink => ({
            templateId: link.templateId,
            newId: `${link.templateId}#${link.id}`,
            values: Record.fromEntries(values),
          }),
        ),
      ),
    );
    yield* keyed([
      ...Array.map([...set.policies, ...set.templates], ({ id }) => [id, id] as const),
      ...Array.map(templateLinks, ({ newId }) => [newId, newId] as const),
    ]);

    return {
      staticPolicies: yield* exported(set.policies),
      templates: yield* exported(set.templates),
      templateLinks,
    };
  });

/**
 * A Cedar JSON policy set, its policies and templates in JSON and keyed by id,
 * as policies, templates and links to write to a `PolicyStore`.
 *
 * Cedar records no link date, so every link takes `createdAt`. A link's id is
 * its `newId` less the `<templateId>#` that {@link toCedarPolicySet} adds, so
 * those linked policies keep their ids; the kernel adds that prefix to any
 * other.
 *
 * @since 0.20.0
 * @category conversions
 */
export const fromCedarPolicySet = (
  json: unknown,
  options: { readonly createdAt: DateTime.Utc },
): Checked<PolicySet> =>
  Result.gen(function* () {
    const set = yield* decodePolicySet(json);
    const policies = yield* Result.all(
      Array.map(Record.toEntries(set.staticPolicies ?? {}), ([id, policy]) =>
        importPolicy(policy, Option.some(id)),
      ),
    );
    const templates = yield* Result.all(
      Array.map(Record.toEntries(set.templates ?? {}), ([id, template]) =>
        importTemplate(template, Option.some(id)),
      ),
    );
    const links = yield* Result.all(
      Array.map(set.templateLinks ?? [], ({ templateId, newId, values }) =>
        Result.gen(function* () {
          const slots = yield* Result.all(Record.map(values, toRef("principal")));
          const { "?principal": principal, "?resource": resource, ...others } = slots;
          if (!Record.isEmptyReadonlyRecord(others)) {
            return yield* unsupported("slot", "a link fills `?principal` and `?resource` only");
          }
          const prefix = `${templateId}#`;
          return yield* checkLink(templates, {
            id: newId.startsWith(prefix) ? newId.slice(prefix.length) : newId,
            templateId,
            ...(principal !== undefined && { principal }),
            ...(resource !== undefined && { resource }),
            createdAt: options.createdAt,
          });
        }),
      ),
    );
    yield* keyed(Array.map(links, ({ id }) => [id, id] as const));

    return { policies, templates, links };
  });
