/**
 * The declarative condition language: a serializable expression AST, the `when`
 * clause of a declarative policy, evaluated by a pure, total function over an
 * {@link Entity.EntitySlice}. A type mismatch is a {@link ConditionError},
 * which the kernel treats as fail-closed; `and` and `or` short-circuit as
 * Cedar's do.
 *
 * @module condition
 */
import * as Match from "effect/Match";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Option from "effect/Option";
import * as Entity from "./Entity.ts";

// ---------------------------------------------------------------------------
// Operand AST: expressions that produce a value
// ---------------------------------------------------------------------------

/** The four request slots an operand can reference. */
export const RequestSlot = Schema.Literals(["principal", "action", "resource", "context"]);
export type RequestSlot = typeof RequestSlot.Type;

/** A literal {@link Entity.AttributeValue}. */
export const Lit = Schema.TaggedStruct("Lit", {
  value: Entity.AttributeValue,
});
export type Lit = typeof Lit.Type;

/**
 * An attribute read: `Attr("resource", ["owner"])` is `resource.owner`.
 * Paths with several segments traverse nested record values. Reading an
 * attribute that is absent (or traversing through a non-record) is an
 * evaluation error — guard with {@link Has} where absence is expected.
 */
export const Attr = Schema.TaggedStruct("Attr", {
  of: RequestSlot,
  path: Schema.Array(Schema.String).check(Schema.isMinLength(1)),
});
export type Attr = typeof Attr.Type;

/** The request's principal/action/resource reference itself, as a value. */
export const SlotRef = Schema.TaggedStruct("SlotRef", {
  of: Schema.Literals(["principal", "action", "resource"]),
});
export type SlotRef = typeof SlotRef.Type;

/** A value a condition compares: a literal, an attribute read, or a request slot reference. */
export const Operand = Schema.Union([Lit, Attr, SlotRef]);
export type Operand = typeof Operand.Type;

// ---------------------------------------------------------------------------
// Condition AST: expressions that produce a boolean
// ---------------------------------------------------------------------------

/** Holds when every condition in `conditions` holds. */
export interface And {
  readonly _tag: "And";
  readonly conditions: ReadonlyArray<Condition>;
}
/** Holds when at least one condition in `conditions` holds. */
export interface Or {
  readonly _tag: "Or";
  readonly conditions: ReadonlyArray<Condition>;
}
/** Holds when `condition` does not. */
export interface Not {
  readonly _tag: "Not";
  readonly condition: Condition;
}
/** Deep structural equality between two operand values. */
export interface Eq {
  readonly _tag: "Eq";
  readonly left: Operand;
  readonly right: Operand;
}
/** Numeric comparison; both operands must evaluate to numbers. */
export interface Compare {
  readonly _tag: "Compare";
  readonly op: "lt" | "lte" | "gt" | "gte";
  readonly left: Operand;
  readonly right: Operand;
}
/** Array membership: `collection` must evaluate to an array. */
export interface Contains {
  readonly _tag: "Contains";
  readonly collection: Operand;
  readonly value: Operand;
}
/**
 * Set containment (Cedar's `containsAll`): `collection` and `values` must
 * both evaluate to arrays; true when every element of `values` is in
 * `collection`. An empty `values` is contained in any array.
 */
export interface ContainsAll {
  readonly _tag: "ContainsAll";
  readonly collection: Operand;
  readonly values: Operand;
}
/**
 * Set overlap (Cedar's `containsAny`): `collection` and `values` must both
 * evaluate to arrays; true when some element of `values` is in `collection`.
 * An empty `values` overlaps nothing.
 */
export interface ContainsAny {
  readonly _tag: "ContainsAny";
  readonly collection: Operand;
  readonly values: Operand;
}
/**
 * Hierarchy membership: both operands must evaluate to entity values (or be
 * `SlotRef`s); true when the left entity is the right entity or a
 * transitive descendant in the slice (reflexive, like Cedar's `in`).
 */
export interface In {
  readonly _tag: "In";
  readonly left: Operand;
  readonly right: Operand;
}
/** Attribute presence: true when the slot has the attribute path. Never errors. */
export interface Has {
  readonly _tag: "Has";
  readonly of: RequestSlot;
  readonly path: ReadonlyArray<string>;
}

/**
 * A serializable boolean expression over the request: the condition language of declarative policies, evaluated purely and totally.
 */
export type Condition =
  | And
  | Or
  | Not
  | Eq
  | Compare
  | Contains
  | ContainsAll
  | ContainsAny
  | In
  | Has;

const ConditionNode: Schema.Codec<Condition> = Schema.Union([
  Schema.TaggedStruct("And", {
    conditions: Schema.Array(Schema.suspend((): Schema.Codec<Condition> => ConditionNode)),
  }),
  Schema.TaggedStruct("Or", {
    conditions: Schema.Array(Schema.suspend((): Schema.Codec<Condition> => ConditionNode)),
  }),
  Schema.TaggedStruct("Not", {
    condition: Schema.suspend((): Schema.Codec<Condition> => ConditionNode),
  }),
  Schema.TaggedStruct("Eq", { left: Operand, right: Operand }),
  Schema.TaggedStruct("Compare", {
    op: Schema.Literals(["lt", "lte", "gt", "gte"]),
    left: Operand,
    right: Operand,
  }),
  Schema.TaggedStruct("Contains", { collection: Operand, value: Operand }),
  Schema.TaggedStruct("ContainsAll", { collection: Operand, values: Operand }),
  Schema.TaggedStruct("ContainsAny", { collection: Operand, values: Operand }),
  Schema.TaggedStruct("In", { left: Operand, right: Operand }),
  Schema.TaggedStruct("Has", {
    of: RequestSlot,
    path: Schema.Array(Schema.String).check(Schema.isMinLength(1)),
  }),
]);

/**
 * The deepest a condition may nest, counting every object and array in it
 * (`not(has(...))` is 3 levels deep: the Not, the Has and its path array; an
 * `and` adds two, itself and its array).
 */
export const maxDepth = 64;

/** The most objects and arrays a condition may contain in total. */
export const maxNodes = 4096;

/**
 * Walks one level of containers at a time, so it recurses at most
 * {@link maxDepth} + 1 times however deep the input is.
 */
const levelsWithinBounds = (level: ReadonlyArray<unknown>, depth: number, nodes: number): boolean =>
  Array.match(Array.filter(level, Predicate.isObjectOrArray), {
    onEmpty: () => true,
    onNonEmpty: (containers) => {
      const total = nodes + containers.length;
      if (depth > maxDepth || total > maxNodes) return false;
      const children = Array.flatMap(containers, (container) =>
        Array.isArray(container) ? container : Record.values(container),
      );
      return levelsWithinBounds(children, depth + 1, total);
    },
  });

/**
 * Is `condition` within {@link maxDepth} and {@link maxNodes}? Use it to
 * validate a built condition before storing it; decoding through the
 * {@link Condition} schema checks the same bounds on untrusted input.
 */
export const isWithinBounds = (condition: Condition): boolean =>
  levelsWithinBounds([condition], 1, 0);

/**
 * The condition schema. It checks {@link isWithinBounds} on the encoded input
 * before decoding it, so a stored condition nested too deeply for the
 * recursive decoder and evaluator is a `SchemaError`, never a stack overflow.
 */
export const Condition: Schema.Codec<Condition> = Schema.declare(
  (input): input is Condition => levelsWithinBounds([input], 1, 0),
  { expected: `a condition at most ${maxDepth} levels deep with at most ${maxNodes} nodes` },
).pipe(Schema.decodeTo(ConditionNode));

// ---------------------------------------------------------------------------
// eDSL builders (the TS authoring of the same subset)
// ---------------------------------------------------------------------------

/** Literal value operand. */
export const lit = (value: Entity.AttributeValue): Lit => ({ _tag: "Lit", value });

/** Entity-reference literal operand (`User::"u1"` as a value). */
export const entityLit = (ref: Entity.EntityRef): Lit => ({
  _tag: "Lit",
  value: Entity.entityValue(ref),
});

/** Attribute read operand: `attr("resource", "owner")` is `resource.owner`. */
export const attr = (of: RequestSlot, ...path: readonly [string, ...string[]]): Attr => ({
  _tag: "Attr",
  of,
  path,
});

/** The request's principal reference, as an operand. */
export const principal: SlotRef = { _tag: "SlotRef", of: "principal" };
/** The request's action reference, as an operand. */
export const action: SlotRef = { _tag: "SlotRef", of: "action" };
/** The request's resource reference, as an operand. */
export const resource: SlotRef = { _tag: "SlotRef", of: "resource" };

/** Condition that holds when every operand condition holds. */
export const and = (...conditions: ReadonlyArray<Condition>): And => ({
  _tag: "And",
  conditions,
});
/** Condition that holds when at least one operand condition holds. */
export const or = (...conditions: ReadonlyArray<Condition>): Or => ({ _tag: "Or", conditions });
/** Condition that holds when `condition` does not. */
export const not = (condition: Condition): Not => ({ _tag: "Not", condition });
/** Condition that holds when the two operands are deeply equal. */
export const eq = (left: Operand, right: Operand): Eq => ({ _tag: "Eq", left, right });
/** Condition that holds when the two operands are not deeply equal. */
export const ne = (left: Operand, right: Operand): Not => not(eq(left, right));
/** Condition that holds when `left` is less than `right`; both must evaluate to numbers. */
export const lt = (left: Operand, right: Operand): Compare => ({
  _tag: "Compare",
  op: "lt",
  left,
  right,
});
/**
 * Condition that holds when `left` is less than or equal to `right`; both must evaluate to numbers.
 */
export const lte = (left: Operand, right: Operand): Compare => ({
  _tag: "Compare",
  op: "lte",
  left,
  right,
});
/** Condition that holds when `left` is greater than `right`; both must evaluate to numbers. */
export const gt = (left: Operand, right: Operand): Compare => ({
  _tag: "Compare",
  op: "gt",
  left,
  right,
});
/**
 * Condition that holds when `left` is greater than or equal to `right`; both must evaluate to numbers.
 */
export const gte = (left: Operand, right: Operand): Compare => ({
  _tag: "Compare",
  op: "gte",
  left,
  right,
});
/** Condition that holds when the array `collection` contains `value`. */
export const contains = (collection: Operand, value: Operand): Contains => ({
  _tag: "Contains",
  collection,
  value,
});
/**
 * Condition that holds when the array `collection` contains every element of
 * the array `values` (see {@link ContainsAll}): "the principal holds every
 * compartment on the resource" is
 * `containsAll(attr("principal", "compartments"), attr("resource", "compartments"))`.
 */
export const containsAll = (collection: Operand, values: Operand): ContainsAll => ({
  _tag: "ContainsAll",
  collection,
  values,
});
/**
 * Condition that holds when the array `collection` contains some element of
 * the array `values` (see {@link ContainsAny}).
 */
export const containsAny = (collection: Operand, values: Operand): ContainsAny => ({
  _tag: "ContainsAny",
  collection,
  values,
});
/** Hierarchy membership condition (see {@link In}). */
export const isIn = (left: Operand, right: Operand): In => ({ _tag: "In", left, right });
/** Condition that holds when the request slot has the attribute at `path`; never errors. */
export const has = (of: RequestSlot, ...path: readonly [string, ...string[]]): Has => ({
  _tag: "Has",
  of,
  path,
});

// ---------------------------------------------------------------------------
// Pure evaluation
// ---------------------------------------------------------------------------

/** The request a condition is evaluated against (defined here to stay pure). */
export interface ConditionRequest {
  readonly principal: Entity.EntityRef;
  readonly action: Entity.EntityRef;
  readonly resource: Entity.EntityRef;
  readonly context: Readonly<Record<string, Entity.AttributeValue>>;
}

/** A typed evaluation error — recorded in the decision trace, never thrown. */
export interface ConditionError {
  readonly message: string;
}

/** Total evaluation result. */
export type EvalResult<A> =
  | { readonly ok: true; readonly value: A }
  | { readonly ok: false; readonly error: ConditionError };

const ok = <A>(value: A): EvalResult<A> => ({ ok: true, value });
const err = <A>(message: string): EvalResult<A> => ({ ok: false, error: { message } });

const describeOperand = (operand: Operand): string =>
  Match.valueTags(operand, {
    Lit: () => "literal",
    Attr: (ref) => `${ref.of}.${ref.path.join(".")}`,
    SlotRef: (slot) => slot.of,
  });

/** The `typeof` of an attribute value, for error messages. */
const typeName = (value: Entity.AttributeValue): string =>
  Predicate.isString(value)
    ? "string"
    : Predicate.isNumber(value)
      ? "number"
      : Predicate.isBoolean(value)
        ? "boolean"
        : "object";

/** The attribute record at `value`, or `None` when a path cannot descend into it. */
const attributeRecord = (
  value: Entity.AttributeValue,
): Option.Option<{ readonly [key: string]: Entity.AttributeValue }> =>
  !Predicate.isObject(value) || Entity.isEntityValue(value) ? Option.none() : Option.some(value);

const resolvePath = (
  root: Entity.AttributeValue,
  path: ReadonlyArray<string>,
  describe: string,
): EvalResult<Entity.AttributeValue> => {
  // Once a segment is missing (or not a record), the value stays absent.
  const resolved = Array.reduce(path, Option.some(root), (current, segment) =>
    Option.flatMap(Option.flatMap(current, attributeRecord), (record) =>
      Record.get(record, segment),
    ),
  );
  return Option.match(resolved, {
    onNone: () => err(`attribute "${describe}" is absent`),
    onSome: ok,
  });
};

const slotRoot = (
  slice: Entity.EntitySlice,
  request: ConditionRequest,
  of: RequestSlot,
): Entity.AttributeValue => {
  if (of === "context") return request.context;
  return Option.match(Entity.getEntity(slice, request[of]), {
    onNone: () => ({}),
    onSome: (found) => found.attributes,
  });
};

/**
 * Evaluate one operand over a slice and request: its value, or a
 * {@link ConditionError} when it reads an absent attribute. The read-scope
 * compiler (`ReadScope.compile`) uses it for the operands that don't depend
 * on the row, so they evaluate exactly as the kernel evaluates them.
 */
export const evaluateOperand = (
  slice: Entity.EntitySlice,
  request: ConditionRequest,
  operand: Operand,
): EvalResult<Entity.AttributeValue> =>
  Match.valueTags(operand, {
    Lit: (literal) => ok(literal.value),
    SlotRef: (slot) => ok<Entity.AttributeValue>(Entity.entityValue(request[slot.of])),
    Attr: (ref) => resolvePath(slotRoot(slice, request, ref.of), ref.path, describeOperand(ref)),
  });

const isValueArray = (
  value: Entity.AttributeValue,
): value is ReadonlyArray<Entity.AttributeValue> => globalThis.Array.isArray(value);

/** Both operands of a set operator as arrays, then `test` over them. */
const evaluateSets = (
  slice: Entity.EntitySlice,
  request: ConditionRequest,
  containment: ContainsAll | ContainsAny,
  name: string,
  test: (
    collection: ReadonlyArray<Entity.AttributeValue>,
    values: ReadonlyArray<Entity.AttributeValue>,
  ) => boolean,
): EvalResult<boolean> => {
  const collection = evaluateOperand(slice, request, containment.collection);
  if (!collection.ok) return collection;
  const values = evaluateOperand(slice, request, containment.values);
  if (!values.ok) return values;
  if (!isValueArray(collection.value) || !isValueArray(values.value)) {
    return err(
      `${name} requires two arrays (got ${typeName(collection.value)} and ${typeName(values.value)})`,
    );
  }
  return ok(test(collection.value, values.value));
};

/**
 * Evaluate a condition over a slice and request. Pure and total: the result
 * is a boolean or a {@link ConditionError}, never an exception.
 */
export const evaluate = (
  slice: Entity.EntitySlice,
  request: ConditionRequest,
  condition: Condition,
): EvalResult<boolean> =>
  Match.valueTags(condition, {
    // First error or first `false` wins; the rest are not evaluated.
    And: ({ conditions }) =>
      Array.reduce(conditions, ok(true), (acc, inner) =>
        acc.ok && acc.value ? evaluate(slice, request, inner) : acc,
      ),
    // First error or first `true` wins; the rest are not evaluated.
    Or: ({ conditions }) =>
      Array.reduce(conditions, ok(false), (acc, inner) =>
        acc.ok && !acc.value ? evaluate(slice, request, inner) : acc,
      ),
    Not: (negation): EvalResult<boolean> => {
      const result = evaluate(slice, request, negation.condition);
      return result.ok ? ok(!result.value) : result;
    },
    Eq: (equality): EvalResult<boolean> => {
      const left = evaluateOperand(slice, request, equality.left);
      if (!left.ok) return left;
      const right = evaluateOperand(slice, request, equality.right);
      if (!right.ok) return right;
      return ok(Entity.attributeValueEquals(left.value, right.value));
    },
    Compare: (compare): EvalResult<boolean> => {
      const left = evaluateOperand(slice, request, compare.left);
      if (!left.ok) return left;
      const right = evaluateOperand(slice, request, compare.right);
      if (!right.ok) return right;
      const firstValue = left.value;
      const secondValue = right.value;
      if (!Predicate.isNumber(firstValue) || !Predicate.isNumber(secondValue)) {
        return err(
          `comparison "${compare.op}" requires numbers (got ${typeName(firstValue)} and ${typeName(secondValue)})`,
        );
      }
      return ok(
        Match.value(compare.op).pipe(
          Match.when("lt", () => firstValue < secondValue),
          Match.when("lte", () => firstValue <= secondValue),
          Match.when("gt", () => firstValue > secondValue),
          Match.when("gte", () => firstValue >= secondValue),
          Match.exhaustive,
        ),
      );
    },
    Contains: (containment): EvalResult<boolean> => {
      const collection = evaluateOperand(slice, request, containment.collection);
      if (!collection.ok) return collection;
      const value = evaluateOperand(slice, request, containment.value);
      if (!value.ok) return value;
      if (!globalThis.Array.isArray(collection.value)) {
        return err(`contains requires an array collection (got ${typeName(collection.value)})`);
      }
      return ok(collection.value.some((item) => Entity.attributeValueEquals(item, value.value)));
    },
    ContainsAll: (containment) =>
      evaluateSets(slice, request, containment, "containsAll", (collection, values) =>
        values.every((wanted) =>
          collection.some((held) => Entity.attributeValueEquals(held, wanted)),
        ),
      ),
    ContainsAny: (containment) =>
      evaluateSets(slice, request, containment, "containsAny", (collection, values) =>
        values.some((wanted) =>
          collection.some((held) => Entity.attributeValueEquals(held, wanted)),
        ),
      ),
    In: (inCondition): EvalResult<boolean> => {
      const left = evaluateOperand(slice, request, inCondition.left);
      if (!left.ok) return left;
      const right = evaluateOperand(slice, request, inCondition.right);
      if (!right.ok) return right;
      if (!Entity.isEntityValue(left.value) || !Entity.isEntityValue(right.value)) {
        return err(`in requires entity operands`);
      }
      return ok(Entity.entityIn(slice, left.value.__entity, right.value.__entity));
    },
    Has: (presence): EvalResult<boolean> => {
      const result = resolvePath(
        slotRoot(slice, request, presence.of),
        presence.path,
        presence.path.join("."),
      );
      return ok(result.ok);
    },
  });
