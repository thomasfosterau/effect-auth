/**
 * The read scope (ADR-0020): a policy set compiled for a LIST rather than one
 * row, as `AllowAll`, `Deny` or a `Filter` over a bound-scalar, two-valued
 * {@link Predicate}. Relationships are named sets the application resolves; a
 * set it cannot resolve narrows the scope, never widens it.
 *
 * @module read-scope
 */
import * as Match from "effect/Match";
import * as Order from "effect/Order";
import * as Struct from "effect/Struct";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Condition from "./Condition.ts";
import * as Entity from "./Entity.ts";
import * as Policy from "./Policy.ts";

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------

/**
 * A value a database binds as a parameter, the only kind of value a
 * {@link Predicate} compares an attribute with. `Instant` is epoch
 * milliseconds, the form effect-auth/sql stores timestamps in.
 *
 * @since 0.1.0
 * @category models
 */
export type Scalar =
  | { readonly _tag: "Text"; readonly value: string }
  | { readonly _tag: "Integer"; readonly value: number }
  | { readonly _tag: "Double"; readonly value: number }
  | { readonly _tag: "Boolean"; readonly value: boolean }
  | { readonly _tag: "Instant"; readonly value: number };

/**
 * The kind of a {@link Scalar}.
 *
 * @since 0.1.0
 * @category models
 */
export type ScalarKind = Scalar["_tag"];

/**
 * A text scalar.
 *
 * @since 0.1.0
 * @category constructors
 */
export const text = (value: string): Scalar => ({ _tag: "Text", value });

/**
 * An integer scalar.
 *
 * @since 0.1.0
 * @category constructors
 */
export const integer = (value: number): Scalar => ({ _tag: "Integer", value });

/**
 * A double scalar.
 *
 * @since 0.1.0
 * @category constructors
 */
export const double = (value: number): Scalar => ({ _tag: "Double", value });

/**
 * A boolean scalar.
 *
 * @since 0.1.0
 * @category constructors
 */
export const boolean = (value: boolean): Scalar => ({ _tag: "Boolean", value });

/**
 * An instant scalar, in epoch milliseconds.
 *
 * @since 0.1.0
 * @category constructors
 */
export const instant = (epochMillis: number): Scalar => ({ _tag: "Instant", value: epochMillis });

// ---------------------------------------------------------------------------
// Predicate
// ---------------------------------------------------------------------------

/**
 * Holds when every predicate in `predicates` holds.
 *
 * @since 0.1.0
 * @category models
 */
export interface And {
  readonly _tag: "And";
  readonly predicates: ReadonlyArray<ScopePredicate>;
}

/**
 * Holds when at least one predicate in `predicates` holds.
 *
 * @since 0.1.0
 * @category models
 */
export interface Or {
  readonly _tag: "Or";
  readonly predicates: ReadonlyArray<ScopePredicate>;
}

/**
 * Holds when `predicate` does not.
 *
 * @since 0.1.0
 * @category models
 */
export interface Not {
  readonly _tag: "Not";
  readonly predicate: ScopePredicate;
}

/**
 * Holds when `attribute` is present and equal to `value`. An absent attribute
 * makes it false, never unknown.
 *
 * @since 0.1.0
 * @category models
 */
export interface Eq {
  readonly _tag: "Eq";
  readonly attribute: string;
  readonly value: Scalar;
}

/**
 * Holds when `attribute` is present and `attribute op value` holds.
 *
 * @since 0.1.0
 * @category models
 */
export interface Compare {
  readonly _tag: "Compare";
  readonly op: "lt" | "lte" | "gt" | "gte";
  readonly attribute: string;
  readonly value: Scalar;
}

/**
 * Holds when `attribute` is absent (SQL `NULL`).
 *
 * @since 0.1.0
 * @category models
 */
export interface IsNull {
  readonly _tag: "IsNull";
  readonly attribute: string;
}

/**
 * Holds when `attribute` is present and a member of the named set `set`. The
 * set is resolved by the application: a subquery for a list, a membership test
 * for one row.
 *
 * @since 0.1.0
 * @category models
 */
export interface InSet {
  readonly _tag: "InSet";
  readonly attribute: string;
  readonly set: string;
}

/**
 * Holds when the array `attribute` is present and, by `op`:
 *
 * - `containsAll`: holds every scalar of `values`;
 * - `containsAny`: holds at least one of them;
 * - `within`: holds nothing that is not among them (its elements are a
 *   subset of `values`; an empty array is within anything).
 *
 * Elements compare as {@link Eq} does: an element equal to a scalar's value.
 *
 * @since 0.13.0
 * @category models
 */
export interface ArrayOp {
  readonly _tag: "ArrayOp";
  readonly op: "containsAll" | "containsAny" | "within";
  readonly attribute: string;
  readonly values: ReadonlyArray<Scalar>;
}

type ScopePredicate = And | Or | Not | Eq | Compare | IsNull | InSet | ArrayOp;

export type {
  /**
   * A two-valued boolean expression over one resource's attributes, comparing
   * them only with {@link Scalar}s and named sets.
   *
   * @since 0.1.0
   * @category models
   */
  ScopePredicate as Predicate,
};

// ---------------------------------------------------------------------------
// Read scope
// ---------------------------------------------------------------------------

/**
 * Every row: a renderer emits no filter.
 *
 * @since 0.1.0
 * @category models
 */
export interface AllowAll {
  readonly _tag: "AllowAll";
}

/**
 * No row: a renderer need not query at all.
 *
 * @since 0.1.0
 * @category models
 */
export interface Deny {
  readonly _tag: "Deny";
}

/**
 * The rows `predicate` admits. `sets` names every set the predicate refers to,
 * sorted, so a renderer can check it can resolve each before it renders.
 *
 * @since 0.1.0
 * @category models
 */
export interface Filter {
  readonly _tag: "Filter";
  readonly predicate: ScopePredicate;
  readonly sets: ReadonlyArray<string>;
}

/**
 * Which rows a principal may read: all of them, none of them, or the ones a
 * {@link Predicate} admits.
 *
 * @since 0.1.0
 * @category models
 */
export type ReadScope = AllowAll | Deny | Filter;

/**
 * The scope that admits every row.
 *
 * @since 0.1.0
 * @category constructors
 */
export const allowAll: ReadScope = { _tag: "AllowAll" };

/**
 * The scope that admits no row.
 *
 * @since 0.1.0
 * @category constructors
 */
export const deny: ReadScope = { _tag: "Deny" };

// ---------------------------------------------------------------------------
// Simplifying constructors
// ---------------------------------------------------------------------------

/** A predicate under construction; constants fold away before one is returned. */
type Expr = ScopePredicate | boolean;

const conjunction = (parts: ReadonlyArray<Expr>): Expr => {
  if (parts.includes(false)) return false;
  const terms = parts
    .filter((part): part is ScopePredicate => part !== true)
    .flatMap((part): ReadonlyArray<ScopePredicate> =>
      Predicate.isTagged(part, "And") ? part.predicates : [part],
    );
  return Array.match(terms, {
    onEmpty: (): Expr => true,
    onNonEmpty: (all): Expr =>
      all.length === 1 ? Array.headNonEmpty(all) : { _tag: "And", predicates: all },
  });
};

const disjunction = (parts: ReadonlyArray<Expr>): Expr => {
  if (parts.includes(true)) return true;
  const terms = parts
    .filter((part): part is ScopePredicate => part !== false)
    .flatMap((part): ReadonlyArray<ScopePredicate> =>
      Predicate.isTagged(part, "Or") ? part.predicates : [part],
    );
  return Array.match(terms, {
    onEmpty: (): Expr => false,
    onNonEmpty: (all): Expr =>
      all.length === 1 ? Array.headNonEmpty(all) : { _tag: "Or", predicates: all },
  });
};

const negation = (part: Expr): Expr =>
  Predicate.isBoolean(part)
    ? !part
    : Predicate.isTagged(part, "Not")
      ? part.predicate
      : { _tag: "Not", predicate: part };

const setsOf = (predicate: ScopePredicate): ReadonlyArray<string> =>
  Match.valueTags(predicate, {
    And: ({ predicates }) => Array.flatMap(predicates, setsOf),
    Or: ({ predicates }) => Array.flatMap(predicates, setsOf),
    Not: ({ predicate: inner }) => setsOf(inner),
    Eq: () => [],
    Compare: () => [],
    IsNull: () => [],
    InSet: ({ set }) => [set],
    ArrayOp: () => [],
  });

/**
 * Every attribute a predicate reads, sorted and without repeats: what a
 * renderer must have a column for.
 *
 * @since 0.1.0
 * @category evaluation
 */
export const attributes = (predicate: ScopePredicate): ReadonlyArray<string> => {
  const read = (inner: ScopePredicate): ReadonlyArray<string> =>
    Match.valueTags(inner, {
      And: ({ predicates }) => Array.flatMap(predicates, read),
      Or: ({ predicates }) => Array.flatMap(predicates, read),
      Not: ({ predicate: negated }) => read(negated),
      Eq: ({ attribute }) => [attribute],
      Compare: ({ attribute }) => [attribute],
      IsNull: ({ attribute }) => [attribute],
      InSet: ({ attribute }) => [attribute],
      ArrayOp: ({ attribute }) => [attribute],
    });
  return Array.dedupe(Array.sort(read(predicate), Order.String));
};

const toScope = (expr: Expr): ReadScope =>
  Predicate.isBoolean(expr)
    ? expr
      ? allowAll
      : deny
    : {
        _tag: "Filter",
        predicate: expr,
        sets: Array.dedupe(Array.sort(setsOf(expr), Order.String)),
      };

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

/**
 * What one element of an array attribute holds: a {@link ScalarKind}, or
 * `{ entity: type }` for entity references of one type, bound as their ids.
 *
 * @since 0.13.0
 * @category models
 */
export type ElementKind = ScalarKind | { readonly entity: string };

/**
 * What a resource attribute holds, as the compiler needs to know it: one of
 * the {@link ScalarKind}s, `{ entity: type }` for an attribute whose value is
 * an entity reference of one type, bound as that entity's id (text), or
 * `{ array: element }` for an array of such values (a set of compartments or
 * caveats), which `contains`, `containsAll` and `containsAny` compile over
 * as {@link ArrayOp}s.
 *
 * @since 0.1.0
 * @category models
 */
export type AttributeKind = ElementKind | { readonly array: ElementKind };

/**
 * A context fact that is a set membership rather than a value: while
 * compiling, `context[<key>]` is read as "`resource[attribute]` is in the
 * named set `set`". The row-level decision supplies the fact as a boolean;
 * the compiled scope names the set instead.
 *
 * @since 0.1.0
 * @category models
 */
export interface SetFact {
  readonly attribute: string;
  readonly set: string;
}

/**
 * The binding a policy set is compiled against: the resource type the scope
 * is for, the attributes a predicate may read and what each holds, and the
 * context facts that are set memberships.
 *
 * @since 0.1.0
 * @category models
 */
export interface Binding {
  readonly resourceType: string;
  readonly attributes: Readonly<Record<string, AttributeKind>>;
  readonly setFacts?: Readonly<Record<string, SetFact>>;
}

/**
 * The request a scope is compiled for: everything a decision needs except the
 * resource. `slice` holds the principal's side (its entity and ancestors);
 * `context` the request context, without the set facts.
 *
 * @since 0.1.0
 * @category models
 */
export interface ScopeRequest {
  readonly principal: Entity.EntityRef;
  readonly action: Entity.EntityRef;
  readonly context?: Readonly<Record<string, Entity.AttributeValue>>;
  readonly slice?: Entity.EntitySlice;
}

/**
 * A compilation result: the scope, when the policy set compiles exactly, or
 * the reasons it doesn't. An inexact policy set has no scope, because an
 * approximate filter is either a privacy leak or a wrong total.
 *
 * @since 0.1.0
 * @category models
 */
export type Compiled =
  | { readonly _tag: "Exact"; readonly scope: ReadScope }
  | { readonly _tag: "Inexact"; readonly reasons: ReadonlyArray<string> };

/**
 * A condition, partially evaluated: the rows on which it is true, false, and an
 * evaluation error (the kernel's three outcomes). The three always partition
 * the rows, which is what lets a forbid deny on an error.
 */
interface Outcomes {
  readonly t: Expr;
  readonly f: Expr;
  readonly e: Expr;
}

type Partial = { readonly _tag: "Ok"; readonly outcomes: Outcomes } | Unsupported;
interface Unsupported {
  readonly _tag: "Unsupported";
  readonly reasons: ReadonlyArray<string>;
}

const unsupported = (reason: string): Unsupported => ({ _tag: "Unsupported", reasons: [reason] });
const decided = (outcomes: Outcomes): Partial => ({ _tag: "Ok", outcomes });
const constant = (value: boolean): Partial => decided({ t: value, f: !value, e: false });
const errored: Partial = decided({ t: false, f: false, e: true });

/** An operand, resolved as far as the request allows. */
type Operand =
  | { readonly _tag: "Known"; readonly value: Entity.AttributeValue }
  | { readonly _tag: "Absent" }
  | { readonly _tag: "Attribute"; readonly name: string; readonly kind: AttributeKind }
  | { readonly _tag: "Fact"; readonly fact: SetFact }
  | Unsupported;

const isNull = (attribute: string): ScopePredicate => ({ _tag: "IsNull", attribute });
const present = (attribute: string): Expr => negation(isNull(attribute));
const member = (fact: SetFact): ScopePredicate => ({
  _tag: "InSet",
  attribute: fact.attribute,
  set: fact.set,
});

/** The scalar a value of `kind` binds as, or `None` when `value` is no value of `kind`. */
const scalarOf = (kind: ElementKind, value: Entity.AttributeValue): Option.Option<Scalar> => {
  if (!Predicate.isString(kind)) {
    // An empty id or type names no entity, so it equals no row,
    // as in the kernel.
    return Predicate.isObject(value) &&
      Entity.isEntityValue(value) &&
      value.__entity.type === kind.entity &&
      Entity.namesEntity(value.__entity)
      ? Option.some(text(value.__entity.id))
      : Option.none();
  }
  return Match.value(kind).pipe(
    Match.when("Text", () =>
      Predicate.isString(value) ? Option.some(text(value)) : Option.none(),
    ),
    Match.when("Boolean", () =>
      Predicate.isBoolean(value) ? Option.some(boolean(value)) : Option.none(),
    ),
    Match.when("Integer", () =>
      Predicate.isNumber(value) && Number.isInteger(value)
        ? Option.some(integer(value))
        : Option.none(),
    ),
    Match.when("Double", () =>
      Predicate.isNumber(value) ? Option.some(double(value)) : Option.none(),
    ),
    Match.when("Instant", () =>
      Predicate.isNumber(value) ? Option.some(instant(value)) : Option.none(),
    ),
    Match.exhaustive,
  );
};

const isValueArray = (
  value: Entity.AttributeValue,
): value is ReadonlyArray<Entity.AttributeValue> => globalThis.Array.isArray(value);

const isRowArray = (value: Row[string]): value is ReadonlyArray<string | number | boolean | null> =>
  globalThis.Array.isArray(value);

const isArrayKind = (kind: AttributeKind): kind is { readonly array: ElementKind } =>
  Predicate.isObject(kind) && Predicate.hasProperty(kind, "array");

/** The atom "`name` is present and equals `value`", or `false` when no value of `kind` can. */
const equalsAtom = (name: string, kind: ElementKind, value: Entity.AttributeValue): Expr => {
  return Option.match(scalarOf(kind, value), {
    onNone: (): Expr => false,
    onSome: (scalar): Expr => ({ _tag: "Eq", attribute: name, value: scalar }),
  });
};

const numericScalar = (kind: AttributeKind, value: number): Option.Option<Scalar> =>
  kind === "Integer"
    ? Option.some(integer(value))
    : kind === "Double"
      ? Option.some(double(value))
      : kind === "Instant"
        ? Option.some(instant(value))
        : Option.none();

interface Env {
  readonly binding: Binding;
  readonly request: Policy.PolicyRequest;
  readonly slice: Entity.EntitySlice;
}

/** A bound resource attribute, or why the read isn't one. */
const resourceOperand = (binding: Binding, path: ReadonlyArray<string>): Operand => {
  const [name, ...rest] = path;
  const kind = name === undefined ? undefined : binding.attributes[name];
  return kind === undefined || name === undefined || Array.isReadonlyArrayNonEmpty(rest)
    ? unsupported(`resource.${path.join(".")} is not a bound attribute`)
    : { _tag: "Attribute", name, kind };
};

/** The set fact a context read names, if any. */
const setFactOf = (binding: Binding, attr: Condition.Attr): Option.Option<SetFact> => {
  const head = attr.path[0];
  return attr.of === "context" && head !== undefined && binding.setFacts !== undefined
    ? Record.get(binding.setFacts, head)
    : Option.none();
};

/** A read the request decides on its own: its value, or absent. */
const requestOperand = (env: Env, attr: Condition.Attr): Operand => {
  const evaluated = Condition.evaluateOperand(env.slice, env.request, attr);
  return evaluated.ok ? { _tag: "Known", value: evaluated.value } : { _tag: "Absent" };
};

const attrOperand = (env: Env, attr: Condition.Attr): Operand => {
  if (attr.of === "resource") return resourceOperand(env.binding, attr.path);
  const fact = setFactOf(env.binding, attr);
  if (Option.isNone(fact)) return requestOperand(env, attr);
  // A set fact is a boolean: it has no fields to read.
  return attr.path.length === 1 ? { _tag: "Fact", fact: fact.value } : { _tag: "Absent" };
};

const resolveOperand = (env: Env, operand: Condition.Operand): Operand =>
  Match.valueTags(operand, {
    Lit: ({ value }): Operand => ({ _tag: "Known", value }),
    SlotRef: ({ of }): Operand =>
      of === "resource"
        ? unsupported("the resource reference itself is not a bound attribute")
        : { _tag: "Known", value: Entity.entityValue(env.request[of]) },
    Attr: (attr): Operand => attrOperand(env, attr),
  });

const flip = (op: Compare["op"]): Compare["op"] =>
  op === "lt" ? "gt" : op === "gt" ? "lt" : op === "lte" ? "gte" : "lte";

/** `Eq` with one side bound to a row: the attribute or the set fact against a known value. */
const equalsRow = (row: Operand, value: Entity.AttributeValue): Partial => {
  if (Predicate.isTagged(row, "Fact")) {
    const inSet = member(row.fact);
    return value === true
      ? decided({ t: inSet, f: negation(inSet), e: false })
      : value === false
        ? decided({ t: negation(inSet), f: inSet, e: false })
        : constant(false);
  }
  if (!Predicate.isTagged(row, "Attribute")) return unsupported("internal: not a row operand");
  if (isArrayKind(row.kind)) return unsupported(`equality on the array resource.${row.name}`);
  const atom = equalsAtom(row.name, row.kind, value);
  return decided({
    t: atom,
    f: conjunction([present(row.name), negation(atom)]),
    e: isNull(row.name),
  });
};

/** `Compare` with the attribute on the left: `attribute op value`. */
const compareRow = (row: Operand, op: Compare["op"], value: Entity.AttributeValue): Partial => {
  // A set fact is a boolean, never a number: the comparison errors.
  if (!Predicate.isTagged(row, "Attribute")) return errored;
  const scalar = Predicate.isNumber(value) ? numericScalar(row.kind, value) : Option.none();
  if (Option.isNone(scalar)) return errored;
  const atom: ScopePredicate = { _tag: "Compare", op, attribute: row.name, value: scalar.value };
  return decided({
    t: atom,
    f: conjunction([present(row.name), negation(atom)]),
    e: isNull(row.name),
  });
};

/** The first operand that makes a comparison unsupported or an error on every row, if any. */
const failing = (left: Operand, right: Operand): Option.Option<Partial> => {
  if (Predicate.isTagged(left, "Unsupported")) return Option.some(left);
  if (Predicate.isTagged(right, "Unsupported")) return Option.some(right);
  // Either side failing to evaluate makes the whole comparison an error, on every row.
  return Predicate.isTagged(left, "Absent") || Predicate.isTagged(right, "Absent")
    ? Option.some(errored)
    : Option.none();
};

const binary = (
  left: Operand,
  right: Operand,
  onRow: (row: Operand, value: Entity.AttributeValue, rowOnLeft: boolean) => Partial,
): Partial => {
  const failed = failing(left, right);
  if (Option.isSome(failed)) return failed.value;
  if (Predicate.isTagged(left, "Known")) return onRow(right, left.value, false);
  if (Predicate.isTagged(right, "Known")) return onRow(left, right.value, true);
  return unsupported("a comparison between two row values");
};

/** True, false and error over a row attribute whose present value satisfies `atom`. */
const presentAtom = (name: string, atom: Expr): Partial =>
  decided({
    t: conjunction([present(name), atom]),
    f: conjunction([present(name), negation(atom)]),
    e: isNull(name),
  });

/** The row array `row` tested against known values by `op`; `known` must be an array. */
const arrayOpRow = (row: Operand, op: ArrayOp["op"], known: Entity.AttributeValue): Partial => {
  // A set fact is a boolean and a scalar attribute is no array: either errors.
  if (!Predicate.isTagged(row, "Attribute") || !isArrayKind(row.kind)) return errored;
  if (!isValueArray(known)) return errored;
  const element = row.kind.array;
  const scalars = Array.map(known, (value) => scalarOf(element, value));
  const bound = Array.getSomes(scalars);
  // A value no element of the row can equal: `containsAll` cannot hold, and
  // `containsAny` and `within` simply never match it.
  if (op === "containsAll" && bound.length < scalars.length) return presentAtom(row.name, false);
  const atom: ScopePredicate = { _tag: "ArrayOp", op, attribute: row.name, values: bound };
  return presentAtom(row.name, atom);
};

/** `contains(collection, value)` with one side bound to a row. */
const containsRow = (collection: Operand, value: Operand): Partial => {
  const failed = failing(collection, value);
  if (Option.isSome(failed)) return failed.value;
  if (Predicate.isTagged(value, "Known"))
    return arrayOpRow(collection, "containsAll", [value.value]);
  if (!Predicate.isTagged(collection, "Known"))
    return unsupported("a containment between two row values");
  // A known array and a row scalar: the row equals one of its elements.
  if (!isValueArray(collection.value)) return errored;
  if (!Predicate.isTagged(value, "Attribute") || isArrayKind(value.kind)) {
    return unsupported("`contains` of a row array or set fact");
  }
  const { name, kind } = value;
  return presentAtom(
    name,
    disjunction(Array.map(collection.value, (item) => equalsAtom(name, kind, item))),
  );
};

/** `containsAll` / `containsAny` with one side bound to a row. */
const setOpRow = (
  op: "containsAll" | "containsAny",
  collection: Operand,
  values: Operand,
): Partial => {
  const failed = failing(collection, values);
  if (Option.isSome(failed)) return failed.value;
  if (Predicate.isTagged(values, "Known")) return arrayOpRow(collection, op, values.value);
  if (Predicate.isTagged(collection, "Known")) {
    // The row's values against a known collection: "all of the row's are in
    // it" is the row within it; overlap is symmetric.
    return arrayOpRow(values, op === "containsAll" ? "within" : "containsAny", collection.value);
  }
  return unsupported("a containment between two row values");
};

/** Whether a condition reads anything of the row (a resource attribute or a set fact). */
const readsRow = (binding: Binding, condition: Condition.Condition): boolean => {
  const operandReads = (operand: Condition.Operand): boolean =>
    Match.valueTags(operand, {
      Lit: () => false,
      SlotRef: ({ of }) => of === "resource",
      Attr: ({ of, path }) =>
        of === "resource" ||
        (of === "context" && path[0] !== undefined && binding.setFacts?.[path[0]] !== undefined),
    });
  return Match.valueTags(condition, {
    And: ({ conditions }) => conditions.some((inner) => readsRow(binding, inner)),
    Or: ({ conditions }) => conditions.some((inner) => readsRow(binding, inner)),
    Not: ({ condition: inner }) => readsRow(binding, inner),
    Eq: ({ left, right }) => operandReads(left) || operandReads(right),
    Compare: ({ left, right }) => operandReads(left) || operandReads(right),
    Contains: ({ collection, value }) => operandReads(collection) || operandReads(value),
    ContainsAll: ({ collection, values }) => operandReads(collection) || operandReads(values),
    ContainsAny: ({ collection, values }) => operandReads(collection) || operandReads(values),
    In: ({ left, right }) => operandReads(left) || operandReads(right),
    Has: ({ of, path }) =>
      of === "resource" ||
      (of === "context" && path[0] !== undefined && binding.setFacts?.[path[0]] !== undefined),
  });
};

const combine = (
  parts: ReadonlyArray<Partial>,
  step: (acc: Outcomes, next: Outcomes) => Outcomes,
  initial: Outcomes,
): Partial => {
  const reasons = Array.flatMap(parts, (part) =>
    Predicate.isTagged(part, "Unsupported") ? part.reasons : [],
  );
  if (Array.isReadonlyArrayNonEmpty(reasons)) return { _tag: "Unsupported", reasons };
  return decided(
    Array.reduce(parts, initial, (acc, part) =>
      Predicate.isTagged(part, "Ok") ? step(acc, part.outcomes) : acc,
    ),
  );
};

/**
 * Partially evaluate a condition over the unbound row. `And` and `Or` follow
 * the kernel's left-to-right short circuit: the first `false` (or `true`) or
 * the first error decides, so a later operand only counts on the rows where
 * every earlier one was true (or false).
 */
const partial = (env: Env, condition: Condition.Condition): Partial => {
  if (!readsRow(env.binding, condition)) {
    const result = Condition.evaluate(env.slice, env.request, condition);
    return result.ok ? constant(result.value) : errored;
  }
  return Match.valueTags(condition, {
    And: ({ conditions }) =>
      combine(
        Array.map(conditions, (inner) => partial(env, inner)),
        (acc, next) => ({
          t: conjunction([acc.t, next.t]),
          f: disjunction([acc.f, conjunction([acc.t, next.f])]),
          e: disjunction([acc.e, conjunction([acc.t, next.e])]),
        }),
        { t: true, f: false, e: false },
      ),
    Or: ({ conditions }) =>
      combine(
        Array.map(conditions, (inner) => partial(env, inner)),
        (acc, next) => ({
          t: disjunction([acc.t, conjunction([acc.f, next.t])]),
          f: conjunction([acc.f, next.f]),
          e: disjunction([acc.e, conjunction([acc.f, next.e])]),
        }),
        { t: false, f: true, e: false },
      ),
    Not: ({ condition: inner }): Partial => {
      const result = partial(env, inner);
      return Predicate.isTagged(result, "Ok")
        ? decided({ t: result.outcomes.f, f: result.outcomes.t, e: result.outcomes.e })
        : result;
    },
    Eq: ({ left, right }) =>
      binary(resolveOperand(env, left), resolveOperand(env, right), (row, value) =>
        equalsRow(row, value),
      ),
    Compare: ({ op, left, right }) =>
      binary(resolveOperand(env, left), resolveOperand(env, right), (row, value, rowOnLeft) =>
        compareRow(row, rowOnLeft ? op : flip(op), value),
      ),
    Contains: ({ collection, value }) =>
      containsRow(resolveOperand(env, collection), resolveOperand(env, value)),
    ContainsAll: ({ collection, values }) =>
      setOpRow("containsAll", resolveOperand(env, collection), resolveOperand(env, values)),
    ContainsAny: ({ collection, values }) =>
      setOpRow("containsAny", resolveOperand(env, collection), resolveOperand(env, values)),
    In: () => unsupported("entity-hierarchy `in` over a row value"),
    Has: ({ of, path }): Partial => {
      const [head, ...rest] = path;
      if (of === "context") return constant(Array.isReadonlyArrayEmpty(rest));
      const kind = head === undefined ? undefined : env.binding.attributes[head];
      return kind === undefined || head === undefined || Array.isReadonlyArrayNonEmpty(rest)
        ? unsupported(`resource.${path.join(".")} is not a bound attribute`)
        : decided({ t: present(head), f: isNull(head), e: false });
    },
  });
};

/**
 * The resource a compile stands in for the unbound row: never in the slice,
 * and its id is never read (a resource `eq` scope or a read of the resource
 * reference itself is unsupported), but it must name an entity, or the kernel
 * refuses the request.
 */
const placeholder = (binding: Binding): Entity.EntityRef => Entity.ref(binding.resourceType, "row");

/** Whether a policy's principal and action scopes apply, decided by the kernel itself. */
const scopesApply = (env: Env, policy: Policy.DeclarativePolicy): boolean =>
  Policy.decidePure(
    [{ ...Struct.omit(policy, ["when"]), resource: Policy.any }],
    env.request,
    env.slice,
  ).outcomes.some((outcome) => outcome.result === "matched");

/** Whether a policy's resource scope can apply to rows of the bound type: `None` when it is undecidable. */
const resourceScopeApplies = (binding: Binding, scope: Policy.Scope): Option.Option<boolean> =>
  Match.valueTags(scope, {
    any: () => Option.some(true),
    is: ({ entityType }) => Option.some(entityType === binding.resourceType),
    // One named resource, or a hierarchy: neither is a column of the row.
    eq: ({ ref }) => (ref.type === binding.resourceType ? Option.none() : Option.some(false)),
    in: () => Option.none(),
  });

const policyOutcomes = (env: Env, policy: Policy.DeclarativePolicy): Partial => {
  const resourceScope = resourceScopeApplies(env.binding, policy.resource);
  if (Option.contains(resourceScope, false) || !scopesApply(env, policy)) return constant(false);
  if (Option.isNone(resourceScope)) {
    return unsupported(`policy ${policy.id}: a resource scope naming one resource or a hierarchy`);
  }
  if (policy.when === undefined) return constant(true);
  const outcomes = partial(env, policy.when);
  return Predicate.isTagged(outcomes, "Ok")
    ? outcomes
    : {
        _tag: "Unsupported",
        reasons: Array.map(outcomes.reasons, (reason) => `policy ${policy.id}: ${reason}`),
      };
};

/**
 * Compile a declarative policy set into the read scope of one principal and
 * action over every resource of `binding.resourceType`.
 *
 * The scope admits exactly the rows `Policy.decidePure` would allow, with each
 * row's attributes in the resource entity and each set fact in the context.
 * When some applicable policy reads the row in a way a {@link Predicate} can't
 * express, the result is `Inexact` with the reasons, never an approximation.
 *
 * A principal or action with an empty id or type names no entity: the kernel
 * refuses every row for it (`"invalid-request"`), so the scope is
 * {@link deny}. So is a binding whose `resourceType` is empty,
 * since the kernel refuses each of its rows.
 *
 * @since 0.1.0
 * @category compilation
 */
export const compile = (
  policies: ReadonlyArray<Policy.DeclarativePolicy>,
  binding: Binding,
  request: ScopeRequest,
): Compiled => {
  if (!Entity.namesEntity(request.principal) || !Entity.namesEntity(request.action)) {
    return { _tag: "Exact", scope: deny };
  }
  const env: Env = {
    binding,
    request: Policy.request({
      principal: request.principal,
      action: request.action,
      resource: placeholder(binding),
      context: request.context ?? {},
    }),
    slice: request.slice ?? Entity.emptySlice,
  };
  const evaluated = Array.map(policies, (policy) => ({
    policy,
    outcome: policyOutcomes(env, policy),
  }));
  const reasons = Array.flatMap(evaluated, ({ outcome }) =>
    Predicate.isTagged(outcome, "Unsupported") ? outcome.reasons : [],
  );
  if (Array.isReadonlyArrayNonEmpty(reasons)) return { _tag: "Inexact", reasons };
  const ok = Array.flatMap(evaluated, ({ policy, outcome }) =>
    Predicate.isTagged(outcome, "Ok")
      ? [{ effect: policy.effect, outcomes: outcome.outcomes }]
      : [],
  );
  // A matched permit grants; a matched or errored forbid denies, and wins.
  const permitted = disjunction(
    Array.map(
      Array.filter(ok, ({ effect }) => effect === "permit"),
      ({ outcomes }) => outcomes.t,
    ),
  );
  const forbidden = disjunction(
    Array.map(
      Array.filter(ok, ({ effect }) => effect === "forbid"),
      ({ outcomes }) => disjunction([outcomes.t, outcomes.e]),
    ),
  );
  return { _tag: "Exact", scope: toScope(conjunction([permitted, negation(forbidden)])) };
};

// ---------------------------------------------------------------------------
// Using a scope
// ---------------------------------------------------------------------------

/**
 * One row's attribute values, as a renderer binds them: a scalar's value, an
 * array of them for an array attribute (with any `null` element it stores), or
 * `null` / `undefined` for an absent attribute. An entity-valued attribute (or
 * element) holds the entity's id.
 *
 * @since 0.1.0
 * @category models
 */
export type Row = Readonly<
  Record<
    string,
    string | number | boolean | ReadonlyArray<string | number | boolean | null> | null | undefined
  >
>;

const holds = (
  predicate: ScopePredicate,
  row: Row,
  inSet: (set: string, value: string | number | boolean) => boolean,
): boolean =>
  Match.valueTags(predicate, {
    And: ({ predicates }) => predicates.every((inner) => holds(inner, row, inSet)),
    Or: ({ predicates }) => predicates.some((inner) => holds(inner, row, inSet)),
    Not: ({ predicate: inner }) => !holds(inner, row, inSet),
    IsNull: ({ attribute }) => row[attribute] === null || row[attribute] === undefined,
    Eq: ({ attribute, value }) => row[attribute] === value.value,
    ArrayOp: ({ op, attribute, values }) => {
      const actual = row[attribute];
      if (!isRowArray(actual)) return false;
      const wanted = Array.map(values, (scalar) => scalar.value);
      return op === "containsAll"
        ? wanted.every((value) => actual.includes(value))
        : op === "containsAny"
          ? wanted.some((value) => actual.includes(value))
          : actual.every((element) => element !== null && wanted.includes(element));
    },
    Compare: ({ op, attribute, value }) => {
      const actual = row[attribute];
      if (!Predicate.isNumber(actual) || !Predicate.isNumber(value.value)) return false;
      return op === "lt"
        ? actual < value.value
        : op === "lte"
          ? actual <= value.value
          : op === "gt"
            ? actual > value.value
            : actual >= value.value;
    },
    InSet: ({ attribute, set }) => {
      const actual = row[attribute];
      return actual !== null && actual !== undefined && !isRowArray(actual) && inSet(set, actual);
    },
  });

/**
 * The single-row form of a scope: whether it admits `row`, with each named set
 * answered by `inSet`. This is the same residual a list renders, so a row
 * check and a list filter compiled from one policy set cannot disagree.
 *
 * @since 0.1.0
 * @category evaluation
 */
export const matches = (
  scope: ReadScope,
  row: Row,
  inSet: (set: string, value: string | number | boolean) => boolean = () => false,
): boolean =>
  Match.valueTags(scope, {
    AllowAll: () => true,
    Deny: () => false,
    Filter: ({ predicate }) => holds(predicate, row, inSet),
  });

/**
 * Drop every named set `isAvailable` rejects, narrowing the scope: an
 * occurrence the predicate uses positively becomes false, and one under a
 * negation becomes true, so an unresolvable set can only remove rows. Never
 * widens, never drops a conjunct.
 *
 * @since 0.1.0
 * @category evaluation
 */
export const withoutSets = (scope: ReadScope, isAvailable: (set: string) => boolean): ReadScope => {
  const narrow = (predicate: ScopePredicate, positive: boolean): Expr =>
    Match.valueTags(predicate, {
      And: ({ predicates }) =>
        conjunction(Array.map(predicates, (inner) => narrow(inner, positive))),
      Or: ({ predicates }) =>
        disjunction(Array.map(predicates, (inner) => narrow(inner, positive))),
      Not: ({ predicate: inner }) => negation(narrow(inner, !positive)),
      Eq: (atom): Expr => atom,
      Compare: (atom): Expr => atom,
      IsNull: (atom): Expr => atom,
      ArrayOp: (atom): Expr => atom,
      InSet: (atom): Expr => (isAvailable(atom.set) ? atom : !positive),
    });
  return Predicate.isTagged(scope, "Filter") ? toScope(narrow(scope.predicate, true)) : scope;
};
