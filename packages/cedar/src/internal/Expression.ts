/**
 * Conditions to and from Cedar JSON expressions. Both directions are exact:
 * what the other side would read differently is a `CedarUnsupported`.
 */
import * as Array from "effect/Array";
import * as HashMap from "effect/HashMap";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import type { CedarValueJson, Expr, TypeAndId } from "@cedar-policy/cedar-wasm";
import { Condition, Entity } from "@thomasfosterau/effect-auth";
import { unsupported, type CedarUnsupported } from "./Unsupported.ts";
import {
  cedarString,
  entityRefOf,
  fromCedarValue,
  isValueArray,
  holdsArray,
  maxDepth,
  toCedarValue,
} from "./Value.ts";

type Exported = Result.Result<Expr, CedarUnsupported>;
type Imported<A> = Result.Result<A, CedarUnsupported>;

// ---------------------------------------------------------------------------
// The one place the two equalities differ
// ---------------------------------------------------------------------------

const literalHolds = (
  operand: Condition.Operand,
  test: (value: Entity.AttributeValue) => boolean,
): boolean => Predicate.isTagged(operand, "Lit") && test(operand.value);

const holdsNestedArray = (value: Entity.AttributeValue): boolean =>
  isValueArray(value) ? Array.some(value, holdsArray) : holdsArray(value);

/**
 * The kernel compares arrays in order; Cedar has only sets, which ignore order
 * and repeats. A literal array is refused wherever it would be compared,
 * rather than used as a collection.
 */
const comparesArray = (condition: Condition.Condition): boolean =>
  Match.valueTags(condition, {
    Eq: ({ left, right }) => literalHolds(left, holdsArray) || literalHolds(right, holdsArray),
    Contains: ({ collection, value }) =>
      literalHolds(collection, holdsNestedArray) || literalHolds(value, holdsArray),
    ContainsAll: ({ collection, values }) =>
      literalHolds(collection, holdsNestedArray) || literalHolds(values, holdsNestedArray),
    ContainsAny: ({ collection, values }) =>
      literalHolds(collection, holdsNestedArray) || literalHolds(values, holdsNestedArray),
    // The kernel's `in` takes one entity on the right; Cedar's takes a set too.
    In: ({ right }) => literalHolds(right, Array.isArray),
    And: () => false,
    Or: () => false,
    Not: () => false,
    Compare: () => false,
    Has: () => false,
  });

const setComparison = unsupported(
  "set comparison",
  "the kernel compares arrays in order and Cedar compares sets without one",
);

const comparable = (condition: Condition.Condition): Imported<Condition.Condition> =>
  comparesArray(condition) ? setComparison : Result.succeed(condition);

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

const binary = {
  "&&": (left: Expr, right: Expr): Expr => ({ "&&": { left, right } }),
  "||": (left: Expr, right: Expr): Expr => ({ "||": { left, right } }),
  "==": (left: Expr, right: Expr): Expr => ({ "==": { left, right } }),
  "!=": (left: Expr, right: Expr): Expr => ({ "!=": { left, right } }),
  "<": (left: Expr, right: Expr): Expr => ({ "<": { left, right } }),
  "<=": (left: Expr, right: Expr): Expr => ({ "<=": { left, right } }),
  ">": (left: Expr, right: Expr): Expr => ({ ">": { left, right } }),
  ">=": (left: Expr, right: Expr): Expr => ({ ">=": { left, right } }),
  in: (left: Expr, right: Expr): Expr => ({ in: { left, right } }),
  contains: (left: Expr, right: Expr): Expr => ({ contains: { left, right } }),
  containsAll: (left: Expr, right: Expr): Expr => ({ containsAll: { left, right } }),
  containsAny: (left: Expr, right: Expr): Expr => ({ containsAny: { left, right } }),
};

const isCedarEntity = (value: CedarValueJson): value is { __entity: TypeAndId } =>
  Predicate.hasProperty(value, "__entity");

/** A checked value as the expression Cedar's own parser gives for it. */
const valueExpr = (value: CedarValueJson): Expr => {
  if (Array.isArray(value)) return { Set: Array.map(value, valueExpr) };
  // `toCedarValue` gives neither `null` nor an extension value.
  return Predicate.isObject(value) && !isCedarEntity(value)
    ? { Record: Record.map(value, valueExpr) }
    : { Value: value };
};

const slotExpr = (of: Condition.RequestSlot): Expr => ({ Var: of });

const operandExpr = (operand: Condition.Operand): Exported =>
  Match.valueTags(operand, {
    Lit: ({ value }) => Result.map(toCedarValue(value), valueExpr),
    SlotRef: ({ of }): Exported => Result.succeed({ Var: of }),
    Attr: ({ of, path }) =>
      Result.map(Result.all(Array.map(path, cedarString)), (attrs) =>
        Array.reduce(attrs, slotExpr(of), (left, attr): Expr => ({ ".": { left, attr } })),
      ),
  });

const operands = (
  operator: keyof typeof binary,
  left: Condition.Operand,
  right: Condition.Operand,
): Exported =>
  Result.map(Result.all([operandExpr(left), operandExpr(right)]), ([firstExpr, secondExpr]) =>
    binary[operator](firstExpr, secondExpr),
  );

/** The value an empty `&&` or `||` has. */
const unitOf = { "&&": true, "||": false } as const;

const isUnit = (operator: "&&" | "||", expr: unknown): boolean =>
  Predicate.hasProperty(expr, "Value") && expr.Value === unitOf[operator];

const chainFrom = (operator: "&&" | "||", head: Expr, rest: ReadonlyArray<Expr>): Expr =>
  Array.reduce(rest, head, (left, right) => binary[operator](left, right));

/**
 * An n-ary `and` / `or` as a left-nested chain, as Cedar parses `a && b && c`.
 * A chain of fewer than two, or one whose head would read as part of it,
 * starts with the operator's unit (`true && …`), so that `fromChain` gives
 * back the same nesting.
 */
const toChain = (operator: "&&" | "||", exprs: ReadonlyArray<Expr>): Expr => {
  const plain = Option.filter(
    Array.head(exprs),
    (first) => exprs.length > 1 && !(operator in first) && !isUnit(operator, first),
  );
  return Option.match(plain, {
    onNone: () => chainFrom(operator, { Value: unitOf[operator] }, exprs),
    onSome: (first) => chainFrom(operator, first, Array.drop(exprs, 1)),
  });
};

const comparison = { lt: "<", lte: "<=", gt: ">", gte: ">=" } as const;

const conditionExpr = (condition: Condition.Condition): Exported =>
  Result.flatMap(comparable(condition), (checked) =>
    Match.valueTags(checked, {
      And: ({ conditions }) =>
        Result.map(Result.all(Array.map(conditions, conditionExpr)), (exprs) =>
          toChain("&&", exprs),
        ),
      Or: ({ conditions }) =>
        Result.map(Result.all(Array.map(conditions, conditionExpr)), (exprs) =>
          toChain("||", exprs),
        ),
      Not: ({ condition: negated }) =>
        Predicate.isTagged(negated, "Eq")
          ? comparesArray(negated)
            ? setComparison
            : operands("!=", negated.left, negated.right)
          : Result.map(conditionExpr(negated), (arg): Expr => ({ "!": { arg } })),
      Eq: ({ left, right }) => operands("==", left, right),
      Compare: ({ op, left, right }) => operands(comparison[op], left, right),
      Contains: ({ collection, value }) => operands("contains", collection, value),
      ContainsAll: ({ collection, values }) => operands("containsAll", collection, values),
      ContainsAny: ({ collection, values }) => operands("containsAny", collection, values),
      In: ({ left, right }) => operands("in", left, right),
      Has: ({ of, path }) =>
        Result.map(Result.all(Array.map(path, cedarString)), (attrs): Expr => ({
          has:
            attrs.length === 1
              ? { left: { Var: of }, attr: Array.getUnsafe(attrs, 0) }
              : { left: { Var: of }, attr: attrs },
        })),
    }),
  );

const beyondBounds = unsupported(
  "depth",
  `a condition nests at most ${Condition.maxDepth} levels and holds at most ${Condition.maxNodes} nodes`,
);

/** A condition as a Cedar JSON expression. */
export const toCedarExpr = (condition: Condition.Condition): Exported =>
  // Checked first, so the walk below cannot exhaust the stack.
  Condition.isWithinBounds(condition) ? conditionExpr(condition) : beyondBounds;

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

/** A Cedar JSON expression node: one operator and its body. */
const operatorOf = (json: unknown): Option.Option<readonly [string, unknown]> =>
  Predicate.isObject(json)
    ? Option.filter(Array.head(Record.toEntries(json)), () => Record.size(json) === 1)
    : Option.none();

const malformed = unsupported("expression", "not a Cedar JSON expression");

const fieldOf = (body: unknown, name: string): unknown =>
  Predicate.hasProperty(body, name) ? body[name] : undefined;

interface Spine {
  readonly root: unknown;
  readonly bodies: ReadonlyArray<unknown>;
}

/**
 * The left spine of a chain of one operator, innermost first: iterative, since
 * its length is the input's to choose.
 */
const spine = (operator: string, json: unknown): Spine => {
  const step = (node: unknown): Option.Option<unknown> =>
    Option.map(
      Option.filter(operatorOf(node), ([name]) => name === operator),
      ([, body]) => body,
    );
  const bodies = Array.unfold(json, (node) =>
    Option.map(step(node), (body) => [body, fieldOf(body, "left")] as const),
  );
  return {
    root: Option.match(Array.last(bodies), {
      onNone: () => json,
      onSome: (body) => fieldOf(body, "left"),
    }),
    bodies: Array.reverse(bodies),
  };
};

const slotNames = ["principal", "action", "resource", "context"] as const;

/** `principal.a.b` as its slot and path; the path is empty for the bare variable. */
const attributePath = (
  json: unknown,
): Imported<{ readonly of: Condition.RequestSlot; readonly path: ReadonlyArray<string> }> => {
  const { root, bodies } = spine(".", json);
  const slot = Array.findFirst(slotNames, (name) => fieldOf(root, "Var") === name);
  const path = Array.map(bodies, (body) => fieldOf(body, "attr"));
  return Option.isSome(slot) && Array.every(path, Predicate.isString)
    ? Result.succeed({ of: slot.value, path })
    : unsupported(
        ".",
        "the kernel reads attributes of principal, action, resource or context only",
      );
};

const literalOf = (json: unknown, depth: number): Imported<Entity.AttributeValue> => {
  if (depth > maxDepth) return beyondBounds;
  return Option.match(operatorOf(json), {
    onNone: () => malformed,
    onSome: ([operator, body]): Imported<Entity.AttributeValue> => {
      if (operator === "Value") return fromCedarValue(body, depth);
      if (operator === "Set" && Array.isArray(body)) {
        return Result.all(Array.map(body, (item: unknown) => literalOf(item, depth + 1)));
      }
      if (operator === "Record" && Predicate.isObject(body)) {
        return "__entity" in body || "__extn" in body
          ? unsupported("Record", "an attribute record cannot hold the key `__entity` or `__extn`")
          : Result.map(
              Result.all(
                Array.map(Record.toEntries(body), ([key, member]) =>
                  Result.map(literalOf(member, depth + 1), (value) => [key, value] as const),
                ),
              ),
              Record.fromEntries,
            );
      }
      return unsupported(operator, `the kernel cannot use \`${operator}\` inside a literal`);
    },
  });
};

const isPath = (path: ReadonlyArray<string>): path is readonly [string, ...string[]] =>
  Array.isReadonlyArrayNonEmpty(path);

const isStringPath = (names: unknown): names is readonly [string, ...string[]] =>
  Array.isArray(names) &&
  Array.isReadonlyArrayNonEmpty(names) &&
  Array.every(names, Predicate.isString);

const operandOf = (json: unknown, depth: number): Imported<Condition.Operand> =>
  Option.match(operatorOf(json), {
    onNone: () => malformed,
    onSome: ([operator]): Imported<Condition.Operand> => {
      if (operator === "Value" || operator === "Set" || operator === "Record") {
        return Result.map(literalOf(json, depth), Condition.lit);
      }
      if (operator !== "Var" && operator !== ".") {
        return unsupported(operator, `the kernel cannot use the value of \`${operator}\``);
      }
      return Result.flatMap(attributePath(json), ({ of, path }): Imported<Condition.Operand> => {
        if (isPath(path)) return Result.succeed(Condition.attr(of, ...path));
        return of === "context"
          ? unsupported(
              "context",
              "the kernel reads `context`'s attributes, never the whole record",
            )
          : Result.succeed({ _tag: "SlotRef", of });
      });
    },
  });

/** `left in [a, b]`, as one `in` per entity. */
export const inAny = (
  left: Condition.Operand,
  refs: ReadonlyArray<Entity.EntityRef>,
): Condition.Condition => {
  const each = Array.map(refs, (ref) => Condition.isIn(left, Condition.entityLit(ref)));
  return each.length === 1 ? Array.getUnsafe(each, 0) : Condition.or(...each);
};

const membership = (
  left: Condition.Operand,
  right: Condition.Operand,
): Imported<Condition.Condition> => {
  if (!Predicate.isTagged(right, "Lit") || !Array.isArray(right.value)) {
    return comparable(Condition.isIn(left, right));
  }
  const refs = Array.map(right.value, entityRefOf);
  return Array.isReadonlyArrayNonEmpty(refs) && Array.every(refs, Option.isSome)
    ? Result.succeed(inAny(left, Array.getSomes(refs)))
    : unsupported("in", "the right of `in` must be entities");
};

const presence = (body: unknown): Imported<Condition.Condition> => {
  const attr = fieldOf(body, "attr");
  const names = Predicate.isString(attr) ? [attr] : attr;
  if (!isStringPath(names)) return malformed;
  return Result.flatMap(attributePath(fieldOf(body, "left")), ({ of, path }) =>
    Array.isReadonlyArrayNonEmpty(path)
      ? unsupported(
          "has",
          // Cedar errors when `principal.a` is absent; the kernel's `has` answers false.
          "write `principal has a.b` for `principal.a has b`: the kernel's `has` tests a whole path",
        )
      : Result.succeed<Condition.Condition>(Condition.has(of, ...names)),
  );
};

type Build = (left: Condition.Operand, right: Condition.Operand) => Imported<Condition.Condition>;

const binaryBuilders = HashMap.fromIterable<string, Build>([
  ["==", (left, right) => comparable(Condition.eq(left, right))],
  ["!=", (left, right) => Result.map(comparable(Condition.eq(left, right)), Condition.not)],
  ["<", (left, right) => Result.succeed(Condition.lt(left, right))],
  ["<=", (left, right) => Result.succeed(Condition.lte(left, right))],
  [">", (left, right) => Result.succeed(Condition.gt(left, right))],
  [">=", (left, right) => Result.succeed(Condition.gte(left, right))],
  ["contains", (left, right) => comparable(Condition.contains(left, right))],
  ["containsAll", (left, right) => comparable(Condition.containsAll(left, right))],
  ["containsAny", (left, right) => comparable(Condition.containsAny(left, right))],
  ["in", membership],
]);

const fromChain = (
  operator: "&&" | "||",
  json: unknown,
  depth: number,
): Imported<Condition.Condition> => {
  const { root, bodies } = spine(operator, json);
  const rest = Array.map(bodies, (body) => fieldOf(body, "right"));
  const members = isUnit(operator, root) ? rest : [root, ...rest];
  return Result.map(
    Result.all(Array.map(members, (member) => conditionOf(member, depth + 1))),
    (conditions) =>
      operator === "&&" ? Condition.and(...conditions) : Condition.or(...conditions),
  );
};

const conditionOf = (json: unknown, depth: number): Imported<Condition.Condition> => {
  if (depth > maxDepth) return beyondBounds;
  return Option.match(operatorOf(json), {
    onNone: () => malformed,
    onSome: ([operator, body]): Imported<Condition.Condition> => {
      if (operator === "&&" || operator === "||") return fromChain(operator, json, depth);
      if (operator === "!") {
        return Result.map(conditionOf(fieldOf(body, "arg"), depth + 1), Condition.not);
      }
      if (operator === "has") return presence(body);
      if (operator === "Value" && Predicate.isBoolean(body)) {
        return Result.succeed(body ? Condition.and() : Condition.or());
      }
      if (operator === "." || operator === "Var" || operator === "Value") {
        return unsupported(
          operator,
          "a bare value is not a kernel condition: write `resource.public == true`",
        );
      }
      return Option.match(HashMap.get(binaryBuilders, operator), {
        onNone: () => unsupported(operator, `the kernel has no \`${operator}\``),
        onSome: (build) =>
          Result.flatMap(
            Result.all([
              operandOf(fieldOf(body, "left"), depth + 1),
              operandOf(fieldOf(body, "right"), depth + 1),
            ]),
            ([left, right]) => build(left, right),
          ),
      });
    },
  });
};

/** A Cedar JSON expression as a condition. */
export const fromCedarExpr = (json: unknown): Imported<Condition.Condition> => conditionOf(json, 1);

const read = (...values: ReadonlyArray<Condition.Operand>): ReadonlyArray<string> =>
  Array.flatMap(values, (operand) => (Predicate.isTagged(operand, "Attr") ? operand.path : []));

/** The names of every attribute a condition reads, at any depth of its paths. */
export const attributeNames = (condition: Condition.Condition): ReadonlyArray<string> => {
  return Match.valueTags(condition, {
    And: ({ conditions }) => Array.flatMap(conditions, attributeNames),
    Or: ({ conditions }) => Array.flatMap(conditions, attributeNames),
    Not: ({ condition: negated }) => attributeNames(negated),
    Eq: ({ left, right }) => read(left, right),
    Compare: ({ left, right }) => read(left, right),
    In: ({ left, right }) => read(left, right),
    Contains: ({ collection, value }) => read(collection, value),
    ContainsAll: ({ collection, values }) => read(collection, values),
    ContainsAny: ({ collection, values }) => read(collection, values),
    Has: ({ path }) => path,
  });
};
