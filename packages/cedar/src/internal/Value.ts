import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import type { CedarValueJson, TypeAndId } from "@cedar-policy/cedar-wasm";
import { Entity } from "@thomasfosterau/effect-auth";
import { unsupported, type CedarUnsupported } from "./Unsupported.ts";

type Checked<A> = Result.Result<A, CedarUnsupported>;

/** Matches only an unpaired surrogate, which cedar-wasm would replace with U+FFFD. */
const loneSurrogate = /\p{Surrogate}/u;

/** A string Cedar holds unchanged. */
export const cedarString = (value: string): Checked<string> =>
  loneSurrogate.test(value)
    ? unsupported("string", "Cedar strings cannot hold an unpaired surrogate")
    : Result.succeed(value);

const reserved = ["true", "false", "if", "then", "else", "in", "is", "like", "has", "__cedar"];

const isIdentifier = (part: string): boolean =>
  /^[A-Za-z_][A-Za-z0-9_]*$/.test(part) && !Array.contains(reserved, part);

/** An entity type Cedar can name: identifiers joined by `::`. */
export const cedarType = (type: string): Checked<string> =>
  Array.every(String.split(type, "::"), isIdentifier)
    ? Result.succeed(type)
    : unsupported(
        "entity type",
        `"${type}" is not a Cedar entity type (identifiers joined by "::")`,
      );

/** An entity reference, refused when Cedar cannot name it or it names no entity. */
export const cedarUid = (ref: Entity.EntityRef): Checked<TypeAndId> =>
  Entity.namesEntity(ref)
    ? Result.flatMap(cedarType(ref.type), (type) =>
        Result.map(cedarString(ref.id), (id) => ({ type, id })),
      )
    : unsupported("entity", "an entity with an empty type or id equals nothing in the kernel");

// An empty type or id is `cedarUid`'s to refuse.
const isEntityValue = Schema.is(
  Schema.Struct({ __entity: Schema.Struct({ type: Schema.String, id: Schema.String }) }),
);

/** `Array.isArray` for the readonly arrays an attribute value holds. */
export const isValueArray = (
  value: Entity.AttributeValue,
): value is ReadonlyArray<Entity.AttributeValue> => Array.isArray(value);

const isEscape = (key: string): boolean => key === "__entity" || key === "__extn";

const record = (value: {
  readonly [key: string]: Entity.AttributeValue;
}): Checked<{ readonly [key: string]: CedarValueJson }> =>
  Array.some(Record.keys(value), isEscape)
    ? unsupported("record", "a Cedar record cannot hold the key `__entity` or `__extn`")
    : Result.map(
        Result.all(
          Array.map(Record.toEntries(value), ([key, member]) =>
            Result.all([cedarString(key), toCedarValue(member)]),
          ),
        ),
        Record.fromEntries,
      );

/** An attribute value as Cedar JSON, or why Cedar cannot hold it exactly. */
export const toCedarValue = (value: Entity.AttributeValue): Checked<CedarValueJson> => {
  if (Predicate.isNull(value))
    return unsupported("null", "Cedar has no null: leave the attribute out");
  if (Predicate.isString(value)) return cedarString(value);
  if (Predicate.isBoolean(value)) return Result.succeed(value);
  if (Predicate.isNumber(value)) {
    return Number.isSafeInteger(value)
      ? // `-0` is not an integer to cedar-wasm.
        Result.succeed(value === 0 ? 0 : value)
      : unsupported("number", `Cedar's numbers are integers, and ${value} is not a safe one`);
  }
  if (isValueArray(value)) return Result.all(Array.map(value, toCedarValue));
  if (isEntityValue(value) && Record.size(value) === 1) {
    return Result.map(cedarUid(value.__entity), (uid) => ({ __entity: uid }));
  }
  return record(value);
};

/** Whether a value is, or holds at any depth, an array. */
export const holdsArray = (value: Entity.AttributeValue): boolean =>
  isValueArray(value) ||
  (Predicate.isObject(value) && Array.some(Record.values(value), holdsArray));

const isRef = Schema.is(Entity.EntityRef);

/** `{type, id}` or `{__entity: {type, id}}`, both of which Cedar writes. */
export const entityRefOf = (json: unknown): Option.Option<Entity.EntityRef> =>
  Predicate.hasProperty(json, "__entity")
    ? entityRefOf(json.__entity)
    : isRef(json)
      ? Option.some(Entity.ref(json.type, json.id))
      : Option.none();

/** How deep a value or expression may nest before it is refused, as the kernel's conditions. */
export const maxDepth = 64;

/** A value in a Cedar JSON `Value` node as an attribute value. */
export const fromCedarValue = (json: unknown, depth: number): Checked<Entity.AttributeValue> => {
  if (depth > maxDepth) return unsupported("depth", `a value nests deeper than ${maxDepth} levels`);
  if (Predicate.isString(json) || Predicate.isBoolean(json)) return Result.succeed(json);
  if (Predicate.isNumber(json)) {
    return Number.isSafeInteger(json)
      ? Result.succeed(json)
      : unsupported("number", `${json} is outside the integers a JavaScript number holds exactly`);
  }
  if (Array.isArray(json)) {
    return Result.all(Array.map(json, (item: unknown) => fromCedarValue(item, depth + 1)));
  }
  if (!Predicate.isObject(json)) return unsupported("value", "not a Cedar value");
  if ("__extn" in json) {
    return unsupported("extension", "the kernel has no extension types (`ip`, `decimal`, …)");
  }
  if ("__entity" in json) {
    return Option.match(entityRefOf(json), {
      onNone: () => unsupported("entity", "an entity needs a non-empty type and id"),
      onSome: (ref) => Result.succeed(Entity.entityValue(ref)),
    });
  }
  return Result.map(
    Result.all(
      Array.map(Record.toEntries(json), ([key, member]) =>
        Result.map(fromCedarValue(member, depth + 1), (value) => [key, value] as const),
      ),
    ),
    Record.fromEntries,
  );
};
