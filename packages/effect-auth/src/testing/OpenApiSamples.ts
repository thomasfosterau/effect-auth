/** Test support: one request per operation of the OpenAPI document, filled in from its schemas. */
import * as Array from "effect/Array";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { getOpenApiSpec } from "../http/HttpApi.ts";
import type * as Types from "../Types.ts";
import { jsonMembers } from "./Fuzz.ts";

/** Values for the members, by name, whose type alone would get a request refused. */
type Known = Readonly<Record<string, Schema.Json>>;

/** A request, in the parts a check may edit. */
export interface RequestSample extends Types.JsonObject {
  readonly method: string;
  /** With its parameters in braces. */
  readonly path: string;
  /** The media type of `body`; empty for a request without one. */
  readonly mediaType: string;
  readonly query: Types.JsonObject;
  readonly body: Schema.Json;
}

const isItems = (value: Schema.Json): value is ReadonlyArray<Schema.Json> =>
  globalThis.Array.isArray(value);
const itemsOf = (value: Schema.Json = null): ReadonlyArray<Schema.Json> =>
  isItems(value) ? value : [];

const spec = Schema.decodeSync(Schema.fromJsonString(Schema.JsonObject))(
  Schema.encodeUnknownSync(Schema.fromJsonString(Schema.Unknown))(getOpenApiSpec()),
);

const resolve = (reference: string): Schema.Json =>
  Array.reduce<string, Schema.Json>(reference.split("/").slice(1), spec, (at, key) =>
    Option.getOrElse(Record.get(jsonMembers(at), key), () => null),
  );

const byType = (type: Schema.Json = null): Schema.Json =>
  Match.value(type).pipe(
    Match.when("integer", () => 1),
    Match.when("number", () => 1),
    Match.when("boolean", () => true),
    Match.when("null", () => null),
    Match.orElse(() => "abcdefgh12"),
  );

const MAX_DEPTH = 12;

/** A value `schema` describes: every member, the first of any choice. */
const valueOf = (schema: Schema.Json, known: Known, depth = 0): Schema.Json => {
  const {
    $ref,
    anyOf,
    oneOf,
    allOf,
    enum: choices,
    const: only,
    properties,
    items,
    type,
  } = jsonMembers(schema);
  const inside = (next: Schema.Json = null) => valueOf(next, known, depth + 1);
  if (depth > MAX_DEPTH) return null;
  if (Predicate.isString($ref)) return inside(resolve($ref));
  if (only !== undefined) return only;
  const first = Array.head([...itemsOf(choices)]);
  if (Option.isSome(first)) return first.value;
  if (properties !== undefined) {
    return Record.map(jsonMembers(properties), (member, name) =>
      Option.getOrElse(Record.get(known, name), () => inside(member)),
    );
  }
  const choice = Array.head([...itemsOf(anyOf), ...itemsOf(oneOf), ...itemsOf(allOf)]);
  if (Option.isSome(choice)) return inside(choice.value);
  return type === "array" ? [inside(items)] : byType(type);
};

const queryOf = (operation: Types.JsonObject, known: Known): Types.JsonObject =>
  Record.fromEntries(
    itemsOf(operation["parameters"])
      .map(jsonMembers)
      .filter((parameter) => parameter["in"] === "query" && Predicate.isString(parameter["name"]))
      .map(({ name, schema }) => {
        const key = Predicate.isString(name) ? name : "";
        return [
          key,
          Option.getOrElse(Record.get(known, key), () => valueOf(schema ?? null, known)),
        ];
      }),
  );

/** Every operation, once for each media type it takes. */
export const requestSamples = (known: Known): ReadonlyArray<RequestSample> =>
  Record.toEntries(jsonMembers(spec["paths"])).flatMap(([path, item]) =>
    Record.toEntries(jsonMembers(item)).flatMap(([method, value]) => {
      const operation = jsonMembers(value);
      const query = queryOf(operation, known);
      const sample = (mediaType: string, body: Schema.Json): RequestSample => ({
        method: method.toUpperCase(),
        path,
        mediaType,
        query,
        body,
      });
      const content = Record.toEntries(
        jsonMembers(jsonMembers(operation["requestBody"])["content"]),
      );
      return Array.isReadonlyArrayEmpty(content)
        ? [sample("", null)]
        : content.map(([mediaType, media]) =>
            sample(mediaType, valueOf(jsonMembers(media)["schema"] ?? null, known)),
          );
    }),
  );
