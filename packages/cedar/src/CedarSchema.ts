/**
 * An `AuthorizationModel` as a
 * [Cedar JSON schema](https://docs.cedarpolicy.com/schema/json-schema.html), so
 * Cedar's validator and analysis tools can check exported policies.
 *
 * @module cedar-schema
 */
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import * as SchemaAST from "effect/SchemaAST";
import * as String from "effect/String";
import type * as Wasm from "@cedar-policy/cedar-wasm";
import { Entity, type AuthorizationModel } from "@thomasfosterau/effect-auth";
import { type CedarUnsupported, unsupported } from "./internal/Unsupported.ts";
import { cedarString, cedarType } from "./internal/Value.ts";

/**
 * What a Cedar schema needs and a model does not say.
 *
 * @since 0.20.0
 * @category models
 */
export interface SchemaOptions {
  /**
   * The entity type each `Entity.EntityValue` attribute refers to, by path:
   * `{ "Document.owner": "User" }`. A path starts with the entity type, or with
   * the action id for a context attribute; an array adds nothing to it.
   */
  readonly references?: Readonly<Record<string, string>>;
  /** The context each action is asked with, by action id. */
  readonly contexts?: Readonly<Record<string, Schema.Struct<Schema.Struct.Fields>>>;
}

type Checked<A> = Result.Result<A, CedarUnsupported>;

const literalType = (value: unknown): Option.Option<Wasm.Type<string>> =>
  Predicate.isString(value)
    ? Option.some({ type: "String" })
    : Predicate.isBoolean(value)
      ? Option.some({ type: "Boolean" })
      : Predicate.isNumber(value)
        ? Option.some({ type: "Long" })
        : Option.none();

const emptyGroup: Wasm.ActionType<string> = { memberOf: [] };

const encodeType = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const isEntitySchema = (ast: SchemaAST.Objects): boolean =>
  ast.propertySignatures.length === 1 &&
  Array.some(ast.propertySignatures, ({ name }) => name === "__entity");

const typeOf = (
  ast: SchemaAST.AST,
  path: string,
  references: Readonly<Record<string, string>>,
): Checked<Wasm.Type<string>> => {
  if (SchemaAST.isString(ast) || SchemaAST.isTemplateLiteral(ast)) {
    return Result.succeed({ type: "String" });
  }
  if (SchemaAST.isBoolean(ast)) return Result.succeed({ type: "Boolean" });
  if (SchemaAST.isNumber(ast)) return Result.succeed({ type: "Long" });
  if (SchemaAST.isLiteral(ast)) {
    return Option.match(literalType(ast.literal), {
      onNone: () => unsupported("schema", `${path}: Cedar has no type for this literal`),
      onSome: Result.succeed,
    });
  }
  if (SchemaAST.isUnion(ast)) {
    return Result.flatMap(
      Result.all(Array.map(ast.types, (member) => typeOf(member, path, references))),
      (members) =>
        Array.dedupe(Array.map(members, (member) => encodeType(member))).length === 1
          ? Result.succeed(Array.getUnsafe(members, 0))
          : unsupported("schema", `${path}: Cedar has no unions`),
    );
  }
  if (SchemaAST.isArrays(ast)) {
    return Array.isReadonlyArrayNonEmpty(ast.rest) && Array.isReadonlyArrayEmpty(ast.elements)
      ? Result.map(typeOf(Array.headNonEmpty(ast.rest), path, references), (element) => ({
          type: "Set",
          element,
        }))
      : unsupported("schema", `${path}: Cedar has no tuples`);
  }
  if (SchemaAST.isObjects(ast)) {
    return isEntitySchema(ast)
      ? Option.match(Record.get(references, path), {
          onNone: () =>
            unsupported(
              "schema",
              `${path} is an entity: name its type in \`references["${path}"]\``,
            ),
          onSome: (type) =>
            Result.map(cedarType(type), (name): Wasm.Type<string> => ({ type: "Entity", name })),
        })
      : recordOf(ast, path, references);
  }
  return unsupported("schema", `${path}: Cedar has no type for ${ast._tag}`);
};

const recordOf = (
  ast: SchemaAST.AST,
  path: string,
  references: Readonly<Record<string, string>>,
): Checked<{ type: "Record" } & Wasm.RecordType<string>> => {
  if (!SchemaAST.isObjects(ast) || Array.isReadonlyArrayNonEmpty(ast.indexSignatures)) {
    return unsupported("schema", `${path}: Cedar records name every attribute`);
  }
  return Result.map(
    Result.all(
      Array.map(ast.propertySignatures, ({ name, type }) =>
        Result.gen(function* () {
          const key = yield* Predicate.isString(name)
            ? cedarString(name)
            : unsupported("schema", `${path}: Cedar attributes are named by strings`);
          const attribute = yield* typeOf(withoutUndefined(type), `${path}.${key}`, references);

          return [key, { ...attribute, required: !SchemaAST.isOptional(type) }] as const;
        }),
      ),
    ),
    (attributes) => ({ type: "Record", attributes: Record.fromEntries(attributes) }),
  );
};

/** `Schema.optional`'s `T | undefined` as `T`: the attribute is only absent. */
const withoutUndefined = (ast: SchemaAST.AST): SchemaAST.AST => {
  if (!SchemaAST.isOptional(ast) || !SchemaAST.isUnion(ast)) return ast;
  const defined = Array.filter(ast.types, (member) => !SchemaAST.isUndefined(member));
  return defined.length === 1 ? Array.getUnsafe(defined, 0) : new SchemaAST.Union(defined);
};

/** `A::B::C` as its namespace `A::B` and name `C`. */
const splitType = (type: string): readonly [string, string] => {
  const parts = String.split(type, "::");
  return [Array.join(Array.dropRight(parts, 1), "::"), Array.lastNonEmpty(parts)];
};

/**
 * A model as a Cedar JSON schema. Attributes are typed from the encoded side of
 * their schemas, and it fails with `CedarUnsupported` for one Cedar cannot type.
 *
 * - Every number is a `Long`: Cedar has no fractions, and neither does an
 *   exported policy.
 * - An `Entity.EntityValue` attribute needs its entity type in `references`,
 *   and an action whose policies read `context` needs it in `contexts`.
 * - Action groups, and the `System` type exported permits mention, are declared
 *   when the model leaves them out.
 *
 * @example
 * ```ts
 * import * as Schema from "effect/Schema";
 * import { AuthorizationModel, Entity } from "@thomasfosterau/effect-auth";
 * import { CedarSchema } from "@thomasfosterau/effect-auth-cedar";
 *
 * const model = AuthorizationModel.make({
 *   entities: {
 *     User: {},
 *     Document: { attributes: Schema.Struct({ owner: Entity.EntityValue }) },
 *   },
 *   actions: {
 *     "doc:read": { appliesTo: { principal: ["User"], resource: ["Document"] } },
 *   },
 * });
 *
 * const schema = CedarSchema.schemaFromModel(model, {
 *   references: { "Document.owner": "User" },
 * });
 * ```
 *
 * @since 0.20.0
 * @category conversions
 */
export const schemaFromModel = (
  model: AuthorizationModel.Model,
  options?: SchemaOptions,
): Checked<Wasm.SchemaJson<string>> =>
  Result.gen(function* () {
    const references = options?.references ?? {};
    const record = (schema: Schema.Struct<Schema.Struct.Fields>, path: string) =>
      recordOf(Schema.toEncoded(schema).ast, path, references);

    const declared: AuthorizationModel.Model["entities"] = {
      [Entity.systemType]: {},
      ...model.entities,
    };
    const entityTypes = yield* Result.all(
      Array.map(Record.toEntries(declared), ([type, decl]) =>
        Result.gen(function* () {
          const [namespace, name] = splitType(yield* cedarType(type));
          const memberOfTypes = yield* Result.all(Array.map(decl.memberOf ?? [], cedarType));
          const entityType: Wasm.EntityType<string> =
            decl.attributes === undefined
              ? { memberOfTypes }
              : { memberOfTypes, shape: yield* record(decl.attributes, type) };

          return { namespace, name, entityType };
        }),
      ),
    );

    const actions = yield* Result.all(
      Array.map(Record.toEntries(model.actions), ([id, decl]) =>
        Result.gen(function* () {
          const context = Option.fromUndefinedOr(options?.contexts?.[id]);
          const memberOf = yield* Result.all(Array.map(decl.memberOf ?? [], cedarString));
          const action: Wasm.ActionType<string> = {
            memberOf: Array.map(memberOf, (group) => ({ id: group })),
            appliesTo: {
              principalTypes: yield* Result.all(Array.map(decl.appliesTo.principal, cedarType)),
              resourceTypes: yield* Result.all(Array.map(decl.appliesTo.resource, cedarType)),
              ...(Option.isSome(context) && { context: yield* record(context.value, id) }),
            },
          };

          return [yield* cedarString(id), action] as const;
        }),
      ),
    );
    const groups = Array.map(
      Array.flatMap(actions, ([, { memberOf }]) => memberOf ?? []),
      ({ id }) => [id, emptyGroup] as const,
    );

    const namespaces = Array.groupBy(entityTypes, ({ namespace }) => namespace);
    return {
      ...Record.map(namespaces, (types) => ({
        entityTypes: Record.fromEntries(
          Array.map(types, ({ name, entityType }) => [name, entityType] as const),
        ),
        actions: {},
      })),
      // `System` puts at least one type in the empty namespace.
      "": {
        entityTypes: Record.fromEntries(
          Array.map(
            Array.filter(entityTypes, ({ namespace }) => namespace === ""),
            ({ name, entityType }) => [name, entityType] as const,
          ),
        ),
        actions: { ...Record.fromEntries(groups), ...Record.fromEntries(actions) },
      },
    };
  });
