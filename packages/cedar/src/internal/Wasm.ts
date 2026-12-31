import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

/**
 * The functions of `@cedar-policy/cedar-wasm` this package calls. Pass the
 * module itself, from the entry that suits the runtime:
 * `@cedar-policy/cedar-wasm/nodejs` on Node, `@cedar-policy/cedar-wasm` where a
 * bundler loads `.wasm` imports (Workers), or
 * `@cedar-policy/cedar-wasm/web` once its `initSync` or default export has run.
 *
 * @since 0.20.0
 * @category models
 */
export interface CedarWasm {
  policyToJson(policy: unknown): unknown;
  policyToText(policy: unknown): unknown;
  templateToJson(template: unknown): unknown;
  templateToText(template: unknown): unknown;
  isAuthorized(call: unknown): unknown;
}

/**
 * cedar-wasm refused its input: text that does not parse, or an expression
 * nested past the depth its JSON reader allows (about 60 operators, which one
 * `Condition.and` of as many conditions reaches).
 *
 * @since 0.20.0
 * @category errors
 */
export class CedarEngineError extends Schema.TaggedError<
  CedarEngineError,
  { readonly brand: unique symbol }
>()("CedarEngineError", {
  message: Schema.String,
}) {
  get code(): "CEDAR_ENGINE_ERROR" {
    return "CEDAR_ENGINE_ERROR";
  }
}

const failureAnswer = Schema.Struct({
  type: Schema.Literal("failure"),
  errors: Schema.Array(Schema.Struct({ message: Schema.String })),
});

const isFailure = Schema.is(failureAnswer);

const messageOf = (cause: unknown): string =>
  Predicate.hasProperty(cause, "message") && Predicate.isString(cause.message)
    ? cause.message
    : String(cause);

/** Calls cedar-wasm, which throws on input its bindings cannot read, and decodes its answer. */
export const ask = <S extends Schema.ConstraintDecoder<unknown>>(
  success: S,
  call: () => unknown,
): Result.Result<S["Type"], CedarEngineError> =>
  Result.flatMap(
    Result.try({
      try: call,
      catch: (cause) => new CedarEngineError({ message: messageOf(cause) }),
    }),
    (answer): Result.Result<S["Type"], CedarEngineError> =>
      isFailure(answer)
        ? Result.fail(
            new CedarEngineError({
              message: Array.join(
                Array.map(answer.errors, ({ message }) => message),
                "; ",
              ),
            }),
          )
        : Result.mapError(
            Schema.decodeUnknownResult(success)(answer),
            ({ message }) => new CedarEngineError({ message }),
          ),
  );
