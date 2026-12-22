import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

/**
 * A construct one side cannot express exactly: a Cedar operator with no kernel
 * equivalent, or a kernel value Cedar has no type for. `construct` names it
 * (`"like"`, `"null"`, `"annotation"`). Nothing is ever dropped or
 * approximated instead.
 *
 * @since 0.20.0
 * @category errors
 */
export class CedarUnsupported extends Schema.TaggedError<
  CedarUnsupported,
  { readonly brand: unique symbol }
>()("CedarUnsupported", {
  construct: Schema.String,
  message: Schema.String,
}) {
  get code(): "CEDAR_UNSUPPORTED" {
    return "CEDAR_UNSUPPORTED";
  }
}

export const unsupported = (
  construct: string,
  message: string,
): Result.Result<never, CedarUnsupported> =>
  Result.fail(new CedarUnsupported({ construct, message }));
