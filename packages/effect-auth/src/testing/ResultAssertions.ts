/**
 * Test-only assertions over a `Result`, for the parsers that answer one.
 *
 * Never published (`tsconfig.json` excludes this file).
 */

import { assert } from "vite-plus/test";
import * as Result from "effect/Result";

/** The success of `result`; a failure fails the test with its message. */
export const successOf = <A, E extends { readonly message: string }>(
  result: Result.Result<A, E>,
): A => {
  assert(
    Result.isSuccess(result),
    Result.isFailure(result) ? `expected a success: ${result.failure.message}` : "",
  );
  return result.success;
};

/** The failure of `result`; a success fails the test. */
export const failureOf = <A, E>(result: Result.Result<A, E>): E => {
  assert(Result.isFailure(result), "expected a failure");
  return result.failure;
};
