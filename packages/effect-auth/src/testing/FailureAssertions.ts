/**
 * Test-only assertions that a refusal is the typed error a test names, never
 * a defect or another error. `Exit.isFailure` alone passes on both.
 *
 * Never published (`tsconfig.json` excludes this file).
 */

import { assert, expect } from "vite-plus/test";
import * as Cause from "effect/Cause";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

const tagOf = Schema.decodeUnknownOption(Schema.Struct({ _tag: Schema.String }));

/** The typed failure of `exit`, after checking its `_tag`; a success or any defect fails the test. */
export const expectFailTag = <A, E>(exit: Exit.Exit<A, E>, tag: string): E => {
  assert(Exit.isFailure(exit), "expected a failure, got a success");
  assert(!Cause.hasDies(exit.cause), `expected a typed failure:\n${Cause.pretty(exit.cause)}`);
  const failure = Cause.findErrorOption(exit.cause);
  assert(Option.isSome(failure), `expected a typed failure:\n${Cause.pretty(exit.cause)}`);
  expect(tagOf(failure.value)).toEqual(Option.some({ _tag: tag }));
  return failure.value;
};

/** The failure of `result`, after checking its `_tag`; a success fails the test. */
export const expectErrTag = <A, E>(result: Result.Result<A, E>, tag: string): E => {
  assert(Result.isFailure(result), "expected a failure, got a success");
  expect(tagOf(result.failure)).toEqual(Option.some({ _tag: tag }));
  return result.failure;
};

/** Checks that `exit` died with a defect whose `_tag` is `tag`; a success or a typed failure fails the test. */
export const expectDieTag = <A, E>(exit: Exit.Exit<A, E>, tag: string): void => {
  assert(Exit.isFailure(exit), "expected a defect, got a success");
  const die = Cause.findDie(exit.cause);
  assert(Result.isSuccess(die), `expected a defect:\n${Cause.pretty(exit.cause)}`);
  expect(tagOf(die.success.defect)).toEqual(Option.some({ _tag: tag }));
};
