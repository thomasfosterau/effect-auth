/**
 * Test-only assertions over a `Result` or `Exit`, for the parsers and refusal
 * paths that answer one.
 *
 * Never published (`tsconfig.json` excludes this file).
 */

import { assert } from "vite-plus/test";
import * as Cause from "effect/Cause";
import * as Exit from "effect/Exit";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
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

/**
 * Asserts `exit` failed with a typed error tagged `tag` (never a defect) and
 * returns it. `Exit.findErrorOption` returns only typed `Fail` reasons, so a
 * pure `Die` fails the assertion.
 */
export const expectFailTag = <A, E>(exit: Exit.Exit<A, E>, tag: string): E => {
  assert(Exit.isFailure(exit), "expected a failure, got a success");
  const failure = Exit.findErrorOption(exit);
  assert(
    Option.isSome(failure),
    `expected a typed failure tagged ${tag}, got a defect:\n${Cause.pretty(exit.cause)}`,
  );
  assert(
    Predicate.hasProperty(failure.value, "_tag") && failure.value._tag === tag,
    `expected failure tagged ${tag}, got ${String(Predicate.hasProperty(failure.value, "_tag") ? failure.value._tag : "no _tag")}`,
  );
  return failure.value;
};

/**
 * Asserts `result` is a failure tagged `tag` and returns it. Unlike
 * `Result.isFailure`, this also rejects a defect-shaped failure.
 */
export const expectFailTagResult = <A, E>(result: Result.Result<A, E>, tag: string): E => {
  assert(Result.isFailure(result), "expected a failure, got a success");
  assert(
    Predicate.hasProperty(result.failure, "_tag") && result.failure._tag === tag,
    `expected failure tagged ${tag}, got ${String(Predicate.hasProperty(result.failure, "_tag") ? result.failure._tag : "no _tag")}`,
  );
  return result.failure;
};

/**
 * Asserts `exit` died with a defect tagged `tag` (never a typed failure),
 * for the config errors that die by design. Returns nothing.
 */
export const expectDieTag = <A, E>(exit: Exit.Exit<A, E>, tag: string): void => {
  assert(Exit.isFailure(exit), "expected a defect, got a success");
  const die = Cause.findDie(exit.cause);
  assert(
    Result.isSuccess(die),
    `expected a defect tagged ${tag}, got a typed failure:\n${Cause.pretty(exit.cause)}`,
  );
  const defect = die.success.defect;
  assert(
    Predicate.hasProperty(defect, "_tag") && defect._tag === tag,
    `expected defect tagged ${tag}, got ${String(Predicate.hasProperty(defect, "_tag") ? defect._tag : "no _tag")}`,
  );
};
