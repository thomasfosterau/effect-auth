/**
 * Lifetime options (`expiresIn`, `maxAge`, TTLs) are `Duration.Input`s, often
 * read from the environment: a `NaN` from an unset `Number(env)` would decode
 * to zero and an unparsable string to nothing. Each service decodes its
 * lifetimes here, once, when it is built, into milliseconds.
 *
 * @internal
 */
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { LifetimeConfigError } from "./Errors.ts";

interface LifetimeOptions {
  /** Accept a zero duration. */
  readonly allowZero?: boolean;
  /** Accept only whole seconds (for wire fields counted in seconds). */
  readonly wholeSeconds?: boolean;
}

/** A duration as a configuration error prints it. */
export const describeDuration = (input?: Duration.Input): string =>
  Predicate.isString(input) || Predicate.isNumber(input) || Predicate.isBigInt(input)
    ? String(input)
    : input === undefined
      ? "nothing"
      : Duration.isDuration(input)
        ? Duration.format(input)
        : "a duration object";

/** A finite `Duration.Input` in milliseconds; `None` for `NaN`, an infinite or an unparsable one. */
export const decodeMillis = (input: Duration.Input): Option.Option<number> =>
  Predicate.isNumber(input) && !Number.isFinite(input)
    ? Option.none()
    : Option.filter(Duration.fromInput(input), Duration.isFinite).pipe(
        Option.map(Duration.toMillis),
      );

const isAccepted = (millis: number, options?: LifetimeOptions): boolean =>
  (millis > 0 || (options?.allowZero === true && millis === 0)) &&
  (options?.wholeSeconds !== true || millis % 1000 === 0);

const requirement = (options?: LifetimeOptions): string =>
  `${options?.allowZero === true ? "a finite duration, 0 or more" : "a finite, positive duration"}${options?.wholeSeconds === true ? " of whole seconds" : ""}`;

/**
 * `value` (or `fallback` when it is omitted) in milliseconds, after checking
 * that it is a finite, positive duration (or 0, with `allowZero`). A number is
 * read as milliseconds, as `Duration.Input` does. Throws
 * {@link LifetimeConfigError} naming `option` otherwise; inside a layer's build
 * the throw is a defect, so the app fails to start.
 */
export const lifetimeOrThrow = (
  option: string,
  fallback: Duration.Input,
  value?: Duration.Input,
  options?: LifetimeOptions,
): number => {
  const input = value ?? fallback;
  const millis = decodeMillis(input).pipe(Option.filter((ms) => isAccepted(ms, options)));
  if (Option.isNone(millis)) {
    throw new LifetimeConfigError({
      option,
      message: `${option} must be ${requirement(options)} (got ${describeDuration(input)})`,
    });
  }
  return millis.value;
};

/** {@link lifetimeOrThrow} as an Effect that dies with the error. */
export const lifetime = (
  option: string,
  fallback: Duration.Input,
  value?: Duration.Input,
  options?: LifetimeOptions,
): Effect.Effect<number> => Effect.sync(() => lifetimeOrThrow(option, fallback, value, options));

/** A lifetime whose absence means "no expiry": omitted is `None`, any other value is decoded as {@link lifetime}. */
export const optionalLifetime = (
  option: string,
  value?: Duration.Input,
): Effect.Effect<Option.Option<number>> =>
  value === undefined ? Effect.succeedNone : Effect.asSome(lifetime(option, value, value));

/**
 * A per-call offset from now (`expiresIn` on one key or ban): omitted stays
 * `undefined`; any finite duration is accepted, a negative one too (a record
 * that is already expired, as an import may write). Dies on `NaN`, an infinite
 * or an unparsable one.
 */
export const optionalOffset = (
  option: string,
  value?: Duration.Input,
): Effect.Effect<Option.Option<number>> =>
  value === undefined
    ? Effect.succeedNone
    : Option.match(decodeMillis(value), {
        onNone: () =>
          Effect.die(
            new LifetimeConfigError({
              option,
              message: `${option} must be a finite duration (got ${describeDuration(value)})`,
            }),
          ),
        onSome: Effect.succeedSome,
      });
