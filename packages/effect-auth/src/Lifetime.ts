/**
 * Lifetime options (`expiresIn`, `maxAge`, TTLs) are milliseconds, often read
 * from the environment: a `NaN` from an unset `Number(env)` would make every
 * `now > expiresAt` false and the token permanent. Each service checks its
 * lifetimes here when it is built.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import { LifetimeConfigError } from "./Errors.ts";

const isLifetime = (millis: number): boolean => Number.isFinite(millis) && millis > 0;

/**
 * `value` (or `fallback` when it is omitted), after checking that it is a
 * finite, positive number of milliseconds (or 0, with `allowZero`). Throws {@link LifetimeConfigError}
 * naming `option` otherwise; inside a layer's build the throw is a defect, so
 * the app fails to start.
 */
export const lifetimeOrThrow = (
  option: string,
  fallback: number,
  value?: number,
  options?: { readonly allowZero?: boolean },
): number => {
  const millis = value ?? fallback;
  const allowZero = options?.allowZero === true;
  if (!(isLifetime(millis) || (allowZero && millis === 0))) {
    throw new LifetimeConfigError({
      option,
      message: `${option} must be a finite${allowZero ? ", 0 or more" : ", positive"} number of milliseconds (got ${String(millis)})`,
    });
  }
  return millis;
};

/** {@link lifetimeOrThrow} as an Effect that dies with the error. */
export const lifetime = (option: string, fallback: number, value?: number): Effect.Effect<number> =>
  Effect.sync(() => lifetimeOrThrow(option, fallback, value));

/** Check a lifetime whose absence means "no expiry": omitted passes, any other value is checked as {@link lifetime}. */
export const checkOptionalLifetime = (option: string, value?: number): Effect.Effect<void> =>
  value === undefined ? Effect.void : Effect.asVoid(lifetime(option, value, value));
