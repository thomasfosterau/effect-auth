/**
 * Records on a `Hooks` value which plugins key a limit on the client address,
 * so `Http.make` can require an address source at build. The record is
 * symbol-keyed, which `makePlugin`'s object spread keeps. Internal;
 * `docgen.json` excludes it.
 *
 * @module HooksClientAddress
 * @internal
 */
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import type { Hooks } from "./Hooks.ts";

const ClientAddressKeyed: unique symbol = Symbol.for(
  "@thomasfosterau/effect-auth/Hooks/clientAddressKeyed",
);

interface Recorded {
  readonly [ClientAddressKeyed]?: ReadonlyArray<string>;
}

/**
 * The plugins in this `Hooks` stack that key a limit on the client address.
 *
 * @internal
 */
export const clientAddressKeyedPlugins = (hooks: typeof Hooks.Service): ReadonlyArray<string> =>
  ClientAddressKeyed in hooks && Array.isArray(hooks[ClientAddressKeyed])
    ? Array.filter(hooks[ClientAddressKeyed], Predicate.isString)
    : [];

/**
 * Record that `plugin` keys a limit on the client address.
 *
 * @internal
 */
export const recordClientAddressKeyed = (
  hooks: typeof Hooks.Service,
  plugin: string,
): typeof Hooks.Service => {
  const recorded: Recorded = {
    [ClientAddressKeyed]: [...clientAddressKeyedPlugins(hooks), plugin],
  };
  return { ...hooks, ...recorded };
};
