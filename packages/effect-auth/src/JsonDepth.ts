import * as Array from "effect/Array";

/**
 * Deeper than any document these APIs take. A recursive reader (a schema, a
 * canonical form, `JSON.stringify`) overflows the stack some thousands of
 * levels down.
 */
const MAX_JSON_DEPTH = 100;

/** A whole string, whose brackets nest nothing, or one bracket. */
const TOKENS = /"[^"\\]*(?:\\.[^"\\]*)*"|[[\]{}]/g;

const step = (token: string): number => {
  if (token === "[" || token === "{") return 1;
  return token === "]" || token === "}" ? -1 : 0;
};

/** Whether JSON `text` nests at most `MAX_JSON_DEPTH` levels, told without parsing it. */
export const isShallowJson = (text: string): boolean =>
  Array.reduce(text.match(TOKENS) ?? [], { depth: 0, deepest: 0 }, ({ depth, deepest }, token) => {
    const next = depth + step(token);
    return { depth: next, deepest: Math.max(deepest, next) };
  }).deepest <= MAX_JSON_DEPTH;
