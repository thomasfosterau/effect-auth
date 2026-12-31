/**
 * Post-authentication redirect targets. The "where to go next" value is the
 * client's, and following it unchecked makes the sign-in page a phishing relay
 * that no CSRF check catches. {@link safeRedirect} accepts only a same-origin
 * path and falls back otherwise.
 *
 * @module redirect
 */
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";

/** C0 controls and DEL: a browser strips some of them while parsing a URL, which can turn `/\t/evil` into `//evil`. */
const isControlCharacter = (character: string): boolean => {
  const code = character.codePointAt(0) ?? 0;
  return code < 0x20 || code === 0x7f;
};

/** A base no real path resolves away from: used only to parse a relative target. */
const PROBE_ORIGIN = "https://redirect.invalid";

/**
 * `target` when it is a same-origin path, otherwise `fallback`.
 *
 * A target is accepted when it starts with exactly one `/`, contains no
 * backslash and no control character, and, resolved against an origin, stays
 * on that origin. That rejects absolute URLs (`https://evil.example`),
 * protocol-relative ones (`//evil.example`), the backslash forms browsers
 * normalise into them (`/\evil.example`), schemes (`javascript:…`) and
 * whitespace tricks (`/\t/evil.example`). A missing (`None`) or empty target
 * falls back too; wrap a nullable query value with `Option.fromNullishOr`. `fallback` is returned as given: pass a constant.
 *
 * @example
 * ```ts
 * import { strictEqual } from "node:assert";
 * import { Option } from "effect";
 * import { safeRedirect } from "@thomasfosterau/effect-auth/Redirect";
 *
 * strictEqual(safeRedirect("/dashboard?tab=1", "/"), "/dashboard?tab=1");
 * strictEqual(safeRedirect("https://evil.example", "/"), "/");
 * strictEqual(safeRedirect("//evil.example", "/"), "/");
 * strictEqual(safeRedirect(Option.none(), "/home"), "/home");
 * ```
 *
 * @since 0.1.0
 * @category redirects
 */
export const safeRedirect = (given: string | Option.Option<string>, fallback: string): string => {
  const candidate = Predicate.isString(given) ? Option.some(given) : given;
  if (Option.isNone(candidate)) return fallback;
  const target = candidate.value;
  if (!target.startsWith("/")) return fallback;
  if (target.startsWith("//") || target.includes("\\")) return fallback;
  if (Array.some(Array.fromIterable(target), isControlCharacter)) return fallback;
  return URL.canParse(target, PROBE_ORIGIN) && new URL(target, PROBE_ORIGIN).origin === PROBE_ORIGIN
    ? target
    : fallback;
};
