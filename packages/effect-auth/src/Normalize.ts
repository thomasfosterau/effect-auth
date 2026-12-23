/**
 * The comparison forms of the identifiers a user types: a domain, an email
 * address and a username.
 *
 * @module Normalize
 */
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Errors from "./Errors.ts";

const PRINTABLE_ASCII = /^[ -~]*$/;
// A host the WHATWG URL parser would split, percent-decode or read as an
// address literal rather than map label by label.
const NOT_A_DOMAIN = /[\s%/?#\\@:[\]]/;
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/;

const lowerNfc = (value: string): string => value.toLowerCase().normalize("NFC");

const urlHostname: (domain: string) => Option.Option<string> = Option.liftThrowable(
  (domain: string) => new URL(`http://${domain}/`).hostname,
);

// The parser maps most capitals itself but refuses a few (Georgian Ⴀ-Ⴥ), so a
// refused value is asked about again in lower case. Not lower-cased up front:
// `toLowerCase` writes a word-final Σ as ς, which is a different domain from
// the parser's σ.
const domainHostname = (domain: string): Option.Option<string> =>
  urlHostname(domain).pipe(Option.orElse(() => urlHostname(lowerNfc(domain))));

/**
 * Trim surrounding whitespace and convert a domain to its ASCII (punycode)
 * form under UTS 46 (IDNA 2008): `Exämple.COM` becomes `xn--exmple-cua.com`,
 * and a full-width `ｅxample.com` becomes `example.com`.
 *
 * The mapping is the WHATWG URL host parser's, which every runtime ships. A
 * value it refuses even in lower case (an invalid label, an address literal) is
 * lower-cased and NFC-normalised instead, so it still compares exactly and
 * matches no valid domain. Normalising twice gives the same answer as once.
 *
 * @since 0.9.0
 */
export const normalizeDomain = (domain: string): string => {
  const trimmed = domain.trim();
  if (PRINTABLE_ASCII.test(trimmed) || NOT_A_DOMAIN.test(trimmed)) return lowerNfc(trimmed);
  return domainHostname(trimmed).pipe(
    Option.filter((host) => !IPV4.test(host)),
    Option.getOrElse(() => lowerNfc(trimmed)),
  );
};

/**
 * Normalise an email address before it is stored or compared: trim it,
 * lower-case and NFC-normalise the local part, and convert the domain (after
 * the last `@`) to punycode with {@link normalizeDomain}.
 *
 * So `Bob@Exämple.com`, `bob@xn--exmple-cua.com` and the same address with a
 * decomposed `ä` are one identifier.
 *
 * @since 0.1.0
 */
export const normalizeEmail = (email: string): string => {
  const trimmed = email.trim();
  const at = trimmed.lastIndexOf("@");
  return at < 0
    ? lowerNfc(trimmed)
    : `${lowerNfc(trimmed.slice(0, at))}@${normalizeDomain(trimmed.slice(at + 1))}`;
};

/**
 * How the flows that take an address a user typed (sign-up, sign-in, the email
 * OTP and magic-link sends, password reset, email change, invitations, the
 * verification resend) read it:
 *
 * - `"normalize"` (the default): {@link normalizeEmail} rewrites it into its
 *   comparison form.
 * - `"strict"`: nothing is rewritten. An address that breaks one of
 *   {@link checkEmail}'s strict rules is refused with `InvalidInputError`
 *   naming the rule, so what the user typed is what is stored and delivered to.
 *
 * Either way an address with more or fewer than one `@`, or longer than its
 * cap, is refused. Provide it once for every service:
 * `Layer.succeed(EmailPolicy, "strict")`. Addresses an identity provider
 * asserts (OAuth, SSO, SCIM, Google One Tap) are normalised in both modes.
 *
 * @since 0.13.0
 */
export const EmailPolicy: Context.Reference<"normalize" | "strict"> = Context.Reference<
  "normalize" | "strict"
>("@effect-auth/Normalize/EmailPolicy", { defaultValue: () => "normalize" });

/**
 * The longest address the `"normalize"` policy accepts: RFC 5321's limit on a
 * forward path, less its angle brackets.
 *
 * @since 0.13.0
 */
export const MAX_EMAIL_LENGTH = 254;

/**
 * The longest address the `"strict"` policy accepts.
 *
 * @since 0.13.0
 */
export const STRICT_MAX_EMAIL_LENGTH = 100;

const STRICT_LOCAL_PART = /^[a-z0-9._+-]+$/;
const STRICT_DOMAIN = /^[a-z0-9.-]+$/;

const strictRule = (email: string): Option.Option<string> => {
  const at = email.indexOf("@");
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  if (!STRICT_LOCAL_PART.test(local)) {
    return Option.some(
      "Email local part must be non-empty and use only a-z, 0-9, '.', '_', '+' and '-'",
    );
  }
  if (
    !STRICT_DOMAIN.test(domain) ||
    !domain.includes(".") ||
    domain.startsWith(".") ||
    domain.endsWith(".") ||
    domain.includes("..")
  ) {
    return Option.some(
      "Email domain must use only a-z, 0-9, '.' and '-', with a dot between non-empty labels",
    );
  }
  return Option.none();
};

/**
 * Read an address a user typed under `policy` (see {@link EmailPolicy}):
 * surrounding whitespace is trimmed, then the address must hold exactly one
 * `@` and be at most {@link MAX_EMAIL_LENGTH} characters (`"normalize"`) or
 * {@link STRICT_MAX_EMAIL_LENGTH} (`"strict"`). Under `"normalize"` the result
 * is {@link normalizeEmail}'s comparison form; under `"strict"` it is the
 * address unchanged, which must also have a non-empty local part of
 * `[a-z0-9._+-]` and a dotted domain of `[a-z0-9.-]`. A failure names the
 * rule the address breaks, never the address.
 *
 * @example
 * ```ts
 * import * as Result from "effect/Result";
 * import { checkEmail } from "@thomasfosterau/effect-auth/Normalize";
 *
 * console.log(Result.getOrThrow(checkEmail(" Ada@Example.com", "normalize"))); // "ada@example.com"
 * console.log(Result.isFailure(checkEmail("Ada@Example.com", "strict"))); // true
 * console.log(Result.isFailure(checkEmail("a@acme.test@evil.example", "normalize"))); // true
 * ```
 *
 * @since 0.13.0
 */
export const checkEmail = (
  email: string,
  policy: "normalize" | "strict",
): Result.Result<string, string> => {
  const trimmed = email.trim();
  if (trimmed === "") return Result.fail("Email is required");
  const cap = policy === "strict" ? STRICT_MAX_EMAIL_LENGTH : MAX_EMAIL_LENGTH;
  if (trimmed.length > cap) return Result.fail(`Email must be at most ${cap} characters`);
  const at = trimmed.indexOf("@");
  if (at < 0 || at !== trimmed.lastIndexOf("@")) {
    return Result.fail("Email must contain exactly one '@'");
  }
  if (policy === "normalize") return Result.succeed(normalizeEmail(trimmed));
  return Option.match(strictRule(trimmed), {
    onNone: () => Result.succeed(trimmed),
    onSome: Result.fail,
  });
};

/**
 * {@link checkEmail} as an Effect: the address's stored form, or
 * `InvalidInputError` on `field` naming the rule it breaks.
 *
 * @since 0.13.0
 */
export const parseEmail = (
  email: string,
  policy: "normalize" | "strict",
  field = "email",
): Effect.Effect<string, Errors.InvalidInputError> =>
  Result.match(checkEmail(email, policy), {
    onSuccess: Effect.succeed,
    onFailure: (message) => Effect.fail(new Errors.InvalidInputError({ message, field })),
  });

// Whitespace, controls and the characters RFC 5322 reserves outside quoted
// strings. A quoted local part is refused too: it is how a second `@` hides.
const NOT_IN_LOCAL_PART = /[\s\p{Cc}()<>[\]:;@\\,"]/u;
const CONTROL = /\p{Cc}/u;

/**
 * Whether `email` is one plain addr-spec: exactly one `@`, a local part of 1
 * to 64 characters with no whitespace, control, quote or other reserved
 * character, and a domain that is a dotted host name. Surrounding whitespace
 * is ignored.
 *
 * Every parser of an address must agree on its domain; an address with a
 * second `@` (`a@acme.test@evil.example`) is where they part, so such an
 * address is refused before it is matched against any domain.
 *
 * @since 0.1.0
 */
export const isEmailAddress = (email: string): boolean => {
  const trimmed = email.trim();
  const at = trimmed.indexOf("@");
  if (at < 1 || at !== trimmed.lastIndexOf("@")) return false;
  const local = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1);
  return (
    local.length <= 64 &&
    !NOT_IN_LOCAL_PART.test(local) &&
    domain.includes(".") &&
    !domain.startsWith(".") &&
    !domain.endsWith(".") &&
    !domain.includes("..") &&
    !NOT_A_DOMAIN.test(domain) &&
    !CONTROL.test(domain)
  );
};

/**
 * The normalized domain of an email address ({@link normalizeDomain} of the
 * text after its `@`), or `""` when `email` is not one {@link isEmailAddress}
 * accepts. The one domain parser: domain claims, SSO, SCIM and just-in-time
 * membership all read an address's domain through it.
 *
 * @since 0.1.0
 */
export const emailDomain = (email: string): string => {
  if (!isEmailAddress(email)) return "";
  const trimmed = email.trim();
  return normalizeDomain(trimmed.slice(trimmed.indexOf("@") + 1));
};

/** Trim surrounding whitespace and lower-case a username. */
export const normalizeUsername = (username: string): string => username.trim().toLowerCase();

const E164 = /^\+[1-9]\d{1,14}$/;

/**
 * The default phone-number normaliser: the number with surrounding whitespace
 * trimmed, when what remains is in E.164 form (`+`, a country code that does
 * not start with `0`, at most 15 digits in all, nothing else), else `None`.
 * Requiring one spelling keeps `+1 555 0100` and `+15550100` from counting as
 * two numbers for the cooldowns, the failure budget, the send cap and
 * uniqueness. An app that accepts other spellings passes its own normaliser,
 * one that canonicalises them to E.164.
 *
 * @since 0.13.0
 */
export const normalizePhoneNumber = (raw: string): Option.Option<string> =>
  Option.liftPredicate(raw.trim(), (phone) => E164.test(phone));
