/**
 * The comparison forms of the identifiers a user types: a domain, an email
 * address and a username.
 *
 * @module Normalize
 */
import * as Option from "effect/Option";

const PRINTABLE_ASCII = /^[ -~]*$/;
// A host the WHATWG URL parser would split, percent-decode or read as an
// address literal rather than map label by label.
const NOT_A_DOMAIN = /[\s%/?#\\@:[\]]/;
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/;

const lowerNfc = (value: string): string => value.toLowerCase().normalize("NFC");

const urlHostname: (domain: string) => Option.Option<string> = Option.liftThrowable(
  (domain: string) => new URL(`http://${domain}/`).hostname,
);

/**
 * Trim surrounding whitespace and convert a domain to its ASCII (punycode)
 * form under UTS 46 (IDNA 2008): `Exämple.COM` becomes `xn--exmple-cua.com`,
 * and a full-width `ｅxample.com` becomes `example.com`.
 *
 * The mapping is the WHATWG URL host parser's, which every runtime ships. A
 * value it refuses (an invalid label, an address literal) is lower-cased and
 * NFC-normalised instead, so it still compares exactly and matches no valid
 * domain.
 *
 * @since 0.9.0
 */
export const normalizeDomain = (domain: string): string => {
  const trimmed = domain.trim();
  if (PRINTABLE_ASCII.test(trimmed) || NOT_A_DOMAIN.test(trimmed)) return lowerNfc(trimmed);
  return urlHostname(trimmed).pipe(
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
