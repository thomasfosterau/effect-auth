/**
 * Trusted-proxy aware client IP resolution.
 *
 * The SECURE DEFAULT is to use the socket remote address and IGNORE all
 * forwarded headers. Forwarded-header parsing is only enabled when an explicit
 * {@link TrustedProxyConfig} is provided, preventing X-Forwarded-For spoofing
 * in environments that don't control every proxy in the chain.
 *
 * @module client-ip
 */
import * as Context from "effect/Context";
import * as Schema from "effect/Schema";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as String from "effect/String";
import * as Record from "effect/Record";
import { HttpServerRequest } from "effect/http";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/** Thrown by `ClientIP.trustedHeader` for a malformed header name. */
class InvalidHeaderNameError extends Schema.TaggedError<
  InvalidHeaderNameError,
  { readonly brand: unique symbol }
>()("InvalidHeaderNameError", {
  message: Schema.String,
}) {}

/**
 * Trust forwarded-IP headers from a fixed number of proxy hops.
 *
 * `hopCount: 1` trusts the single reverse proxy in front of the app and
 * selects the last `X-Forwarded-For` entry as the client IP, whether or not the
 * request has a socket address.
 *
 * - **With a socket address** (Node, Bun), the socket peer is the nearest
 *   trusted proxy: the client is the entry `hopCount` positions from the right
 *   of `[...xffValues, remoteAddress]`.
 * - **Without one** (a Web `Request`, which is what `Http.make` handles), the
 *   last `hopCount` header entries are the ones the trusted proxies wrote: the
 *   client is the `hopCount`-th entry from the right of the header, and
 *   `hopCount: 0` resolves no address.
 *
 * The selected entry, and every entry a trusted proxy wrote to its right, must
 * be one IPv4 or IPv6 literal; otherwise the request resolves no address.
 * Entries to the left of the selected one are client-controlled and ignored, so
 * prepending values never changes the result. A `hopCount` that is not a
 * non-negative integer resolves no address.
 */
export interface TrustedProxyHopCount {
  /** Header to read. Defaults to `"x-forwarded-for"`. */
  readonly header?: string;
  /**
   * Number of trusted proxies in front of the app. With a socket address the
   * client IP is the entry N positions from the right of the extended
   * `[...xffValues, remoteAddress]` chain; without one, it is the Nth header
   * entry from the right.
   */
  readonly hopCount: number;
  readonly trustedProxyCidrs?: never;
  readonly trustedHeader?: never;
}

/**
 * Trust forwarded-IP headers from proxies whose IPs fall within known CIDRs.
 *
 * Entries in the XFF chain (and the socket address, when there is one, as its
 * rightmost entry) are walked right-to-left; the first IP that is *not* in a
 * trusted CIDR is returned as the client IP. When that entry is not one IPv4 or
 * IPv6 literal, or every entry is a trusted proxy, the request resolves no
 * address.
 */
export interface TrustedProxyCidrs {
  /** Header to read. Defaults to `"x-forwarded-for"`. */
  readonly header?: string;
  /**
   * CIDR ranges of trusted proxy IPs (e.g. `["10.0.0.0/8", "::1/128"]`).
   * Both IPv4 and IPv6 CIDRs are supported.
   */
  readonly trustedProxyCidrs: ReadonlyArray<string>;
  readonly hopCount?: never;
  readonly trustedHeader?: never;
}

/**
 * Trust exactly one header, set by an edge in front of the app, as the client
 * IP. Build one with {@link ClientIP.trustedHeader}, or use the
 * {@link ClientIP.cloudflare} preset.
 *
 * **Trust assumption**: this is only correct when the app is reachable solely
 * through that edge. Cloudflare is the case in point: every request reaches the
 * app through Cloudflare, so the socket address is a Cloudflare address and
 * `CF-Connecting-IP` carries the visitor's. Anyone who can reach the app
 * directly, bypassing the edge, can send that header with any value and so
 * choose their own rate-limit key (and the address any hook reads). Deploy only behind the edge
 * (for example, a Worker route that is the sole public entry point).
 *
 * Resolution, when this form is configured:
 * - Only the named header is read. `X-Forwarded-For` and every other header are
 *   ignored.
 * - The value is taken only when it is one IPv4 or IPv6 literal, with
 *   surrounding SP and HTAB ignored. A missing, empty, malformed, or
 *   comma-separated value falls back to the socket address. The first entry of
 *   a list is never taken, because a client can prepend anything to a list.
 * - The accepted address is normalised like every other resolved address: an
 *   IPv4-mapped IPv6 address (`::ffff:203.0.113.9`) becomes `203.0.113.9`, and
 *   hex digits are lowercased.
 * - When there is no socket address either, the result is `undefined`.
 */
export interface TrustedHeaderConfig {
  /** Name of the single header to trust, for example `"cf-connecting-ip"`. Case-insensitive. */
  readonly trustedHeader: string;
  readonly header?: never;
  readonly hopCount?: never;
  readonly trustedProxyCidrs?: never;
}

/**
 * Configuration for trusted-proxy-aware client IP extraction.
 * Exactly one of the three forms is provided: `hopCount`, `trustedProxyCidrs`,
 * or `trustedHeader`.
 */
export type TrustedProxyConfig = TrustedProxyHopCount | TrustedProxyCidrs | TrustedHeaderConfig;

// ---------------------------------------------------------------------------
// Context service
// ---------------------------------------------------------------------------

/** RFC 9110 `token`: the characters a header field name may contain. */
const headerNameRe = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * Per-request resolved client IP.
 *
 * Available in all hook and handler Effects after `HttpServer.make` (or a
 * custom `layer`) has been provided. Access via
 * `Effect.serviceOption(ClientIP)` — returns `None` when running outside an
 * HTTP request scope.
 */
export class ClientIP extends Context.Service<ClientIP, { readonly ip: Option.Option<string> }>()(
  "@effect-auth/ClientIP",
) {
  /**
   * Trust exactly one header as the client IP. See {@link TrustedHeaderConfig}
   * for the trust assumption and the fallback rules.
   *
   * The name is lowercased, so `ClientIP.trustedHeader("CF-Connecting-IP")` and
   * `ClientIP.trustedHeader("cf-connecting-ip")` are the same configuration.
   *
   * @example
   * ```ts
   * import assert from "node:assert/strict"
   * import { ClientIP } from "@thomasfosterau/effect-auth/ClientIP"
   *
   * assert.deepEqual(ClientIP.trustedHeader("X-Real-IP"), { trustedHeader: "x-real-ip" })
   * ```
   *
   * @throws {Error} when `name` is empty or contains characters that are not
   * valid in an HTTP header name.
   */
  static trustedHeader(name: string): TrustedHeaderConfig {
    if (!headerNameRe.test(name))
      throw new InvalidHeaderNameError({
        message: `ClientIP.trustedHeader: "${name}" is not a valid HTTP header name`,
      });
    return { trustedHeader: name.toLowerCase() };
  }

  /**
   * Preset for a Cloudflare-fronted app: trust `CF-Connecting-IP` and ignore
   * every other forwarded header. Pass it as `trustedProxy` on the HTTP
   * handler, or to {@link clientIPLayer}.
   *
   * Use it only when the app is reachable solely through Cloudflare. A direct
   * request can set `CF-Connecting-IP` to any value.
   *
   * @example
   * ```ts
   * import assert from "node:assert/strict"
   * import { ClientIP } from "@thomasfosterau/effect-auth/ClientIP"
   *
   * assert.deepEqual(ClientIP.cloudflare, { trustedHeader: "cf-connecting-ip" })
   * ```
   */
  static readonly cloudflare: TrustedHeaderConfig = { trustedHeader: "cf-connecting-ip" };
}

// ---------------------------------------------------------------------------
// Internal: IP utilities
// ---------------------------------------------------------------------------

const isIPv4Re = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

const ipv4ToUint32 = (ip: string): Option.Option<number> => {
  const parts = ip.split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255))
    return Option.none();
  const [first = 0, second = 0, third = 0, delta = 0] = parts;
  return Option.some(((first << 24) | (second << 16) | (third << 8) | delta) >>> 0);
};

/**
 * Expand a (potentially compressed) IPv6 address to the full
 * `xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx` form, or `None` on parse failure.
 */
const expandIPv6 = (ip: string): Option.Option<string> => {
  // Strip zone ID (e.g. "fe80::1%eth0")
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx >= 0) ip = ip.slice(0, zoneIdx);

  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
  const v4m = ip.match(/^::(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i)?.[1];
  if (v4m !== undefined) {
    const parts = v4m.split(".").map(Number);
    if (parts.some((part) => part < 0 || part > 255)) return Option.none();
    // The pattern matched four dotted groups, so all four parts are present.
    const [p0 = 0, p1 = 0, p2 = 0, p3 = 0] = parts;
    const hi = ((p0 << 8) | p1) >>> 0;
    const lo = ((p2 << 8) | p3) >>> 0;
    const group5 = /^::ffff:/i.test(ip) ? "ffff" : "0000";
    return Option.some(
      `0000:0000:0000:0000:0000:${group5}:${hi.toString(16).padStart(4, "0")}:${lo.toString(16).padStart(4, "0")}`,
    );
  }

  // Expand :: compressed form
  const dc = ip.indexOf("::");
  let groups: string[];
  if (dc >= 0) {
    const head = ip
      .slice(0, dc)
      .split(":")
      .filter((part) => part !== "");
    const tail = ip
      .slice(dc + 2)
      .split(":")
      .filter((part) => part !== "");
    const missing = 8 - head.length - tail.length;
    if (missing < 0) return Option.none();
    groups = [...head, ...globalThis.Array<string>(missing).fill("0"), ...tail];
  } else {
    groups = ip.split(":");
  }

  if (groups.length !== 8) return Option.none();

  if (!groups.every((group) => /^[0-9a-fA-F]{1,4}$/.test(group))) return Option.none();
  return Option.some(groups.map((group) => group.padStart(4, "0")).join(":"));
};

/** A dotted-quad IPv4 address with no leading zeros in any octet. */
const strictIPv4Re =
  /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** One IPv6 group: one to four hex digits. */
const hexGroupRe = /^[0-9a-fA-F]{1,4}$/;

const groupsOf = (part: string): ReadonlyArray<string> => (part === "" ? [] : part.split(":"));

/**
 * Whether `text` is one IPv6 address in colon-hex form (no embedded IPv4, zone ID
 * or brackets). Unlike {@link expandIPv6}, this rejects a second `::` and a
 * group count that does not fit.
 */
const isStrictIPv6 = (text: string): boolean => {
  if (!/^[0-9a-fA-F:]+$/.test(text)) return false;
  const halves = text.split("::");
  if (halves.length > 2) return false;
  const head = halves[0];
  const tail = halves[1];
  if (head === undefined || (halves.length === 2 && tail === undefined)) return false;
  const groups = [...groupsOf(head), ...(tail === undefined ? [] : groupsOf(tail))];
  if (!groups.every((group) => hexGroupRe.test(group))) return false;
  // `::` stands for at least one zero group, so it needs room for one more.
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
};

/**
 * Parse `raw` as exactly one IPv4 or IPv6 literal, or `None`.
 * Surrounding HTTP whitespace (SP, HTAB) is ignored. Anything else is rejected, including a
 * comma-separated list, a port, brackets, a zone ID and a CIDR suffix.
 *
 * Returns IPv4 as written and IPv6 in canonical form (see `canonicalIPv6`).
 */
const parseIpLiteral = (raw: string): Option.Option<string> => {
  // HTTP optional whitespace is SP and HTAB only (RFC 9110 §5.6.3).
  const replaceText = raw.replace(/^[ \t]+|[ \t]+$/g, "");
  if (strictIPv4Re.test(replaceText)) return Option.some(replaceText);
  if (!replaceText.includes(":")) return Option.none();

  // An embedded IPv4 tail becomes two hex groups before the colon-hex check.
  const lastColon = replaceText.lastIndexOf(":");
  const tail = replaceText.slice(lastColon + 1);
  const body: Option.Option<string> = tail.includes(".")
    ? strictIPv4Re.test(tail)
      ? Option.map(
          ipv4ToUint32(tail),
          (count) =>
            `${replaceText.slice(0, lastColon + 1)}${(count >>> 16).toString(16)}:${(count & 0xffff).toString(16)}`,
        )
      : Option.none()
    : Option.some(replaceText);
  return Option.flatMap(Option.filter(body, isStrictIPv6), canonicalIPv6);
};

/**
 * The RFC 5952 text form of a validated colon-hex IPv6 address: lowercase,
 * no leading zeros, the longest run of two or more zero groups compressed to
 * `::` (the first on a tie). An IPv4-mapped address (`::ffff:0:0/96`) becomes
 * dotted IPv4, as {@link normalizeIp} makes it on the socket path, so a
 * visitor gets the same rate-limit key however the address is written.
 */
const canonicalIPv6 = (ip: string): Option.Option<string> =>
  Option.map(expandIPv6(ip), (expanded) => {
    const groups = expanded.split(":").map((part) => parseInt(part, 16));
    // `expandIPv6` yields exactly eight groups.
    const [, , , , , g5, hi = 0, lo = 0] = groups;
    if (groups.slice(0, 5).every((group) => group === 0) && g5 === 0xffff) {
      return `${hi >>> 8}.${hi & 0xff}.${lo >>> 8}.${lo & 0xff}`;
    }
    // The longest run of zero groups; a later run must be strictly longer to win.
    const { bestStart, bestLength } = Array.reduce(
      groups,
      { bestStart: -1, bestLength: 0, runStart: -1, runLength: 0 },
      (acc, group, index) => {
        if (group !== 0) return { ...acc, runLength: 0 };
        const runStart = acc.runLength === 0 ? index : acc.runStart;
        const runLength = acc.runLength + 1;
        return runLength > acc.bestLength
          ? { bestStart: runStart, bestLength: runLength, runStart, runLength }
          : { ...acc, runStart, runLength };
      },
    );
    const hex = groups.map((group) => group.toString(16));
    if (bestLength < 2) return hex.join(":");
    return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLength).join(":")}`;
  });

const ipv6ToBigInt = (ip: string): Option.Option<bigint> =>
  Option.map(expandIPv6(ip), (expanded) =>
    Array.reduce(
      expanded.split(":"),
      0n,
      (result, part) => (result << 16n) | BigInt(parseInt(part, 16)),
    ),
  );

// ---------------------------------------------------------------------------
// Public: IPv6 normalization
// ---------------------------------------------------------------------------

/**
 * Normalize an IP address string:
 * - Strips the IPv4-mapped IPv6 prefix (`::ffff:`) so `::ffff:192.0.2.1`
 *   becomes `192.0.2.1`.
 * - Strips zone IDs (`fe80::1%eth0` → `fe80::1`).
 * - Lowercases hex digits.
 *
 * Returns the original string unchanged if it does not look like an IP address.
 */
export const normalizeIp = (ip: string): string => {
  let trimText = ip.trim();

  // Strip zone ID
  const zoneIdx = trimText.indexOf("%");
  if (zoneIdx >= 0) trimText = trimText.slice(0, zoneIdx);

  // IPv4-mapped prefix
  const v4m = trimText.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i)?.[1];
  if (v4m !== undefined) return v4m;

  return trimText.toLowerCase();
};

// ---------------------------------------------------------------------------
// Public: CIDR membership
// ---------------------------------------------------------------------------

/**
 * Returns `true` when `ip` falls within the `cidr` range.
 * Accepts both IPv4 and IPv6 CIDRs. IPv4-mapped IPv6 addresses
 * (`::ffff:x.x.x.x`) are normalized to plain IPv4 before matching.
 */
export const cidrContains = (cidr: string, ip: string): boolean => {
  const slashIdx = cidr.indexOf("/");
  const base = slashIdx >= 0 ? cidr.slice(0, slashIdx) : cidr;
  const prefixStr = slashIdx >= 0 ? cidr.slice(slashIdx + 1) : "";

  const normalizedIp = normalizeIp(ip);

  // IPv4 vs IPv4
  if (isIPv4Re.test(normalizedIp) && isIPv4Re.test(base)) {
    const prefix = prefixStr !== "" ? parseInt(prefixStr, 10) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const ipInt = ipv4ToUint32(normalizedIp);
    const baseInt = ipv4ToUint32(base);
    if (Option.isNone(ipInt) || Option.isNone(baseInt)) return false;
    if (prefix === 0) return true;
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (ipInt.value & mask) === (baseInt.value & mask);
  }

  // IPv6 (or mixed: IPv4 IP matched against IPv6 CIDR via ::ffff mapping)
  const prefix = prefixStr !== "" ? parseInt(prefixStr, 10) : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;

  // If the normalized IP is plain IPv4, treat it as ::ffff:x.x.x.x for IPv6 CIDR matching
  const ipForV6 = isIPv4Re.test(normalizedIp) ? `::ffff:${normalizedIp}` : normalizedIp;
  const ipBig = ipv6ToBigInt(ipForV6);
  const baseBig = ipv6ToBigInt(base);
  if (Option.isNone(ipBig) || Option.isNone(baseBig)) return false;
  if (prefix === 0) return true;

  const shift = BigInt(128 - prefix);
  return ipBig.value >> shift === baseBig.value >> shift;
};

// ---------------------------------------------------------------------------
// Public: rate-limit address keys
// ---------------------------------------------------------------------------

/**
 * The IPv6 prefix length the address-keyed rate limits group a client by when
 * none is configured: one /64, the smallest block a residential or cloud
 * customer is usually given, so every address in it draws on one budget.
 *
 * @since 0.9.0
 */
export const DEFAULT_IPV6_RATE_LIMIT_PREFIX = 64;

/**
 * Whether `prefixLength` is a usable IPv6 grouping for the address-keyed rate
 * limits: an integer from 1 to 128.
 *
 * @since 0.9.0
 */
export const isIpv6RateLimitPrefix = (prefixLength: number): boolean =>
  Number.isInteger(prefixLength) && prefixLength >= 1 && prefixLength <= 128;

/**
 * The rate-limit key for a resolved client address. IPv4 is keyed as it is.
 * IPv6 is keyed on its first `ipv6PrefixLength` bits (default
 * {@link DEFAULT_IPV6_RATE_LIMIT_PREFIX}), written as the network in RFC 5952
 * form with its length, so every address in one /64 shares one key. A
 * `ipv6PrefixLength` of `128` keys each address on its own. A value that is
 * not an IPv6 literal, or a length outside 1 to 128, is returned as
 * `normalizeIp` gives it (an IPv4-mapped address as dotted IPv4).
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { rateLimitAddressKey } from "@thomasfosterau/effect-auth/ClientIP"
 *
 * assert.equal(rateLimitAddressKey("203.0.113.7"), "203.0.113.7")
 * assert.equal(rateLimitAddressKey("2001:db8:1:1::d"), "2001:db8:1:1::/64")
 * assert.equal(rateLimitAddressKey("2001:db8:1:1::d", 56), "2001:db8:1::/56")
 * assert.equal(rateLimitAddressKey("2001:db8:1:1::d", 128), "2001:db8:1:1::d")
 * ```
 *
 * @since 0.9.0
 */
export const rateLimitAddressKey = (
  ip: string,
  ipv6PrefixLength: number = DEFAULT_IPV6_RATE_LIMIT_PREFIX,
): string => {
  const address = normalizeIp(ip);
  if (!address.includes(":") || !isIpv6RateLimitPrefix(ipv6PrefixLength)) return address;
  const value = ipv6ToBigInt(address);
  if (Option.isNone(value)) return address;
  if (ipv6PrefixLength === 128) return Option.getOrElse(canonicalIPv6(address), () => address);
  const hostBits = BigInt(128 - ipv6PrefixLength);
  const network = (value.value >> hostBits) << hostBits;
  const groups = Array.makeBy(8, (index) =>
    Number((network >> BigInt((7 - index) * 16)) & 0xffffn).toString(16),
  ).join(":");
  const text = Option.getOrElse(canonicalIPv6(groups), () => groups);
  return `${text}/${ipv6PrefixLength}`;
};

/**
 * The coarse network an address belongs to: its /24 for IPv4, its /64 for
 * IPv6, as `network/length`. `None` for anything that is not an IP literal.
 * What a session records, keyed, instead of the address itself.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import * as Option from "effect/Option"
 * import { networkPrefix } from "@thomasfosterau/effect-auth/ClientIP"
 *
 * assert.deepEqual(networkPrefix("203.0.113.7"), Option.some("203.0.113.0/24"))
 * assert.deepEqual(networkPrefix("2001:db8:1:1::d"), Option.some("2001:db8:1:1::/64"))
 * assert.deepEqual(networkPrefix("not an address"), Option.none())
 * ```
 *
 * @since 0.13.0
 */
export const networkPrefix = (ip: string): Option.Option<string> => {
  const address = normalizeIp(ip);
  if (isIPv4Re.test(address)) {
    return Option.map(
      ipv4ToUint32(address),
      (value) => `${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.0/24`,
    );
  }
  if (!address.includes(":") || Option.isNone(ipv6ToBigInt(address))) return Option.none();
  return Option.some(rateLimitAddressKey(address, DEFAULT_IPV6_RATE_LIMIT_PREFIX));
};

// ---------------------------------------------------------------------------
// Public: IP resolution
// ---------------------------------------------------------------------------

/**
 * Minimal interface covering the parts of `HttpServerRequest` we need.
 */
export interface IPResolvableRequest {
  readonly headers: Readonly<Record<string, string>>;
  readonly remoteAddress: Option.Option<string>;
}

/**
 * Resolve the real client IP from an HTTP request.
 *
 * **Secure default**: without a `config`, the socket `remoteAddress` is
 * returned and all forwarded headers are IGNORED.
 *
 * With a `TrustedProxyConfig`:
 * - `hopCount` — select the IP that is `hopCount` positions from the right of
 *   the extended `[...xffValues, remoteAddress]` chain, or, with no socket
 *   address, the `hopCount`-th header entry from the right. See
 *   {@link TrustedProxyHopCount}.
 * - `trustedProxyCidrs` — walk right-to-left and skip IPs that fall in a
 *   trusted CIDR; return the first untrusted IP.
 *
 * In both header-chain forms a header entry is used only when it is one IPv4 or
 * IPv6 literal (IPv6 canonicalised as RFC 5952, IPv4-mapped IPv6 as dotted
 * IPv4); a selected or trusted entry that is not one resolves `None`.
 * - `trustedHeader` — read only that header, and take it only when it is a
 *   single IP literal; otherwise return the socket address. See
 *   {@link TrustedHeaderConfig}.
 *
 * The resolved IP is always canonical: IPv4 as written, an IPv4-mapped
 * address as dotted IPv4, other IPv6 in RFC 5952 form, with no zone ID, from
 * the socket and from a header alike.
 */
export const resolveClientIP = (
  req: IPResolvableRequest,
  config?: TrustedProxyConfig,
): Option.Option<string> => {
  const remoteIp = Option.map(req.remoteAddress, canonicalSocketIp);

  // SECURE DEFAULT: ignore all forwarded headers
  if (config === undefined) return remoteIp;

  if (config.trustedHeader !== undefined) {
    // Exactly one header, read on its own. Only a single well-formed address is
    // taken; anything else falls back to the socket address.
    return Option.orElse(
      Option.flatMap(ownHeader(req, config.trustedHeader), parseIpLiteral),
      () => remoteIp,
    );
  }

  const xffEntries = forwardedEntries(ownHeader(req, config.header ?? "x-forwarded-for"));
  if (Array.isReadonlyArrayEmpty(xffEntries)) return remoteIp;

  // Extended chain: leftmost = original client, rightmost = the nearest hop.
  // A Web `Request` has no socket address, so then the chain ends with the
  // header's last entry: the address the nearest trusted proxy saw.
  const chain: ReadonlyArray<Option.Option<string>> = Option.isSome(remoteIp)
    ? [...xffEntries, remoteIp]
    : xffEntries;

  return config.hopCount !== undefined
    ? selectByHopCount(chain, config.hopCount, Option.isSome(remoteIp))
    : selectByCidrs(chain, config.trustedProxyCidrs);
};

/**
 * The socket address in the form a header entry is read in (`parseIpLiteral`,
 * RFC 5952 for IPv6, dotted IPv4 for an IPv4-mapped address), with any zone
 * ID dropped, so one visitor has one rate-limit key whichever path the address
 * came by. A value that is not an IP literal falls back to {@link normalizeIp}:
 * the socket address is the runtime's, not the client's.
 */
const canonicalSocketIp = (raw: string): string => {
  const normalized = normalizeIp(raw);
  return Option.getOrElse(parseIpLiteral(normalized), () => normalized);
};

/** The request's own value for header `name` (case-insensitive), never an inherited key. */
const ownHeader = (req: IPResolvableRequest, name: string): Option.Option<string> =>
  Record.get(req.headers, name.toLowerCase());

/**
 * The non-empty entries of a forwarded-address list, each parsed as one IP
 * literal. Anything else (a hostname, a port, `garbage`) is `None`, so it can
 * never become a rate-limit key.
 */
const forwardedEntries = (raw: Option.Option<string>): ReadonlyArray<Option.Option<string>> =>
  Option.match(raw, {
    onNone: () => [],
    onSome: (list) =>
      Array.map(
        Array.filter(Array.map(list.split(","), String.trim), String.isNonEmpty),
        parseIpLiteral,
      ),
  });

/**
 * The client under `hopCount`. With a socket address the socket peer is the
 * nearest trusted proxy and the last chain entry; without one, the chain's last
 * `hopCount` entries are the ones the trusted proxies wrote. The selected entry
 * and every entry a trusted proxy wrote after it must be an address; one that
 * is not means the chain is not what the config says.
 */
const selectByHopCount = (
  chain: ReadonlyArray<Option.Option<string>>,
  hopCount: number,
  hasSocket: boolean,
): Option.Option<string> => {
  if (!Number.isSafeInteger(hopCount) || hopCount < 0) return Option.none();
  const clientIdx = chain.length - hopCount - (hasSocket ? 1 : 0);
  if (clientIdx < 0 || clientIdx >= chain.length) return Option.none();
  return Array.every(Array.drop(chain, clientIdx), Option.isSome)
    ? Option.flatten(Array.get(chain, clientIdx))
    : Option.none();
};

/**
 * The client under `trustedProxyCidrs`: walk right-to-left, skipping trusted
 * proxies. The first entry that is not a trusted proxy is the client; when it
 * is not an IP literal, or every entry is a trusted proxy, the client is
 * indeterminate.
 */
const selectByCidrs = (
  chain: ReadonlyArray<Option.Option<string>>,
  cidrs: ReadonlyArray<string>,
): Option.Option<string> =>
  Option.flatten(
    Array.findLast(
      chain,
      Option.match({
        onNone: () => true,
        onSome: (candidate) => !cidrs.some((cidr) => cidrContains(cidr, candidate)),
      }),
    ),
  );

// ---------------------------------------------------------------------------
// Layer
// ---------------------------------------------------------------------------

/**
 * A per-request Layer that resolves the client IP from the ambient
 * `HttpServerRequest` and provides it as the {@link ClientIP} service.
 *
 * Merge this into your app layer to make `ClientIP` available to all handlers
 * and hook Effects.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Option } from "effect"
 * import { HttpServerRequest } from "effect/http"
 * import { clientIPLayer, ClientIP } from "@thomasfosterau/effect-auth/ClientIP"
 *
 * // The services the app already provides.
 * const services = Layer.empty
 *
 * // In HttpServer.make the trustedProxy option wires this up automatically.
 * // For custom usage:
 * const myLayer = Layer.mergeAll(services, clientIPLayer({ hopCount: 1 }))
 *
 * // One trusted proxy in front of the app appended the client address to
 * // X-Forwarded-For. A Web Request has no socket address, so the header's last
 * // entry is the client; the entry before it came from the client and is ignored.
 * const request = HttpServerRequest.fromWeb(
 *   new Request("http://localhost/", {
 *     headers: { "x-forwarded-for": "198.51.100.1, 203.0.113.7" },
 *   }),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const { ip } = yield* ClientIP
 *   assert.deepEqual(ip, Option.some("203.0.113.7"))
 * }).pipe(Effect.provide(myLayer), Effect.provideService(HttpServerRequest.HttpServerRequest, request))
 *
 * await Effect.runPromise(program)
 * ```
 */
export const clientIPLayer = (
  config?: TrustedProxyConfig,
): Layer.Layer<ClientIP, never, HttpServerRequest.HttpServerRequest> =>
  Layer.effect(
    ClientIP,
    Effect.gen(function* () {
      const req = yield* HttpServerRequest.HttpServerRequest;

      return { ip: resolveClientIP(req, config) };
    }),
  );
