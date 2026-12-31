/**
 * The URL policy for identity-provider endpoints a tenant registers: `https`,
 * no credentials, and no private, loopback, link-local or internal host. Hosts
 * are checked as written, never resolved (Workers have no DNS), so egress
 * filtering is the defence against a name that resolves privately.
 */
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import { cidrContains } from "./ClientIP.ts";
import type { UrlPolicy } from "./OutboundHttp.ts";

/** IPv4 ranges no IdP URL may name: private, loopback, link-local, CGNAT, multicast and reserved. */
const blockedIpv4: ReadonlyArray<string> = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
];

/**
 * IPv6 ranges likewise. The IPv4-compatible and IPv4-mapped forms are refused
 * whole: `URL` writes them in hex (`[::ffff:7f00:1]`), and no IdP needs them.
 * So are the ranges that embed or translate to an IPv4 address (NAT64, 6to4,
 * Teredo), which reach a private IPv4 host on a network that routes them,
 * and the discard, documentation and deprecated site-local ranges.
 */
const blockedIpv6: ReadonlyArray<string> = [
  "::/96",
  "::ffff:0:0/96",
  "64:ff9b::/96",
  "64:ff9b:1::/48",
  "100::/64",
  "2001::/32",
  "2001:2::/48",
  "2001:db8::/32",
  "2002::/16",
  "3fff::/20",
  "fc00::/7",
  "fe80::/10",
  "fec0::/10",
  "ff00::/8",
];

/** Name suffixes that are never public: loopback, mDNS and private-use zones. */
const internalSuffixes: ReadonlyArray<string> = [".localhost", ".local", ".internal", ".home.arpa"];

const ipv4Re = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const reservedAddress = (blocked: boolean): Option.Option<string> =>
  blocked ? Option.some("a private or reserved address") : Option.none();

/** Why a host is internal, or `None` for a public one. */
export const internalHost = (hostname: string): Option.Option<string> => {
  const host = hostname.toLowerCase().replace(/\.+$/, "");
  if (host.startsWith("[") && host.endsWith("]")) {
    const address = host.slice(1, -1);
    return reservedAddress(Array.some(blockedIpv6, (range) => cidrContains(range, address)));
  }
  if (ipv4Re.test(host)) {
    return reservedAddress(Array.some(blockedIpv4, (range) => cidrContains(range, host)));
  }
  if (host === "localhost" || Array.some(internalSuffixes, (suffix) => host.endsWith(suffix))) {
    return Option.some("an internal host name");
  }
  if (!host.includes(".")) return Option.some("a single-label host name");
  return Option.none();
};

/** The parsed URL, or `None` when it is not one. */
const parse = (url: string): Option.Option<URL> =>
  URL.canParse(url) ? Option.some(new URL(url)) : Option.none();

/**
 * The strict policy, or with `allowPrivate` (`SsoConfig.allowPrivateIdpUrls`)
 * one that asks only for an `http` or `https` URL without credentials.
 */
export const idpUrlPolicy =
  (allowPrivate: boolean): UrlPolicy =>
  (url) => {
    const parsedOption = parse(url);
    if (Option.isNone(parsedOption)) return Option.some(`Invalid IdP URL: ${url}`);
    const parsed = parsedOption.value;
    if (parsed.username !== "" || parsed.password !== "") {
      return Option.some(`IdP URL must not carry credentials: ${parsed.origin}`);
    }
    if (allowPrivate) {
      return parsed.protocol === "https:" || parsed.protocol === "http:"
        ? Option.none()
        : Option.some(`IdP URL must be http or https: ${url}`);
    }
    if (parsed.protocol !== "https:") return Option.some(`IdP URL must be https: ${url}`);
    return Option.map(
      internalHost(parsed.hostname),
      (internal) =>
        `IdP URL names ${internal} (set allowPrivateIdpUrls for an IdP on a private network): ${url}`,
    );
  };
