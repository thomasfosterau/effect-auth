import * as Option from "effect/Option";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Schema from "effect/Schema";
import { idpUrlPolicy } from "./IdpUrlPolicy.ts";

const strict = idpUrlPolicy(false);
const lenient = idpUrlPolicy(true);

describe("idpUrlPolicy", () => {
  it("accepts a public https URL", () => {
    expect(strict("https://login.example.com/oauth2/token")).toEqual(Option.none());
    expect(strict("https://8.8.8.8/jwks")).toEqual(Option.none());
    expect(strict("https://[2001:4860:4860::8888]/jwks")).toEqual(Option.none());
  });

  it.each([
    ["plain http", "http://login.example.com/token"],
    ["not a URL", "not a url"],
    ["another scheme", "file:///etc/passwd"],
    ["credentials", "https://user:secret@login.example.com/token"],
    ["loopback", "https://127.0.0.1/token"],
    ["loopback (another form)", "https://127.1.2.3/token"],
    ["unspecified", "https://0.0.0.0/token"],
    ["private 10/8", "https://10.20.30.40/token"],
    ["private 172.16/12", "https://172.31.255.1/token"],
    ["private 192.168/16", "https://192.168.0.10/token"],
    ["link-local metadata", "https://169.254.169.254/latest/meta-data"],
    ["CGNAT", "https://100.64.0.1/token"],
    ["IPv6 loopback", "https://[::1]/token"],
    ["IPv6 unique local", "https://[fd00::1]/token"],
    ["IPv6 link-local", "https://[fe80::1]/token"],
    ["IPv4-mapped loopback", "https://[::ffff:127.0.0.1]/token"],
    ["6to4 of the metadata address", "https://[2002:a9fe:a9fe::]/token"],
    ["local-use NAT64 of loopback", "https://[64:ff9b:1::7f00:1]/token"],
    ["IPv6 site-local", "https://[fec0::1]/token"],
    ["Teredo", "https://[2001::1]/token"],
    ["IPv6 documentation", "https://[2001:db8::1]/token"],
    ["IPv6 discard", "https://[100::1]/token"],
    ["localhost", "https://localhost/token"],
    ["a localhost subdomain", "https://idp.localhost/token"],
    ["mDNS", "https://printer.local/token"],
    ["an internal zone", "https://idp.corp.internal/token"],
    ["a single label", "https://intranet/token"],
    ["a trailing dot", "https://localhost./token"],
  ])("refuses %s", (_label, url) => {
    expect(Option.isSome(strict(url))).toBe(true);
  });

  it("with allowPrivate, accepts private and plain-http URLs but still refuses credentials", () => {
    expect(lenient("http://10.0.0.5:8080/token")).toEqual(Option.none());
    expect(lenient("https://localhost/token")).toEqual(Option.none());
    expect(Option.isSome(lenient("https://user:pw@idp.local/token"))).toBe(true);
    expect(Option.isSome(lenient("ftp://idp.example.com/token"))).toBe(true);
  });
});

const Octet = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 255 }));
const Hextet = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 0xffff }));

type Octets = readonly [number, number, number, number];

/** The private, loopback and link-local IPv4 ranges: a fixed prefix and free octets. */
const RANGE = Schema.Literals([
  "10/8",
  "127/8",
  "169.254/16",
  "172.16/12",
  "192.168/16",
  "100.64/10",
  "0/8",
]);
const PRIVATE_RANGES: Record<typeof RANGE.Type, (a: number, b: number, c: number) => Octets> = {
  "10/8": (a: number, b: number, c: number): Octets => [10, a, b, c],
  "127/8": (a: number, b: number, c: number): Octets => [127, a, b, c],
  "169.254/16": (_: number, b: number, c: number): Octets => [169, 254, b, c],
  "172.16/12": (a: number, b: number, c: number): Octets => [172, 16 + (a % 16), b, c],
  "192.168/16": (_: number, b: number, c: number): Octets => [192, 168, b, c],
  "100.64/10": (a: number, b: number, c: number): Octets => [100, 64 + (a % 64), b, c],
  "0/8": (a: number, b: number, c: number): Octets => [0, a, b, c],
};

const toNumber = (octets: Octets): number => octets.reduce((sum, octet) => sum * 256 + octet, 0);

/** The spellings the WHATWG parser reads as an IPv4 address. */
const SPELLING = Schema.Literals([
  "dotted",
  "decimal",
  "hex",
  "octalDotted",
  "mapped",
  "hexDotted",
]);
const SPELLINGS: Record<typeof SPELLING.Type, (octets: Octets) => string> = {
  dotted: (octets: Octets): string => octets.join("."),
  decimal: (octets: Octets): string => String(toNumber(octets)),
  hex: (octets: Octets): string => `0x${toNumber(octets).toString(16)}`,
  octalDotted: (octets: Octets): string => octets.map((octet) => `0${octet.toString(8)}`).join("."),
  mapped: (octets: Octets): string => `[::ffff:${octets.join(".")}]`,
  hexDotted: (octets: Octets): string => octets.map((octet) => `0x${octet.toString(16)}`).join("."),
};

describe("idpUrlPolicy (properties)", () => {
  it.prop(
    "refuses a private IPv4 address however it is spelled",
    {
      range: RANGE,
      spelling: SPELLING,
      a: Octet,
      b: Octet,
      c: Octet,
    },
    ({ range, spelling, a, b, c }) => {
      const url = `https://${SPELLINGS[spelling](PRIVATE_RANGES[range](a, b, c))}/jwks`;
      expect(Option.isSome(strict(url)), url).toBe(true);
    },
  );

  it.prop(
    "refuses a loopback, unique-local or link-local IPv6 address",
    {
      range: Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 2 })),
      rest: Schema.Array(Hextet).check(Schema.isMinLength(7), Schema.isMaxLength(7)),
      byte: Octet,
    },
    ({ range, rest, byte }) => {
      const tail = rest.map((hextet) => hextet.toString(16));
      const address =
        range === 0
          ? "::1"
          : range === 1
            ? [(0xfc00 | byte).toString(16), ...tail].join(":")
            : [(0xfe80 | (byte & 0x3f)).toString(16), ...tail].join(":");
      const url = `https://[${address}]/jwks`;
      expect(Option.isSome(strict(url)), url).toBe(true);
    },
  );
});
