import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Arbitrary from "effect/Arbitrary";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { idpUrlPolicy } from "./IdpUrlPolicy.ts";

const octet = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 255 }));
const hextet = Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 0xffff }));

const privateUrl = Arbitrary.map(
  Arbitrary.all({
    family: Arbitrary.schema(Schema.Int.check(Schema.isBetween({ minimum: 0, maximum: 12 }))),
    a: Arbitrary.schema(octet),
    b: Arbitrary.schema(octet),
    c: Arbitrary.schema(octet),
    d: Arbitrary.schema(octet),
    h: Arbitrary.schema(hextet),
  }),
  ({ family, a: first, b: second, c: third, d: delta, h }) => {
    const hex = h.toString(16);
    const decimal = (((127 * 256 + second) * 256 + third) * 256 + delta) >>> 0;
    const hosts = [
      `10.${second}.${third}.${delta}`,
      `127.${second}.${third}.${delta}`,
      `169.254.${third}.${delta}`,
      `172.${16 + (first % 16)}.${third}.${delta}`,
      `192.168.${third}.${delta}`,
      `100.${64 + (first % 64)}.${third}.${delta}`,
      "::1",
      `fd00::${hex}`,
      `fe80::${hex}`,
      "::ffff:127.0.0.1",
      String(decimal),
      `0177.0${second.toString(8)}.0${third.toString(8)}.0${delta.toString(8)}`,
      "::ffff:7f00:1",
    ];
    const host = hosts[family] ?? "127.0.0.1";
    return `https://${host.includes(":") ? `[${host}]` : host}/token`;
  },
);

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
    ["multiple trailing dots on localhost", "https://localhost../token"],
    ["multiple trailing dots on an internal zone", "https://metadata.internal../token"],
    ["many trailing dots on a single label", "https://intranet.../token"],
  ])("refuses %s", (_label, url) => {
    expect(Option.isSome(strict(url))).toBe(true);
  });

  it.each([
    ["192.0.2.0/24", "https://192.0.2.255/token", "https://192.0.3.1/token"],
    ["192.88.99.0/24", "https://192.88.99.255/token", "https://192.88.100.1/token"],
    ["198.51.100.0/24", "https://198.51.100.255/token", "https://198.51.101.1/token"],
    ["203.0.113.0/24", "https://203.0.113.255/token", "https://203.0.114.1/token"],
    ["2001:2::/48", "https://[2001:2:0:ffff::1]/token", "https://[2001:2:1::1]/token"],
    ["3fff::/20", "https://[3fff:fff::1]/token", "https://[3fff:1000::1]/token"],
  ])("refuses %s without blocking the next public range", (_range, inside, outside) => {
    expect(Option.isSome(strict(inside))).toBe(true);
    expect(strict(outside)).toEqual(Option.none());
  });

  it("with allowPrivate, accepts private and plain-http URLs but still refuses credentials", () => {
    expect(lenient("http://10.0.0.5:8080/token")).toEqual(Option.none());
    expect(lenient("https://localhost/token")).toEqual(Option.none());
    expect(Option.isSome(lenient("https://user:pw@idp.local/token"))).toBe(true);
    expect(Option.isSome(lenient("ftp://idp.example.com/token"))).toBe(true);
  });

  it.prop("refuses generated private and alternative IP URLs", [privateUrl], ([url]) => {
    expect(URL.canParse(url)).toBe(true);
    expect(Option.isSome(strict(url))).toBe(true);
  });

  it.prop("never throws on arbitrary URL text", [Schema.String], ([url]) => {
    expect(() => strict(url)).not.toThrow();
  });
});
