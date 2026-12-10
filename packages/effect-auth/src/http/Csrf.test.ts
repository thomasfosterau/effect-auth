import { describe, expect, it } from "vite-plus/test";
import * as Option from "effect/Option";
import * as Csrf from "./Csrf.ts";

const context: Csrf.CsrfContext = {
  trustedOrigins: ["https://app.example.com"],
  sessionCookieNames: ["conduit_session", "conduit_session_multi"],
};

const post = (headers: Record<string, string>, method = "POST") =>
  new Request("https://auth.example.com/users", { method, headers });

const refusal = (headers: Record<string, string>, method?: string) =>
  Option.getOrUndefined(Csrf.fetchMetadataRefusal(post(headers, method), context));

describe("Csrf.fetchMetadataRefusal", () => {
  it("passes reads whatever they carry", () => {
    expect(refusal({ "sec-fetch-site": "cross-site" }, "GET")).toBeUndefined();
    expect(refusal({ cookie: "conduit_session=x" }, "HEAD")).toBeUndefined();
  });

  it("reads Sec-Fetch-Site first", () => {
    expect(refusal({ "sec-fetch-site": "same-origin", origin: "https://evil.example" })).toBe(
      undefined,
    );
    expect(refusal({ "sec-fetch-site": "same-site" })).toBe("sec-fetch-site-same-site");
    expect(
      refusal({ "sec-fetch-site": "same-site", origin: "https://app.example.com" }),
    ).toBeUndefined();
    expect(refusal({ "sec-fetch-site": "cross-site", origin: "null" })).toBe(
      "sec-fetch-site-cross-site",
    );
    expect(refusal({ "sec-fetch-site": "none" })).toBe("sec-fetch-site-none");
    expect(refusal({ "sec-fetch-site": "SAME-ORIGIN" })).toBe("sec-fetch-site-unknown");
  });

  it("falls back to Origin, then Referer", () => {
    expect(refusal({ origin: "https://auth.example.com" })).toBeUndefined();
    expect(refusal({ origin: "https://evil.example" })).toBe("origin-untrusted");
    expect(refusal({ referer: "https://app.example.com/page" })).toBeUndefined();
    expect(refusal({ referer: "https://evil.example/page" })).toBe("referer-untrusted");
    expect(refusal({ referer: "not a url" })).toBe("referer-untrusted");
  });

  it("refuses a request with no origin signal only when it carries a session cookie", () => {
    expect(refusal({})).toBeUndefined();
    expect(refusal({ authorization: "Bearer t", cookie: "theme=dark" })).toBeUndefined();
    expect(refusal({ cookie: "theme=dark; conduit_session=t" })).toBe("no-origin-signal");
    expect(refusal({ cookie: "conduit_session_multi=a.b" })).toBe("no-origin-signal");
    expect(refusal({ cookie: "conduit_session_cache=x" })).toBeUndefined();
  });
});

describe("Csrf.legacyRefusal", () => {
  it("lets a cookie request with no origin signal through, as before Fetch Metadata", () => {
    const request = post({ cookie: "conduit_session=t" });
    expect(Option.isNone(Csrf.legacyRefusal(request, context))).toBe(true);
    expect(
      Option.getOrUndefined(Csrf.legacyRefusal(post({ origin: "https://evil.example" }), context)),
    ).toBe("origin-untrusted");
  });
});
