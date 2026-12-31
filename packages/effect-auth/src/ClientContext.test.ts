import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as ClientContext from "./ClientContext.ts";
import { RootSecret } from "./RootSecret.ts";
import { testRootSecretLayer } from "./testing/RootSecret.ts";

const FIREFOX_MAC =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:133.0) Gecko/20100101 Firefox/133.0";

const summarizeWithSecret = (request: ClientContext.ClientRequest) =>
  Effect.flatMap(ClientContext.summarizer, (summarize) => summarize(request)).pipe(
    Effect.provide(testRootSecretLayer),
  );

const network = (summary: Option.Option<ClientContext.ClientContext>) =>
  Option.flatMap(summary, (context) => Option.fromNullishOr(context.network));

describe("userAgentFamily", () => {
  it.each([
    [
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
      "Edge on Windows",
    ],
    [
      "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
      "Safari on iPadOS",
    ],
    [
      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
      "Chrome on Android",
    ],
    [
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15",
      "Firefox on iOS",
    ],
  ])("names the family, not the engine tokens it also carries", (agent, family) => {
    expect(ClientContext.userAgentFamily(agent)).toEqual(Option.some(family));
  });

  it("reads only the start of a long header", () => {
    expect(ClientContext.userAgentFamily(`${"x".repeat(1024)} Firefox/1 (Windows NT)`)).toEqual(
      Option.none(),
    );
  });
});

describe("normalizeCountry", () => {
  it("upper-cases a code and drops the unknown and malformed ones", () => {
    expect(ClientContext.normalizeCountry(" au ")).toEqual(Option.some("AU"));
    expect(ClientContext.normalizeCountry("XX")).toEqual(Option.none());
    expect(ClientContext.normalizeCountry("AUS")).toEqual(Option.none());
  });
});

describe("summarizer", () => {
  it.effect("records a keyed network, shared within a /24 and never the address", () =>
    Effect.gen(function* () {
      const firstOption = yield* summarizeWithSecret({ address: "203.0.113.7" });
      const secondOption = yield* summarizeWithSecret({ address: "203.0.113.200" });
      const thirdOption = yield* summarizeWithSecret({ address: "203.0.114.7" });

      expect(Option.isSome(network(firstOption))).toBe(true);
      expect(network(firstOption)).toEqual(network(secondOption));
      expect(network(firstOption)).not.toEqual(network(thirdOption));
      expect(Option.exists(network(firstOption), (digest) => digest.includes("203.0.113"))).toBe(
        false,
      );
    }),
  );

  it.effect("records no network without a root secret to key it", () =>
    Effect.gen(function* () {
      const summary = yield* Effect.flatMap(ClientContext.summarizer, (summarize) =>
        summarize({ address: "203.0.113.7", userAgent: FIREFOX_MAC }),
      );
      expect(summary).toEqual(Option.some({ userAgent: "Firefox on macOS" }));
    }),
  );

  it.effect("answers None when nothing about the client is known", () =>
    Effect.gen(function* () {
      expect(yield* summarizeWithSecret({ userAgent: "curl/8.7.1", country: "XX" })).toEqual(
        Option.none(),
      );
    }),
  );

  it.effect("keys the network with the root secret", () =>
    Effect.gen(function* () {
      const other = yield* Effect.flatMap(ClientContext.summarizer, (summarize) =>
        summarize({ address: "203.0.113.7" }),
      ).pipe(Effect.provide(RootSecret.layer("fedcba9876543210".repeat(4))), Effect.orDie);
      expect(other).not.toEqual(yield* summarizeWithSecret({ address: "203.0.113.7" }));
    }),
  );
});

describe("cloudflareCountry", () => {
  it("reads request.cf.country and nothing else", () => {
    expect(
      ClientContext.cloudflareCountry({ headers: {}, source: { cf: { country: "AU" } } }),
    ).toEqual(Option.some("AU"));
    expect(
      ClientContext.cloudflareCountry({ headers: { "cf-ipcountry": "AU" }, source: {} }),
    ).toEqual(Option.none());
  });
});
