import * as Duration from "effect/Duration";
import * as Option from "effect/Option";
import { describe, expect, it } from "vite-plus/test";
import { LifetimeConfigError } from "./Errors.ts";
import { decodeMillis, lifetimeOrThrow } from "./Lifetime.ts";

describe("lifetimeOrThrow", () => {
  it("reads a duration string, a Duration and a number of milliseconds alike", () => {
    expect(lifetimeOrThrow("x", "5 minutes")).toBe(300_000);
    expect(lifetimeOrThrow("x", 0, Duration.minutes(5))).toBe(300_000);
    expect(lifetimeOrThrow("x", "1 hour", 300_000)).toBe(300_000);
  });

  // An unset `Number(env)` is `NaN`, which `Duration.fromInput` reads as zero:
  // a token whose lifetime were zero, or never compared, must not slip through.
  it.each([
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["the string Infinity", "Infinity" as const],
    ["zero", 0],
    ["a negative number", -1],
  ])("refuses %s, naming the option", (_label, value) => {
    expect(() => lifetimeOrThrow("Config.expiresIn", "5 minutes", value)).toThrow(
      LifetimeConfigError,
    );
    expect(() => lifetimeOrThrow("Config.expiresIn", "5 minutes", value)).toThrow(
      /Config\.expiresIn/,
    );
  });

  it("accepts zero only with allowZero", () => {
    expect(lifetimeOrThrow("x", "1 minute", 0, { allowZero: true })).toBe(0);
    expect(() => lifetimeOrThrow("x", "1 minute", -1, { allowZero: true })).toThrow(
      LifetimeConfigError,
    );
  });

  // A field the wire counts in seconds (RFC 8628's `interval`): a bare `5`
  // that meant seconds is 5 ms now, and must fail rather than poll every 5 ms.
  it("refuses a fraction of a second with wholeSeconds", () => {
    expect(lifetimeOrThrow("x", "5 seconds", 7_000, { wholeSeconds: true })).toBe(7_000);
    expect(() => lifetimeOrThrow("x", "5 seconds", 5, { wholeSeconds: true })).toThrow(
      /whole seconds/,
    );
  });
});

describe("decodeMillis", () => {
  it("is None for NaN and an infinite input, and keeps a negative one", () => {
    expect(decodeMillis(Number.NaN)).toEqual(Option.none());
    expect(decodeMillis("Infinity")).toEqual(Option.none());
    expect(decodeMillis("-2 seconds")).toEqual(Option.some(-2_000));
  });
});
