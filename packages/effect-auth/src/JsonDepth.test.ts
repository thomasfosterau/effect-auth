import { describe, expect, it } from "vite-plus/test";
import { isShallowJson } from "./JsonDepth.ts";

const nested = (depth: number) => `${"[".repeat(depth)}${"]".repeat(depth)}`;

describe("isShallowJson", () => {
  it("counts nesting, not brackets", () => {
    expect(isShallowJson(nested(100))).toBe(true);
    expect(isShallowJson(nested(101))).toBe(false);
    expect(isShallowJson(`${'{"a":'.repeat(101)}1${"}".repeat(101)}`)).toBe(false);
    expect(isShallowJson(`[${"[],".repeat(5000)}[]]`)).toBe(true);
  });

  it("skips the brackets of strings, whatever they escape", () => {
    expect(isShallowJson(`{"a":"${"[".repeat(5000)}"}`)).toBe(true);
    expect(isShallowJson(`{"a":"\\"${"[".repeat(5000)}\\\\"}`)).toBe(true);
    // The string ends before the brackets, so these nest.
    expect(isShallowJson(`["\\\\",${nested(101)}]`)).toBe(false);
  });
});
