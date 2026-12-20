import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Arbitrary from "effect/Arbitrary";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { safeRedirect } from "./Redirect.ts";

const redirectTarget = Arbitrary.map(
  Arbitrary.array(
    Arbitrary.schema(
      Schema.Literals(["/", "\\", "%", "@", ":", "\t", "\n", "\u0000", "a", "0", ""]),
    ),
    { maxLength: 24 },
  ),
  (characters) => characters.join(""),
);

const origins = Schema.Literals([
  "https://app.example",
  "http://localhost:3000",
  "https://example.com/base",
]);

describe("safeRedirect", () => {
  it.each(["/", "/dashboard", "/dashboard?tab=1#top", "/a/b/../c", "/%2F%2Fevil.example"])(
    "follows the same-origin path %s",
    (target) => {
      expect(safeRedirect(target, "/fallback")).toBe(target);
    },
  );

  it.each([
    "https://evil.example",
    "http://evil.example/",
    "//evil.example",
    "///evil.example",
    "/\\evil.example",
    "\\\\evil.example",
    "javascript:alert(1)",
    "evil.example",
    "dashboard",
    "/\t/evil.example",
    "/\n/evil.example",
    "/\u0000",
    " /dashboard",
    "",
  ])("falls back for %j", (target) => {
    expect(safeRedirect(target, "/fallback")).toBe("/fallback");
  });

  it("falls back for a missing target", () => {
    expect(safeRedirect(Option.none(), "/home")).toBe("/home");
  });

  it.prop(
    "keeps accepted targets on the supplied origin",
    [redirectTarget, origins],
    ([target, origin]) => {
      const result = safeRedirect(target, "/fallback");
      if (result === "/fallback") return;
      const resolved = URL.canParse(result, origin) ? new URL(result, origin) : undefined;
      expect(resolved?.origin).toBe(new URL(origin).origin);
    },
  );

  it.prop("never throws for arbitrary targets", [Schema.String], ([target]) => {
    expect(() => safeRedirect(target, "/fallback")).not.toThrow();
  });
});
