import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Option from "effect/Option";
import { safeRedirect } from "./Redirect.ts";
import * as Schema from "effect/Schema";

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
});

// The pieces open-redirect tricks are made of, mixed with arbitrary text.
const RedirectPiece = Schema.Union([
  Schema.Literals([
    "/",
    "\\",
    "%",
    "%2F",
    "%5C",
    "%09",
    "@",
    ":",
    ".",
    "..",
    "?",
    "#",
    "\t",
    "\n",
    "\r",
    " ",
    "\u0000",
    "\u007f",
    "evil.example",
    "https:",
    "javascript:",
  ]),
  Schema.String,
]);
const ORIGIN = "https://app.example";

describe("safeRedirect (properties)", () => {
  it.prop(
    "answers the fallback or a path that stays on the origin",
    [Schema.Array(RedirectPiece), Schema.Boolean],
    ([pieces, leadingSlash]) => {
      const given = `${leadingSlash ? "/" : ""}${pieces.join("")}`;
      const target = safeRedirect(given, "/fallback");
      if (target === "/fallback") return;
      expect(target).toBe(given);
      expect(target.startsWith("/") && !target.startsWith("//")).toBe(true);
      expect(new URL(target, ORIGIN).origin).toBe(ORIGIN);
      // What a browser strips while parsing must not change where it lands.
      expect(new URL(target.replace(/[\t\n\r]/g, ""), ORIGIN).origin).toBe(ORIGIN);
    },
  );
});
