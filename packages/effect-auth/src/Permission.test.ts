import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import { failureOf, successOf } from "./testing/ResultAssertions.ts";
import { parsePermission, formatPermission, permissionMatches } from "./Permission.ts";
import * as Permission from "./Permission.ts";

// A resource or action as written: no colon and no surrounding whitespace.
const Segment = Schema.String.check(Schema.isPattern(/^[\w*.-]+$/));

describe("Permission", () => {
  it.prop("parses what it formats", { resource: Segment, action: Segment }, (permission) => {
    expect(parsePermission(formatPermission(permission)).pipe(successOf)).toEqual(permission);
  });

  it.prop("never throws, whatever the input", [Schema.String], ([input]) => {
    const parsed = Result.getSuccess(parsePermission(input));
    expect(Option.exists(parsed, ({ resource, action }) => resource === "" || action === "")).toBe(
      false,
    );
  });

  describe("parsePermission / formatPermission", () => {
    it("parses resource:action", () => {
      expect(parsePermission("posts:read").pipe(successOf)).toEqual({
        resource: "posts",
        action: "read",
      });
    });

    it("parses wildcard action", () => {
      expect(parsePermission("posts:*").pipe(successOf)).toEqual({
        resource: "posts",
        action: "*",
      });
    });

    it("fails on missing colon", () => {
      expect(failureOf(parsePermission("posts")).message).toMatch(
        /must be in "resource:action" format/,
      );
    });

    it("fails on empty resource", () => {
      expect(failureOf(parsePermission(":read")).message).toMatch(/resource must not be empty/);
    });

    it("fails on empty action", () => {
      expect(failureOf(parsePermission("posts:")).message).toMatch(/action must not be empty/);
    });

    it("parses superadmin wildcard", () => {
      expect(parsePermission("*:*").pipe(successOf)).toEqual({ resource: "*", action: "*" });
    });

    it("trims whitespace", () => {
      expect(parsePermission("  posts : read ").pipe(successOf)).toEqual({
        resource: "posts",
        action: "read",
      });
    });

    it("round-trips through format", () => {
      const permission = Permission.make("users", "delete");
      expect(parsePermission(formatPermission(permission)).pipe(successOf)).toEqual(permission);
    });
  });

  describe("permissionMatches", () => {
    it("matches exact resource and action", () => {
      expect(
        permissionMatches(
          { resource: "posts", action: "read" },
          { resource: "posts", action: "read" },
        ),
      ).toBe(true);
    });

    it("denies a different action", () => {
      expect(
        permissionMatches(
          { resource: "posts", action: "read" },
          { resource: "posts", action: "delete" },
        ),
      ).toBe(false);
    });

    it("matches a wildcard action", () => {
      expect(
        permissionMatches(
          { resource: "posts", action: "*" },
          { resource: "posts", action: "delete" },
        ),
      ).toBe(true);
    });

    it("matches a wildcard resource", () => {
      expect(
        permissionMatches({ resource: "*", action: "read" }, { resource: "users", action: "read" }),
      ).toBe(true);
    });

    it("matches a full wildcard (superadmin)", () => {
      expect(
        permissionMatches(
          { resource: "*", action: "*" },
          { resource: "anything", action: "whatever" },
        ),
      ).toBe(true);
    });

    it("does not expand wildcards in the requested permission", () => {
      expect(
        permissionMatches({ resource: "posts", action: "read" }, { resource: "*", action: "*" }),
      ).toBe(false);
    });
  });
});
