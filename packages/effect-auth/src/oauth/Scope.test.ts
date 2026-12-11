import { describe, expect, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import {
  parseScopes,
  formatScopes,
  hasScope,
  hasAllScopes,
  hasAnyScope,
  requireScope,
  requireAllScopes,
} from "./Scope.ts";

describe("Scope", () => {
  describe("parseScopes / formatScopes", () => {
    it("parses a space-delimited string", () => {
      expect(parseScopes("read:user write:repo")).toEqual(["read:user", "write:repo"]);
    });

    it("ignores extra whitespace", () => {
      expect(parseScopes("  read:user   write:repo  ")).toEqual(["read:user", "write:repo"]);
    });

    it("formats an iterable", () => {
      expect(formatScopes(["read:user", "write:repo"])).toBe("read:user write:repo");
    });
  });

  describe("hasScope", () => {
    it("works with a raw scope string", () => {
      expect(hasScope("read:user write:repo", "write:repo")).toBe(true);
      expect(hasScope("read:user", "write:repo")).toBe(false);
    });

    it("works with an iterable of scopes", () => {
      expect(hasScope(["read:user"], "read:user")).toBe(true);
    });
  });

  describe("hasAllScopes / hasAnyScope", () => {
    it("checks all scopes", () => {
      expect(hasAllScopes("a b c", ["a", "b"])).toBe(true);
      expect(hasAllScopes("a b", ["a", "c"])).toBe(false);
    });

    it("denies on empty required list (fail-closed)", () => {
      expect(hasAllScopes("a b c", [])).toBe(false);
    });

    it("checks any scope", () => {
      expect(hasAnyScope("a b", ["x", "b"])).toBe(true);
      expect(hasAnyScope("a b", ["x", "y"])).toBe(false);
    });

    it("hasAnyScope denies on empty required list", () => {
      expect(hasAnyScope("a b c", [])).toBe(false);
    });
  });

  describe("requireScope", () => {
    it("succeeds when granted", async () => {
      await expect(
        Effect.runPromise(requireScope("read:user write:repo", "write:repo")),
      ).resolves.toBeUndefined();
    });

    it.effect("fails with InsufficientScopeError when missing", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(requireScope("read:user", "write:repo"));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("InsufficientScopeError");
        expect(result.failure.requiredScope).toBe("write:repo");
        expect(result.failure.grantedScopes).toEqual(["read:user"]);
      }),
    );
  });

  describe("requireAllScopes", () => {
    it("succeeds when all granted", async () => {
      await expect(
        Effect.runPromise(requireAllScopes("a b c", ["a", "b"])),
      ).resolves.toBeUndefined();
    });

    it.effect("reports missing scopes", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(requireAllScopes("a", ["a", "b", "c"]));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("InsufficientScopeError");
        expect(result.failure.requiredScope).toBe("b c");
      }),
    );

    it.effect("denies on empty required list (fail-closed)", () =>
      Effect.gen(function* () {
        const result = yield* Effect.result(requireAllScopes("a b c", []));
        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("InsufficientScopeError");
      }),
    );
  });
});
