import * as Effect from "effect/Effect";
import { it } from "@effect/vitest";
import { describe, expect } from "vite-plus/test";
import { ErrorCode } from "./Errors.ts";
import { Messages, resolveMessage } from "./Messages.ts";

describe("resolveMessage", () => {
  it.effect("keeps what was wrong for a refusal an administrator reads", () =>
    Effect.gen(function* () {
      const own = "Redirect URI must be https: http://rp.test";
      const code = ErrorCode.OIDC_REDIRECT_URI_INVALID;
      expect(yield* resolveMessage(code, own, { detail: own })).toBe(own);
      expect(yield* resolveMessage(code, own)).toBe("The redirect URI is not allowed");
    }).pipe(Effect.provide(Messages.Default)),
  );
});
