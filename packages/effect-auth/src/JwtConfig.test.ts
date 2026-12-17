import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { jwtServiceConfig } from "./Jwt.ts";
import { expectFailTag } from "./testing/FailureAssertions.ts";

const resolve = (env: Record<string, string>) =>
  Effect.exit(
    jwtServiceConfig.pipe(Effect.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env })))),
  );

const issuer = { JWT_ISSUER: "https://issuer.test" };

describe("jwtServiceConfig JWT_ALGORITHM", () => {
  it.effect("reads a supported algorithm", () =>
    Effect.gen(function* () {
      const exit = yield* resolve({ ...issuer, JWT_ALGORITHM: "EdDSA" });
      expect(Exit.isSuccess(exit) && exit.value.algorithm).toBe("EdDSA");
    }),
  );

  it.effect("leaves the algorithm to the default when unset", () =>
    Effect.gen(function* () {
      const exit = yield* resolve(issuer);
      expect(Exit.isSuccess(exit)).toBe(true);
      expect(Exit.isSuccess(exit) && exit.value.algorithm).toBeUndefined();
    }),
  );

  it.effect("fails on an algorithm it does not support, rather than ignoring it", () =>
    Effect.gen(function* () {
      const exit = yield* resolve({ ...issuer, JWT_ALGORITHM: "HS256" });
      expectFailTag(exit, "ConfigError");
    }),
  );
});
