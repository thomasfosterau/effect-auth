import { describe, expect, it } from "vite-plus/test";
import * as Cause from "effect/Cause";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import { RootSecret } from "../RootSecret.ts";
import { layer as memoryStores } from "./MemoryStores.ts";
import { TestingInProductionError, testRootSecretLayer } from "./RootSecret.ts";

const buildUnder = (env: Record<string, string>, layer: Layer.Layer<RootSecret>) =>
  Effect.runPromiseExit(
    Effect.scoped(
      Layer.build(layer.pipe(Layer.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env }))))),
    ),
  );

describe("the public test root secret", () => {
  it.each([
    ["testRootSecretLayer", testRootSecretLayer],
    ["memoryStores", memoryStores],
  ])("%s dies under NODE_ENV=production", async (_, layer) => {
    const exit = await buildUnder({ NODE_ENV: "production" }, layer);
    expect(Exit.isFailure(exit) && Cause.squash(exit.cause)).toBeInstanceOf(
      TestingInProductionError,
    );
  });

  it.each([[{}], [{ NODE_ENV: "test" }], [{ NODE_ENV: "development" }]])(
    "builds under %o",
    async (env: Record<string, string>) => {
      expect(Exit.isSuccess(await buildUnder(env, testRootSecretLayer))).toBe(true);
    },
  );
});
