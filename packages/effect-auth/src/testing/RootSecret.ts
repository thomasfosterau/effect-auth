/**
 * A fixed root secret for tests and fixtures. Never use it outside a test:
 * every key it derives is public.
 */
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import { RootSecret } from "../RootSecret.ts";

/** The public test root secret, 64 hex characters. */
export const testRootSecret = "0123456789abcdef".repeat(4);

/** A `./testing` layer was built with `NODE_ENV` set to `production`. */
export class TestingInProductionError extends Schema.TaggedError<
  TestingInProductionError,
  { readonly brand: unique symbol }
>()("TestingInProductionError", { message: Schema.String }) {}

const isProduction = Config.String("NODE_ENV").pipe(
  Config.map((env) => env === "production"),
  Config.withDefault(false),
);

/**
 * {@link RootSecret} over {@link testRootSecret}. Its build dies with
 * {@link TestingInProductionError} when the `ConfigProvider` (the environment,
 * by default) sets `NODE_ENV` to `production`, so the public secret, and
 * `memoryStores`, which provides it, never back a production deployment.
 */
export const testRootSecretLayer: Layer.Layer<RootSecret> = Layer.orDie(
  Layer.unwrap(
    Effect.gen(function* () {
      if (yield* isProduction) {
        return yield* new TestingInProductionError({
          message:
            "@thomasfosterau/effect-auth/testing's public root secret refuses to build under NODE_ENV=production; provide RootSecret.layerConfig and real stores",
        });
      }

      return RootSecret.layer(testRootSecret);
    }),
  ),
);
