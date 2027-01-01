import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { testRootSecretLayer } from "./testing/RootSecret.ts";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Struct from "effect/Struct";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import { JwtKeyStore, JwtService, jwtServiceConfig } from "./Jwt.ts";
import { TrustedDeviceService, TrustedDeviceStore, trustedDeviceConfig } from "./TrustedDevice.ts";
import { multiFactorConfig } from "./multifactor/MultiFactor.ts";
import { oauthServiceOptionsConfig } from "./oauth/OAuth.ts";

/**
 * Guards the Effect floor this package publishes (`effect ^4.1.0`).
 *
 * rc.113 renamed the `Config` constructors (`Config.string` -> `Config.String`,
 * and likewise `redacted` / `int` / `boolean`). The env-backed `Config`s are
 * built at module load, so a call to a removed name does not fail a test that
 * exercises it — it fails the *import* of the module, and with it every entry
 * point. This suite imports each published entry point and builds every
 * config-backed layer, so that class of break fails here, loudly and by name.
 */

const entryPoints = {
  ".": () => import("./index.ts"),
  "./Ladder": () => import("./Ladder.ts"),
  "./Email": () => import("./email/index.ts"),
  "./DigitalCredentials": () => import("./digitalcredentials/index.ts"),
  "./IdentityVerification": () => import("./identityverification/index.ts"),
  "./http": () => import("./http/index.ts"),
  "./OAuth": () => import("./oauth/index.ts"),
  "./SharedSignals": () => import("./sharedsignals/index.ts"),
  "./Password": () => import("./password/index.ts"),
  "./Plugins": () => import("./plugins/index.ts"),
  "./MultiFactor": () => import("./multifactor/index.ts"),
  "./client": () => import("./client/index.ts"),
  "./client/atoms": () => import("./client/SessionAtoms.ts"),
  "./client/testing": () => import("./client/testing/fixture.ts"),
  "./sql": () => import("./sql/index.ts"),
  "./saml": () => import("./saml/index.ts"),
} as const;

// The first import of an entry transforms its whole module graph; the root
// barrel's is the largest, and under the root coverage run (every package's
// suite in one Vitest process, Istanbul-instrumented) it can outlast the
// default 5 s.
const IMPORT_TIMEOUT = 30_000;

const withEnv = (env: Record<string, string>) =>
  ConfigProvider.layer(ConfigProvider.fromEnv({ env }));

describe("Effect floor compatibility", () => {
  Array.forEach(Record.toEntries(entryPoints), ([name, load]) => {
    it(
      `imports the ${name} entry point`,
      async () => {
        const mod = await load();
        expect(Struct.keys(mod).length).toBeGreaterThan(0);
      },
      IMPORT_TIMEOUT,
    );
  });

  it.effect("reads the JWT config from the environment", () =>
    Effect.gen(function* () {
      const cfg = yield* jwtServiceConfig.pipe(
        Effect.provide(
          withEnv({
            JWT_ISSUER: "https://issuer.test",
            JWT_EXPIRES_IN_MS: "60000",
            JWT_ALGORITHM: "ES256",
            JWT_ENCRYPT_PRIVATE_KEY_SECRET: "s3cret",
          }),
        ),
      );
      expect(cfg.issuer).toBe("https://issuer.test");
      expect(cfg.expiresIn).toBe(60000);
      expect(cfg.algorithm).toBe("ES256");
      expect(cfg.audience).toBeUndefined();
      assert(cfg.encryptPrivateKey !== undefined);
      expect(Redacted.value(cfg.encryptPrivateKey.secret)).toBe("s3cret");
    }),
  );

  it.effect("reads the trusted-device, multi-factor and OAuth configs from the environment", () =>
    Effect.gen(function* () {
      const env = withEnv({
        TRUSTED_DEVICE_SECRET: "device-secret-0123456789abcdefghij",
        TWO_FACTOR_ISSUER: "Acme",
        OAUTH_AUTO_LINK_BY_VERIFIED_EMAIL: "false",
        OAUTH_ENCRYPT_TOKENS_SECRET: "token-secret",
      });
      const [device, mfa, oauth] = yield* Effect.all(
        [trustedDeviceConfig, multiFactorConfig, oauthServiceOptionsConfig],
        {
          concurrency: 1,
        },
      ).pipe(Effect.provide(env));
      expect(Redacted.value(device.secret)).toBe("device-secret-0123456789abcdefghij");
      expect(device.maxAge).toBe(30 * 24 * 60 * 60 * 1000);
      expect(mfa.issuer).toBe("Acme");
      expect(mfa.encryptSecret).toBeUndefined();
      expect(oauth.autoLinkByVerifiedEmail).toBe(false);
      assert(oauth.encryptTokens !== undefined);
      expect(Redacted.value(oauth.encryptTokens.secret)).toBe("token-secret");
    }),
  );

  it.effect("builds the env-backed JWT and trusted-device layers", () =>
    Effect.gen(function* () {
      // SAFETY: the stores are never touched while a layer is built, so empty
      // stand-ins are enough to prove the config wiring resolves.
      const stores = Layer.mergeAll(
        Layer.mock(JwtKeyStore, {}),
        Layer.mock(TrustedDeviceStore, {}),
        testRootSecretLayer,
      );
      const env = withEnv({
        JWT_ISSUER: "https://issuer.test",
        TRUSTED_DEVICE_SECRET: "device-secret-0123456789abcdefghij",
      });
      const built = Layer.mergeAll(JwtService.layerFromEnv, TrustedDeviceService.layerFromEnv).pipe(
        Layer.provide(stores),
      );
      const services = yield* Effect.scoped(Layer.build(built)).pipe(Effect.provide(env));
      expect(Option.isSome(Context.getOption(services, JwtService))).toBe(true);
      expect(Option.isSome(Context.getOption(services, TrustedDeviceService))).toBe(true);
    }),
  );

  it.effect(
    "fails the layer with a config error, not a crash, when a required variable is missing",
    () =>
      Effect.gen(function* () {
        const exit = yield* Effect.exit(
          Effect.scoped(Layer.build(JwtService.layerFromEnv)).pipe(
            // SAFETY: the build fails on the missing variable before it reads the store.
            Effect.provide(
              Layer.mergeAll(Layer.mock(JwtKeyStore, {}), testRootSecretLayer, withEnv({})),
            ),
          ),
        );
        expect(exit._tag).toBe("Failure");
      }),
  );
});
