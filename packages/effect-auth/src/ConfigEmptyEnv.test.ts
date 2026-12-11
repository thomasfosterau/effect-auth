import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Option from "effect/Option";
import * as Cause from "effect/Cause";
import * as Config from "effect/Config";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Order from "effect/Order";
import * as Redacted from "effect/Redacted";
import * as Arr from "effect/Array";
import * as Schema from "effect/Schema";
import { optionalSecret } from "./OptionalSecretConfig.ts";
import { jwtServiceConfig } from "./Jwt.ts";
import { trustedDeviceConfig } from "./TrustedDevice.ts";
import { multiFactorConfig } from "./multifactor/MultiFactor.ts";
import { oauthServiceOptionsConfig } from "./oauth/OAuth.ts";

/**
 * How the env-backed `Config`s treat an EMPTY variable (`NAME=`) on Effect
 * rc.118, where the stock providers read it as absent.
 *
 * For the three optional encryption secrets that would silently turn
 * encryption off, so a variable that is PRESENT BUT EMPTY is a configuration
 * error, while an UNSET one stays an opt-out. The
 * required values (`JWT_ISSUER`, `TRUSTED_DEVICE_SECRET`) fail as missing and
 * `TRUSTED_DEVICE_MAX_AGE_MS` falls back to its default.
 */

const resolve = <A>(config: Config.Config<A>, env: Record<string, string>) =>
  Effect.exit(config.pipe(Effect.provide(ConfigProvider.layer(ConfigProvider.fromEnv({ env })))));

const failureMessage = (exit: Exit.Exit<unknown, unknown>) =>
  Exit.isFailure(exit) ? String(Cause.squash(exit.cause)) : "";

const run = <A>(config: Config.Config<A>, provider: ConfigProvider.ConfigProvider) =>
  Effect.exit(config.parse(provider));

const env = (e: Record<string, string>, opts?: { preserveEmptyStrings?: boolean }) =>
  ConfigProvider.fromEnv({ env: e, ...opts });

const value = (exit: Exit.Exit<Option.Option<Redacted.Redacted>, unknown>) =>
  Exit.isSuccess(exit) ? Option.getOrUndefined(Option.map(exit.value, Redacted.value)) : "FAILED";

describe("empty environment variables", () => {
  const jwtEnv = { JWT_ISSUER: "https://issuer.test" };
  const mfEnv = { TWO_FACTOR_ISSUER: "Acme" };

  it.each([
    ["JWT_ENCRYPT_PRIVATE_KEY_SECRET", jwtServiceConfig, jwtEnv],
    ["OAUTH_ENCRYPT_TOKENS_SECRET", oauthServiceOptionsConfig, {}],
    ["TWO_FACTOR_ENCRYPT_SECRET", multiFactorConfig, mfEnv],
  ] as const)("%s='' is a configuration error naming the variable", async (name, config, base) => {
    const exit = await Effect.runPromise(resolve<unknown>(config, { ...base, [name]: "" }));
    expect(exit._tag).toBe("Failure");
    expect(failureMessage(exit)).toContain(name);
    expect(failureMessage(exit)).toContain("set but empty");
  });

  it.effect("present-but-empty is also an error under a map provider", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        multiFactorConfig.pipe(
          Effect.provide(
            ConfigProvider.layer(
              ConfigProvider.fromUnknown({ ...mfEnv, TWO_FACTOR_ENCRYPT_SECRET: "" }),
            ),
          ),
        ),
      );
      expect(exit._tag).toBe("Failure");
      expect(failureMessage(exit)).toContain("TWO_FACTOR_ENCRYPT_SECRET");
    }),
  );

  it.effect("an UNSET encryption secret leaves encryption off", () =>
    Effect.gen(function* () {
      const jwt = yield* resolve(jwtServiceConfig, jwtEnv);
      const oauth = yield* resolve(oauthServiceOptionsConfig, {});
      const mf = yield* resolve(multiFactorConfig, mfEnv);
      Arr.forEach([jwt, oauth, mf], (exit) => {
        expect(exit._tag).toBe("Success");
      });
      assert(Exit.isSuccess(jwt));
      expect(jwt.value.encryptPrivateKey).toBeUndefined();
      assert(Exit.isSuccess(oauth));
      expect(oauth.value.encryptTokens).toBeUndefined();
      assert(Exit.isSuccess(mf));
      expect(mf.value.encryptSecret).toBeUndefined();
    }),
  );

  it.effect("a non-empty secret enables encryption", () =>
    Effect.gen(function* () {
      const jwt = yield* resolve(jwtServiceConfig, {
        ...jwtEnv,
        JWT_ENCRYPT_PRIVATE_KEY_SECRET: "j",
      });
      const oauth = yield* resolve(oauthServiceOptionsConfig, { OAUTH_ENCRYPT_TOKENS_SECRET: "o" });
      const mf = yield* resolve(multiFactorConfig, {
        ...mfEnv,
        TWO_FACTOR_ENCRYPT_SECRET: "s3cret",
      });
      expect(jwt._tag).toBe("Success");
      expect(oauth._tag).toBe("Success");
      expect(mf._tag).toBe("Success");
      assert(Exit.isSuccess(jwt));
      assert(jwt.value.encryptPrivateKey !== undefined);
      expect(Redacted.value(jwt.value.encryptPrivateKey.secret)).toBe("j");
      assert(Exit.isSuccess(oauth));
      assert(oauth.value.encryptTokens !== undefined);
      expect(Redacted.value(oauth.value.encryptTokens.secret)).toBe("o");
      assert(Exit.isSuccess(mf));
      assert(mf.value.encryptSecret !== undefined);
      expect(Redacted.value(mf.value.encryptSecret.secret)).toBe("s3cret");
    }),
  );

  describe("optionalSecret probe", () => {
    const N = "TWO_FACTOR_ENCRYPT_SECRET";

    it.each([
      [{ [`${N}_FILE`]: "/run/secrets/x" }],
      [{ [`${N}_FILE`]: "" }],
      [{ [`${N}_V2_X`]: "1" }],
      [{ [`${N}_0`]: "k" }],
      [{ [`${N}_1`]: "k" }],
      [{ [`${N}_0`]: "a", [`${N}_1`]: "b" }],
    ])("sibling variables sharing the prefix do not count as set-but-empty: %j", async (e) => {
      expect(value(await Effect.runPromise(run(optionalSecret(N), env(e))))).toBeUndefined();
      const mf = await Effect.runPromise(resolve(multiFactorConfig, { ...mfEnv, ...e }));
      expect(mf._tag).toBe("Success");
    });

    it.each([[""], ["   "], ["\n"], ["\t \n"]])(
      "a present value that is empty after trimming (%j) is a configuration error",
      async (v) => {
        const exit = await Effect.runPromise(run(optionalSecret(N), env({ [N]: v })));
        expect(exit._tag).toBe("Failure");
        expect(failureMessage(exit)).toContain(N);
        expect(failureMessage(exit)).toContain("set but empty");
        const mf = await Effect.runPromise(resolve(multiFactorConfig, { ...mfEnv, [N]: v }));
        expect(mf._tag).toBe("Failure");
      },
    );

    it.effect("a secret with surrounding spaces but non-space content is accepted untrimmed", () =>
      Effect.gen(function* () {
        expect(value(yield* run(optionalSecret(N), env({ [N]: " x " })))).toBe(" x ");
      }),
    );

    it.effect("ACCEPTED BLIND SPOT (owner): N='' together with N_FILE reads as unset", () =>
      Effect.gen(function* () {
        // A future fix must flip this expectation deliberately.
        expect(
          value(yield* run(optionalSecret(N), env({ [N]: "", [`${N}_FILE`]: "/x" }))),
        ).toBeUndefined();
      }),
    );

    it.effect("honours .parse(provider)", () =>
      Effect.gen(function* () {
        expect(value(yield* run(optionalSecret(N), env({ [N]: "x" })))).toBe("x");
        expect((yield* run(optionalSecret(N), env({ [N]: "" })))._tag).toBe("Failure");
        expect(value(yield* run(optionalSecret(N), env({})))).toBeUndefined();
      }),
    );

    it.effect("honours Config.nested for the exported config and the helper", () =>
      Effect.gen(function* () {
        const nested = optionalSecret(N).pipe(Config.nested("APP"));
        expect(value(yield* run(nested, env({ [`APP_${N}`]: "x" })))).toBe("x");
        expect(value(yield* run(nested, env({ [N]: "x" })))).toBeUndefined();
        expect(value(yield* run(nested, env({})))).toBeUndefined();
        const empty = yield* run(nested, env({ [`APP_${N}`]: "" }));
        expect(empty._tag).toBe("Failure");
        expect(failureMessage(empty)).toContain(N);

        const mf = multiFactorConfig.pipe(Config.nested("APP"));
        const ok = yield* run(mf, env({ APP_TWO_FACTOR_ISSUER: "Acme", [`APP_${N}`]: "s3cret" }));
        assert(Exit.isSuccess(ok) && ok.value.encryptSecret !== undefined);
        expect(Redacted.value(ok.value.encryptSecret.secret)).toBe("s3cret");

        const none = yield* run(mf, env({ APP_TWO_FACTOR_ISSUER: "Acme" }));
        expect(Exit.isSuccess(none) && none.value.encryptSecret).toBeUndefined();
        const bad = yield* run(mf, env({ APP_TWO_FACTOR_ISSUER: "Acme", [`APP_${N}`]: "" }));
        expect(bad._tag).toBe("Failure");
      }),
    );

    it.effect(
      "guards the assumption: Config.schema runs the Record key filter for every key, empty leaves included",
      () =>
        Effect.gen(function* () {
          const seen = MutableHashSet.empty<string>();
          const key = Schema.String.check(
            Schema.makeFilter(
              (k: string) => {
                MutableHashSet.add(seen, k);
                return true;
              },
              {
                identifier: "KeyProbe",
                title: "key probe",
                description: "Records every key it sees",
              },
            ),
          );
          const probe = Config.schema(Schema.Record(key, Schema.UndefinedOr(Schema.String)), ["P"]);
          yield* probe.parse(env({ P_A: "1", P_B: "", P_C_D: "2" }));
          expect(Arr.sort(Arr.fromIterable(seen), Order.String)).toEqual(["A", "B", "C"]);
        }),
    );

    it.effect("preserveEmptyStrings: an empty value is a failure", () =>
      Effect.gen(function* () {
        const exit = yield* run(
          optionalSecret(N),
          env({ [N]: "" }, { preserveEmptyStrings: true }),
        );
        expect(exit._tag).toBe("Failure");
        expect(failureMessage(exit)).toContain(N);
      }),
    );
  });

  it.effect("TRUSTED_DEVICE_SECRET='' is missing, so the config fails", () =>
    Effect.gen(function* () {
      const exit = yield* resolve(trustedDeviceConfig, { TRUSTED_DEVICE_SECRET: "" });
      expect(exit._tag).toBe("Failure");
    }),
  );

  it.effect("JWT_ISSUER='' is missing, so the config fails", () =>
    Effect.gen(function* () {
      const exit = yield* resolve(jwtServiceConfig, { JWT_ISSUER: "" });
      expect(exit._tag).toBe("Failure");
    }),
  );

  it.effect("TRUSTED_DEVICE_MAX_AGE_MS='' falls back to the 30-day default", () =>
    Effect.gen(function* () {
      const exit = yield* resolve(trustedDeviceConfig, {
        TRUSTED_DEVICE_SECRET: "device-secret",
        TRUSTED_DEVICE_MAX_AGE_MS: "",
      });
      expect(exit._tag).toBe("Success");
      assert(Exit.isSuccess(exit));
      expect(exit.value.maxAge).toBe(30 * 24 * 60 * 60 * 1000);
    }),
  );
});
