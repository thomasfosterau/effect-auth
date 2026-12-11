import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import type * as Schema from "effect/Schema";
import { Digest } from "effect/crypto";
import { HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http";
import { ClientIP } from "../ClientIP.ts";
import { Hooks } from "../Hooks.ts";
import { HaveIBeenPwnedPlugin } from "../password/HaveIBeenPwned.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { CaptchaPlugin } from "./Captcha.ts";
import { AuthError, PwnedPasswordError, CaptchaError } from "../Errors.ts";
import type { AuthenticateAttempt, PasswordVerifiedArgs } from "../Hooks.ts";
import type { SignUpInput } from "../email/EmailPassword.ts";
import { definedKeys } from "../DefinedKeys.ts";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as DateTime from "effect/DateTime";
import { HibpConfigError } from "../password/HaveIBeenPwned.ts";
import { PASSWORD_COMPROMISED_ATTRIBUTE, UserServiceStore } from "../User.ts";
import { memoryUserServiceStore, memoryUserTable } from "../testing/MemoryStores.ts";
import type * as Types from "../Types.ts";

/** A stubbed HttpClient that answers every request with `respond(request)`. */
const stubHttpClient = (respond: (url: string) => Response) =>
  Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make((request) =>
      Effect.succeed(HttpClientResponse.fromWeb(request, respond(request.url))),
    ),
  );

/**
 * A stubbed HttpClient that also captures each outgoing request as a native
 * Web API `Request` so tests can inspect the URL and body.
 */
const capturingHttpClient = (onRequest: (req: Request) => void, respond: () => Response) =>
  Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make((request) =>
      HttpClientRequest.toWeb(request).pipe(
        Effect.orDie,
        Effect.map((webReq) => {
          onRequest(webReq);
          return HttpClientResponse.fromWeb(request, respond());
        }),
      ),
    ),
  );

const drive = <A, E>(
  pluginLayer: Layer.Layer<Hooks, never, Hooks | HttpClient.HttpClient | Digest.Digest>,
  clientLayer: Layer.Layer<HttpClient.HttpClient>,
  f: (hooks: typeof Hooks.Service) => Effect.Effect<A, E>,
) =>
  Effect.runPromise(
    Effect.gen(function* () {
      const hooks = yield* Hooks;
      return yield* f(hooks);
    }).pipe(
      Effect.provide(
        pluginLayer.pipe(
          Layer.provide(Hooks.Default),
          Layer.provide(clientLayer),
          Layer.provide(PlatformCrypto.layer),
        ),
      ),
    ),
  );

const signUp = (password: string, captchaToken?: string): SignUpInput => ({
  email: "u@example.com",
  password,
  ...(captchaToken !== undefined && { captchaToken }),
});

const signIn = (captchaToken?: string): AuthenticateAttempt => ({
  method: "email-password",
  identifier: { type: "email", value: "u@example.com" },
  ...definedKeys({ captchaToken }),
});

const sha1UpperSuffix = async (password: string): Promise<string> => {
  const digest = await globalThis.crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
  return Buffer.from(digest).toString("hex").toUpperCase().slice(5);
};

describe("HaveIBeenPwnedPlugin", () => {
  it.effect("allows a password whose suffix is not in the range response", () =>
    Effect.gen(function* () {
      const client = stubHttpClient(
        () => new Response("0000000000000000000000000000000000A:3\r\n"),
      );
      const result = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
          hooks.beforeSignUp(signUp("a-fresh-password")),
        ),
      );
      expect(result.password).toBe("a-fresh-password");
    }),
  );

  it.effect("rejects (short-circuits) a breached password", () =>
    Effect.gen(function* () {
      const pwd = "password123";
      const suffix = yield* Effect.promise(() => sha1UpperSuffix(pwd));
      const client = stubHttpClient(() => new Response(`${suffix}:4200\r\nAAAA:1\r\n`));
      const err = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
          Effect.flip(hooks.beforeSignUp(signUp(pwd))),
        ),
      );
      expect(err).toBeInstanceOf(PwnedPasswordError);
    }),
  );

  it.effect("also guards beforeResetPassword", () =>
    Effect.gen(function* () {
      const pwd = "hunter2hunter2";
      const suffix = yield* Effect.promise(() => sha1UpperSuffix(pwd));
      const client = stubHttpClient(() => new Response(`${suffix}:9\r\n`));
      const err = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
          Effect.flip(hooks.beforeResetPassword({ token: "t", newPassword: pwd })),
        ),
      );
      expect(err).toBeInstanceOf(PwnedPasswordError);
    }),
  );

  it.effect("guards beforeChangePassword and beforeSetPassword", () =>
    Effect.gen(function* () {
      const pwd = "hunter2hunter2";
      const suffix = yield* Effect.promise(() => sha1UpperSuffix(pwd));
      const client = stubHttpClient(() => new Response(`${suffix}:9\r\n`));
      const changed = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
          Effect.flip(hooks.beforeChangePassword({ userId: "u-1", newPassword: pwd })),
        ),
      );
      const set = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
          Effect.flip(hooks.beforeSetPassword({ userId: "u-1", newPassword: pwd })),
        ),
      );
      expect(changed).toBeInstanceOf(PwnedPasswordError);
      expect(set).toBeInstanceOf(PwnedPasswordError);
    }),
  );

  it.effect("asks for a padded response", () =>
    Effect.gen(function* () {
      const seen: Array<Request> = [];
      const client = capturingHttpClient(
        (request) => seen.push(request),
        () => new Response("0000000000000000000000000000000000A:0\r\n"),
      );
      yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
          hooks.beforeSignUp(signUp("a-fresh-password")),
        ),
      );
      expect(seen.map((request) => request.headers.get("add-padding"))).toEqual(["true"]);
    }),
  );

  describe.each([429, 503])(
    "an HTTP %i answer is unavailability, not a clean password",
    (status) => {
      // The body would read as a count of 0 if the status were ignored.
      const client = stubHttpClient(() => new Response("Too many requests", { status }));

      it.effect("with failClosed, refuses", () =>
        Effect.gen(function* () {
          const err = yield* Effect.promise(() =>
            drive(HaveIBeenPwnedPlugin({ failClosed: true }), client, (hooks) =>
              Effect.flip(hooks.beforeSignUp(signUp("password123"))),
            ),
          );
          expect(err).toBeInstanceOf(AuthError);
          expect(err.message).toBe("Password breach check is unavailable");
        }),
      );

      it.effect("without failClosed, allows", () =>
        Effect.gen(function* () {
          const result = yield* Effect.promise(() =>
            drive(HaveIBeenPwnedPlugin(), client, (hooks) =>
              hooks.beforeSignUp(signUp("password123")),
            ),
          );
          expect(result.password).toBe("password123");
        }),
      );
    },
  );

  it.effect("treats an API that does not answer within timeout as unavailable", () =>
    Effect.gen(function* () {
      const hanging = Layer.succeed(
        HttpClient.HttpClient,
        HttpClient.make(() => Effect.never),
      );
      const err = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin({ failClosed: true, timeout: "20 millis" }), hanging, (hooks) =>
          Effect.flip(hooks.beforeSignUp(signUp("password123"))),
        ),
      );
      expect(err).toBeInstanceOf(AuthError);
    }),
  );
});

const withUsers = (attributes: Types.Attributes = {}) => {
  const table = memoryUserTable();
  const now = DateTime.nowUnsafe();
  MutableHashMap.set(table.users, "u-1", {
    id: "u-1",
    name: "U",
    attributes,
    createdAt: now,
    updatedAt: now,
  });
  const mark = () =>
    MutableHashMap.get(table.users, "u-1").pipe(
      Option.flatMap((user) =>
        Option.fromNullishOr(user.attributes[PASSWORD_COMPROMISED_ATTRIBUTE]),
      ),
    );
  return { layer: Layer.succeed(UserServiceStore, memoryUserServiceStore(table)), mark };
};

const driveWith = <A, E>(
  plugin: ReturnType<typeof HaveIBeenPwnedPlugin>,
  users: Layer.Layer<UserServiceStore>,
  client: Layer.Layer<HttpClient.HttpClient>,
  f: (hooks: typeof Hooks.Service) => Effect.Effect<A, E>,
) => drive(plugin.pipe(Layer.provide(users)), client, f);

describe("HaveIBeenPwnedPlugin checkOnSignIn", () => {
  const pwd = "password123";
  const breached = async () => {
    const suffix = await sha1UpperSuffix(pwd);
    return stubHttpClient(() => new Response(`${suffix}:4200\r\n`));
  };
  const clean = stubHttpClient(() => new Response("0000000000000000000000000000000000A:3\r\n"));
  const down = stubHttpClient(() => new Response("unavailable", { status: 503 }));
  const verified: PasswordVerifiedArgs = {
    userId: "u-1",
    method: "email-password",
    password: pwd,
  };

  it.effect("is off by default: a correct password costs no lookup", () =>
    Effect.gen(function* () {
      const seen: Array<Request> = [];
      const client = capturingHttpClient(
        (request) => seen.push(request),
        () => new Response(""),
      );
      yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin(), client, (hooks) => hooks.afterPasswordVerified(verified)),
      );
      expect(seen).toEqual([]);
    }),
  );

  it('"mark" signs the user in and marks a breached password', async () => {
    const users = withUsers();
    const result = await driveWith(
      HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" }),
      users.layer,
      await breached(),
      (hooks) => hooks.afterPasswordVerified(verified),
    );
    expect(result).toEqual(verified);
    expect(users.mark()).toEqual(Option.some(true));
  });

  it.effect('"mark" clears the mark when the password checks clean', () =>
    Effect.gen(function* () {
      const users = withUsers({ [PASSWORD_COMPROMISED_ATTRIBUTE]: true });
      yield* Effect.promise(() =>
        driveWith(HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" }), users.layer, clean, (hooks) =>
          hooks.afterPasswordVerified(verified),
        ),
      );
      expect(users.mark()).toEqual(Option.none());
    }),
  );

  it.effect('"mark" clears the mark after a reset and after a change', () =>
    Effect.gen(function* () {
      const reset = withUsers({ [PASSWORD_COMPROMISED_ATTRIBUTE]: true });
      yield* Effect.promise(() =>
        driveWith(HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" }), reset.layer, clean, (hooks) =>
          hooks.afterResetPassword({ userId: "u-1", email: "u@example.com", reset: true }),
        ),
      );
      expect(reset.mark()).toEqual(Option.none());

      const changed = withUsers({ [PASSWORD_COMPROMISED_ATTRIBUTE]: true });
      yield* Effect.promise(() =>
        driveWith(HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" }), changed.layer, clean, (hooks) =>
          hooks.afterChangePassword({ userId: "u-1", firstPassword: false }),
        ),
      );
      expect(changed.mark()).toEqual(Option.none());
    }),
  );

  it('"mark" keeps the mark when the new password is refused', async () => {
    const users = withUsers({ [PASSWORD_COMPROMISED_ATTRIBUTE]: true });
    const err = await driveWith(
      HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" }),
      users.layer,
      await breached(),
      (hooks) => Effect.flip(hooks.beforeChangePassword({ userId: "u-1", newPassword: pwd })),
    );
    expect(err).toBeInstanceOf(PwnedPasswordError);
    expect(users.mark()).toEqual(Option.some(true));
  });

  it('"refuse" fails a breached password and passes a clean one', async () => {
    const err = await drive(
      HaveIBeenPwnedPlugin({ checkOnSignIn: "refuse" }),
      await breached(),
      (hooks) => Effect.flip(hooks.afterPasswordVerified(verified)),
    );
    expect(err).toBeInstanceOf(PwnedPasswordError);
    const result = await drive(HaveIBeenPwnedPlugin({ checkOnSignIn: "refuse" }), clean, (hooks) =>
      hooks.afterPasswordVerified(verified),
    );
    expect(result).toEqual(verified);
  });

  it.effect("never blocks a sign-in when the API cannot answer, even with failClosed", () =>
    Effect.gen(function* () {
      const users = withUsers({ [PASSWORD_COMPROMISED_ATTRIBUTE]: true });
      const refused = yield* Effect.promise(() =>
        drive(HaveIBeenPwnedPlugin({ checkOnSignIn: "refuse", failClosed: true }), down, (hooks) =>
          hooks.afterPasswordVerified(verified),
        ),
      );
      expect(refused).toEqual(verified);
      // An unanswered lookup leaves the mark as it was.
      yield* Effect.promise(() =>
        driveWith(
          HaveIBeenPwnedPlugin({ checkOnSignIn: "mark", failClosed: true }),
          users.layer,
          down,
          (hooks) => hooks.afterPasswordVerified(verified),
        ),
      );
      expect(users.mark()).toEqual(Option.some(true));
    }),
  );

  it.effect('"mark" without a UserServiceStore dies at build', () =>
    Effect.gen(function* () {
      yield* Effect.promise(() =>
        expect(
          drive(HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" }), clean, () => Effect.void),
        ).rejects.toBeInstanceOf(HibpConfigError),
      );
    }),
  );
});

const passes = async (cfg: Parameters<typeof CaptchaPlugin>[0], answer: Schema.Json) => {
  const client = stubHttpClient(() => Response.json(answer));
  const result = await drive(CaptchaPlugin(cfg), client, (hooks) =>
    Effect.result(hooks.beforeSignUp(signUp("pw", "tok"))),
  );
  return Result.isSuccess(result);
};

describe("CaptchaPlugin", () => {
  const config = {
    provider: "cloudflare-turnstile" as const,
    secretKey: Redacted.make("secret"),
  };

  it.effect("allows sign-up when the provider reports success", () =>
    Effect.gen(function* () {
      const client = stubHttpClient(() => Response.json({ success: true }));
      const result = yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) => hooks.beforeSignUp(signUp("pw", "tok"))),
      );
      expect(result.email).toBe("u@example.com");
    }),
  );

  it.effect("rejects (short-circuits) sign-in when verification fails", () =>
    Effect.gen(function* () {
      const client = stubHttpClient(() => Response.json({ success: false }));
      const err = yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) =>
          Effect.flip(hooks.beforeAuthenticate(signIn("tok"))),
        ),
      );
      expect(err).toBeInstanceOf(CaptchaError);
    }),
  );

  it.effect("rejects when the captcha token is missing", () =>
    Effect.gen(function* () {
      const client = stubHttpClient(() => Response.json({ success: true }));
      const err = yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) =>
          Effect.flip(hooks.beforeSignUp(signUp("pw"))),
        ),
      );
      expect(err).toBeInstanceOf(CaptchaError);
    }),
  );

  it.effect("only guards the configured endpoints", () =>
    Effect.gen(function* () {
      // signIn not guarded -> passes through even with no token.
      const client = stubHttpClient(() => Response.json({ success: false }));
      const result = yield* Effect.promise(() =>
        drive(CaptchaPlugin({ ...config, endpoints: ["signUp"] }), client, (hooks) =>
          hooks.beforeAuthenticate(signIn()),
        ),
      );
      expect(result.identifier?.value).toBe("u@example.com");
    }),
  );

  it.effect("sends secret and token in the POST body, not the URL query string", () =>
    Effect.gen(function* () {
      let captured = Option.none<Request>();
      const client = capturingHttpClient(
        (req) => {
          captured = Option.some(req);
        },
        () => Response.json({ success: true }),
      );

      yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) => hooks.beforeSignUp(signUp("pw", "tok"))),
      );

      assert(Option.isSome(captured), "the plugin called the verifier");
      const url = new URL(captured.value.url);
      expect(url.searchParams.has("secret")).toBe(false);
      expect(url.searchParams.has("response")).toBe(false);

      expect(captured.value.headers.get("content-type")).toContain(
        "application/x-www-form-urlencoded",
      );

      const request = captured.value;
      const bodyText = yield* Effect.promise(() => request.text());
      const params = new URLSearchParams(bodyText);
      expect(params.get("secret")).toBe("secret");
      expect(params.get("response")).toBe("tok");
    }),
  );

  describe("checks what the token was minted for", () => {
    it.effect("refuses a score below minScore, and a missing score", () =>
      Effect.gen(function* () {
        const cfg = { ...config, minScore: 0.5 };
        expect(yield* Effect.promise(() => passes(cfg, { success: true, score: 0.9 }))).toBe(true);
        expect(yield* Effect.promise(() => passes(cfg, { success: true, score: 0.5 }))).toBe(true);
        expect(yield* Effect.promise(() => passes(cfg, { success: true, score: 0.1 }))).toBe(false);
        expect(yield* Effect.promise(() => passes(cfg, { success: true }))).toBe(false);
        expect(yield* Effect.promise(() => passes(cfg, { success: false, score: 0.9 }))).toBe(
          false,
        );
      }),
    );

    it.effect("refuses a scored token when no minScore judges it", () =>
      Effect.gen(function* () {
        // A reCAPTCHA v3 token behind a configuration that never set a floor.
        const cfg = { ...config, provider: "google-recaptcha" as const };
        expect(yield* Effect.promise(() => passes(cfg, { success: true, score: 0.1 }))).toBe(false);
        expect(yield* Effect.promise(() => passes(cfg, { success: true }))).toBe(true);
      }),
    );

    it.effect("refuses a token solved on another hostname", () =>
      Effect.gen(function* () {
        const one = { ...config, expectedHostname: "app.example.com" };
        expect(
          yield* Effect.promise(() => passes(one, { success: true, hostname: "app.example.com" })),
        ).toBe(true);
        expect(
          yield* Effect.promise(() => passes(one, { success: true, hostname: "evil.example.net" })),
        ).toBe(false);
        expect(yield* Effect.promise(() => passes(one, { success: true }))).toBe(false);
        const many = { ...config, expectedHostname: ["a.example.com", "b.example.com"] };
        expect(
          yield* Effect.promise(() => passes(many, { success: true, hostname: "b.example.com" })),
        ).toBe(true);
      }),
    );

    it.effect("refuses a token minted for another action, per endpoint", () =>
      Effect.gen(function* () {
        const cfg = { ...config, expectedAction: "signup" };
        expect(yield* Effect.promise(() => passes(cfg, { success: true, action: "signup" }))).toBe(
          true,
        );
        expect(yield* Effect.promise(() => passes(cfg, { success: true, action: "login" }))).toBe(
          false,
        );
        expect(yield* Effect.promise(() => passes(cfg, { success: true }))).toBe(false);

        const perEndpoint = { ...config, expectedAction: { signIn: "login" } };
        // Sign-up has no expected action, so it is not checked.
        expect(
          yield* Effect.promise(() => passes(perEndpoint, { success: true, action: "anything" })),
        ).toBe(true);
        const client = stubHttpClient(() => Response.json({ success: true, action: "signup" }));
        const err = yield* Effect.promise(() =>
          drive(CaptchaPlugin(perEndpoint), client, (hooks) =>
            Effect.flip(hooks.beforeAuthenticate(signIn("tok"))),
          ),
        );
        expect(err).toBeInstanceOf(CaptchaError);
      }),
    );

    it.effect("refuses an answer that is not a siteverify object", () =>
      Effect.gen(function* () {
        expect(yield* Effect.promise(() => passes(config, { success: "true" }))).toBe(false);
        const client = stubHttpClient(() => new Response("not json"));
        const err = yield* Effect.promise(() =>
          drive(CaptchaPlugin(config), client, (hooks) =>
            Effect.flip(hooks.beforeSignUp(signUp("pw", "tok"))),
          ),
        );
        expect(err).toBeInstanceOf(CaptchaError);
      }),
    );
  });

  it.each([{ recaptchaVersion: 3 as const }, { minScore: 1.5 }, { minScore: Number.NaN }])(
    "refuses to build with $recaptchaVersion / $minScore",
    async (extra) => {
      const client = stubHttpClient(() => Response.json({ success: true }));
      const exit = await Effect.runPromiseExit(
        Effect.scoped(
          Layer.build(
            CaptchaPlugin({ ...config, provider: "google-recaptcha", ...extra }).pipe(
              Layer.provide(Hooks.Default),
              Layer.provide(client),
            ),
          ),
        ),
      );
      expect(exit._tag).toBe("Failure");
      expect(String(exit)).toContain("CaptchaConfigError");
    },
  );

  it.effect("builds reCAPTCHA v3 with a minScore", () =>
    Effect.gen(function* () {
      const client = stubHttpClient(() => Response.json({ success: true, score: 0.7 }));
      const result = yield* Effect.promise(() =>
        drive(
          CaptchaPlugin({
            ...config,
            provider: "google-recaptcha",
            recaptchaVersion: 3,
            minScore: 0.5,
          }),
          client,
          (hooks) => hooks.beforeSignUp(signUp("pw", "tok")),
        ),
      );
      expect(result.email).toBe("u@example.com");
    }),
  );

  it.effect("sends the client address as remoteip when the request has one", () =>
    Effect.gen(function* () {
      let captured = Option.none<Request>();
      const client = capturingHttpClient(
        (req) => {
          captured = Option.some(req);
        },
        () => Response.json({ success: true }),
      );
      yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) =>
          hooks
            .beforeSignUp(signUp("pw", "tok"))
            .pipe(Effect.provideService(ClientIP, { ip: Option.some("203.0.113.9") })),
        ),
      );
      assert(Option.isSome(captured), "the plugin called the verifier");
      const request = captured.value;
      expect(new URLSearchParams(yield* Effect.promise(() => request.text())).get("remoteip")).toBe(
        "203.0.113.9",
      );
    }),
  );

  it.effect("guards a password-reset send through beforeSendCode", () =>
    Effect.gen(function* () {
      const client = stubHttpClient(() => Response.json({ success: true }));
      const attempt = {
        method: "password-reset",
        purpose: "password-reset",
        address: "u@example.com",
      } as const;
      const err = yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) => Effect.flip(hooks.beforeSendCode(attempt))),
      );
      expect(err).toBeInstanceOf(CaptchaError);
      const ok = yield* Effect.promise(() =>
        drive(CaptchaPlugin(config), client, (hooks) =>
          hooks.beforeSendCode({ ...attempt, captchaToken: "tok" }),
        ),
      );
      expect(ok.method).toBe("password-reset");
    }),
  );
});
