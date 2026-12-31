/**
 * The `beforeAuthenticate` gate end to end: username sign-in runs the
 * lockout, rate-limit and captcha plugins email sign-in runs, lockout keys on
 * the account and clears only when a session is issued, and second-factor
 * redemptions are counted per user across challenges.
 *
 * And its follow-ups: magic link and one-time codes are exempt from
 * the account lock without becoming a way past their own bounds, the captcha
 * guards the sends, unknown challenges and tokens still reach the per-IP
 * limit, and an impersonation never clears a lockout.
 */
import { assert, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Option from "effect/Option";
import { HttpClient, HttpClientResponse } from "effect/http";
import { AdminService, AdminUserStore } from "./Admin.ts";
import { ClientIP } from "./ClientIP.ts";
import { EmailOtpService, EmailOtpUserStore } from "./email/EmailOtp.ts";
import { EmailPasswordService } from "./email/EmailPassword.ts";
import { MagicLinkService, MagicLinkUserStore } from "./MagicLink.ts";
import { PhoneOtpService, PhoneOtpStore, PhoneOtpUserStore } from "./PhoneOtp.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";
import type * as Types from "./Types.ts";
import { UserServiceStore } from "./User.ts";
import { UserStore } from "./UserStore.ts";
import * as Errors from "./Errors.ts";
import { type AuthenticationFailure, composePlugins, Hooks, makePlugin } from "./Hooks.ts";
import {
  MultiFactorGateLayer,
  MultiFactorService,
  type MultiFactorConfig,
} from "./multifactor/MultiFactor.ts";
import { generateTotp } from "./multifactor/Otp.ts";
import * as Password from "./password/Password.ts";
import { PasswordHasher } from "./password/Password.ts";
import {
  AccountLockoutPlugin,
  AccountLockoutStore,
  type AccountLockoutConfig,
  memoryAccountLockoutStore,
} from "./plugins/AccountLockout.ts";
import { CaptchaPlugin } from "./plugins/Captcha.ts";
import { IPRateLimitPlugin } from "./plugins/IPRateLimit.ts";
import { RateLimitPlugin } from "./plugins/RateLimit.ts";
import { RateLimiter, RateLimitPresets, RateLimitStore } from "./RateLimit.ts";
import { SessionService } from "./SessionService.ts";
import * as Testing from "./testing/MemoryStores.ts";
import { UsernameService } from "./Username.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

const password = "correct horse battery staple";
const email = "ada@example.com";
const username = "ada";

/** Answers every captcha verification with `{ success }`. */
const captchaClient = (success: boolean) =>
  Layer.succeed(
    HttpClient.HttpClient,
    HttpClient.make((request) =>
      Effect.succeed(HttpClientResponse.fromWeb(request, Response.json({ success }))),
    ),
  );

type PluginLayer = Layer.Layer<
  Hooks,
  never,
  Hooks | RateLimiter | RateLimitStore | AccountLockoutStore | HttpClient.HttpClient
>;

/**
 * Email and password, username and TOTP second factor over the in-memory
 * stores, with `plugin` on the hooks.
 */
const services = (
  plugin: PluginLayer,
  options: {
    readonly captcha?: boolean;
    readonly multiFactor?: MultiFactorConfig;
    /** The `Hooks` base under `plugin`. Default `Hooks.Unthrottled`. */
    readonly base?: Layer.Layer<Hooks>;
  } = {},
) => {
  const stores = Layer.mergeAll(
    Testing.layer,
    Layer.succeed(PasswordHasher)(Password.pbkdf2Hasher({ iterations: 1000 })),
    Layer.succeed(AccountLockoutStore)(memoryAccountLockoutStore()),
    captchaClient(options.captcha ?? true),
  );
  const hooks = composePlugins([plugin]).pipe(
    // The plugin alone unless a case asks for the base's buckets.
    Layer.provide(options.base ?? Hooks.Unthrottled),
    Layer.provideMerge(RateLimiter.layer().pipe(Layer.provideMerge(stores))),
  );
  return Layer.mergeAll(UsernameService.layer(), MultiFactorGateLayer).pipe(
    Layer.provideMerge(EmailPasswordService.layer()),
    Layer.provideMerge(
      MultiFactorService.layer(
        options.multiFactor ?? { issuer: "Test", skipVerificationOnEnable: true },
      ),
    ),
    Layer.provideMerge(
      SessionService.layer({
        sessionExpiresIn: { activePeriod: 3_600_000, idlePeriod: 3_600_000 },
      }),
    ),
    Layer.provideMerge(hooks),
  );
};

/** Sign Ada up with an email, a username and a password. */
const signUpAda = Effect.fn("signUpAda")(function* () {
  const usernames = yield* UsernameService;
  const { user } = yield* usernames.signUp({ username, email, password });

  return user;
});

/** Sign in by username with `secret`, answering with the error tag or `"ok"`. */
const signInByUsername = (secret: string, captchaToken?: string) =>
  Effect.gen(function* () {
    const usernames = yield* UsernameService;
    return yield* usernames
      .signIn(definedKeys({ username, password: secret, captchaToken }))
      .pipe(Effect.match({ onSuccess: () => "ok", onFailure: (error) => error._tag }));
  });

const lockout = (config: AccountLockoutConfig) =>
  AccountLockoutPlugin({ lockoutDuration: "1 minute", ...config });

describe("beforeAuthenticate on username sign-in", () => {
  it.effect("locks the account after maxAttempts wrong username passwords", () =>
    Effect.gen(function* () {
      const outcomes = yield* Effect.gen(function* () {
        yield* signUpAda();
        const wrong = yield* Effect.forEach([1, 2, 3], () => signInByUsername("wrong password"), {
          concurrency: 1,
        });

        // Locked: even the right password is refused now.
        return [...wrong, yield* signInByUsername(password)];
      }).pipe(Effect.provide(services(lockout({ maxAttempts: 3 }))));
      expect(outcomes).toEqual([
        "InvalidCredentialsError",
        "InvalidCredentialsError",
        "InvalidCredentialsError",
        "AccountLockedError",
      ]);
    }),
  );

  it.effect("shares one count between the account's email and its username", () =>
    Effect.gen(function* () {
      const outcome = yield* Effect.gen(function* () {
        yield* signUpAda();
        const emailPassword = yield* EmailPasswordService;
        yield* Effect.flip(emailPassword.signIn({ email, password: "wrong password" }));
        yield* Effect.flip(emailPassword.signIn({ email, password: "wrong password" }));
        yield* signInByUsername("wrong password");
        return yield* Effect.flip(emailPassword.signIn({ email, password }));
      }).pipe(Effect.provide(services(lockout({ maxAttempts: 3 }))));
      expect(outcome).toBeInstanceOf(Errors.AccountLockedError);
    }),
  );

  it.effect("consumes the per-account rate limit", () =>
    Effect.gen(function* () {
      const outcomes = yield* Effect.gen(function* () {
        yield* signUpAda();
        return yield* Effect.forEach(
          globalThis.Array.from({ length: RateLimitPresets.login.maxRequests + 1 }),
          () => signInByUsername("wrong password"),
          { concurrency: 1 },
        );
      }).pipe(Effect.provide(services(RateLimitPlugin)));
      expect(outcomes.at(-1)).toBe("RateLimitError");
      expect(outcomes.slice(0, -1).every((tag) => tag === "InvalidCredentialsError")).toBe(true);
    }),
  );

  it.effect("consumes the per-address rate limit", () =>
    Effect.gen(function* () {
      const outcomes = yield* Effect.gen(function* () {
        yield* signUpAda();
        return yield* Effect.forEach([1, 2, 3], () => signInByUsername(password), {
          concurrency: 1,
        });
      }).pipe(
        Effect.provide(services(IPRateLimitPlugin({ signIn: { maxRequests: 2, window: 60_000 } }))),
        Effect.provideService(ClientIP, { ip: Option.some("203.0.113.9") }),
      );
      expect(outcomes).toEqual(["ok", "ok", "RateLimitError"]);
    }),
  );

  it.effect("requires a captcha token that verifies", () =>
    Effect.gen(function* () {
      const captcha = CaptchaPlugin({
        provider: "cloudflare-turnstile",
        secretKey: Redacted.make("secret"),
        // Username sign-up carries no token; only sign-in is guarded here.
        endpoints: ["signIn"],
      });
      const run = (success: boolean, token?: string) =>
        Effect.gen(function* () {
          yield* signUpAda();
          return yield* signInByUsername(password, token);
        }).pipe(Effect.provide(services(captcha, { captcha: success })));
      expect(yield* run(true, "tok")).toBe("ok");
      expect(yield* run(true)).toBe("CaptchaError");
      expect(yield* run(false, "tok")).toBe("CaptchaError");
    }),
  );
});

describe("lockout clears only when a session is issued", () => {
  /** Enrol Ada in TOTP and answer with her secret. */
  const enrolAda = Effect.fn("enrolAda")(function* () {
    const user = yield* signUpAda();
    const multiFactor = yield* MultiFactorService;
    const { secret } = yield* multiFactor.enable(user.id, password);

    return secret;
  });

  /** A correct password sign-in, which earns only a second-factor challenge. */
  const challenge = Effect.fn("challenge")(function* () {
    const emailPassword = yield* EmailPasswordService;
    const result = yield* emailPassword.signIn({ email, password });

    assert(result.secondFactor !== undefined, "a second factor is required");
    assert(result.session === undefined, "no session before the second factor");
    return result.secondFactor.token;
  });

  it.effect("keeps counting across correct passwords that only earn a challenge", () =>
    Effect.gen(function* () {
      // Four attempts allowed: the enrolment's password check counts too.
      const outcome = yield* Effect.gen(function* () {
        yield* enrolAda();
        yield* challenge();
        yield* challenge();
        yield* challenge();
        const emailPassword = yield* EmailPasswordService;
        return yield* Effect.flip(emailPassword.signIn({ email, password }));
      }).pipe(Effect.provide(services(lockout({ maxAttempts: 4 }))));
      expect(outcome).toBeInstanceOf(Errors.AccountLockedError);
    }),
  );

  it.effect(
    "counts second-factor redemptions per user across challenges, and a session clears both counts",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const outcomes = yield* Effect.gen(function* () {
          const secret = yield* enrolAda();
          const multiFactor = yield* MultiFactorService;
          const wrong = (token: string) =>
            multiFactor
              .verifyTotp(token, "not-a-code")
              .pipe(Effect.match({ onSuccess: () => "ok", onFailure: (error) => error._tag }));

          // Each challenge would allow five wrong codes; the user's own count
          // runs across challenges and stops the third.
          const first = yield* challenge();
          const firstWrongText = yield* wrong(first);
          const secondWrongText = yield* wrong(first);
          const second = yield* challenge();
          const thirdWrongText = yield* wrong(second);
          const locked = yield* multiFactor
            .verifyTotp(second, yield* generateTotp(secret))
            .pipe(Effect.match({ onSuccess: () => "ok", onFailure: (error) => error._tag }));

          return [firstWrongText, secondWrongText, thirdWrongText, locked];
        }).pipe(Effect.provide(services(lockout({ maxAttempts: 10, maxSecondFactorAttempts: 3 }))));
        expect(outcomes).toEqual([
          "MultiFactorError",
          "MultiFactorError",
          "MultiFactorError",
          "AccountLockedError",
        ]);
      }),
  );

  it.effect("draws second-factor codes from the user's bucket across challenges by default", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const outcomes = yield* Effect.gen(function* () {
        const secret = yield* enrolAda();
        const multiFactor = yield* MultiFactorService;
        const attempt = (token: string, code: string) =>
          multiFactor
            .verifyTotp(token, code)
            .pipe(Effect.match({ onSuccess: () => "ok", onFailure: (error) => error._tag }));
        const first = yield* challenge();
        const early = yield* Effect.forEach([1, 2, 3], () => attempt(first, "not-a-code"), {
          concurrency: 1,
        });
        // A fresh challenge buys no fresh guesses: the bucket is the user's.
        const second = yield* challenge();
        const late = yield* Effect.forEach([1, 2], () => attempt(second, "not-a-code"), {
          concurrency: 1,
        });

        return [...early, ...late, yield* attempt(second, yield* generateTotp(secret))];
      }).pipe(
        Effect.provide(
          services(lockout({ maxAttempts: 100, maxSecondFactorAttempts: 100 }), {
            base: Hooks.Default,
          }),
        ),
      );
      expect(outcomes).toEqual([...Array.makeBy(5, () => "MultiFactorError"), "RateLimitError"]);
    }),
  );

  it.effect("a completed second factor issues a session and clears the counts", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const outcome = yield* Effect.gen(function* () {
        const secret = yield* enrolAda();
        const multiFactor = yield* MultiFactorService;
        yield* challenge();
        yield* challenge();
        const token = yield* challenge();
        const { session } = yield* multiFactor.verifyTotp(token, yield* generateTotp(secret));
        // Three counted attempts, then a session: the count starts afresh, so
        // two more sign-ins stay under the limit of four.
        yield* challenge();
        yield* challenge();

        return session.userId;
      }).pipe(Effect.provide(services(lockout({ maxAttempts: 4 }))));
      expect(outcome).not.toBe("");
    }),
  );
});

// ---------------------------------------------------------------------------
// The passwordless flows, the send gate, unkeyed attempts, impersonation
// ---------------------------------------------------------------------------

const phoneNumber = "+15550100";

/** What the senders handed out: the codes and links an inbox (or phone) received. */
const outbox: Array<{ readonly to: string; readonly secret: string }> = [];

/** The latest code or link sent to `to`. */
const latest = (to: string): string => {
  const sent = outbox.findLast((message) => message.to === to);
  assert(sent !== undefined, `something was sent to ${to}`);
  return sent.secret;
};

const record = (to: string, secret: string) => Effect.sync(() => void outbox.push({ to, secret }));

/** A user store a test never asks to create: every address it uses has an account. */
const noSignUp = {
  createUser: () => Effect.die("this suite signs up through UsernameService"),
};

/**
 * {@link services} plus email OTP, phone OTP, magic link (sends recorded to
 * the outbox, no resend cooldown) and the admin service.
 */
const passwordless = (
  plugin: PluginLayer,
  options: {
    readonly captcha?: boolean;
    readonly multiFactor?: MultiFactorConfig;
    /** The `Hooks` base under `plugin`. Default `Hooks.Unthrottled`. */
    readonly base?: Layer.Layer<Hooks>;
  } = {},
) => {
  const extraStores = Layer.mergeAll(
    Layer.succeed(EmailOtpUserStore)(noSignUp),
    Layer.succeed(MagicLinkUserStore)(noSignUp),
    Layer.succeed(PhoneOtpUserStore)(noSignUp),
    Layer.succeed(PhoneOtpStore)(Testing.memoryPhoneOtpStore()),
    Layer.succeed(AdminUserStore)({
      listUsers: () => Effect.die("unused"),
      createUser: () => Effect.die("unused"),
      setPasswordHash: () => Effect.die("unused"),
    }),
    Layer.effect(
      UserServiceStore,
      Effect.map(UserStore, (users) => ({
        get: users.get,
        update: () => Effect.die("unused"),
        updateProfile: () => Effect.die("unused"),
        updateAttributes: () => Effect.die("unused"),
        delete: () => Effect.die("unused"),
      })),
    ),
    inlineDeliveryScheduler,
  );
  return Layer.mergeAll(
    EmailOtpService.layer({
      resendCooldown: 0,
      sendVerificationOtp: (address, otp) => record(address, otp),
    }),
    PhoneOtpService.layer({
      resendCooldown: 0,
      sendOtp: (number, otp) => record(number, otp),
    }),
    MagicLinkService.layer({ sendMagicLink: (address, token) => record(address, token) }),
    AdminService.layer({ adminRoles: ["admin"] }),
  ).pipe(Layer.provideMerge(extraStores), Layer.provideMerge(services(plugin, options)));
};

/** Run `effect` and answer with `"ok"` or the tag it failed with. */
const outcome = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  effect.pipe(Effect.match({ onSuccess: () => "ok", onFailure: (error) => error._tag }));

/** Lock Ada's account with wrong passwords, and check the lock holds. */
const lockAda = Effect.fn("lockAda")(function* (maxAttempts: number) {
  yield* Effect.forEach(
    globalThis.Array.from({ length: maxAttempts }),
    () => signInByUsername("wrong password"),
    { concurrency: 1 },
  );
  const locked = yield* signInByUsername(password);
  if (locked !== "AccountLockedError") {
    return yield* Effect.die(`expected the account to be locked, got ${locked}`);
  }
  return yield* Effect.void;
});

/** The lockout counter on a user's first factor, or `null` once cleared. */
const lockoutRecord = (userId: string) =>
  Effect.flatMap(AccountLockoutStore, (store) => store.get(`lockout:user:${userId}`));

describe("magic link and one-time codes under an account lock", () => {
  beforeEach(() => {
    outbox.length = 0;
  });

  it.each([
    {
      method: "magic link",
      recover: Effect.gen(function* () {
        const magicLink = yield* MagicLinkService;
        yield* magicLink.send(email);
        return yield* magicLink.verify(latest(email));
      }),
    },
    {
      method: "email OTP",
      recover: Effect.gen(function* () {
        const emailOtp = yield* EmailOtpService;
        yield* emailOtp.send(email, "sign-in");
        return yield* emailOtp.signIn(email, latest(email));
      }),
    },
  ])("lets the owner recover with a $method while the account is locked", async ({ recover }) => {
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        const ada = yield* signUpAda();
        yield* lockAda(3);
        const { session } = yield* recover;

        // The session the owner earned clears the lock.
        return { ada, session, lock: yield* lockoutRecord(ada.id) };
      }).pipe(Effect.provide(passwordless(lockout({ maxAttempts: 3 })))),
    );
    expect(result.session?.userId).toBe(result.ada.id);
    expect(Option.isNone(result.lock)).toBe(true);
  });

  it.effect("lets the owner recover with a phone OTP while the account is locked", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const ada = yield* signUpAda();
        const phoneOtp = yield* PhoneOtpService;
        yield* phoneOtp.send(phoneNumber, "phone-verification");
        yield* phoneOtp.verifyPhoneNumber(ada.id, phoneNumber, latest(phoneNumber));
        yield* lockAda(3);
        yield* phoneOtp.send(phoneNumber, "sign-in");
        const { session } = yield* phoneOtp.signIn(phoneNumber, latest(phoneNumber));

        return { ada, session };
      }).pipe(Effect.provide(passwordless(lockout({ maxAttempts: 3 }))));
      expect(result.session?.userId).toBe(result.ada.id);
    }),
  );

  it.effect(
    "gives an attacker who knows the handle no guesses past the code limit and the address's bucket",
    () =>
      Effect.gen(function* () {
        const result = yield* Effect.gen(function* () {
          yield* signUpAda();
          yield* lockAda(3);
          const emailOtp = yield* EmailOtpService;
          // Each round: request a code (it goes to Ada's inbox), then guess.
          const round = Effect.fn("round")(function* () {
            const sent = yield* outcome(emailOtp.send(email, "sign-in"));
            const guesses = yield* Effect.forEach(
              ["000000", "111111", "222222"],
              (guess) => outcome(emailOtp.signIn(email, guess)),
              { concurrency: 1 },
            );

            return { sent, guesses };
          });
          const rounds = yield* Effect.forEach([1, 2, 3], () => round(), { concurrency: 1 });

          return { rounds, password: yield* signInByUsername(password) };
        }).pipe(Effect.provide(passwordless(lockout({ maxAttempts: 3 }), { base: Hooks.Default })));
        const refused = "EmailOtpError";
        const throttled = "RateLimitError";
        expect(result.rounds).toEqual([
          // Three wrong codes spend the code (the per-code limit) ...
          { sent: "ok", guesses: [refused, refused, refused] },
          // ... and wrong codes never hold Ada's next code back, but the
          // address's bucket (five, then one a minute) is empty after two more.
          { sent: "ok", guesses: [refused, refused, throttled] },
          { sent: "ok", guesses: [throttled, throttled, throttled] },
        ]);
        // The exemption lifted nothing: the password methods stay locked.
        expect(result.password).toBe("AccountLockedError");
      }),
  );

  it.effect("the per-IP limit bounds code guesses and guessed magic-link tokens", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        yield* signUpAda();
        // Three wrong passwords lock the account and spend three of the five
        // (the refused fourth stops at the lock, before the per-IP plugin).
        yield* lockAda(3);
        const emailOtp = yield* EmailOtpService;
        const magicLink = yield* MagicLinkService;
        yield* emailOtp.send(email, "sign-in");
        const guesses = yield* Effect.forEach(
          ["000000", "111111"],
          (guess) => outcome(emailOtp.signIn(email, guess)),
          { concurrency: 1 },
        );
        // Unknown tokens name no account, but still draw on the address.
        const tokens = yield* Effect.forEach(
          ["guess-1", "guess-2"],
          (token) => outcome(magicLink.verify(token)),
          { concurrency: 1 },
        );

        return { guesses, tokens };
      }).pipe(
        Effect.provide(
          passwordless(
            composePlugins<AccountLockoutStore | RateLimiter | RateLimitStore>([
              lockout({ maxAttempts: 3 }),
              IPRateLimitPlugin({ signIn: { maxRequests: 5, window: 60_000 } }),
            ]),
          ),
        ),
        Effect.provideService(ClientIP, { ip: Option.some("203.0.113.9") }),
      );
      // The two code guesses spend the rest of the address's budget; the
      // guessed tokens find it spent.
      expect(result).toEqual({
        guesses: ["EmailOtpError", "EmailOtpError"],
        tokens: ["RateLimitError", "RateLimitError"],
      });
    }),
  );
});

describe("the captcha guards the code and link sends", () => {
  beforeEach(() => {
    outbox.length = 0;
  });

  const captcha = CaptchaPlugin({
    provider: "cloudflare-turnstile",
    secretKey: Redacted.make("secret"),
  });

  const sends: ReadonlyArray<{
    readonly method: string;
    readonly to: string;
    readonly send: (
      captchaToken?: string,
    ) => Effect.Effect<
      void,
      { readonly _tag: string },
      EmailOtpService | PhoneOtpService | MagicLinkService
    >;
  }> = [
    {
      method: "email OTP",
      to: email,
      send: (captchaToken?: string) =>
        Effect.flatMap(EmailOtpService, (otp) =>
          otp.send(email, "sign-in", definedKeys({ captchaToken })),
        ),
    },
    {
      method: "phone OTP",
      to: phoneNumber,
      send: (captchaToken?: string) =>
        Effect.flatMap(PhoneOtpService, (otp) =>
          otp.send(phoneNumber, "sign-in", definedKeys({ captchaToken })),
        ),
    },
    {
      method: "magic link",
      to: email,
      send: (captchaToken?: string) =>
        Effect.flatMap(MagicLinkService, (link) => link.send(email, definedKeys({ captchaToken }))),
    },
  ];

  it.each(sends)("a $method send needs a captcha token that verifies", async ({ to, send }) => {
    const run = (success: boolean, token?: string) =>
      outcome(send(token)).pipe(Effect.provide(passwordless(captcha, { captcha: success })));
    expect(await Effect.runPromise(run(true))).toBe("CaptchaError");
    expect(await Effect.runPromise(run(false, "tok"))).toBe("CaptchaError");
    // A refused send sends nothing.
    expect(outbox).toEqual([]);
    expect(await Effect.runPromise(run(true, "tok"))).toBe("ok");
    expect(outbox.map((message) => message.to)).toEqual([to]);
  });

  it.effect("leaves the sends alone when only sign-up and sign-in are guarded", () =>
    Effect.gen(function* () {
      const signInOnly = CaptchaPlugin({
        provider: "cloudflare-turnstile",
        secretKey: Redacted.make("secret"),
        endpoints: ["signUp", "signIn"],
      });
      const answers = yield* Effect.forEach(sends, ({ send }) => outcome(send()), {
        concurrency: 1,
      }).pipe(Effect.provide(passwordless(signInOnly, { captcha: false })));
      expect(answers).toEqual(["ok", "ok", "ok"]);
    }),
  );
});

describe("unknown challenges and tokens reach the per-IP limit", () => {
  it.effect("counts an unknown second-factor challenge", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.gen(function* () {
        const multiFactor = yield* MultiFactorService;
        return yield* Effect.forEach(
          ["no-such-challenge-1", "no-such-challenge-2", "no-such-challenge-3"],
          (token) => outcome(multiFactor.verifyTotp(token, "123456")),
          { concurrency: 1 },
        );
      }).pipe(
        Effect.provide(
          services(IPRateLimitPlugin({ secondFactor: { maxRequests: 2, window: 60_000 } })),
        ),
        Effect.provideService(ClientIP, { ip: Option.some("203.0.113.9") }),
      );
      expect(answers).toEqual(["MultiFactorError", "MultiFactorError", "RateLimitError"]);
    }),
  );

  it.effect("counts an unknown magic-link token", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.gen(function* () {
        const magicLink = yield* MagicLinkService;
        return yield* Effect.forEach(
          ["guess-1", "guess-2", "guess-3"],
          (token) => outcome(magicLink.verify(token)),
          { concurrency: 1 },
        );
      }).pipe(
        Effect.provide(
          passwordless(IPRateLimitPlugin({ signIn: { maxRequests: 2, window: 60_000 } })),
        ),
        Effect.provideService(ClientIP, { ip: Option.some("203.0.113.9") }),
      );
      expect(answers).toEqual(["MagicLinkError", "MagicLinkError", "RateLimitError"]);
    }),
  );

  it.effect("lets an unknown token through the per-account plugins", () =>
    Effect.gen(function* () {
      const answers = yield* Effect.gen(function* () {
        const magicLink = yield* MagicLinkService;
        return yield* Effect.forEach(
          globalThis.Array.from({ length: RateLimitPresets.login.maxRequests + 1 }),
          () => outcome(magicLink.verify("guess")),
          { concurrency: 1 },
        );
      }).pipe(
        Effect.provide(
          passwordless(
            composePlugins<AccountLockoutStore | RateLimiter | RateLimitStore>([
              lockout({ maxAttempts: 1 }),
              RateLimitPlugin,
            ]),
          ),
        ),
      );
      // No account to count against: neither a lock nor an account bucket.
      expect(answers.every((tag) => tag === "MagicLinkError")).toBe(true);
    }),
  );
});

describe("an impersonation leaves the target's lockout standing", () => {
  it.effect("keeps the account locked after an admin impersonates it", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const ada = yield* signUpAda();
        yield* lockAda(3);
        const now = yield* DateTime.now;
        const admin: Types.User = {
          id: "admin-1",
          createdAt: now,
          updatedAt: now,
          attributes: { role: "admin" },
        };
        const admins = yield* AdminService;
        const { session } = yield* admins.impersonateUser(admin, ada.id, {
          id: "admin-session",
          userId: admin.id,
          expiresAt: now,
          createdAt: now,
          lastActivityAt: now,
          attributes: {},
        });

        return {
          impersonatedBy: session.attributes["impersonatedBy"],
          lock: yield* lockoutRecord(ada.id),
          password: yield* signInByUsername(password),
        };
      }).pipe(Effect.provide(passwordless(lockout({ maxAttempts: 3 }))));
      expect(result.impersonatedBy).toBe("admin-1");
      expect(Option.getOrUndefined(result.lock)?.lockedUntil).toBeDefined();
      expect(result.password).toBe("AccountLockedError");
    }),
  );
});

/** A plugin recording every reported failure into `seen`. */
const failureSpy = (seen: Array<AuthenticationFailure>) =>
  makePlugin({
    afterAuthenticationFailure: Hooks.tap((failure) =>
      Effect.sync(() => {
        seen.push(failure);
      }),
    ),
  });

/** `failureSpy` alone, or behind `first`. */
const withSpy = (seen: Array<AuthenticationFailure>, first?: PluginLayer) =>
  first === undefined
    ? failureSpy(seen)
    : composePlugins<AccountLockoutStore | RateLimiter | RateLimitStore | HttpClient.HttpClient>([
        first,
        failureSpy(seen),
      ]);

describe("afterAuthenticationFailure reports every failed attempt", () => {
  it.effect(
    "reports a wrong password with the attempt's handle and user, never the captcha token",
    () =>
      Effect.gen(function* () {
        const seen: Array<AuthenticationFailure> = [];
        const userId = yield* Effect.gen(function* () {
          const user = yield* signUpAda();
          const emailPassword = yield* EmailPasswordService;
          yield* Effect.flip(
            emailPassword.signIn({ email, password: "wrong password", captchaToken: "token" }),
          );
          yield* emailPassword.signIn({ email, password });

          return user.id;
        }).pipe(Effect.provide(services(withSpy(seen))));
        // The successful sign-in reports nothing.
        expect(seen).toEqual([
          {
            method: "email-password",
            identifier: { type: "email", value: email },
            userId,
            reason: "invalid-credentials",
          },
        ]);
      }),
  );

  it.effect("reports an unknown address without a user", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticationFailure> = [];
      yield* Effect.gen(function* () {
        const emailPassword = yield* EmailPasswordService;
        yield* Effect.flip(emailPassword.signIn({ email: "nobody@example.com", password }));
      }).pipe(Effect.provide(services(withSpy(seen))));
      expect(seen).toEqual([
        {
          method: "email-password",
          identifier: { type: "email", value: "nobody@example.com" },
          reason: "invalid-credentials",
        },
      ]);
    }),
  );

  it.effect("reports a refusal by a plugin with its reason", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticationFailure> = [];
      yield* Effect.gen(function* () {
        yield* signUpAda();
        yield* signInByUsername("wrong password");
        yield* signInByUsername("wrong password");
      }).pipe(Effect.provide(services(withSpy(seen, lockout({ maxAttempts: 1 })))));
      expect(seen.map((failure) => [failure.method, failure.reason])).toEqual([
        ["username", "invalid-credentials"],
        ["username", "locked"],
      ]);
    }),
  );

  it.effect("reports a throttled attempt, which the base refuses before any plugin", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticationFailure> = [];
      yield* Effect.gen(function* () {
        yield* signUpAda();
        yield* Effect.forEach([1, 2], () => signInByUsername("wrong password"), {
          concurrency: 1,
        });
      }).pipe(
        Effect.provide(
          services(withSpy(seen), {
            base: Hooks.layer({ password: { capacity: 1, refillInterval: 60_000 } }),
          }),
        ),
      );
      expect(seen.map((failure) => failure.reason)).toEqual([
        "invalid-credentials",
        "rate-limited",
      ]);
    }),
  );

  it.effect("reports second-factor failures, unkeyed for an unknown challenge", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticationFailure> = [];
      const userId = yield* Effect.gen(function* () {
        const user = yield* signUpAda();
        const multiFactor = yield* MultiFactorService;
        yield* multiFactor.enable(user.id, password);
        const emailPassword = yield* EmailPasswordService;
        const { secondFactor } = yield* emailPassword.signIn({ email, password });
        assert(secondFactor !== undefined, "a second factor is required");
        yield* Effect.flip(multiFactor.verifyTotp(secondFactor.token, "000000x"));
        yield* Effect.flip(multiFactor.verifyTotp("no-such-challenge", "123456"));

        return user.id;
      }).pipe(Effect.provide(services(withSpy(seen))));
      expect(seen).toEqual([
        {
          method: "second-factor",
          identifier: { type: "user", value: userId },
          userId,
          reason: "second-factor-failed",
        },
        { method: "second-factor", reason: "second-factor-failed" },
      ]);
    }),
  );

  it.effect("reports an unknown magic-link token unkeyed", () =>
    Effect.gen(function* () {
      const seen: Array<AuthenticationFailure> = [];
      yield* Effect.gen(function* () {
        const magicLink = yield* MagicLinkService;
        yield* Effect.flip(magicLink.verify("guess"));
      }).pipe(Effect.provide(passwordless(withSpy(seen))));
      expect(seen).toEqual([{ method: "magic-link", reason: "invalid-credentials" }]);
    }),
  );

  it.effect("keeps the flow's own error when the hook fails", () =>
    Effect.gen(function* () {
      const failingHook = makePlugin({
        afterAuthenticationFailure: Hooks.tap(() =>
          Effect.fail(new Errors.AuthError({ message: "the audit sink is down" })),
        ),
      });
      const error = yield* Effect.gen(function* () {
        yield* signUpAda();
        const emailPassword = yield* EmailPasswordService;
        return yield* Effect.flip(emailPassword.signIn({ email, password: "wrong password" }));
      }).pipe(Effect.provide(services(failingHook)));
      expect(error).toBeInstanceOf(Errors.InvalidCredentialsError);
    }),
  );
});
