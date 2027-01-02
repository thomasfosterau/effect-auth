/**
 * The services the HTTP handler requires, in one layer: sessions, users,
 * email and password sign-up and sign-in, email verification and password
 * reset. Every optional feature is a layer merged beside it.
 *
 * @module services
 */
import type * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";
import { type AuthLifecycleConfig, AuthLifecycleService } from "./AuthLifecycle.ts";
import { emailCallbacks, type EmailMessage, EmailSender } from "./Delivery.ts";
import { EmailPasswordService, type EmailPasswordConfig } from "./email/EmailPassword.ts";
import {
  type EmailVerificationConfig,
  EmailVerificationService,
} from "./email/EmailVerification.ts";
import { Hooks } from "./Hooks.ts";
import { IdentifierStore } from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import type { PasswordPolicyOptions } from "./password/PasswordPolicy.ts";
import { type PasswordResetConfig, PasswordResetService } from "./password/PasswordReset.ts";
import { RateLimiter } from "./RateLimit.ts";
import { RootSecret, type RootSecretError } from "./RootSecret.ts";
import { SessionService } from "./SessionService.ts";
import type { SessionConfig } from "./Types.ts";
import { UserService } from "./User.ts";

/**
 * Session lifetimes by what a session can reach.
 *
 * - `consumer`: 30 days, or 7 days idle. A typical consumer application.
 * - `sensitive`: 24 hours, or 1 hour idle. Health records, payments or an
 *   admin console (NIST SP 800-63B-4 at AAL2).
 *
 * @since 0.23.0
 * @category models
 */
export type SessionLifetime = "consumer" | "sensitive";

const lifetimes = {
  consumer: { activePeriod: "30 days", idlePeriod: "7 days" },
  sensitive: { activePeriod: "24 hours", idlePeriod: "1 hour" },
} as const;

/**
 * Configuration for {@link layer}.
 *
 * @since 0.23.0
 * @category models
 */
export interface ServicesConfig<EHooks = never, RHooks = never, EHasher = never, RHasher = never> {
  /** How long a session lasts: a {@link SessionLifetime}, or your own. It has no default, because the right value depends on the application. */
  readonly sessions: SessionLifetime | SessionConfig;
  /**
   * The absolute `http` or `https` URLs of your pages that the emails link
   * to. Each message's `params.url` is its page with the token in the `token`
   * query parameter; `params.token` stays beside it.
   */
  readonly links: {
    /** The page that redeems an email verification (`POST /email-verifications/redemptions`). */
    readonly verifyEmail: string;
    /** The page that sets a new password (`POST /password-resets/redemptions`). */
    readonly resetPassword: string;
  };
  /**
   * Sign-up and sign-in with a password. `requireEmailVerification` belongs
   * here, and the password policy, which password resets follow too.
   */
  readonly emailPassword?: EmailPasswordConfig;
  readonly emailVerification?: Omit<EmailVerificationConfig, "sendEmail">;
  readonly passwordReset?: Omit<
    PasswordResetConfig,
    "sendResetPassword" | keyof PasswordPolicyOptions
  >;
  readonly lifecycle?: Omit<AuthLifecycleConfig, "requireEmailVerification">;
  /** Plugins and other hooks. Default `Hooks.Default`. */
  readonly hooks?: Layer.Layer<Hooks, EHooks, RHooks>;
  /** Default `PasswordHasher.layer()`: PBKDF2, which runs on every platform. */
  readonly passwordHasher?: Layer.Layer<PasswordHasher, EHasher, RHasher>;
  /** Default `RootSecret.layerConfig`: `AUTH_SECRET` from the environment. */
  readonly rootSecret?: Layer.Layer<RootSecret, RootSecretError | Config.ConfigError>;
}

/**
 * {@link ServicesConfig.links} holds something other than an absolute `http`
 * or `https` URL.
 *
 * @since 0.23.0
 * @category errors
 */
export class ServicesLinkError extends Schema.TaggedError<
  ServicesLinkError,
  { readonly brand: unique symbol }
>()("ServicesLinkError", {
  message: Schema.String,
  /** Which of the links. */
  link: Schema.Literals(["verifyEmail", "resetPassword"]),
}) {}

const parseLink = (
  link: "verifyEmail" | "resetPassword",
  value: string,
): Effect.Effect<URL, ServicesLinkError> =>
  Option.liftThrowable((text: string) => new URL(text))(value).pipe(
    Option.filter(({ protocol }) => protocol === "https:" || protocol === "http:"),
    Effect.fromOption(
      () =>
        new ServicesLinkError({
          message: `links.${link} is not an absolute http or https URL`,
          link,
        }),
    ),
  );

const withToken = (page: URL, token: string): string => {
  const url = new URL(page);
  url.searchParams.set("token", token);
  return url.toString();
};

/** `sender`, adding `params.url` to the messages `links` has a page for. */
const withLinks = (
  sender: typeof EmailSender.Service,
  links: { readonly verifyEmail: URL; readonly resetPassword: URL },
): typeof EmailSender.Service => {
  const pageOf = (purpose: EmailMessage["purpose"]) =>
    Match.value(purpose).pipe(
      Match.when("email-verification", () => links.verifyEmail),
      Match.when("password-reset", () => links.resetPassword),
      Match.option,
    );
  return {
    send: (message) => {
      const { token } = message.params;
      const page = pageOf(message.purpose);
      return sender.send(
        token === undefined || Option.isNone(page)
          ? message
          : { ...message, params: { ...message.params, url: withToken(page.value, token) } },
      );
    },
  };
};

/** The three services whose emails go through the ambient `EmailSender`. */
const emailServices = <EHooks, RHooks, EHasher, RHasher>(
  config: ServicesConfig<EHooks, RHooks, EHasher, RHasher>,
) =>
  Layer.unwrap(
    Effect.gen(function* () {
      const links = yield* Effect.all(
        {
          verifyEmail: parseLink("verifyEmail", config.links.verifyEmail),
          resetPassword: parseLink("resetPassword", config.links.resetPassword),
        },
        { concurrency: 1 },
      );
      const send = emailCallbacks(withLinks(yield* EmailSender, links), yield* IdentifierStore);
      const emailPassword = config.emailPassword ?? {};
      const signIn = Layer.mergeAll(
        EmailPasswordService.layer(emailPassword),
        EmailVerificationService.layer({
          ...config.emailVerification,
          sendEmail: send.sendVerificationEmail,
        }),
        PasswordResetService.layer({
          ...config.passwordReset,
          // One policy, so a reset never sets a password sign-up would refuse.
          ...Struct.pick(emailPassword, [
            "minPasswordLength",
            "maxPasswordLength",
            "rejectSurroundingWhitespace",
          ]),
          sendResetPassword: send.sendResetPassword,
        }),
      );

      return AuthLifecycleService.layer({
        sendExistingAccountNotice: send.sendExistingAccountNotice,
        ...config.lifecycle,
      }).pipe(Layer.provideMerge(signIn));
    }),
  );

/**
 * The services `Http.make` requires, with the `RateLimiter` its default
 * limits need and the `RootSecret`. Provide it the stores and an
 * `EmailSender`.
 *
 * Keep the stores in the result with `Layer.provideMerge`, so that a feature
 * merged on top finds them, and so that a password change revokes what each
 * store holds. Add a feature the same way:
 * `OAuthService.layer(...).pipe(Layer.provideMerge(Services.layer(...)))`.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import * as Auth from "@thomasfosterau/effect-auth"
 * import * as Testing from "@thomasfosterau/effect-auth/testing"
 *
 * const AuthLive = Auth.Services.layer({
 *   sessions: "consumer",
 *   links: {
 *     verifyEmail: "https://app.example/verify",
 *     resetPassword: "https://app.example/reset",
 *   },
 *   // Default: `AUTH_SECRET` from the environment.
 *   rootSecret: Testing.testRootSecretLayer,
 * }).pipe(
 *   Layer.provideMerge(Testing.memoryStores), // your database's stores
 *   Layer.provide(Auth.Delivery.EmailSender.logging), // your email provider
 * )
 *
 * const program = Effect.gen(function* () {
 *   const auth = yield* Auth.AuthLifecycle.AuthLifecycleService
 *   const email = "ada@example.com"
 *   const password = "correct horse battery staple"
 *   yield* auth.signUp({ email, password })
 *   return yield* auth.signIn({ email, password })
 * })
 *
 * const { session } = await Effect.runPromise(Effect.provide(program, AuthLive))
 * assert.ok(session)
 * ```
 *
 * @since 0.23.0
 * @category layers
 */
export const layer = <EHooks = never, RHooks = never, EHasher = never, RHasher = never>(
  config: ServicesConfig<EHooks, RHooks, EHasher, RHasher>,
) => {
  const hooks: Layer.Layer<Hooks, EHooks, RHooks> = config.hooks ?? Hooks.Default;
  const hasher: Layer.Layer<PasswordHasher, EHasher, RHasher> =
    config.passwordHasher ?? PasswordHasher.layer();
  const base = Layer.mergeAll(hooks, hasher, RateLimiter.layer()).pipe(
    Layer.provideMerge(config.rootSecret ?? RootSecret.layerConfig),
  );
  const sessions = Layer.mergeAll(
    SessionService.layer(
      Predicate.isString(config.sessions)
        ? { sessionExpiresIn: lifetimes[config.sessions] }
        : config.sessions,
    ),
    UserService.layer(),
  );
  return emailServices(config).pipe(Layer.provideMerge(sessions), Layer.provideMerge(base));
};
