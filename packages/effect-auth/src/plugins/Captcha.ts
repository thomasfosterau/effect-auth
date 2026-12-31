/**
 * Captcha plugin for Turnstile, reCAPTCHA and hCaptcha: verifies the token on
 * sign-up, password sign-in and every code or link send (the `"signUp"`,
 * `"signIn"` and `"sendCode"` endpoints), failing with `CaptchaError`. It also
 * checks `expectedHostname`, `expectedAction` and `minScore`, which reCAPTCHA
 * v3 requires.
 *
 * @module plugins/captcha
 */
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { HttpClientRequest } from "effect/http";
import { ClientIP } from "../ClientIP.ts";
import * as OutboundHttp from "../OutboundHttp.ts";
import type { SignUpInput } from "../email/EmailPassword.ts";
import * as Hooks from "../Hooks.ts";
import { CaptchaError } from "../Errors.ts";

/** The captcha services {@link CaptchaPlugin} can verify tokens with. */
export type CaptchaProvider = "cloudflare-turnstile" | "google-recaptcha" | "hcaptcha";

/**
 * Which auth endpoints the captcha guards: `"signUp"` (`beforeSignUp`),
 * `"signIn"` (`beforeAuthenticate` for the password methods, by email or by
 * username) and `"sendCode"` (`beforeSendCode`: every one-time-code,
 * magic-link and password-reset send).
 */
export type CaptchaEndpoint = "signUp" | "signIn" | "sendCode";

/**
 * A `CaptchaPlugin` configuration that cannot protect anything: reCAPTCHA v3
 * with no `minScore`, or a `minScore` outside 0 to 1. The layer build dies
 * with it, so the app fails to start.
 *
 * @since 0.9.0
 */
export class CaptchaConfigError extends Schema.TaggedError<
  CaptchaConfigError,
  { readonly brand: unique symbol }
>()("CaptchaConfigError", {
  message: Schema.String,
}) {}

/** Whether an attempt is a password sign-in, the attempts a captcha token rides on. */
const isPasswordSignIn = (attempt: Hooks.AuthenticateAttempt): boolean =>
  attempt.method === "email-password" || attempt.method === "username";

const VERIFY_URLS: Record<CaptchaProvider, string> = {
  "cloudflare-turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
  "google-recaptcha": "https://www.google.com/recaptcha/api/siteverify",
  hcaptcha: "https://hcaptcha.com/siteverify",
};

/** Configuration for {@link CaptchaPlugin}. */
export interface CaptchaConfig {
  readonly provider: CaptchaProvider;
  readonly secretKey: Redacted.Redacted;
  /** Endpoints to guard. Default `["signUp", "signIn", "sendCode"]`. */
  readonly endpoints?: readonly CaptchaEndpoint[];
  /**
   * The reCAPTCHA version the site key is for (`provider: "google-recaptcha"`
   * only). Version `3` requires {@link minScore}. Default `2`.
   */
  readonly recaptchaVersion?: 2 | 3;
  /**
   * The lowest `score` (0 to 1) a token may carry. A token whose answer has
   * no numeric `score` is refused. Required for reCAPTCHA v3; for hCaptcha
   * it needs an Enterprise account, which returns a score.
   */
  readonly minScore?: number;
  /**
   * The hostname (or hostnames) the token must have been solved on: the
   * answer's `hostname`. Set it when other sites share the site key.
   */
  readonly expectedHostname?: string | ReadonlyArray<string>;
  /**
   * The action the token must have been minted for: the answer's `action`
   * (Turnstile's `action`, reCAPTCHA v3's `action`). One string for every
   * guarded endpoint, or one per endpoint; an endpoint with none is not
   * checked.
   */
  readonly expectedAction?: string | Partial<Record<CaptchaEndpoint, string>>;
}

/** Why `config` cannot protect anything, or `None` when it can. */
const configProblem = (config: CaptchaConfig): Option.Option<string> => {
  if (
    config.minScore !== undefined &&
    !(Number.isFinite(config.minScore) && config.minScore >= 0 && config.minScore <= 1)
  ) {
    return Option.some(
      `CaptchaPlugin: minScore must be a number from 0 to 1, got ${String(config.minScore)}`,
    );
  }
  if (
    config.provider === "google-recaptcha" &&
    config.recaptchaVersion === 3 &&
    config.minScore === undefined
  ) {
    return Option.some(
      "CaptchaPlugin: reCAPTCHA v3 answers success: true for every genuine token, bots included, " +
        "so it needs a minScore (for example 0.5) to refuse anything",
    );
  }
  return Option.none();
};

/** The action `endpoint`'s tokens must carry, if one is configured. */
const actionFor = (config: CaptchaConfig, endpoint: CaptchaEndpoint): Option.Option<string> =>
  Predicate.isString(config.expectedAction)
    ? Option.some(config.expectedAction)
    : Option.fromUndefinedOr(config.expectedAction?.[endpoint]);

/**
 * The siteverify answer fields the checks read. Every provider answers
 * `success`; `hostname`, `action` and `score` are there when the provider
 * and the key type carry them. Other fields are ignored.
 */
const SiteverifyAnswer = Schema.Struct({
  success: Schema.Boolean,
  hostname: Schema.optional(Schema.String),
  action: Schema.optional(Schema.String),
  score: Schema.optional(Schema.Finite),
});

const decodeAnswer = Schema.decodeUnknownEffect(SiteverifyAnswer);

/**
 * Whether a decoded siteverify answer passes every configured check:
 * `success`, then the hostname, the action and the score. A `score` with no
 * `minScore` to judge it fails, since it means a score-based token
 * (reCAPTCHA v3) whose `success` alone proves nothing.
 */
const accepts = (
  config: CaptchaConfig,
  endpoint: CaptchaEndpoint,
  answer: typeof SiteverifyAnswer.Type,
): boolean => {
  if (!answer.success) return false;
  if (config.expectedHostname !== undefined) {
    const hostnames = Array.ensure(config.expectedHostname);
    if (answer.hostname === undefined || !Array.contains(hostnames, answer.hostname)) return false;
  }
  const action = actionFor(config, endpoint);
  if (Option.isSome(action) && answer.action !== action.value) return false;
  return config.minScore === undefined
    ? answer.score === undefined
    : answer.score !== undefined && answer.score >= config.minScore;
};

/**
 * Build the captcha plugin. The resulting layer is
 * `Layer<Hooks, never, Hooks | HttpClient>` — provide `FetchHttpClient.layer`
 * (or a stub) to satisfy the client. Its build dies with
 * {@link CaptchaConfigError} for a configuration that cannot protect anything.
 */
export const CaptchaPlugin = (config: CaptchaConfig) => {
  const endpoints: readonly CaptchaEndpoint[] = config.endpoints ?? [
    "signUp",
    "signIn",
    "sendCode",
  ];
  const url = VERIFY_URLS[config.provider];

  return Hooks.makePlugin(
    Effect.gen(function* () {
      const problem = configProblem(config);
      if (Option.isSome(problem)) {
        return yield* Effect.die(new CaptchaConfigError({ message: problem.value }));
      }
      const outbound = yield* OutboundHttp.resolve();

      const verify = (
        endpoint: CaptchaEndpoint,
        token?: string,
      ): Effect.Effect<void, CaptchaError> =>
        Effect.gen(function* () {
          if (token === undefined || token === "") {
            return yield* new CaptchaError({ message: "Captcha verification failed" });
          }
          const remoteip = Option.getOrUndefined(
            Option.flatMap(yield* Effect.serviceOption(ClientIP), (resolved) => resolved.ip),
          );
          const passed = yield* OutboundHttp.send(
            outbound.client,
            HttpClientRequest.post(url).pipe(
              HttpClientRequest.bodyUrlParams({
                secret: Redacted.value(config.secretKey),
                response: token,
                ...(remoteip !== undefined && { remoteip }),
              }),
            ),
            outbound.limits,
          ).pipe(
            Effect.flatMap((response) => OutboundHttp.parseJson(response.body)),
            // An answer that does not decode fails, like any other failure.
            Effect.flatMap(decodeAnswer),
            Effect.map((answer) => accepts(config, endpoint, answer)),
            Effect.orElseSucceed(() => false),
          );
          if (!passed) {
            return yield* new CaptchaError({ message: "Captcha verification failed" });
          }
          return yield* Effect.void;
        });

      const impls: Hooks.PluginImpls = {
        ...(Array.contains(endpoints, "signUp") && {
          beforeSignUp: (input: SignUpInput) =>
            verify("signUp", input.captchaToken).pipe(Effect.as(input)),
        }),
        ...(Array.contains(endpoints, "signIn") && {
          beforeAuthenticate: (attempt: Hooks.AuthenticateAttempt) =>
            isPasswordSignIn(attempt)
              ? verify("signIn", attempt.captchaToken).pipe(Effect.as(attempt))
              : Effect.succeed(attempt),
        }),
        ...(Array.contains(endpoints, "sendCode") && {
          beforeSendCode: (attempt: Hooks.SendCodeAttempt) =>
            verify("sendCode", attempt.captchaToken).pipe(Effect.as(attempt)),
        }),
      };
      return impls;
    }),
  );
};
