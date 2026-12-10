/**
 * Have I Been Pwned plugin: refuses a new password found in Pwned Passwords on
 * sign-up, reset, change and set, sending only the first five hex digits of its
 * SHA-1, with padding. When the API cannot answer, the password is allowed
 * unless `failClosed: true`. With `checkOnSignIn` it also re-checks a password
 * at sign-in, once it has checked out, and marks or refuses a breached one.
 *
 * @module plugins/hibp
 */
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as DateTime from "effect/DateTime";
import { Digest } from "effect/crypto";
import { Hex } from "effect/encoding";
import { HttpClientRequest } from "effect/http";
import * as OutboundHttp from "../OutboundHttp.ts";
import type { SignUpInput } from "../email/EmailPassword.ts";
import * as Hooks from "../Hooks.ts";
import { AuthError, PwnedPasswordError } from "../Errors.ts";
import { PASSWORD_COMPROMISED_ATTRIBUTE, UserServiceStore } from "../User.ts";
import type { PasswordResetResult } from "./PasswordReset.ts";

/**
 * A {@link HibpConfig} the plugin cannot honour: `checkOnSignIn: "mark"`
 * without a `UserServiceStore` to write the mark through. The layer build dies
 * with it.
 *
 * @since 0.13.0
 * @category errors
 */
export class HibpConfigError extends Schema.TaggedError<
  HibpConfigError,
  { readonly brand: unique symbol }
>()("HibpConfigError", {
  message: Schema.String,
}) {}

/** Configuration for {@link HaveIBeenPwnedPlugin}. */
export interface HibpConfig {
  /** Reject when the breach count is at least this. Default 1. */
  readonly threshold?: number;
  /**
   * Reject (rather than allow) when the API cannot answer: a network error, a
   * non-2xx status, or no answer within `timeout`. Default false.
   */
  readonly failClosed?: boolean;
  /** How long to wait for the API before treating it as unavailable. Default 5 seconds. */
  readonly timeout?: Duration.Input;
  /**
   * Re-check the password at sign-in (email and password, username), after
   * it has checked out and before the second factor and the session, so it
   * costs one range query per successful sign-in and none per failed
   * attempt. Default `false`.
   *
   * - `"mark"`: sign the user in, and set the user attribute
   *   `passwordCompromised: true` (`PASSWORD_COMPROMISED_ATTRIBUTE`, hidden
   *   from clients) so the application can force a change; a clean check, a
   *   password reset and a password change that passes this plugin clear it.
   *   Needs a `UserServiceStore`, or the layer build dies with
   *   {@link HibpConfigError}.
   * - `"refuse"`: fail the sign-in with `PwnedPasswordError`, so the user must
   *   reset the password.
   *
   * A sign-in is never blocked because the API cannot answer, whatever
   * `failClosed` says.
   *
   * @since 0.13.0
   */
  readonly checkOnSignIn?: false | "mark" | "refuse";
}

const RANGE_URL = "https://api.pwnedpasswords.com/range";

/**
 * Build the HIBP plugin. The resulting layer is
 * `Layer<Hooks, never, Hooks | HttpClient | Digest.Digest>` — provide
 * `FetchHttpClient.layer` (or a stub) and a `Digest.Digest` layer to satisfy
 * the dependencies.
 */
export const HaveIBeenPwnedPlugin = (config: HibpConfig = {}) => {
  const threshold = config.threshold ?? 1;
  const failClosed = config.failClosed ?? false;
  const timeout = config.timeout ?? Duration.seconds(5);
  const checkOnSignIn = config.checkOnSignIn ?? false;

  return Hooks.makePlugin(
    Effect.gen(function* () {
      const outbound = yield* OutboundHttp.resolve();
      const digest = yield* Digest.Digest;
      const users = yield* Effect.serviceOption(UserServiceStore);
      if (checkOnSignIn === "mark" && Option.isNone(users)) {
        return yield* Effect.die(
          new HibpConfigError({
            message: 'checkOnSignIn: "mark" needs a UserServiceStore to write the mark through',
          }),
        );
      }

      const sha1Upper = (password: string): Effect.Effect<string> =>
        digest
          .digest(Digest.sha1, new TextEncoder().encode(password))
          .pipe(Effect.map((bytes) => Hex.encode(bytes).toUpperCase()));

      // `None` when the API could not answer.
      const lookup = (password: string): Effect.Effect<Option.Option<number>> =>
        Effect.gen(function* () {
          const hash = yield* sha1Upper(password);
          const prefix = hash.slice(0, 5);
          const suffix = hash.slice(5);
          const request = HttpClientRequest.get(`${RANGE_URL}/${prefix}`).pipe(
            HttpClientRequest.setHeader("Add-Padding", "true"),
          );
          return yield* OutboundHttp.send(outbound.client, request, outbound.limits).pipe(
            // A 429, a 5xx or a challenge page has no suffix lines: read as
            // a count of 0 it would allow every password.
            Effect.filterOrFail(OutboundHttp.isOk),
            Effect.map((response) => response.body),
            Effect.timeout(timeout),
            Effect.map((body) =>
              Arr.findFirst(body.split("\n"), (line) => {
                const [suf, count] = line.trim().split(":");
                return suf === suffix ? Option.some(Number(count) || 0) : Option.none();
              }).pipe(Option.getOrElse(() => 0)),
            ),
            Effect.option,
          );
        });

      const breachCount = (password: string): Effect.Effect<number, AuthError> =>
        lookup(password).pipe(
          Effect.flatMap(
            Option.match({
              onNone: () =>
                failClosed
                  ? Effect.fail(new AuthError({ message: "Password breach check is unavailable" }))
                  : Effect.succeed(0),
              onSome: Effect.succeed,
            }),
          ),
        );

      const setMark = (userId: string, compromised: boolean): Effect.Effect<void> =>
        Option.match(users, {
          onNone: () => Effect.void,
          onSome: (store) =>
            DateTime.nowAsDate.pipe(
              Effect.flatMap((updatedAt) =>
                store.updateAttributes(
                  userId,
                  compromised
                    ? { set: { [PASSWORD_COMPROMISED_ATTRIBUTE]: true }, updatedAt }
                    : { remove: [PASSWORD_COMPROMISED_ATTRIBUTE], updatedAt },
                ),
              ),
              Effect.asVoid,
              // The mark is advice to the application: a failed write never
              // fails the flow, and the next sign-in's check writes it again.
              Effect.ignore({ log: "Error" }),
            ),
        });

      const onSignIn = (
        args: Hooks.PasswordVerifiedArgs,
      ): Effect.Effect<Hooks.PasswordVerifiedArgs, PwnedPasswordError> =>
        Effect.gen(function* () {
          // An unanswered lookup never blocks a sign-in and changes no mark.
          const count = yield* lookup(args.password);
          if (Option.isNone(count)) return args;
          const breached = count.value >= threshold;
          if (breached && checkOnSignIn === "refuse") {
            return yield* new PwnedPasswordError({
              message: "This password has appeared in a data breach; reset it to sign in",
            });
          }
          yield* setMark(args.userId, breached);
          return args;
        });

      const check = (password: string): Effect.Effect<void, AuthError | PwnedPasswordError> =>
        Effect.gen(function* () {
          const count = yield* breachCount(password);
          if (count >= threshold) {
            return yield* new PwnedPasswordError({
              message: "This password has appeared in a data breach; please choose another",
            });
          }
          return yield* Effect.void;
        });

      const clearsMark = checkOnSignIn === "mark";

      return {
        beforeSignUp: (input: SignUpInput) => check(input.password).pipe(Effect.as(input)),
        beforeResetPassword: (args: Hooks.ResetPasswordArgs) =>
          check(args.newPassword).pipe(Effect.as(args)),
        beforeChangePassword: (args: Hooks.ChangePasswordArgs) =>
          check(args.newPassword).pipe(Effect.as(args)),
        beforeSetPassword: (args: Hooks.SetPasswordArgs) =>
          check(args.newPassword).pipe(Effect.as(args)),
        ...(clearsMark && {
          afterResetPassword: (result: PasswordResetResult) =>
            setMark(result.userId, false).pipe(Effect.as(result)),
          afterChangePassword: (event: Hooks.PasswordChangeEvent) =>
            setMark(event.userId, false).pipe(Effect.as(event)),
        }),
        ...(checkOnSignIn !== false && { afterPasswordVerified: onSignIn }),
      };
    }),
  );
};
