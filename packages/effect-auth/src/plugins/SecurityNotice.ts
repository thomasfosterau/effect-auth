/**
 * Security notices: email the account's verified addresses when its password
 * is reset or changed, a second factor is added, removed or regenerated, or a
 * correct password is followed by a wrong second-factor code.
 *
 * @module plugins/security-notice
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import { EmailSender, type SecurityNoticeKind } from "../Delivery.ts";
import * as DeliveryScheduler from "../DeliveryScheduler.ts";
import * as Hooks from "../Hooks.ts";
import { IdentifierStore } from "../Identifier.ts";
import type { PasswordResetResult } from "../password/PasswordReset.ts";

/** Configuration for {@link SecurityNoticePlugin}. */
export interface SecurityNoticeConfig {
  /** Which notices to send; every kind is on unless set to `false`. */
  readonly notices?: { readonly [Kind in SecurityNoticeKind]?: boolean };
  /**
   * The application's own page for reviewing sessions and security settings,
   * sent as the message's `url`. Never a link that carries a token.
   */
  readonly reviewUrl?: string;
  /**
   * The least time between two `second-factor-failed` notices to one user,
   * so wrong codes cannot flood the mailbox. Kept in this process's memory,
   * per layer build. Default one hour.
   */
  readonly secondFactorFailureCooldown?: Duration.Input;
}

/**
 * Sends a short email, through the {@link EmailSender} and off the response
 * path (`DeliveryScheduler`, like every detached send), to each verified
 * email address of the account concerned:
 *
 * | Hook                       | Purpose                                  |
 * | -------------------------- | ---------------------------------------- |
 * | `afterResetPassword`       | `security-notice:password-reset`         |
 * | `afterChangePassword`      | `security-notice:password-changed`       |
 * | `afterMultiFactorChange`   | `security-notice:multi-factor-changed`   |
 * | `afterSecondFactorFailure` | `security-notice:second-factor-failed`   |
 *
 * A notice goes only to the addresses of the account that changed, never to
 * an address a caller named, so it reveals nothing about whether another
 * address has an account; an unverified address gets none, since it may not
 * be the owner's. The message's `params` carry no token or link beyond
 * `reviewUrl` (`kind` and `change` for a factor change, `method` for a failed
 * second factor, `firstPassword` for a password change). A failed send goes
 * to `afterDeliveryFailure` and never to the operation.
 *
 * `Layer<Hooks, never, Hooks | EmailSender | IdentifierStore>`.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import { EmailSender, type EmailMessage } from "@thomasfosterau/effect-auth/Delivery"
 * import { DeliveryScheduler } from "@thomasfosterau/effect-auth/DeliveryScheduler"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { IdentifierStore, memoryIdentifierStore } from "@thomasfosterau/effect-auth/Identifier"
 * import { SecurityNoticePlugin } from "@thomasfosterau/effect-auth/Plugins"
 * import * as DateTime from "effect/DateTime"
 *
 * const sent: Array<EmailMessage> = []
 * const identifiers = memoryIdentifierStore()
 * const now = DateTime.nowUnsafe()
 * await Effect.runPromise(
 *   identifiers.create({
 *     id: "i-1", userId: "u-1", type: "email", value: "ada@example.com",
 *     verified: true, verifiedAt: now, createdAt: now,
 *   }),
 * )
 *
 * const layer = SecurityNoticePlugin({ reviewUrl: "https://example.com/security" }).pipe(
 *   Layer.provide(Hooks.Default),
 *   Layer.provide(Layer.succeed(IdentifierStore, identifiers)),
 *   Layer.provide(Layer.succeed(EmailSender, { send: (m) => Effect.sync(() => void sent.push(m)) })),
 * )
 *
 * await Effect.runPromise(
 *   Effect.gen(function* () {
 *     const hooks = yield* Hooks
 *     yield* hooks.afterChangePassword({ userId: "u-1", firstPassword: false })
 *   }).pipe(
 *     Effect.provide(layer),
 *     // Run the detached send inline, so it has finished here.
 *     Effect.provideService(DeliveryScheduler, { schedule: (task) => task }),
 *   ),
 * )
 * assert.equal(sent[0]?.to, "ada@example.com")
 * assert.equal(sent[0]?.purpose, "security-notice:password-changed")
 * ```
 *
 * @since 0.13.0
 */
export const SecurityNoticePlugin = (config: SecurityNoticeConfig = {}) =>
  Hooks.makePlugin(
    Effect.gen(function* () {
      const sender = yield* EmailSender;
      const identifiers = yield* IdentifierStore;
      const detached = yield* DeliveryScheduler.makeDetachedSend;
      const cooldownMs = Duration.toMillis(
        Duration.fromInputUnsafe(config.secondFactorFailureCooldown ?? Duration.hours(1)),
      );
      const lastFailureNotice = MutableHashMap.empty<string, number>();
      const enabled = (kind: SecurityNoticeKind): boolean => config.notices?.[kind] !== false;
      const review = config.reviewUrl === undefined ? {} : { url: config.reviewUrl };

      /** Every verified email address the user holds. */
      const verifiedEmails = (userId: string) =>
        Effect.map(identifiers.listByUser(userId), (held) =>
          Array.map(
            Array.filter(held, (identifier) => identifier.type === "email" && identifier.verified),
            (identifier) => identifier.value,
          ),
        );

      const notify = (
        kind: SecurityNoticeKind,
        userId: string,
        params: Readonly<Record<string, string>>,
      ): Effect.Effect<void, Hooks.HookError> => {
        if (!enabled(kind)) return Effect.void;
        const purpose = `security-notice:${kind}` as const;
        return Effect.flatMap(verifiedEmails(userId), (addresses) =>
          Effect.forEach(
            addresses,
            (to) =>
              detached(purpose, sender.send({ to, purpose, params: { ...params, ...review } })),
            { concurrency: 1, discard: true },
          ),
        );
      };

      /** Whether a failure notice may go to `userId` now, recording it if so. */
      const failureNoticeDue = (userId: string) =>
        Effect.map(Clock.currentTimeMillis, (now) => {
          const last = MutableHashMap.get(lastFailureNotice, userId);
          if (Option.isSome(last) && now - last.value < cooldownMs) return false;
          MutableHashMap.set(lastFailureNotice, userId, now);
          return true;
        });

      return {
        afterResetPassword: Hooks.Hooks.tap((result: PasswordResetResult) =>
          notify("password-reset", result.userId, {}),
        ),
        afterChangePassword: Hooks.Hooks.tap((event: Hooks.PasswordChangeEvent) =>
          notify("password-changed", event.userId, {
            firstPassword: String(event.firstPassword),
          }),
        ),
        afterMultiFactorChange: Hooks.Hooks.tap((event: Hooks.MultiFactorChangeEvent) =>
          notify("multi-factor-changed", event.userId, {
            kind: event.kind,
            change: event.change,
          }),
        ),
        afterSecondFactorFailure: Hooks.Hooks.tap((event: Hooks.SecondFactorFailureEvent) =>
          enabled("second-factor-failed")
            ? Effect.flatMap(failureNoticeDue(event.userId), (due) =>
                due
                  ? notify("second-factor-failed", event.userId, { method: event.method })
                  : Effect.void,
              )
            : Effect.void,
        ),
      } satisfies Hooks.PluginImpls;
    }),
    { isolateTaps: true },
  );
