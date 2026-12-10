/**
 * Disable accounts nobody has used for a while (ISM-1404 and ISM-1648, SP
 * 800-53 AC-2(3)): a sweep over {@link AccountActivityStore} that bans every
 * user in good standing whose last sign-in, or creation, is older than the
 * configured period, and revokes what they hold, as `AdminService.banUser`
 * does. Run it on a `Schedule` with {@link AccountHygieneService.layerScheduled}.
 *
 * @since 0.13.0
 * @module account-hygiene
 */
import * as Arr from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Schedule from "effect/Schedule";
import * as Schema from "effect/Schema";
import { decodeMillis, describeDuration } from "./Lifetime.ts";
import { AccountActivityStore } from "./AccountActivityStore.ts";
import * as Errors from "./Errors.ts";
import { evictionStores, revokeStandingAccess } from "./Eviction.ts";
import { SessionService } from "./SessionService.ts";
import type * as Types from "./Types.ts";
import { BAN_ATTRIBUTES, UserServiceStore } from "./User.ts";
import { isInGoodStanding } from "./UserStanding.ts";

export { AccountActivityStore };

/**
 * The ban reason the sweep records.
 *
 * @since 0.13.0
 * @category constants
 */
export const IDLE_BAN_REASON = "Inactive account";

/**
 * An {@link AccountHygieneConfig} value the layer cannot run with.
 *
 * @since 0.13.0
 * @category errors
 */
export class AccountHygieneConfigError extends Schema.TaggedError<
  AccountHygieneConfigError,
  { readonly brand: unique symbol }
>()("AccountHygieneConfigError", { message: Schema.String }) {}

/**
 * {@link AccountHygieneService} configuration.
 *
 * @since 0.13.0
 * @category models
 */
export interface AccountHygieneConfig {
  /**
   * How long an account may go without a sign-in before the sweep acts on it
   * (`"45 days"`; a number is milliseconds; ISM-1404 and ISM-1648 ask for 45
   * days). A value that is not finite and positive fails the layer at build.
   */
  readonly idlePeriod: Duration.Input;
  /**
   * `"disable"` (the default) bans each idle account with
   * {@link IDLE_BAN_REASON} and revokes its sessions, API keys, OIDC tokens
   * and consents and pending grants; an administrator lifts it with
   * `AdminService.unbanUser`. `"report"` changes nothing and only answers the
   * accounts it would disable.
   */
  readonly action?: "disable" | "report";
  /** Users read per page (default 100). */
  readonly batchSize?: number;
  /** Accounts the sweep never acts on, such as a break-glass administrator. */
  readonly exempt?: (user: Types.User) => boolean;
}

/**
 * What one sweep found: the idle accounts it disabled, or under
 * `action: "report"` would have.
 *
 * @since 0.13.0
 * @category models
 */
export interface SweepResult {
  readonly idle: ReadonlyArray<string>;
  readonly disabled: boolean;
}

/**
 * The idle-account sweep.
 *
 * @since 0.13.0
 * @category services
 */
export class AccountHygieneService extends Context.Service<
  AccountHygieneService,
  {
    /**
     * Page through every account idle past `idlePeriod` and act on each one
     * in good standing and not exempt. An account that signed in after the
     * page was read is left alone. A failure part-way leaves the accounts
     * already acted on, and the next sweep finishes the rest.
     */
    readonly sweep: Effect.Effect<SweepResult, Errors.AuthError>;
  }
>()("@effect-auth/AccountHygieneService") {
  static readonly make = (config: AccountHygieneConfig) => make(config);

  static readonly layer = (
    config: AccountHygieneConfig,
  ): Layer.Layer<
    AccountHygieneService,
    never,
    AccountActivityStore | UserServiceStore | SessionService
  > => Layer.effect(AccountHygieneService, make(config));

  /**
   * {@link AccountHygieneService.layer}, with its `sweep` repeated on
   * `schedule` for as long as the layer's scope lives. A sweep that fails is
   * logged, and the next one runs on time.
   */
  static readonly layerScheduled = <Out>(
    config: AccountHygieneConfig,
    schedule: Schedule.Schedule<Out>,
  ): Layer.Layer<
    AccountHygieneService,
    never,
    AccountActivityStore | UserServiceStore | SessionService
  > =>
    Layer.effect(
      AccountHygieneService,
      Effect.gen(function* () {
        const service = yield* make(config);
        yield* service.sweep.pipe(
          Effect.catch((error) => Effect.logWarning("[effect-auth] account sweep failed", error)),
          Effect.repeat(schedule),
          Effect.forkScoped,
        );
        return service;
      }),
    );
}

const make = (
  config: AccountHygieneConfig,
): Effect.Effect<
  typeof AccountHygieneService.Service,
  never,
  AccountActivityStore | UserServiceStore | SessionService
> =>
  Effect.gen(function* () {
    const decodedIdlePeriod = decodeMillis(config.idlePeriod).pipe(Option.filter((ms) => ms > 0));
    if (Option.isNone(decodedIdlePeriod)) {
      return yield* Effect.die(
        new AccountHygieneConfigError({
          message: `AccountHygieneConfig.idlePeriod must be a finite, positive duration (got ${describeDuration(config.idlePeriod)})`,
        }),
      );
    }
    const idlePeriod = decodedIdlePeriod.value;
    const batchSize = config.batchSize ?? 100;
    if (!(Number.isSafeInteger(batchSize) && batchSize > 0)) {
      return yield* Effect.die(
        new AccountHygieneConfigError({
          message: `AccountHygieneConfig.batchSize must be a positive integer (got ${String(batchSize)})`,
        }),
      );
    }
    const disable = (config.action ?? "disable") === "disable";
    const activity = yield* AccountActivityStore;
    const users = yield* UserServiceStore;
    const sessions = yield* SessionService;
    const eviction = yield* evictionStores;

    /** Whether the sweep acts on `userId`, read again just before it does. */
    const actsOn = (userId: string, before: number) =>
      Effect.gen(function* () {
        const user = yield* users.get(userId);
        if (Option.isNone(user)) return false;
        if (config.exempt?.(user.value) === true) return false;
        if (!(yield* isInGoodStanding(user.value))) return false;
        const last = yield* activity.lastSignIn(userId);
        const used = Option.getOrElse(last, () => user.value.createdAt).getTime();
        return used < before;
      });

    const disableAccount = (userId: string) =>
      Effect.gen(function* () {
        yield* users.updateAttributes(userId, {
          remove: BAN_ATTRIBUTES,
          set: { banned: true, banReason: IDLE_BAN_REASON },
          updatedAt: yield* DateTime.nowAsDate,
        });
        yield* sessions.invalidateUserSessions(userId);
        yield* revokeStandingAccess(eviction, userId);
      });

    const sweepFrom = (
      before: Date,
      after: Option.Option<string>,
      found: ReadonlyArray<string>,
    ): Effect.Effect<ReadonlyArray<string>, Errors.AuthError> =>
      Effect.gen(function* () {
        const page = yield* activity.listIdle({
          before,
          limit: batchSize,
          ...Option.match(after, { onNone: () => ({}), onSome: (id) => ({ after: id }) }),
        });
        const acted = yield* Effect.filter(
          page,
          (account) => actsOn(account.userId, before.getTime()),
          { concurrency: 1 },
        );
        if (disable) {
          yield* Effect.forEach(acted, (account) => disableAccount(account.userId), {
            concurrency: 1,
            discard: true,
          });
        }
        const next = [...found, ...acted.map((account) => account.userId)];
        const last = Arr.last(page);
        return page.length < batchSize || Option.isNone(last)
          ? next
          : yield* sweepFrom(before, Option.some(last.value.userId), next);
      });

    return {
      sweep: Effect.gen(function* () {
        const before = DateTime.toDateUtc(
          DateTime.subtract(yield* DateTime.now, { milliseconds: idlePeriod }),
        );
        const idle = yield* sweepFrom(before, Option.none(), []);
        if (Arr.isReadonlyArrayNonEmpty(idle)) {
          yield* Effect.logInfo(
            `[effect-auth] account sweep ${disable ? "disabled" : "found"} ${idle.length} idle account(s)`,
          );
        }
        return { idle, disabled: disable };
      }).pipe(Effect.withSpan("AccountHygieneService.sweep")),
    };
  });
