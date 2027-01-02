/**
 * How `Http.make` and `makeAsync` build `services` and refuse a configuration
 * they cannot serve.
 *
 * `make` is synchronous and throws at startup, so an app that builds its
 * handler at module scope (a Worker, a SvelteKit `hooks.server.ts`) fails to
 * start rather than failing every request. Effect has no synchronous layer
 * build that leaves forked fibers on the default scheduler: `Effect.runSync`
 * and `ManagedRuntime.runSync` run every fiber the build forks on microtasks,
 * where a long-lived one starves the event loop, and `ManagedRuntime` builds
 * lazily, on the first request. So `make` runs the build on Effect's default
 * scheduler and flushes the build fiber's own dispatcher on the calling stack
 * (`runSynchronously`).
 *
 * @internal
 */
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Result from "effect/Result";
import * as Scheduler from "effect/Scheduler";
import * as Scope from "effect/Scope";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { isIpv6RateLimitPrefix } from "../ClientIP.ts";
import { RateLimiter } from "../RateLimit.ts";
import { Hooks } from "../Hooks.ts";
import { clientAddressKeyedPlugins } from "../HooksClientAddress.ts";
import { SessionStore } from "../SessionStore.ts";
import { RootSecret } from "../RootSecret.ts";
import { DeviceAuthorizationService, DeviceAuthorizationStore } from "../DeviceAuthorization.ts";
import { ApiKeyService, ApiKeyStore } from "../ApiKey.ts";
import { AccountManagementService } from "../AccountManagement.ts";
import { AccountManagementStore } from "../AccountManagementStore.ts";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { type EvictionStores, storesBuiltWith } from "../Eviction.ts";
import { OneTimeTokenService } from "../OneTimeToken.ts";
import { OneTimeTokenStore } from "../OneTimeTokenStore.ts";
import { PasswordResetService } from "../password/PasswordReset.ts";
import { PasswordResetStore } from "../password/PasswordResetStore.ts";
import { TrustedDeviceService } from "../TrustedDevice.ts";
import { TrustedDeviceStore } from "../TrustedDeviceStore.ts";
import { SIGN_UP_PROTECTED_ATTRIBUTES } from "../User.ts";
import {
  OidcCodeStore,
  OidcConsentStore,
  OidcJwtReplayStore,
  OidcProviderService,
  OidcTokenStore,
} from "../OidcProvider.ts";
import { decodeMillis } from "../Lifetime.ts";
import { SessionConfigError } from "../Errors.ts";
import {
  ClientAddressConfigError,
  RateLimiterConfigError,
  RevocationConfigError,
  ServicesBuildPendingError,
  SignUpAttributesConfigError,
} from "../Errors.ts";
import { ipv6PrefixLength, endpointRules } from "./EndpointRateLimit.ts";
import { type AuthServices, type AuthWebHandlerOptions } from "./HttpServer.ts";

/**
 * The `IPRateLimitPlugin` half of the client-address check: the `Hooks`
 * include a plugin that keys on the client address and there is no
 * `trustedProxy`.
 */
const keyedPluginAddressError = (
  services: Context.Context<never>,
): Option.Option<ClientAddressConfigError> => {
  const hooks = Context.getOption(services, Hooks);
  const keyed = Option.isSome(hooks) ? clientAddressKeyedPlugins(hooks.value) : [];
  if (Array.isReadonlyArrayEmpty(keyed)) return Option.none();
  return Option.some(
    new ClientAddressConfigError({
      message:
        `${keyed.join(", ")} keys its limits on the client address, and a Web Request has none under Http.make or Http.makeAsync. ` +
        "Set trustedProxy (for example ClientIP.cloudflare) to key the limits by the visitor's address.",
    }),
  );
};

/**
 * The dynamic client registration half of the client-address check: the
 * registration limit keys on the `ClientIP` this handler resolves from
 * `trustedProxy`, so registration needs the same address source.
 */
const registrationAddressError = (
  services: Context.Context<never>,
): Option.Option<ClientAddressConfigError> => {
  const oidc = Context.getOption(services, OidcProviderService);
  if (Option.isNone(oidc) || !oidc.value.dynamicRegistration.enabled) return Option.none();
  return Option.some(
    new ClientAddressConfigError({
      message:
        "Dynamic client registration (POST /register) is rate limited per client address, and a Web Request has none under Http.make or Http.makeAsync. " +
        "Set trustedProxy (for example ClientIP.cloudflare) to key the limit by the visitor's address.",
    }),
  );
};

/**
 * The limits configured with no `RateLimiter` in `services`:
 * `ipRateLimit`, dynamic client registration, or the device user-code limit
 * (whenever the device service is present, unless it opted out with
 * `allowMissingRateLimiter`).
 */
const rateLimiterError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<RateLimiterConfigError> => {
  if (Option.isSome(Context.getOption(services, RateLimiter))) return Option.none();
  const oidc = Context.getOption(services, OidcProviderService);
  const device = Context.getOption(services, DeviceAuthorizationService);
  const configured = [
    ...(options.ipRateLimit === false ? [] : ["ipRateLimit (on by default)"]),
    ...(Option.isSome(oidc) && oidc.value.dynamicRegistration.enabled
      ? ["the dynamic client registration limit (POST /register)"]
      : []),
    ...(Option.isSome(device) && device.value.allowMissingRateLimiter !== true
      ? ["the device user-code limit (lookups and decisions)"]
      : []),
  ];
  if (Array.isReadonlyArrayEmpty(configured)) return Option.none();
  return Option.some(
    new RateLimiterConfigError({
      message:
        `${configured.join(", ")} configured with no RateLimiter in services, so the limit could not run. ` +
        "Compose RateLimiter.layer() with its RateLimitStore into services, or remove the limit " +
        "(ipRateLimit: false; for the device user-code limit, DeviceAuthorizationConfig.allowMissingRateLimiter: true).",
    }),
  );
};

/** Why {@link servicesConfigError} refuses `services`. */
export type ServicesConfigError =
  | ClientAddressConfigError
  | RateLimiterConfigError
  | RevocationConfigError
  | SessionConfigError;

/**
 * The build-time check of `make`'s `services`. Returns the error `make`
 * raises, or `None` when the services are consistent with the options:
 *
 * - The `Hooks` include a plugin that keys on the client address
 *   (`IPRateLimitPlugin`), or the OIDC provider enables dynamic client
 *   registration, and there is no `trustedProxy`. A Web `Request` has no
 *   socket address.
 * - A limit is configured with no `RateLimiter` ({@link rateLimiterError}).
 * - Under `strict`, a password change cannot reach a store a mounted service
 *   writes to ({@link revocationError}).
 */
export const servicesConfigError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<ServicesConfigError> =>
  Option.firstSomeOf<ServicesConfigError>([
    options.trustedProxy === undefined ? keyedPluginAddressError(services) : Option.none(),
    options.trustedProxy === undefined ? registrationAddressError(services) : Option.none(),
    rateLimiterError(services, options),
    sessionDpopError(services, options),
    deviceBoundSessionsError(services, options),
    options.strict === true ? revocationError(services) : Option.none(),
  ]);

/** A store a password change sweeps, and the service that writes to it. */
const swept = <S, SS, T, TS>(
  kind: keyof EvictionStores,
  service: Context.Key<S, SS>,
  store: Context.Key<T, TS>,
  name: string,
) => ({
  kind,
  name,
  /** The service is mounted and its store is not in `services`. */
  hidden: (services: Context.Context<never>): boolean =>
    Option.isSome(Context.getOption(services, service)) &&
    Option.isNone(Context.getOption(services, store)),
});

const sweptStores = [
  swept("apiKeys", ApiKeyService, ApiKeyStore, "ApiKeyStore"),
  swept("oidcTokens", OidcProviderService, OidcTokenStore, "OidcTokenStore"),
  swept("oidcConsents", OidcProviderService, OidcConsentStore, "OidcConsentStore"),
  swept("oidcCodes", OidcProviderService, OidcCodeStore, "OidcCodeStore"),
  swept(
    "deviceGrants",
    DeviceAuthorizationService,
    DeviceAuthorizationStore,
    "DeviceAuthorizationStore",
  ),
  swept("oneTimeTokens", OneTimeTokenService, OneTimeTokenStore, "OneTimeTokenStore"),
  swept("passwordResets", PasswordResetService, PasswordResetStore, "PasswordResetStore"),
  swept(
    "accountTokens",
    AccountManagementService,
    AccountManagementStore,
    "AccountManagementStore",
  ),
  swept("trustedDevices", TrustedDeviceService, TrustedDeviceStore, "TrustedDeviceStore"),
];

/**
 * Stores a mounted service writes to that a password change or reset cannot
 * reach: given to that service alone (`Layer.provide`), so neither in
 * `services` nor in what the password services were built with. What they hold
 * would keep working after the change.
 */
const unreachableStores = (services: Context.Context<never>): ReadonlyArray<string> => {
  const passwordServices = Array.getSomes([
    Option.flatMap(Context.getOption(services, EmailPasswordService), storesBuiltWith),
    Option.flatMap(Context.getOption(services, PasswordResetService), storesBuiltWith),
  ]);
  return sweptStores
    .filter(
      ({ kind, hidden }) =>
        hidden(services) && passwordServices.some((built) => built[kind] === undefined),
    )
    .map(({ name }) => name);
};

/** What is wrong with the `services` {@link unreachableStores} finds stores in. */
const revocationError = (
  services: Context.Context<never>,
): Option.Option<RevocationConfigError> => {
  const stores = unreachableStores(services);
  return Array.isReadonlyArrayEmpty(stores)
    ? Option.none()
    : Option.some(
        new RevocationConfigError({
          message:
            `A password change or reset cannot reach ${stores.join(", ")}, so what they hold keeps working after it. ` +
            "Keep them in services (Layer.provideMerge in place of Layer.provide), or provide them to EmailPasswordService and PasswordResetService too.",
          stores,
        }),
      );
};

/** Warn of {@link revocationError} where `strict` does not refuse it. */
export const warnUnreachableStores = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Effect.Effect<void> =>
  options.strict === true
    ? Effect.void
    : Option.match(revocationError(services), {
        onNone: () => Effect.void,
        onSome: (error) => Effect.logWarning(`[effect-auth] ${error.message}`),
      });

/**
 * `deviceBoundSessions` without what it needs in `services`: the root secret
 * its challenges and bound cookies are MACs under, a replay store to spend each
 * proof's challenge in, and the session store a binding is written to.
 */
const deviceBoundSessionsError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<SessionConfigError> => {
  if (options.deviceBoundSessions === undefined || options.deviceBoundSessions === false) {
    return Option.none();
  }
  const missing = Array.getSomes([
    Option.isNone(Context.getOption(services, RootSecret))
      ? Option.some("RootSecret")
      : Option.none<string>(),
    Option.isNone(Context.getOption(services, OidcJwtReplayStore))
      ? Option.some("OidcJwtReplayStore")
      : Option.none<string>(),
    Option.isNone(Context.getOption(services, SessionStore))
      ? Option.some("SessionStore")
      : Option.none<string>(),
  ]);
  return Array.isReadonlyArrayNonEmpty(missing)
    ? Option.some(
        new SessionConfigError({
          message: `deviceBoundSessions needs ${Array.join(missing, ", ")} in services. Compose them into services (OidcProvider.memoryOidcJwtReplayStore for a single process), or leave deviceBoundSessions off.`,
        }),
      )
    : Option.none();
};

/**
 * `sessionDpop` with no `OidcJwtReplayStore` in `services`: no proof's `jti`
 * could be spent, so a replayed proof would bind or present a session.
 */
const sessionDpopError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<SessionConfigError> =>
  options.sessionDpop === undefined ||
  options.sessionDpop === false ||
  Option.isSome(Context.getOption(services, OidcJwtReplayStore))
    ? Option.none()
    : Option.some(
        new SessionConfigError({
          message:
            "sessionDpop needs an OidcJwtReplayStore in services to spend each proof's jti. " +
            "Compose one (OidcProvider.memoryOidcJwtReplayStore for a single process) into services, or leave sessionDpop off.",
        }),
      );

/**
 * The same check as a layer, for `services` that finish building only after
 * `make` returns (asynchronous work while building). `make` cannot throw then,
 * so the handler's build fails with the error and every request rejects with
 * it. When the services build synchronously, `make` has already thrown, and
 * `makeAsync` waits for the build, so it never needs this layer.
 */
export const requireServicesConfig = (options: AuthWebHandlerOptions<unknown>) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const services = yield* Effect.context();
      const refused = servicesConfigError(services, options);
      if (Option.isNone(refused)) return yield* warnUnreachableStores(services, options);
      const error = refused.value;
      yield* Effect.logError(error.message);
      return yield* error;
    }),
  );

/**
 * Effect's own dispatcher, noting whether it ran a task since `run` last
 * asked, so a caller driving two builds can tell when neither made progress.
 */
class TrackedDispatcher implements Scheduler.SchedulerDispatcher {
  private ran = false;
  constructor(private readonly inner: Scheduler.SchedulerDispatcher) {}

  scheduleTask(task: () => void, priority: number): void {
    this.inner.scheduleTask(() => {
      this.ran = true;
      task();
    }, priority);
  }

  flush(): void {
    this.inner.flush();
  }

  /** Run what is queued, and what that queues, now; whether it ran a task. */
  run(): boolean {
    this.ran = false;
    this.inner.flush();
    return this.ran;
  }
}

/** An effect {@link runSynchronously} runs: its fiber, and how to drive it. */
interface SynchronousRun<A, E> {
  readonly fiber: Fiber.Fiber<A, E>;
  readonly run: () => boolean;
}

/**
 * Run `effect` synchronously as far as it can go, the way `Effect.runSync`
 * does, without the fibers it forks staying on a synchronous scheduler. `make`
 * uses it to build `services` and to close them.
 *
 * The effect runs on Effect's default scheduler, in its asynchronous mode, and
 * `run` flushes the effect's own fiber's dispatcher: its steps, and the start
 * of each fiber it forks (a fork starts on its parent's dispatcher), run on
 * the calling stack until the fiber has an exit or waits on asynchronous work
 * or another fiber. A forked fiber's later steps run on a dispatcher of its
 * own, on macrotasks, so a long-lived fiber a layer forks (a busy loop, a
 * background job) cannot keep `make` from returning, nor starve the event loop
 * as fibers forked under `Effect.runSync` do (its synchronous scheduler puts
 * them on microtasks). What the fiber still has queued after `run` runs on
 * macrotasks too, as without this.
 */
export const runSynchronously = <A, E>(effect: Effect.Effect<A, E>): SynchronousRun<A, E> => {
  const base = new Scheduler.MixedScheduler();
  // A dispatcher made while the fiber starts may be its own, or one of a
  // fiber it forked to start at once; each is tracked, and each passes its
  // tasks on as it would untracked. Only the fiber's own is ever run here.
  let started = false;
  const scheduler: Scheduler.Scheduler = {
    executionMode: "async",
    shouldYield: (fiber) => base.shouldYield(fiber),
    makeDispatcher: () =>
      started ? base.makeDispatcher() : new TrackedDispatcher(base.makeDispatcher()),
  };
  const fiber = Effect.runFork(effect, { scheduler });
  // Reading it makes the fiber's dispatcher if starting it made none.
  const dispatcher = fiber.currentDispatcher;
  started = true;
  return {
    fiber,
    run: () => dispatcher instanceof TrackedDispatcher && dispatcher.run(),
  };
};

/**
 * The startup check of `ipRateLimit`, which needs no build: a rate limit
 * keyed by client address needs an address source. A Web Request has no socket
 * address, so `trustedProxy` must be configured. Its IPv6 prefix length must
 * be one it can key on.
 */
export const ipRateLimitAddressError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<ClientAddressConfigError | RateLimiterConfigError> =>
  Option.firstSomeOf<ClientAddressConfigError | RateLimiterConfigError>([
    trustedProxyError(options),
    ipv6PrefixError(options),
    ruleDurationError(options),
    options.ipRateLimit !== false && options.trustedProxy === undefined
      ? Option.some(
          new ClientAddressConfigError({
            message:
              "ipRateLimit (on by default) needs a client address, and a Web Request has none under Http.make or Http.makeAsync. " +
              "Set trustedProxy (for example ClientIP.cloudflare) to key the limit by the visitor's address, " +
              "or set ipRateLimit: false to serve without the limit.",
          }),
        )
      : Option.none(),
  ]);

/** Whether a rule's duration is missing (when it must be set) or not finite and positive. */
const isBadRuleDuration = (optional: boolean, input?: Duration.Input): boolean =>
  input === undefined
    ? !optional
    : Option.isNone(decodeMillis(input).pipe(Option.filter((ms) => ms > 0)));

/** A rule whose `window` or `blockDuration` is not a finite, positive duration. */
const ruleDurationError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<RateLimiterConfigError> =>
  Array.findFirst(
    endpointRules(options.ipRateLimit),
    (rule) => isBadRuleDuration(false, rule.window) || isBadRuleDuration(true, rule.blockDuration),
  ).pipe(
    Option.map(
      (bad) =>
        new RateLimiterConfigError({
          message: `ipRateLimit rule for ${String(bad.path)} needs a finite, positive window and blockDuration.`,
        }),
    ),
  );

/** An `ipRateLimit.ipv6PrefixLength` that is not an integer from 1 to 128. */
const ipv6PrefixError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<RateLimiterConfigError> => {
  const length = ipv6PrefixLength(options.ipRateLimit);
  return isIpv6RateLimitPrefix(length)
    ? Option.none()
    : Option.some(
        new RateLimiterConfigError({
          message: `ipRateLimit.ipv6PrefixLength must be an integer from 1 to 128, got ${String(length)}.`,
        }),
      );
};

/**
 * A `trustedProxy` that can never resolve an address: a `hopCount` that is not
 * a non-negative integer. `resolveClientIP` answers `None` for every
 * request under it, so every limited request would be refused; the handler
 * refuses to start instead.
 */
const trustedProxyError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<ClientAddressConfigError> => {
  const hopCount = options.trustedProxy?.hopCount;
  return hopCount === undefined || (Number.isSafeInteger(hopCount) && hopCount >= 0)
    ? Option.none()
    : Option.some(
        new ClientAddressConfigError({
          message:
            `trustedProxy.hopCount must be a non-negative integer (the number of trusted proxies in front of the app), got ${String(hopCount)}. ` +
            "With it no request resolves a client address, so every rate-limited request would be refused.",
        }),
      );
};

/**
 * Why a finished `services` build cannot be served, or `None` when it can:
 * a failed build gives the failure's error, or for a defect the defect itself,
 * as `Effect.runSync` throws (`Cause.squash`); a built context gives the error
 * of {@link servicesConfigError}.
 */
const refusedBuild = (
  built: Exit.Exit<Context.Context<AuthServices>, unknown>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<{ readonly error: unknown }> => {
  if (Exit.isFailure(built)) return Option.some({ error: Cause.squash(built.cause) });
  return Option.map(servicesConfigError(built.value, options), (error) => ({ error }));
};

/**
 * Release the `services` that `make` or `makeAsync` refused. A finalizer that
 * fails is logged as an error rather than lost: the caller reports the reason
 * it refused the services, not the failed release.
 */
export const releaseRefusedServices = (scope: Scope.Closeable): Effect.Effect<void> =>
  Scope.close(scope, Exit.void).pipe(
    Effect.catchCause((cause) =>
      Effect.logError(
        "[effect-auth] releasing the services Http.make or Http.makeAsync refused failed; the services build was refused for another reason",
        cause,
      ),
    ),
  );

/**
 * What `make` throws under `strict` when the `services` build has no exit
 * after it ran synchronously.
 */
const pendingBuildError = (): ServicesBuildPendingError =>
  new ServicesBuildPendingError({
    message:
      "strict is set, and the services build did not finish while Http.make ran it synchronously: " +
      "it waits on asynchronous work (a database connection, Effect.promise), on a merged layer that yields, " +
      "on a forked fiber, or, when the build fails, on a finalizer that does asynchronous work. " +
      "Use Http.makeAsync, which waits for the build, or make the build synchronous. " +
      "If the build fails, its failure is logged with Effect.logError when the build ends.",
  });

/**
 * Wait for the `services` build `make` refused under `strict`, and log its
 * failure unless it ended only by the interrupt `make` sent. The thrown
 * `ServicesBuildPendingError` cannot carry a failure the build ends with only
 * after `make` throws, such as a step that failed while a finalizer it runs
 * awaits.
 */
const logPendingBuildFailure = (fiber: Fiber.Fiber<unknown, unknown>): Effect.Effect<void> =>
  Fiber.await(fiber).pipe(
    Effect.flatMap((exit) =>
      Exit.isFailure(exit) && !Cause.hasInterruptsOnly(exit.cause)
        ? Effect.logError(
            "[effect-auth] the services build Http.make refused with ServicesBuildPendingError (strict) failed",
            exit.cause,
          )
        : Effect.void,
    ),
  );

/**
 * Check the `services` build `make` runs synchronously, and throw why it is
 * refused, after releasing what it acquired. Returns when the build passed the
 * check, or is still running without `strict`.
 */
export const refuseUnservableBuild = <E>(
  build: SynchronousRun<Context.Context<AuthServices>, E>,
  servicesScope: Scope.Closeable,
  options: AuthWebHandlerOptions<E>,
): void => {
  const servicesFiber = build.fiber;
  let pending = false;
  const refused = Result.getOrElse(
    Result.try((): Option.Option<{ readonly error: unknown }> => {
      build.run();
      const built = servicesFiber.pollUnsafe();
      if (built !== undefined) return refusedBuild(built, options);
      if (options.strict !== true) return Option.none();
      pending = true;
      return Option.some({ error: pendingBuildError() });
    }),
    // A task of the build, or the check itself, threw: refuse the services
    // all the same, and release what the build acquired.
    (thrown) => Option.some({ error: thrown }),
  );
  if (Option.isNone(refused)) return;
  // Stop the build if it is still running (a no-op once it has an exit),
  // then release what it acquired, as far as that runs synchronously. The
  // interrupted build unwinds on its own fiber, whose tasks (a yield while
  // it unwinds) wait in the build's dispatcher, so run both until the
  // close has an exit or neither has a task left. What waits on
  // asynchronous work (an uninterruptible acquire the interrupt waits for,
  // an asynchronous finalizer) finishes after make throws.
  const close = runSynchronously(
    Fiber.interrupt(servicesFiber).pipe(Effect.andThen(releaseRefusedServices(servicesScope))),
  );
  // One round runs the close's tasks, then the build's; `unfold` repeats it
  // while a round ran anything, without growing the stack.
  const round = (): boolean => {
    const closeRan = close.run();
    return build.run() || closeRan;
  };
  const drained = Result.try(() =>
    Array.unfold(true, (progressed) =>
      progressed && close.fiber.pollUnsafe() === undefined
        ? Option.some([undefined, round()] as const)
        : Option.none(),
    ),
  );
  if (Result.isFailure(drained)) throw drained.failure;
  // A build still running here may yet fail on its own account (a failed
  // step whose finalizer is asynchronous): log that failure, which the
  // thrown ServicesBuildPendingError cannot carry.
  if (pending) Effect.runFork(logPendingBuildFailure(servicesFiber));
  throw refused.value.error;
};

/**
 * The startup check on `signUpAttributes`: a key of
 * `SIGN_UP_PROTECTED_ATTRIBUTES` there does nothing, since a sign-up never
 * stores one. Under `strict` the handler refuses to start
 * ({@link SignUpAttributesConfigError}); otherwise it logs a warning naming
 * the keys and starts.
 */
export const checkSignUpAttributes = (
  options: AuthWebHandlerOptions<unknown>,
): Effect.Effect<void, SignUpAttributesConfigError> => {
  const named = Array.filter(options.signUpAttributes ?? [], (key) =>
    SIGN_UP_PROTECTED_ATTRIBUTES.includes(key),
  );
  if (Array.isReadonlyArrayEmpty(named)) return Effect.void;
  const message =
    `signUpAttributes names ${named.map((key) => `"${key}"`).join(", ")}, which a sign-up never ` +
    "stores (SIGN_UP_PROTECTED_ATTRIBUTES: the ban, SCIM and anonymous-user keys), so listing " +
    "them does nothing. Remove them from signUpAttributes.";
  return options.strict === true
    ? Effect.fail(new SignUpAttributesConfigError({ message, attributes: named }))
    : Effect.logWarning(`[effect-auth] ${message}`);
};
