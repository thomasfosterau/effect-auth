/**
 * Audit logging plugin: logs the security events under the OWASP Logging
 * Vocabulary's names (`authn_login_success`, `authn_login_fail`,
 * `authn_login_lock`, `authn_password_change`, `session_logout`,
 * `user_created`, `authz_admin`, `authz_fail`), and every write reported
 * with `recordWrite` under its acting principal. Its taps are isolated, so a
 * logging failure never aborts the operation. `AuditLogPlugin` also appends
 * each event to the tamper-evident `AuditLog`, optionally failing closed.
 *
 * @module plugins/audit
 */
import * as DateTime from "effect/DateTime";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as AuditLog from "../AuditLog.ts";
import { ClientIP } from "../ClientIP.ts";
import type { AuthResult } from "../email/EmailPassword.ts";
import * as Entity from "../Entity.ts";
import * as Hooks from "../Hooks.ts";
import type { PasswordResetResult } from "../password/PasswordReset.ts";
import type * as Policy from "../Policy.ts";

/**
 * The OWASP Logging Vocabulary event names `AuditPlugin` logs, each the log
 * line's message, beside the name it logged before 0.13.0 (`alias`, kept in
 * the line's fields for one minor so existing filters keep matching).
 *
 * @since 0.13.0
 */
export const AuditEvents = {
  signUp: { name: "user_created", alias: "auth.signUp" },
  signIn: { name: "authn_login_success", alias: "auth.signIn" },
  signInFailed: { name: "authn_login_fail", alias: "auth.signInFailed" },
  locked: { name: "authn_login_lock", alias: "auth.locked" },
  rateLimited: { name: "excess_rate_limit_exceeded", alias: "auth.rateLimited" },
  passwordChange: { name: "authn_password_change", alias: "auth.passwordReset" },
  signOut: { name: "session_logout", alias: "auth.signOut" },
  sessionEvicted: { name: "session_expired", alias: "auth.sessionEvicted" },
  ssoLogout: { name: "session_logout", alias: "auth.ssoLogout" },
  impersonationStart: { name: "authz_admin", alias: "auth.impersonationStart" },
  impersonationStop: { name: "authz_admin", alias: "auth.impersonationStop" },
  authorizationDenied: { name: "authz_fail", alias: "authorization.denied" },
} as const;

type AuditEvent = (typeof AuditEvents)[keyof typeof AuditEvents];

/** A log line's fields beside the event: identifiers, discriminators and flags. */
type AuditFields = AuditLog.AuditFields;

/** Where an event goes besides the log: nowhere, or an `AuditLog`. */
type Recorder = (entry: AuditLog.AuditEntry) => Effect.Effect<void, Hooks.HookError>;

const notRecorded: Recorder = () => Effect.void;

/** `[value]`, or nothing when it is absent: an event parameter that may be missing. */
const present = (value?: string): ReadonlyArray<string> => (value === undefined ? [] : [value]);

/**
 * The vocabulary's `event` field: the name, then its parameters after a
 * colon, comma-separated (`authn_login_fail:<userId>`), or the bare name when
 * there are none.
 */
const eventField = (name: string, parameters: ReadonlyArray<string>): string =>
  Array.match(parameters, {
    onEmpty: () => name,
    onNonEmpty: (values) => `${name}:${values.join(",")}`,
  });

/** The client's address, when the request put a `ClientIP` in scope. */
const sourceIp: Effect.Effect<AuditFields> = Effect.map(
  Effect.serviceOption(ClientIP),
  (clientIp) =>
    Option.match(
      Option.flatMap(clientIp, (resolved) => resolved.ip),
      {
        onNone: (): AuditFields => ({}),
        onSome: (ip): AuditFields => ({ sourceIp: ip }),
      },
    ),
);

/** A delivery failure's log line: its purpose and the free-form cause. */
interface DeliveryFailureLine {
  readonly purpose: string;
  readonly cause: unknown;
}

const logLine = (
  level: AuditLog.AuditLevel,
  message: string,
  fields: AuditFields | DeliveryFailureLine,
) =>
  Match.value(level).pipe(
    Match.when("info", () => Effect.logInfo(message, fields)),
    Match.when("warning", () => Effect.logWarning(message, fields)),
    Match.when("error", () => Effect.logError(message, fields)),
    Match.exhaustive,
  );

/** Logs one vocabulary event, then hands it to `record` (without the legacy alias). */
const emit =
  (record: Recorder) =>
  (
    level: AuditLog.AuditLevel,
    event: AuditEvent,
    parameters: ReadonlyArray<string>,
    fields: AuditFields,
  ): Effect.Effect<void, Hooks.HookError> =>
    Effect.flatMap(sourceIp, (address) => {
      const annotated = { event: eventField(event.name, parameters), ...fields, ...address };
      return Effect.andThen(
        logLine(level, event.name, { ...annotated, alias: event.alias }),
        record({ event: event.name, level, fields: annotated }),
      );
    });

/** Logs an event outside the vocabulary under `message`, then hands it to `record`. */
const emitPlain =
  (record: Recorder) =>
  (
    level: AuditLog.AuditLevel,
    message: string,
    logged: AuditFields | DeliveryFailureLine,
    fields: AuditFields,
  ): Effect.Effect<void, Hooks.HookError> =>
    Effect.andThen(logLine(level, message, logged), record({ event: message, level, fields }));

type Emit = ReturnType<typeof emit>;

const impersonationFields = (event: Hooks.ImpersonationEvent) => ({
  impersonatorId: event.impersonatorId,
  userId: event.userId,
  sessionId: event.sessionId,
  expiresAt: DateTime.formatIso(event.expiresAt),
});

const logFailure = (log: Emit) => (failure: Hooks.AuthenticationFailure) => {
  const fields = {
    method: failure.method,
    reason: failure.reason,
    ...(failure.userId !== undefined && { userId: failure.userId }),
    // The handle's type only: an address or a username is personal data,
    // and one no account holds names nobody.
    ...(failure.identifier !== undefined && { identifierType: failure.identifier.type }),
  };
  return Match.value(failure.reason).pipe(
    Match.when("locked", () =>
      log("warning", AuditEvents.locked, [...present(failure.userId), "maxretries"], fields),
    ),
    Match.when("rate-limited", () =>
      log("warning", AuditEvents.rateLimited, present(failure.userId), fields),
    ),
    Match.orElse(() => log("warning", AuditEvents.signInFailed, present(failure.userId), fields)),
  );
};

/** The audit hooks, each logging its event and handing it to `record`. */
const auditImpls = (record: Recorder): Hooks.PluginImpls => {
  const log = emit(record);
  const plain = emitPlain(record);
  return {
    afterSignUp: Hooks.Hooks.tap((result: AuthResult) =>
      log("info", AuditEvents.signUp, [result.user.id], {
        userId: result.user.id,
        hasSession: result.session !== undefined,
      }),
    ),
    afterSignIn: Hooks.Hooks.tap((result: AuthResult) =>
      log("info", AuditEvents.signIn, [result.user.id], {
        userId: result.user.id,
        ...(result.method !== undefined && { method: result.method }),
        ...(result.session !== undefined && { sessionId: result.session.id }),
        ...(result.secondFactor !== undefined && { secondFactorPending: true }),
      }),
    ),
    afterAuthenticationFailure: Hooks.Hooks.tap(logFailure(log)),
    afterResetPassword: Hooks.Hooks.tap((result: PasswordResetResult) =>
      log("info", AuditEvents.passwordChange, [result.userId], {
        userId: result.userId,
        via: "reset",
      }),
    ),
    afterSignOut: Hooks.Hooks.tap((ref: Hooks.SessionRef) =>
      log("info", AuditEvents.signOut, [], { sessionId: ref.sessionId }),
    ),
    afterSessionEvicted: Hooks.Hooks.tap((event: Hooks.SessionEvictionEvent) =>
      log("info", AuditEvents.sessionEvicted, [event.userId, "session_limit"], {
        userId: event.userId,
        sessionId: event.sessionId,
        replacedBy: event.replacedBy,
      }),
    ),
    afterSsoLogout: Hooks.Hooks.tap((event: Hooks.SsoLogoutEvent) =>
      log("info", AuditEvents.ssoLogout, [event.userId, "single_logout"], {
        userId: event.userId,
        ssoProviderId: event.providerId,
        protocol: event.protocol,
        initiator: event.initiator,
        sessionIds: event.sessionIds.join(","),
      }),
    ),
    afterWrite: Hooks.Hooks.tap((event: Hooks.WriteEvent) => {
      const fields = {
        principal: Entity.formatRef(event.principal),
        system: event.principal.type === Entity.systemType,
        action: event.action,
        resource: Entity.formatRef(event.resource),
      };
      return plain("info", "auth.write", fields, fields);
    }),
    // The cause goes only to the log line: it is free-form and may name an address.
    afterDeliveryFailure: Hooks.Hooks.tap((failure: Hooks.DeliveryFailure) =>
      plain(
        "warning",
        "auth.deliveryFailure",
        { purpose: failure.purpose, cause: failure.cause },
        { purpose: failure.purpose },
      ),
    ),
    afterImpersonationStart: Hooks.Hooks.tap((event: Hooks.ImpersonationEvent) =>
      log(
        "warning",
        AuditEvents.impersonationStart,
        [event.impersonatorId, "impersonation_start"],
        impersonationFields(event),
      ),
    ),
    afterImpersonationStop: Hooks.Hooks.tap((event: Hooks.ImpersonationEvent) =>
      log(
        "warning",
        AuditEvents.impersonationStop,
        [event.impersonatorId, "impersonation_stop"],
        impersonationFields(event),
      ),
    ),
  };
};

/**
 * Logs the security events under the OWASP Logging Vocabulary's names, each
 * as the log line's message with the vocabulary's `event` field
 * (`authn_login_fail:<userId>`), the subject's user id, the session's stored
 * id where there is one, and `sourceIp` when the request put a `ClientIP` in
 * scope. No line carries a credential, an address or a username.
 *
 * | Hook                                   | Event                                           | Level   |
 * | -------------------------------------- | ----------------------------------------------- | ------- |
 * | `afterSignUp`                          | `user_created`                                  | info    |
 * | `afterSignIn`                          | `authn_login_success`                           | info    |
 * | `afterAuthenticationFailure`           | `authn_login_fail`, `authn_login_lock` (locked), `excess_rate_limit_exceeded` (rate-limited) | warning |
 * | `afterResetPassword`                   | `authn_password_change`                         | info    |
 * | `afterSignOut`                         | `session_logout`                                | info    |
 * | `afterSessionEvicted`                  | `session_expired` (`session_limit`)             | info    |
 * | `afterSsoLogout`                       | `session_logout` (`single_logout`)              | info    |
 * | `afterImpersonationStart` / `Stop`     | `authz_admin` (`impersonation_start` / `_stop`) | warning |
 * | `afterWrite`                           | `auth.write`                                    | info    |
 * | `afterDeliveryFailure`                 | `auth.deliveryFailure`                          | warning |
 *
 * A sign-in that only earned a second-factor challenge logs
 * `authn_login_success` with `secondFactorPending: true`. Each line also
 * carries `alias`, the name it logged before 0.13.0, for one minor.
 * Authorization denials are not a hook: pass {@link auditAuthorizationDecision}
 * as `Authorizer.layer`'s `onDecision`.
 *
 * `Layer<Hooks, never, Hooks>` - no dependencies (uses Effect's built-in
 * logger). Configured with `isolateTaps: true` so audit failures never break
 * authentication.
 */
export const AuditPlugin = Hooks.makePlugin(auditImpls(notRecorded), { isolateTaps: true });

/**
 * Options for {@link AuditLogPlugin} and {@link auditAuthorizationDecisionTo}.
 *
 * @since 0.13.0
 */
export interface AuditLogPluginOptions {
  /**
   * Fail closed: when an event cannot be appended to the `AuditLog`, the
   * audited operation fails with the `AuthError` (a denial from
   * {@link auditAuthorizationDecisionTo} dies, which fails the check). What the
   * operation already stored stays, so the caller sees a failure for a
   * sign-in whose session exists. Default `false`: the failure is logged and
   * the operation goes on, as with {@link AuditPlugin}.
   */
  readonly strict?: boolean;
}

/**
 * {@link AuditPlugin}, also appending every event it logs to the
 * {@link AuditLog.AuditLog} as a record of the chain: the vocabulary name as
 * `event`, the line's level, and its fields (without `alias`; a delivery
 * failure without its free-form `cause`).
 *
 * `Layer<Hooks, never, Hooks | AuditLog>`.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer } from "effect"
 * import * as AuditLog from "@thomasfosterau/effect-auth/AuditLog"
 * import { Hooks, recordWrite } from "@thomasfosterau/effect-auth/Hooks"
 * import * as Entity from "@thomasfosterau/effect-auth/Entity"
 * import * as PlatformCrypto from "@thomasfosterau/effect-auth/PlatformCrypto"
 * import { AuditLogPlugin } from "@thomasfosterau/effect-auth/Plugins"
 * import { RootSecret } from "@thomasfosterau/effect-auth/RootSecret"
 * import { memoryAuditStore } from "@thomasfosterau/effect-auth/testing"
 *
 * const auditLog = AuditLog.AuditLog.layer({ checkpointEvery: 1 }).pipe(
 *   Layer.provide(Layer.succeed(AuditLog.AuditStore, memoryAuditStore())),
 *   Layer.provideMerge(AuditLog.AuditCheckpointSigner.layerRootSecret),
 *   Layer.provide(RootSecret.layer("an example root secret of at least 32 bytes")),
 *   Layer.provideMerge(PlatformCrypto.layer),
 * )
 *
 * const verification = await Effect.runPromise(
 *   Effect.gen(function* () {
 *     yield* recordWrite({
 *       principal: Entity.ref("User", "u-1"),
 *       action: "page:write",
 *       resource: Entity.ref("Page", "p-1"),
 *     })
 *     return yield* (yield* AuditLog.AuditLog).verify()
 *   }).pipe(
 *     Effect.provide(
 *       AuditLogPlugin({ strict: true }).pipe(
 *         Layer.provide(Hooks.Default),
 *         Layer.provideMerge(auditLog),
 *       ),
 *     ),
 *   ),
 * )
 * assert.deepEqual(verification, {
 *   _tag: "Intact",
 *   records: 1,
 *   lastSequence: 1,
 *   anchoredThrough: 1,
 * })
 * ```
 *
 * @since 0.13.0
 */
export const AuditLogPlugin = (options: AuditLogPluginOptions = {}) =>
  Hooks.makePlugin(
    AuditLog.AuditLog.useSync((auditLog) =>
      auditImpls((entry) => Effect.asVoid(auditLog.record(entry))),
    ),
    { isolateTaps: options.strict !== true },
  );

/**
 * An `onDecision` for `Authorizer.layer` that logs every denial as
 * `authz_fail:<principal>,<resource>` (error level, the vocabulary's
 * CRITICAL), with the action and the decision's reason. Allowed decisions
 * log nothing. Like the HTTP tier's refusal, the reason goes only to the log.
 *
 * @example
 * ```ts
 * import { Effect } from "effect"
 * import { Authorizer, CurrentPrincipal } from "@thomasfosterau/effect-auth/Authorizer"
 * import * as Entity from "@thomasfosterau/effect-auth/Entity"
 * import { auditAuthorizationDecision } from "@thomasfosterau/effect-auth/Plugins"
 *
 * const allowed = await Effect.runPromise(
 *   Effect.gen(function* () {
 *     const authorizer = yield* Authorizer
 *     return yield* authorizer.check({ action: "read", resource: Entity.ref("Doc", "d-1") })
 *   }).pipe(
 *     CurrentPrincipal.provide(Entity.ref("User", "u-1")),
 *     Effect.provide(Authorizer.layer({ policies: [], onDecision: auditAuthorizationDecision })),
 *   ),
 * )
 * // Default deny: logged as `authz_fail:User::"u-1",Doc::"d-1"`.
 * if (allowed) throw new Error("expected a denial")
 * ```
 *
 * @since 0.13.0
 */
export const auditAuthorizationDecision = (
  request: Policy.PolicyRequest,
  decision: Policy.Decision,
): Effect.Effect<void> => logDenial(notRecorded, request, decision).pipe(Effect.orDie);

const logDenial = (
  record: Recorder,
  request: Policy.PolicyRequest,
  decision: Policy.Decision,
): Effect.Effect<void, Hooks.HookError> => {
  if (decision.allowed) return Effect.void;
  const principal = Entity.formatRef(request.principal);
  const resource = Entity.formatRef(request.resource);
  return emit(record)("error", AuditEvents.authorizationDenied, [principal, resource], {
    principal,
    action: Entity.formatRef(request.action),
    resource,
    reason: decision.reason,
  });
};

/**
 * {@link auditAuthorizationDecision}, also appending each denial to `auditLog`.
 * `onDecision` cannot fail, so under `strict` a failed append is a defect that
 * fails the check; otherwise it is logged and the decision stands.
 *
 * @example
 * ```ts skip-type-checking
 * const authorizer = Layer.unwrap(
 *   AuditLog.AuditLog.useSync((auditLog) =>
 *     Authorizer.layer({ policies, onDecision: auditAuthorizationDecisionTo(auditLog) }),
 *   ),
 * )
 * ```
 *
 * @since 0.13.0
 */
export const auditAuthorizationDecisionTo =
  (auditLog: typeof AuditLog.AuditLog.Service, options: AuditLogPluginOptions = {}) =>
  (request: Policy.PolicyRequest, decision: Policy.Decision): Effect.Effect<void> =>
    logDenial((entry) => Effect.asVoid(auditLog.record(entry)), request, decision).pipe(
      Effect.catch((error) =>
        options.strict === true
          ? Effect.die(error)
          : Effect.logError("[effect-auth/audit] authz_fail not recorded", error),
      ),
    );
