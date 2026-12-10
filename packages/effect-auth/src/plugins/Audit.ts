/**
 * Audit logging plugin: logs the security events under the OWASP Logging
 * Vocabulary's names (`authn_login_success`, `authn_login_fail`,
 * `authn_login_lock`, `authn_password_change`, `session_logout`,
 * `user_created`, `authz_admin`, `authz_fail`), and every write reported
 * with `recordWrite` under its acting principal. Its taps are isolated, so a
 * logging failure never aborts the operation.
 *
 * @module plugins/audit
 */
import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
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
  impersonationStart: { name: "authz_admin", alias: "auth.impersonationStart" },
  impersonationStop: { name: "authz_admin", alias: "auth.impersonationStop" },
  authorizationDenied: { name: "authz_fail", alias: "authorization.denied" },
} as const;

type AuditEvent = (typeof AuditEvents)[keyof typeof AuditEvents];

/** A log line's fields beside the event: identifiers, discriminators and flags. */
type AuditFields = Readonly<Record<string, string | boolean>>;

/** `[value]`, or nothing when it is absent: an event parameter that may be missing. */
const present = (value?: string): ReadonlyArray<string> => (value === undefined ? [] : [value]);

/**
 * The vocabulary's `event` field: the name, then its parameters after a
 * colon, comma-separated (`authn_login_fail:<userId>`), or the bare name when
 * there are none.
 */
const eventField = (name: string, parameters: ReadonlyArray<string>): string =>
  Arr.match(parameters, {
    onEmpty: () => name,
    onNonEmpty: (values) => `${name}:${values.join(",")}`,
  });

/** The client's address, when the request put a `ClientIP` in scope. */
const sourceIp: Effect.Effect<AuditFields> = Effect.map(
  Effect.serviceOption(ClientIP),
  (clientIp) => {
    const ip = Option.getOrUndefined(clientIp)?.ip;
    return ip === undefined ? {} : { sourceIp: ip };
  },
);

const log = (
  level: "info" | "warning" | "error",
  event: AuditEvent,
  parameters: ReadonlyArray<string>,
  fields: AuditFields,
): Effect.Effect<void> =>
  Effect.flatMap(sourceIp, (address) => {
    const annotated = {
      event: eventField(event.name, parameters),
      alias: event.alias,
      ...fields,
      ...address,
    };
    return Match.value(level).pipe(
      Match.when("info", () => Effect.logInfo(event.name, annotated)),
      Match.when("warning", () => Effect.logWarning(event.name, annotated)),
      Match.when("error", () => Effect.logError(event.name, annotated)),
      Match.exhaustive,
    );
  });

const impersonationFields = (event: Hooks.ImpersonationEvent) => ({
  impersonatorId: event.impersonatorId,
  userId: event.userId,
  sessionId: event.sessionId,
  expiresAt: event.expiresAt.toISOString(),
});

const logFailure = (failure: Hooks.AuthenticationFailure): Effect.Effect<void> => {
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
export const AuditPlugin = Hooks.makePlugin(
  {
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
    afterAuthenticationFailure: Hooks.Hooks.tap(logFailure),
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
    afterWrite: Hooks.Hooks.tap((event: Hooks.WriteEvent) =>
      Effect.logInfo("auth.write", {
        principal: Entity.formatRef(event.principal),
        system: event.principal.type === Entity.systemType,
        action: event.action,
        resource: Entity.formatRef(event.resource),
      }),
    ),
    afterDeliveryFailure: Hooks.Hooks.tap((failure: Hooks.DeliveryFailure) =>
      Effect.logWarning("auth.deliveryFailure", {
        purpose: failure.purpose,
        cause: failure.cause,
      }),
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
  },
  { isolateTaps: true },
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
): Effect.Effect<void> => {
  if (decision.allowed) return Effect.void;
  const principal = Entity.formatRef(request.principal);
  const resource = Entity.formatRef(request.resource);
  return log("error", AuditEvents.authorizationDenied, [principal, resource], {
    principal,
    action: Entity.formatRef(request.action),
    resource,
    reason: decision.reason,
  });
};
