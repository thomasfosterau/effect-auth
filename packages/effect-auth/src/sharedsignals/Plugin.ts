/**
 * The hook plugin that sends sign-outs and credential changes to the Shared
 * Signals receivers.
 */
import * as Array from "effect/Array";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Hooks from "../Hooks.ts";
import type { PasswordResetResult } from "../password/PasswordReset.ts";
import { ApplyingReceivedEvent } from "./ReceivedEvent.ts";
import { type CaepCredentialChange, EventType, type SecurityEvent } from "./SecurityEvent.ts";
import { type SsfEmitSubject, SsfTransmitter } from "./Transmitter.ts";

type CredentialChange = Pick<CaepCredentialChange, "credential_type" | "change_type">;

/**
 * CAEP's names for a factor. The hook does not say which kind of passkey
 * changed, and most live on a platform authenticator; `backup-codes` is a name
 * of our own, which CAEP leaves the parties to agree on.
 */
const factorTypes: Record<Hooks.MultiFactorKind, string> = {
  totp: "app",
  passkey: "fido2-platform",
  "backup-codes": "backup-codes",
};

const factorChanges: Record<
  Hooks.MultiFactorChangeEvent["change"],
  CaepCredentialChange["change_type"]
> = { added: "create", removed: "delete", regenerated: "update" };

/**
 * Sends the Shared Signals receivers, through {@link SsfTransmitter}:
 *
 * | Hook                     | Event               |
 * | ------------------------ | ------------------- |
 * | `afterSessionsEnded`     | `session-revoked`   |
 * | `afterChangePassword`    | `credential-change` |
 * | `afterResetPassword`     | `credential-change` |
 * | `afterMultiFactorChange` | `credential-change` |
 *
 * Sessions that `SsfReceiver` ends on another transmitter's event are not sent
 * on: two applications that signal each other would never stop. For other
 * events, such as `account-disabled` on a ban, call `SsfTransmitter.emit`. A
 * failure to store an event is logged and never fails the operation.
 *
 * @since 0.20.0
 */
export const SharedSignalsPlugin = Hooks.makePlugin(
  Effect.gen(function* () {
    const transmitter = yield* SsfTransmitter;

    const timestamp = Effect.map(Clock.currentTimeMillis, (ms) => Math.floor(ms / 1000));

    const send = (event: SecurityEvent, subject: SsfEmitSubject) =>
      transmitter.emit(event, subject);

    const credentialChanged = (userId: string, change: CredentialChange) =>
      Effect.flatMap(timestamp, (event_timestamp) =>
        send(
          {
            _tag: EventType.CaepCredentialChange,
            event_timestamp,
            initiating_entity: "user",
            ...change,
          },
          { userId },
        ),
      );

    const sessionsEnded = Effect.fnUntraced(function* (event: Hooks.SessionsEndedEvent) {
      const { userId } = event;
      if (userId === undefined || (yield* ApplyingReceivedEvent)) return;
      const revoked = { _tag: EventType.CaepSessionRevoked, event_timestamp: yield* timestamp };
      const subjects: ReadonlyArray<SsfEmitSubject> =
        event.scope === "user"
          ? [{ userId }]
          : Array.map(event.sessionIds, (sessionId) => ({ userId, sessionId }));
      yield* Effect.forEach(subjects, (subject) => send(revoked, subject), {
        concurrency: 1,
        discard: true,
      });
    });

    return {
      afterSessionsEnded: Hooks.Hooks.tap(sessionsEnded),
      afterChangePassword: Hooks.Hooks.tap((event: Hooks.PasswordChangeEvent) =>
        credentialChanged(event.userId, {
          credential_type: "password",
          change_type: event.firstPassword ? "create" : "update",
        }),
      ),
      afterResetPassword: Hooks.Hooks.tap((result: PasswordResetResult) =>
        credentialChanged(result.userId, { credential_type: "password", change_type: "update" }),
      ),
      afterMultiFactorChange: Hooks.Hooks.tap((event: Hooks.MultiFactorChangeEvent) =>
        credentialChanged(event.userId, {
          credential_type: factorTypes[event.kind],
          change_type: factorChanges[event.change],
        }),
      ),
    } satisfies Hooks.PluginImpls;
  }),
  { isolateTaps: true },
);
