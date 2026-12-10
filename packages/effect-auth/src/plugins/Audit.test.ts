import { describe, expect, it } from "vite-plus/test";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Entity from "../Entity.ts";
import { Hooks, recordWrite, type WriteEvent } from "../Hooks.ts";
import * as System from "../System.ts";
import * as Policy from "../Policy.ts";
import { Authorizer, CurrentPrincipal } from "../Authorizer.ts";
import { ClientIP } from "../ClientIP.ts";
import { AuditPlugin, auditAuthorizationDecision } from "./Audit.ts";

/** Run `effect` under the Audit plugin, collecting every log record's message. */
const captureLogs = <A, E>(effect: Effect.Effect<A, E, Hooks | Authorizer>) => {
  const records: Array<unknown> = [];
  const collector = Logger.make((options) => {
    records.push(options.message);
  });
  return Effect.runPromise(
    effect.pipe(
      Effect.provide(
        Layer.mergeAll(
          AuditPlugin.pipe(Layer.provide(Hooks.Default)),
          Authorizer.layer({ policies: [], onDecision: auditAuthorizationDecision }),
          Logger.layer([collector]),
        ),
      ),
    ),
  ).then(() => records);
};

describe("AuditPlugin afterWrite", () => {
  const resource = Entity.ref("Page", "p-1");

  it.each([
    {
      who: "a system principal",
      principal: System.ref("translation-pipeline"),
      formatted: 'System::"translation-pipeline"',
      system: true,
    },
    {
      who: "a user",
      principal: Entity.ref("User", "u-1"),
      formatted: 'User::"u-1"',
      system: false,
    },
  ])("logs a write recorded by $who with the acting principal", async (row) => {
    const event: WriteEvent = { principal: row.principal, action: "page:write", resource };

    const records = await captureLogs(recordWrite(event));

    expect(records).toEqual([
      [
        "auth.write",
        {
          principal: row.formatted,
          system: row.system,
          action: "page:write",
          resource: 'Page::"p-1"',
        },
      ],
    ]);
  });

  it("recordWrite with no plugin is a no-op", async () => {
    await expect(
      Effect.runPromise(
        recordWrite({ principal: System.ref("job"), action: "page:write", resource }).pipe(
          Effect.provide(Hooks.Default),
        ),
      ),
    ).resolves.toBeUndefined();
  });
});

describe("AuditPlugin under the OWASP Logging Vocabulary", () => {
  it("logs a failed sign-in as authn_login_fail with the user, the reason and the client address", async () => {
    const records = await captureLogs(
      Effect.gen(function* () {
        const hooks = yield* Hooks;
        yield* hooks.afterAuthenticationFailure({
          method: "email-password",
          identifier: { type: "email", value: "ada@example.com" },
          userId: "u-1",
          reason: "invalid-credentials",
        });
      }).pipe(Effect.provideService(ClientIP, { ip: "203.0.113.9" })),
    );
    expect(records).toEqual([
      [
        "authn_login_fail",
        {
          event: "authn_login_fail:u-1",
          alias: "auth.signInFailed",
          method: "email-password",
          reason: "invalid-credentials",
          userId: "u-1",
          // The type, never the address.
          identifierType: "email",
          sourceIp: "203.0.113.9",
        },
      ],
    ]);
  });

  it("logs a session evicted by the per-user cap as session_expired, naming its replacement", async () => {
    const records = await captureLogs(
      Effect.gen(function* () {
        const hooks = yield* Hooks;
        yield* hooks.afterSessionEvicted({
          userId: "u-1",
          sessionId: "old-digest",
          replacedBy: "new-digest",
          reason: "session-limit",
        });
      }),
    );
    expect(records).toEqual([
      [
        "session_expired",
        expect.objectContaining({
          event: "session_expired:u-1,session_limit",
          alias: "auth.sessionEvicted",
          sessionId: "old-digest",
          replacedBy: "new-digest",
        }),
      ],
    ]);
  });

  it("logs a lock as authn_login_lock and an unknown handle with no user", async () => {
    const records = await captureLogs(
      Effect.gen(function* () {
        const hooks = yield* Hooks;
        yield* hooks.afterAuthenticationFailure({
          method: "username",
          userId: "u-1",
          reason: "locked",
        });
        yield* hooks.afterAuthenticationFailure({
          method: "email-password",
          identifier: { type: "email", value: "nobody@example.com" },
          reason: "invalid-credentials",
        });
      }),
    );
    expect(records).toEqual([
      ["authn_login_lock", expect.objectContaining({ event: "authn_login_lock:u-1,maxretries" })],
      [
        "authn_login_fail",
        expect.objectContaining({ event: "authn_login_fail", identifierType: "email" }),
      ],
    ]);
  });

  it("logs an authorization denial as authz_fail, and an allowed decision not at all", async () => {
    const records = await captureLogs(
      Effect.gen(function* () {
        const authorizer = yield* Authorizer;
        yield* authorizer.check({ action: "read", resource: Entity.ref("Doc", "d-1") });
      }).pipe(CurrentPrincipal.provide(Entity.ref("User", "u-1"))),
    );
    expect(records).toEqual([
      [
        "authz_fail",
        {
          event: 'authz_fail:User::"u-1",Doc::"d-1"',
          alias: "authorization.denied",
          principal: 'User::"u-1"',
          action: 'Action::"read"',
          resource: 'Doc::"d-1"',
          reason: "default-deny",
        },
      ],
    ]);
    const allowed = auditAuthorizationDecision(
      Policy.request({
        principal: Entity.ref("User", "u-1"),
        action: Entity.ref("Action", "read"),
        resource: Entity.ref("Doc", "d-1"),
      }),
      { allowed: true, reason: "permit", determining: [], outcomes: [] },
    );
    await expect(Effect.runPromise(allowed)).resolves.toBeUndefined();
  });
});
