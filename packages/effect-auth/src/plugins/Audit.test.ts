import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as Entity from "../Entity.ts";
import { Hooks, recordWrite, type WriteEvent } from "../Hooks.ts";
import * as System from "../System.ts";
import * as Policy from "../Policy.ts";
import { Authorizer, CurrentPrincipal } from "../Authorizer.ts";
import { ClientIP } from "../ClientIP.ts";
import * as Exit from "effect/Exit";
import * as AuditLog from "../AuditLog.ts";
import { AuthError } from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { memoryAuditStore } from "../testing/MemoryStores.ts";
import { testRootSecretLayer } from "../testing/RootSecret.ts";
import {
  AuditLogPlugin,
  AuditPlugin,
  auditAuthorizationDecision,
  auditAuthorizationDecisionTo,
} from "./Audit.ts";
import { expectFailTag, expectDieTag } from "../testing/ResultAssertions.ts";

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
  it.effect(
    "logs a failed sign-in as authn_login_fail with the user, the reason and the client address",
    () =>
      Effect.gen(function* () {
        const records = yield* Effect.promise(() =>
          captureLogs(
            Effect.gen(function* () {
              const hooks = yield* Hooks;
              yield* hooks.afterAuthenticationFailure({
                method: "email-password",
                identifier: { type: "email", value: "ada@example.com" },
                userId: "u-1",
                reason: "invalid-credentials",
              });
            }).pipe(Effect.provideService(ClientIP, { ip: Option.some("203.0.113.9") })),
          ),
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
      }),
  );

  it.effect(
    "logs a session evicted by the per-user cap as session_expired, naming its replacement",
    () =>
      Effect.gen(function* () {
        const records = yield* Effect.promise(() =>
          captureLogs(
            Effect.gen(function* () {
              const hooks = yield* Hooks;
              yield* hooks.afterSessionEvicted({
                userId: "u-1",
                sessionId: "old-digest",
                replacedBy: "new-digest",
                reason: "session-limit",
              });
            }),
          ),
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
      }),
  );

  it.effect("logs a single logout, naming the connection", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() =>
        captureLogs(
          Effect.gen(function* () {
            const hooks = yield* Hooks;
            yield* hooks.afterSsoLogout({
              providerId: "acme",
              protocol: "saml",
              userId: "u-1",
              sessionIds: ["digest-1", "digest-2"],
              initiator: "identity-provider",
            });
          }),
        ),
      );
      expect(records).toEqual([
        [
          "session_logout",
          expect.objectContaining({
            event: "session_logout:u-1,single_logout",
            alias: "auth.ssoLogout",
            ssoProviderId: "acme",
            initiator: "identity-provider",
            sessionIds: "digest-1,digest-2",
          }),
        ],
      ]);
    }),
  );

  it.effect("logs a lock as authn_login_lock and an unknown handle with no user", () =>
    Effect.gen(function* () {
      const records = yield* Effect.promise(() =>
        captureLogs(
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
        ),
      );
      expect(records).toEqual([
        ["authn_login_lock", expect.objectContaining({ event: "authn_login_lock:u-1,maxretries" })],
        [
          "authn_login_fail",
          expect.objectContaining({ event: "authn_login_fail", identifierType: "email" }),
        ],
      ]);
    }),
  );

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

const auditLogLayer = (store: typeof AuditLog.AuditStore.Service) =>
  AuditLog.AuditLog.layer({ checkpointInterval: 0 }).pipe(
    Layer.provide(Layer.succeed(AuditLog.AuditStore, store)),
    Layer.provide(
      AuditLog.AuditCheckpointSigner.layerRootSecret.pipe(Layer.provide(testRootSecretLayer)),
    ),
    Layer.provide(PlatformCrypto.layer),
  );

const failingAuditStore: typeof AuditLog.AuditStore.Service = {
  ...memoryAuditStore(),
  append: () => Effect.fail(new AuthError({ message: "audit table unavailable" })),
};

const auditedWrite: WriteEvent = {
  principal: Entity.ref("User", "u-1"),
  action: "page:write",
  resource: Entity.ref("Page", "p-1"),
};

/** `recordWrite` under `AuditLogPlugin` over `store`, logging nowhere. */
const writeAudited = (store: typeof AuditLog.AuditStore.Service, strict: boolean) =>
  Effect.exit(
    recordWrite(auditedWrite).pipe(
      Effect.provide(
        Layer.mergeAll(
          AuditLogPlugin({ strict }).pipe(
            Layer.provide(Hooks.Default),
            Layer.provide(auditLogLayer(store)),
          ),
          Logger.layer([]),
        ),
      ),
    ),
  );

/** A default-deny check, its denial recorded through `auditAuthorizationDecisionTo`. */
const decideAudited = (store: typeof AuditLog.AuditStore.Service, strict: boolean) =>
  Effect.exit(
    Authorizer.use((authorizer) =>
      authorizer.check({ action: "read", resource: Entity.ref("Doc", "d-1") }),
    ).pipe(
      CurrentPrincipal.provide(Entity.ref("User", "u-1")),
      Effect.provide(
        Layer.mergeAll(
          Layer.unwrap(
            AuditLog.AuditLog.useSync((log) =>
              Authorizer.layer({
                policies: [],
                onDecision: auditAuthorizationDecisionTo(log, { strict }),
              }),
            ),
          ).pipe(Layer.provide(auditLogLayer(store))),
          Logger.layer([]),
        ),
      ),
    ),
  );

describe("AuditLogPlugin", () => {
  it.effect("appends each event it logs to the chain, without the legacy alias", () =>
    Effect.gen(function* () {
      const records: Array<AuditLog.AuditRecord> = [];
      expect(Exit.isSuccess(yield* writeAudited(memoryAuditStore(records), false))).toBe(true);
      expect(records).toMatchObject([
        {
          sequence: 1,
          event: "auth.write",
          level: "info",
          fields: {
            principal: 'User::"u-1"',
            system: false,
            action: "page:write",
            resource: 'Page::"p-1"',
          },
        },
      ]);
    }),
  );

  it.effect("lets the operation through when the append fails, by default", () =>
    Effect.gen(function* () {
      expect(Exit.isSuccess(yield* writeAudited(failingAuditStore, false))).toBe(true);
    }),
  );

  it.effect("fails the operation when the append fails, under strict", () =>
    Effect.gen(function* () {
      expectFailTag(yield* writeAudited(failingAuditStore, true), "AuthError");
    }),
  );

  it.effect("records authorization denials, and fails the check under strict", () =>
    Effect.gen(function* () {
      const records: Array<AuditLog.AuditRecord> = [];
      expect(yield* decideAudited(memoryAuditStore(records), false)).toEqual(Exit.succeed(false));
      expect(records).toMatchObject([{ event: "authz_fail", level: "error" }]);
      expect(yield* decideAudited(failingAuditStore, false)).toEqual(Exit.succeed(false));
      expectDieTag(yield* decideAudited(failingAuditStore, true), "AuthError");
    }),
  );
});
