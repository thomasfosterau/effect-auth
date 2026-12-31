/**
 * The core's published conformance suites for the stores over the tables
 * `CoreTables` declares, on PGlite and on `node:sqlite`.
 */

import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { eq } from "@thomasfosterau/effect-orm";
import { afterAll, beforeAll, describe, expect } from "vite-plus/test";
import * as AccountActivityStore from "./AccountActivityStore.ts";
import * as AccountLockoutStore from "./AccountLockoutStore.ts";
import * as AuditStore from "./AuditStore.ts";
import { resolveSchema, writeValues } from "./Columns.ts";
import * as DualAuthorizationStore from "./DualAuthorizationStore.ts";
import { OrmDatabase } from "./Database.ts";
import * as EmailOtpStore from "./EmailOtpStore.ts";
import * as MagicLinkStore from "./MagicLinkStore.ts";
import * as MultiFactorStore from "./MultiFactorStore.ts";
import * as OAuthStores from "./OAuthStores.ts";
import * as OrganizationStores from "./OrganizationStores.ts";
import * as PendingMultiFactorStore from "./PendingMultiFactorStore.ts";
import * as SharedSignalsStores from "./SharedSignalsStores.ts";
import * as WebAuthnStores from "./WebAuthnStores.ts";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import { writeOptional } from "./internal.ts";
import { engines, runtime } from "./testing/Engines.ts";

const at = (millis: number) => DateTime.makeUnsafe(millis);

engines.forEach(({ label, tables, database }) => {
  const stores = runtime(
    Layer.mergeAll(
      AccountActivityStore.layer({ accountActivity: tables.accountActivity, users: tables }),
      MagicLinkStore.layer(tables),
      EmailOtpStore.layer(tables),
      PendingMultiFactorStore.layer(tables),
      AccountLockoutStore.layer(tables),
      MultiFactorStore.layer(tables),
      AuditStore.layer(tables),
      DualAuthorizationStore.layer(tables),
      SharedSignalsStores.streamLayer(tables),
      SharedSignalsStores.replayLayer(tables),
      OrganizationStores.organizationLayer(tables),
      OrganizationStores.organizationDomainLayer(tables),
      WebAuthnStores.challengeLayer(tables),
      WebAuthnStores.credentialLayer(tables),
      OAuthStores.oauthStateLayer(tables),
      OAuthStores.oauthAccountLayer({ oauthAccounts: tables.oauthAccounts, users: tables }),
    ),
    database,
  );
  beforeAll(() => stores.runPromise(Effect.void));
  afterAll(() => stores.dispose());

  const users = resolveSchema(tables).users;
  const seedUser = (user: Auth.Types.User) =>
    Effect.gen(function* () {
      const { client } = yield* OrmDatabase;
      const db = yield* client;
      yield* db.insert(users.table).values(
        writeValues(users, {
          id: user.id,
          name: writeOptional(user.name),
          image: writeOptional(user.image),
          attributes: user.attributes,
          createdAt: user.createdAt,
          updatedAt: user.updatedAt,
        }),
      );
    }).pipe(Effect.orDie);
  conformance(
    `${label}: AccountActivityStore`,
    Testing.accountActivityStoreConformance({ seedUser }),
    (effect) => stores.runPromise(effect),
  );
  conformance(`${label}: MagicLinkStore`, Testing.magicLinkStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: EmailOtpStore`, Testing.emailOtpStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(
    `${label}: PendingMultiFactorStore`,
    Testing.pendingMultiFactorStoreConformance(),
    (effect) => stores.runPromise(effect),
  );
  conformance(`${label}: OrganizationStore`, Testing.organizationStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(
    `${label}: OrganizationDomainStore`,
    Testing.organizationDomainStoreConformance(),
    (effect) => stores.runPromise(effect),
  );
  conformance(
    `${label}: DualAuthorizationStore`,
    Testing.dualAuthorizationStoreConformance(),
    (effect) => stores.runPromise(effect),
  );
  conformance(`${label}: SsfStreamStore`, Testing.ssfStreamStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: SsfReplayStore`, Testing.ssfReplayStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: AuditStore`, Testing.auditStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: MultiFactorStore`, Testing.multiFactorStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: ChallengeStore`, Testing.challengeStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: CredentialStore`, Testing.credentialStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );
  conformance(`${label}: OAuthAccountStore`, Testing.oauthAccountStoreConformance(), (effect) =>
    stores.runPromise(effect),
  );

  describe(`${label}: store behaviour beyond the conformance suites`, () => {
    it.effect("OAuthStateStore replaces a state whole, and keeps a link state's user", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.OAuth.OAuthStateStore;
            const state: Auth.OAuth.OAuthState = {
              state: "st-link",
              provider: "github",
              codeVerifier: "cv",
              nonce: "n-1",
              linkUserId: "user-1",
              createdAt: at(1_000),
              expiresAt: at(601_000),
            };
            yield* store.create(state);
            expect(yield* store.consume("st-link")).toEqual(Option.some(state));
            expect(Option.isNone(yield* store.consume("st-link"))).toBe(true);
            yield* store.create(state);
            const { linkUserId: _, ...signIn } = state;
            yield* store.create({ ...signIn, returnTo: "/home" });
            expect(yield* store.consume("st-link")).toEqual(
              Option.some({ ...signIn, returnTo: "/home" }),
            );
          }),
        ),
      ),
    );

    it.effect("OAuthStateStore.consume hands a state to one of several concurrent callers", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.OAuth.OAuthStateStore;
            const state: Auth.OAuth.OAuthState = {
              state: "st-race",
              provider: "google",
              createdAt: at(1_000),
              expiresAt: at(601_000),
            };
            yield* store.create(state);
            const results = yield* Effect.all(
              Array.makeBy(4, () => store.consume("st-race")),
              { concurrency: "unbounded" },
            );
            expect(Array.getSomes(results)).toEqual([state]);
          }),
        ),
      ),
    );

    it.effect(
      "AccountLockoutStore.registerAttempt follows the transitions and loses no count",
      () =>
        Effect.promise(() =>
          stores.runPromise(
            Effect.gen(function* () {
              const store = yield* Auth.Plugins.AccountLockoutStore;
              const now = 1_700_000_000_000;
              const opts = { maxAttempts: 3, lockoutDurationMs: 60_000, now };
              expect(Option.isNone(yield* store.get("lockout:a"))).toBe(true);
              expect(yield* store.registerAttempt("lockout:a", opts)).toEqual({ failures: 1 });
              expect(yield* store.registerAttempt("lockout:a", opts)).toEqual({ failures: 2 });
              const third = yield* store.registerAttempt("lockout:a", opts);
              expect(third).toEqual({ failures: 3, lockedUntil: now + 60_000 });
              expect(yield* store.registerAttempt("lockout:a", opts)).toEqual(third);
              expect(
                yield* store.registerAttempt("lockout:a", { ...opts, now: now + 120_000 }),
              ).toEqual({ failures: 1 });
              yield* store.delete("lockout:a");
              expect(Option.isNone(yield* store.get("lockout:a"))).toBe(true);
              yield* Effect.all(
                Array.makeBy(25, () =>
                  store.registerAttempt("lockout:burst", { ...opts, maxAttempts: 100 }),
                ),
                { concurrency: "unbounded" },
              );
              expect(
                Option.map(
                  yield* store.get("lockout:burst"),
                  (accountLockoutRecord) => accountLockoutRecord.failures,
                ),
              ).toEqual(Option.some(25));
            }),
          ),
        ),
    );

    it.effect("AccountLockoutStore locks immediately when the threshold is one", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.Plugins.AccountLockoutStore;
            const now = 1_700_000_000_000;
            expect(
              yield* store.registerAttempt("lockout:immediate", {
                maxAttempts: 1,
                lockoutDurationMs: 60_000,
                now,
              }),
            ).toEqual({ failures: 1, lockedUntil: now + 60_000 });
          }),
        ),
      ),
    );

    it.effect("CredentialStore.recordAuthentication accepts zero and advancing counters", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.MultiFactor.CredentialStore;
            const credential: Auth.MultiFactor.WebAuthnCredential = {
              id: "credential-counter",
              userId: "user-counter",
              publicKey: new Uint8Array([1, 2, 3]),
              algorithm: -7,
              counter: 0,
              createdAt: at(1_000),
              backupEligible: true,
              backupState: false,
            };
            yield* store.create(credential);
            expect(
              yield* store.recordAuthentication(credential.id, {
                counter: 0,
                backupEligible: true,
                backupState: true,
              }),
            ).toEqual(Option.some({ ...credential, backupState: true }));
            expect(
              yield* store.recordAuthentication(credential.id, {
                counter: 2,
                backupEligible: true,
                backupState: true,
              }),
            ).toEqual(Option.some({ ...credential, counter: 2, backupState: true }));
            expect(
              yield* store.recordAuthentication(credential.id, {
                counter: 2,
                backupEligible: true,
                backupState: true,
              }),
            ).toEqual(Option.none());
          }),
        ),
      ),
    );

    it.effect("ChallengeStore reads an unknown ceremony as missing", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const { client } = yield* OrmDatabase;
            const db = yield* client;
            yield* db
              .insert(tables.webauthnChallenges)
              .values({
                challenge: "AAEC",
                ceremony: "future",
                userId: Option.none(),
                expiresAt: at(60_000),
              })
              .asEffect();
            const store = yield* Auth.MultiFactor.ChallengeStore;
            expect(yield* store.get(new Uint8Array([0, 1, 2]))).toEqual(Option.none());
          }),
        ),
      ),
    );

    it.effect("DualAuthorizationStore writes initial approvals and rejects an unknown status", () =>
      Effect.promise(() =>
        stores.runPromise(
          Effect.gen(function* () {
            const store = yield* Auth.DualAuthorization.DualAuthorizationStore;
            const request: Auth.DualAuthorization.DualAuthorizationRequest = {
              id: "dual-initial-approval",
              action: { type: "Action", id: "transfer" },
              resource: { type: "Account", id: "account" },
              context: {},
              requester: { type: "User", id: "requester" },
              createdAt: at(1_000),
              expiresAt: at(60_000),
              status: "pending",
              approvals: [
                {
                  approver: { type: "User", id: "approver" },
                  approvedAt: at(2_000),
                  authenticationMethods: ["passkey"],
                  authenticatedAt: at(1_500),
                },
              ],
            };
            yield* store.create(request);
            expect(yield* store.get(request.id)).toEqual(Option.some(request));
            const { client } = yield* OrmDatabase;
            const db = yield* client;
            yield* db
              .update(tables.dualAuthorizations)
              .set({ status: "future" })
              .where(eq(tables.dualAuthorizations.id, request.id))
              .asEffect();
            expect(yield* Effect.flip(store.get(request.id))).toBeInstanceOf(Auth.Errors.AuthError);
          }),
        ),
      ),
    );
  });
});
