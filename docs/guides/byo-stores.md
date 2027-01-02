# Bring your own store

effect-auth's core (`@thomasfosterau/effect-auth`) depends on `effect` alone — no database driver, no ORM. Every place a feature needs to read or write something durable, it asks for a small `Context.Service` contract instead: `SessionStore`, `UserStore`, `OAuthAccountStore`, and so on. This is the library's answer to "do you support Prisma/Kysely/Mongo?" — you implement the contracts your app uses, over whatever client you already have, and every feature built on them lights up.

If your database is SQLite, Cloudflare D1 or Postgres (via `effect/sql`), or Postgres or MySQL (via Drizzle, three stores), a ready-made implementation already exists (§6) — reach for one of those before writing your own. This guide is for everyone else: Mongo, DynamoDB, Prisma, a REST backend, whatever `db` client you already have.

## 1. Conventions every store follows

All 42 store contracts in core (§5) share the same shape, so once you've implemented one the rest are the same exercise:

- **A contract is a plain object typed `typeof Auth.XStore.Service`.** There's nothing to extend or subclass — write an object whose methods match the interface and provide it with `Layer.succeed(Auth.XStore)(impl)`. (`SessionStore` and `UserStore` live at the package root; a handful of contracts are namespaced — `Auth.Email.*`, `Auth.OAuth.*`, `Auth.Password.*`, `Auth.Plugins.*`, `Auth.MultiFactor.*` — see the exact path in §5.)
- **Lookups return `Option.none()` on a miss, never throw or fail.** A service converts `None` into a typed domain error (`SessionNotFoundError`, `UserNotFoundError`, …) at its own layer — the store just reports what it found.
- **Deletes of an unknown id are no-ops**, not errors. `deleteByUserId`/ `deleteByEmail`-style bulk deletes succeed (silently) when there's nothing to delete.
- **Every store that keeps rows per user can delete them all for one user**. `SessionStore`, `ApiKeyStore`, `OAuthAccountStore`, `CredentialStore` (passkeys), `TrustedDeviceStore`, `OidcTokenStore`, `OidcConsentStore`, `EmailVerificationStore`, `PasswordResetStore` and `AccountManagementStore` each have a required `deleteByUserId`; `MultiFactorStore` is keyed by user id, so its `delete(userId)` is the same thing, and `IdentifierStore` has `deleteByUser`. Delete only that user's rows, and nothing for a user with none. Deleting a user (`AdminService.removeUser`, `AccountManagementService.confirmAccountDeletion`, `AnonymousService.linkAccount`) calls each one present in its layer's context or in the context it is called in, then revokes the sessions, deletes the identifiers, and deletes the user row last, so a failure part-way leaves the user rather than rows naming a user who no longer exists. The library adds no foreign keys and relies on no cascade. Nothing wraps the calls in a transaction for you; if your stores share one, run the deleting call inside it to make it atomic. `UserServiceStore.delete` deletes the user row only.
- **Infrastructure failures become `Errors.AuthError`, with `cause` set to the original error.** Every store method's error channel is `AuthError` (or `never` for the couple of methods that are documented as always succeeding). Wrap your driver calls with `Effect.tryPromise`/`Effect.try` and map failures through `new Errors.AuthError({ message: "...", cause })` — never let a driver exception surface as an unhandled defect, and never drop `cause` (it's what makes a production incident readable).
- **Domain records use `DateTime.Utc` instants and plain JS values at the store boundary.** `User`, `Session`, `Identifier` and the other records are `Schema.Struct`s with `Schema.DateTimeUtc` fields and a `Schema.Record` `attributes` bag: your store receives and must return `DateTime.Utc` values and a plain object, not driver-specific types (convert with `DateTime.makeUnsafe` in and `DateTime.toEpochMillis` or `DateTime.toDateUtc` out). Codec choice is yours: `packages/effect-auth/src/sql` stores dates as epoch-millisecond integers and `attributes` as a JSON `TEXT` column; `packages/drizzle` keeps native column types per dialect (`timestamptz`/`jsonb` on Postgres) and lets the driver round-trip them directly. Pick whatever your database does best and convert at the edges of your store implementation.
- **Bearer secrets are handed to you pre-hashed.** Session ids, magic-link/ verification/reset/one-time tokens, API keys, and OIDC codes/tokens are all SHA-256 hex digests (`hashToken` in `TokenHash.ts`) by the time they reach a store — the raw secret is never persisted, so your store just indexes on the digest string like any other primary key. You don't need to hash anything yourself.

## 2. Atomicity: what MUST be a single indivisible operation

Most store methods are ordinary CRUD and tolerate a read-then-write implementation. A few are security-load-bearing and **must** be one atomic operation (a single `UPDATE ... RETURNING`/`INSERT ... ON CONFLICT` statement, a conditional delete, a compare-and-swap — whatever your backend's equivalent is) because a read-modify-write race there is directly exploitable, not just a minor undercount:

- **`AccountLockoutStore.registerAttempt`** (`src/plugins/AccountLockout.ts`). The whole failures-in/lock-out transition — active lock unchanged, expired lock resets to 1, otherwise increment, crossing `maxAttempts` sets `lockedUntil` — must happen in one statement. A read-modify-write implementation lets concurrent sign-in attempts race the counter and undercounts failures, which weakens the brute-force protection the whole feature exists to provide. `packages/effect-auth/src/sql`'s implementation (`makeAccountLockoutStore`) is a single `INSERT ... ON CONFLICT(key) DO UPDATE` with the whole transition encoded in `CASE` expressions — copy that shape.
- **`SamlReplayStore.consume`** (`src/Saml.ts`). Must be an atomic get-and-delete: two concurrent callers passing the same assertion/request id must not both receive the record — the loser gets `None`. This is the one-time-use replay guard for SAML AuthnRequest and assertion ids; a non-atomic implementation reopens the replay window the store exists to close. Implement it as a conditional `DELETE ... RETURNING` (or compare-and-swap), the same way `DeviceAuthorizationStore.claimApproval` does.
- **`OAuthStateStore.consume`** (`src/oauth/OAuth.ts`). Must be an atomic get-and-delete: it is the single-use guard on every OAuth and OIDC SSO callback `state`, spent before the code is exchanged. Two concurrent callbacks carrying the same state must not both receive the entry — the loser gets `None`. `packages/effect-auth/src/sql` implements it as one `DELETE ... RETURNING`; on Redis use `GETDEL`. The `KeyValueStore` default (`OAuthStateStoreKV`) serializes it within its process only, because a `KeyValueStore` has no get-and-delete.
- **Every single-use token store's `consume`**: `MagicLinkStore`, `Auth.Password.PasswordResetStore`, `Auth.Email.EmailVerificationStore`, `OneTimeTokenStore`, `OidcCodeStore` (authorization codes and consent requests), `OidcTokenStore` (refresh rotation spends the presented token with it) `Auth.MultiFactor.PendingMultiFactorStore` (which drops the challenge's failed-attempt count too), `Auth.MultiFactor.ChallengeStore` (WebAuthn, spent before the response is verified), `Auth.Email.EmailOtpStore` and `PhoneOtpStore` (spent after the code matches), `Auth.MultiFactor.OtpSecondFactorStore` and `GoogleOneTapNonceStore` (keyed on the nonce's digest). Each is a required atomic get-and-delete: of concurrent callers passing one token, exactly one receives the record and the rest get `None`. The services still `get` first to check expiry and the gate, then spend with `consume` and refuse a `None`, so a `get` then a `delete` would let two concurrent redemptions both sign in, both reset the password, both receive tokens for one authorization code (RFC 6749 §4.1.2) or fork a refresh family. Implement it as one `DELETE ... RETURNING` (SQLite, D1, PostgreSQL; `packages/effect-auth/src/sql` does), Redis `GETDEL`, or a conditional delete whose affected-row count says whether this call removed the row (MySQL has no `RETURNING`; `packages/drizzle`'s token store reads the row, deletes it and hands it back only on one affected row). The `KeyValueStore` defaults serialize it under a store-owned semaphore, which holds within one process only. The conformance suites (`Testing.magicLinkStoreConformance`, `oneTimeTokenStoreConformance`, `oidcCodeStoreConformance`, `challengeStoreConformance`, `emailOtpStoreConformance`, `phoneOtpStoreConformance`, `otpSecondFactorStoreConformance`, `googleOneTapNonceStoreConformance`, and the email-verification, password-reset, OIDC-token and pending-multi-factor suites) each run a concurrent-redemption case.
- **`CredentialStore.recordAuthentication`** (`src/multifactor/WebAuthn.ts`). A passkey sign-in writes the new signature counter and backup flags through it, as a compare-and-set: only while the stored counter is below the new one (or both are 0, an authenticator without a counter), answering `None` otherwise. Two concurrent assertions reporting one counter (a cloned authenticator) must not both pass. `Auth.MultiFactor.applyCredentialUse` is the contract as a pure function; on SQL it is one `UPDATE ... WHERE counter < ? ... RETURNING`.
- **`Auth.MultiFactor.MultiFactorStore.useTotpCounter` and `useBackupCode`**. They spend a TOTP time step and a backup code, and resolve to whether this call spent it. Each must be a compare-and-set on the stored record: `useTotpCounter` is `UPDATE ... SET last_used_counter = ? WHERE user_id = ? AND verified AND (last_used_counter IS NULL OR last_used_counter < ?)`, `useBackupCode` writes the list without the code only where the stored list is still the one it read (retrying when a concurrent spend of another code moved it). Neither may write a record that is gone, so a concurrent `disable` stays disabled. A read-modify-write `upsert` here accepts one code twice, across two challenges. `Testing.multiFactorStoreConformance` checks both, concurrency included.
- **`DeviceAuthorizationStore.claimApproval`** (`src/DeviceAuthorization.ts`). Must atomically consume an approved record: if it exists and is `"approved"`, delete it and return it; otherwise return `None`. Two concurrent polls on the same approved `device_code` must each see at most one win — a read-then-delete implementation lets both polls mint a session from the same approval.
- **`DeviceAuthorizationStore.settle` and `touch`** (`src/DeviceAuthorization.ts`). `settle` records a decision only on a record that is still `"pending"` and unexpired, in one conditional write (`UPDATE … WHERE status = 'pending' AND expires_at >= ? RETURNING`), and returns `None` otherwise, so a denial is never overwritten by an approval. `touch` writes only `lastPolledAt` or `interval` and returns the record as it now stands: a poll that writes the whole record back from an earlier read can undo a decision made in between. `memoryDeviceAuthorizationStore` in `/testing` is the reference.
- **Every attempt counter that caps guesses**: `EmailOtpStore` / `PhoneOtpStore.incrementAttempts`, `OtpSecondFactorStore.incrementAttempts`, `PendingMultiFactorStore.recordFailedAttempt` and `AccountLockoutStore.registerAttempt`. The services count an attempt _before_ they compare the code or check the password, and compare only when the count the store returns is within the cap, so the count is the limit itself: two concurrent calls must never return the same number, or a burst of parallel guesses would all be compared under the cap (with `maxAttempts` 3, a few hundred concurrent requests would get a few hundred tries at the code). Implement each as one atomic increment (`UPDATE ... SET attempts = attempts + 1 ... RETURNING`, Redis `INCR`), never a read then a write. The code stores' `incrementAttempts` returns `None` when the pair or challenge has no code, which the service answers as a missing code. The `KeyValueStore` defaults run their counters under a per-store semaphore, so they hold within one process only.
- **`UserServiceStore.updateProfile` and `updateAttributes`** (`src/User.ts`), and the same two methods on `ScimUserStore`. The admin, SCIM, account-management and user services write a user only through them, never `update`: the attribute bag holds `banned`, `banExpires`, `role` and `scimDeactivated`, so a profile edit that wrote back the bag it read would undo a ban, demotion or deprovisioning that landed in between. `updateProfile` writes only the named profile fields and `updatedAt`. `updateAttributes` drops the keys `remove` names, then writes those of `set`, against the bag as it is when the write lands; a store that keeps the bag in one column makes it a compare-and-set and re-reads when it loses. Both return the user as stored after the write, or `None` for an unknown id. `packages/effect-auth/src/sql` guards its `UPDATE ... RETURNING` on the bag's stored text; `packages/drizzle` (no `RETURNING`) guards on `updatedAt`, which each of its bag writes moves forward by at least a millisecond, and checks the affected-row count. `applyProfileUpdate` / `applyAttributesUpdate` are the contract as pure functions, and `Testing.memoryUserUpdates(map)` implements both over a map. `Testing.userServiceStoreConformance` has a concurrent-writers case. `update` stays the whole-record write, for seeding and imports.
- **`SessionStore.setAttributes`** (`src/SessionStore.ts`). `SessionService.setSessionAttributes` and device-bound session registration write through it. Must merge `update.set` into the stored bag as it is when the write lands, and write nothing else; with `unlessPresent`, only while the bag does not hold that key, decided in the same step. Return the session as stored after it, or `None` when nothing was written. Never implement it as `get` then `update`: of two overlapping writes one would be lost, and a lost device key leaves the session unbound. A store that keeps the bag in one column makes it a compare-and-set and re-reads when it loses: every SQL store here guards its `UPDATE` on the bag's stored text. `applySessionAttributes` is the contract as a pure function.
- **`CredentialStore.rename`** (`src/multifactor/WebAuthn.ts`). Must write only `name`, and return the passkey as stored after it, or `None` for an unknown id. A whole-record write would roll back the signature counter and backup flags of a sign-in that landed meanwhile.
- **`OrganizationDomainStore.recordVerification`** (`src/Organization.ts`). Must write only `verificationState` and `verifiedAt` (cleared for a failed check), and only while the stored claim still has the state and token of the `checked` one, in one conditional write; `None` otherwise. The check waits on DNS, so an operator's attestation can land in between and must stand. `applyDomainVerification` is the contract as a pure function.
- **`SessionStore.touch`** (`src/SessionStore.ts`). The sliding refresh on every validated request. Must set `lastActivityAt` and `expiresAt`, and nothing else, on a session that still exists and whose `expiresAt` is not before `touch.lastActivityAt`, in one atomic step, and return the session as stored after it, or `None` when none matched. Never implement it as `get` then `update`, and never as an upsert: the refresh runs on ordinary requests, so a whole-record write from its read would undo a concurrent attribute change (an organization switch, an elevation), and an upsert would bring back a session signed out meanwhile. `packages/effect-auth/src/sql` uses one `UPDATE ... WHERE id = ? AND expires_at >= ? RETURNING *`. `SessionService.validateSession` answers a `None` as `SessionNotFoundError`.
- **`ApiKeyStore.update`** (`src/ApiKey.ts`). Must write only the fields `changes` names, in one atomic step, and return the record as stored after it, or `None` when no key has the id. Never write the whole record back from an earlier read: an owner's rename would restore a use spent meanwhile, or re-enable a key disabled meanwhile. On SQL it is one `UPDATE ... SET <those columns> ... WHERE id = ... RETURNING`; `applyApiKeyChanges` is the same contract as a pure function.
- **An `update` never inserts.** `ScimConnectionStore.update`, `OidcClientStore.update` and every other store's `update` write a row that exists and change nothing when it is gone. A request in flight may write a record that was revoked or deleted after it was read, so an upsert brings it back, its credential with it.
- **`ApiKeyStore.recordUse`** (`src/ApiKey.ts`). Must spend one use of a key in one atomic step, moving only the usage fields: the key must exist, be enabled and not have expired at `usedAt`; a `refill` applies only while `lastRefillAt` still equals `refill.from`; a set `remaining` must then be above zero, and drops by one; `lastUsedAt` and `updatedAt` become `usedAt`. Return the record as stored after it, or `None` when any condition fails. Never implement it as `get` then `update`: a verify that writes the whole record back from its read restores a key its owner disabled, narrowed or re-expired meanwhile, and lets concurrent verifies of a key with one use left all pass. `packages/effect-auth/src/sql` uses one `UPDATE ... WHERE ... RETURNING` with `remaining` computed in SQL; `applyApiKeyUse` is the same contract as a pure function, for a store that can run it under a lock or a compare-and-set of its own.
- **`IdentifierStore`'s `(type, value)` uniqueness** (`src/Identifier.ts`). `create` isn't itself required to be a single statement, but the `(type, value)` pair _must_ be enforced unique by the store (a real unique index/constraint), not just checked in application code first. The `claimIdentifier` helper's race-repair logic depends on a concurrent duplicate `create` actually failing — it re-checks `getByValue` after a failed `create` and only then decides between "someone beat you to this email" (`IdentifierTakenError`) and a genuine infrastructure error. Without a real unique constraint, two concurrent sign-ups can both claim the same email. `getByValue` is expected to read its own writes: a lookup straight after a `create` sees the record. `UsernameService.signUp` asks it who holds the address a sign-up has just claimed, to tell a real sign-up from the anti-enumeration stand-in; when it reports no holder (a cache of negative lookups, as on Cloudflare KV, can), it falls back to `UserStore.get` on the new user's id, which no stand-in has. If `getByValue` can lag, `UserStore.get` must still read its own writes, or a fresh sign-up through `UsernameService` is taken for the stand-in and its username is left unclaimed.
- **`Auth.OAuth.OAuthAccountStore`'s `(provider, providerId)` uniqueness and its writes** (`src/oauth/OAuthAccount.ts`). Enforce the pair unique with a real unique index, and make `create` a plain `INSERT` that fails with `AuthError` when the pair is already linked, never an upsert: `OAuthService` re-reads the pair after a refused `create` and reports `OAuthAccountConflictError`, as `claimIdentifier` does for identifiers, so two concurrent first sign-ins with one provider account cannot both win, and a link cannot silently move to another user. `update` is keyed on `id`, refreshes only the tokens and profile fields, never changes `userId` and never creates a link (`UPDATE ... WHERE id = ? RETURNING *`, `None` when no link has that id). `linkToUser` is the one write that changes `userId`: it updates an existing link only, and only one that is unlinked (empty `userId`) or already that user's (`UPDATE ... WHERE provider = ? AND provider_id = ? AND user_id IN ('', ?)`); a link another user holds is refused with `AuthError` and left as it is. `Testing.oauthAccountStoreConformance` has a duplicate-link case, an update case and a linkToUser case.
- **`SessionStore.update` never creates a session** (`src/SessionStore.ts`). It is an `UPDATE ... WHERE id = ?`, never an upsert or a bare `map.set`: a session signed out or revoked (`deleteByUserId`) between the caller's read and its write must stay gone. `Testing.sessionStoreConformance` checks it.
- **`RateLimitStore.takeToken`** (`src/RateLimit.ts`). Takes one token from the key's bucket in one atomic step and returns whether it was granted with the bucket as stored after it; `Auth.RateLimit.takeFromBucket` is the contract as a pure function (refill whole intervals since `refilledAt`, cap at `capacity`, a refused take changes nothing). The default `Hooks` draw every password, second-factor and one-time-code guess from it when built with `Hooks.layerRateLimited`, so a read-modify-write lets a burst of parallel guesses all take the last token. `./sql` is one upsert; drizzle a compare-and-set retried on a lost race. `Testing.tokenBucketStoreConformance` checks it, a concurrent case included. (The `EmailOtpStore` / `PhoneOtpStore` failure budget, `getFailures` / `recordFailure` / `clearFailures`, is no longer written by the services.)
- **`IdentifierStore.getByValue` matches exactly** (`src/Identifier.ts`). Compare `value` byte for byte, never under a case-, accent- or width-insensitive collation: the services hand it values they have already normalized. MySQL's default `utf8mb4_0900_ai_ci` finds `bob@example.com` for `bob@exämple.com`, which would point a reset or magic link for a look-alike address at another account; declare the column `utf8mb4_bin` (`packages/drizzle` does, and exports `MySql.binaryVarchar`). The core services read every identifier through `Auth.Identifier.lookupIdentifier`, which treats a returned record whose `type` or `value` differs from the one asked for as a miss and logs a warning, so a loose store fails closed, but a sign-up on it then fails on the unique index instead of reporting the address as taken. `identifierStoreConformance` (`@thomasfosterau/effect-auth/testing`) checks it.
- **`IdentifierStore.create` refusals** (`src/Identifier.ts`). A store that cannot hold an identifier by its own shape (one email per user, emails only) fails `create` with `IdentifierRefusedError`, not `AuthError`. SCIM answers it with `409 uniqueness`, so an IdP sees a request it can reconcile rather than a server failure; the other flows report it as an `AuthError`, since the store cannot serve them at all.
- **`IdentifierStore.replace`** (`src/Identifier.ts`), which email change confirms through. It is a required member of the contract, so every custom `IdentifierStore` implements it. It must never leave the user holding neither identifier: write the new one before you release the old one, in one transaction if your database has them (`packages/effect-auth/src/sql` uses `sql.withTransaction`), or as one statement when both values live in one row (`packages/drizzle`'s single-table store runs one `UPDATE ... WHERE id = ? AND email = <old>`). Rely on the same unique constraint as `create` to refuse a value another user holds, before anything is released; `replaceIdentifier` re-reads the pair and reports that as `IdentifierTakenError`. Return `None`, writing nothing, when `from` no longer matches a record by `id`, `userId`, `type` and `value`. Make the release a compare-and-swap: delete `from` only where all four still match (`DELETE ... RETURNING`, or the affected-row count where your driver reports one), and when it deletes nothing, take the claim back and return `None`. Then of two concurrent replaces of the same `from` with different values, one succeeds and the other resolves to `None`; `packages/effect-auth/src/sql` does this. Three stores leave a gap here. On D1 (`packages/alchemy-cloudflare`), which has no transactions, taking the claim back is a statement of its own, so a failure before it leaves the user holding both new values. `IdentifierStoreKV` checks `from` before it writes and releases it unguarded, so on a backend that interleaves its calls both replaces can succeed and the user holds both new values. (`packages/drizzle`'s default store releases with a `DELETE` guarded on all four fields and takes its claim back when the affected-row count is zero.) `Testing.identifierStoreConformance` runs two concurrent replaces of one `from`. Start with `Auth.Identifier.replaceInputError(from, to)` so a `to` for another user, another type, with `from`'s own id or with the same value is refused like every other store refuses it.

A second tier is **strongly recommended** atomic (packages/effect-auth/src/sql and packages/alchemy-cloudflare both treat these as single `INSERT ... ON CONFLICT ... DO UPDATE` / `UPDATE ... RETURNING` statements, never a separate SELECT then write): `RateLimitStore.set`/`increment`, `Auth.MultiFactor.MultiFactorStore.upsert` (enrolment and regeneration only; the spends are the must-be-atomic methods above), and the `Email`/`PhoneOtpStore` `upsert`. A race here drops a rate-limit tick or loses one of two concurrent writes, so a read-modify-write implementation is a legitimate starting point, but reach for a real atomic statement once your driver supports one. The `KeyValueStore`-backed defaults in `KeyValueStores.ts` document taking the read-modify-write shortcut here deliberately, for exactly this reason.

## 3. Worked example: SessionStore + UserStore + IdentifierStore

The three contracts every credential-based sign-in flow touches, over an imaginary async `db` client (`db.query(sql, params)` returns rows, `db.execute(sql, params)` returns nothing):

```ts
import { Effect, Layer } from "effect";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";

// Your driver — swap for pg/mysql2/mongodb/whatever you actually have.
declare const db: {
  query: <Row>(sql: string, params: readonly unknown[]) => Promise<Row[]>;
  execute: (sql: string, params: readonly unknown[]) => Promise<void>;
};

const infra =
  (label: string) =>
  (cause: unknown): Auth.Errors.AuthError =>
    new Auth.Errors.AuthError({ message: `${label} failed`, cause });

// ---------------------------------------------------------------------------
// SessionStore — session.id is always the SHA-256 hash of the bearer token.
// ---------------------------------------------------------------------------

interface SessionRow {
  id: string;
  user_id: string;
  expires_at: number;
  created_at: number;
  last_activity_at: number;
  attributes: string;
}

const rowToSession = (row: SessionRow): Auth.Types.Session => ({
  id: row.id,
  userId: row.user_id,
  expiresAt: DateTime.makeUnsafe(row.expires_at),
  createdAt: DateTime.makeUnsafe(row.created_at),
  lastActivityAt: DateTime.makeUnsafe(row.last_activity_at),
  attributes: JSON.parse(row.attributes),
});

const sessionStore: typeof Auth.SessionStore.SessionStore.Service = {
  create: (session) =>
    Effect.tryPromise({
      try: () =>
        db.execute(
          `INSERT INTO sessions (id, user_id, expires_at, created_at, last_activity_at, attributes)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [
            session.id,
            session.userId,
            DateTime.toEpochMillis(session.expiresAt),
            DateTime.toEpochMillis(session.createdAt),
            DateTime.toEpochMillis(session.lastActivityAt),
            JSON.stringify(session.attributes),
          ],
        ),
      catch: infra("session.create"),
    }).pipe(Effect.as(session)),

  get: (sessionId) =>
    Effect.tryPromise({
      try: () => db.query<SessionRow>("SELECT * FROM sessions WHERE id = ?", [sessionId]),
      catch: infra("session.get"),
    }).pipe(Effect.map((rows) => Option.map(Array.head(rows), rowToSession))),

  update: (session) =>
    Effect.tryPromise({
      try: () =>
        db.execute(
          `UPDATE sessions SET expires_at = ?, last_activity_at = ?, attributes = ? WHERE id = ?`,
          [
            DateTime.toEpochMillis(session.expiresAt),
            DateTime.toEpochMillis(session.lastActivityAt),
            JSON.stringify(session.attributes),
            session.id,
          ],
        ),
      catch: infra("session.update"),
    }).pipe(Effect.as(session)),

  // A compare-and-set on the bag's stored text: when another writer changed it
  // since the read, read it again.
  setAttributes: (sessionId, update) =>
    Effect.gen(function* () {
      const [row] = yield* Effect.tryPromise({
        try: () => db.query<SessionRow>("SELECT * FROM sessions WHERE id = ?", [sessionId]),
        catch: infra("session.setAttributes"),
      });
      if (row === undefined) return Option.none();
      const next = Auth.SessionStore.applySessionAttributes(rowToSession(row), update);
      if (Option.isNone(next)) return Option.none();
      const written = yield* Effect.tryPromise({
        try: () =>
          db.query<SessionRow>(
            `UPDATE sessions SET attributes = ? WHERE id = ? AND attributes = ? RETURNING *`,
            [JSON.stringify(next.value.attributes), sessionId, row.attributes],
          ),
        catch: infra("session.setAttributes"),
      });
      return written[0] === undefined
        ? yield* sessionStore.setAttributes(sessionId, update)
        : Option.some(rowToSession(written[0]));
    }),

  // One guarded statement: it moves only the expiry columns and never
  // recreates a session deleted since the service read it.
  touch: (sessionId, touch) =>
    Effect.tryPromise({
      try: () =>
        db.query<SessionRow>(
          `UPDATE sessions SET expires_at = ?, last_activity_at = ?
           WHERE id = ? AND expires_at >= ? RETURNING *`,
          [
            DateTime.toEpochMillis(touch.expiresAt),
            DateTime.toEpochMillis(touch.lastActivityAt),
            sessionId,
            DateTime.toEpochMillis(touch.lastActivityAt),
          ],
        ),
      catch: infra("session.touch"),
    }).pipe(Effect.map((rows) => Option.map(Array.head(rows), rowToSession))),

  delete: (sessionId) =>
    Effect.tryPromise({
      try: () => db.execute("DELETE FROM sessions WHERE id = ?", [sessionId]),
      catch: infra("session.delete"),
    }).pipe(Effect.asVoid),

  deleteByUserId: (userId) =>
    Effect.tryPromise({
      try: () => db.execute("DELETE FROM sessions WHERE user_id = ?", [userId]),
      catch: infra("session.deleteByUserId"),
    }).pipe(Effect.asVoid),

  listByUserId: (userId) =>
    Effect.tryPromise({
      try: () => db.query<SessionRow>("SELECT * FROM sessions WHERE user_id = ?", [userId]),
      catch: infra("session.listByUserId"),
    }).pipe(Effect.map((rows) => rows.map(rowToSession))),
};

// ---------------------------------------------------------------------------
// UserStore — read-only: `get` resolves a user by id. Password hashes are
// not part of this contract; the shipped EmailPassword flow reads and
// writes its hash through `Auth.Email.EmailPasswordStore` instead.
// ---------------------------------------------------------------------------

interface UserRow {
  id: string;
  name: string | null;
  image: string | null;
  created_at: number;
  updated_at: number;
  attributes: string;
}

const rowToUser = (row: UserRow): Auth.Types.User => ({
  id: row.id,
  ...(row.name !== null ? { name: row.name } : {}),
  ...(row.image !== null ? { image: row.image } : {}),
  createdAt: DateTime.makeUnsafe(row.created_at),
  updatedAt: DateTime.makeUnsafe(row.updated_at),
  attributes: JSON.parse(row.attributes),
});

const userStore: typeof Auth.UserStore.UserStore.Service = {
  get: (userId) =>
    Effect.tryPromise({
      try: () => db.query<UserRow>("SELECT * FROM users WHERE id = ?", [userId]),
      catch: infra("user.get"),
    }).pipe(Effect.map((rows) => Option.map(Array.head(rows), rowToUser))),
};

// ---------------------------------------------------------------------------
// IdentifierStore — email/username/phone claims. `(type, value)` MUST be a
// real unique constraint (see §2) — `claimIdentifier` relies on `create`
// failing when a concurrent claim wins the race.
// ---------------------------------------------------------------------------

interface IdentifierRow {
  id: string;
  user_id: string;
  type: string;
  value: string;
  verified: number;
  verified_at: number | null;
  created_at: number;
}

const rowToIdentifier = (row: IdentifierRow): Auth.Identifier.Identifier => ({
  id: row.id,
  userId: row.user_id,
  type: row.type as Auth.Identifier.IdentifierType,
  value: row.value,
  verified: row.verified !== 0,
  ...(row.verified_at !== null ? { verifiedAt: DateTime.makeUnsafe(row.verified_at) } : {}),
  createdAt: DateTime.makeUnsafe(row.created_at),
});

const identifierStore: typeof Auth.Identifier.IdentifierStore.Service = {
  getByValue: (type, value) =>
    Effect.tryPromise({
      try: () =>
        db.query<IdentifierRow>("SELECT * FROM identifiers WHERE type = ? AND value = ?", [
          type,
          value,
        ]),
      catch: infra("identifier.getByValue"),
    }).pipe(Effect.map((rows) => Option.map(Array.head(rows), rowToIdentifier))),

  listByUser: (userId) =>
    Effect.tryPromise({
      try: () =>
        db.query<IdentifierRow>(
          "SELECT * FROM identifiers WHERE user_id = ? ORDER BY created_at ASC",
          [userId],
        ),
      catch: infra("identifier.listByUser"),
    }).pipe(Effect.map((rows) => rows.map(rowToIdentifier))),

  create: (identifier) =>
    // The UNIQUE(type, value) index does the real work: a concurrent claim
    // makes this INSERT fail, and `claimIdentifier` turns that failure into
    // `IdentifierTakenError` after re-checking `getByValue`.
    Effect.tryPromise({
      try: () =>
        db.execute(
          `INSERT INTO identifiers (id, user_id, type, value, verified, verified_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [
            identifier.id,
            identifier.userId,
            identifier.type,
            identifier.value,
            identifier.verified ? 1 : 0,
            identifier.verifiedAt === undefined
              ? null
              : DateTime.toEpochMillis(identifier.verifiedAt),
            DateTime.toEpochMillis(identifier.createdAt),
          ],
        ),
      catch: infra("identifier.create"),
    }).pipe(Effect.as(identifier)),

  replace: (from, to) => {
    const invalid = Auth.Identifier.replaceInputError(from, to);
    if (invalid !== null) return Effect.fail(invalid);
    // Claim the new value first: the UNIQUE(type, value) index refuses one
    // another user holds while `from` is still in place. Then release `from`
    // only if it still matches (a compare-and-swap), and take the claim back
    // when it does not. Wrap the statements in a transaction if your driver
    // has one; without it, a failure after the INSERT leaves the user holding
    // both, never neither.
    return Effect.tryPromise({
      try: async () => {
        await db.execute(
          `INSERT INTO identifiers (id, user_id, type, value, verified, verified_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [
            to.id,
            to.userId,
            to.type,
            to.value,
            to.verified ? 1 : 0,
            to.verifiedAt === undefined ? null : DateTime.toEpochMillis(to.verifiedAt),
            DateTime.toEpochMillis(to.createdAt),
          ],
        );
        const released = await db.query<{ id: string }>(
          "DELETE FROM identifiers WHERE id = ? AND user_id = ? AND type = ? AND value = ? RETURNING id",
          [from.id, from.userId, from.type, from.value],
        );
        if (released.length > 0) return Option.some(to);
        await db.execute("DELETE FROM identifiers WHERE id = ?", [to.id]);
        return Option.none();
      },
      catch: infra("identifier.replace"),
    });
  },

  setVerified: (id, verifiedAt) =>
    Effect.tryPromise({
      try: async () => {
        await db.execute("UPDATE identifiers SET verified = 1, verified_at = ? WHERE id = ?", [
          DateTime.toEpochMillis(verifiedAt),
          id,
        ]);
        return db.query<IdentifierRow>("SELECT * FROM identifiers WHERE id = ?", [id]);
      },
      catch: infra("identifier.setVerified"),
    }).pipe(Effect.map((rows) => Option.map(Array.head(rows), rowToIdentifier))),

  delete: (id) =>
    Effect.tryPromise({
      try: () => db.execute("DELETE FROM identifiers WHERE id = ?", [id]),
      catch: infra("identifier.delete"),
    }).pipe(Effect.asVoid),

  deleteByUser: (userId) =>
    Effect.tryPromise({
      try: () => db.execute("DELETE FROM identifiers WHERE user_id = ?", [userId]),
      catch: infra("identifier.deleteByUser"),
    }).pipe(Effect.asVoid),
};

// ---------------------------------------------------------------------------
// Wire it up — the canonical pattern for every store in the library.
// ---------------------------------------------------------------------------

const storesLayer = Layer.mergeAll(
  Layer.succeed(Auth.SessionStore.SessionStore)(sessionStore),
  Layer.succeed(Auth.UserStore.UserStore)(userStore),
  Layer.succeed(Auth.Identifier.IdentifierStore)(identifierStore),
);
```

Provide `storesLayer` underneath `Auth.SessionService.SessionService.layer(config)` and whichever sign-in feature's own store (`Auth.Email.EmailPasswordStore`, `Auth.PhoneOtp.PhoneOtpStore` + `Auth.PhoneOtp.PhoneOtpUserStore`, …) the same way — one `Layer.succeed(Auth.XStore)(impl)` per contract, merged together.

## 4. What "implement only what you use" means in practice

A store contract's methods correspond 1:1 to what the feature that owns it needs — there's no unused surface to stub out. If your app never enables WebAuthn, you never implement `ChallengeStore`/`CredentialStore`; if you don't mount the OIDC provider, `OidcClientStore`/`OidcCodeStore`/`OidcTokenStore`/ `OidcConsentStore` don't exist for you. Organizations are five stores, so an app without teams, custom roles or invitations implements two and provides `TeamStore.disabled`, `OrgRoleStore.disabled` and `InvitationStore.disabled` for the rest; one object that implements all five is offered under every tag with `Auth.Organization.organizationStores(stores)`. A handful of methods are themselves optional on the interface (`OAuthAccountStore.hasPassword`, `OAuthUserStore.updateUser`, `EmailPasswordStore.newUserId`, `MemberStore.listMembersByOrganizationPage`) — each is documented at the call site with what's skipped when it's absent. A store whose ids are not random v4 UUIDs should implement `newUserId` so the anti-enumeration stand-in's id has the same shape: with `antiEnumeration` on, sign-up answers an address another user holds with a stand-in user whose id comes from `newUserId`, or is a random UUID without it.

Every store that creates users (`EmailPasswordStore`, `OAuthUserStore`, `MagicLinkUserStore`, `EmailOtpUserStore`, `PhoneOtpUserStore`, `AdminUserStore`, `ScimUserStore`) resolves its `createUser` (`create` on `ScimUserStore`) to `Auth.UserStore.CreateUserResult`, `{ user, created }`. Report `created: true` only for a user this call inserted. A writer that finds or creates on the address reports `created: false` when it returns a user who already existed; the flow then fails with the address in use and writes nothing to that user (no password, no linked account, no verified address). When the user already exists, the writer must not modify that row either: core sees `created` only after the write, so an `INSERT … ON CONFLICT DO UPDATE` has already copied the caller's fields onto someone else's account. Use a plain `INSERT` and let the unique index on the address fail (the writer fails with `AuthError`; core then reports the address taken when it finds it held), or `INSERT … ON CONFLICT DO NOTHING` followed by a select of the existing row, reported as `created: false`. If that select finds no row (for example under a REPEATABLE READ snapshot that predates the conflicting insert), fail with `AuthError` rather than return an invented user. Never `ON CONFLICT DO UPDATE`. The input's optional `identifier` carries the address the user is created with, for a store that keeps it on the user row; a store with an identifiers table of its own can ignore it.

## 5. Every store contract in core

Grouped by cluster, in the same order the source is organized. "Namespace" is how you reach it from `import * as Auth from "@thomasfosterau/effect-auth"` (a bare name is exported at the package root); "Powers" names the service that consumes it.

**Session & identity (core spine)**

| Contract             | Namespace                               | What it holds                                                                                                                             | Powers                                                                                                        |
| -------------------- | --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `SessionStore`       | `Auth.SessionStore.SessionStore`        | Sessions keyed by the SHA-256 hash of the bearer token                                                                                    | `SessionService` — every sign-in flow                                                                         |
| `UserStore`          | `Auth.UserStore.UserStore`              | Read a user by id                                                                                                                         | Read path used across the library                                                                             |
| `UserServiceStore`   | `Auth.User.UserServiceStore`            | Get/update/delete the user record (name, image, attributes); targeted `updateProfile` / `updateAttributes`; `delete` removes the row only | `UserService` — profile updates; the last step of account deletion                                            |
| `IdentifierStore`    | `Auth.Identifier.IdentifierStore`       | Email/username/phone claims, globally unique per `(type, value)`                                                                          | Identifier epic — EmailPassword, Username, PhoneOtp, MagicLink, EmailOtp, OAuth linking, SSO, Admin, and more |
| `TrustedDeviceStore` | `Auth.TrustedDevice.TrustedDeviceStore` | Trusted-device cookie tokens, keyed by their hash                                                                                         | `TrustedDeviceService` — "remember this device" 2FA skip                                                      |

**Password & recovery**

| Contract                 | Namespace                              | What it holds                                                                     | Powers                                   |
| ------------------------ | -------------------------------------- | --------------------------------------------------------------------------------- | ---------------------------------------- |
| `EmailPasswordStore`     | `Auth.Email.EmailPasswordStore`        | Create a user; get/set the password hash; optionally mint a user id (`newUserId`) | `EmailPasswordService` — sign-up/sign-in |
| `EmailVerificationStore` | `Auth.Email.EmailVerificationStore`    | Email-verification tokens                                                         | `EmailVerificationService`               |
| `PasswordResetStore`     | `Auth.Password.PasswordResetStore`     | Password-reset tokens                                                             | `PasswordResetService`                   |
| `PasswordResetUserStore` | `Auth.Password.PasswordResetUserStore` | Set the password hash on a completed reset                                        | `PasswordResetService`                   |

**Passwordless sign-in**

| Contract             | Namespace                             | What it holds                                     | Powers                                                 |
| -------------------- | ------------------------------------- | ------------------------------------------------- | ------------------------------------------------------ |
| `MagicLinkStore`     | `Auth.MagicLink.MagicLinkStore`       | Magic-link tokens, by token and by email          | `MagicLinkService`                                     |
| `MagicLinkUserStore` | `Auth.MagicLink.MagicLinkUserStore`   | Create a user on first magic-link sign-in         | `MagicLinkService`                                     |
| `EmailOtpStore`      | `Auth.Email.EmailOtpStore`            | One active email OTP per `(email, purpose)`       | `EmailOtpService`                                      |
| `EmailOtpUserStore`  | `Auth.Email.EmailOtpUserStore`        | Create a user on first email-OTP sign-in          | `EmailOtpService`                                      |
| `PhoneOtpStore`      | `Auth.PhoneOtp.PhoneOtpStore`         | One active phone OTP per `(phoneNumber, purpose)` | `PhoneOtpService`                                      |
| `PhoneOtpUserStore`  | `Auth.PhoneOtp.PhoneOtpUserStore`     | Create a user on first phone-OTP sign-in          | `PhoneOtpService`                                      |
| `OneTimeTokenStore`  | `Auth.OneTimeToken.OneTimeTokenStore` | Generic one-time tokens                           | `OneTimeTokenService` / `redeemOneTimeTokenForSession` |

**Second factor**

| Contract                  | Namespace                                  | What it holds                                            | Powers                                             |
| ------------------------- | ------------------------------------------ | -------------------------------------------------------- | -------------------------------------------------- |
| `MultiFactorStore`        | `Auth.MultiFactor.MultiFactorStore`        | TOTP secret + backup codes per user                      | `MultiFactorService` — 2FA enrollment/verification |
| `PendingMultiFactorStore` | `Auth.MultiFactor.PendingMultiFactorStore` | Short-lived "password OK, awaiting 2FA" challenge tokens | `MultiFactorService` sign-in step                  |
| `OtpSecondFactorStore`    | `Auth.MultiFactor.OtpSecondFactorStore`    | Pending email/SMS-OTP-as-second-factor records           | `OtpSecondFactorService`                           |
| `ChallengeStore`          | `Auth.MultiFactor.ChallengeStore`          | WebAuthn challenges, each with its ceremony              | `WebAuthnService`                                  |
| `CredentialStore`         | `Auth.MultiFactor.CredentialStore`         | WebAuthn public-key credentials, with their backup flags | `WebAuthnService`                                  |

**OAuth & SSO**

| Contract                 | Namespace                                  | What it holds                                                                                                                                                                      | Powers                                                                                                     |
| ------------------------ | ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `OAuthStateStore`        | `Auth.OAuth.OAuthStateStore`               | Single-use CSRF state for the OAuth redirect round trip                                                                                                                            | `OAuthService`, `SsoService` (OIDC)                                                                        |
| `OAuthAccountStore`      | `Auth.OAuth.OAuthAccountStore`             | Linked provider accounts                                                                                                                                                           | `OAuthService` — social login, linking/unlinking                                                           |
| `OAuthUserStore`         | `Auth.OAuth.OAuthUserStore`                | Create/get/optionally update a user from a provider profile                                                                                                                        | `OAuthService`                                                                                             |
| `GoogleOneTapNonceStore` | `Auth.GoogleOneTap.GoogleOneTapNonceStore` | One Tap replay-protection nonces                                                                                                                                                   | `GoogleOneTapService`                                                                                      |
| `FedCmNonceStore`        | `Auth.FedCm.FedCmNonceStore`               | The same service as `GoogleOneTapNonceStore`, under its FedCM name                                                                                                                 | `FedCmService`                                                                                             |
| `SsoProviderStore`       | `Auth.Sso.SsoProviderStore`                | Registered OIDC/SAML SSO connections                                                                                                                                               | `SsoService` — enterprise SSO                                                                              |
| `SamlReplayStore`        | `Auth.Saml.SamlReplayStore`                | One-time consume of AuthnRequest/assertion ids, and of LogoutRequest ids                                                                                                           | SAML SP replay protection (`packages/effect-auth/src/saml`)                                                |
| `SsoSessionStore`        | `Auth.SsoSession.SsoSessionStore`          | The IdP session behind each SSO-started session; `take` is an atomic `DELETE … RETURNING`. Holds the IdP's name for the user, and joins the user purge; drop rows past `expiresAt` | Single logout in `SsoService` ([guide](saml.md#single-logout)); suite `Testing.ssoSessionStoreConformance` |

**OIDC provider**

| Contract                 | Namespace                                | What it holds                                                                                                                                                                                                                                                                        | Powers                           |
| ------------------------ | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------- |
| `OidcClientStore`        | `Auth.OidcProvider.OidcClientStore`      | Registered OIDC clients — static and dynamically registered (RFC 7591)                                                                                                                                                                                                               | `OidcProviderService`            |
| `OidcCodeStore`          | `Auth.OidcProvider.OidcCodeStore`        | Authorization codes, pending consents and requests waiting on a sign-in (which name no user)                                                                                                                                                                                         | `OidcProviderService`            |
| `OidcTokenStore`         | `Auth.OidcProvider.OidcTokenStore`       | Issued access/refresh tokens and rotation records, per-user, per-family and per-client revoke                                                                                                                                                                                        | `OidcProviderService`            |
| `OidcConsentStore`       | `Auth.OidcProvider.OidcConsentStore`     | Recorded user consent per client: its `scopes`, `claims` for a grant of single claims, and `resources` (what was granted at each protected resource; without it, every request naming one asks again). The optional `listByUserId` is what [`fedCm`](fedcm.md#be-the-provider) needs | `OidcProviderService`            |
| `OidcSessionClientStore` | `Auth.OidcLogout.OidcSessionClientStore` | Which clients to tell when a session ends; both takes are an atomic `DELETE … RETURNING`, and `listBySessionId` only reads. Purge rows past `expiresAt`. Never delete by user: [the logout](oidc-logout.md) takes them                                                               | `OidcProviderService` (optional) |

**API keys, devices, admin, orgs**

| Contract                   | Namespace                                           | What it holds                                                                | Powers                                                   |
| -------------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------- | -------------------------------------------------------- |
| `ApiKeyStore`              | `Auth.ApiKey.ApiKeyStore`                           | Hashed API keys                                                              | `ApiKeyService`                                          |
| `JwtKeyStore`              | `Auth.Jwt.JwtKeyStore`                              | JWT signing key pairs                                                        | `JwtService` / JWKS                                      |
| `DeviceAuthorizationStore` | `Auth.DeviceAuthorization.DeviceAuthorizationStore` | RFC 8628 `device_code`/`user_code` records                                   | `DeviceAuthorizationService`                             |
| `AnonymousUserStore`       | `Auth.Anonymous.AnonymousUserStore`                 | Create/delete guest users                                                    | `AnonymousService`                                       |
| `AdminUserStore`           | `Auth.Admin.AdminUserStore`                         | List/create users, admin password reset                                      | `AdminService`                                           |
| `OrganizationStore`        | `Auth.Organization.OrganizationStore`               | Organizations; deleting one deletes what the four stores below keep under it | `OrganizationService`                                    |
| `MemberStore`              | `Auth.Organization.MemberStore`                     | Memberships                                                                  | `MembershipService`                                      |
| `InvitationStore`          | `Auth.Organization.InvitationStore`                 | Invitations                                                                  | `InvitationService`                                      |
| `TeamStore`                | `Auth.Organization.TeamStore`                       | Teams and team memberships                                                   | `TeamService`                                            |
| `OrgRoleStore`             | `Auth.Organization.OrgRoleStore`                    | Custom roles                                                                 | `OrgRoleService`, `MembershipService`                    |
| `OrganizationDomainStore`  | `Auth.Organization.OrganizationDomainStore`         | Email-domain claims (one per org and domain, one verified per domain)        | `OrganizationDomainService` — domains + JIT provisioning |
| `AccountManagementStore`   | `Auth.AccountManagement.AccountManagementStore`     | Pending email-change/delete-account tokens                                   | `AccountManagementService`                               |

**Rate limiting, lockout, authorization**

| Contract              | Namespace                          | What it holds                                                       | Powers                                                                                 |
| --------------------- | ---------------------------------- | ------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| `RateLimitStore`      | `Auth.RateLimit.RateLimitStore`    | Rate-limit counters                                                 | `RateLimiter`                                                                          |
| `AccountLockoutStore` | `Auth.Plugins.AccountLockoutStore` | Atomic lockout counters (see §2)                                    | `AccountLockoutPlugin`                                                                 |
| `PolicyStore`         | `Auth.PolicyStore.PolicyStore`     | Versioned policy documents, templates, and template-linked policies | Policies-as-data — the M3 authorization framework, organization dynamic access control |

That's 42 store contracts. None are required — only implement the ones behind the features you actually enable.

## 6. Reference implementations

Prefer one of these over writing your own when it fits your stack:

- **[`packages/effect-auth/src/sql`](../../packages/effect-auth/src/sql)** — driver-agnostic over `effect/sql` (for SQLite, Cloudflare D1 and PostgreSQL; MySQL is not supported, so MySQL users take `packages/drizzle`'s MySQL tables, which cover three stores only). Implements 29 of the 47 contracts — the whole credential/session/OAuth/WebAuthn/MFA/passwordless/lockout core, plus `ApiKeyStore`, `AdminUserStore`, the five organization stores and `OrganizationDomainStore` (the last outside `layer`, as `OrganizationDomainStoreLayer`). Not yet covered: `OneTimeTokenStore`, `TrustedDeviceStore`, `PhoneOtp*Store`, the OIDC provider stores, `SsoProviderStore`, `SamlReplayStore`, `DeviceAuthorizationStore`, `GoogleOneTapNonceStore`, `JwtKeyStore`, `OtpSecondFactorStore`, `AnonymousUserStore`, `AccountManagementStore`, and `PolicyStore` — bring your own or use the `KeyValueStore` defaults for those until they land. `Stores.ts`'s module doc comment is the authoritative source for the atomicity guarantees (`ON CONFLICT ... DO UPDATE` / `UPDATE ... RETURNING` for single-row upserts and counters; `sql.withTransaction` for multi-step writes) — read it before copying the patterns into your own store.
- **[`packages/alchemy-cloudflare`](../../packages/alchemy-cloudflare)** — the same store coverage as `packages/effect-auth/src/sql`, over Cloudflare D1 via Alchemy v2, plus the `AuthSchema` infrastructure resource that reconciles the D1 schema on every deploy. Good default if you're already on D1/Alchemy; same "not yet covered" list as above.
- **[`packages/drizzle`](../../packages/drizzle)** — `SessionStore` + `UserStore` + `IdentifierStore` only, over `drizzle-orm` with PostgreSQL, SQLite, and MySQL table sets (native `jsonb`/`timestamptz` on Postgres, per-dialect mappings elsewhere) instead of `packages/effect-auth/src/sql`'s TEXT/epoch-ms codecs. Stands alone (doesn't wrap `packages/effect-auth/src/sql`) — reach for it when your app already models its schema in Drizzle and you want the auth tables in the same migration pipeline; reach for `packages/effect-auth/src/sql` instead when you need the other 40 contracts too.
- **[`KeyValueStores.ts`](../../packages/effect-auth/src/KeyValueStores.ts)** — `KeyValueStore`-backed (from `effect/persistence`) defaults for the ephemeral/token-shaped stores: OAuth state, WebAuthn challenges, rate limits, verification/reset/magic-link tokens, email OTPs, pending multi-factor challenges, and Google One Tap nonces. A natural fit for Redis, Cloudflare KV, or an in-memory map — provide any `KeyValueStore` backend (`KeyValueStore.layerMemory`, `KeyValueStore.layerFileSystem`, `KeyValueStore.layerSql`, …) underneath. Its module doc documents a deliberate read-modify-write shortcut on `RateLimitStore.increment`/`EmailOtpStore.incrementAttempts`/`EmailOtpStore.recordFailure` — fine for best-effort limiting, not for the §2 MUST-be-atomic tier.

- **[`Auth.Domain`](../../packages/effect-auth/src/domain)** — `UserStore`, `UserServiceStore`, `ApiKeyStore`, the five organization stores and `PolicyStore` over effect-domain aggregates. Instead of the contracts, your backend fills effect-domain's `Transaction`, `Outbox` and `Repository` ports and one `Records` (find and erase by field) per aggregate; `Domain.layer` then provides all of them, with the atomic rules of §2 decided for you. Index each model's `lookups`, enforce its `unique` constraints, and report a violation by the constraint's name there. `Testing.memoryDomain()` is a complete in-memory backend to read alongside, and effect-auth-orm's `Aggregates` one over SQL.

## 7. Check your store against the contract

`@thomasfosterau/effect-auth/testing` publishes executable conformance suites for the per-user deletes account deletion calls: `apiKeyStoreConformance` and `sessionStoreConformance` carry a `deleteByUserId` case, and `oauthAccountStoreConformance`, `credentialStoreConformance`, `multiFactorStoreConformance`, `trustedDeviceStoreConformance`, `oidcTokenStoreConformance`, `oidcConsentStoreConformance`, `emailVerificationStoreConformance`, `passwordResetStoreConformance` and `accountManagementStoreConformance` each check that one user's records go and another user's stay. It also publishes suites for `SessionStore`, `UserStore`, `IdentifierStore` and `ApiKeyStore`: `sessionStoreConformance`, `userStoreConformance`, `identifierStoreConformance` and `apiKeyStoreConformance`, for the WebAuthn `ChallengeStore` (a challenge round-trips with its ceremony, which keeps an authentication challenge from being redeemed as a registration): `challengeStoreConformance`, for the WebAuthn `CredentialStore` (a passkey round-trips with its backup flags and AAGUID, which the service holds an assertion's backup eligibility to, and a rename keeps a sign-in recorded meanwhile): `credentialStoreConformance`, and for the records of the five `OrganizationStores` the HTTP API addresses by id (memberships through `getMember` and `getMemberById`, team memberships through `addTeamMember`, which keeps the id it is given, and `getTeamMemberById`, custom roles through `upsertOrgRole`, which keeps a definition's id across replacements, and `getOrgRoleById`, with their updates and deletes, and the rest of the contract: organizations by id and slug, membership and invitation lists, team lists within one organization, and `deleteOrganization`'s cascade): `organizationStoreConformance`, and for `OrganizationDomainStore` (a claim through an update and a release, a DNS result recorded only while the claim is as it was checked, `getVerifiedByDomain` answering only the verified claim, both lists oldest first): `organizationDomainStoreConformance`. `deviceAuthorizationStoreConformance` checks `DeviceAuthorizationStore`: of concurrent `settle`s one decision lands and is never overwritten, `touch` writes only its poll field, and of concurrent `claimApproval`s one caller receives an approved request. `emailOtpStoreConformance` and `phoneOtpStoreConformance` check the one-time code stores, the failure budget's survival across `upsert` and `delete` included; the core runs the first over `EmailOtpStoreKV`, `./sql` and D1, and the second over `Testing.memoryPhoneOtpStore`. They check the conventions in §1 (misses are `None`, deletes of unknown ids are no-ops, instants and `attributes` round-trip), `IdentifierStore`'s `(type, value)` uniqueness from §2, and every rule of `replace`. `packages/effect-auth/src/sql` runs them over SQLite and PostgreSQL, and the core runs them over `IdentifierStoreKV`.

The module imports no test runner. A suite is a contract name and a list of cases. Each case is an `Effect` that succeeds when your store behaves and fails with a `ConformanceError` naming the contract, the case and the mismatch. A store that fails unexpectedly fails the case with its own `AuthError`. Register the cases with your own runner:

```ts
import { describe, it } from "vitest";
import { Effect } from "effect";
import * as Testing from "@thomasfosterau/effect-auth/testing";

// Your stores' tables reference users: write the row before a case uses its id.
const seedUser = (user: Auth.Types.User) => insertUserRow(user);

for (const suite of [
  Testing.sessionStoreConformance({ seedUser }),
  Testing.userStoreConformance({ seedUser }), // UserStore only reads, so seedUser is required
  Testing.identifierStoreConformance({ seedUser }),
]) {
  describe(suite.contract, () => {
    for (const testCase of suite.cases) {
      it(testCase.name, () => Effect.runPromise(testCase.run.pipe(Effect.provide(MyStoresLayer))));
    }
  });
}
```

Every case mints its own ids and values, so the cases can share one database and need no cleanup between them. The `IdentifierStore` suite uses email identifiers only, so a store that keeps one email on the user's own row passes it too. Leave out `seedUser` when none of your tables reference users.
