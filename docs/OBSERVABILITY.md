# Observability

effect-auth emits OpenTelemetry-compatible **traces** and **metrics** via
Effect's native `Tracer` / `Metric` abstractions. Both are **zero-cost no-ops**
when no backend is wired in — no conditional checks, no extra packages required.

---

## Tracing

Every key auth operation is wrapped in `Effect.withSpan`. Spans appear in any
OpenTelemetry-compatible backend (Jaeger, Honeycomb, Datadog, etc.) when a
`Tracer` is provided to the Effect runtime.

### Span names

| Span name                                 | Operation                                  |
| ----------------------------------------- | ------------------------------------------ |
| `effect-auth.sign-up`                     | User registration                          |
| `effect-auth.sign-in`                     | Credential sign-in                         |
| `effect-auth.sign-out`                    | Session invalidation                       |
| `effect-auth.create-session`              | New session creation                       |
| `effect-auth.validate-session`            | Session token validation                   |
| `effect-auth.resolve-session`             | Session resolution at an app edge          |
| `effect-auth.remote-session.read`         | Session read over a remote transport       |
| `effect-auth.remote-session.relay`        | Credential relay to a remote service       |
| `effect-auth.remote-session.api-key-read` | API-key resolution over a remote transport |
| `effect-auth.oauth.authorize`             | OAuth authorization URL generation         |
| `effect-auth.oauth.callback`              | OAuth callback / token exchange            |
| `effect-auth.oauth.refresh`               | OAuth access-token refresh                 |
| `effect-auth.token.sign`                  | JWT signing                                |
| `effect-auth.token.verify`                | JWT verification                           |
| `effect-auth.password.hash`               | Password hashing (PBKDF2 / scrypt)         |
| `effect-auth.password.verify`             | Password verification                      |
| `effect-auth.2fa.challenge`               | Multi-factor challenge creation            |
| `effect-auth.2fa.verify`                  | Multi-factor code verification             |
| `effect-auth.webauthn.register`           | WebAuthn registration verification         |
| `effect-auth.webauthn.authenticate`       | WebAuthn authentication verification       |
| `effect-auth.oidc.authorize`              | OIDC authorization endpoint                |
| `effect-auth.oidc.consent`                | OIDC consent endpoint                      |
| `effect-auth.oidc.token`                  | OIDC token endpoint                        |
| `effect-auth.oidc.userinfo`               | OIDC userinfo endpoint                     |

### Span attributes

Attributes carry only **non-PII discriminators** — never emails, passwords,
session IDs, or tokens.

| Attribute      | Values                                                 | Spans                          |
| -------------- | ------------------------------------------------------ | ------------------------------ |
| `method`       | `"email-password"`                                     | sign-in, sign-up               |
| `provider`     | `"github"`, `"google"`, …                              | oauth.authorize, oauth.refresh |
| `algorithm`    | `"pbkdf2-sha256"`, `"scrypt"`                          | password.hash, password.verify |
| `type`         | `"jwt"`, `"totp"`, `"backup-code"`                     | token.verify, 2fa.verify       |
| `auth.outcome` | `"skipped"`, `"resolved"`, `"anonymous"`, `"degraded"` | resolve-session                |
| `grant`        | `"authorization_code"`, `"refresh_token"`              | oidc.token                     |

---

## Metrics

Metrics are `Metric.counter` values exported from `src/Observability.ts` and
re-exported from the root `effect-auth` package (there is no separate
`effect-auth/Observability` subpath — it isn't one of the clustered exports in
`package.json`). They are tagged with attributes and updated inside the same
Effect pipelines as the spans.

### Counter names

| Counter                                          | Description                                                |
| ------------------------------------------------ | ---------------------------------------------------------- |
| `effect_auth_sign_in_total`                      | Sign-in attempts (by `method`, `outcome`)                  |
| `effect_auth_sign_up_total`                      | Sign-up attempts (by `method`, `outcome`)                  |
| `effect_auth_sessions_created_total`             | Sessions successfully created                              |
| `effect_auth_sessions_validated_total`           | Session validations (by `outcome`)                         |
| `effect_auth_sessions_invalidated_total`         | Sessions invalidated                                       |
| `effect_auth_session_binding_checks_total`       | Session location binding checks (by `outcome`)             |
| `effect_auth_session_resolutions_total`          | Edge resolution attempts (by `outcome`)                    |
| `effect_auth_token_verifications_total`          | Token verifications (by `type`, `outcome`)                 |
| `effect_auth_rate_limit_hits_total`              | Rate-limit threshold breaches (by `operation`)             |
| `effect_auth_multi_factor_challenges_total`      | 2FA challenges started                                     |
| `effect_auth_multi_factor_verifications_total`   | 2FA verifications (by `type`, `outcome`)                   |
| `effect_auth_oauth_callbacks_total`              | OAuth callback completions (by `outcome`)                  |
| `effect_auth_oauth_refreshes_total`              | OAuth token refreshes (by `provider`, `outcome`)           |
| `effect_auth_webauthn_registrations_total`       | WebAuthn registrations (by `outcome`)                      |
| `effect_auth_webauthn_authentications_total`     | WebAuthn authentications (by `outcome`)                    |
| `effect_auth_webauthn_counter_regressions_total` | Passkey sign-ins whose signature counter did not advance   |
| `effect_auth_oidc_token_requests_total`          | OIDC token requests (by `grant`, `outcome`)                |
| `effect_auth_delivery_sends_total`               | Off-response-path delivery sends (by `purpose`, `outcome`) |

### Attribute values

| Attribute              | Values                                                                                        |
| ---------------------- | --------------------------------------------------------------------------------------------- |
| `outcome`              | `"success"` \| `"failure"` \| `"not_found"` \| `"expired"`                                    |
| `outcome` (resolution) | `"skipped"` \| `"resolved"` \| `"anonymous"` \| `"degraded"`                                  |
| `method`               | `"email-password"`, `"oauth"`, …                                                              |
| `type`                 | `"jwt"`, `"totp"`, `"backup-code"`                                                            |
| `grant`                | `"authorization_code"`, `"refresh_token"`                                                     |
| `operation`            | First segment of the rate-limit key (e.g. `"login"`, `"signup"`)                              |
| `purpose`              | The delivery purpose (e.g. `"email-verification"`, `"password-reset"`, `"email-otp:sign-in"`) |

### Session-resolution outcomes

`SessionResolution.resolve` / `resolveFailOpen` report an `AuthOutcome` themselves — there is
no derivation for a caller to reimplement, and nothing to wire up. The four states are kept
distinct on purpose:

| Outcome     | Meaning                                                                  |
| ----------- | ------------------------------------------------------------------------ |
| `skipped`   | No credential; resolution never ran (near-zero duration by construction) |
| `resolved`  | Ran and returned a session                                               |
| `anonymous` | Ran and returned nothing — a stale or expired credential                 |
| `degraded`  | Could not run, or threw; the request was degraded to anonymous           |

`anonymous` is deliberately not folded into `skipped`: it still paid the round trip, and
merging them corrupts the duration bucket. `degraded` is deliberately not folded into
`anonymous`: the caller is signed out because something broke, which is the state worth
alerting on. See [ARCHITECTURE.md → Fail-open vs fail-closed session resolution](./ARCHITECTURE.md#fail-open-vs-fail-closed-session-resolution) for the fail-open posture that produces it.

---

## Wiring a backend

### OpenTelemetry (Node.js)

```ts
import { NodeSdk } from "@effect/opentelemetry";
import { OTLPTraceExporter } from "@opentelemetry/exporter-trace-otlp-http";
import { PrometheusExporter } from "@opentelemetry/exporter-prometheus";
import { BatchSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { Effect, Layer, ManagedRuntime } from "effect";

const ObservabilityLayer = NodeSdk.layer(() => ({
  resource: { serviceName: "my-app" },
  spanProcessor: new BatchSpanProcessor(new OTLPTraceExporter()),
  metricReader: new PrometheusExporter({ port: 9464 }),
}));

const runtime = ManagedRuntime.make(Layer.mergeAll(ObservabilityLayer /* auth layers … */));
```

### Reading metric counters in tests

The raw `Metric.Counter` instances are exported from the `effect-auth` root
barrel (e.g. `signInTotal`) so you can read their current state in unit tests:

```ts
import { signInTotal } from "@thomasfosterau/effect-auth/Observability";
import { Effect, Metric } from "effect";

const snapshot = await Effect.runPromise(Metric.value(signInTotal));
// snapshot is a MetricState.Counter
```

---

## Audit log

Spans and metrics count outcomes; the audit log records who did what. It is
the one place a subject id goes. `AuditPlugin` (`./Plugins`) logs the security
events through Effect's logger under the [OWASP Logging
Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)
names, each as the line's message with the vocabulary's `event` field:

| Event                        | When                                                            | Level   |
| ---------------------------- | --------------------------------------------------------------- | ------- |
| `user_created`               | a sign-up (`afterSignUp`)                                       | info    |
| `authn_login_success`        | a sign-in (`afterSignIn`; `secondFactorPending` on a challenge) | info    |
| `authn_login_fail`           | a failed attempt (`afterAuthenticationFailure`)                 | warning |
| `authn_login_lock`           | an attempt the account lock refused                             | warning |
| `excess_rate_limit_exceeded` | an attempt a bucket or rate limit refused                       | warning |
| `authn_password_change`      | a password reset (`afterResetPassword`)                         | info    |
| `session_logout`             | a sign-out (`afterSignOut`)                                     | info    |
| `authz_admin`                | an impersonation starting or stopping                           | warning |
| `authz_fail`                 | an authorization denial (`auditAuthorizationDecision`)          | error   |

Each line carries the user id where there is one, the session's stored id
(never the token), the method and the failure's `reason`
(`invalid-credentials`, `second-factor-failed`, `locked`, `rate-limited`,
`captcha-failed`, `banned`, `unverified`), and `sourceIp` when a `ClientIP` is
in scope. A failed attempt names the handle's type only, never the address or
username. Until 0.14 each line also carries `alias`, the message it had before
0.13 (`auth.signIn`, ...).

Every flow that fires `beforeAuthenticate` reports its failure through
`afterAuthenticationFailure` (`Hooks.reportAuthenticationFailure`), whether a
plugin refused the attempt or the credential did not check out; an
infrastructure fault (`AuthError`) is not an authentication failure and reports
nothing. Authorization decisions are not hooks: pass
`auditAuthorizationDecision` as `Authorizer.layer`'s `onDecision` to log the
denials.

### Tamper-evident audit trail

A log line can be deleted or edited by whoever holds the log store. For an
audit trail that must show tampering (SP 800-53 AU-9 and AU-9(3), the ISM's
event-log protection), use `AuditLogPlugin` instead of `AuditPlugin`: it logs
the same lines and also appends each event to `AuditLog` (`./AuditLog`), a
hash chain over an `AuditStore`.

- **The chain.** Each record holds its `sequence` (from 1, no gaps), the event,
  level and fields, the `previousDigest` of the record before, and its own
  `digest`: SHA-256 over a canonical encoding of all of it. Editing or
  deleting a record breaks the next link.
- **Checkpoints.** Every `checkpointEvery` records (default 100) and every
  `checkpointInterval` (default a minute, when there is something new), the
  log signs the head's sequence and digest with the `AuditCheckpointSigner`
  and stores the checkpoint. A writer of the database alone cannot recompute
  the chain past a checkpoint, nor delete the tail behind one, without the
  verifier noticing. `AuditCheckpointSigner.layerSigner` signs through the
  `Signer` (the same seam JWTs use, so a KMS or HSM can hold the key) and
  verifies against each key's public JWK: anyone with the public keys can
  check the anchors, which gives non-repudiation (AU-10). Keep a retired key
  listed, or its public JWK archived, as long as the trail is kept, or its
  checkpoints stop verifying. `AuditCheckpointSigner.layerRootSecret` instead
  signs with HMAC-SHA256 under the root secret's `audit-checkpoint` key, so
  only a holder of the secret can verify. Each checkpoint is also logged (`audit_checkpoint`), so a copy of
  the anchors leaves the database with the application's logs.
- **Verifying.** `AuditLog.verify({ from, to })` (or the `verify` function)
  walks the chain and answers `Intact` (with `anchoredThrough`, the last
  record a checkpoint covers) or `Broken` with the first sequence and a
  reason: `gap`, `link`, `digest`, `checkpoint-signature`,
  `checkpoint-mismatch` or `truncated`. Records after the last checkpoint are
  protected only by the chain: deleting them alone goes unnoticed until the
  next checkpoint, so keep the interval short, or compare the head with the
  last `audit_checkpoint` line in the external log.
- **Several processes** may append to one store: its unique sequence lets one
  writer win each race, and the loser re-reads the head and retries.
- **Failing closed** (AU-5). By default an audit failure is logged and the
  operation goes on. `AuditLogPlugin({ strict: true })` fails the audited
  operation with the store's `AuthError` instead (after what it already
  stored: a sign-in whose record cannot be written answers an error though
  its session exists). For denials, pass
  `auditAuthorizationDecisionTo(auditLog, { strict: true })` as `onDecision`;
  a failed append then dies, which fails the check.

`./sql` stores the chain in `auth_audit_records` and `auth_audit_checkpoints`
(`AuditStoreLayer`, in `layer`), and effect-auth-drizzle in
`effect_auth_audit_records` and `effect_auth_audit_checkpoints`
(`AuditStore.layer(tables)`, on PostgreSQL, SQLite and MySQL); both only ever
insert and select there.
Make the tables append-only in the database too, so a compromised application
cannot rewrite them:

```sql
-- PostgreSQL: the application's role may read and add, never change or remove.
REVOKE ALL ON auth_audit_records, auth_audit_checkpoints FROM app_role;
GRANT SELECT, INSERT ON auth_audit_records, auth_audit_checkpoints TO app_role;
```

On SQLite and D1, which have no grants, a trigger refuses the change:

```sql
CREATE TRIGGER IF NOT EXISTS auth_audit_records_append_only
  BEFORE UPDATE ON auth_audit_records
  BEGIN SELECT RAISE(ABORT, 'auth_audit_records is append-only'); END;
CREATE TRIGGER IF NOT EXISTS auth_audit_records_no_delete
  BEFORE DELETE ON auth_audit_records
  BEGIN SELECT RAISE(ABORT, 'auth_audit_records is append-only'); END;
```

(and the same pair on `auth_audit_checkpoints`). Retention is then the
database owner's job: archive and drop whole ranges under a role the
application does not hold, and verify from the first sequence you keep.

---

## Security note

**No PII is ever placed in a span attribute or metric label.** The rule is
enforced at the call site in every instrumented function — only opaque
discriminators (`method`, `outcome`, `type`, `grant`, `provider`, `operation`)
are allowed. Emails, passwords, tokens, session IDs, and user IDs are never
included. User ids and stored session ids belong in the [audit log](#audit-log)
only, which never carries a credential, an address or a username.
