# Authorization

The policy kernel in practice: RBAC as policies, system principals, and reads of owned and reference material.

There is one authorization model: the policy kernel. `Auth.Rbac` turns a flat role and permission configuration into declarative policies plus the principal → role entity graph:

```typescript
import { Effect } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const AuthorizationLive = Auth.Rbac.layer({
  userRoles: { "user-123": ["editor"] },
  rolePermissions: {
    viewer: [{ resource: "posts", action: "read" }],
    editor: [{ resource: "posts", action: "create" }],
    admin: [{ resource: "*", action: "*" }], // superadmin wildcard
  },
  roleHierarchy: { editor: ["viewer"] }, // editor also gets viewer's grants
});

const program = Effect.gen(function* () {
  const authorizer = yield* Auth.Authorizer.Authorizer;

  // Boolean form.
  const canCreate = yield* authorizer.check({
    action: "create",
    resource: Auth.Entity.ref("posts", "post-1"),
  });

  // Enforced form: fails with `AuthorizationDeniedError`, carrying the full
  // decision trace (which policies determined it, and why).
  yield* authorizer.authorize({
    action: "create",
    resource: Auth.Entity.ref("posts", "post-1"),
  });
  return canCreate;
}).pipe(Auth.Authorizer.CurrentPrincipal.provide(Auth.Entity.ref("User", "user-123")));

console.log(await Effect.runPromise(Effect.provide(program, AuthorizationLive)));
```

Because the output is `DeclarativePolicy` data, a rule authored this way is storable, traceable, validatable against an `AuthorizationModel`, and enforceable at the data boundary with `Auth.Protected.protectedField`. Mix it with hand-written policies by composing `Auth.Rbac.policies(...)` into your own `Auth.Authorizer.Authorizer.layer({ policies })`. Migrating from the removed `RoleStore` / `AuthorizationPolicy` API? See [docs/guides/authorization-kernel-migration.md](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/authorization-kernel-migration.md).

### Empty entity ids and types

An entity's id and type are never empty. `Auth.Entity.EntityRef` refuses `""` in either field when
it decodes, and a reference built by hand with one (`Auth.Entity.ref("User", "")` or
`Auth.Entity.ref("", "u1")`) names no entity: it equals nothing, itself included, it is in no
hierarchy, and no type scope matches it (`Policy.isType("")` included). `Auth.Entity.namesEntity`
is the check. `Policy.decidePure` and `Policy.decide` deny a request whose principal, action or
resource has an empty id or type, with reason `"invalid-request"`, before any policy runs, and
`ReadScope.compile` compiles such a principal or action to `ReadScope.deny`. Never use an empty id
or type as a "no user" stand-in: an empty id would match every row whose owner column is `""`. A
signed-out caller is a principal of its own type, such as `Anonymous::"anonymous"`, which
user-typed policies never match. `Guard.make` reads a viewer whose id is empty as anonymous.

### System principals

A background job, cron handler or pipeline step acts with no person behind it. It is a
principal of its own, `System::"<name>"`, not a user and not an API key. It is denied everything
by default and allowed exactly what an explicit grant names:

```typescript
import { Effect } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const Model = Auth.AuthorizationModel.make({
  entities: {
    User: {},
    System: Auth.System.declaration, // lets grants validate
    Invoice: {},
  },
  actions: {
    "invoice:charge": { appliesTo: { principal: ["System"], resource: ["Invoice"] } },
  },
});

const AuthorizationLive = Auth.Authorizer.Authorizer.layer({
  model: Model,
  policies: [
    // The billing job may charge invoices, and nothing else.
    Auth.System.grant("billing-cron", {
      id: "billing-cron:charge-invoices",
      action: "invoice:charge",
      resource: Auth.Policy.isType("Invoice"),
    }),
  ],
});

const chargeInvoices = Effect.gen(function* () {
  const authorizer = yield* Auth.Authorizer.Authorizer;
  yield* authorizer.authorize({
    action: "invoice:charge",
    resource: Auth.Entity.ref("Invoice", "inv-1"),
  });
}).pipe(Auth.System.provide("billing-cron"), Effect.provide(AuthorizationLive));

await Effect.runPromise(chargeInvoices);
```

The rules a system principal follows:

- **Denied by default.** Only a permit whose principal scope names the `System` type can allow it
  anything: `System.grant`, `Policy.eq(System.ref(…))`, `Policy.inScope(System.ref(…))` (a group of
  system principals) or `Policy.isType("System")`. The kernel
  enforces this for every policy set, so a permit with no principal scope (`Policy.permit` without
  `principal`, `Policy.permission`, even `{ action: "*", resource: "*" }`, `Policy.action`,
  `Policy.roleAtLeast`, the `OwnedAccess` read policies), a role permit (`Rbac`, `Policy.role`) and a
  `Policy.custom` permit never match one. There is no allow-all for system principals.
- **Named by a grant.** `System.grant` takes one action and one resource scope, so a job is granted what it
  needs and nothing wider. A wider grant is several grants, each with its own id.
- **Not a user.** `System` is a reserved entity type. `Guard.make` refuses it as a viewer's
  principal type, and a user policy (`Policy.isType("User")`, or `Policy.eq(User::"…")`) never
  matches a system principal, nor does a system grant match a user with the same name.
- **No roles.** Role assignment is for users. `Rbac` refuses `"System"` as its principal type, and
  a role permit never matches a system principal, whatever parents a resolver gives it, so a role
  change cannot widen what a job may do. One exception is under the application's control: if its entity resolver places a `Role` inside a `System` group, a grant to that group (`inScope(System::"…")`) reaches every member of the role, users included, so keep `Role` entities out of `System` groups.
- **Named in the audit.** `Authorizer` and `Auth.Protected.protectedField` log every decision about a system
  principal with `System::"<name>"` and the policies that decided it (allows at info, denials at
  warning), and a denial's error message names it.

Forbids are not narrowed: an unscoped forbid binds a system principal like everyone else. A forbid
whose condition reads a user attribute therefore errors for a system principal, and an erroring
forbid denies, so scope such forbids to users (`Policy.isType("User")`). See
[ADR 0019](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/adr/0019-system-principals.md).

`Guard`'s viewer gates (`requireUser`, `requireRoleAtLeast`, `requireOwnerOrRole`) admit users
only. For an operation a job may also perform, `Auth.Guard.requireSystem({ action, resource })` is
the system gate: it admits the current principal when it is a system principal a policy grants the
action (decided by the `Authorizer` in context, so the decision is logged), and yields its
`EntityRef`. Ask the user gate when a viewer is signed in (`guards.isSignedIn`) and the system gate
otherwise; `requireSystem`'s docs have the full example. After the write, report it with
`Auth.Hooks.recordWrite({ principal, action, resource })`, naming whichever principal passed:
`AuditPlugin` logs it as `auth.write`, so unattended writes are audited alongside a person's.

### How and when the caller proved who they are

`Authorizer.authorize` / `check` put the caller's credential and last proof of identity in the
decision's context, so a stored policy can ask for step-up or a stronger authenticator
([ADR 0027](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/adr/0027-step-up-reauthentication.md)):

| Context attribute       | Value                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------- |
| `credentialClass`       | `"interactive"` or `"machine"` (`CurrentCredential`)                                  |
| `authenticationMethods` | the methods of the last proof: `"password"`, `"passkey"`, `"totp"`, `"magic-link"`, … |
| `authenticatedAt`       | when it happened, in epoch milliseconds (the session's creation when it records none) |
| `authenticationAge`     | milliseconds since then, read from the `Clock` as the request is built                |

The last three come from `Auth.Authorizer.CurrentAuthentication`, which the session middlewares
and `SessionContext.authenticatedLayer` provide from the session (`Types.holderAuthentication`).
They are the authorizer's alone: a call site's `context` cannot set them. A machine credential (a
device grant's session, an API key) and an impersonation carry no proof, and nor does a caller
with no session, so the attributes are absent and a permit that reads one errors and grants
nothing. A worker that knows the proof provides it with `Auth.Authorizer.provideAuthentication`.

"A passkey, within the last 15 minutes":

```typescript
import { Effect, Option } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const { attr, lit } = Auth.Condition;

const ExportLive = Auth.Authorizer.Authorizer.layer({
  policies: [
    Auth.Policy.permit({
      id: "export-needs-recent-passkey",
      action: Auth.Policy.eq(Auth.Entity.ref("Action", "document:export")),
      when: Auth.Condition.and(
        Auth.Condition.contains(attr("context", "authenticationMethods"), lit("passkey")),
        Auth.Condition.lte(attr("context", "authenticationAge"), lit(15 * 60 * 1000)),
      ),
    }),
  ],
});

const mayExport = Effect.gen(function* () {
  const authorizer = yield* Auth.Authorizer.Authorizer;
  return yield* authorizer.check({
    action: "document:export",
    resource: Auth.Entity.ref("Document", "d-1"),
  });
}).pipe(
  Auth.Authorizer.provideAuthentication(Option.some({ at: Date.now(), methods: ["passkey"] })),
  Auth.Authorizer.CurrentPrincipal.provide(Auth.Entity.ref("User", "ada")),
  Effect.provide(ExportLive),
);

console.log(await Effect.runPromise(mayExport)); // true
```

"Requires a passkey" alone is the `contains` condition; "proved within N minutes" alone is the
`lte` on `authenticationAge`. A second factor is any of `"totp"`, `"backup-code"` or
`"otp-second-factor"` among the methods (`Reauthentication.SECOND_FACTOR_METHODS`). The kernel
decides whether the request may proceed; to send the user back to prove themselves, answer a
deny with `Reauthentication.requireRecent`'s `ReauthenticationRequiredError` (or call it first).

### Owned and reference material

`Auth.OwnedAccess.make({ guards, viewPrivate })` decides reads of a member's own material: a
`visibility` of `public | followers | group | private`, narrowed by two publication flags (`draft`
and `unapproved`, a moderated row whose state is anything but approved), with `canView(row)` for one
row, `readScope` for a list's `WHERE`, and the `policies` (plus the `binding` they compile against
with `ReadScope.compile`) both are decided by. `Auth.ReferenceAccess.make({ guards, viewPrivate })`
decides ownerless corpus rows on the same axis: read by a `followersOf` account and its followers,
or by a group's members, with no draft or moderation axis; its `readScope` has the owned shape, so
one renderer filters both kinds.

| Row                                 | Who may read it                                                    |
| ----------------------------------- | ------------------------------------------------------------------ |
| `public`, published                 | everyone, anonymous included                                       |
| `followers`, published              | the owner (reference: the `followersOf` account) and its followers |
| `group`, published                  | the owner (owned rows) and the members of its group                |
| `private`, a draft, or unapproved   | the owner and the `viewPrivate` axis                               |
| no owner (`ownerId: Option.none()`) | nobody's own: public and published, or the `viewPrivate` axis      |
| `group` with no group               | read as `private`                                                  |
| reference row with no `visibility`  | everyone: the view has no visibility axis                          |

Followers and group members are external facts, read through the `IsFollower` and `IsMember`
seams. Both fail closed: an unprovided seam answers "no" (`isFollowerNever` / `isMemberNever` make
it explicit), and neither is ever asked about a missing owner, followers-of account or group. A
`false` from `canView` is a 404, never a 403. A provided seam whose store fails answers with
`RelationLookupError` instead, and `canView` fails with it: answer that with a 5xx, so a client
retries rather than drops the row. To read such a failure as "no" (logged), wrap the seam's layer
in `OwnedAccess.isFollowerOrNobody` / `isMemberOrNobody`.

`Auth.Cacheability.publiclyServeable(Auth.OwnedAccess.serveableAxes)` decides whether a
representation may sit in a viewer-less cache: `visibility` must be `public`, `draft` and
`unapproved` absent or `false`, `moderationState` absent or `"approved"`, and `deletedAt` absent
(`null` included). The four role questions a content application asks — view private material,
view deleted rows, moderate, write the corpus — are `Ladder` axes handed to `Guard`'s gates and
predicates, and each fails closed on a role outside the ladder; the `OwnedAccess.make` example shows
the pattern.

### Clearance, compartments and releasability

Classified material is read under three rules at once, and the kernel expresses each as an
attribute test on the principal and the resource, so one policy set decides a single read and
compiles to a list filter:

| Rule                                                     | Condition                                                                          |
| -------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Cleared to the classification (a number, higher is more) | `lte(attr("resource", "classification"), attr("principal", "clearance"))`          |
| Holds every compartment or caveat on the resource        | `containsAll(attr("principal", "compartments"), attr("resource", "compartments"))` |
| A citizen of a country it is releasable to (REL TO)      | `containsAny(attr("resource", "releasableTo"), attr("principal", "citizenships"))` |

`Condition.containsAll(collection, values)` holds when every element of `values` is in
`collection`, and `Condition.containsAny` when some element is (Cedar's `containsAll` and
`containsAny`); both need two arrays and otherwise error, so a permit grants nothing and a forbid
denies. `Condition.contains(collection, value)` tests one value. An empty compartment list is held
by everyone; an empty releasability list is releasable to no one.

```typescript
import * as Auth from "@thomasfosterau/effect-auth";

const { and, attr, containsAll, containsAny, contains, lit, lte } = Auth.Condition;

const ClassifiedLive = Auth.Authorizer.Authorizer.layer({
  policies: [
    Auth.Policy.permit({
      id: "need-to-know",
      action: Auth.Policy.eq(Auth.Entity.ref("Action", "document:read")),
      resource: Auth.Policy.isType("Document"),
      when: and(
        lte(attr("resource", "classification"), attr("principal", "clearance")),
        containsAll(attr("principal", "compartments"), attr("resource", "compartments")),
        containsAny(attr("resource", "releasableTo"), attr("principal", "citizenships")),
      ),
    }),
    // A caveat that overrides everything: forbid wins.
    Auth.Policy.forbid({
      id: "quarantine",
      resource: Auth.Policy.isType("Document"),
      when: contains(attr("resource", "compartments"), lit("QUARANTINE")),
    }),
  ],
});
```

The principal's clearance, compartments and citizenships come from the `EntityResolver` (the
user's entity attributes), the resource's from the slice. `Auth.ReadScope.compile` turns the same
policies into a list filter when the binding declares the array columns as
`{ array: "Text" }` (or another element kind): a containment between a principal's known set and a
row's array compiles to an `ArrayOp` (`containsAll`, `containsAny`, or `within`, the row's elements
a subset of a known set), and `contains(lit([...]), resource.x)` over a scalar column compiles to
equality with one of the values. `readScopeWhere` in `./sql` renders it for PostgreSQL (`jsonb`
`@>`, which a GIN index on the column serves) and SQLite (`json_each`), and effect-auth-drizzle's
`ReadScopeFilter.readScopeFilter` for PostgreSQL, SQLite and MySQL (`JSON_CONTAINS`,
`JSON_OVERLAPS`). An array column holds a JSON array. A containment between two row values, or
equality on an array column, does not compile: `compile` answers `Inexact` rather than guess.

### Decisions across services (AuthZEN)

`Auth.AuthZen` speaks the OpenID [AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html) both ways: other services can ask your `Authorizer`, and your policies can ask somebody else's decision point.

**Serve decisions.** `pdpLayer` is the policy decision point (PDP) over the `Authorizer` in context, and `routes` mounts its endpoints on an `HttpRouter`:

```typescript
import { Layer, Schema } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const { AuthZen, Authorizer, AuthorizationModel, Condition, Policy } = Auth;

const model = AuthorizationModel.make({
  entities: {
    User: { attributes: Schema.Struct({ role: Schema.String }) },
    Todo: {
      attributes: Schema.Struct({ ownerId: Schema.String }),
      callerSuppliable: ["ownerId"], // the calling service holds the todos
    },
  },
  actions: { "todo:read": { appliesTo: { principal: ["User"], resource: ["Todo"] } } },
  callerSuppliableContext: ["region"],
});

const AuthorizerLive = Authorizer.Authorizer.layer({
  model,
  policies: [
    Policy.action("todo:read", {
      when: Condition.eq(Condition.attr("context", "region"), Condition.lit("au")),
    }),
  ],
});

const Pdp = AuthZen.routes({
  // `Authorization: Bearer <API key>`; the caller is `ApiKey::"<key id>"`.
  authenticate: AuthZen.apiKeyCaller({ permissions: { authzen: ["evaluate"] } }),
}).pipe(
  Layer.provide(
    AuthZen.pdpLayer({
      policyDecisionPoint: "https://pdp.example.com",
      callerPolicy: Policy.permit({ id: "any-key", principal: Policy.isType("ApiKey") }),
      model,
    }),
  ),
  Layer.provide(AuthorizerLive),
); // needs an ApiKeyService and an HttpRouter
```

- An AuthZEN `type` and `id` become `Entity.ref(type, id)`, and an action's `name` becomes `Action::"<name>"`.
- A request's `properties` and `context` are assertions by the caller, so only what the model lists in `callerSuppliable` and `callerSuppliableContext` is accepted. Anything else is a `400`, so a service cannot state a user's role. An attribute your `EntityResolver` answers always wins over a supplied one.
- A denial is `200` with `decision: false`. The response's `context` names the policies that determined it. An error status means nothing was decided.
- `POST /access/v1/evaluations` takes a batch, with all three `evaluations_semantic` values.
- `search: [{ binding, idAttribute }]` turns on `POST /access/v1/search/resource`. It answers only when the policies confine the subject to named ids (`principal.docs` contains `resource.id`), and refuses with `501` otherwise: list those with a [read scope](#owned-and-reference-material) in the service that holds the rows.

**Ask another PDP.** `remote` is a permit that matches when the PDP says yes. It adds an `HttpClient` requirement to `Authorizer.layer`:

```typescript
import { Layer, Redacted } from "effect";
import { FetchHttpClient } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";

const { AuthZen, Authorizer, Policy } = Auth;

const AuthorizerLive = Authorizer.Authorizer.layer({
  policies: [
    // Both must agree. Listed on its own, `remote` would be one more way to be allowed.
    Policy.all({
      id: "editor-and-pdp",
      policies: [
        Policy.role("editor"),
        AuthZen.remote({
          metadataUrl: "https://pdp.example.com/.well-known/authzen-configuration",
          token: Redacted.make("…"),
        }),
      ],
    }),
  ],
}).pipe(Layer.provide(FetchHttpClient.layer));
```

An unreachable PDP, an error status or a malformed answer is an error in the decision trace and grants nothing. By default only types, ids and the request context are sent; `toRequest` builds a fuller request.

### Dual authorization

Some actions need a second person: a transfer over a limit, a change to who can read classified
material, a deletion that cannot be undone. `Auth.DualAuthorization.DualAuthorizationService`
holds such an action until other principals approve it, and the `Authorizer` decides each step,
so the rule for "enough approvals" is a policy like any other.

| Step                  | Who                            | Decided as                                            |
| --------------------- | ------------------------------ | ----------------------------------------------------- |
| `request`             | anyone                         | not decided: a held request grants nothing            |
| `approve(id)`         | anyone but the requester, once | `approveAction` (`Action::"approve"`) on the resource |
| `reject(id, reason?)` | anyone but the requester       | `rejectAction` (`Action::"reject"`) on the resource   |
| `cancel(id)`          | the requester                  | not decided                                           |
| `execute(id, run)`    | whoever the policy allows      | the held action itself, on the resource               |

Each decision about a held request carries the request's context plus `requester`,
`requestedAction`, `approvers` (entity values), `approvals` (each approver, `approvedAt`, and the
`authenticationMethods` / `authenticatedAt` of the session they approved from) and
`approvalCount`. `Authorizer.authorize` and `check` drop those keys from a call site's own context,
so a caller cannot claim approvals it does not hold.

Approval conditions belong on the approve action, the quorum on the action itself:

```typescript
import * as Auth from "@thomasfosterau/effect-auth";

const { Condition, Entity, Policy } = Auth;
const requester = Condition.attr("context", "requester");

const policies = [
  // An approver is cleared to the account's level and is not the requester.
  Policy.permit({
    id: "approve-transfer",
    action: Policy.eq(Entity.ref("Action", "approve")),
    resource: Policy.isType("Account"),
    when: Condition.and(
      Condition.gte(
        Condition.attr("principal", "clearance"),
        Condition.attr("resource", "classification"),
      ),
      Condition.ne(Condition.principal, requester),
    ),
  }),
  // The transfer runs for its requester once two have approved.
  Policy.permit({
    id: "transfer",
    action: Policy.eq(Entity.ref("Action", "transfer")),
    resource: Policy.isType("Account"),
    when: Condition.and(
      Condition.eq(Condition.principal, requester),
      Condition.gte(Condition.attr("context", "approvalCount"), Condition.lit(2)),
    ),
  }),
];
```

`execute` refuses a request with fewer than `minimumApprovals` approvals (default 1) before it asks
the policies, so no policy can make a held action run unapproved. Once the action is allowed it
settles the request as executed and only then runs it, so it runs at most once; a failed run is not
retried. Every step refuses an impersonation and a machine-class credential, expires after
`expiresIn` (default a day), and is logged as `dual_authorization` with its step, request,
principal, action and resource; pass `onEvent` to keep the trail somewhere durable. The store is
`DualAuthorizationStore`: `Testing.memoryDualAuthorizationStore` in memory, and `./sql`'s
`DualAuthorizationStoreLayer`, which `Sql.layer` leaves out. Held requests are records: nothing
purges them.

## Cedar

To export policies to [Cedar](https://www.cedarpolicy.com), import them, or decide with cedar-wasm in place of the kernel, see the [Cedar guide](cedar.md).
