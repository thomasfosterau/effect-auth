# Users, organizations, memberships, API keys and policies are effect-domain aggregates

Each entity had a store contract of its own, and each storage adapter wrote the rules behind it
again: the compare-and-set merge of a user's attributes, the spend of an API key, the cascade under
an organization.

## Decision

1. **The core depends on `@thomasfosterau/effect-domain`** (a regular dependency, the owner's
   decision), not through an adapter package. It brings `effect` and `@thomasfosterau/effect-ext`,
   both backend-free.
2. **The aggregates live in `src/domain/`** (`Auth.Domain`, `./Domain`): `User`, `Organization`,
   `Membership`, `ApiKey` and `Policy`, and the records beside them that are units of consistency of
   their own, `Invitation`, `Team`, `TeamMembership`, `OrganizationRole`, `PolicyTemplate` and
   `TemplateLink`. Sessions, rate limits, one-time codes and tokens stay on their own stores: they
   are short-lived and unversioned.
3. **The store contracts are built over the aggregates.** `Domain.layer` provides `UserStore`,
   `UserServiceStore`, `ApiKeyStore`, the organization stores and `PolicyStore` over any backend that
   fills effect-domain's `Transaction`, `Outbox` and `Repository` ports and our `Records`. A write
   is one command, decided again from fresh state when another writer got there first. Existing
   store implementations keep working, so adapters move one at a time.
4. **Deletion is ours.** effect-domain archives and never deletes. An account library must be able to
   erase a person and a key, so `Records.erase` removes every instance its lookup matches, in one
   statement, and records `<Name>Deleted` for each.
5. **Lookups are ours too.** `Records.find` matches the fields a model lists in `lookups`.
   effect-domain's `Read` needs a rooted type and an implementation per read, which equality
   lookups don't earn.
6. **Events carry no personal data and no secret**: attribute keys but not values, no key digest,
   no profile. An outbox is copied to queues and logs that an erasure never reaches.
7. **Owned access is a trait**, `Domain.OwnedMaterial`, which any library's type includes.

## Consequences

- effect-auth-orm fills the ports over its `auth_*` preset (`Aggregates`), whose aggregate tables
  carry a `version` column that `Preset.migrate` adds. Its `effect_auth_*` tables don't: they are
  effect-auth-drizzle's too, and a write there would leave the version behind. It has no policy
  tables, so no `PolicyStore`.
- Events are recorded only where the application gives an `Outbox`; without one they are discarded.
- effect-connect's optional peer range on effect-domain excludes 0.2, so npm prints a peer warning
  until effect-connect widens it. The core doesn't load the module that peer is for.
