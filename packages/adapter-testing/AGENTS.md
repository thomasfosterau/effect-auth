# @thomasfosterau/effect-auth-adapter-testing

The store contract suites both SQL storage adapters run: `Conformance` (registers one of the core's published `./testing` conformance suites as a `describe` block), `IdentifierStoreContract` and `SingleTableSignUpContract`. Each adapter's tests supply a harness (the database, the user rows, the writer).

## Boundary

Zone `adapter-testing` in `.fallowrc.json`, which may import `core` and `ladder`; only `storage-adapters` may import it, and only from their tests. Private and never published: it has no `dist/`, its `exports` point at `src/`, and the adapters list it as a `workspace:*` dev dependency. It registers Vitest cases, so it stays out of the core's published `./testing`, which applications' test helpers load.

## Invariants

- **One copy of each contract.** A fix to a shared contract lands here, never in an adapter's own `src/testing/`.
- **Dialect- and adapter-neutral**: nothing here imports drizzle, effect-orm or a driver. What differs per adapter comes through the harness.
