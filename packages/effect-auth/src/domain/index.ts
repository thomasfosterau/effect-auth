/**
 * Users, organizations, memberships, API keys and policies as effect-domain
 * aggregates, and the store contracts the services read built over them. A
 * backend fills effect-domain's `Transaction`, `Outbox` and `Repository`
 * ports and this module's `Records`, and `layer` gives it every store.
 *
 * @module domain
 */
export * from "./ApiKey.ts";
export * from "./Membership.ts";
export {
  type Create,
  DuplicateRecord,
  type Model,
  type RecordEvent,
  type Replace,
} from "./Model.ts";
export * from "./Organization.ts";
export * from "./OwnedMaterial.ts";
export * from "./Policy.ts";
export * as Records from "./Records.ts";
export * from "./Stores.ts";
export * from "./User.ts";
