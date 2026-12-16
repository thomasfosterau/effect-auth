/**
 * The SQL names of this package's tables.
 */

import { type CoreTableNames, defaultCoreTableNames } from "./CoreTables.ts";

/** The SQL name of each table this package declares. */
export interface TableNames extends CoreTableNames {
  readonly sessions: string;
  readonly users: string;
  readonly identifiers: string;
  readonly apiKeys: string;
  readonly rateLimits: string;
  readonly tokens: string;
  readonly deviceAuthorizations: string;
}

/** The `effect_auth_*` names, which effect-auth-drizzle uses too. */
export const defaultTableNames: TableNames = {
  ...defaultCoreTableNames,
  sessions: "effect_auth_sessions",
  users: "effect_auth_users",
  identifiers: "effect_auth_identifiers",
  apiKeys: "effect_auth_api_keys",
  rateLimits: "effect_auth_rate_limits",
  tokens: "effect_auth_tokens",
  deviceAuthorizations: "effect_auth_device_authorizations",
};

/** Fill in the defaults for any name left out. */
export const resolveTableNames = (names?: Partial<TableNames>): TableNames => ({
  ...defaultTableNames,
  ...names,
});
