/**
 * How the organization records map to their rows: the columns each keeps, and
 * which of them are `NULL` for an absent field. Shared by the stores and the
 * aggregates' repositories. Not re-exported.
 *
 * @internal
 */

import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { columnOf } from "./Columns.ts";
import { presentKeys, type PresentKeys, rowsAs, writeOptional } from "./internal.ts";

/** `A` as its row reads: every optional field a nullable column. */
export type Row<A> = {
  readonly [K in keyof A]-?: undefined extends A[K]
    ? Option.Option<Exclude<A[K], undefined>>
    : A[K];
};

type WriteRow<A> = {
  readonly [K in keyof A]-?: OrmTable.WriteValue<Row<A>[K]>;
};

/** `A` as its row writes: every optional field `Option.none()` when absent. */
export const nulls = <A extends object>(
  value: A,
  optional: ReadonlyArray<keyof A & string>,
): WriteRow<A> => {
  const absent = Record.fromEntries(
    Array.map(optional, (key) => [key, writeOptional(value[key])] as const),
  );
  // SAFETY: `absent` fills every optional key named, with `Option.none()` when it was absent.
  // oxlint-disable-next-line typescript/no-unsafe-type-assertion, effect/casting-awareness -- the spread loses which keys `absent` holds
  return { ...value, ...absent } as WriteRow<A>;
};

/** The row's own columns, keyed as the record's fields. */
export const columnsOf = (
  table: OrmTable.AnyTable,
  fields: ReadonlyArray<string>,
): Readonly<Record<string, OrmTable.AnyColumn>> =>
  Record.fromEntries(Array.map(fields, (field) => [field, columnOf(table, field)] as const));

// oxlint-disable-next-line effect/no-unsafe-dictionary-type -- a row for whichever table, which effect-orm encodes
export type Values = Readonly<Record<string, unknown>>;

export const decode =
  <A extends object>() =>
  (rows: ReadonlyArray<unknown>): ReadonlyArray<PresentKeys<Row<A>>> =>
    rowsAs<Row<A>>()(rows).map((row) => presentKeys(row));

export const organizationFields = [
  "id",
  "name",
  "slug",
  "logo",
  "metadata",
  "defaultRole",
  "jitProvisioning",
  "createdAt",
] as const;
export const memberFields = [
  "id",
  "organizationId",
  "userId",
  "role",
  "status",
  "previousRole",
  "createdAt",
] as const;
export const invitationFields = [
  "id",
  "organizationId",
  "email",
  "tokenHash",
  "role",
  "status",
  "inviterId",
  "expiresAt",
  "createdAt",
  "sentAt",
] as const;
export const teamFields = ["id", "organizationId", "name", "createdAt", "updatedAt"] as const;
export const teamMemberFields = ["id", "teamId", "userId", "createdAt"] as const;
export const orgRoleFields = [
  "id",
  "organizationId",
  "role",
  "permissions",
  "createdAt",
  "updatedAt",
] as const;
export const domainFields = [
  "id",
  "organizationId",
  "domain",
  "verificationState",
  "verificationStrategy",
  "verificationToken",
  "createdAt",
  "verifiedAt",
  "attestedBy",
] as const;

/** The fields each record leaves out when absent, by table. */
export const optionalFields = {
  organizations: ["logo", "defaultRole", "jitProvisioning"],
  organizationMembers: ["status", "previousRole"],
  organizationInvitations: ["sentAt"],
} as const;
