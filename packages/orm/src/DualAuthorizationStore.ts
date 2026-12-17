/**
 * `DualAuthorizationStore` over effect-orm. The approvals table's primary key
 * holds one approval per approver. `addApproval` first touches the request
 * under the pending-and-unexpired guard, then inserts, in one transaction, so a
 * concurrent `settle` (one guarded `UPDATE … RETURNING`) and an approval are
 * ordered by the request row's lock on PostgreSQL.
 */

import * as Arr from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, asc, eq, gte } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { landed, type Query, queryRunner, routed, rowsAs, transaction } from "./internal.ts";

/** What the store takes. */
export interface DualAuthorizationTables {
  readonly dualAuthorizations: CoreTables["dualAuthorizations"];
  readonly dualAuthorizationApprovals: CoreTables["dualAuthorizationApprovals"];
}

type Request = Auth.DualAuthorization.DualAuthorizationRequest;
type Approval = Auth.DualAuthorization.Approval;

interface RequestRow {
  readonly id: string;
  readonly actionType: string;
  readonly actionId: string;
  readonly resourceType: string;
  readonly resourceId: string;
  readonly context: Request["context"];
  readonly requesterType: string;
  readonly requesterId: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
  readonly status: string;
  readonly decidedByType: string | null;
  readonly decidedById: string | null;
  readonly decidedAt: DateTime.Utc | null;
  readonly reason: string | null;
}

interface ApprovalRow {
  readonly approverType: string;
  readonly approverId: string;
  readonly approvedAt: DateTime.Utc;
  readonly authenticationMethods: ReadonlyArray<string>;
  readonly authenticatedAt: DateTime.Utc | null;
}

const isStatus = Schema.is(Schema.Literals(["pending", "rejected", "cancelled", "executed"]));

const toApproval = (row: ApprovalRow): Approval => ({
  approver: Auth.Entity.ref(row.approverType, row.approverId),
  approvedAt: row.approvedAt,
  authenticationMethods: row.authenticationMethods,
  ...(row.authenticatedAt !== null && { authenticatedAt: row.authenticatedAt }),
});

const approvalValues = (id: string, approval: Approval) => ({
  requestId: id,
  approverType: approval.approver.type,
  approverId: approval.approver.id,
  approvedAt: approval.approvedAt,
  authenticationMethods: approval.authenticationMethods,
  authenticatedAt: approval.authenticatedAt ?? null,
});

/** `DualAuthorizationStore` over `tables`. */
export const make = (
  tables: DualAuthorizationTables,
): Effect.Effect<
  typeof Auth.DualAuthorization.DualAuthorizationStore.Service,
  never,
  OrmDatabase
> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const requests = tables.dualAuthorizations;
    const approvals = tables.dualAuthorizationApprovals;
    const requestColumns = {
      id: requests.id,
      actionType: requests.actionType,
      actionId: requests.actionId,
      resourceType: requests.resourceType,
      resourceId: requests.resourceId,
      context: requests.context,
      requesterType: requests.requesterType,
      requesterId: requests.requesterId,
      createdAt: requests.createdAt,
      expiresAt: requests.expiresAt,
      status: requests.status,
      decidedByType: requests.decidedByType,
      decidedById: requests.decidedById,
      decidedAt: requests.decidedAt,
      reason: requests.reason,
    };
    const approvalColumns = {
      approverType: approvals.approverType,
      approverId: approvals.approverId,
      approvedAt: approvals.approvedAt,
      authenticationMethods: approvals.authenticationMethods,
      authenticatedAt: approvals.authenticatedAt,
    };
    const live = (id: string, now: DateTime.Utc) =>
      and(eq(requests.id, id), eq(requests.status, "pending"), gte(requests.expiresAt, now));

    // A request's approvals are read from the primary whenever the request
    // was: they are its history, and an approval just written must show.
    const toRequest = (
      run: Query,
      row: RequestRow,
      label: string,
    ): Effect.Effect<Request, Auth.Errors.AuthError> =>
      Effect.gen(function* () {
        const status = row.status;
        if (!isStatus(status)) {
          return yield* new Auth.Errors.AuthError({
            message: `${label}: unknown status ${status}`,
          });
        }
        const held = rowsAs<ApprovalRow>()(
          yield* run(label, (db) =>
            db
              .select(approvalColumns)
              .from(approvals)
              .where(eq(approvals.requestId, row.id))
              .orderBy(
                asc(approvals.approvedAt),
                asc(approvals.approverType),
                asc(approvals.approverId),
              )
              .primary()
              .asEffect(),
          ),
        );
        return {
          id: row.id,
          action: Auth.Entity.ref(row.actionType, row.actionId),
          resource: Auth.Entity.ref(row.resourceType, row.resourceId),
          context: row.context,
          requester: Auth.Entity.ref(row.requesterType, row.requesterId),
          createdAt: row.createdAt,
          expiresAt: row.expiresAt,
          status,
          approvals: held.map(toApproval),
          ...(row.decidedByType !== null &&
            row.decidedById !== null && {
              decidedBy: Auth.Entity.ref(row.decidedByType, row.decidedById),
            }),
          ...(row.decidedAt !== null && { decidedAt: row.decidedAt }),
          ...(row.reason !== null && { reason: row.reason }),
        };
      });

    const first = (run: Query, label: string) => (rows: ReadonlyArray<unknown>) =>
      Option.match(Arr.head(rowsAs<RequestRow>()(rows)), {
        onNone: () => Effect.succeedNone,
        onSome: (row) => Effect.asSome(toRequest(run, row, label)),
      });

    return {
      create: (request) =>
        transaction(handle, "dualAuthorization.create", (run) =>
          Effect.gen(function* () {
            yield* run("dualAuthorization.create", (db) =>
              db.insert(requests).values({
                id: request.id,
                actionType: request.action.type,
                actionId: request.action.id,
                resourceType: request.resource.type,
                resourceId: request.resource.id,
                context: request.context,
                requesterType: request.requester.type,
                requesterId: request.requester.id,
                createdAt: request.createdAt,
                expiresAt: request.expiresAt,
                status: request.status,
                decidedByType: request.decidedBy?.type ?? null,
                decidedById: request.decidedBy?.id ?? null,
                decidedAt: request.decidedAt ?? null,
                reason: request.reason ?? null,
              }),
            );
            if (Arr.isReadonlyArrayNonEmpty(request.approvals)) {
              yield* run("dualAuthorization.create", (db) =>
                db
                  .insert(approvals)
                  .values(
                    request.approvals.map((approval) => approvalValues(request.id, approval)),
                  ),
              );
            }
            return request;
          }),
        ),
      get: (id) =>
        query("dualAuthorization.get", (db) =>
          read(
            db.select(requestColumns).from(requests).where(eq(requests.id, id)).limit(1),
          ).asEffect(),
        ).pipe(Effect.flatMap(first(query, "dualAuthorization.get"))),
      listPending: (now) =>
        query("dualAuthorization.listPending", (db) =>
          read(
            db
              .select(requestColumns)
              .from(requests)
              .where(and(eq(requests.status, "pending"), gte(requests.expiresAt, now)))
              .orderBy(asc(requests.createdAt), asc(requests.id)),
          ).asEffect(),
        ).pipe(
          Effect.flatMap((rows) =>
            Effect.forEach(
              rowsAs<RequestRow>()(rows),
              (row) => toRequest(query, row, "dualAuthorization.listPending"),
              { concurrency: 1 },
            ),
          ),
        ),
      addApproval: (id, approval, now) =>
        transaction(handle, "dualAuthorization.addApproval", (run) =>
          Effect.gen(function* () {
            const touched = yield* run("dualAuthorization.addApproval", (db) =>
              db
                .update(requests)
                .set({ status: "pending" })
                .where(live(id, now))
                .returning({ id: requests.id }),
            );
            if (!landed(touched)) return Option.none();
            const inserted = yield* run("dualAuthorization.addApproval", (db) =>
              db
                .insert(approvals)
                .values(approvalValues(id, approval))
                .onConflictDoNothing({
                  target: [approvals.requestId, approvals.approverType, approvals.approverId],
                })
                .returning({ requestId: approvals.requestId }),
            );
            if (!landed(inserted)) return Option.none();
            return yield* run("dualAuthorization.addApproval", (db) =>
              db
                .select(requestColumns)
                .from(requests)
                .where(eq(requests.id, id))
                .limit(1)
                .primary()
                .asEffect(),
            ).pipe(Effect.flatMap(first(run, "dualAuthorization.addApproval")));
          }),
        ),
      settle: (id, settlement, now) =>
        query("dualAuthorization.settle", (db) =>
          db
            .update(requests)
            .set({
              status: settlement.status,
              decidedByType: settlement.decidedBy.type,
              decidedById: settlement.decidedBy.id,
              decidedAt: settlement.decidedAt,
              reason: settlement.reason ?? null,
            })
            .where(live(id, now))
            .returning(requestColumns),
        ).pipe(Effect.flatMap(first(query, "dualAuthorization.settle"))),
    };
  });

/**
 * `DualAuthorizationStore` as a layer; outside `Layers.layer`, since an
 * application opts into dual authorization.
 */
export const layer = (
  tables: DualAuthorizationTables,
): Layer.Layer<Auth.DualAuthorization.DualAuthorizationStore, never, OrmDatabase> =>
  Layer.effect(Auth.DualAuthorization.DualAuthorizationStore, make(tables));
