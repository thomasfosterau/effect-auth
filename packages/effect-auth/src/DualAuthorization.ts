/**
 * Dual authorization (the two-person rule): a sensitive action is requested,
 * held, approved or rejected by other principals, and runs only once the
 * application's policies find the approvals enough.
 *
 * @since 0.13.0
 */
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Context from "effect/Context";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { SecureRandom } from "effect/crypto";
import {
  Authorizer,
  CurrentAuthentication,
  CurrentCredential,
  CurrentPrincipal,
  DUAL_AUTHORIZATION_CONTEXT_KEYS,
  requestForCurrent,
} from "./Authorizer.ts";
import { decodeMillis } from "./Lifetime.ts";
import { definedKeys } from "./DefinedKeys.ts";
import * as Entity from "./Entity.ts";
import * as Errors from "./Errors.ts";
import { guardCurrentSession } from "./Impersonation.ts";
import * as Policy from "./Policy.ts";
import { sessionInContext } from "./SessionContext.ts";
import { holderAuthentication } from "./Types.ts";

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/**
 * Where a request stands. Only a `pending` request can be approved, rejected,
 * cancelled or executed; every other status is final.
 *
 * @since 0.13.0
 * @category models
 */
export type DualAuthorizationStatus = "pending" | "rejected" | "cancelled" | "executed";

/**
 * One principal's approval, with how and when that principal last proved who
 * they are: `Authorizer.CurrentAuthentication`, else the holder's proof on
 * the session in context, when the approval was given through one.
 *
 * @since 0.13.0
 * @category models
 */
export interface Approval {
  readonly approver: Entity.EntityRef;
  readonly approvedAt: DateTime.Utc;
  readonly authenticationMethods: ReadonlyArray<string>;
  readonly authenticatedAt?: DateTime.Utc;
}

/**
 * A held action: what is to be done to what, by whose request, and who has
 * approved it.
 *
 * @since 0.13.0
 * @category models
 */
export interface DualAuthorizationRequest {
  readonly id: string;
  readonly action: Entity.EntityRef;
  readonly resource: Entity.EntityRef;
  /** The request context the action is decided with, less the keys this module sets. */
  readonly context: Readonly<Record<string, Entity.AttributeValue>>;
  readonly requester: Entity.EntityRef;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
  readonly status: DualAuthorizationStatus;
  /** Distinct approvers, in the order they approved. */
  readonly approvals: ReadonlyArray<Approval>;
  /** Who moved the request out of `pending`, when, and the reason a rejection gave. */
  readonly decidedBy?: Entity.EntityRef;
  readonly decidedAt?: DateTime.Utc;
  readonly reason?: string;
}

/**
 * The final status a request is settled with, by whom and when.
 *
 * @since 0.13.0
 * @category models
 */
export interface Settlement {
  readonly status: Exclude<DualAuthorizationStatus, "pending">;
  readonly decidedBy: Entity.EntityRef;
  readonly decidedAt: DateTime.Utc;
  readonly reason?: string;
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/**
 * Persistence for held requests. Every write that depends on a request's
 * state is one conditional step, so concurrent approvals, rejections and
 * executions settle on one outcome. Requests are records, not tokens: nothing
 * purges them.
 *
 * @since 0.13.0
 * @category services
 */
export class DualAuthorizationStore extends Context.Service<
  DualAuthorizationStore,
  {
    readonly create: (
      request: DualAuthorizationRequest,
    ) => Effect.Effect<DualAuthorizationRequest, Errors.AuthError>;
    readonly get: (
      id: string,
    ) => Effect.Effect<Option.Option<DualAuthorizationRequest>, Errors.AuthError>;
    /** The pending requests that have not expired at `now`, oldest first. */
    readonly listPending: (
      now: DateTime.Utc,
    ) => Effect.Effect<ReadonlyArray<DualAuthorizationRequest>, Errors.AuthError>;
    /**
     * Add `approval` to a request that is pending, has not expired at `now`
     * and has no approval by the same approver, and return the request as it
     * now is. Otherwise change nothing and return `None`.
     */
    readonly addApproval: (
      id: string,
      approval: Approval,
      now: DateTime.Utc,
    ) => Effect.Effect<Option.Option<DualAuthorizationRequest>, Errors.AuthError>;
    /**
     * Move a request that is pending and has not expired at `now` to its
     * final status, and return it. Otherwise change nothing and return
     * `None`, so of concurrent settlements exactly one lands.
     */
    readonly settle: (
      id: string,
      settlement: Settlement,
      now: DateTime.Utc,
    ) => Effect.Effect<Option.Option<DualAuthorizationRequest>, Errors.AuthError>;
  }
>()("@effect-auth/DualAuthorizationStore") {}

/**
 * The store contract as a pure function: `request` with `approval` added, or
 * `None` when `addApproval` must refuse it.
 *
 * @since 0.13.0
 * @category combinators
 */
export const applyApproval = (
  request: DualAuthorizationRequest,
  approval: Approval,
  now: DateTime.Utc,
): Option.Option<DualAuthorizationRequest> =>
  request.status === "pending" &&
  DateTime.isGreaterThanOrEqualTo(request.expiresAt, now) &&
  !Array.some(request.approvals, (existing) =>
    Entity.refEquals(existing.approver, approval.approver),
  )
    ? Option.some({ ...request, approvals: [...request.approvals, approval] })
    : Option.none();

/**
 * The store contract as a pure function: `request` settled, or `None` when
 * `settle` must refuse it.
 *
 * @since 0.13.0
 * @category combinators
 */
export const applySettlement = (
  request: DualAuthorizationRequest,
  settlement: Settlement,
  now: DateTime.Utc,
): Option.Option<DualAuthorizationRequest> =>
  request.status === "pending" && DateTime.isGreaterThanOrEqualTo(request.expiresAt, now)
    ? Option.some({ ...request, ...settlement })
    : Option.none();

// ---------------------------------------------------------------------------
// Errors and configuration
// ---------------------------------------------------------------------------

/**
 * Why a step on a held request was refused. `NOT_FOUND`: no such request.
 * `NOT_PENDING`: it was already rejected, cancelled or executed. `EXPIRED`: it
 * outlived its window. `SELF_APPROVAL`: its requester tried to approve or
 * reject it. `ALREADY_APPROVED`: this approver already approved it.
 * `NOT_REQUESTER`: only the requester may cancel it. `INSUFFICIENT_APPROVALS`:
 * it has fewer approvals than `minimumApprovals`.
 *
 * @since 0.13.0
 * @category errors
 */
export class DualAuthorizationError extends Schema.TaggedError<
  DualAuthorizationError,
  { readonly brand: unique symbol }
>()("DualAuthorizationError", {
  code: Schema.Literals([
    "NOT_FOUND",
    "NOT_PENDING",
    "EXPIRED",
    "SELF_APPROVAL",
    "ALREADY_APPROVED",
    "NOT_REQUESTER",
    "INSUFFICIENT_APPROVALS",
  ]),
  message: Schema.String,
}) {}

/**
 * Fails `DualAuthorizationService.layer` for a configuration it cannot honour.
 *
 * @since 0.13.0
 * @category errors
 */
export class DualAuthorizationConfigError extends Schema.TaggedError<
  DualAuthorizationConfigError,
  { readonly brand: unique symbol }
>()("DualAuthorizationConfigError", {
  message: Schema.String,
}) {}

/**
 * One step of a held request, as reported to `onEvent` and logged.
 *
 * @since 0.13.0
 * @category models
 */
export interface DualAuthorizationEvent {
  readonly step: "requested" | "approved" | "rejected" | "cancelled" | "executed" | "refused";
  readonly principal: Entity.EntityRef;
  readonly request: DualAuthorizationRequest;
  /** For `refused`: the error code or decision reason. */
  readonly reason?: string;
}

/**
 * Configuration for {@link DualAuthorizationService.layer}.
 *
 * @since 0.13.0
 * @category models
 */
export interface DualAuthorizationConfig {
  /** How long a request stays open (a number is milliseconds). Default `"1 day"`. */
  readonly expiresIn?: Duration.Input;
  /**
   * The fewest approvals `execute` accepts before it asks the policies, a
   * floor no policy can lower. Default 1; at least 1.
   */
  readonly minimumApprovals?: number;
  /** The action an approval is decided as. Default `Action::"approve"`. */
  readonly approveAction?: Entity.EntityRef;
  /** The action a rejection is decided as. Default `Action::"reject"`. */
  readonly rejectAction?: Entity.EntityRef;
  /**
   * Called with every step after it is logged, for a durable audit trail. A
   * failure inside it is the caller's to handle, so keep it infallible.
   */
  readonly onEvent?: (event: DualAuthorizationEvent) => Effect.Effect<void>;
}

/** A day. */
const DEFAULT_EXPIRES_IN = "1 day";

/**
 * The request context keys this module sets on the decisions it asks for.
 * `Authorizer.authorize` and `check` drop them from a call site's context, so
 * only a held request's approvals can satisfy a policy that reads them.
 *
 * @since 0.13.0
 */
export { DUAL_AUTHORIZATION_CONTEXT_KEYS };

const withoutReservedKeys = (
  context: Readonly<Record<string, Entity.AttributeValue>>,
): Readonly<Record<string, Entity.AttributeValue>> =>
  Record.filter(context, (_, key) => !Array.contains(DUAL_AUTHORIZATION_CONTEXT_KEYS, key));

/**
 * The context a held request adds to the decisions about it: the request's
 * id and requester, the action asked for, and its approvals so far (each
 * approver, when and how they last proved who they are), with their count.
 *
 * @since 0.13.0
 * @category getters
 */
export const approvalContext = (request: DualAuthorizationRequest) => ({
  dualAuthorizationRequest: request.id,
  requester: Entity.entityValue(request.requester),
  requestedAction: Entity.entityValue(request.action),
  approvers: Array.map(request.approvals, (approval) => Entity.entityValue(approval.approver)),
  approvals: Array.map(request.approvals, (approval) =>
    definedKeys({
      approver: Entity.entityValue(approval.approver),
      approvedAt: DateTime.toEpochMillis(approval.approvedAt),
      authenticationMethods: approval.authenticationMethods,
      authenticatedAt:
        approval.authenticatedAt === undefined
          ? undefined
          : DateTime.toEpochMillis(approval.authenticatedAt),
    }),
  ),
  approvalCount: request.approvals.length,
});

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

type StepError =
  | DualAuthorizationError
  | Policy.AuthorizationDeniedError
  | Errors.ImpersonationForbiddenError
  | Errors.InteractiveSessionRequiredError
  | Errors.AuthError;

/**
 * Holds sensitive actions until other principals approve them. Every method
 * acts as the `CurrentPrincipal` and refuses an impersonation and a
 * machine-class credential.
 *
 * - `request` stores a pending action.
 * - `approve` and `reject` are decided by the `Authorizer` as `approveAction`
 *   / `rejectAction` on the held resource, with {@link approvalContext}; the
 *   requester can do neither.
 * - `cancel` is the requester's.
 * - `execute` decides the held action itself for the caller, with
 *   {@link approvalContext}, after the `minimumApprovals` floor; once allowed
 *   it settles the request as executed and only then runs the action, so it
 *   runs at most once. A failed run is not retried: request again.
 *
 * @since 0.13.0
 * @category services
 */
export class DualAuthorizationService extends Context.Service<
  DualAuthorizationService,
  {
    readonly request: (input: {
      readonly action: Entity.EntityRef | string;
      readonly resource: Entity.EntityRef;
      readonly context?: Readonly<Record<string, Entity.AttributeValue>>;
    }) => Effect.Effect<DualAuthorizationRequest, StepError, CurrentPrincipal>;
    readonly get: (
      id: string,
    ) => Effect.Effect<DualAuthorizationRequest, DualAuthorizationError | Errors.AuthError>;
    /** The pending requests that have not expired, oldest first. */
    readonly listPending: Effect.Effect<ReadonlyArray<DualAuthorizationRequest>, Errors.AuthError>;
    readonly approve: (
      id: string,
    ) => Effect.Effect<DualAuthorizationRequest, StepError, CurrentPrincipal>;
    readonly reject: (
      id: string,
      reason?: string,
    ) => Effect.Effect<DualAuthorizationRequest, StepError, CurrentPrincipal>;
    readonly cancel: (
      id: string,
    ) => Effect.Effect<DualAuthorizationRequest, StepError, CurrentPrincipal>;
    readonly execute: <A, E, R>(
      id: string,
      run: (request: DualAuthorizationRequest) => Effect.Effect<A, E, R>,
    ) => Effect.Effect<A, E | StepError, R | CurrentPrincipal>;
  }
>()("@effect-auth/DualAuthorizationService") {
  static readonly layer = (config: DualAuthorizationConfig = {}) =>
    Layer.effect(DualAuthorizationService, make(config));
}

const toAction = (action: Entity.EntityRef | string): Entity.EntityRef =>
  Predicate.isString(action) ? Entity.ref("Action", action) : action;

const refused = (code: DualAuthorizationError["code"], message: string) =>
  new DualAuthorizationError({ code, message });

/** Why a conditional write on `id` changed nothing, read back after it. */
const explain = (
  current: Option.Option<DualAuthorizationRequest>,
  now: DateTime.Utc,
  principal?: Entity.EntityRef,
): DualAuthorizationError =>
  Option.match(current, {
    onNone: () => refused("NOT_FOUND", "No such request"),
    onSome: (request) =>
      request.status !== "pending"
        ? refused("NOT_PENDING", `The request is already ${request.status}`)
        : DateTime.isLessThan(request.expiresAt, now)
          ? refused("EXPIRED", "The request has expired")
          : principal !== undefined &&
              Array.some(request.approvals, (approval) =>
                Entity.refEquals(approval.approver, principal),
              )
            ? refused("ALREADY_APPROVED", "You have already approved this request")
            : refused("NOT_PENDING", "The request changed meanwhile"),
  });

const make = (
  config: DualAuthorizationConfig,
): Effect.Effect<
  typeof DualAuthorizationService.Service,
  DualAuthorizationConfigError,
  DualAuthorizationStore | Authorizer | SecureRandom.SecureRandom
> =>
  Effect.gen(function* () {
    const decodedExpiresIn = decodeMillis(config.expiresIn ?? DEFAULT_EXPIRES_IN).pipe(
      Option.filter((ms) => ms > 0),
    );
    const minimumApprovals = config.minimumApprovals ?? 1;
    if (Option.isNone(decodedExpiresIn)) {
      return yield* new DualAuthorizationConfigError({
        message: "expiresIn must be a finite, positive duration",
      });
    }
    const expiresIn = decodedExpiresIn.value;
    if (!Number.isInteger(minimumApprovals) || minimumApprovals < 1) {
      return yield* new DualAuthorizationConfigError({
        message: "minimumApprovals must be an integer of at least 1",
      });
    }
    const approveAction = config.approveAction ?? Entity.ref("Action", "approve");
    const rejectAction = config.rejectAction ?? Entity.ref("Action", "reject");
    const store = yield* DualAuthorizationStore;
    const authorizer = yield* Authorizer;
    const random = yield* SecureRandom.SecureRandom;

    const report = (event: DualAuthorizationEvent): Effect.Effect<void> =>
      Effect.logInfo(
        "dual_authorization",
        definedKeys({
          step: event.step,
          request: event.request.id,
          principal: Entity.formatRef(event.principal),
          action: Entity.formatRef(event.request.action),
          resource: Entity.formatRef(event.request.resource),
          approvals: event.request.approvals.length,
          reason: event.reason,
        }),
      ).pipe(Effect.andThen(config.onEvent === undefined ? Effect.void : config.onEvent(event)));

    /** The caller, refused when they act through an impersonation or a machine credential. */
    const actor = Effect.fn("DualAuthorization.actor")(function* () {
      yield* guardCurrentSession;
      const credential = yield* Effect.serviceOption(CurrentCredential);
      if (Option.contains(credential, "machine")) {
        return yield* new Errors.InteractiveSessionRequiredError({
          message: "A held request needs an interactive session",
        });
      }
      return yield* CurrentPrincipal;
    });

    /** Report a refusal of a step on `request`, then fail with it. */
    const refuse = <E extends StepError>(
      principal: Entity.EntityRef,
      request: DualAuthorizationRequest,
      error: E,
    ): Effect.Effect<never, E> =>
      report({
        step: "refused",
        principal,
        request,
        reason: error instanceof DualAuthorizationError ? error.code : error._tag,
      }).pipe(Effect.andThen(Effect.fail(error)));

    /** A pending, unexpired request, or the refusal that says why not. */
    const open = (id: string, principal: Entity.EntityRef, now: DateTime.Utc) =>
      Effect.gen(function* () {
        const found = yield* store.get(id);
        if (Option.isNone(found)) return yield* refused("NOT_FOUND", "No such request");
        const request = found.value;
        if (request.status !== "pending" || DateTime.isLessThan(request.expiresAt, now)) {
          return yield* refuse(principal, request, explain(found, now));
        }

        return request;
      });

    /** Decide `action` on the held resource for the caller, with the request's approvals. */
    const decide = (request: DualAuthorizationRequest, action: Entity.EntityRef) =>
      Effect.gen(function* () {
        const base = yield* requestForCurrent({
          action,
          resource: request.resource,
          context: request.context,
        });
        const decided = Policy.request({
          principal: base.principal,
          action: base.action,
          resource: base.resource,
          context: { ...base.context, ...approvalContext(request) },
        });
        const decision = yield* authorizer.decideRequest(decided);
        if (decision.allowed) return decision;
        return yield* refuse(
          decided.principal,
          request,
          new Policy.AuthorizationDeniedError({
            message: `Authorization denied: ${Entity.formatRef(decided.principal)} may not ${Entity.formatRef(action)} held request ${request.id} (${decision.reason})`,
            request: decided,
            decision,
          }),
        );
      });

    const settle = (
      request: DualAuthorizationRequest,
      settlement: Settlement,
      step: DualAuthorizationEvent["step"],
    ) =>
      Effect.gen(function* () {
        const settled = yield* store.settle(request.id, settlement, settlement.decidedAt);
        if (Option.isNone(settled)) {
          const current = yield* store.get(request.id);
          return yield* refuse(
            settlement.decidedBy,
            Option.getOrElse(current, () => request),
            explain(current, settlement.decidedAt),
          );
        }
        yield* report({ step, principal: settlement.decidedBy, request: settled.value });

        return settled.value;
      });

    return {
      request: Effect.fn("DualAuthorization.request")(function* (input) {
        const requester = yield* actor();
        const now = yield* DateTime.now;
        const created = yield* store.create({
          id: yield* random.uuidV4(),
          action: toAction(input.action),
          resource: input.resource,
          context: withoutReservedKeys(input.context ?? {}),
          requester,
          createdAt: now,
          expiresAt: DateTime.add(now, { milliseconds: expiresIn }),
          status: "pending",
          approvals: [],
        });
        yield* report({ step: "requested", principal: requester, request: created });

        return created;
      }),

      get: (id) =>
        store.get(id).pipe(
          Effect.flatMap(
            Option.match({
              onNone: () => Effect.fail(refused("NOT_FOUND", "No such request")),
              onSome: Effect.succeed,
            }),
          ),
        ),

      listPending: DateTime.now.pipe(Effect.flatMap(store.listPending)),

      approve: Effect.fn("DualAuthorization.approve")(function* (id: string) {
        const approver = yield* actor();
        const now = yield* DateTime.now;
        const request = yield* open(id, approver, now);
        if (Entity.refEquals(request.requester, approver)) {
          return yield* refuse(
            approver,
            request,
            refused("SELF_APPROVAL", "The requester cannot approve their own request"),
          );
        }
        if (
          Array.some(request.approvals, (approval) => Entity.refEquals(approval.approver, approver))
        ) {
          return yield* refuse(approver, request, explain(Option.some(request), now, approver));
        }
        yield* decide(request, approveAction);
        const asserted = yield* CurrentAuthentication;
        const session = yield* sessionInContext;
        const proof = Option.orElse(asserted, () => Option.flatMap(session, holderAuthentication));
        const approved = yield* store.addApproval(
          id,
          {
            approver,
            approvedAt: now,
            authenticationMethods: Option.match(proof, {
              onNone: () => [],
              onSome: (sessionAuthentication) => sessionAuthentication.methods,
            }),
            ...Option.match(proof, {
              onNone: () => ({}),
              onSome: (sessionAuthentication) => ({
                authenticatedAt: DateTime.makeUnsafe(sessionAuthentication.at),
              }),
            }),
          },
          now,
        );
        if (Option.isNone(approved)) {
          const current = yield* store.get(id);
          return yield* refuse(
            approver,
            Option.getOrElse(current, () => request),
            explain(current, now, approver),
          );
        }
        yield* report({ step: "approved", principal: approver, request: approved.value });

        return approved.value;
      }),

      reject: Effect.fn("DualAuthorization.reject")(function* (id: string, reason?: string) {
        const rejecter = yield* actor();
        const now = yield* DateTime.now;
        const request = yield* open(id, rejecter, now);
        if (Entity.refEquals(request.requester, rejecter)) {
          return yield* refuse(
            rejecter,
            request,
            refused("SELF_APPROVAL", "The requester cancels a request rather than rejecting it"),
          );
        }
        yield* decide(request, rejectAction);
        return yield* settle(
          request,
          {
            status: "rejected",
            decidedBy: rejecter,
            decidedAt: now,
            ...(reason !== undefined && { reason }),
          },
          "rejected",
        );
      }),

      cancel: Effect.fn("DualAuthorization.cancel")(function* (id: string) {
        const principal = yield* actor();
        const now = yield* DateTime.now;
        const request = yield* open(id, principal, now);
        if (!Entity.refEquals(request.requester, principal)) {
          return yield* refuse(
            principal,
            request,
            refused("NOT_REQUESTER", "Only the requester can cancel a request"),
          );
        }
        return yield* settle(
          request,
          { status: "cancelled", decidedBy: principal, decidedAt: now },
          "cancelled",
        );
      }),

      execute: <A, E, R>(
        id: string,
        run: (request: DualAuthorizationRequest) => Effect.Effect<A, E, R>,
      ): Effect.Effect<A, E | StepError, R | CurrentPrincipal> =>
        Effect.gen(function* () {
          const executor = yield* actor();
          const now = yield* DateTime.now;
          const request = yield* open(id, executor, now);
          if (request.approvals.length < minimumApprovals) {
            return yield* refuse(
              executor,
              request,
              refused(
                "INSUFFICIENT_APPROVALS",
                `The request has ${request.approvals.length} of the ${minimumApprovals} approvals it needs`,
              ),
            );
          }
          yield* decide(request, request.action);
          const executed = yield* settle(
            request,
            { status: "executed", decidedBy: executor, decidedAt: now },
            "executed",
          );
          return yield* run(executed);
        }).pipe(Effect.withSpan("DualAuthorization.execute")),
    } satisfies typeof DualAuthorizationService.Service;
  });
