/**
 * The signed-in user's own account: identifiers, email changes, step-up, deletion and second factors.
 *
 * @internal
 */
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { HttpApiBuilder } from "effect/http-api";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import { noReferrer, noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { IdentifierStore, type Identifier } from "../../Identifier.ts";
import { EmailSender, SmsSender } from "../../Delivery.ts";
import { AccountManagementService } from "../../AccountManagement.ts";
import {
  type ReauthenticationProof,
  ReauthenticationService,
} from "../../ReauthenticationService.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import {
  forbiddenFor,
  badRequestFor,
  hookFailures,
  accountTokenRefusals,
  passwordGuardFailures,
  internalServerError,
} from "../Failures.ts";
import { resolveOptional, resolveMultiFactor } from "../OptionalServices.ts";
import { HttpCookieConfig, clearDataCookie, readOtpAttempt } from "../CookieConfig.ts";
import {
  requireSession,
  refuseWhileImpersonating,
  requireRecentSignIn,
  actingAs,
} from "../RequestSession.ts";
import { lastOwnerConflict } from "../AdminCaller.ts";

/** Resolve the account-management service, or fail with 404. */
const resolveAccountManagement = resolveOptional(
  AccountManagementService,
  "Account management is not enabled",
);

/** The `identifiers` resource of a stored identifier. */
const identifierResource = (identifier: Identifier): R.Identifier =>
  R.Identifier.make({
    id: identifier.id,
    attributes: {
      kind: identifier.type,
      value: identifier.value,
      verified: identifier.verified,
      ...(identifier.verifiedAt !== undefined && { verifiedAt: identifier.verifiedAt }),
      createdAt: identifier.createdAt,
    },
    relationships: { user: { data: R.User.ref(identifier.userId) } },
  });

const lastIdentifier = Effect.fail(
  new S.Forbidden({ message: "Cannot delete the only identifier on an account" }),
);

/**
 * Tell an address or number it is being removed from its account, through
 * the `EmailSender` or `SmsSender` in context (awaited; nothing is sent
 * without one), so a holder who did not remove it hears of it.
 */
const notifyRemovedIdentifier = (target: Identifier) =>
  Effect.gen(function* () {
    const message = { to: target.value, purpose: "identifier-removed", params: {} } as const;
    if (target.type === "email") {
      const sender = yield* Effect.serviceOption(EmailSender);
      if (Option.isSome(sender)) yield* sender.value.send(message);
    } else if (target.type === "phone") {
      const sender = yield* Effect.serviceOption(SmsSender);
      if (Option.isSome(sender)) yield* sender.value.send(message);
    }
  }).pipe(Effect.catch(internalServerError));

/**
 * Layer implementing the `identifiers` group: list and remove the signed-in
 * user's login handles (see `identifiersGroup` in `HttpApi.ts`).
 */
export const identifiersGroupLayer = HttpApiBuilder.group(AuthApi, "identifiers", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          const identifiers = yield* IdentifierStore;
          const list = yield* identifiers
            .listByUser(resolved.user.id)
            .pipe(Effect.catch(internalServerError));

          return Handlers.collection(list.map(identifierResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          yield* requireRecentSignIn(resolved.session, "Sign in again to remove a sign-in method");
          const identifiers = yield* IdentifierStore;
          const list = yield* identifiers
            .listByUser(resolved.user.id)
            .pipe(Effect.catch(internalServerError));
          // Only the owner may delete an identifier, and only their own: a
          // foreign or unknown id gets the same answer (anti-enumeration).
          const target = list.find((identifier) => identifier.id === params.id);
          if (target === undefined) {
            return yield* new S.NotFound({ message: "Identifier not found" });
          }
          // Refuse to orphan the account: the last identifier is the user's
          // only login handle.
          if (list.length === 1) {
            return yield* lastIdentifier;
          }
          yield* notifyRemovedIdentifier(target);
          yield* identifiers.delete(target.id).pipe(Effect.catch(internalServerError));
          // The check above is a read before a write: a concurrent removal of
          // the account's other identifier may have passed it too. Whichever
          // removal finds none left puts its own back.
          const remaining = yield* identifiers
            .listByUser(resolved.user.id)
            .pipe(Effect.catch(internalServerError));
          return yield* Array.match(remaining, {
            onEmpty: () =>
              identifiers
                .create(target)
                .pipe(Effect.catch(internalServerError), Effect.andThen(lastIdentifier)),
            onNonEmpty: () => Effect.void,
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);

/** Layer implementing the `email-changes` group. */
export const emailChangesGroupLayer = HttpApiBuilder.group(AuthApi, "email-changes", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const account = yield* resolveAccountManagement;
          const { newEmail, currentPassword } = payload.data.attributes;
          yield* account.service
            .requestEmailChange(
              resolved.user.id,
              newEmail,
              definedKeys({
                currentPassword,
                session: resolved.session,
              }),
            )
            .pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                // Anti-enumeration: never reveal whether the target address is taken.
                EmailInUseError: () => Effect.void,
                InvalidInputError: badRequestFor,
                UserNotFoundError: () =>
                  Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
                InvalidCredentialsError: (error) =>
                  Effect.fail(new S.BadRequest({ message: error.message, code: error.code })),
                ReauthenticationRequiredError: (error) =>
                  Effect.fail(new S.Forbidden({ message: error.message, code: error.code })),
                ...hookFailures,
                AuthError: (error) => internalServerError(error),
                HashingError: (error) => internalServerError(error),
                ImpersonationForbiddenError: forbiddenFor,
              }),
            );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("redeem", ({ payload, request }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          // Bound to the requester: the link alone proves nothing about the
          // account it would change.
          const account = yield* resolveAccountManagement;
          const resolved = yield* requireSession(request, cfg);
          yield* account.service
            .confirmEmailChange(payload.data.attributes.token, resolved.user.id)
            .pipe(Effect.catchTags(accountTokenRefusals));
          yield* clearDataCookie(cfg);
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);

/** Resolve the re-authentication service, or fail with 404. */
const resolveReauthentication = resolveOptional(
  ReauthenticationService,
  "Re-authentication is not enabled",
);

/** The proof a `POST /reauthentications` carries, as the service takes it. */
const reauthenticationProof = (
  proof: S.ReauthenticationPayload["proof"],
  emailOtpAttempt: { readonly attemptId?: string },
): ReauthenticationProof =>
  proof.method === "email-otp" ? { ...proof, ...emailOtpAttempt } : proof;

/**
 * Layer implementing the `reauthentications` group: the signed-in user
 * proves who they are again, and the session records it.
 */
export const reauthenticationsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "reauthentications",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers.handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          // A deployment without the service answers 404 before any session is read.
          const reauthentication = yield* resolveReauthentication;
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          yield* reauthentication.service
            .reauthenticate(
              resolved.session,
              reauthenticationProof(
                payload.data.attributes.proof,
                readOtpAttempt(request, cfg, "email"),
              ),
            )
            .pipe(
              Effect.catchTags({
                InvalidCredentialsError: badRequestFor,
                SessionNotFoundError: () =>
                  Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
                ImpersonationForbiddenError: forbiddenFor,
                InteractiveSessionRequiredError: forbiddenFor,
                ...hookFailures,
                AuthError: (error) => internalServerError(error),
                HashingError: (error) => internalServerError(error),
              }),
            );
          // The cached session data still holds the old proof.
          yield* clearDataCookie(cfg);
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
    }),
);

/** Layer implementing the `account-deletions` group. */
export const accountDeletionsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "account-deletions",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers
        .handle("create", ({ request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            yield* refuseWhileImpersonating(resolved.session);
            const account = yield* resolveAccountManagement;
            yield* account.service.requestAccountDeletion(resolved.user.id).pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                ImpersonationForbiddenError: forbiddenFor,
                UserNotFoundError: () =>
                  Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
                AuthError: (error) => internalServerError(error),
              }),
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("redeem", ({ payload }) =>
          Effect.gen(function* () {
            yield* noReferrer;
            const account = yield* resolveAccountManagement;
            yield* account.service.confirmAccountDeletion(payload.data.attributes.token).pipe(
              Effect.catchTags({
                ...accountTokenRefusals,
                LastOrganizationOwnerError: lastOwnerConflict,
              }),
            );
            yield* clearDataCookie(cfg);
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);

/** The `multi-factor-enrollments` resource: always `current`. */
const enrollmentResource = (verified: boolean): R.MultiFactorEnrollment =>
  R.MultiFactorEnrollment.make({ id: "current", attributes: { verified } });

/** Layer implementing the `multi-factor-enrollments` group. */
export const multiFactorEnrollmentsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "multi-factor-enrollments",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers
        .handle("create", ({ payload, request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            yield* refuseWhileImpersonating(resolved.session);
            const multiFactor = yield* resolveMultiFactor;
            // The answer carries the TOTP secret and backup codes.
            yield* noStore;
            const enrolled = yield* multiFactor.service
              .enable(resolved.user.id, payload.data.attributes.password)
              .pipe(
                actingAs(resolved.session),
                Effect.catchTags({
                  ...passwordGuardFailures,
                  MultiFactorAlreadyEnabledError: (error) =>
                    Effect.fail(new S.BadRequest({ message: error.message })),
                  MultiFactorError: (error) => internalServerError(error),
                  UserNotFoundError: (error) => internalServerError(error),
                  ImpersonationForbiddenError: forbiddenFor,
                  UnverifiedAccountError: forbiddenFor,
                }),
              );

            // The secret and backup codes are shown this once, in `meta`.
            return Handlers.data(enrollmentResource(false), {
              meta: {
                secret: enrolled.secret,
                totpUri: enrolled.totpUri,
                backupCodes: enrolled.backupCodes,
              },
            });
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("confirm", ({ payload, request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            yield* refuseWhileImpersonating(resolved.session);
            const multiFactor = yield* resolveMultiFactor;
            yield* multiFactor.service
              .confirmEnable(resolved.user.id, payload.data.attributes.code)
              .pipe(
                actingAs(resolved.session),
                Effect.catchTags({
                  ...hookFailures,
                  MultiFactorError: (error) =>
                    Effect.fail(new S.BadRequest({ message: error.message })),
                  MultiFactorAlreadyEnabledError: (error) =>
                    Effect.fail(new S.BadRequest({ message: error.message })),
                  HashingError: (error) => internalServerError(error),
                  AuthError: (error) => internalServerError(error),
                  ImpersonationForbiddenError: forbiddenFor,
                }),
              );

            return Handlers.data(enrollmentResource(true));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("remove", ({ payload, request }) =>
          Effect.gen(function* () {
            const resolved = yield* requireSession(request, cfg);
            yield* refuseWhileImpersonating(resolved.session);
            const multiFactor = yield* resolveMultiFactor;
            yield* multiFactor.service.disable(resolved.user.id, payload.meta.password).pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                ...passwordGuardFailures,
                ImpersonationForbiddenError: forbiddenFor,
              }),
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);

/** Layer implementing the `backup-code-sets` group. */
export const backupCodeSetsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "backup-code-sets",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers.handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          // The answer carries the new backup codes.
          yield* noStore;
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const multiFactor = yield* resolveMultiFactor;
          const backupCodes = yield* multiFactor.service
            .regenerateBackupCodes(resolved.user.id, payload.data.attributes.password)
            .pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                MultiFactorError: (error) =>
                  Effect.fail(new S.BadRequest({ message: error.message })),
                ...passwordGuardFailures,
                ImpersonationForbiddenError: forbiddenFor,
              }),
            );

          // The codes are shown this once, in `meta`.
          return Handlers.data(R.BackupCodeSet.make({ id: resolved.user.id, attributes: {} }), {
            meta: { backupCodes },
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
    }),
);
