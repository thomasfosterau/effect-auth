/**
 * Passkey registration, management and sign-in challenges.
 *
 * @internal
 */
import * as DateTime from "effect/DateTime";
import * as Order from "effect/Order";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { Base64Url } from "effect/encoding";
import type {
  AuthError,
  ImpersonationForbiddenError,
  UnverifiedAccountError,
} from "../../Errors.ts";
import { HttpApiBuilder } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import { AuthApi } from "../HttpApi.ts";
import { noStore } from "../CacheControl.ts";
import * as S from "../HttpApiSchema.ts";
import * as JsonApiErrors from "../JsonApiErrors.ts";
import * as R from "../Resources.ts";
import { IdentifierStore, type Identifier } from "../../Identifier.ts";
import {
  type AuthenticationChallenge,
  base64UrlDecode,
  type RegistrationChallenge,
  type WebAuthnCredential,
  WebAuthnService,
} from "../../multifactor/WebAuthn.ts";
import * as Errors from "../../Errors.ts";
import * as Types from "../../Types.ts";
import { definedKeys } from "../../DefinedKeys.ts";
import { forbiddenFor, storeFailure, internalServerError } from "../Failures.ts";
import { type ResolvedCookieConfig, HttpCookieConfig } from "../CookieConfig.ts";
import { requireSession, refuseWhileImpersonating, actingAs } from "../RequestSession.ts";
import { resolveWebAuthn, resolvePasskeySignIn } from "../OptionalServices.ts";
import { userIdentifiers } from "../UserResources.ts";

/** The `passkeys` resource of a stored credential: never its public key or counter. */
const passkeyResource = (credential: WebAuthnCredential): R.Passkey =>
  R.Passkey.make({
    id: credential.id,
    attributes: {
      createdAt: DateTime.toEpochMillis(credential.createdAt),
      ...definedKeys({
        name: credential.name,
        transports: credential.transports,
        backupEligible: credential.backupEligible,
        backupState: credential.backupState,
        aaguid: credential.aaguid,
        attestation: credential.attestation,
        prfEnabled: credential.prfEnabled,
      }),
    },
    relationships: { user: { data: R.User.ref(credential.userId) } },
  });

/** A registration challenge as the options for `navigator.credentials.create()`. */
const passkeyRegistrationResource = (
  registration: RegistrationChallenge,
): R.PasskeyRegistration => {
  const challenge = Base64Url.encode(registration.challenge);
  return R.PasskeyRegistration.make({
    id: challenge,
    attributes: {
      publicKey: {
        challenge,
        rp: registration.rp,
        user: registration.user,
        pubKeyCredParams: registration.pubKeyCredParams,
        excludeCredentials: registration.excludeCredentials,
        authenticatorSelection: registration.authenticatorSelection,
        attestation: registration.attestation,
        timeout: registration.timeout,
        ...definedKeys({ extensions: registration.extensions, hints: registration.hints }),
      },
      expiresAt: DateTime.makeUnsafe(registration.expiresAt),
    },
  });
};

/** An authentication challenge as the options for `navigator.credentials.get()`. */
const passkeySignInResource = (signIn: AuthenticationChallenge): R.PasskeySignIn => {
  const challenge = Base64Url.encode(signIn.challenge);
  return R.PasskeySignIn.make({
    id: challenge,
    attributes: {
      publicKey: {
        challenge,
        rpId: signIn.rpId,
        userVerification: signIn.userVerification,
        timeout: signIn.timeout,
        allowCredentials: signIn.allowCredentials,
        ...definedKeys({ hints: signIn.hints }),
      },
      expiresAt: DateTime.makeUnsafe(signIn.expiresAt),
    },
  });
};

/**
 * The name and display name the authenticator files a new passkey under:
 * the account's email address, else its username or phone number, else its
 * name or id.
 */
const passkeyUserOf = (user: Types.User, identifiers: ReadonlyArray<Identifier>) => {
  const name = Option.match(Array.head(Array.sort(identifiers, identifierPreference)), {
    onNone: () => user.name ?? user.id,
    onSome: (identifier) => identifier.value,
  });
  return { id: user.id, name, displayName: user.name ?? name };
};

const IDENTIFIER_PREFERENCE: ReadonlyArray<Identifier["type"]> = ["email", "username", "phone"];

/** Email before username before phone, verified before not. */
const identifierPreference = Order.mapInput(
  Order.Tuple([Order.Number, Order.Boolean]),
  (identifier: Identifier) =>
    [IDENTIFIER_PREFERENCE.indexOf(identifier.type), !identifier.verified] as const,
);

/** The WebAuthn failures of a credential change, as HTTP errors. */
type PasskeyOwnerError =
  | Errors.WebAuthnVerificationError
  | Errors.ChallengeNotFoundError
  | Errors.ChallengeExpiredError
  | Errors.CredentialNotFoundError
  | Errors.PasskeyLimitError
  | AuthError
  | ImpersonationForbiddenError
  | Errors.ReauthenticationRequiredError
  | UnverifiedAccountError;

const asPasskeyOwner = <A, R>(
  self: Effect.Effect<A, PasskeyOwnerError, R>,
): Effect.Effect<
  A,
  S.BadRequest | S.Forbidden | S.NotFound | S.Conflict | S.InternalServerError,
  R
> =>
  Effect.catchTags(self, {
    WebAuthnVerificationError: (error) => Effect.fail(new S.BadRequest({ message: error.message })),
    PasskeyLimitError: (error) =>
      Effect.fail(new S.Conflict({ message: error.message, code: error.code })),
    ChallengeNotFoundError: (error) => Effect.fail(new S.BadRequest({ message: error.message })),
    ChallengeExpiredError: (error) => Effect.fail(new S.BadRequest({ message: error.message })),
    CredentialNotFoundError: () => Effect.fail(new S.NotFound({ message: "Passkey not found" })),
    AuthError: (error) => internalServerError(error),
    ImpersonationForbiddenError: forbiddenFor,
    ReauthenticationRequiredError: forbiddenFor,
    UnverifiedAccountError: forbiddenFor,
  });

/**
 * The signed-in caller and the WebAuthn service: `401` without a session,
 * `404` when passkeys are off.
 */
const passkeyOwner = (request: HttpServerRequest.HttpServerRequest, cfg: ResolvedCookieConfig) =>
  Effect.gen(function* () {
    const resolved = yield* requireSession(request, cfg);
    const webAuthn = yield* resolveWebAuthn;

    return { webAuthn: webAuthn.service, ...resolved };
  });

/**
 * The caller's own passkey by id: another user's answers `404`, as an unknown
 * id does.
 */
const ownPasskey = (
  webAuthn: typeof WebAuthnService.Service,
  userId: string,
  credentialId: string,
) =>
  Effect.flatMap(storeFailure(webAuthn.listCredentials(userId)), (credentials) =>
    Effect.fromOption(
      Array.findFirst(credentials, (credential) => credential.id === credentialId),
      () => new S.NotFound({ message: "Passkey not found" }),
    ),
  );

/**
 * Layer implementing the `passkey-registrations` group (see
 * `passkeyRegistrationsGroup` in `HttpApi.ts`).
 */
export const passkeyRegistrationsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "passkey-registrations",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers.handle("create", ({ request }) =>
        Effect.gen(function* () {
          const { webAuthn, user, session } = yield* passkeyOwner(request, cfg);
          yield* refuseWhileImpersonating(session);
          const registration = yield* asPasskeyOwner(
            Effect.flatMap(userIdentifiers(user), (identifiers) =>
              webAuthn.generateRegistrationChallenge(passkeyUserOf(user, identifiers)),
            ).pipe(actingAs(session)),
          );

          return Handlers.data(passkeyRegistrationResource(registration));
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
    }),
);

/** Layer implementing the `passkeys` group (see `passkeysGroup` in `HttpApi.ts`). */
export const passkeysGroupLayer = HttpApiBuilder.group(AuthApi, "passkeys", (handlers) =>
  Effect.gen(function* () {
    const cfg = yield* HttpCookieConfig;

    return handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { webAuthn, user } = yield* passkeyOwner(request, cfg);
          const credentials = yield* storeFailure(webAuthn.listCredentials(user.id));
          // A password manager renames its passkeys after this answer, so a
          // failed read is a `500`, never the fallback name.
          const identifiers = yield* IdentifierStore;
          const { name, displayName } = passkeyUserOf(
            user,
            yield* storeFailure(identifiers.listByUser(user.id)),
          );

          return Handlers.collection(credentials.map(passkeyResource), {
            meta: {
              relyingPartyId: webAuthn.relyingParty.id,
              user: { id: Base64Url.encode(user.id), name, displayName },
            },
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { webAuthn, user, session } = yield* passkeyOwner(request, cfg);
          yield* refuseWhileImpersonating(session);
          const { name, credential } = payload.data.attributes;
          const registered = yield* asPasskeyOwner(
            webAuthn
              .verifyRegistration(
                user.id,
                base64UrlDecode(payload.data.relationships.registration.data.id),
                {
                  credentialId: base64UrlDecode(credential.id),
                  attestationObject: base64UrlDecode(credential.attestationObject),
                  clientDataJSON: base64UrlDecode(credential.clientDataJSON),
                  ...definedKeys({
                    mediation: credential.mediation,
                    prfEnabled: credential.prfEnabled,
                  }),
                },
              )
              .pipe(actingAs(session)),
          );
          const stored =
            name === undefined
              ? registered.credential
              : yield* asPasskeyOwner(
                  webAuthn.renameCredential(user.id, registered.credential.id, name),
                );

          return Handlers.data(passkeyResource(stored));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { webAuthn, user } = yield* passkeyOwner(request, cfg);
          const credential = yield* ownPasskey(webAuthn, user.id, params.id);
          const name = payload.data.attributes?.name;
          if (name === undefined) return Handlers.data(passkeyResource(credential));
          const renamed = yield* asPasskeyOwner(
            webAuthn.renameCredential(user.id, credential.id, name),
          );

          return Handlers.data(passkeyResource(renamed));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { webAuthn, user, session } = yield* passkeyOwner(request, cfg);
          yield* refuseWhileImpersonating(session);
          const credential = yield* ownPasskey(webAuthn, user.id, params.id);
          yield* asPasskeyOwner(
            webAuthn.deleteCredential(user.id, credential.id).pipe(actingAs(session)),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
  }),
);

/**
 * Layer implementing the `passkey-sign-ins` group (see `passkeySignInsGroup`
 * in `HttpApi.ts`).
 */
export const passkeySignInsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "passkey-sign-ins",
  (handlers) =>
    handlers.handle("create", () =>
      Effect.gen(function* () {
        const passkeys = yield* resolvePasskeySignIn;
        // The challenge is this caller's alone: a cached answer would hand it
        // to the next caller.
        yield* noStore;
        const signIn = yield* storeFailure(passkeys.service.begin());

        return Handlers.data(passkeySignInResource(signIn));
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
);
