/**
 * The wallet credential endpoints: `digital-credential-requests` and
 * `digital-credential-links`.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import type { HttpServerRequest } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import type { DigitalCredentialError } from "../digitalcredentials/DigitalCredentialError.ts";
import {
  type WalletLink,
  type WalletPurpose,
  WalletSignInService,
} from "../digitalcredentials/WalletSignIn.ts";
import type * as Errors from "../Errors.ts";
import { assertNotImpersonating } from "../Impersonation.ts";
import { CurrentSession } from "../SessionContext.ts";
import { noStore } from "./CacheControl.ts";
import { forbiddenFor, internalServerError, storeFailure } from "./Failures.ts";
import { HttpCookieConfig, type ResolvedCookieConfig } from "./CookieConfig.ts";
import { requireSession } from "./RequestSession.ts";
import { AuthApi } from "./HttpApi.ts";
import * as S from "./HttpApiSchema.ts";
import * as JsonApiErrors from "./JsonApiErrors.ts";
import * as R from "./Resources.ts";

/** Resolve the wallet sign-in service, or fail with 404. */
export const resolveWalletSignIn = Effect.flatMap(
  Effect.serviceOption(WalletSignInService),
  Option.match({
    onNone: () => Effect.fail(new S.NotFound({ message: "Wallet credentials are not enabled" })),
    onSome: Effect.succeed,
  }),
);

const badRequest = (error: DigitalCredentialError) =>
  Effect.fail(new S.BadRequest({ message: error.message }));

/** A link refused: `409` for a credential another account holds, else `400`. */
const linkRefused = (error: DigitalCredentialError) =>
  error.reason === "linked"
    ? Effect.fail(new S.Conflict({ message: error.message }))
    : badRequest(error);

const asOwner = <A, R>(
  self: Effect.Effect<
    A,
    | DigitalCredentialError
    | Errors.AuthError
    | Errors.ImpersonationForbiddenError
    | Errors.ReauthenticationRequiredError
    | Errors.UnverifiedAccountError,
    R
  >,
) =>
  Effect.catchTags(self, {
    DigitalCredentialError: linkRefused,
    AuthError: internalServerError,
    ImpersonationForbiddenError: forbiddenFor,
    ReauthenticationRequiredError: forbiddenFor,
    UnverifiedAccountError: forbiddenFor,
  });

const linkResource = (link: WalletLink): R.DigitalCredentialLink =>
  R.DigitalCredentialLink.make({
    id: link.id,
    attributes: { issuerId: link.issuerId, createdAt: link.createdAt },
    relationships: { user: { data: R.User.ref(link.userId) } },
  });

/** The signed-in caller, never an impersonator, and the wallet service. */
const walletOwner = (request: HttpServerRequest.HttpServerRequest, cfg: ResolvedCookieConfig) =>
  Effect.gen(function* () {
    const wallets = yield* resolveWalletSignIn;
    const { session, user } = yield* requireSession(request, cfg);
    yield* Effect.catchTag(
      assertNotImpersonating(session),
      "ImpersonationForbiddenError",
      forbiddenFor,
    );

    return { wallets, session, user };
  });

/** Layer implementing the `digital-credential-requests` group. */
export const digitalCredentialRequestsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "digital-credential-requests",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers.handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const wallets = yield* resolveWalletSignIn;
          // The state is this caller's alone.
          yield* noStore;
          const { request: policy, purpose } = payload.data.attributes;
          const origin = request.headers["origin"];
          const from = origin === undefined ? {} : { origin };
          const begin = (made: Exclude<WalletPurpose, "sign-in">) =>
            Effect.flatMap(walletOwner(request, cfg), ({ user }) =>
              wallets.begin(policy, { ...from, purpose: made, userId: user.id }),
            );
          const begun = yield* Effect.catchTags(
            purpose === "sign-in" ? wallets.begin(policy, { ...from, purpose }) : begin(purpose),
            { DigitalCredentialError: badRequest, AuthError: internalServerError },
          );

          return Handlers.data(
            R.DigitalCredentialRequest.make({
              id: begun.state,
              attributes: { requests: begun.requests, expiresAt: begun.expiresAt },
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      );
    }),
);

/** Layer implementing the `digital-credential-links` group. */
export const digitalCredentialLinksGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "digital-credential-links",
  (handlers) =>
    Effect.gen(function* () {
      const cfg = yield* HttpCookieConfig;

      return handlers
        .handle("list", ({ request }) =>
          Effect.gen(function* () {
            const { wallets, user } = yield* walletOwner(request, cfg);
            const links = yield* storeFailure(wallets.list(user.id));

            return Handlers.collection(Array.map(links, linkResource));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("create", ({ payload, request }) =>
          Effect.gen(function* () {
            const { wallets, session, user } = yield* walletOwner(request, cfg);
            const { state, response } = payload.data.attributes;
            const link = yield* asOwner(
              Effect.provideService(
                wallets.link(user.id, state, response),
                CurrentSession,
                session,
              ),
            );

            return Handlers.data(linkResource(link));
          }).pipe(JsonApiErrors.mapHttpErrors),
        )
        .handle("delete", ({ params, request }) =>
          Effect.gen(function* () {
            const { wallets, session, user } = yield* walletOwner(request, cfg);
            const links = yield* storeFailure(wallets.list(user.id));
            if (!links.some((link) => link.id === params.id)) {
              return yield* new S.NotFound({ message: "Wallet credential not found" });
            }
            return yield* asOwner(
              Effect.provideService(wallets.unlink(user.id, params.id), CurrentSession, session),
            );
          }).pipe(JsonApiErrors.mapHttpErrors),
        );
    }),
);
