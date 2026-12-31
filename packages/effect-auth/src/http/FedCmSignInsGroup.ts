/**
 * Signing in through the browser's FedCM prompt: the `fedcm-sign-ins` group
 * and the `fedcm` credential of `POST /sessions`.
 *
 * @internal
 */
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Struct from "effect/Struct";
import { HttpApiBuilder } from "effect/http-api";
import { type FedCmError, FedCmService } from "../FedCm.ts";
import { noStore } from "./CacheControl.ts";
import { hookFailures, internalServerError } from "./Failures.ts";
import * as JsonApiErrors from "./JsonApiErrors.ts";
import { AuthApi, type SignInCredential } from "./HttpApi.ts";
import * as S from "./HttpApiSchema.ts";
import * as R from "./Resources.ts";

const requireFedCm = Effect.flatMap(
  Effect.serviceOption(FedCmService),
  Option.match({
    onNone: () => Effect.fail(new S.NotFound({ message: "FedCM sign-in is not enabled" })),
    onSome: Effect.succeed,
  }),
);

/** Sign in with the token the browser's FedCM prompt returned. */
export const signInWithFedCm = ({
  nonce,
  provider,
  token,
}: Extract<SignInCredential, { readonly method: "fedcm" }>) =>
  Effect.flatMap(requireFedCm, (fedCm) =>
    fedCm.signIn({ nonce, provider, token }).pipe(
      Effect.catchTags({
        FedCmError: (error: FedCmError) =>
          Effect.fail(new S.Unauthorized({ message: error.message, code: error.code })),
        AuthError: internalServerError,
        ...hookFailures,
      }),
    ),
  );

/** Layer implementing the `fedcm-sign-ins` group. */
export const fedCmSignInsGroupLayer = HttpApiBuilder.group(AuthApi, "fedcm-sign-ins", (handlers) =>
  handlers.handle("create", () =>
    Effect.gen(function* () {
      const fedCm = yield* requireFedCm;
      // The nonce is this caller's alone: a cached answer would hand it to the next one.
      yield* noStore;
      const nonce = yield* Effect.catch(fedCm.createNonce, internalServerError);

      const providers = fedCm.providers.map(Struct.omit(["issuer", "jwksEndpoint"]));
      return Handlers.data(R.FedCmSignIn.make({ id: nonce, attributes: { providers } }));
    }).pipe(JsonApiErrors.mapHttpErrors),
  ),
);
