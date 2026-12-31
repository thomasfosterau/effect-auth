/**
 * The identity provider's FedCM endpoints, served on the `fedcm` group with the
 * wire format the specification fixes (https://w3c-fedid.github.io/FedCM/).
 * Only the browser itself can send `Sec-Fetch-Dest: webidentity`, so no page
 * can call them; the user is the one the `<name>_fedcm` cookie names.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as String from "effect/String";
import { type HttpServerRequest, HttpServerResponse } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import { definedKeys } from "../DefinedKeys.ts";
import type { AuthError, ImpersonationForbiddenError } from "../Errors.ts";
import { DEFAULT_FIELDS } from "../OidcFedCm.ts";
import { type OidcFedCm, OidcFedCmError, OidcProviderService } from "../OidcProvider.ts";
import { CurrentSession } from "../SessionContext.ts";
import { SessionService } from "../SessionService.ts";
import type * as Types from "../Types.ts";
import { noStore } from "./CacheControl.ts";
import { internalServerError } from "./Failures.ts";
import { HttpCookieConfig } from "./CookieConfig.ts";
import { fedCmCookieName, isFedCmSession } from "./FedCmLogin.ts";
import { AuthApi } from "./HttpApi.ts";
import * as S from "./HttpApiSchema.ts";

/** The provider's FedCM side, for a request the browser itself made. */
const requireFedCm = (request: HttpServerRequest.HttpServerRequest) =>
  Effect.gen(function* () {
    const provider = yield* Effect.serviceOption(OidcProviderService);
    const fedCm = Option.flatMap(provider, (service) => service.fedCm);
    if (Option.isNone(fedCm)) {
      return yield* new S.NotFound({ message: "FedCM is not enabled" });
    }
    if (request.headers["sec-fetch-dest"] !== "webidentity") {
      return yield* new S.BadRequest({
        message: "Only a browser's FedCM request is answered here",
      });
    }

    return fedCm.value;
  });

/** Lets the client's page read the answer; empty for a page that is not the client's. */
const corsHeaders = (
  fedCm: OidcFedCm,
  request: HttpServerRequest.HttpServerRequest,
  clientId: string,
) =>
  Effect.gen(function* () {
    const { origin } = request.headers;
    if (origin === undefined || !(yield* fedCm.isClientOrigin(clientId, origin))) return {};

    return {
      "access-control-allow-origin": origin,
      "access-control-allow-credentials": "true",
      vary: "Origin",
    };
  }).pipe(Effect.catch(internalServerError));

/** A refusal the browser reports to the page. Chrome reads `error`; older versions read `code`. */
const refusal = (error: string, status: number, headers: Record<string, string>) =>
  HttpServerResponse.jsonUnsafe({ error: { error, code: error } }, { status, headers });

/** The user the FedCM cookie names, unless their session is a device's or an impersonator's. */
const signedInUser = (
  request: HttpServerRequest.HttpServerRequest,
  cookie: string,
): Effect.Effect<
  Option.Option<Types.SessionWithUser>,
  S.InternalServerError,
  SessionService | HttpServerRequest.HttpServerRequest
> =>
  Effect.gen(function* () {
    yield* noStore;
    const token = request.cookies[cookie];
    if (token === undefined || token === "") return Option.none();
    const sessions = yield* SessionService;
    const found = yield* sessions.validateSession(token).pipe(
      Effect.asSome,
      Effect.catchIf(
        (error) => !Predicate.isTagged(error, "AuthError"),
        () => Effect.succeedNone,
      ),
    );

    return Option.filter(found, ({ session }) => isFedCmSession(session));
  }).pipe(Effect.catchTag("AuthError", internalServerError));

/** `params`, where a client puts its nonce; `nonce` is what browsers sent before. */
const decodeParams = Schema.decodeUnknownOption(
  Schema.fromJsonString(Schema.Struct({ nonce: Schema.optionalKey(Schema.String) })),
);

const nonceOf = ({ nonce, params }: S.FedCmAssertionPayload) => ({
  nonce:
    Option.getOrUndefined(
      Option.flatMapNullishOr(decodeParams(params), (decoded) => decoded.nonce),
    ) ?? nonce,
});

const listOf = (value = ""): ReadonlyArray<string> => value.split(",").filter(String.isNonEmpty);

/** The fields the prompt named: spelled out, or, by an older browser, all of the default ones. */
const disclosedFields = (payload: S.FedCmAssertionPayload): ReadonlyArray<string> =>
  payload.disclosure_text_shown === "true"
    ? Array.dedupe([...DEFAULT_FIELDS, ...listOf(payload.disclosure_shown_for)])
    : listOf(payload.disclosure_shown_for);

/** Layer implementing the `fedcm` group, for the user the FedCM cookie names. */
export const fedCmGroupLayer = HttpApiBuilder.group(AuthApi, "fedcm", (handlers) =>
  Effect.gen(function* () {
    const cookie = fedCmCookieName(yield* HttpCookieConfig);
    /** Answer a client's page as the signed-in user, every refusal in FedCM's shape. */
    const answerClient = (
      request: HttpServerRequest.HttpServerRequest,
      clientId: string,
      run: (
        fedCm: OidcFedCm,
        signedIn: Types.SessionWithUser,
        origin: string,
      ) => Effect.Effect<
        Types.JsonObject,
        OidcFedCmError | AuthError | ImpersonationForbiddenError,
        CurrentSession
      >,
    ) =>
      Effect.gen(function* () {
        const fedCm = yield* requireFedCm(request);
        const headers = yield* corsHeaders(fedCm, request, clientId);
        const signedIn = yield* signedInUser(request, cookie);
        if (Option.isNone(signedIn)) return refusal("access_denied", 401, headers);
        return yield* run(fedCm, signedIn.value, request.headers["origin"] ?? "").pipe(
          Effect.provideService(CurrentSession, signedIn.value.session),
          Effect.map((body) => HttpServerResponse.jsonUnsafe(body, { headers })),
          Effect.catchTags({
            OidcFedCmError: (error) =>
              Effect.as(
                Effect.logInfo("[effect-auth] FedCM request refused", error),
                refusal(error.error, 400, headers),
              ),
            ImpersonationForbiddenError: () =>
              Effect.succeed(refusal("access_denied", 401, headers)),
            AuthError: internalServerError,
          }),
        );
      });

    return handlers
      .handle("webIdentity", ({ request }) =>
        Effect.map(requireFedCm(request), ({ wellKnown }) => wellKnown),
      )
      .handle("config", ({ request }) => Effect.map(requireFedCm(request), (fedCm) => fedCm.config))
      .handle("accounts", ({ request }) =>
        Effect.gen(function* () {
          const fedCm = yield* requireFedCm(request);
          const signedIn = yield* signedInUser(request, cookie);
          if (Option.isNone(signedIn)) {
            return yield* new S.Unauthorized({ message: "Not authenticated" });
          }
          return yield* fedCm.accounts(signedIn.value.user).pipe(Effect.catch(internalServerError));
        }),
      )
      .handle("clientMetadata", ({ query, request }) =>
        Effect.gen(function* () {
          const fedCm = yield* requireFedCm(request);
          const metadata = yield* fedCm
            .clientMetadata(query.client_id)
            .pipe(Effect.catch(internalServerError));
          if (Option.isNone(metadata)) {
            return yield* new S.NotFound({ message: "Unknown client" });
          }
          const headers = yield* corsHeaders(fedCm, request, query.client_id);

          return HttpServerResponse.jsonUnsafe(metadata.value, { headers });
        }),
      )
      .handle("assertion", ({ payload, request }) =>
        answerClient(request, payload.client_id, (fedCm, signedIn, origin) =>
          Effect.map(
            fedCm.assertion(signedIn, {
              clientId: payload.client_id,
              accountId: payload.account_id,
              origin,
              fields: listOf(payload.fields),
              disclosedFields: disclosedFields(payload),
              autoSelected: payload.is_auto_selected === "true",
              ...definedKeys(nonceOf(payload)),
            }),
            (token) => ({ token }),
          ),
        ),
      )
      .handle("disconnect", ({ payload, request }) =>
        answerClient(request, payload.client_id, (fedCm, signedIn, origin) =>
          Effect.map(
            fedCm.disconnect(signedIn, {
              clientId: payload.client_id,
              accountHint: payload.account_hint,
              origin,
            }),
            (accountId) => ({ account_id: accountId }),
          ),
        ),
      );
  }),
);
