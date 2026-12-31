/**
 * A thin Effect wrapper over BetterAuth's own sign-up, sign-in and sign-out.
 * It promises nothing of the core's `AuthLifecycleService`: verification,
 * second factors and hooks are BetterAuth's.
 *
 * @since 0.1.0
 */
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { adapterCall, type BetterAuthContext, BetterAuthInstance } from "./BetterAuth.ts";
import { type CredentialError, fromApiError, toUser } from "./Convert.ts";

/**
 * A sign-in or sign-up's answer, with the `Set-Cookie` lines BetterAuth set
 * (its signed session cookie, or the two-factor cookie) for the response:
 *
 * - `signed-in`: BetterAuth issued a session.
 * - `pending-verification`: a sign-up that issued no session, because
 *   BetterAuth waits for the email to be verified. Under
 *   `requireEmailVerification` BetterAuth answers a sign-up for a taken
 *   address the same way, so the answer reveals nothing.
 * - `second-factor`: a sign-in that BetterAuth's `twoFactor()` plugin holds
 *   for the second factor (`{ twoFactorRedirect: true }`); it carries no user.
 *
 * @since 0.1.0
 * @category models
 */
export type CredentialResult =
  | {
      readonly status: "signed-in" | "pending-verification";
      readonly user: Auth.Types.User;
      readonly setCookie: ReadonlyArray<string>;
    }
  | { readonly status: "second-factor"; readonly setCookie: ReadonlyArray<string> };

/**
 * The inputs every call takes: the incoming request's headers. Each call is
 * sent through BetterAuth's own router (`auth.handler`) with these headers, so
 * BetterAuth's rate limiter reads the client's address from them, its origin
 * check reads `Origin` (or `Referer`) and `Cookie`, and sign-out reads the
 * session cookie. Pass the browser's headers unchanged.
 *
 * @since 0.1.0
 * @category models
 */
export interface RequestInput {
  readonly headers: Headers;
}

/** A user as BetterAuth's router answers it: its public fields, dates as ISO strings. */
const RouterUser = Schema.Struct({
  id: Schema.String,
  name: Schema.optional(Schema.NullOr(Schema.String)),
  image: Schema.optional(Schema.NullOr(Schema.String)),
  createdAt: Schema.DateFromString,
  updatedAt: Schema.DateFromString,
});

/** A sign-up or sign-in's JSON answer (the `twoFactor()` plugin's hold, or a user). */
const SignInBody = Schema.fromJsonString(
  Schema.Union([
    Schema.Struct({ twoFactorRedirect: Schema.Literal(true) }),
    Schema.Struct({ token: Schema.NullOr(Schema.String), user: RouterUser }),
  ]),
);

/** A refusal's JSON body, by the one field `fromApiError` reads. */
const RefusalBody = Schema.fromJsonString(Schema.Struct({ code: Schema.optional(Schema.String) }));

/** A call's JSON body: the strings and flags the endpoints take. */
const RequestBody = Schema.fromJsonString(
  Schema.Record(Schema.String, Schema.Union([Schema.String, Schema.Boolean])),
);

const encodeRequestBody = Schema.encodeSync(RequestBody);
const decodeRefusal = Schema.decodeOption(RefusalBody);

/** A router answer: its status, its body text and its `Set-Cookie` lines. */
interface RouterAnswer {
  readonly status: number;
  readonly text: string;
  readonly setCookie: ReadonlyArray<string>;
}

const routeFailure = (cause: unknown) =>
  new Auth.Errors.AuthError({ message: "BetterAuth call failed", cause });

/**
 * POST `body` to `path` on BetterAuth's router, as the browser would. The
 * request carries the caller's headers (client address, `Origin`, `Cookie`),
 * with the body's content headers replaced. A refusal is mapped as
 * `fromApiError` maps a thrown `APIError`.
 */
const post = (
  instance: BetterAuthInstance["Service"],
  path: string,
  input: RequestInput,
  body: Readonly<Record<string, string | boolean>>,
  email?: string,
): Effect.Effect<RouterAnswer, CredentialError> =>
  Effect.gen(function* () {
    if (instance.context.baseURL === "") {
      return yield* new Auth.Errors.AuthError({
        message:
          "BetterAuthCredentials needs BetterAuth's baseURL set to a URL, to address its router",
      });
    }
    const headers = new Headers(input.headers);
    headers.delete("content-length");
    headers.set("content-type", "application/json");
    const request = new Request(`${instance.context.baseURL}${path}`, {
      method: "POST",
      headers,
      body: encodeRequestBody(body),
    });
    const response = yield* Effect.tryPromise({
      try: () => instance.handler(request),
      catch: routeFailure,
    });
    const text = yield* Effect.tryPromise({ try: () => response.text(), catch: routeFailure });
    const setCookie = response.headers.getSetCookie();
    if (response.status >= 400) {
      const code = Option.flatMap(decodeRefusal(text), (refused) =>
        Option.fromUndefinedOr(refused.code),
      );
      return yield* fromApiError(
        {
          statusCode: response.status,
          body: Option.match(code, { onNone: () => ({}), onSome: (value) => ({ code: value }) }),
          setCookie,
        },
        email,
      );
    }

    return { status: response.status, text, setCookie };
  });

/**
 * A sign-in or sign-up's answer as a `CredentialResult`. The router's JSON
 * carries only BetterAuth's public user fields, so the user is read back by id.
 * Under `requireEmailVerification` a sign-up for a taken address answers a
 * stand-in user that is never stored, so the answer reveals nothing; that user
 * is converted from the JSON.
 */
const signedIn = (
  context: BetterAuthContext,
  answer: RouterAnswer,
): Effect.Effect<CredentialResult, Auth.Errors.AuthError> =>
  Effect.gen(function* () {
    const { setCookie } = answer;
    const body = yield* Effect.mapError(
      Schema.decodeEffect(SignInBody)(answer.text),
      (cause) => new Auth.Errors.AuthError({ message: "BetterAuth answered no user", cause }),
    );
    if ("twoFactorRedirect" in body) return { status: "second-factor", setCookie } as const;
    const status = body.token === null ? "pending-verification" : "signed-in";
    const row = yield* adapterCall("findUserById", () =>
      context.internalAdapter.findUserById(body.user.id),
    );
    if (row !== null) return { status, user: toUser(row), setCookie } as const;
    if (status === "signed-in") {
      return yield* new Auth.Errors.AuthError({ message: "BetterAuth answered no user" });
    }

    return { status, user: toUser(body.user), setCookie } as const;
  });

/**
 * BetterAuth's sign-up, sign-in and sign-out as Effects, sent through
 * BetterAuth's own router so its rate limiter, origin check and trusted
 * origins apply, with refusals mapped into the typed error channel
 * (`InvalidCredentialsError`, `EmailInUseError`, `EmailNotVerifiedError`, else
 * `AuthError`). BetterAuth's `baseURL` must be set.
 *
 * @since 0.1.0
 * @category services
 */
export class BetterAuthCredentials extends Context.Service<
  BetterAuthCredentials,
  {
    readonly signUpEmail: (
      input: RequestInput & {
        readonly email: string;
        readonly password: string;
        readonly name: string;
      },
    ) => Effect.Effect<CredentialResult, CredentialError>;
    readonly signInEmail: (
      input: RequestInput & {
        readonly email: string;
        readonly password: string;
        readonly rememberMe?: boolean;
      },
    ) => Effect.Effect<CredentialResult, CredentialError>;
    /** Fails with `AuthError` when the instance has no `username()` plugin. */
    readonly signInUsername: (
      input: RequestInput & {
        readonly username: string;
        readonly password: string;
        readonly rememberMe?: boolean;
      },
    ) => Effect.Effect<CredentialResult, CredentialError>;
    /** Sign the request's session out; answers the lines that clear the cookies. */
    readonly signOut: (
      input: RequestInput,
    ) => Effect.Effect<ReadonlyArray<string>, CredentialError>;
  }
>()("@effect-auth/better-auth/BetterAuthCredentials") {
  static readonly layer: Layer.Layer<BetterAuthCredentials, never, BetterAuthInstance> =
    Layer.effect(
      BetterAuthCredentials,
      Effect.map(Effect.service(BetterAuthInstance), (instance) => {
        const { context } = instance;
        return {
          signUpEmail: ({ email, password, name, ...input }) =>
            Effect.flatMap(
              post(instance, "/sign-up/email", input, { email, password, name }, email),
              (answer) => signedIn(context, answer),
            ),

          signInEmail: ({ email, password, rememberMe, ...input }) =>
            Effect.flatMap(
              post(
                instance,
                "/sign-in/email",
                input,
                { email, password, ...(rememberMe !== undefined && { rememberMe }) },
                email,
              ),
              (answer) => signedIn(context, answer),
            ),

          signInUsername: ({ username, password, rememberMe, ...input }) => {
            if (instance.api.signInUsername === undefined) {
              return Effect.fail(
                new Auth.Errors.AuthError({
                  message: "signInUsername needs BetterAuth's username() plugin",
                }),
              );
            }
            return Effect.flatMap(
              post(instance, "/sign-in/username", input, {
                username,
                password,
                ...(rememberMe !== undefined && { rememberMe }),
              }),
              (answer) => signedIn(context, answer),
            );
          },

          signOut: (input) =>
            Effect.map(post(instance, "/sign-out", input, {}), (answer) => answer.setCookie),
        };
      }),
    );
}
