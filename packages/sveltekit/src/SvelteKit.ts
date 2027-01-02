/**
 * A whole SvelteKit app on effect-auth from one call: {@link make} mounts the
 * auth handler in the app's own process and answers the `handle` hook and the
 * form actions over it. For an auth service of its own, use `Handle` and
 * `Actions` directly.
 *
 * SvelteKit's `redirect` and `fail` are passed in, not imported: SvelteKit
 * recognises what they make by its class, and an app's build bundles a copy of
 * those classes that a package left external does not share.
 *
 * @module sveltekit
 */
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { ClientIP } from "@thomasfosterau/effect-auth/ClientIP";
import * as Http from "@thomasfosterau/effect-auth/http";
import {
  type ActionEvent,
  credentialAction,
  type CredentialFailure,
  type CredentialFailureKind,
  type CredentialPending,
  type FailureWith,
  type HandlerRequestOptions,
  signOutAction,
  type SignOutFailure,
} from "./Actions.ts";
import { handle as sessionHook, type HandleEvent, type HandleInput } from "./Handle.ts";

/** The header the client address reaches the handler in, and the only one it trusts. */
const ADDRESS_HEADER = "x-forwarded-for";

/**
 * Options for {@link make}: `Http.makeAsync`'s, less the ones `make` sets
 * itself.
 *
 * @since 0.23.0
 * @category models
 */
export interface SvelteKitOptions<E, Failure> extends Omit<
  Http.AuthWebHandlerOptions<E>,
  "trustedProxy" | "trustedOrigins"
> {
  /** SvelteKit's `redirect`, from `@sveltejs/kit`. */
  readonly redirect: (status: 303, location: string) => never;
  /** SvelteKit's `fail`, from `@sveltejs/kit`. */
  readonly fail: (
    status: number,
    data: CredentialFailure<SignInFields | SignUpFields> | SignOutFailure,
  ) => Failure;
  /** The app's public origin, such as `https://app.example`. The handler's CSRF check accepts it. */
  readonly origin: string;
  /** Other origins whose pages may call the auth API. */
  readonly trustedOrigins?: ReadonlyArray<string>;
  /**
   * What a fault in the session lookup does to a request. `sign-out` logs it
   * and renders the page as for an anonymous visitor, which is safe only when
   * anonymous is the lower-privilege outcome. `fail` fails the request. It has
   * no default, because neither is safe for every application.
   */
  readonly onLookupFailure: "sign-out" | "fail";
}

/**
 * {@link SvelteKitOptions.origin} is missing (an unset environment variable,
 * say), or not an `http` or `https` origin.
 *
 * @since 0.23.0
 * @category errors
 */
export class SvelteKitOriginError extends Schema.TaggedError<
  SvelteKitOriginError,
  { readonly brand: unique symbol }
>()("SvelteKitOriginError", {
  message: Schema.String,
}) {}

/** `value` as a browser spells it in `Origin`: no trailing slash, path or default port. */
const originOf = (value: string): string =>
  Option.liftThrowable((url: string) => new URL(url))(value).pipe(
    Option.filter(({ protocol }) => protocol === "https:" || protocol === "http:"),
    Option.map((url) => url.origin),
    Option.getOrThrowWith(
      () =>
        new SvelteKitOriginError({
          message: "SvelteKit.make: origin must be the app's URL, such as https://app.example",
        }),
    ),
  );

/**
 * The part of SvelteKit's `RequestEvent` {@link SvelteKitAuth.handle} reads.
 *
 * @since 0.23.0
 * @category models
 */
export interface SvelteKitEvent extends HandleEvent {
  readonly url: URL;
}

/**
 * Options for a sign-in or sign-up action.
 *
 * @since 0.23.0
 * @category models
 */
export interface FormActionOptions {
  /** Where to go once signed in, unless the page's `?redirect=` names a path of this app. */
  readonly redirectTo: string;
  /** Override the message per failure kind. */
  readonly messages?: Partial<Record<CredentialFailureKind, string>>;
}

/** What `signIn` echoes back to the form: every field but the password. */
export interface SignInFields {
  readonly email: string;
}

/** What `signUp` echoes back to the form: every field but the password. */
export interface SignUpFields extends SignInFields {
  readonly name: string;
}

/**
 * A credential form action: it redirects once signed in, and otherwise answers
 * the page's `form`.
 *
 * @since 0.23.0
 * @category models
 */
export type CredentialFormAction<Failure, Fields> = (
  event: ActionEvent,
) => Promise<FailureWith<Failure, CredentialFailure<Fields>> | CredentialPending<Fields>>;

/**
 * What {@link make} answers.
 *
 * @since 0.23.0
 * @category models
 */
export interface SvelteKitAuth<Failure> {
  /**
   * The `handle` hook: it serves the auth API under `prefix`, and for every
   * other request resolves the session onto `event.locals.auth` (`Handle`).
   * Put it first in `sequence(...)`.
   */
  readonly handle: <Event extends SvelteKitEvent>(input: HandleInput<Event>) => Promise<Response>;
  /** Form actions for `+page.server.ts`. */
  readonly actions: {
    /** Signs in with the form's `email` and `password`. */
    readonly signIn: (options: FormActionOptions) => CredentialFormAction<Failure, SignInFields>;
    /** Signs up with the form's `email`, `password` and, when filled in, `name`. */
    readonly signUp: (options: FormActionOptions) => CredentialFormAction<Failure, SignUpFields>;
    /** Ends the session. `redirectTo` is used as it is, so never take it from the client. */
    readonly signOut: (options: {
      readonly redirectTo: string;
      readonly message?: string;
    }) => (event: ActionEvent) => Promise<FailureWith<Failure, SignOutFailure>>;
  };
  /**
   * The auth handler itself. It believes the client address in
   * `x-forwarded-for`, which `handle` and the actions set from
   * `event.getClientAddress()`, so never pass it a browser's request as it
   * arrived.
   */
  readonly handler: (request: Request) => Promise<Response>;
  /** Release what the services hold, when the server shuts down. */
  readonly dispose: () => Promise<void>;
}

/** The client's address, or `None` where the adapter cannot tell (prerendering, say). */
const addressOf = (event: { readonly getClientAddress: () => string }): Option.Option<string> =>
  Option.liftThrowable(() => event.getClientAddress())();

/** A submitted text field; a file, or nothing, reads as empty. */
const text = (form: FormData, name: string): string => {
  const value = form.get(name);
  return Predicate.isString(value) ? value : "";
};

/** The browser's request with the client address in place of whatever it claimed. */
const withAddress = (event: SvelteKitEvent): Request => {
  const headers = new Headers(event.request.headers);
  Option.match(addressOf(event), {
    onNone: () => headers.delete(ADDRESS_HEADER),
    onSome: (address) => headers.set(ADDRESS_HEADER, address),
  });
  return new Request(event.request, { headers });
};

/** A JSON:API document creating a `type` resource. */
const document = (type: string, attributes: Record<string, Schema.Json>) => ({
  data: { type, attributes },
});

/**
 * Mount effect-auth in a SvelteKit app.
 *
 * `services` is the same layer `Http.make` takes; the core's `Services.layer`
 * builds the standard one. It rejects as `Http.makeAsync` does when they are
 * misconfigured, and with {@link SvelteKitOriginError} for a bad `origin`.
 *
 * ```ts skip-type-checking
 * // src/lib/server/auth.ts
 * export const auth = await SvelteKit.make({
 *   redirect, // from "@sveltejs/kit"
 *   fail,
 *   services,
 *   origin: "https://app.example",
 *   onLookupFailure: "sign-out",
 * });
 *
 * // src/hooks.server.ts
 * export const handle = auth.handle;
 *
 * // src/routes/login/+page.server.ts
 * export const actions = { default: auth.actions.signIn({ redirectTo: "/account" }) };
 * ```
 *
 * @since 0.23.0
 * @category constructors
 */
export const make = async <Failure, E = never>(
  options: SvelteKitOptions<E, Failure>,
): Promise<SvelteKitAuth<Failure>> => {
  const {
    redirect,
    fail,
    onLookupFailure,
    trustedOrigins = [],
    prefix = "/api/auth",
    origin: _origin,
    ...rest
  } = options;
  const origin = originOf(options.origin);
  const { handler, dispose } = await Http.makeAsync<E>({
    ...rest,
    prefix,
    trustedOrigins: [origin, ...trustedOrigins],
    trustedProxy: ClientIP.trustedHeader(ADDRESS_HEADER),
  });

  const cookies = options.cookie ?? {};
  const sessions = Http.RemoteSession.make({
    fetcher: handler,
    baseUrl: origin,
    prefix,
    credentials: cookies,
  });
  const resolveSession = sessionHook({
    cookies,
    lookup: (_request, event) =>
      sessions.read(
        event.request,
        Option.match(addressOf(event), {
          onNone: () => ({}),
          onSome: (clientAddress) => ({ clientAddress }),
        }),
      ),
    failure:
      onLookupFailure === "fail"
        ? { mode: "closed" }
        : {
            mode: "open",
            onDegraded: (cause) => Effect.logError("[effect-auth] session lookup failed", cause),
          },
  });

  const call: HandlerRequestOptions = { fetch: handler, clientAddressHeader: ADDRESS_HEADER };
  const endpoint = (path: string) => new URL(`${prefix}${path}`, origin).toString();

  return {
    handler,
    dispose,
    handle: (input) => {
      const { pathname } = input.event.url;
      return pathname === prefix || pathname.startsWith(`${prefix}/`)
        ? handler(withAddress(input.event))
        : resolveSession(input);
    },
    actions: {
      signIn: ({ redirectTo, messages = {} }) =>
        credentialAction(
          { redirect, fail },
          {
            ...call,
            endpoint: endpoint("/sessions"),
            body: (form) =>
              document("sessions", {
                credential: {
                  method: "password",
                  email: text(form, "email"),
                  password: text(form, "password"),
                },
              }),
            fields: (form) => ({ email: text(form, "email") }),
            fallback: redirectTo,
            messages,
          },
        ),
      signUp: ({ redirectTo, messages = {} }) =>
        credentialAction(
          { redirect, fail },
          {
            ...call,
            endpoint: endpoint("/users"),
            body: (form) => {
              const name = text(form, "name");
              return document("users", {
                email: text(form, "email"),
                password: text(form, "password"),
                ...(name !== "" && { name }),
              });
            },
            fields: (form) => ({ email: text(form, "email"), name: text(form, "name") }),
            fallback: redirectTo,
            messages,
          },
        ),
      signOut: (action) =>
        signOutAction(
          { redirect, fail },
          { ...call, ...action, endpoint: endpoint("/sessions/current") },
        ),
    },
  };
};
