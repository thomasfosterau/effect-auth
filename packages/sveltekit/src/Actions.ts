/**
 * Form actions for the credential flows. {@link credentialAction} copies every
 * `Set-Cookie` onto `event.cookies`, redirects only through `safeRedirect`,
 * tells wrong credentials, throttling and service failure apart, and returns
 * {@link CredentialPending} for a `202`; {@link signOutAction} ends the
 * session. SvelteKit's `redirect` and `fail` are
 * passed in, so the package does not depend on SvelteKit.
 *
 * @module actions
 */
import * as DateTime from "effect/DateTime";
import * as Array from "effect/Array";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import { safeRedirect } from "@thomasfosterau/effect-auth/Redirect";

/**
 * The part of SvelteKit's `RequestEvent` a credential action reads and
 * writes. `@sveltejs/kit`'s `RequestEvent` satisfies it.
 *
 * @since 0.1.0
 * @category models
 */
export interface ActionEvent {
  readonly request: Request;
  readonly url: URL;
  /** The client's address as the SvelteKit adapter knows it. */
  readonly getClientAddress: () => string;
  readonly cookies: {
    readonly set: (name: string, value: string, options: CookieOptions) => void;
  };
}

/**
 * The cookie attributes relayed from a `Set-Cookie` header, in the shape
 * SvelteKit's `cookies.set` takes. `path` is always present: SvelteKit
 * requires it.
 *
 * @since 0.1.0
 * @category models
 */
export interface CookieOptions {
  path: string;
  domain?: string;
  maxAge?: number;
  expires?: Date;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: "strict" | "lax" | "none";
  partitioned?: boolean;
}

/**
 * Why a credential action failed:
 *
 * - `invalid`: the handler answered `400` or `401` (bad input, or wrong
 *   credentials).
 * - `conflict`: the handler answered `409` (a sign-up for an address or
 *   username a verified account already holds).
 * - `rate-limited`: the handler answered `429`.
 * - `unavailable`: anything else (a 5xx, or the call failing outright).
 *
 * @since 0.1.0
 * @category models
 */
export type CredentialFailureKind = "invalid" | "conflict" | "rate-limited" | "unavailable";

/**
 * What a failed credential action returns through SvelteKit's `fail`: the
 * kind, a message for the form, the seconds to wait for a `429` when the
 * handler said, and whatever form fields the action echoes back.
 *
 * @since 0.1.0
 * @category models
 */
export interface CredentialFailure<Fields> {
  readonly kind: CredentialFailureKind;
  readonly message: string;
  readonly retryAfterSeconds: number | null;
  readonly fields: Fields;
}

/**
 * What a credential action returns, as a successful action result, when the
 * handler answered `202 Accepted`: it took the credential but issued no
 * session. Either `secondFactor` is the challenge to redeem (`POST
 * /second-factor-challenges/verifications`, citing `token`), or it is `null`
 * and `needsEmailVerification` says the address must be verified first (a
 * sign-up under `antiEnumeration` always answers this way). `fields` is what
 * {@link CredentialActionOptions.fields} echoes back.
 *
 * @since 0.1.0
 * @category models
 */
export interface CredentialPending<Fields> {
  readonly kind: "pending";
  readonly secondFactor: {
    /** The challenge token: the id of the `second-factor-challenges` resource. */
    readonly token: string;
    /** When the challenge lapses, as the handler's ISO 8601 timestamp. */
    readonly expiresAt: string;
  } | null;
  readonly needsEmailVerification: boolean;
  readonly fields: Fields;
}

/** The `202` body: the JSON:API `PendingDocument` of the core's HTTP API. */
const PendingBody = Schema.fromJsonString(
  Schema.Struct({
    data: Schema.optionalKey(
      Schema.Struct({
        type: Schema.Literal("second-factor-challenges"),
        id: Schema.String,
        attributes: Schema.Struct({ expiresAt: Schema.String }),
      }),
    ),
    meta: Schema.Struct({ needsEmailVerification: Schema.Boolean }),
  }),
);
const decodePending = Schema.decodeUnknownOption(PendingBody);

/**
 * SvelteKit's `redirect` and `fail`, passed in so this package doesn't import
 * `@sveltejs/kit`. Pass `{ redirect, fail }` from `@sveltejs/kit`.
 *
 * @since 0.1.0
 * @category models
 */
export interface Kit<Failure, Fields> {
  readonly redirect: (status: 303, location: string) => never;
  readonly fail: (status: number, data: CredentialFailure<Fields>) => Failure;
}

/**
 * What `fail` returns, with its `data` typed as `Data`. SvelteKit's `fail` is
 * generic, so passed as a value it is inferred as `ActionFailure<unknown>`;
 * this puts the data's type back, and with it the page's `form`.
 *
 * @since 0.23.0
 * @category models
 */
export type FailureWith<Failure, Data> = {
  readonly [Key in keyof Failure]: Key extends "data" ? Data : Failure[Key];
};

/**
 * How every helper here calls the auth handler: the transport, and the client
 * address sent with the call.
 *
 * @since 0.23.0
 * @category models
 */
export interface HandlerRequestOptions {
  /**
   * Send the request to the auth handler: the service binding's `fetch`, or
   * the in-process handler.
   */
  readonly fetch: (request: Request) => Promise<Response>;
  /**
   * The client's address, sent to the auth handler in
   * {@link HandlerRequestOptions.clientAddressHeader}. Default
   * `event.getClientAddress()`; no header is sent when it answers `undefined`
   * or throws (an adapter that cannot tell). Configure the auth handler to
   * trust that one header, for example
   * `trustedProxy: ClientIP.trustedHeader("x-forwarded-for")`.
   */
  readonly clientAddress?: (event: ActionEvent) => string | undefined;
  /** The header the client address is sent in. Default `x-forwarded-for`. */
  readonly clientAddressHeader?: string;
  /**
   * Forward the browser's own `x-forwarded-for` and `cf-connecting-ip` too.
   * Default `false`: off Cloudflare the browser chose their values. Turn it on
   * only when an edge in front of the app sets them; the client address
   * header still carries `clientAddress`'s answer.
   */
  readonly forwardClientIpHeaders?: boolean;
}

/**
 * Options for {@link submitCredential} and the helpers built on it, for a
 * credential submitted as an `Input`: the submitted `FormData` for a form
 * action, or whatever a remote function receives.
 *
 * @since 0.2.0
 * @category models
 */
export interface CredentialRequestOptions<Input, Fields> extends HandlerRequestOptions {
  /** The auth endpoint to POST to, as an absolute URL (for example `https://auth.internal/api/auth/sessions`). */
  readonly endpoint: string;
  /**
   * The body to send, built from the submitted input: for the auth handler's
   * credential flows, a JSON:API document (`POST /sessions` takes a `sessions`
   * document whose `credential` attribute names the method).
   */
  readonly body: (input: Input) => Schema.Json;
  /**
   * The body's media type. Default `application/vnd.api+json`, what the auth
   * handler's credential flows accept; pass `application/json` for an endpoint
   * that takes plain JSON.
   */
  readonly contentType?: string;
  /** The input fields to echo back on failure (never the password). */
  readonly fields: (input: Input) => Fields;
  /**
   * The post-sign-in target the client asked for, before validation. Default:
   * the {@link CredentialRequestOptions.redirectParam} query parameter of
   * `event.url`. A remote function's event is the remote call's, not the
   * page's, so read the target from the input there (a hidden field, say).
   * Whatever it returns goes through `safeRedirect`.
   */
  readonly target?: (input: Input, event: ActionEvent) => string | null;
  /** The query parameter that carries the post-sign-in target. Default `redirect`. */
  readonly redirectParam?: string;
  /** Where to go when the target is missing or unsafe. */
  readonly fallback: string;
  /** Override the message per failure kind. */
  readonly messages?: Partial<Record<CredentialFailureKind, string>>;
}

/**
 * Options for {@link credentialAction}: {@link CredentialRequestOptions} over
 * the submitted `FormData`.
 *
 * @since 0.1.0
 * @category models
 */
export type CredentialActionOptions<Fields> = CredentialRequestOptions<FormData, Fields>;

/**
 * The handler issued a session: its `Set-Cookie` headers are already relayed
 * onto `event.cookies`, and `location` is the validated target to go to.
 *
 * @since 0.2.0
 * @category models
 */
export interface CredentialSignedIn {
  readonly kind: "signed-in";
  readonly location: string;
}

/**
 * The handler refused the credential or failed: the form failure, and the
 * status a form action reports it with (one per {@link CredentialFailureKind}).
 *
 * @since 0.2.0
 * @category models
 */
export interface CredentialRejected<Fields> {
  readonly kind: "failed";
  readonly status: number;
  readonly failure: CredentialFailure<Fields>;
}

/**
 * What {@link submitCredential} answers: a session (cookies relayed), a
 * pending next step (no session yet), or a failure.
 *
 * @since 0.2.0
 * @category models
 */
export type CredentialResult<Fields> =
  | CredentialSignedIn
  | CredentialPending<Fields>
  | CredentialRejected<Fields>;

const defaultMessages: Record<CredentialFailureKind, string> = {
  invalid: "Invalid email or password.",
  conflict: "An account with these details already exists.",
  "rate-limited": "Too many attempts. Please wait and try again.",
  unavailable: "Sign-in is unavailable right now. Please try again.",
};

/** The status the form failure is reported with, per kind. */
const failureStatus: Record<CredentialFailureKind, number> = {
  invalid: 400,
  conflict: 409,
  "rate-limited": 429,
  unavailable: 503,
};

/** Serializes the request body as JSON. */
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Json));

/** The kind per status the handler refuses with; any other status is `unavailable`. */
const kindOf = (status: number): CredentialFailureKind =>
  Match.value(status).pipe(
    Match.whenOr(400, 401, () => "invalid" as const),
    Match.when(409, () => "conflict" as const),
    Match.when(429, () => "rate-limited" as const),
    Match.orElse(() => "unavailable" as const),
  );

/** `Retry-After` in seconds, when it is a non-negative integer. */
const retryAfterSeconds = (response: Response | null): number | null => {
  const header = response?.headers.get("retry-after") ?? null;
  if (header === null || !/^\d+$/u.test(header.trim())) return null;
  return Number(header.trim());
};

const sameSiteOf = (value: string): CookieOptions["sameSite"] | undefined => {
  const lower = value.toLowerCase();
  return lower === "strict" || lower === "lax" || lower === "none" ? lower : undefined;
};

/** How each `Set-Cookie` attribute lands in SvelteKit's options; unknown attributes are dropped. */
interface CookieAttributeWriters {
  readonly [attribute: string]: (options: CookieOptions, value: string) => void;
}

const cookieAttributes: CookieAttributeWriters = {
  path: (options, value) => {
    if (value !== "") options.path = value;
  },
  domain: (options, value) => {
    if (value !== "") options.domain = value;
  },
  "max-age": (options, value) => {
    if (/^-?\d+$/u.test(value)) options.maxAge = Number(value);
  },
  expires: (options, value) => {
    Option.map(DateTime.make(value), (expires) => {
      options.expires = DateTime.toDateUtc(expires);
    });
  },
  httponly: (options) => {
    options.httpOnly = true;
  },
  secure: (options) => {
    options.secure = true;
  },
  partitioned: (options) => {
    options.partitioned = true;
  },
  samesite: (options, value) => {
    const sameSite = sameSiteOf(value);
    if (sameSite !== undefined) options.sameSite = sameSite;
  },
};

/**
 * Parse one `Set-Cookie` header into a name, a value and SvelteKit cookie
 * options. Returns `None` for a header with no `name=` pair.
 *
 * @since 0.1.0
 * @category cookies
 */
export const parseSetCookie = (
  header: string,
): Option.Option<{
  readonly name: string;
  readonly value: string;
  readonly options: CookieOptions;
}> => {
  const [pair = "", ...attributes] = header.split(";");
  const separator = pair.indexOf("=");
  if (separator <= 0) return Option.none();
  const name = pair.slice(0, separator).trim();
  const value = pair.slice(separator + 1).trim();
  const options: CookieOptions = { path: "/" };
  Array.forEach(attributes, (attribute) => {
    const [rawKey = "", ...rest] = attribute.split("=");
    cookieAttributes[rawKey.trim().toLowerCase()]?.(options, rest.join("=").trim());
  });
  // SvelteKit defaults `httpOnly` and `secure` to true when they are omitted,
  // so state their absence explicitly to keep the handler's choice.
  options.httpOnly ??= false;
  options.secure ??= false;
  return Option.some({ name, value, options });
};

/** Copy every `Set-Cookie` the handler sent onto `event.cookies`. */
const relayCookies = (event: ActionEvent, response: Response): void => {
  Array.forEach(response.headers.getSetCookie(), (header) => {
    Option.map(parseSetCookie(header), ({ name, value, options }) =>
      event.cookies.set(name, value, options),
    );
  });
};

const browserHeaders: ReadonlyArray<string> = ["origin", "sec-fetch-site", "user-agent"];
const withClientIpHeaders: ReadonlyArray<string> = [
  ...browserHeaders,
  "x-forwarded-for",
  "cf-connecting-ip",
];

/** The client address to send, or `undefined` when the adapter cannot tell. */
const clientAddressOf = (
  event: ActionEvent,
  clientAddress: ((event: ActionEvent) => string | undefined) | undefined,
): string | undefined =>
  Option.getOrUndefined(
    Option.liftThrowable((): string | undefined =>
      clientAddress === undefined ? event.getClientAddress() : clientAddress(event),
    )(),
  );

/** Headers for a call to the auth handler: the browser's, and the client address in one header. */
const forwardedHeaders = (event: ActionEvent, options: HandlerRequestOptions): Headers => {
  const forwarded = new Headers();
  const names = options.forwardClientIpHeaders === true ? withClientIpHeaders : browserHeaders;
  Array.forEach(names, (name) => {
    const value = event.request.headers.get(name);
    if (value !== null) forwarded.set(name, value);
  });
  const addressHeader = options.clientAddressHeader ?? "x-forwarded-for";
  const address = clientAddressOf(event, options.clientAddress);
  if (address === undefined) forwarded.delete(addressHeader);
  else forwarded.set(addressHeader, address);
  return forwarded;
};

/** Call the auth handler; a call that fails outright answers `null`. */
const send = (options: HandlerRequestOptions, request: Request): Promise<Response | null> =>
  options.fetch(request).then(
    (value) => value,
    () => null,
  );

/**
 * Submit a credential to the auth handler on behalf of one request: the core
 * the form-action and remote-function helpers share.
 *
 * It POSTs `options.body(input)` to `endpoint`, forwarding the browser's
 * `Origin` and `User-Agent` so the handler's CSRF check sees the real client,
 * and the client address (`clientAddress`, by default
 * `event.getClientAddress()`) in one header for its rate limits. The browser's
 * own `X-Forwarded-For` and `CF-Connecting-IP` are dropped unless
 * `forwardClientIpHeaders` is on. On a `202` (no
 * session issued: a second factor is pending, or the address must be verified
 * first) it answers {@link CredentialPending}; a `202` whose body is not the
 * handler's pending document counts as `unavailable`. On any other 2xx it
 * relays the `Set-Cookie` headers onto `event.cookies` and answers
 * {@link CredentialSignedIn} with the `safeRedirect`-validated target.
 * Otherwise it answers {@link CredentialRejected}. It never throws for the
 * handler's answer: a failing `fetch` is `unavailable` too.
 *
 * @since 0.2.0
 * @category actions
 */
export const submitCredential = async <Input, Fields>(
  event: ActionEvent,
  input: Input,
  options: CredentialRequestOptions<Input, Fields>,
): Promise<CredentialResult<Fields>> => {
  const headers = forwardedHeaders(event, options);
  headers.set("content-type", options.contentType ?? "application/vnd.api+json");
  const response = await send(
    options,
    new Request(options.endpoint, {
      method: "POST",
      headers,
      body: encodeJson(options.body(input)),
    }),
  );

  const pending =
    response?.status === 202 ? decodePending(await response.text().catch(() => "")) : Option.none();
  if (Option.isSome(pending)) {
    const { data, meta } = pending.value;
    return {
      kind: "pending",
      secondFactor:
        data === undefined ? null : { token: data.id, expiresAt: data.attributes.expiresAt },
      needsEmailVerification: meta.needsEmailVerification,
      fields: options.fields(input),
    };
  }

  if (response !== null && response.ok && response.status !== 202) {
    relayCookies(event, response);
    const target =
      options.target === undefined
        ? event.url.searchParams.get(options.redirectParam ?? "redirect")
        : options.target(input, event);
    return {
      kind: "signed-in",
      location: safeRedirect(Option.fromNullishOr(target), options.fallback),
    };
  }

  const kind = response === null ? "unavailable" : kindOf(response.status);
  return {
    kind: "failed",
    status: failureStatus[kind],
    failure: {
      kind,
      message: options.messages?.[kind] ?? defaultMessages[kind],
      retryAfterSeconds: kind === "rate-limited" ? retryAfterSeconds(response) : null,
      fields: options.fields(input),
    },
  };
};

/** `kit.fail`, with the type of the data it was given (see {@link FailureWith}). */
function failWith<Failure, Data>(
  kit: { readonly fail: (status: number, data: Data) => Failure },
  status: number,
  data: Data,
): FailureWith<Failure, Data>;
function failWith<Failure, Data>(
  kit: { readonly fail: (status: number, data: Data) => Failure },
  status: number,
  data: Data,
): Failure | FailureWith<Failure, Data> {
  return kit.fail(status, data);
}

/**
 * Build a form action for a credential flow.
 *
 * The action submits the form through {@link submitCredential}. On a session
 * it redirects (303) to the validated target, with the `Set-Cookie` headers
 * relayed. On a `202` (no session issued: a second factor is pending, or the
 * address must be verified first) it returns the {@link CredentialPending}
 * without redirecting. Otherwise it returns `fail(status, CredentialFailure)`,
 * with a status per {@link CredentialFailureKind}.
 *
 * @example
 * ```ts
 * import { deepStrictEqual } from "node:assert";
 * import { credentialAction } from "@thomasfosterau/effect-auth-sveltekit/Actions";
 *
 * const kit = {
 *   redirect: (status: 303, location: string): never => {
 *     throw { status, location };
 *   },
 *   fail: <Data>(status: number, data: Data) => ({ status, data }),
 * };
 *
 * const signIn = credentialAction(kit, {
 *   fetch: async () => new Response(null, { status: 429, headers: { "retry-after": "30" } }),
 *   endpoint: "https://auth.internal/api/auth/sessions",
 *   // Sign in with a password credential: a `sessions` document.
 *   body: (form) => ({
 *     data: {
 *       type: "sessions",
 *       attributes: {
 *         credential: {
 *           method: "password",
 *           email: String(form.get("email") ?? ""),
 *           password: String(form.get("password") ?? ""),
 *         },
 *       },
 *     },
 *   }),
 *   fields: (form) => ({ email: String(form.get("email") ?? "") }),
 *   fallback: "/",
 * });
 *
 * const form = new FormData();
 * form.set("email", "ada@example.com");
 * form.set("password", "hunter2");
 * const result = await signIn({
 *   request: new Request("https://app.example/login", { method: "POST", body: form }),
 *   url: new URL("https://app.example/login?redirect=/dashboard"),
 *   getClientAddress: () => "203.0.113.9",
 *   cookies: { set: () => undefined },
 * });
 * deepStrictEqual(result, {
 *   status: 429,
 *   data: {
 *     kind: "rate-limited",
 *     message: "Too many attempts. Please wait and try again.",
 *     retryAfterSeconds: 30,
 *     fields: { email: "ada@example.com" },
 *   },
 * });
 * ```
 *
 * @since 0.1.0
 * @category actions
 */
export const credentialAction =
  <Failure, Fields>(kit: Kit<Failure, Fields>, options: CredentialActionOptions<Fields>) =>
  async (
    event: ActionEvent,
  ): Promise<FailureWith<Failure, CredentialFailure<Fields>> | CredentialPending<Fields>> => {
    const result = await submitCredential(event, await event.request.formData(), options);
    if (result.kind === "signed-in") return kit.redirect(303, result.location);
    return result.kind === "pending"
      ? result
      : failWith<Failure, CredentialFailure<Fields>>(kit, result.status, result.failure);
  };

/**
 * What a failed sign-out returns through SvelteKit's `fail`: the session may
 * still be live, so show `message` rather than a signed-out page.
 *
 * @since 0.23.0
 * @category models
 */
export interface SignOutFailure {
  readonly kind: "unavailable";
  readonly message: string;
}

/**
 * SvelteKit's `redirect` and `fail` for {@link signOutAction}: pass
 * `{ redirect, fail }` from `@sveltejs/kit`.
 *
 * @since 0.23.0
 * @category models
 */
export interface SignOutKit<Failure> {
  readonly redirect: (status: 303, location: string) => never;
  readonly fail: (status: number, data: SignOutFailure) => Failure;
}

/**
 * Options for {@link signOutAction}.
 *
 * @since 0.23.0
 * @category models
 */
export interface SignOutActionOptions extends HandlerRequestOptions {
  /** The current session, as an absolute URL (for example `https://auth.internal/api/auth/sessions/current`). */
  readonly endpoint: string;
  /** Where to go once signed out. Passed to `redirect` as it is, so never take it from the client. */
  readonly redirectTo: string;
  /** Override the message shown when the sign-out failed. */
  readonly message?: string;
}

/**
 * Build a form action that signs the current session out.
 *
 * It sends `DELETE` to `endpoint` with the browser's cookies, `Origin` and
 * client address, relays the `Set-Cookie` headers that clear the session onto
 * `event.cookies`, and redirects (303) to `redirectTo`. A `401` (no live
 * session) counts as signed out. Anything else returns `fail(503,
 * SignOutFailure)` and leaves the cookies alone. The handler's
 * `Clear-Site-Data` header is not relayed: SvelteKit drops headers on a
 * redirect.
 *
 * @example
 * ```ts
 * import { deepStrictEqual, rejects } from "node:assert";
 * import { signOutAction } from "@thomasfosterau/effect-auth-sveltekit/Actions";
 *
 * const relayed: Array<string> = [];
 * const cleared = new Headers({ "set-cookie": "__Host-session=; Path=/; Max-Age=0; Secure" });
 * const signOut = signOutAction(
 *   {
 *     redirect: (status: 303, location: string): never => {
 *       throw { status, location };
 *     },
 *     fail: <Data>(status: number, data: Data) => ({ status, data }),
 *   },
 *   {
 *     fetch: async () => new Response(null, { status: 204, headers: cleared }),
 *     endpoint: "https://auth.internal/api/auth/sessions/current",
 *     redirectTo: "/login",
 *   },
 * );
 *
 * const result = signOut({
 *   request: new Request("https://app.example/account?/signOut", { method: "POST" }),
 *   url: new URL("https://app.example/account?/signOut"),
 *   getClientAddress: () => "203.0.113.9",
 *   cookies: { set: (name) => void relayed.push(name) },
 * });
 * await rejects(result, { status: 303, location: "/login" });
 * deepStrictEqual(relayed, ["__Host-session"]);
 * ```
 *
 * @since 0.23.0
 * @category actions
 */
export const signOutAction =
  <Failure>(kit: SignOutKit<Failure>, options: SignOutActionOptions) =>
  async (event: ActionEvent): Promise<FailureWith<Failure, SignOutFailure>> => {
    const headers = forwardedHeaders(event, options);
    const cookie = event.request.headers.get("cookie");
    if (cookie !== null) headers.set("cookie", cookie);
    const response = await send(
      options,
      new Request(options.endpoint, { method: "DELETE", headers }),
    );
    if (response === null || !(response.ok || response.status === 401)) {
      return failWith<Failure, SignOutFailure>(kit, failureStatus.unavailable, {
        kind: "unavailable",
        message: options.message ?? "Sign-out is unavailable right now. Please try again.",
      });
    }
    relayCookies(event, response);
    return kit.redirect(303, options.redirectTo);
  };

/**
 * SvelteKit's `getRequestEvent` (from `$app/server`), passed in so this
 * package doesn't import SvelteKit: what a remote function reads its request
 * event from.
 *
 * @since 0.2.0
 * @category models
 */
export interface RemoteKit {
  readonly getRequestEvent: () => ActionEvent;
}

/**
 * {@link RemoteKit} plus SvelteKit's `redirect` (from `@sveltejs/kit`), for a
 * remote `form()`, which may redirect.
 *
 * @since 0.2.0
 * @category models
 */
export interface RemoteFormKit extends RemoteKit {
  readonly redirect: (status: 303, location: string) => never;
}

/**
 * Build the handler of a SvelteKit remote `form()` for a credential flow.
 *
 * The same submission as {@link credentialAction}, through
 * {@link submitCredential}, with a remote function's envelope: the event comes
 * from `getRequestEvent()`, a session redirects (303) to the validated target,
 * and everything else is the form's result (`form.result` on the page): the
 * {@link CredentialPending} next step, or the {@link CredentialFailure}, whose
 * `kind` tells wrong credentials (`invalid`) from throttling (`rate-limited`)
 * and faults (`unavailable`). `Input` is whatever the remote form hands its
 * handler (`FormData`, or the validated object of a schema'd form).
 *
 * The event of a remote call is not the page's, so pass
 * {@link CredentialRequestOptions.target} to read the post-sign-in target from
 * the input.
 *
 * @example
 * ```ts
 * import { deepStrictEqual, rejects } from "node:assert";
 * import { credentialForm } from "@thomasfosterau/effect-auth-sveltekit/Actions";
 *
 * const relayed: Array<string> = [];
 * const kit = {
 *   // `getRequestEvent` from `$app/server` and `redirect` from `@sveltejs/kit`.
 *   getRequestEvent: () => ({
 *     request: new Request("https://app.example/_app/remote/sign-in", { method: "POST" }),
 *     url: new URL("https://app.example/_app/remote/sign-in"),
 *     getClientAddress: () => "203.0.113.9",
 *     cookies: { set: (name: string) => void relayed.push(name) },
 *   }),
 *   redirect: (status: 303, location: string): never => {
 *     throw { status, location };
 *   },
 * };
 *
 * const handler = (response: Response) =>
 *   credentialForm(kit, {
 *     fetch: async () => response,
 *     endpoint: "https://auth.internal/api/auth/sessions",
 *     body: (form: FormData) => ({
 *       data: {
 *         type: "sessions",
 *         attributes: {
 *           credential: {
 *             method: "password",
 *             email: String(form.get("email") ?? ""),
 *             password: String(form.get("password") ?? ""),
 *           },
 *         },
 *       },
 *     }),
 *     fields: (form) => ({ email: String(form.get("email") ?? "") }),
 *     target: (form) => String(form.get("redirect") ?? ""),
 *     fallback: "/",
 *   });
 *
 * const form = new FormData();
 * form.set("email", "ada@example.com");
 * form.set("password", "hunter2");
 * form.set("redirect", "/dashboard");
 *
 * // In `sign-in.remote.ts`: `export const signIn = form(handler(...))`.
 * const session = new Headers({ "set-cookie": "__Host-session=tok; Path=/; HttpOnly; Secure" });
 * await rejects(handler(new Response("{}", { status: 201, headers: session }))(form), {
 *   status: 303,
 *   location: "/dashboard",
 * });
 * deepStrictEqual(relayed, ["__Host-session"]);
 *
 * deepStrictEqual(await handler(new Response(null, { status: 401 }))(form), {
 *   kind: "invalid",
 *   message: "Invalid email or password.",
 *   retryAfterSeconds: null,
 *   fields: { email: "ada@example.com" },
 * });
 * ```
 *
 * @since 0.2.0
 * @category remote functions
 */
export const credentialForm =
  <Input, Fields>(kit: RemoteFormKit, options: CredentialRequestOptions<Input, Fields>) =>
  async (input: Input): Promise<CredentialPending<Fields> | CredentialFailure<Fields>> => {
    const result = await submitCredential(kit.getRequestEvent(), input, options);
    if (result.kind === "signed-in") return kit.redirect(303, result.location);
    return result.kind === "pending" ? result : result.failure;
  };

/**
 * Build the handler of a SvelteKit remote `command()` for a credential flow.
 *
 * A command cannot redirect, so it answers the whole {@link CredentialResult}:
 * on `signed-in` the cookies are already set, and the caller navigates to
 * `location` itself (`goto(result.location)`); `pending` and `failed` are as
 * for {@link credentialForm}.
 *
 * @example
 * ```ts
 * import { deepStrictEqual } from "node:assert";
 * import { credentialCommand } from "@thomasfosterau/effect-auth-sveltekit/Actions";
 *
 * const signIn = credentialCommand(
 *   {
 *     getRequestEvent: () => ({
 *       request: new Request("https://app.example/_app/remote/sign-in", { method: "POST" }),
 *       url: new URL("https://app.example/_app/remote/sign-in"),
 *       getClientAddress: () => "203.0.113.9",
 *       cookies: { set: () => undefined },
 *     }),
 *   },
 *   {
 *     fetch: async () => new Response(null, { status: 429, headers: { "retry-after": "30" } }),
 *     endpoint: "https://auth.internal/api/auth/sessions",
 *     body: (input: { readonly email: string; readonly password: string }) => ({
 *       data: { type: "sessions", attributes: { credential: { method: "password", ...input } } },
 *     }),
 *     fields: (input) => ({ email: input.email }),
 *     fallback: "/",
 *   },
 * );
 *
 * deepStrictEqual(await signIn({ email: "ada@example.com", password: "hunter2" }), {
 *   kind: "failed",
 *   status: 429,
 *   failure: {
 *     kind: "rate-limited",
 *     message: "Too many attempts. Please wait and try again.",
 *     retryAfterSeconds: 30,
 *     fields: { email: "ada@example.com" },
 *   },
 * });
 * ```
 *
 * @since 0.2.0
 * @category remote functions
 */
export const credentialCommand =
  <Input, Fields>(kit: RemoteKit, options: CredentialRequestOptions<Input, Fields>) =>
  (input: Input): Promise<CredentialResult<Fields>> =>
    submitCredential(kit.getRequestEvent(), input, options);
