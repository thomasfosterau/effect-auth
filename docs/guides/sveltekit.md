# effect-auth in a SvelteKit app

This guide covers the server side of a SvelteKit app on effect-auth. The browser side (the typed
client and the Svelte components) is in [client.md](client.md). Where the auth handler runs (in the
app's own Worker, or as a separate service behind a binding) is covered in
[split-auth-service.md](split-auth-service.md).

`@thomasfosterau/effect-auth-sveltekit` ([README](../../packages/sveltekit/README.md),
[ADR-0021](../adr/0021-sveltekit-server-adapter.md)) has two ways in:

- **`SvelteKit.make`** runs auth inside the app and answers the hook, the auth API and the form
  actions from one call. Start here.
- **The parts it is made of**, the `handle` hook and the form actions, for an auth handler that runs
  somewhere else. [The rest of this guide](#the-parts-for-an-auth-service-of-its-own) covers them.

## The whole setup

One module holds the services and the mount. This one stores in SQLite through
[effect-auth-orm](../../packages/orm/README.md)'s preset:

```ts
// src/lib/server/auth.ts
import { fail, redirect } from "@sveltejs/kit";
import * as SqliteClient from "@effect/sql-sqlite-node/SqliteClient";
import { Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";
import { Preset } from "@thomasfosterau/effect-auth-orm";
import * as SvelteKit from "@thomasfosterau/effect-auth-sveltekit/SvelteKit";
import { Migrator } from "@thomasfosterau/effect-orm-sqlite";

const origin = process.env.ORIGIN!; // https://app.example

const services = Auth.Services.layer({
  sessions: "consumer", // or "sensitive", or your own lifetimes
  links: { verifyEmail: `${origin}/verify`, resetPassword: `${origin}/reset` },
}).pipe(
  Layer.provideMerge(Preset.layerMigrated(Migrator)), // makes the tables, then the stores
  Layer.provide([
    Auth.Delivery.EmailSender.logging, // logs each email; your provider in production
    SqliteClient.layer({ filename: "app.db" }),
  ]),
);

export const auth = await SvelteKit.make({
  redirect,
  fail,
  services,
  origin,
  onLookupFailure: "sign-out",
});
```

```ts
// src/hooks.server.ts
import { auth } from "#lib/server/auth.ts";

export const handle = auth.handle; // first in `sequence(...)` when you have other hooks
```

```ts
// src/app.d.ts
declare global {
  namespace App {
    interface Locals {
      auth: import("@thomasfosterau/effect-auth-sveltekit").LocalsAuth;
    }
  }
}
export {};
```

```ts
// src/routes/login/+page.server.ts (and the same with `signUp`)
import { auth } from "#lib/server/auth.ts";

export const actions = { default: auth.actions.signIn({ redirectTo: "/account" }) };
```

```ts
// src/routes/account/+page.server.ts
import { redirect } from "@sveltejs/kit";
import { auth } from "#lib/server/auth.ts";

export const load = ({ locals }) => {
  if (!locals.auth.session) redirect(303, "/login?redirect=/account");
  return { user: locals.auth.session.user };
};

export const actions = { signOut: auth.actions.signOut({ redirectTo: "/login" }) };
```

`signIn` posts the fields `email` and `password`; `signUp` posts those and, optionally, `name`. On
the page, `form` is the failure or pending step [described below](#credential-form-actions).

What to know about it:

- **`AUTH_SECRET` must be in the process's environment** (at least 32 bytes:
  `openssl rand -hex 32`), or pass `rootSecret: Auth.RootSecret.RootSecret.layer(secret)` to
  `Services.layer`. Vite does not put a `.env` file into `process.env`.
- **`vite build` loads this module** to read each route's options, so the environment it needs must
  be set while building too, and the database it names is opened.
- **`handle` also serves the auth API** under `prefix` (`/api/auth`), which the
  [browser client](client.md) calls. There is no route to add.
- **The pages in `links` are yours to write.** Each reads `token` from its URL and posts it to
  `POST /email-verifications/redemptions` or `POST /password-resets/redemptions`
  ([the HTTP API](http-api.md)). Send `Referrer-Policy: no-referrer` on both.
- **Verifying an address for the first time clears the sign-up password** and signs the visitor in,
  because whoever signed up may not have owned the address
  ([why](sign-in-methods.md#email-verification)). Say so on the page, and offer to set a new password.
- **The client address comes from `event.getClientAddress()`**, never from a header the browser sent.
  Behind a proxy, configure your SvelteKit adapter to read the proxy's header (adapter-node's
  `ADDRESS_HEADER`), or every visitor shares one rate limit.
- **`onLookupFailure` has no default.** `"sign-out"` renders the page as for an anonymous visitor
  when the session lookup fails, which is safe only when anonymous can do less; `"fail"` fails the
  request.
- **Optional features are layers** merged onto `services`, such as
  `Auth.OAuth.OAuthService.layer({ … }).pipe(Layer.provideMerge(services))`.
- **Call `auth.dispose()` at shutdown** if your server closes its connections itself.

`redirect` and `fail` are passed in because SvelteKit recognises what they make by its class, and
your build bundles its own copy of those classes.

## The parts, for an auth service of its own

With auth in its own Worker, or a handler you mount yourself, use the hook and the actions directly.

## 1. Resolve the session once, in `handle`

```ts
// src/hooks.server.ts
import { sequence } from "@sveltejs/kit/hooks";
import { Effect } from "effect";
import { handle as auth } from "@thomasfosterau/effect-auth-sveltekit/Handle";

export const handle = sequence(
  auth({
    cookies: { name: "app_session" }, // the same naming the auth handler uses
    lookup: (request) => lookupSession(request), // in-process SessionService, or Http.RemoteSession
    failure: { mode: "open", onDegraded: (cause) => Effect.logError("auth degraded", cause) },
  }),
  // ...your other hooks, which now see event.locals.auth
);
```

- **The cookieless skip is built in.** A request with no session cookie, bearer token or API key
  never calls `lookup`, and its outcome is `skipped`. For a split service, this is the largest
  read-path saving there is.
- **The failure direction is your decision.** `failure` has no default. `open` is safe only when
  anonymous is the lower-privilege outcome (public reads, with every write gated on the resolved
  viewer). Otherwise use `closed`.
- **A lookup's `Set-Cookie` reaches the browser.** `Http.RemoteSession`'s `read` answers the
  session with the `Set-Cookie` lines the auth service sent (a refreshed cache cookie, or the
  clearing of a stale one). Return it from `lookup` as it is and the hook appends them to the
  response, except for an API-key or bearer caller, which never receives a cookie.
- **The client address is SvelteKit's.** Pass `event.getClientAddress()` on with
  `remoteSession.read(request, { clientAddress: event.getClientAddress() })`, and the credential
  actions send it by default. Both send it in one header (`x-forwarded-for` unless you name
  another) and drop the browser's own `x-forwarded-for` and `cf-connecting-ip`; configure the auth
  handler to trust that one header (`trustedProxy: ClientIP.trustedHeader("x-forwarded-for")`).
- **Cache-control comes after authentication.** The hook sets `Cache-Control: private, no-store`
  on any page rendered for a signed-in viewer, after rendering, whatever the route set. Don't put
  a cache-control hook before it in `sequence`: it would run before the viewer is known, and a page
  rendered for an admin could be stored in a shared cache.

## 2. Expose the user once, from the root layout

```ts
// src/routes/+layout.server.ts
export const load = ({ locals }) => ({ user: locals.auth.session?.user ?? null });
```

Pages and components read the user from `page.data.user`. Don't fetch the session per component
or per `load`. That costs a round trip each time, and two reads in one render can disagree.

A route that needs a signed-in user checks `locals.auth.session` in its own `load` or action, and
redirects to sign-in with `?redirect=` set to the current path.

## 3. Sign in and sign up with form actions

`credentialAction` turns a form POST into a call to the auth handler (see
[below](#credential-form-actions)). It does four things a
hand-written action tends to get wrong:

- It relays `Set-Cookie` through `event.cookies`. SvelteKit drops the headers on a thrown
  redirect, so a relay that only copies headers loses the session cookie.
- It redirects through `safeRedirect`, so `/login?redirect=https://evil.example` lands on the
  fallback instead of a phishing page.
- It reports a `409` as `conflict`: a sign-up for an address that already has a verified account.
- It reports a `429` as `rate-limited`, with `retryAfterSeconds`, distinct from wrong credentials.
  Show it: a throttled sign-in that renders nothing looks like a broken form.

## 4. `safeRedirect` outside forms

`safeRedirect(target, fallback)` is in the core (`@thomasfosterau/effect-auth`), not this package.
Use it wherever a client-supplied "next" value is followed: OAuth and SSO callbacks, the OIDC
provider's post-sign-in return, and sign-out. It accepts only a same-origin path, and falls back
for everything else, including `//host`, `/\host`, schemes, and control characters.

## The hook in detail

Put the hook first in `sequence`. The later hooks and every `load` then see `event.locals.auth`. Expose the user once from the root layout (`+layout.server.ts` returns `{ user: locals.auth.session?.user ?? null }`), and let pages read it from `page.data` rather than each fetching the session.

`failure` is required: `{ mode: "closed" }` fails the request on a lookup fault, and `{ mode: "open", onDegraded }` continues as anonymous. Read `SessionResolution.resolveFailOpen` for when each is safe.

## Credential form actions

```ts
// src/routes/login/+page.server.ts
import { fail, redirect } from "@sveltejs/kit";
import { credentialAction } from "@thomasfosterau/effect-auth-sveltekit/Actions";

export const actions = {
  default: (event) =>
    credentialAction(
      { redirect, fail },
      {
        fetch: (request) => event.platform!.env.AUTH.fetch(request),
        endpoint: "https://auth.internal/api/auth/sessions",
        // Sign in with a password credential: a JSON:API `sessions` document.
        body: (form) => ({
          data: {
            type: "sessions",
            attributes: {
              credential: {
                method: "password",
                email: String(form.get("email") ?? ""),
                password: String(form.get("password") ?? ""),
              },
            },
          },
        }),
        fields: (form) => ({ email: String(form.get("email") ?? "") }),
        fallback: "/",
      },
    )(event),
};
```

On success (a `201`, or any other 2xx but `202`) the action relays every `Set-Cookie` onto `event.cookies` and redirects (303) to `?redirect=` when that is a same-origin path, or to `fallback` otherwise.

A `202` means the handler took the credential but issued no session, so the action does not redirect. It returns `{ kind: "pending", secondFactor, needsEmailVerification, fields }` as the action's data (`form` on the page):

- `secondFactor: { token, expiresAt }` when a second factor is pending: show the code step, and redeem the challenge with `POST /second-factor-challenges/verifications`, citing `token`;
- `secondFactor: null` with `needsEmailVerification: true` when the address must be verified first (a sign-up under `antiEnumeration` always answers this way): show a check-your-inbox step.

A `202` whose body is not the handler's pending document counts as `unavailable`. On failure it returns `fail(status, { kind, message, retryAfterSeconds, fields })`:

| Handler answered                 | `kind`                                                       | `fail` status |
| -------------------------------- | ------------------------------------------------------------ | ------------- |
| `400`, `401`                     | `invalid`                                                    | 400           |
| `409`                            | `conflict` (the address or username is taken)                | 409           |
| `429`                            | `rate-limited` (with `retryAfterSeconds` from `Retry-After`) | 429           |
| anything else, or the call threw | `unavailable`                                                | 503           |

The action forwards the browser's `Origin`, `Sec-Fetch-Site`, `User-Agent`, `X-Forwarded-For` and `CF-Connecting-IP`, so the handler's CSRF check and rate limits see the real client. The browser's origin must be in the auth handler's `trustedOrigins`.

## Signing out

```ts
// src/routes/account/+page.server.ts
import { fail, redirect } from "@sveltejs/kit";
import { signOutAction } from "@thomasfosterau/effect-auth-sveltekit/Actions";

export const actions = {
  signOut: (event) =>
    signOutAction(
      { redirect, fail },
      {
        fetch: (request) => event.platform!.env.AUTH.fetch(request),
        endpoint: "https://auth.internal/api/auth/sessions/current",
        redirectTo: "/login",
      },
    )(event),
};
```

The action ends the session at the auth handler, relays the `Set-Cookie` lines that clear it, and redirects (303) to `redirectTo`. A `401` (the session was already gone) counts as signed out. On anything else the session may still be live, so the action leaves the cookies alone and returns `fail(503, { kind: "unavailable", message })`: show the message. `redirectTo` is used as it is, so pass a client-supplied target through `safeRedirect` first. SvelteKit drops headers on a redirect, so the handler's `Clear-Site-Data` does not reach the browser.

## Remote functions

`credentialForm` and `credentialCommand` give a remote function the same submission as `credentialAction`, through the shared `submitCredential`. They take `getRequestEvent` from `$app/server`, and `credentialForm` also takes `redirect`:

```ts
// src/routes/login/sign-in.remote.ts
import { getRequestEvent, form } from "$app/server";
import { redirect } from "@sveltejs/kit";
import { credentialForm } from "@thomasfosterau/effect-auth-sveltekit/Actions";

export const signIn = form(
  credentialForm(
    { getRequestEvent, redirect },
    {
      fetch: (request) => getRequestEvent().platform!.env.AUTH.fetch(request),
      endpoint: "https://auth.internal/api/auth/sessions",
      body: (form: FormData) => ({
        data: {
          type: "sessions",
          attributes: {
            credential: {
              method: "password",
              email: String(form.get("email") ?? ""),
              password: String(form.get("password") ?? ""),
            },
          },
        },
      }),
      fields: (form) => ({ email: String(form.get("email") ?? "") }),
      // A remote call's event is not the page's: read the target from the form.
      target: (form) => String(form.get("redirect") ?? ""),
      fallback: "/",
    },
  ),
);
```

- **`credentialForm`** sets the session cookie and redirects (303) to the validated target. Otherwise it returns `form.result`: the `pending` step as above, or the failure `{ kind, message, retryAfterSeconds, fields }`, whose `kind` tells `invalid` (`400`/`401`) from `conflict` (`409`), `rate-limited` (`429`) and `unavailable`.
- **`credentialCommand`** can't redirect, because a command cannot. It answers `{ kind: "signed-in", location }` with the cookie already set (navigate with `goto(result.location)`), the `pending` step, or `{ kind: "failed", status, failure }`.

`Input` is whatever the remote function hands its handler: `FormData`, or the validated object of a schema'd `form` or `command`. By default the target is the event URL's `?redirect=`, which for a remote call is the remote endpoint's URL, not the page's. So pass `target` to read it from the input.
