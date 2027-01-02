# @thomasfosterau/effect-auth-sveltekit

The server side of [`@thomasfosterau/effect-auth`](https://github.com/thomasfosterau/effect-auth/tree/trunk/packages/effect-auth) in a SvelteKit app:

- `SvelteKit.make`: auth inside the app from one call. It answers the `handle` hook, which also serves the auth API, and the sign-in, sign-up and sign-out form actions. Everything below is a part of it, for an auth handler that runs elsewhere.
- `handle`: the `handle` hook. It resolves the session once, before any `load`, puts it on `event.locals.auth` (the session named by its stored id, the token's digest: no credential, so `locals.auth` is safe to return from a `load`), and forces `Cache-Control: private, no-store` on pages rendered for a signed-in viewer.
- `credentialAction`: the form action for sign-in, sign-up and the other credential flows. It relays the auth handler's `Set-Cookie`, redirects only to a validated target, returns a `pending` result when no session was issued yet (a second factor, or email verification), and reports wrong credentials, a taken address, throttling and service faults as distinct failures.
- `signOutAction`: the form action for signing out. It ends the session at the auth handler, clears its cookies and redirects.
- `credentialForm` and `credentialCommand`: the same credential flows as SvelteKit remote functions (`form()` and `command()` from `$app/server`).

The package is typed against the parts of SvelteKit's `RequestEvent` it uses, and takes `redirect` and `fail` from you, so it does not depend on `@sveltejs/kit`.

## Install

```sh
pnpm add @thomasfosterau/effect-auth-sveltekit @thomasfosterau/effect-auth @thomasfosterau/effect-jsonapi effect
```

## Usage

```ts
// src/lib/server/auth.ts
import { fail, redirect } from "@sveltejs/kit";
import * as SvelteKit from "@thomasfosterau/effect-auth-sveltekit/SvelteKit";
import { services } from "./services"; // Auth.Services.layer(...) over your stores

export const auth = await SvelteKit.make({
  redirect,
  fail,
  services,
  origin: "https://app.example",
  onLookupFailure: "sign-out",
});
```

```ts
// src/hooks.server.ts
import { auth } from "#lib/server/auth.ts";

export const handle = auth.handle;
```

```ts
// src/routes/login/+page.server.ts
import { auth } from "#lib/server/auth.ts";

export const actions = { default: auth.actions.signIn({ redirectTo: "/account" }) };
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

## Entry points

- `SvelteKit.make(options): Promise<SvelteKitAuth>` (`{ handle, actions, handler, dispose }`), with `SvelteKitOptions`, `FormActionOptions` and `SvelteKitOriginError`.
- `handle(options): (input) => Promise<Response>`, with `HandleOptions` (`cookies?`, `lookup`, `failure`), `LocalsAuth`, `FailurePolicy`, `HandleEvent`, `HandleInput` and `PRIVATE_CACHE_CONTROL`.
- `credentialAction(kit, options): (event) => Promise<FailureWith<Failure, CredentialFailure<Fields>> | CredentialPending<Fields>>`, with `CredentialActionOptions`, `CredentialFailure`, `CredentialFailureKind`, `CredentialPending`, `Kit`, `ActionEvent` and `CookieOptions`.
- `signOutAction(kit, options): (event) => Promise<FailureWith<Failure, SignOutFailure>>`, with `SignOutActionOptions`, `SignOutFailure` and `SignOutKit`. `HandlerRequestOptions` is what its options share with the credential helpers'.
- `credentialForm(kit, options): (input) => Promise<CredentialPending<Fields> | CredentialFailure<Fields>>` and `credentialCommand(kit, options): (input) => Promise<CredentialResult<Fields>>`, with `RemoteFormKit`, `RemoteKit` and `CredentialRequestOptions<Input, Fields>` (`CredentialActionOptions` is its `FormData` case).
- `submitCredential(event, input, options): Promise<CredentialResult<Fields>>`, the shared core: `CredentialSignedIn`, `CredentialPending` or `CredentialRejected`.
- `parseSetCookie(header): Option<{ name, value, options }>`.
- `safeRedirect(target, fallback)` itself lives in the core (`@thomasfosterau/effect-auth`).

## Guide

The [SvelteKit guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/sveltekit.md) has the full setup, and walks through the hook, the credential form actions and the remote functions.

## License

MIT
