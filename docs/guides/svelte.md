# Svelte bindings

The detail of `@thomasfosterau/effect-auth-svelte`: the readable stores and the form components. Install it as its [README](https://github.com/thomasfosterau/effect-auth/blob/trunk/packages/svelte/README.md) shows; the [client guide](./client.md) covers the client underneath.

## Stores

The stores implement Svelte's readable-store contract directly, so the `$store` syntax works without importing anything from `svelte/store`. They hold no state: `atomStore(registry, atom)` turns any Atom into a readable store (mounted while subscribed), and `sessionStore` / `listSessionsStore` are it over `auth.state` and `auth.sessionsState`. Pass the registry the rest of your page uses, and auth and your other Atoms share one graph:

```ts
import { Atom } from "effect/reactivity";
import { atomStore } from "@thomasfosterau/effect-auth-svelte";

// Recomputes on sign-in and sign-out, with no invalidation of its own.
const greeting = atomStore(
  registry,
  Atom.make((get) => `Hello, ${get(auth.data)?.user.email ?? "guest"}`),
);
```

Subscribing to `sessionStore` starts the initial `GET /sessions/current` read; every session-changing call on the client refetches it while it is subscribed, and resolves once it has. The session list refetches when the session changes, and on `sessions.refetch()`.

See [the client guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/client.md) for the rest of the client API.

## Forms

The package ships the forms almost every app needs, so a login screen is a component rather than a morning's work.

| Component                  | Client call                                                   | `onSuccess` receives |
| -------------------------- | ------------------------------------------------------------- | -------------------- |
| `SignInForm`               | `signIn` — or `signInUsername` with `variant="username"`      | `AuthSuccess`        |
| `SignUpForm`               | `signUp` — `name` included unless `showName={false}` or blank | `AuthSuccess`        |
| `PasswordResetRequestForm` | `passwordResetRequest`                                        | `StatusResponse`     |
| `PasswordResetConfirmForm` | `passwordResetConfirm` — takes the emailed `token` as a prop  | `StatusResponse`     |
| `MagicLinkForm`            | `magicLink.send`                                              | `StatusResponse`     |
| `EmailOtpForm`             | `emailOtp.send`, then `emailOtp.signIn` on the second step    | `AuthSuccess`        |

Each form owns its own submit, pending and error state, and calls `onSuccess(result)` / `onError(error)` instead of navigating or reloading — where to go next is your router's business, not the form's.

`SignInForm` and `EmailOtpForm` call `onSuccess` only when the answer carries a session. When the account has multi-factor on, the server answers with a second-factor challenge instead, and the form calls `onSecondFactor(challenge)`; redeem it with `client.multiFactor.continueChallenge(challenge)`.

### Context setup

Put the client in context once, high in the tree, and every form below finds it.

```svelte
<!-- src/routes/+layout.svelte -->
<script lang="ts">
  import { createAuthClient } from "@thomasfosterau/effect-auth/client";
  import { setAuthClient } from "@thomasfosterau/effect-auth-svelte";

  const { children } = $props();

  setAuthClient(createAuthClient({ baseUrl: "/api/auth" }));
</script>

{@render children()}
```

```svelte
<!-- src/routes/login/+page.svelte -->
<script lang="ts">
  import { goto } from "$app/navigation";
  import { SignInForm } from "@thomasfosterau/effect-auth-svelte";
</script>

<SignInForm
  labels={{ email: "Work email", submit: "Continue" }}
  onSuccess={() => goto("/app")}
  onSecondFactor={({ token }) => goto(`/login/second-factor?challenge=${token}`)}
  onError={(error) => reportToSentry(error)}
/>
```

`getAuthClient()` returns the same client for your own components, and throws a pointed error when nothing above has called `setAuthClient`.

A `client` prop overrides context on any single form, which is what tests and Storybook stories want:

```svelte
<SignInForm client={stubClient} />
```

### The rest of the set

`SignUpForm` collects a name unless you turn it off, and omits a blank one from the request rather than sending `""`.

```svelte
<SignUpForm
  showName={false}
  onSuccess={({ needsEmailVerification }) =>
    goto(needsEmailVerification ? "/check-your-email" : "/app")
  }
/>
```

The two password-reset forms are the two halves of the flow; the second takes the token out of the URL and checks the confirmation field in the browser, so a mismatch never reaches the server.

```svelte
<PasswordResetRequestForm />

<PasswordResetConfirmForm
  token={page.url.searchParams.get("token") ?? ""}
  onSuccess={() => goto("/login")}
/>
```

`MagicLinkForm` asks the server to email a link; redeeming it is a page-load concern, so the landing route calls `client.magicLink.verify({ token })` itself.

Both send forms take an optional `captchaToken` getter, read when the form submits. Pass it when the server's `CaptchaPlugin` guards code and link sends (its `"sendCode"` endpoint, on by default): render the captcha widget beside the form and return its current token.

```svelte
<MagicLinkForm captchaToken={() => turnstileToken} />
```

`EmailOtpForm` is both halves of a one-time-code sign-in in one component: it emails a code, swaps itself for a code field, and signs in. `onSuccess` fires only for the second step — the step that yields a session — and the rendered `<form>` carries `data-step="request"` or `data-step="verify"` so a stylesheet can tell them apart.

```svelte
<EmailOtpForm onSuccess={() => goto("/app")} />
```

`PasskeySignInForm` is one button that signs in with a passkey, routing a second-factor challenge to `onSecondFactor` as `SignInForm` does. With `conditional`, it also asks the browser, when the form mounts, to offer the passkeys in the autofill of an input marked `autocomplete="username webauthn"`; pressing the button or leaving the page cancels that request. `PasskeyRegistrationForm` adds a passkey to the signed-in account under an optional name; it needs a recent sign-in, so show `ReauthenticateForm` when it fails with `isReauthenticationRequired`.

```svelte
<PasskeySignInForm conditional onSuccess={() => goto("/app")} />

<PasskeyRegistrationForm onSuccess={(passkey) => passkeys.push(passkey)} />
```

`PasskeyUpgrade` goes on the page after a password sign-in. On mount it asks the browser to add a passkey without a prompt; where that adds none and the account holds no passkey, it shows an "Add a passkey" button and a "Not now" one. `onSuccess` gets the new passkey, and `onDismiss` fires when none is added: declined, or nothing to offer.

```svelte
<PasskeyUpgrade onSuccess={() => goto("/app")} onDismiss={() => goto("/app")} />
```

### Styling

Nothing ships any CSS. The markup is semantic (`<form>`, `<label for>`, inputs with the right `type` and `autocomplete`, `role="alert"` errors, `aria-invalid` on failed fields, `aria-busy` on the form while pending) and every element carries a stable `ea-*` class for a stylesheet to grab:

```css
.ea-form {
  display: grid;
  gap: 0.75rem;
  max-width: 20rem;
}
.ea-field {
  display: grid;
  gap: 0.25rem;
}
.ea-label {
  font-size: 0.875rem;
  font-weight: 600;
}
.ea-input {
  border: 1px solid #cbd5e1;
  border-radius: 0.375rem;
  padding: 0.5rem;
}
.ea-input[aria-invalid="true"] {
  border-color: #dc2626;
}
.ea-error {
  color: #dc2626;
  font-size: 0.875rem;
}
.ea-submit[disabled] {
  opacity: 0.6;
}
```

The classes are `ea-form` plus a per-form modifier (`ea-sign-in`, `ea-sign-up`, `ea-password-reset-request`, `ea-password-reset-confirm`, `ea-magic-link`, `ea-email-otp`), then `ea-field`, `ea-label`, `ea-input`, `ea-submit`, `ea-error`, `ea-status` and `ea-restart`.

If you would rather not write global CSS, `class` appends to the form root and `classes` replaces individual defaults — enough to drop the forms straight into Tailwind or a CSS-modules setup:

```svelte
<SignInForm
  class="rounded-xl border p-6"
  classes={{ input: "w-full rounded border px-3 py-2", submit: "btn btn-primary" }}
/>
```

### Text and i18n

Every visible string is overridable through `labels`, including the button's pending text and the fallback shown when a server error carries no message of its own. Server messages are rendered verbatim when there are any, so your API's copy wins.

```svelte
<SignUpForm labels={{ name: "Nom", email: "Courriel", submit: "Créer un compte" }} />
```
