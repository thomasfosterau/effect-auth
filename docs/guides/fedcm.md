# Signing in with FedCM

[FedCM](https://developer.mozilla.org/en-US/docs/Web/API/FedCM_API) is the browser's own prompt for "Sign in with …". It asks the identity provider who is signed in, shows the account, and hands the page a token, with no redirect, pop-up or third-party cookie. effect-auth does both sides: [your app offers a provider](#offer-a-provider), or [your app is the provider](#be-the-provider).

## Which browsers have it

| Browser                                                 | FedCM                                                                                                                                                          |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Chrome, Edge                                            | 108 and later. The button flow (`mode: "active"`) needs 132, several providers in one prompt 136, a nonce sent in `params` 145 (the client sends it both ways) |
| Opera                                                   | 94 and later                                                                                                                                                   |
| Samsung Internet                                        | 21 and later                                                                                                                                                   |
| Firefox, Safari (every browser on iOS), Android WebView | No                                                                                                                                                             |

Checked December 2026; [caniuse](https://caniuse.com/mdn-api_identitycredential) is current. Always give a provider a `redirectUrl`, so the other browsers get the redirect sign-in.

## Offer a provider

`FedCmService` takes the providers the browser may offer. `google` is a preset; any other is its FedCM config file, your client id there, its issuer and its keys.

```ts
import { Layer } from "effect";
import { FetchHttpClient } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";

const fedCm = Auth.FedCm.FedCmService.layer({
  providers: [
    Auth.FedCm.google({ clientId: "…", redirectUrl: "/login/google" }),
    {
      id: "acme",
      configUrl: "https://id.acme.example/fedcm/config.json",
      clientId: "…",
      issuer: "https://id.acme.example",
      jwksEndpoint: "https://id.acme.example/.well-known/jwks.json",
      redirectUrl: "/login/acme",
    },
  ],
}).pipe(
  Layer.provide(Auth.KeyValueStores.GoogleOneTapNonceStoreKV),
  Layer.provide(FetchHttpClient.layer),
);
```

It also needs the stores `OAuthService` uses. `redirectUrl` is a page of yours that starts the provider's OAuth sign-in. Give the provider the `id` it has in `OAuthService`: both link the user to the provider's `sub` under that id, so either way in reaches the same account.

In the browser, from a click:

```ts
const outcome = await client.fedCm.signIn();
if (outcome.type === "signed-in") {
  // outcome.result is what `signIn` answers: a session, or a second factor to continue.
}
```

- `mode: "active"` (the default) answers a click and offers one provider: pass `providers: ["google"]` when you configured several. Without FedCM it goes to `redirectUrl` and answers `redirecting`.
- `mode: "passive"` offers the sign-in as the page loads. It never navigates: without FedCM it rejects with a `FedCmClientError` whose `reason` is `unsupported`.
- The user closing the prompt, or having no account at the provider, rejects with the browser's `DOMException`. Show your other sign-in methods.
- After a sign-out, call `navigator.credentials.preventSilentAccess()`, or the browser may sign the user straight back in.

The server mints a single-use nonce for each prompt (`POST /fedcm-sign-ins`), then checks the token's signature, audience, issuer, expiry and nonce (`POST /sessions` with a `fedcm` credential). A first sign-in needs an email the provider says it verified. A second factor applies unless you exempt `fedcm`.

### Google One Tap

`GoogleOneTapService` keeps its API and now runs on the same code, for pages that load Google's script. `FedCm.google` needs no script. They link users differently: One Tap goes by the verified email, FedCM by Google's `sub` once linked.

## Be the provider

`fedCm` on the OIDC provider lets your clients' pages get an ID token from the browser's prompt:

```ts
const provider = Auth.OidcProvider.OidcProviderService.layer({
  issuer: "https://id.example.com",
  loginPage: "https://id.example.com/login",
  fedCm: {
    branding: { icons: [{ url: "https://id.example.com/icon.png", size: 40 }] },
    clientMetadata: ({ clientId }) => ({ privacyPolicyUrl: privacyPolicies[clientId] }),
  },
});
```

It needs an `https` issuer, a `loginPage` on the issuer's origin and an `OidcConsentStore` with [`listByUserId`](byo-stores.md). The `fapi2` profile refuses it.

1. **Route `/.well-known/web-identity` to the auth handler at the root of the registrable domain.** For `id.example.com` the browser reads `https://example.com/.well-known/web-identity`. No other FedCM URL is off the issuer.
2. **Tell clients the config URL**: `<issuer>/fedcm/config.json`, beside their client id. A client may sign users in from the origins of its redirect URIs.
3. **Close the login page when the browser opened it.** In the active mode a signed-out user gets `loginPage` in a pop-up: after signing them in, call `IdentityProvider.close()` where it exists. The prompt then carries on.
4. **Use the browser client, or set the login status yourself.** The browser asks for accounts only while it believes someone is signed in. Every sign-in and sign-out answers `Set-Login`, which the browser reads on a page load or form post. Chromium ignores it on a `fetch`, whatever its documentation says, so the client passes it to `navigator.login.setStatus()`. If you call the API with your own `fetch`, do the same.

The prompt is the consent. The user agrees to share the fields it names (`name`, `email`, `picture`), the grant is stored as consent for those claims, and a client whose consent covers everything it may ask for is not disclosed again. `IdentityCredential.disconnect()` withdraws it, with the client's `sub` for the user as `accountHint`; tokens already issued stay valid until they expire.

What keeps it safe:

- Only the browser can send `Sec-Fetch-Dest: webidentity`, and every FedCM endpoint refuses a request without it, so no page can call them.
- Those requests come from other sites, so the `SameSite=Lax` session cookie never reaches them. Sign-in sets a second cookie, `<session cookie>_fedcm` (`HttpOnly`, `Secure`, `SameSite=None`), which nothing but these endpoints reads.
- An impersonation or a device's session is never offered. A session [bound to a key](http-api.md) (DPoP or DBSC) answers as signed out here, since the browser can't prove the key on these requests.
- A nonce is required, and the token goes only to a page on one of the client's own origins.

## Test it

`vp run test:fedcm-browser` in this repository signs in with both sides in a real Chrome. To answer the prompt in your own Playwright tests, open a CDP session, send `FedCm.enable`, and reply to `FedCm.dialogShown` with `FedCm.selectAccount` ([`scripts/fedcm-browser.ts`](../../scripts/fedcm-browser.ts)).
