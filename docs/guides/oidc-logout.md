# Signing out of the OIDC provider's clients

When your app is the OIDC provider, a user who signs out of it is still signed in to every client. Two OpenID specifications close the gap, and `logout` turns both on:

- [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html): a client sends the browser to `/oauth2/end-session` to end the session here, and gets the user back at a URI it registered.
- [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html): when a session ends, for whatever reason but its expiry, each client holding a grant from it is posted a signed Logout Token.

## Configure it

```ts
import { Effect, Layer } from "effect";
import { FetchHttpClient } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";

const provider = Auth.OidcProvider.OidcProviderService.layer({
  issuer: "https://id.example.com",
  loginPage: "https://id.example.com/login",
  logout: {
    page: "https://id.example.com/logout",
    // As long as a session can live, or longer.
    sessionLifetime: "30 days",
    onDeliveryFailure: ({ clientId, sid }) =>
      Effect.logError("logout not delivered", clientId, sid),
  },
}).pipe(
  // Back-Channel Logout needs both of these; without them only the endpoint is served.
  Layer.provide(
    Layer.succeed(
      Auth.OidcLogout.OidcSessionClientStore,
      Auth.OidcLogout.memoryOidcSessionClientStore(),
    ),
  ),
  Layer.provide(FetchHttpClient.layer),
);

// `SessionService` reports ended sessions to the provider through this plugin.
const hooks = Auth.Plugins.OidcLogoutPlugin.pipe(
  Layer.provide([Auth.Hooks.Hooks.Default, provider]),
);
```

Give `SessionService` these `hooks`, and use the one `provider` value everywhere, so it is built once. Keep `OidcSessionClientStore` in your database outside a single process: [Bring your own stores](byo-stores.md) has the contract.

## Register the clients

A client registers `post_logout_redirect_uris` and `backchannel_logout_uri`: in `trustedClients` (`postLogoutRedirectUris`, `backchannelLogoutUri`), through `/oauth-clients`, in dynamic registration or in its metadata document. The first is held to the rules for redirect URIs and matched exactly. The second must be `https` on a public host.

To reach clients on a private network, or to queue and retry, provide an `Auth.OidcLogout.OidcLogoutSender`. The host check is then its own.

## The logout page

The provider redirects to `logout.page` when it can't send the user back to the client:

| `status`     | Meaning                                                                                                                                                                       |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `confirm`    | The request did not prove which session it is for. Ask the user, then sign out (`DELETE /sessions/current`, or [the form](#front-channel-logout) under Front-Channel Logout). |
| `signed_out` | The session has ended, or there was none. Say so.                                                                                                                             |

It also gets the client's `logout_hint` and `ui_locales`. Refuse to let it be framed.

Any site can send a browser to the end-session endpoint, so only an ID token issued for the browser's own session (`id_token_hint`) ends it without asking.

## What a client receives

A form post with `logout_token`: a JWT with `typ: logout+jwt`, valid for two minutes, whose `sub` and `sid` are those of the client's ID tokens. `sid` differs from client to client, so two of them can't tell that their users share a session.

A client is told once and nothing is retried. Signing out never waits for a client or fails because of one: a client that is down is logged and handed to `onDeliveryFailure`.

## Through the browser instead

Two older specifications tell clients through the user's browser. Both are off by default, and both need the browser to send or read cookies inside another site's iframe. Safari and Firefox block those, and Chrome may, so a client can miss a logout and nobody finds out. Use Back-Channel Logout where the client supports it, and turn these on only for clients that don't.

### Front-Channel Logout

[Front-Channel Logout](https://openid.net/specs/openid-connect-frontchannel-1_0.html) loads each client's `frontchannel_logout_uri` in a hidden iframe as the session ends:

```ts
logout: { page: "https://id.example.com/logout", frontchannel: true },
```

It needs an `OidcSessionClientStore`, but no `HttpClient`. A client registers `frontchannelLogoutUri`, on the origin of one of its redirect URIs, and `frontchannelLogoutSessionRequired` to be sent `iss` and `sid`.

Only a page in the browser can load the iframes, so a session revoked elsewhere, or ended with `DELETE /sessions/current`, tells no client this way. Make your own sign-out button, and the logout page's, a form:

```html
<form method="post" action="/oauth2/end-session/confirm">
  <button>Sign out</button>
</form>
```

It ends the session, loads the clients, and goes on to the logout page. Put your API's prefix before the path if it has one.

### Session Management

[Session Management](https://openid.net/specs/openid-connect-session-1_0.html) lets a client ask, as often as it likes, whether the user is still signed in. `sessionManagement: true` in the provider's config, which needs an `https` issuer, adds:

- `session_state` to every authorization response;
- `check_session_iframe` to discovery: `/oauth2/check-session`, which the client frames and posts `<client_id> <session_state>` to. It answers `unchanged`, `changed`, or `error` when it can't tell, as when the browser withholds the cookie.

The state is a random cookie of its own, `<session cookie>_browser_state`, which scripts can read and which says nothing about the session. Signing in, signing out or switching account in this browser changes it. A session that expires or is revoked from elsewhere doesn't.
