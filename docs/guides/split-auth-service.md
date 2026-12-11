# Auth as a separate service

effect-auth can be mounted in your app's own Worker, or deployed as its **own internal
service** that the app reaches over a binding. Both are supported. This guide covers the
split topology — what it buys, what it costs, and the two seams the library owns so your
app does not have to.

## Should you split?

Mounting `Http.makeAsync` directly in the app's Worker is simpler and should be the default:

```ts
const { handler } = await Http.makeAsync({
  services, // with a RateLimiter: the per-address limits are on by default
  prefix: "/api/auth",
  trustedProxy: Auth.ClientIP.ClientIP.cloudflare,
  /* … */
});
// Mount `handler` in your framework.
```

One deployment, no transport, no relay, and the session is resolved in-process. Split when
you have a reason:

| Reason to split                                | What it buys                                         |
| ---------------------------------------------- | ---------------------------------------------------- |
| Several apps share one identity                | One session store, one config, one set of secrets    |
| The auth surface must not be publicly routable | An internal-only service has no public URL to attack |
| Auth deploys on its own cadence                | A password-policy change does not redeploy the app   |

And know the cost: **session resolution becomes a network call on the hot path of every
request**. Everything below exists to make that call cheap, safe when it fails, and
observable.

> An un-routed service is still a published service. If your platform can expose it by
> default (Cloudflare's `workers.dev`, for instance), turn that off explicitly and pin it
> with a test. "We never gave out the URL" is not access control.
>
> On Alchemy, that is `workersDev: false` on the auth Worker: see
> [Auth as an internal Worker on Alchemy](alchemy-internal-worker.md#2-the-auth-worker-is-internal-only-because-it-declares-workersdev-false).

## The transport

`Http.client(baseUrl)` needs an `HttpClient` in context and does not care where the bytes
go. `RemoteSession.layerFetcher` builds one from any fetch-alike — a Cloudflare service
binding, a `Http.make` handler mounted in-process, a test double:

```ts
import { Effect } from "effect";
import * as Http from "@thomasfosterau/effect-auth/http";

const program = Effect.gen(function* () {
  const client = yield* Http.client("https://auth.internal");
  return yield* client.auth.signIn({ payload: { email, password } });
}).pipe(Effect.provide(Http.RemoteSession.layerFetcher(env.AUTH)));
```

The typed client replaces the hand-written "POST to an auth route and classify the status
code into a tagged error" service that this topology otherwise grows: the contract already
carries `UnauthorizedError`, `EmailInUseError` and the rest as typed failures.

What it cannot carry is `Set-Cookie`. That is the next two sections.

## Resolving the session

```ts
const auth = Http.RemoteSession.make({ fetcher: env.AUTH, prefix: "/api/auth" });

const handle = (request: Request) =>
  Effect.gen(function* () {
    const { session, setCookie, credentialClass } = yield* Http.RemoteSession.resolveAtEdgeFailOpen(
      {
        client: auth,
        request,
        onDegraded: (cause) => Effect.logError("auth service unreachable", cause),
      },
    );

    // Run the rest of the request as this viewer.
    const response = yield* app(request).pipe(
      Effect.provide(
        Option.isSome(session)
          ? SessionContext.authenticatedLayer(session.value, { credentialClass })
          : SessionContext.anonymousLayer,
      ),
    );

    // Replay the cookies the auth service asked for (see below).
    return Http.RemoteSession.withSetCookie(response, setCookie);
  });
```

Four things happen there that are worth naming.

### The cookieless skip

`resolveAtEdge*` checks for a credential before making the call. A request carrying no
session cookie, no bearer token and no API key provably cannot resolve, so it never
reaches the binding — reported as `skipped`, not folded into `anonymous`. On a hot path
this is the largest read-path win available.

The cookie name it looks for is _derived_, not configured: `SessionCookies.cookieNames`
runs the same `__Host-`-prefix rule that `resolveCookieConfig` does, so the predicate
cannot drift from what the middleware reads. Do not restate the name in your app.

### The fault posture

`resolveAtEdgeFailOpen` degrades an unreachable service to anonymous rather than failing
the request. That is usually right here — the read sits on _every_ request, so failing
closed turns one binding fault into a site-wide 500 — but it is only **safe** when
anonymous is the lower-privilege outcome for your app. [ARCHITECTURE.md](../ARCHITECTURE.md#fail-open-vs-fail-closed-session-resolution) states the
precondition and the shapes where fail-open is an escalation instead. `resolveAtEdge`
fails closed for those.

`onDegraded` is mandatory. A silently degrading auth service looks exactly like a site
where nobody happens to be signed in.

### The credential class travels with the session

`credentialClass` says _how_ the caller got in: `"machine"` for an API key, and for a session
the class it was issued with (`sessionCredentialClass`), whichever cookie or header carried its
token. A browser session sent as a bearer token stays `"interactive"`; a device-grant session
is `"machine"` even in a cookie. Pass it to `SessionContext.authenticatedLayer` (which
defaults to the session's own class) so the policy kernel sees the same value the HTTP
middleware would have provided.

It matters because a key and a cookie can resolve to the _same user_: a credential changes who
the request is, never what it may do. Without it, a key-bearing request reads as an interactive
session and a policy like "an API key may act as this user, but may not mint another API key"
silently stops holding at your edge.

### An API key resolves to its user, not to a session

A request carrying an API key (`x-api-key`, or the headers in `credentials.apiKeyHeaders`)
is resolved through the auth service's `GET /api-keys/current`, not the session
read. The result is `{ session: None, user, apiKey, credentialClass: "machine" }`:
`apiKey` holds the key's public fields (id, name, permissions, expiry, `remaining`,
metadata, enabled, never its hash), and `user` is who it acts as. The key wins over a
cookie the request also carries: the cookie is not forwarded on that call, so it can never
answer for the key. A `401` (an unknown, disabled, expired or exhausted key, all answered
alike) is anonymous. Any other answer, the `404` of an auth service with no `ApiKeyService`
in its `services` included, fails `resolveAtEdge` closed and degrades
`resolveAtEdgeFailOpen` to anonymous; neither falls back to the cookie.

**Each resolution consumes one use of the key**: it is a verification, so `remaining`
decrements and `lastUsedAt` moves, once per request you resolve. A key with
`remaining: 100` serves 100 resolved requests. There is no non-consuming check yet. The key's own
`rateLimit` applies too: over it, the auth service answers `429` with `Retry-After`, which
reaches you as a `RemoteSessionError` with `status: 429`.

A disabled, expired or exhausted key is refused with the same `401` even when it is
also over its own limit: every other check runs before the per-key limit, so only a key
that would otherwise resolve ever sees `429`.

The endpoint is also under the per-address limit in `defaultEndpointRules`: 300
requests a minute per client address, then a 5-minute block. It counts every request
before the key is read, refused and resolved alike, and a request it refuses (`429`)
spends no use of the key. Behind a service binding every request arrives from your
edge, so the address is the one your `trustedProxy` reads from the header the app sets
(see [The client address](#the-client-address)). Override it with a rule ahead of the
defaults (the first match wins):

```ts
Http.make({
  services,
  trustedProxy: ClientIP.cloudflare,
  ipRateLimit: {
    rules: [
      { path: "/api-keys/current", methods: ["GET"], maxRequests: 1_200, window: "1 minute" },
      ...Http.defaultEndpointRules,
    ],
  },
});
```

The endpoint checks no permissions; check the key's `permissions` through the policy
kernel. Configure the header once and pass it to both sides: `cookie.apiKeyHeaders` on the
auth service's `Http.make`, `credentials.apiKeyHeaders` on `RemoteSession.make`. The client
forwards every `apiKeyHeaders` name on every call, so don't list a key header in
`headers.also` instead: forwarded from there, it would not count as a key, and its caller
would be handed cookies.

A caller with an API key or a bearer token (`Bearer` or `Token`) never receives a
`Set-Cookie`, from `relay` or from `read` and `resolveAtEdge`: a refreshed cache cookie
would only land in whatever cookie jar its HTTP client keeps.

### Header forwarding is the library's job

The forwarded set is an **allow-list**: the credential (`cookie`, `authorization`,
`x-api-key`), the caller's language and agent (`accept-language`, `user-agent`) and the
CSRF inputs (`origin`, `referer`, `sec-fetch-site`). The browser's `x-forwarded-for` and `cf-connecting-ip`
are not on it: see below.

`content-type` and `content-length` are deliberately _not_ on it. Forwarding an inbound
request's content headers onto a bodyless `GET` makes a router believe the request has a
body; its content-type allow-list then runs against whatever your app's own dispatch uses
— `application/vnd.api+json`, say — and rejects it with 415. The session fails to resolve,
the request degrades to anonymous, and every gated route answers 401. An allow-list makes
that failure unreachable rather than something you remember to strip.

Extend it with `headers: { also: [...] }` rather than replacing it.

### The client address

Every call reaches the auth service from your app, so its per-address limits key on the
address header it trusts. Off Cloudflare the browser writes `x-forwarded-for` and
`cf-connecting-ip` itself, and an auth service trusting them takes a client-chosen key the
attacker rotates to defeat every per-IP limit. So the client does not forward them. Say
what the address is instead:

```ts
const auth = Http.RemoteSession.make({
  fetcher: env.AUTH,
  // The address your runtime knows: the socket address, or a header your edge sets.
  clientAddress: (request) => Option.fromNullishOr(request.headers.get("cf-connecting-ip")),
});
// Or per call, where the address lives outside the Request (SvelteKit):
auth.read(request, { clientAddress: event.getClientAddress() });
```

It goes in one header, `x-forwarded-for` unless you set `clientAddressHeader`, replacing
whatever the browser sent there, and no header is sent when it answers `Option.none()`. On the
auth service, trust exactly that header, and reach it only through the app:

```ts
Http.make({ services, trustedProxy: ClientIP.trustedHeader("x-forwarded-for") });
```

Behind Cloudflare, where Cloudflare sets `cf-connecting-ip`, forwarding it as it is also
works: `headers: { also: ["cf-connecting-ip"] }` with `trustedProxy: ClientIP.cloudflare`.

`relay(request)` without a `path` forwards the request's own pathname and query. One that starts
with `//` (or `/\`) would resolve to another host, with the caller's cookie and authorization
attached, so the relay answers it `400` without a call.

No call follows a redirect. `relay` hands a `3xx` back as it was sent, `Location` and
`Set-Cookie` included, so the browser navigates and keeps its cookie; `read` and `readApiKey`
fail with `RemoteSessionError` on one. Following it on the server would send the forwarded
headers (an API key, `origin`) to wherever it points and serve that page from the app's origin.

### CSRF across a server-to-server hop

effect-auth's CSRF check reads `Sec-Fetch-Site`, then `Origin`, then `Referer`, and refuses
a write that carries none of them together with a session cookie ([SECURITY.md](../SECURITY.md#the-csrf-check-reads-fetch-metadata-first)).
A binding transport does **not** synthesise any of them: it forwards the browser's, which the
default policy does. `Sec-Fetch-Site` is relative to the app the browser called, so a
same-origin page passes; a cross-site one needs its `Origin` in the auth service's
`trustedOrigins` (the app's public origin, not the auth service's internal one).

## The `Set-Cookie` relay

Establishing or clearing a session means getting `Set-Cookie` to the browser, and that
header has no representation in a typed JSON success value. Sign-in, sign-up and sign-out
therefore need a raw passthrough:

```ts
// POST /auth/sessions on the app's Worker: the browser posts a JSON:API
// `sessions` document, which the auth service answers at `POST /sessions`.
const signIn = (request: Request) => auth.relay(request, "/sessions");
```

`relay` forwards the request and returns the upstream response verbatim — status, body and
`Set-Cookie` intact.

### Session _reads_ need the relay too

When the signed session-data cookie cache is on, a session read refreshes it with a
`Set-Cookie` on the response. Drop that header and the cache stops refreshing after its
first window — quietly, with every subsequent request paying a store read. That is why
`RemoteSessionResult` carries `setCookie` and why the snippet above ends with
`withSetCookie`.

### Never relay a cookie to a machine caller

A request bearing an API key or a bearer token is not a browser. Handing it a `Set-Cookie`
plants session state in whatever cookie jar its HTTP client happens to keep, for no
benefit — the key or token, not a session, is its credential.

`relay` drops `Set-Cookie` when the **inbound** request carries a machine credential: an
API key or an `Authorization: Bearer` token. The mixed case, a machine credential beside a
session cookie, is excluded too. A bearer-only native client gets nothing either;
`bearerMode`'s `set-auth-token` header is the channel for that. Every other caller receives
`Set-Cookie`, a browser with no cookie yet included, so the first sign-in through `relay`
leaves the browser signed in.

If you relay through your own code path, apply the same rule with
`RemoteSession.relayResponse(upstream, credential)`.

### Bypassing your own dispatch

These routes bypass the negotiated dispatch that would otherwise have applied your app's
cross-origin guard. Apply one to them explicitly. Nothing in this library does it for you,
because the guard is your app's, not the auth service's.

## Putting it together

```ts
import { Effect } from "effect";
import { SessionContext } from "@thomasfosterau/effect-auth";
import * as Http from "@thomasfosterau/effect-auth/http";

const auth = Http.RemoteSession.make({ fetcher: env.AUTH });

const handle = (request: Request) =>
  Effect.gen(function* () {
    // Credential mutation: raw passthrough, Set-Cookie relayed.
    const url = new URL(request.url);
    // `/auth/sessions` on the app relays to the auth service's `/sessions`.
    if (url.pathname.startsWith("/auth/")) {
      return yield* auth.relay(request, url.pathname.slice("/auth".length) + url.search);
    }

    // Everything else: resolve, run, replay.
    const { session, setCookie } = yield* Http.RemoteSession.resolveAtEdgeFailOpen({
      client: auth,
      request,
      onDegraded: (cause) => Effect.logError("auth service unreachable", cause),
    });

    const response = yield* app(request).pipe(Effect.provide(SessionContext.layer(session)));
    return Http.RemoteSession.withSetCookie(response, setCookie);
  });
```

## What to watch

`effect_auth_session_resolutions_total` is tagged with the four outcomes, and the
`effect-auth.resolve-session` span carries the same value as `auth.outcome`:

- `skipped` climbing is the fast path working.
- `anonymous` climbing relative to `resolved` means stale credentials — check the session
  and cache lifetimes.
- `degraded` above zero means the auth service is faulting and users are silently signing
  out. Alert on it.

See `docs/OBSERVABILITY.md`.
