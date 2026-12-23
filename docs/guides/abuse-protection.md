# Rate limiting and abuse protection

Rate limits, client addresses behind a proxy, the per-endpoint IP limit, account lockout, captcha and the send caps.

## Rate limiting

```typescript
import { Clock, Effect, Layer, Option, Result } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

// An in-process store: one instance only. Use a shared store (`/sql`, Redis)
// when you run more than one, where `increment` must be one atomic statement.
const counts = new Map<string, Auth.RateLimit.RateLimitEntry>();
const rateLimitStore: typeof Auth.RateLimit.RateLimitStore.Service = {
  get: (key) => Effect.sync(() => Option.fromUndefinedOr(counts.get(key))),
  set: (key, entry, _ttl) => Effect.sync(() => void counts.set(key, entry)),
  // Count one request, opening a new window when there is none or it has ended.
  increment: (key, ttlSeconds) =>
    Effect.map(Clock.currentTimeMillis, (now) => {
      const entry = counts.get(key);
      const next =
        entry === undefined || now >= entry.resetAt
          ? { key, count: 1, resetAt: now + ttlSeconds * 1000 }
          : { ...entry, count: entry.count + 1 };
      counts.set(key, next);
      return next.count;
    }),
  delete: (key) => Effect.sync(() => void counts.delete(key)),
};

const RateLimiterLive = Auth.RateLimit.RateLimiter.layer().pipe(
  Layer.provide(Layer.succeed(Auth.RateLimit.RateLimitStore)(rateLimitStore)),
);

// Fails with `RateLimitError` once the key is over its limit.
const guardSignIn = (ip: string) =>
  Effect.gen(function* () {
    const limiter = yield* Auth.RateLimit.RateLimiter;
    yield* limiter.consumeToken(`sign-in:${ip}`, Auth.RateLimit.RateLimitPresets.login);
  });

// Presets: login 5 per 15 min · passwordReset 3 per hour · emailVerification
// 3 per 10 min · registration 3 per hour · oauth 10 per 5 min ·
// totpVerification 5 per 5 min. Or write your own:
const strict: Auth.RateLimit.RateLimitConfig = {
  maxRequests: 10,
  window: "1 minute",
  blockDuration: "5 minutes", // then block
};

// Five sign-ins from one address pass; the sixth is refused.
const attempts = await Effect.runPromise(
  Effect.forEach(Array.from({ length: 6 }), () => Effect.result(guardSignIn("192.0.2.1"))).pipe(
    Effect.provide(RateLimiterLive),
  ),
);
console.log(attempts.map(Result.isSuccess)); // [true, true, true, true, true, false]
export { strict };
```

### Client IP behind Cloudflare

Per-IP rate limits (and any hook of your own that reads `ClientIP`) need the visitor's address. Behind Cloudflare the socket address is Cloudflare's, so tell the handler which single header carries the visitor's address:

```typescript
import { Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Http from "@thomasfosterau/effect-auth/http";

// `services` is the layer graph from the sections above, with a `RateLimiter`
// (`RateLimiterLive` above) merged in.
const { handler } = Http.make({
  services: Layer.merge(services, RateLimiterLive),
  trustedProxy: Auth.ClientIP.ClientIP.cloudflare, // trusts CF-Connecting-IP alone
});

// Behind another edge, name its header instead: Auth.ClientIP.ClientIP.trustedHeader("x-real-ip").
```

This is correct only when the app is reachable solely through Cloudflare. A request that bypasses the edge can set `CF-Connecting-IP` to any value and choose its own key. Only that one header is read; `X-Forwarded-For` and the rest are ignored. A value is taken only when it is exactly one IPv4 or IPv6 address. A missing, empty or malformed value, or a comma-separated list, falls back to the socket address. The first entry of a list is never used. Behind Cloudflare that fallback is an edge address shared by many visitors, so it is a fallback, not a per-visitor key. Under `Http.make` serving Web `Request`s (Workers, for example) there is no socket address. So the IP limit, which is on unless `ipRateLimit: false`, needs a `trustedProxy`: without one no request has an address, the limit would refuse every request, and `Http.make` throws `ClientAddressConfigError` at build instead. When the header is unusable, the request resolves no address, and a request to a rate-limited endpoint is refused with `429`. It is never let through unlimited and never counted under a bucket shared with other callers. An accepted IPv6 address is canonicalised (RFC 5952), and an IPv4-mapped address becomes dotted IPv4, so one visitor has one key. The limits then key an IPv6 visitor on its /64, the block one customer is usually given, so rotating through the addresses of one block earns no fresh budget; `ipRateLimit: { ipv6PrefixLength }` (and the same option on `IPRateLimitPlugin`) changes the length, from 1 to 128, where `128` keys each address on its own.

Behind proxies of your own that append to `X-Forwarded-For`, pass `trustedProxy: { hopCount: n }` (the number of proxies in front of the app) or `trustedProxy: { trustedProxyCidrs: [...] }` (their address ranges). With `hopCount`, a request with a socket address (Node, Bun) treats the socket peer as the nearest proxy and takes the entry `n` positions from the right of `[...X-Forwarded-For, socket]`; a Web `Request`, which is what `Http.make` handles, has no socket address, so the client is the `n`-th header entry from the right, the one the outermost trusted proxy wrote. Entries to its left come from the client and never change the result, so prepending values to the header does not earn a fresh bucket. `trustedProxyCidrs` walks the same chain right to left and takes the first entry outside the ranges. In both forms an entry is used only when it is one IPv4 or IPv6 literal: when the selected entry, or one a trusted proxy wrote, is anything else, the request resolves no address and a rate-limited endpoint answers `429`. `hopCount: 0` under `Http.make` trusts no header entry and so resolves no address.

Without `trustedProxy`, forwarded headers are ignored and the socket address is used as-is. Under `Http.make` there is no socket address, so the IP limit without `trustedProxy` is a build error; `ipRateLimit: false` is the only way to serve without the limit. Dynamic client registration is keyed the same way, by the address this `trustedProxy` resolves: with registration enabled and no `trustedProxy`, `Http.make` fails at startup with `ClientAddressConfigError`.

**`IPRateLimitPlugin` refuses every request without a client address.** The plugin limits authentication attempts (every `beforeAuthenticate`: one `signin` bucket for the first-factor methods, a `second-factor` bucket for second-factor redemptions), sign-up and password-reset requests per address. A request it cannot key is refused with `RateLimitError` (`429` over HTTP), never let through: a request whose address cannot be resolved, and any hook run with no `ClientIP` service in scope, such as a direct `EmailPasswordService.signIn` call from server code. So under `Http.make` the plugin needs `trustedProxy`. When the `Hooks` in `services` include it and `make` has no `trustedProxy`, `make` throws `ClientAddressConfigError`: without a proxy every sign-in, sign-up and password-reset request would be refused with `429`, so the handler refuses to start instead.

The limits also need a `RateLimiter` in the handler's `services`: the IP limit (unless `ipRateLimit: false`), the dynamic registration limit and the device user-code limit (10 lookups and decisions per signed-in caller per 15 minutes). The device limit counts as configured whenever a `DeviceAuthorizationService` is in `services`; build it with `allowMissingRateLimiter: true` to run lookups and decisions without the limit instead. Without a `RateLimiter`, `Http.make` throws `RateLimiterConfigError`, so the app fails to start rather than run a limit as a no-op. `make` builds `services` once to check this and the handler reuses that build. Any other failure of the `services` build also makes `make` throw (the OIDC layer's `ClientAddressConfigError`, for example). Before it throws, `make` releases what the build acquired: a finalizer that does asynchronous work finishes after `make` has thrown, and a finalizer that fails is logged as an error. `make` waits for the build only. A fiber the build forks with `Effect.forkChild` is interrupted when the layer that forks it finishes building. Under `Layer.merge` or `Layer.mergeAll` that is the merged layer's own build, which can end ahead of the whole `services` build, so a fiber that has not started by then never runs. One forked into the layer's scope (`Effect.forkScoped`) keeps running after `make` returns and stops on `dispose`; one forked with `Effect.forkDetach` keeps running, and `dispose` does not stop it. Outside `Http.make`, the exported group layers (`Http.groupLayers`, or a group such as `Http.authGroupLayer` on its own) answer `429` when a configured limit finds no `RateLimiter` in scope.

### Per-endpoint IP limits: `ipRateLimit`, on by default

`Http.make` and `Http.makeAsync` limit every sensitive endpoint per client address before any auth logic runs: the `defaultEndpointRules`, which cover sign-in, sign-up, every send (OTP, magic link, password reset, email verification), every redemption, second-factor verification, the authenticated endpoints that hash a password or check a second factor (change password, MFA enrolment and removal, backup-code regeneration), the One Tap nonce, a FedCM sign-in and the FedCM provider's endpoints, the device grant, SSO sign-in and its callbacks, `POST /oauth2/token`, `POST /oauth2/revoke`, `GET /oauth2/userinfo`, `POST /register` and the RFC 7592 `/register/{clientId}` management calls, `GET /api-keys/current` and every SCIM route. A request over a limit is answered `429` with `Retry-After`. The limit is on whenever `ipRateLimit` is omitted, so the handler refuses to start without what it needs: a `RateLimiter` in `services` (`RateLimiterConfigError`) and a client address source, `trustedProxy` (`ClientAddressConfigError`).

- `ipRateLimit: { rules: [...] }` replaces the defaults with your own rules. A rule names an endpoint by its path template as the OpenAPI document writes it (`"/sessions"`, `"/sso/saml/acs/{providerId}"`), or by a `RegExp` tested against that template, and optionally by its `methods`. The first rule that matches wins, so to change one endpoint's limit and keep the rest, put your rule ahead of `...Http.defaultEndpointRules` (below).
- `ipRateLimit: false` turns the limit off, and is the only way to. Use it when something in front of the handler (an edge rate limiter, a WAF rule) already limits per address, or in tests.
- `ipRateLimit: { onStoreError: "fail-open" }` serves a request unlimited, with a logged warning, when the `RateLimitStore` errors. The default, `"fail-closed"`, refuses it with a logged `500`, so a limiter outage, or one an attacker can induce, never removes the limits silently. This matches `AccountLockoutPlugin`'s `onStoreError`.

Rules are matched against the endpoint the router matched, never the raw request path. The router is case-insensitive and ignores trailing and duplicate slashes and percent-encoding, so `/Sessions/`, `//sessions` and `/%73essions` all reach `POST /sessions`, and all count in its bucket.

The defaults are judgement calls, and some deployments outgrow one. A confidential client's backend that calls `POST /oauth2/token` from one address, for example, can reach its 60 requests a minute. Override that endpoint and keep every other default:

```typescript
import * as Auth from "@thomasfosterau/effect-auth";
import * as Http from "@thomasfosterau/effect-auth/http";

// The token endpoint gets a limit of its own; the first matching rule wins,
// so every other endpoint keeps its default.
const { handler } = Http.make({
  services,
  trustedProxy: Auth.ClientIP.ClientIP.cloudflare,
  ipRateLimit: {
    rules: [
      { path: "/oauth2/token", methods: ["POST"], maxRequests: 600, window: "1 minute" },
      ...Http.defaultEndpointRules,
    ],
  },
});
```

```typescript
import * as Http from "@thomasfosterau/effect-auth/http";

// A handler behind an edge that already limits per address, and nothing else.
const { handler } = Http.make({ services, ipRateLimit: false });
```

## Abuse protection

`CaptchaPlugin` and `HaveIBeenPwnedPlugin` are hooks plugins composed with `composePlugins`. Both use `effect/http`'s `HttpClient`, so provide `FetchHttpClient.layer` (or a stub in tests).

```typescript
import { Layer, Redacted } from "effect";
import { FetchHttpClient } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";

// Reject compromised passwords (k-anonymity range query) and require a captcha
// token on sign-up, password sign-in and every code or link send. Array order
// is execution order.
const plugins = Auth.Hooks.composePlugins([
  Auth.Password.HaveIBeenPwnedPlugin({ threshold: 1 }),
  Auth.Plugins.CaptchaPlugin({
    provider: "cloudflare-turnstile",
    secretKey: Redacted.make(process.env["TURNSTILE_SECRET"] ?? ""),
    endpoints: ["signUp", "signIn", "sendCode"], // the default
    // Optional: refuse a token solved on another site sharing the key.
    expectedHostname: "app.example.com",
  }),
]);

// The plugin stack requires `Hooks.Default` and an `HttpClient`.
export const HooksLive = plugins.pipe(
  Layer.provide(Auth.Hooks.Hooks.Default),
  Layer.provide(FetchHttpClient.layer),
);
```

The captcha token is read from the optional `captchaToken` field on the sign-up input, on the email and username sign-in inputs, and on the send options of `EmailOtpService.send`, `PhoneOtpService.send`, `MagicLinkService.send` and `PasswordResetService.requestPasswordReset` (over HTTP: the `SignUpPayload` schema, the `password` and `username` sign-in credentials, and the `POST /otp-challenges` and `POST /password-resets` attributes; in the client, `magicLink.send`, `emailOtp.send`, `phoneOtp.send` and `passwordResetRequest`).

`success: true` only says a token is genuine. `expectedHostname` (one or several) refuses a token solved on another site that shares the key, `expectedAction` (one for every endpoint, or one per endpoint) a token minted for another action, and `minScore` (0 to 1) a token whose `score` is lower or missing. reCAPTCHA v3 answers `success: true` for every genuine token, bots included, so `recaptchaVersion: 3` without `minScore` fails at layer build with `CaptchaConfigError`, and a token that carries a `score` no `minScore` judges is refused. The client address goes to the provider as `remoteip` when the request has one. Have I Been Pwned checks every new password (sign-up, reset, change and set, through `beforeSignUp`, `beforeResetPassword`, `beforeChangePassword` and `beforeSetPassword`) and asks for padded responses. It fails open by default (`failClosed: false`) when the API cannot answer: a network error, a non-2xx status such as a `429`, or no answer within `timeout` (default 5 seconds).

A password that was clean when it was set can turn up in a later breach. `checkOnSignIn` re-checks it at sign-in (email and password, and username), through the `afterPasswordVerified` hook: only once the password has checked out, before the second factor and the session, so it costs one range query per successful sign-in and none per failed guess. `"mark"` signs the user in and sets the `passwordCompromised` user attribute (`Auth.User.PASSWORD_COMPROMISED_ATTRIBUTE`), for the application to read on the server and send the user to change their password; a clean check, a password reset and a committed password change (`afterChangePassword`) clear it. It writes through `UserServiceStore`, and without one the layer build dies with `HibpConfigError`. `"refuse"` fails the sign-in with `PwnedPasswordError`, so the user resets the password. A sign-in is never blocked because the API cannot answer, whatever `failClosed` says, and the mark is then left as it was. The attribute is hidden from the client's `users` view and a sign-up cannot set it.

```ts
Auth.Password.HaveIBeenPwnedPlugin({ checkOnSignIn: "mark" });
```

### The `beforeAuthenticate` hook

Every flow that verifies a credential fires `beforeAuthenticate` before it checks the credential and before it spends or creates anything: email and password, username and password, email OTP (sign-in, and `EmailOtpService.check` for every purpose), phone OTP, magic link, passkey (`WebAuthnService.verifyAuthentication`, which now needs `Hooks`), and second-factor redemption (TOTP, backup code, OTP second factor). Its input is `{ method, identifier?: { type, value }, userId?, captchaToken? }`: the method (`AuthenticationMethod`), the handle the attempt names (normalized; a second-factor redemption names its challenge's user and a passkey its credential's, `type: "user"`), the user the handle resolves to when one does, and the captcha token for the two password methods. A plugin denies the attempt by failing. The flows read nothing back; `beforeSignIn` stays the place to rewrite an email and password sign-in's input (`NormalizeEmailPlugin`).

An attempt that names no account is **unkeyed**: an unknown or expired second-factor challenge, magic-link token or passkey challenge, or an unknown passkey credential, fires the hook with no `identifier` and no `userId`, then fails. `authenticationSubject` answers `None` for it, so the per-account plugins let it through, while `IPRateLimitPlugin` draws it from the address's bucket like any other attempt, so guessing tokens spends the guesser's budget.

`AccountLockoutPlugin`, `CaptchaPlugin`, `RateLimitPlugin` and `IPRateLimitPlugin` guard it:

- **`AccountLockoutPlugin`** counts every password and second-factor attempt per account (`authenticationSubject`: `user:<id>` for a resolved handle, so an account's email, username and phone share one count, else the handle itself, so an unknown handle locks like a known one) and locks after `maxAttempts` for `lockoutDuration`. It counts each attempt atomically before the credential is checked and acts on the count the store returns, so a burst of parallel attempts gets `maxAttempts` guesses, not one per request. The counts clear only when the user earns a session (`afterCreateSession`): never on a correct password that earned only a second-factor challenge, and never on an admin impersonation (`isImpersonationSession`). Second-factor redemptions have a per-user count of their own (`maxSecondFactorAttempts`, default 5) that runs across challenges, so fresh challenges buy no fresh guesses; only someone past the first factor can drive it. Anyone who knows a handle can lock the password methods for `lockoutDuration`: pair it with `IPRateLimitPlugin` or a captcha.
- **Magic link and one-time codes are exempt from the lock** (`isPossessionMethod`): an email or phone OTP and a magic link are neither refused by it nor counted toward it, so a locked-out owner can still recover by proving they hold the address, and a session that proof earns clears the lock. The exemption opens no brute-force path: a code accepts `maxAttempts` wrong guesses, every guess draws from the address's token bucket below, which no resend refills, a magic-link token is 256 random bits and an unknown one is an unkeyed attempt the per-IP limit counts, and `RateLimitPlugin` and `IPRateLimitPlugin` count every attempt.
- **Passkeys are exempt from the lock too**: a WebAuthn assertion is a signature nobody can guess, and a credential id is not secret, so counting passkey attempts would let anyone who holds one lock the account. Passkey verification still counts against `IPRateLimitPlugin` and `RateLimitPlugin`.
- **`CaptchaPlugin`** with the `"signIn"` endpoint verifies the token on the two password methods; verifying a code or a link, a passkey and a second factor carry no token.
- **`RateLimitPlugin`** draws first-factor attempts from one bucket per account (`RateLimitPresets.login`) and second-factor redemptions from another (`RateLimitPresets.totpVerification`).

### The `beforeSendCode` hook

Every send of a one-time code or a magic link (`EmailOtpService.send`, `PhoneOtpService.send`, `MagicLinkService.send`) fires `beforeSendCode` with `{ method, purpose, address, captchaToken? }` before it looks the address up, stores or sends anything, so it answers alike for an address with and without an account. A plugin refuses the send by failing; over HTTP `POST /otp-challenges` answers `400` for a `CaptchaError`. `CaptchaPlugin`'s `"sendCode"` endpoint (on by default) guards it: a send is the step that costs money, so it is where the captcha guards the passwordless flows.

### Confusable email addresses

`ConfusablesPlugin` (off unless you add it) refuses a new email address that could pass for another, using UTS 39: `pаypal@example.com` with a Cyrillic `а`, an all-Cyrillic `раураl`, full-width `ｐａｙｐａｌ`. It judges the local part and each domain label apart (the domain decoded from punycode), so `ivan@пример.рф` and `山田@例え.jp` pass. A part is refused when it mixes scripts beyond `restriction` (default `"highly-restrictive"`: one script, or Latin with Japanese, Korean or Chinese; `"single-script"`, `"moderately-restrictive"` or `false` instead), or, with `asciiLookalikes` (default `true`), when it is not ASCII but its skeleton is. The refusal is `ConfusableEmailError` (`400`, code `CONFUSABLE_EMAIL`, over HTTP).

```typescript
const plugins = Auth.Hooks.composePlugins([Auth.Plugins.ConfusablesPlugin()]);
```

It guards the `beforeClaimEmail` hook, `{ email, flow, userId? }`, which fires when a user chooses an address: `EmailPasswordService.signUp`, the magic-link and email OTP sign-ins that create a user (`flow: "sign-up"`), and `AccountManagementService.requestEmailChange` after the current address is told (`flow: "email-change"`, with `userId`). `flows` narrows it to one of them. Addresses an identity provider, SCIM or an admin supplies, and addresses already held, are never judged. `skeleton`, `restrictionLevel` and `confusableEmailReason` are exported for an application that wants the same checks elsewhere, or to compare a new address's skeleton with those it already holds. The confusables table is Unicode 18.0's (`CONFUSABLES_UNICODE_VERSION`); scripts come from the runtime's Unicode data, and a character the runtime does not know counts as a script of its own.

### Per-account token buckets, on by default

Every service built with the default `Hooks` (`Hooks.Default`) draws each guess at a credential from a token bucket before any plugin runs and before the credential is compared: one bucket per account for the two password methods, one per account for every second factor (TOTP, backup code, OTP second factor, and `confirmEnable`), and one per address for the email and phone OTPs. Each holds 5 tokens and refills one a minute, so an attacker gets 5 guesses and then one a minute, while an owner who mistypes waits at most a minute. An empty bucket answers `RateLimitError` (`429` with `Retry-After` over HTTP). Magic links and passkeys draw nothing, nor does an attempt that names no account. Unlike `AccountLockoutPlugin`, a bucket never locks anyone out.

The default buckets live in the process, except under `Http.make`: when its `services` include a `RateLimiter` (which the per-endpoint IP limit already needs), every request's buckets go to that limiter's store, so all instances share them. Elsewhere, keep them in the `RateLimitStore` yourself:

```typescript
const hooks = Auth.Hooks.layerRateLimited({
  password: { capacity: 10, refillInterval: "30 seconds" },
});
```

`Hooks.layer(throttle)` changes the in-process buckets, `false` for a kind turns it off, and `Hooks.Unthrottled` turns them all off. The per-IP rules stay a coarse outer bound; `AccountLockoutPlugin` is the stricter option, at the cost that anyone who knows a handle can lock the account.

### One-time code guessing

Email and phone OTP sign-in (`EmailOtpService`, `PhoneOtpService`) bound the wrong codes an address accepts across resends, not only per code. `maxAttempts` (default 3) limits one code, and every attempt is counted atomically before the code is compared, so a burst of parallel guesses gets `maxAttempts` comparisons, not one per request (the same holds for `OtpSecondFactorService`'s `maxAttempts` and `MultiFactorService`'s `maxFailedAttempts`). Across codes, each guess draws from the address's token bucket above, which a resend never refills, and each new code is one of the per-recipient sends below, so under the defaults an attacker gets at most 15 guesses an hour (5 sends of 3 guesses) at an 8-character code.

There is no send backoff and no lockout (`backoff` is deprecated and ignored): knowing an address never holds its owner's codes back beyond the cooldown and the send cap. `resendCooldown` (default 60 s; `0` turns it off) spaces sends of an outstanding code. The magic link (`MagicLinkConfig.resendCooldown`) and the email-verification resend have the same 60 s default. Both apply alike to an address with and without an account, so neither reveals which addresses are registered. Codes are 8 characters by default (`otpLength`). Email sign-in and password-reset codes are drawn from a 32-symbol alphabet without `I`, `O`, `0` and `1` (40 bits), and email-verification and phone codes from digits; `alphabet` picks one for every purpose, and verification ignores case, spaces and hyphens. With `requesterBinding`, a sign-in or reset code redeems only beside the attempt id its `send` answered, which `POST /otp-challenges` keeps in an `HttpOnly` cookie (`<session cookie>_otp_email`, `_otp_phone`) and `POST /sessions` and `POST /reauthentications` read back, so a code read from a mailbox or an intercepted SMS signs no one in from another browser. It is off by default: turn it on where codes are always typed into the browser that asked for them.

### Per-recipient send caps

The IP limit bounds what one client sends; the per-recipient cap bounds what one address or phone number receives from all of them, against email bombing and SMS toll fraud. `EmailOtpService.send`, `PhoneOtpService.send`, `MagicLinkService.send`, `PasswordResetService.requestPasswordReset`, `EmailVerificationService.resendVerification`, `AccountManagementService.requestEmailChange` (counted on the new address) and the `AuthLifecycleService` existing-account notice each allow 5 sends per recipient and purpose an hour by default, on top of the cooldowns. `recipientSendLimit: { max, window }` on the service's config changes that, and `false` turns it off. A send past it fails with `RateLimitError` (`429` over HTTP). The cap counts a request whether or not the address has an account, so the refusal is the same for both; `POST /email-verifications` and the `AuthLifecycleService` resends answer a capped resend like any other, and a sign-up whose existing-account notice is capped is answered as any other with the notice unsent. The counts live in the `RateLimitStore`, which these services now need in their context (`./sql`, `layerKVSingleProcess` and `Testing.memoryStores` provide one; `layerKV` does not), keyed on the SHA-256 digest of the normalized address, never the address itself. Anyone can spend an address's cap, which holds its owner's sends back until the window ends: keep `max` above what one person needs in `window`.

## Security notices

`SecurityNoticePlugin` (`./Plugins`) emails a short notice to each verified address of the account concerned when its password is reset or changed, a second factor is added, removed or regenerated (TOTP, passkeys, backup codes), or a correct password is followed by a wrong, reused or late second-factor code. It sends through the `EmailSender`, off the response path like every detached send, and needs an `IdentifierStore`:

```ts
import { Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const hooks = Auth.Hooks.composePlugins([
  Auth.Plugins.SecurityNoticePlugin({ reviewUrl: "https://example.com/account/security" }),
]).pipe(Layer.provide(Auth.Hooks.Hooks.Default));
```

The purposes are `security-notice:password-reset`, `security-notice:password-changed`, `security-notice:multi-factor-changed` and `security-notice:second-factor-failed`; the built-in renderer has a body for each, and your `render` can key on them. A message never carries a token or a link beyond `reviewUrl`, and goes only to the account that changed, so it reveals nothing about any other address. `notices` turns a kind off, and `secondFactorFailureCooldown` (default an hour, per process) spaces the failure notices so wrong codes cannot flood a mailbox.

The hooks behind it (`afterChangePassword`, `afterMultiFactorChange`, `afterSecondFactorFailure`, with `afterResetPassword`) are observe-only and fire after the change is stored; a failing hook is logged and never fails the change. A plugin of your own can use them for SMS or in-app notices. A sign-in from a new device is not reported yet; the session context below is what such a notice would compare.

## Session context and location binding

Every session `SessionService.createSession` issues inside a request records where it came from, under its `clientContext` attribute (`Auth.ClientContext`): the browser and OS family (`"Firefox on macOS"`), a digest of the /24 or /64 network keyed with the root secret's `client-network` key, and the country, each when known. It never stores the address or the full user agent, and like the credential class it is an issuance attribute, which `setSessionAttributes` never changes. `Http.make` describes each request to it; the country needs a source, `clientGeo`:

```ts
import * as Auth from "@thomasfosterau/effect-auth";
import * as Http from "@thomasfosterau/effect-auth/http";

Http.make({
  services,
  // On Workers; behind another proxy that sets a header on every request,
  // Auth.ClientContext.countryHeader("cf-ipcountry") or your proxy's own.
  clientGeo: Auth.ClientContext.cloudflareCountry,
});
```

The network needs a `RootSecret` among the services and the address `trustedProxy` resolves; without them a session records the rest. The sessions list (`GET /sessions`) shows the context, so an account page can say where each session is.

`SessionGeoBindingPlugin` (`./Plugins`) uses it: on every validation it compares the country the session was issued in with the request's, and refuses the session when they differ, answered as any other invalid session, `401`. Binding to the address itself would sign mobile users out at every network change; a country change is rare for the owner and common for a replayed cookie. A session that recorded no country is let through, and so is a request with none unless `refuseUnknownCountry: true`. Spans and the `effect_auth_session_binding_checks_total` counter carry the outcome only, never a country. A session served from the cookie cache is not validated, so it is checked again only once its cache entry expires.

```ts
const hooks = Auth.Hooks.composePlugins([Auth.Plugins.SessionGeoBindingPlugin()]).pipe(
  Layer.provide(Auth.Hooks.Hooks.Default),
);
```
