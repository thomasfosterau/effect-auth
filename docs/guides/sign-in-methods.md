# Sign-in methods

Passwords, multi-factor, passkeys, OAuth, managed users, Cloudflare Access, email verification and message delivery. Signing in with a mobile driving licence or another credential in the user's wallet has [its own guide](digital-credentials.md).

## Passwords

```typescript
import { Effect } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const program = Effect.gen(function* () {
  const hasher = yield* Auth.Password.PasswordHasher;
  const hashed = yield* hasher.hash("correct horse battery staple");
  return yield* hasher.verify("correct horse battery staple", hashed.hash);
});

// The default hasher is PBKDF2-SHA256 with 600,000 iterations; pass
// `{ iterations }` to `layer` to change the count.
console.log(await Effect.runPromise(Effect.provide(program, Auth.Password.PasswordHasher.layer())));
```

## Multi-factor authentication

TOTP (RFC 6238):

```typescript
import { Effect, Option } from "effect";
import { SecureRandom } from "effect/crypto";
import * as Auth from "@thomasfosterau/effect-auth";

// The OTP primitives take Effect's `SecureRandom` service directly;
// `SecureRandom.layerWebCrypto` draws from the platform's Web Crypto API.
const program = Effect.gen(function* () {
  const crypto = yield* SecureRandom.SecureRandom;
  // 20 bytes = 160 bits, the RFC 4226 recommendation.
  const secret = yield* Auth.MultiFactor.generateBase32Secret(crypto, 20);

  // Encode this URI as a QR code for the user's authenticator app.
  // It answers a `Result`: an `OtpUriError` for a secret that is not base32.
  const uri = yield* Effect.fromResult(
    Auth.MultiFactor.generateOtpUri({
      type: "totp",
      label: "user@example.com",
      issuer: "MyApp",
      secret,
    }),
  );

  // Later, verify the code the user typed (accepts ±1 time step by default).
  // The result is the matched time step, or `None` for a wrong code: persist
  // it and reject a later code with the same or a lower step (replay).
  const code = yield* Auth.MultiFactor.generateTotp(secret);
  const step = yield* Auth.MultiFactor.verifyTotp(code, secret);
  return { uri, valid: Option.isSome(step) };
});

console.log(await Effect.runPromise(Effect.provide(program, SecureRandom.layerWebCrypto)));
```

HOTP (RFC 4226) and custom configuration:

```typescript
import { Effect } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

// HOTP is counter-based: store the counter per user and advance it only after
// a successful verification.
const verifyHotpCode = (code: string, secret: string, counter: number) =>
  Effect.gen(function* () {
    const valid = yield* Auth.MultiFactor.verifyHotp(code, secret, counter);
    return { valid, nextCounter: valid ? counter + 1 : counter };
  });

// Both TOTP and HOTP take an optional config; pass the same one to generate and verify.
const totpConfig: Auth.MultiFactor.TotpConfig = {
  period: 60, // seconds per step (default 30)
  digits: 8, // default 6
  algorithm: "sha256", // default "sha1"
  window: 2, // accept ±2 steps (default 1)
};
const hotpConfig: Auth.MultiFactor.HotpConfig = { digits: 8, algorithm: "sha512" };

const example = (secret: string) =>
  Effect.gen(function* () {
    const totp = yield* Auth.MultiFactor.generateTotp(secret, totpConfig);
    const step = yield* Auth.MultiFactor.verifyTotp(totp, secret, totpConfig);
    const hotp = yield* Auth.MultiFactor.generateHotp(secret, 0, hotpConfig);
    const hotpValid = yield* Auth.MultiFactor.verifyHotp(hotp, secret, 0, hotpConfig);
    const counter = yield* verifyHotpCode(
      yield* Auth.MultiFactor.generateHotp(secret, 0),
      secret,
      0,
    );
    return { step, hotpValid, counter };
  });

console.log(await Effect.runPromise(example("JBSWY3DPEHPK3PXP")));
```

## Passkeys (WebAuthn)

```typescript
import { Effect, Layer, Option } from "effect";
import { Base64 } from "effect/encoding";
import * as Auth from "@thomasfosterau/effect-auth";

// Challenges are short-lived (an in-memory or Redis store is fine); credentials
// are persistent. Lookups return `Option.none()` on a miss.
// Challenges are raw bytes; key them by their base64 form.
const key = (challenge: Uint8Array) => Base64.encode(challenge);
const challenges = new Map<string, Auth.MultiFactor.WebAuthnChallenge>();
const challengeStore: typeof Auth.MultiFactor.ChallengeStore.Service = {
  create: (c) => Effect.sync(() => (challenges.set(key(c.challenge), c), c)),
  get: (challenge) => Effect.sync(() => Option.fromUndefinedOr(challenges.get(key(challenge)))),
  delete: (challenge) => Effect.sync(() => void challenges.delete(key(challenge))),
  // The spend: an atomic get-and-delete (one synchronous step here; `DELETE …
  // RETURNING` or Redis `GETDEL` elsewhere).
  consume: (challenge) =>
    Effect.sync(() => {
      const found = Option.fromUndefinedOr(challenges.get(key(challenge)));
      challenges.delete(key(challenge));
      return found;
    }),
};
const credentials = new Map<string, Auth.MultiFactor.WebAuthnCredential>();
const credentialStore: typeof Auth.MultiFactor.CredentialStore.Service = {
  create: (c) => Effect.sync(() => (credentials.set(c.id, c), c)),
  get: (id) => Effect.sync(() => Option.fromUndefinedOr(credentials.get(id))),
  // Resolves by the raw credential id, for the discoverable (usernameless) login path.
  getByCredentialId: (credentialId) =>
    Effect.sync(() => Option.fromUndefinedOr(credentials.get(credentialId))),
  update: (c) => Effect.sync(() => (credentials.set(c.id, c), c)),
  // A sign-in's compare-and-set: written only while the counter advances.
  recordAuthentication: (id, use) =>
    Effect.sync(() =>
      Option.flatMap(Option.fromUndefinedOr(credentials.get(id)), (c) =>
        Option.map(Auth.MultiFactor.applyCredentialUse(c, use), (updated) => {
          credentials.set(id, updated);
          return updated;
        }),
      ),
    ),
  delete: (id) => Effect.sync(() => void credentials.delete(id)),
  listByUserId: (userId) =>
    Effect.sync(() => [...credentials.values()].filter((c) => c.userId === userId)),
  // Deleting the user deletes their passkeys.
  deleteByUserId: (userId) =>
    Effect.sync(() => {
      for (const [id, c] of credentials) if (c.userId === userId) credentials.delete(id);
    }),
};

const WebAuthnLive = Auth.MultiFactor.WebAuthnService.layer({
  relyingPartyId: "example.com",
  relyingPartyName: "Example Corp",
  expectedOrigin: "https://example.com",
  challengeExpiresIn: 5 * 60 * 1000, // 5 minutes
}).pipe(
  Layer.provide(
    Layer.mergeAll(
      Layer.succeed(Auth.MultiFactor.ChallengeStore)(challengeStore),
      Layer.succeed(Auth.MultiFactor.CredentialStore)(credentialStore),
      // Passkey sign-in fires `beforeAuthenticate`; no plugins here.
      Auth.Hooks.Hooks.Default,
    ),
  ),
);

// Registration: send `challenge` to the browser, which calls
// `navigator.credentials.create()` and returns the attestation.
const beginRegistration = Effect.gen(function* () {
  const webAuthn = yield* Auth.MultiFactor.WebAuthnService;
  return yield* webAuthn.generateRegistrationChallenge({
    id: "user-123",
    name: "user@example.com",
    displayName: "User Name",
  });
});
// `userId` is the signed-in user, from the session, never from the request: the
// challenge must be a registration challenge issued to that same user, so an
// authentication challenge, or another user's, is refused.
const finishRegistration = (
  userId: string,
  challenge: Uint8Array,
  response: Auth.MultiFactor.RegistrationResponse,
) =>
  Effect.gen(function* () {
    const webAuthn = yield* Auth.MultiFactor.WebAuthnService;
    const { credential } = yield* webAuthn.verifyRegistration(userId, challenge, response);
    return credential; // stored under the attested credential id, usable for sign-in
  });

// Authentication: the browser signs the challenge with `navigator.credentials.get()`.
const finishAuthentication = (
  challenge: Uint8Array,
  response: Auth.MultiFactor.AuthenticationResponse,
) =>
  Effect.gen(function* () {
    const webAuthn = yield* Auth.MultiFactor.WebAuthnService;
    // `userVerified` is the UV flag (a PIN or biometric, not only presence);
    // `backupEligible` / `backupState` say whether this is a synced passkey.
    const { credential, userVerified } = yield* webAuthn.verifyAuthentication(challenge, response);
    return { userId: credential.userId, userVerified }; // create a session for this user
  });

const { challenge } = await Effect.runPromise(Effect.provide(beginRegistration, WebAuthnLive));
export { challenge, finishRegistration, finishAuthentication };
```

What the service enforces:

- **A challenge is bound to its ceremony.** Each stored `WebAuthnChallenge` carries `ceremony: "registration" | "authentication"`; `verifyRegistration` refuses an authentication challenge and `verifyAuthentication` a registration one, leaving it in place. A registration challenge is also bound to the user it was issued to, which must be the `userId` passed to `verifyRegistration`. A `ChallengeStore` must persist the ceremony; a stored challenge without a known one reads as `null` (`Testing.challengeStoreConformance` pins the contract).
- **Passkeys verify the user and are discoverable by default.** `userVerification` and `residentKey` both default to `"required"` (`Auth.MultiFactor.WEBAUTHN_DEFAULTS`), so every passkey needs a PIN or biometric and a usernameless sign-in finds it. `userVerification: "required"` is enforced, not only advertised: a registration or assertion without the UV flag is refused, and registration asks the authenticator to protect the credential with UV (`credProtect`, not enforced, so an authenticator without the extension still registers). An app that uses security keys without a PIN as a second factor sets `userVerification: "preferred"` (or `"discouraged"`) and `residentKey: "preferred"`; then both results report `userVerified`, with the backup flags `backupEligible` and `backupState`, for the host to act on (for example, to require a second factor when `userVerified` is `false`).
- **A signature counter that goes backwards is logged, not refused.** Counters regress for ordinary reasons (an authenticator reset, a synced passkey used from another device), and the single-use challenge already stops a replayed assertion. Under the default `onCounterRegression: "log"`, such a sign-in succeeds with a warning naming the credential and a count on `effect_auth_webauthn_counter_regressions_total`; `"refuse"` fails it as a possible cloned authenticator. The stored counter never moves backwards.
- **A user holds at most 10 passkeys** (`maxCredentialsPerUser`; `false` for no limit). Past it, both the registration challenge and the registration are refused with `PasskeyLimitError` (`PASSKEY_LIMIT_REACHED`, `409` over HTTP).
- **Only the extension outputs the service asked for.** A registration may carry `credProtect`, and with `prf: true` both ceremonies may carry `hmac-secret`; any other extension output is refused, as is authenticator data with bytes its flags do not announce.
- **An authenticator policy can keep synced passkeys out.** `authenticatorPolicy: { allowBackupEligible: false }` refuses a backup-eligible (synced, multi-device) passkey, as NIST SP 800-63B-4 AAL3 requires; `allowedAaguids` and `deniedAaguids` admit or refuse authenticator models by AAGUID. The policy is checked at registration and again at every sign-in, so tightening it shuts out passkeys registered before (under an allow-list, a passkey stored without an AAGUID too). Under `none` attestation the AAGUID is the authenticator's claim, so the lists keep out honest authenticators only; with `requireAttestation` (below) it is verified.
- **A new passkey can be named from its AAGUID.** `aaguidName` maps the authenticator's AAGUID to a name (from a list of known authenticator models, say) when the registration gives none. Under `none` attestation the AAGUID is a claim, so the name is a label, not proof of the model.
- **The backup flags and AAGUID are stored.** A registered `WebAuthnCredential` carries `backupEligible` (BE), `backupState` (BS) and the authenticator's `aaguid` (a lowercase hyphenated UUID; under `none` attestation it is the authenticator's claim). BE never changes for a credential (WebAuthn Level 3 §6.1.3), so an assertion reporting another BE is refused; each sign-in records BS. A credential stored before the flags were has them absent, and its next sign-in records them. A `CredentialStore` must persist all three (`Testing.credentialStoreConformance` pins it).
- **Attestation is verified when you ask for it.** Under the default `attestation: "none"` the attestation object is parsed for the credential and its statement is not verified, so a registration says nothing about the authenticator's make or model; the credential records `attestation: { format, trust: "none" }`. Set `attestation: "direct"` (or `"enterprise"`, `"indirect"`) with `attestationTrust` and every statement is verified: `packed`, `tpm`, `android-key` (keys the trusted environment generated and enforces only), `fido-u2f`, `apple` and `none`. A statement that does not verify, or one in another format such as `android-safetynet`, refuses the registration. The statement's certificate chain is then checked against `attestationTrust.roots` or the roots a FIDO metadata BLOB lists for the model, and the credential records `trust` as `"self"`, `"unanchored"` or `"anchored"`. `authenticatorPolicy: { requireAttestation: true }` admits only anchored passkeys, at registration and at every sign-in, which makes the AAGUID lists a control against a dishonest authenticator too.
- **FIDO metadata works offline.** Download the MDS3 BLOB and the FIDO root certificate out of band, read the BLOB once at startup with `MultiFactor.AuthenticatorMetadata.read(blob, { root })` (it verifies the signing chain and signature; revocation of that chain is not checked offline) and pass the result as `attestationTrust.metadata`. A model whose latest status report is a compromise (`COMPROMISED_STATUSES`) is refused at registration and sign-in. Past the BLOB's `nextUpdate` plus `gracePeriodMs` its roots anchor nothing, so `requireAttestation` refuses new passkeys until you read a fresh one.

```ts
const metadata = await Effect.runPromise(
  Auth.MultiFactor.AuthenticatorMetadata.read(blob, { root: fidoRootPem }).pipe(
    Auth.PlatformCrypto.provide,
  ),
);
const webAuthn = Auth.MultiFactor.WebAuthnService.layer({
  relyingPartyId: "example.com",
  relyingPartyName: "Example",
  expectedOrigin: "https://example.com",
  attestation: "direct",
  attestationTrust: { metadata },
  authenticatorPolicy: { requireAttestation: true, allowBackupEligible: false },
});
```

- **The stored credential is the attested one.** Its id is the credential id inside the attestation, which must equal `response.credentialId`; an id already registered, to any user, is refused rather than overwritten. ES256 keys must be on P-256, RS256 keys must use the exponent 65537, and a `clientDataJSON` with `crossOrigin: true` is refused.
- **Post-quantum passkeys are offered first where the runtime can verify them.** `pubKeyCredParams` lists ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA, so an authenticator that supports ML-DSA creates a post-quantum passkey and every other one still gets a classical passkey. The service checks once, when its layer is built, that the `Signature` service can sign and verify ML-DSA: Node 24.7 or later does (with an `ExperimentalWarning` on first use), as does Cloudflare Workers with the `webcrypto_modern_algorithms` compatibility flag; elsewhere only the classical algorithms are offered. A registration may use only an algorithm the service offered. An ML-DSA passkey verifies only on such a runtime, so a deployment that has stored one must not move off it. `postQuantum: false` offers only the classical algorithms. Existing passkeys keep their algorithm; a user gets a post-quantum one by registering a new passkey.

### Over HTTP

Mount `WebAuthnService` and `PasskeySignInService` in the services `Http.make` serves and the passkey endpoints answer; without them they are `404`. `PasskeySignInService` needs `SessionService` and `UserStore` beside `WebAuthnService`.

```ts skip-type-checking
const PasskeysLive = Layer.provideMerge(
  Auth.MultiFactor.PasskeySignInService.layer(),
  WebAuthnLive,
);
```

A registration is two requests: `POST /passkey-registrations` answers the options for `navigator.credentials.create()`, and `POST /passkeys` sends back the new credential with a `registration` relationship naming the challenge. A sign-in is `POST /passkey-sign-ins` for the options of `navigator.credentials.get()`, then `POST /sessions` with a `passkey` credential, which answers as every other sign-in does: the session cookie and `201`, or `202` with a second-factor challenge. The browser client's `passkeys.register()` and `passkeys.signIn()` run both halves ([client guide](client.md)). The [HTTP API guide](http-api.md) lists every status.

- **A user-verified passkey stands for the second factor.** A sign-in whose assertion carries the UV flag (a PIN or biometric on the authenticator) skips the `SecondFactorGate`, since the passkey is then two factors on its own. An assertion without it goes through the gate like a password sign-in. `PasskeySignInService.layer({ userVerifiedSkipsSecondFactor: false })` gates every passkey sign-in.
- **The sign-in challenge names no account.** `POST /passkey-sign-ins` leaves `allowCredentials` empty, so the browser offers whichever passkeys it holds for the site and the answer says nothing about who has one. That needs discoverable credentials, which the default `residentKey: "required"` asks every authenticator for. An app that lowers it to `"preferred"` or `"discouraged"` should sign users in with `allowCredentials` of their own (`generateAuthenticationChallenge(userId)`), since a security key may then hold a passkey no usernameless sign-in finds.
- **Every failed assertion is the same `401`.** An expired or replayed challenge and a bad signature answer "Passkey sign-in failed", and none sets a cookie. An assertion naming a passkey the server does not hold answers that too, with the code `PASSKEY_UNKNOWN` (in `meta.code`), so the browser client can tell the password manager to stop offering it. That confirms only that a credential id, which is random and never an account's name, is not registered; the code says nothing about who holds an account.

### Related origins, hints and PRF

`WebAuthnService.layer` takes three more options:

- **`relatedOrigins`** lets another site use this relying party's passkeys: with `relyingPartyId: "example.com"` and `relatedOrigins: ["https://example.com.au"]`, a passkey made on either signs in on both. `Http.make` serves the list at `GET /.well-known/webauthn`; browsers read it from `https://<relyingPartyId>/.well-known/webauthn`, so route that URL to the handler when it is mounted under a prefix or on another host. Each entry is an `https` origin with no path. Browsers need only support five distinct site names. The other site's origin also needs to be allowed to call the API (`trustedOrigins`, CORS and its own session cookie), which this option does not do.
- **`hints`** (`"security-key"`, `"client-device"`, `"hybrid"`, most preferred first) asks the browser to offer that kind of authenticator first. It is advice: use `authenticatorPolicy` to restrict what is accepted.
- **`prf: true`** asks for the PRF extension at registration and records whether the passkey supports it (`prfEnabled` on the credential and the `passkeys` resource), for an application that derives client-side encryption keys from a passkey. The browser client drops PRF results and the server never needs them: a derived secret stays in the browser. To evaluate PRF at sign-in, give the client a `credentials` implementation that adds the extension's inputs and keeps its results.

### Upgrading a password sign-in to a passkey

After a password sign-in, `client.passkeys.upgrade()` asks the browser to add a passkey with no prompt, and resolves `None` where it cannot or declines. Such a registration cannot verify the user, so the client declares it conditional and the server requires neither user presence nor verification of it; every later sign-in with the passkey still requires both. The registration needs the same recent session as any other. The Svelte bindings' `PasskeyUpgrade` falls back to a button ([Svelte guide](svelte.md)).

## OAuth 2.0 social login

```typescript
import { Effect, Layer, Redacted } from "effect";
import { FetchHttpClient } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";

const providers = {
  google: Auth.OAuth.GoogleProvider({
    clientId: process.env["GOOGLE_CLIENT_ID"] ?? "",
    clientSecret: Redacted.make(process.env["GOOGLE_CLIENT_SECRET"] ?? ""),
    redirectUri: "https://example.com/auth/google/callback",
  }),
  github: Auth.OAuth.GitHubProvider({
    clientId: process.env["GITHUB_CLIENT_ID"] ?? "",
    clientSecret: Redacted.make(process.env["GITHUB_CLIENT_SECRET"] ?? ""),
    redirectUri: "https://example.com/auth/github/callback",
  }),
};

// Requires OAuthStateStore (temporary, about 10 minutes), OAuthAccountStore,
// OAuthUserStore, IdentifierStore, UserStore, EmailPasswordStore (to clear an
// unproven sign-up's password), SessionService and RootSecret (which seals the
// provider tokens and derives the PKCE verifier); a storage adapter such as
// @thomasfosterau/effect-auth/sql provides the stores. The token, userinfo and
// JWKS requests go through effect/http's HttpClient.
const OAuthLive = Auth.OAuth.OAuthService.layer(providers).pipe(
  Layer.provide(FetchHttpClient.layer),
);

// Step 1: redirect the user to the provider (PKCE and `state` are handled for you).
const begin = Effect.gen(function* () {
  const oauth = yield* Auth.OAuth.OAuthService;
  const { url } = yield* oauth.generateAuthorizationUrl("google", {
    scopes: ["email", "profile"],
    returnTo: "/dashboard",
  });
  return url;
});

// Step 2: the provider redirects back to Google's own callback route with
// `code`, `state` and perhaps `iss`. This resolves or creates the user, links
// the account and issues a session. A first sign-in whose email matches an
// existing user auto-links only when the provider verified the address; an
// unverified local address is proven first, clearing the earlier sign-up's
// password and sessions. Otherwise it fails with `EmailInUseError`.
const callback = (state: string, code: string, iss?: string) =>
  Effect.gen(function* () {
    const oauth = yield* Auth.OAuth.OAuthService;
    const { user, token } = yield* oauth.signInWithCallback(state, code, {
      provider: "google",
      ...(iss !== undefined && { iss }),
    });
    return { userId: user.id, sessionToken: token };
  });

// Link another provider to the signed-in user: start the flow for that user,
// then finish it on GitHub's link callback. Bind its `state` to the browser
// as for sign-in.
const beginLink = (userId: string) =>
  Effect.gen(function* () {
    const oauth = yield* Auth.OAuth.OAuthService;
    const { url } = yield* oauth.generateAuthorizationUrl("github", { linkUserId: userId });
    return url;
  });
const link = (userId: string, code: string, state: string) =>
  Effect.gen(function* () {
    const oauth = yield* Auth.OAuth.OAuthService;
    return yield* oauth.linkAccount(userId, "github", code, state);
  });

// Refresh a stored access token.
const refresh = (userId: string) =>
  Effect.gen(function* () {
    const oauth = yield* Auth.OAuth.OAuthService;
    return yield* oauth.refreshAccessToken(userId, "google");
  });

export { OAuthLive, begin, beginLink, callback, link, refresh };
```

**What the presets read.**

- Google's verification arrives as `verified_email` and is read as `email_verified`.
- Microsoft's address is Graph's `mail`, or else the sign-in name when that is an address. Graph doesn't say whether it is verified, so a Microsoft sign-in never auto-links.
- GitHub takes the primary address from `/user/emails`, private ones included, with GitHub's verification.
- Apple's `email_verified` may arrive as the string `"true"`, which is read as `true`.

A profile with no account id fails with `OAuthProviderError`; it never becomes an account under an empty id.

An `id_token` must:

- carry a numeric `exp`, and no `nbf` in the future;
- match the configured `issuer`, which a provider with `getUserInfoFromIdToken` must set;
- name the client in `aud`; a token for several audiences must also name it as `azp`, and any `azp` must be the client;
- be verified with a key of the header's algorithm (an `RSA` key for RS256 and PS256, `EC` P-256 for ES256 and P-384 for ES384, `OKP` Ed25519 for EdDSA).

`verifyIdToken` requires the `issuer` (or a list of them) and the `audience`; there is no unchecked form.

A preset's profile carries `email` and `email_verified` only where the preset reads them on purpose; `profile()` drops the raw ones, so a custom `mapProfile` built on it sets `email_verified` explicitly or the address never auto-links. `SlackProvider` keys an account on `<team_id>:<sub>`, since a Slack user id is unique only within its workspace. `discoverOAuthEndpoints` refuses a document that names another issuer than the one it was fetched from, or an endpoint that is not `https:`.

**Link-only providers.** `TwitterProvider`, `RedditProvider`, `TikTokProvider` and `RobloxProvider` return no email address, so they can't create an account or sign in someone new: `signInWithCallback` fails with `OAuthMissingEmailError`. Link one to the signed-in user with `linkAccount`. After that, it signs that user in.
**One redirect URI per provider, and pass it on.** Give each provider its own callback route and pass the provider that route serves to `signInWithCallback` (or `handleCallback`), with the callback's `iss` parameter when the provider sends one (RFC 9207). A callback whose state was issued for another provider, or whose `iss` is not the provider's configured `issuer`, fails before the code is exchanged. Without it, a hostile or compromised provider you configured can steer a victim's sign-in to an honest provider and have that provider's code sent to its own token endpoint (an IdP mix-up). SSO connections need the same care, more so where tenants bring their own IdP: register each OIDC connection with a `redirectUri` of its own, and pass its id as `providerId`, with `iss`, to `SsoService.handleCallback` or in the body of `POST /sso/callback`.

**A link state links, a sign-in state signs in.** `linkAccount` accepts only a state started with `generateAuthorizationUrl(provider, { linkUserId })` for the same user, and `signInWithCallback` refuses such a state; `handleCallback` with `linkToUserId` needs one too. So a state an attacker started (for a sign-in, or for a link to their own account) can't attach their provider account to a victim's. A store you write must persist `OAuthState.linkUserId`; `/sql` keeps it in `auth_oauth_state_links`.

**Bind the `state` to the browser.** `OAuthService` has no HTTP endpoints, so `begin` and `callback` above are yours to serve: set the `state` in a short-lived `HttpOnly` cookie when you redirect to the provider, and refuse a callback whose `state` is not the one in the cookie. Without it, an attacker can start a sign-in, finish the provider's leg as themselves and have a victim's browser complete the callback, signing the victim in to the attacker's account (login CSRF). The link callback needs the same check. Use a `__Host-` cookie, so a sibling subdomain can't plant one. The SSO endpoints do this for you: `POST /sso-authorizations` sets a pre-login cookie (`<name>_sso_state`, `SameSite=None; Secure`, ten minutes) that `POST /sso/callback` and the SAML ACS require.

**The callback `state` is single-use**. `handleCallback`, `signInWithCallback`, `linkAccount` and the OIDC SSO callback (`SsoService.handleCallback`, `POST /sso/callback`) spend it with `OAuthStateStore.consume`, an atomic get-and-delete, before they exchange the code. A replayed callback fails with `OAuthStateNotFoundError` (an `SsoError` for SSO, `400` over HTTP), whether the first use succeeded or failed, and of two concurrent callbacks carrying the same state only one gets past it. A store you write yourself must implement `consume` as one atomic operation (`DELETE … RETURNING`, a compare-and-swap, Redis `GETDEL`); `/sql`'s store is one `DELETE … RETURNING`. `OAuthStateStoreKV` serializes `consume` within its process only, since a `KeyValueStore` has no get-and-delete: behind several instances sharing one backend, provide a `KeyValueStoreTake` ([`KeyValueStore` stores](./storage.md#keyvaluestore-stores)) or use `/sql`. The SAML `RelayState` is single-use the same way: it lives only on its `AuthnRequest` record, which `SamlReplayStore.consume` spends.

**Every single-use token is spent atomically**. Magic links, password-reset and email-verification tokens, one-time tokens, OIDC authorization codes and consent requests, OIDC refresh tokens (on rotation) and pending second-factor challenges are each spent with their store's `consume`, an atomic get-and-delete, so of concurrent redemptions of one token only one succeeds: one session, one password write, one token set, no forked refresh family. A TOTP code and a backup code are spent with `MultiFactorStore.useTotpCounter` / `useBackupCode`, compare-and-sets that accept each time step and each code once across every challenge and never recreate an enrolment a concurrent `disable` removed. `consume` is a required member of `EmailVerificationStore`, `PasswordResetStore`, `MagicLinkStore`, `OneTimeTokenStore`, `OidcCodeStore`, `OidcTokenStore` and `PendingMultiFactorStore`, and the two spends of `MultiFactorStore`; a store you write must make each one indivisible ([bring your own store](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/byo-stores.md#2-atomicity-what-must-be-a-single-indivisible-operation)). The `KeyValueStore` stores serialize `consume` within their process only, unless a `KeyValueStoreTake` is provided ([`KeyValueStore` stores](./storage.md#keyvaluestore-stores)). `Testing.magicLinkStoreConformance`, `oneTimeTokenStoreConformance`, `oidcCodeStoreConformance` and the email-verification, password-reset, OIDC-token, pending-multi-factor and multi-factor suites each run a concurrent-redemption case.

Account linking on `signInWithCallback`: when a provider identity is new and its email matches an existing user, the account is linked to that user only if the provider reports `email_verified: true` and auto-linking applies to the provider (`autoLinkByVerifiedEmail`, default `true`, or the provider is in `trustedProviders`, which auto-link even with `autoLinkByVerifiedEmail: false`). Every other match (an unverified provider email, auto-linking off for the provider) fails with `EmailInUseError` and changes nothing. When the local email identifier is still unverified, someone may have signed up with the address and a password before its holder did, so the provider's verification is the address's first proof, as in Google One Tap and SSO: the account's password and other credentials are cleared and its sessions revoked, the address is marked verified, and then the provider is linked and the holder's session issued. A provider that does not report the email verified never takes over an address.

## FedCM and Google One Tap

Where the browser has FedCM, its own prompt can replace the redirect: [Signing in with FedCM](fedcm.md) covers offering Google or any other provider that way, being the provider, and which browsers have it.

## Managed users: what SSO and SCIM may reach

An organization manages a user when one of its connections created the user (SSO and SCIM stamp the users they create with `Auth.ManagedUser.PROVISIONED_BY_ATTRIBUTE`), or when the user's primary email is on one of the organization's verified domain claims. `Auth.ManagedUser.isManagedUser(stores, organizationId, user)` answers it; `isManagedBy` is the same rule over data you already hold.

An SSO connection signs in only an address its organization manages: one on the organization's verified domains, or one held by a user the organization provisioned. Anything else fails with `SsoError` before any account is created, proved or signed in, so a tenant's IdP can't assert its way into another tenant's user or the platform admin. A connection registered without an organization is bound to its own `domain` and to the users it created. Domain claims are only as good as their proof, which is DNS or the operator's attestation (`POST /admin/organization-domains`), never a tenant's say-so. An OIDC profile must carry `email_verified: true`; for an IdP that never sends the claim, register the connection with `requireEmailVerified: false` (an explicit `false` is still refused).

An OIDC connection that names both a `userInfoEndpoint` and a `jwksEndpoint` (discovery fills both) sends a `nonce`, and when the IdP returns an `id_token` beside the access token, verifies it in full (signature, `iss`, `aud`, expiry and the `nonce`) before reading userinfo, then refuses a userinfo answer naming another `sub`. A connection without a `userInfoEndpoint` reads the profile from the verified `id_token` alone, as before. Where an `OAuthAccountStore` is provided, SSO also records each OIDC user's `sub` as a link (provider `sso:<connection id>`, no token kept): a linked subject signs in as its user even after the IdP changes its address, and a new subject asserting an address whose user this connection already links to another subject is refused, so an address the IdP reassigns does not hand over the earlier holder's account. Users from before the upgrade are linked on their next sign-in.

A SCIM connection reads every member of its organization but writes only to the users it manages, and claims or unclaims only addresses on the verified domains (`400 invalidValue` otherwise). For any other member only `active` changes (`400 mutability` for the rest), and `active: false` deactivates the membership alone, never the account. The [SCIM guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/scim.md#5-managed-users) has the details.

## Cloudflare Access

An application behind [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) can trust the identity Access signs in at the edge instead of running a sign-in of its own. `CloudflareAccess.CloudflareAccessVerifier` verifies the application token Access forwards: RS256 only, a `kid` naming a key from the team's own key set (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`, never a URL the token names), `iss` equal to the team domain, `aud` containing the application's AUD tag, `exp` required, and `exp` / `nbf` within a clock tolerance (60 s by default). The key set is cached in memory for an hour and refetched early when a token names a `kid` it does not hold (key rotation), at most once every 30 seconds, so a forged `kid` cannot turn each request into a fetch; a failed refresh keeps serving the keys already fetched. Build the layer once per process (a Worker isolate), since it holds that cache.

```typescript
import { Effect, Layer, Option } from "effect";
import { FetchHttpClient } from "effect/http";
import { CloudflareAccess, SessionResolution } from "@thomasfosterau/effect-auth";

const AccessLive = CloudflareAccess.CloudflareAccessVerifier.layer({
  teamDomain: "example-team.cloudflareaccess.com",
  audience: "<the Access application's AUD tag>",
  // Read the browser cookie too, for pages Access does not gate.
  sources: ["header", "cookie"],
}).pipe(Layer.provide(FetchHttpClient.layer));

// Per request: the identity, if any, and the effect-auth user it belongs to.
const viewer = (request: Request) =>
  Effect.gen(function* () {
    const access = yield* CloudflareAccess.CloudflareAccessVerifier;
    const identity = yield* access.verifyRequest(SessionResolution.fromRequest(request));
    if (Option.isNone(identity)) return Option.none();
    const user = yield* CloudflareAccess.findUser(identity.value);
    return Option.map(user, (user) => ({ identity: identity.value, user }));
  });

// Run gated code as that user: `CurrentUser`, `CurrentPrincipal` and
// `CurrentCredential` (a service token is "machine").
// effect.pipe(Effect.provide(CloudflareAccess.userContextLayer(identity, user)))
```

`verifyRequest` answers `Option.none()` when the request carries no token and fails with a `CloudflareAccessError` (its `reason` says which check refused it) when the token is invalid; it never reads an invalid token as anonymous. `sources` defaults to `["header"]`, which Cloudflare recommends since Access adds the header to every request it forwards. Add `"cookie"` when the identity is read on paths Access does not gate, such as an edit control on a page readers also see. The cookie is an ambient credential, so a state-changing request authenticated by it needs a CSRF defence (the trusted-origin check, a `SameSite` cookie), as a session cookie does.

The identity is a `"user"` (with `email`, `subject` = Access's `sub`, `country`, `identityNonce`) or a `"service-token"` (`commonName` = its client id). `findUser` maps a user identity to the owner of a **verified** email identifier with that address, and answers `Option.none()` for a service token, an unknown or unverified address, or a banned or SCIM-deactivated user. It never creates a user or a session and never promotes an unverified address. `userContextLayer(identity, user)` provides the user through `SessionContext.userLayer`; Access issued no effect-auth session, so `CurrentSession` is not provided.

## Email addresses

Every flow that takes an address the user typed (sign-up, sign-in, the email OTP and magic-link sends, password reset, email change and `POST /email-verifications`) reads it through `Normalize.checkEmail` under the `EmailPolicy` reference. Under both policies an address with more or fewer than one `@`, or longer than the policy's cap, is refused with `InvalidInputError` (`400` over HTTP) naming the rule. The default, `"normalize"` (cap 254), then rewrites the address into its comparison form: trimmed, the local part lower-cased and NFC-normalised, the domain punycoded. `"strict"` (cap 100) rewrites nothing but surrounding whitespace and refuses an address whose local part is not `[a-z0-9._+-]` or whose domain is not a dotted `[a-z0-9.-]`, so what the user typed is what is stored and delivered to:

```typescript
import { Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

// Provide it beside (or under) the services; each reads it when its layer is built.
export const StrictEmails = Layer.succeed(Auth.Normalize.EmailPolicy, "strict");
```

Addresses an identity provider asserts (OAuth, SSO, SCIM, Google One Tap, FedCM, Cloudflare Access) and those an admin or an invitation names are normalised under either policy. Don't pair `"strict"` with `NormalizeEmailPlugin`, which rewrites the input before the check.

**Case-sensitive mailboxes.** RFC 5321 lets a mail server treat the local part case-sensitively, so `Ada@example.com` and `ada@example.com` may be different mailboxes. Under `"normalize"`, an address is both compared and delivered to in its lower-cased form, so mail for a mailbox whose name has capitals on such a server is lost without an error. Under `"strict"`, the address is never rewritten: a lower-case address is delivered to exactly as typed, and one with capitals in the local part is refused when it is entered, so the user learns at once instead of never receiving the mail. If your users may have such mailboxes, use `"strict"`. Neither policy stores a mixed-case form beside the comparison key; that would need a new column in every store, and such servers are rare.

## Email verification

```typescript
import { Effect, Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

// Stand-in for your mail client.
declare const sendMail: (message: { to: string; subject: string; html: string }) => Promise<void>;

const emailVerificationStore: typeof Auth.Email.EmailVerificationStore.Service = {
  create: (verification) => Effect.succeed(verification),
  get: (_token) => Effect.succeedNone, // None when unknown
  consume: (_token) => Effect.succeedNone, // atomic get-and-delete
  delete: (_token) => Effect.void,
  deleteByUserId: (_userId) => Effect.void,
  getLatestByUserId: (_userId) => Effect.succeedNone, // the newest by createdAt, for the resend cooldown
};

const EmailVerificationLive = Auth.Email.EmailVerificationService.layer({
  expiresIn: "1 hour", // the default
  sendEmail: (to, token) =>
    Effect.tryPromise({
      try: () =>
        sendMail({
          to,
          subject: "Verify your email",
          html: `Verify: https://example.com/verify?token=${token}`,
        }),
      catch: (cause) =>
        new Auth.Errors.EmailVerificationError({ message: "Failed to send email", cause }),
    }),
}).pipe(
  Layer.provide(
    Layer.mergeAll(
      Layer.succeed(Auth.Email.EmailVerificationStore)(emailVerificationStore),
      Auth.Hooks.Hooks.Default,
    ),
  ),
);

// Tokens are single-use and stored as SHA-256 digests.
const sendVerification = (userId: string, email: string) =>
  Effect.gen(function* () {
    const service = yield* Auth.Email.EmailVerificationService;
    return yield* service.createVerification(userId, email);
  });

const verifyEmail = (token: string) =>
  Effect.gen(function* () {
    const service = yield* Auth.Email.EmailVerificationService;
    const result = yield* service.verifyToken(token);
    return result.verified ? result.userId : undefined;
  });

export { EmailVerificationLive, sendVerification, verifyEmail };
```

A link is valid for an hour by default (`expiresIn`; it was 24 hours before). To verify with a one-time code instead, build `AuthLifecycleService.layer({ verification: "code" })` beside an `EmailOtpService`: sign-up and the sign-in resend then send a code (purpose `"email-verification"`, with the OTP's cooldown, per-recipient cap and per-address guess budget), and `verifyEmailCode({ email, code, requesterId? })` redeems it, running the same first proof and sign-in as `verifyEmail`. Pass `requesterId`, the user of the session the code was entered in, to bind the code to that session: in another user's session it is refused as a wrong code and stays usable. `POST /email-verifications/redemptions` takes `{ email, code }` for it and passes the caller's session when there is one; resend a code with `POST /otp-challenges` (`channel: "email"`, `purpose: "email-verification"`). The layer dies with `AuthLifecycleConfigError` when the service its mode needs is missing.

To refuse a sign-in until the address is verified, set `requireEmailVerification: true` on `EmailPasswordService.layer`, and only there: `AuthLifecycleService` follows it, sending the verification at sign-up, and its layer dies with `AuthLifecycleConfigError` when its own (deprecated) copy of the setting disagrees.

`resendVerification` (the resend `POST /email-verifications` and the `AuthLifecycleService` sign-in and sign-up flows use) waits out `resendCooldown`, 60 s by default from the user's newest token, as the OTPs and the magic link do; `0` turns it off. Inside it, the call fails with `ResendTooSoonError` and the outstanding link stays usable. The HTTP tier and `AuthLifecycleService` answer such a resend as they answer any other, so the refusal never tells an unverified account from an unknown address. A custom `EmailVerificationStore` implements `getLatestByUserId`, which the cooldown reads: the user's verification with the greatest `createdAt`, or `null`.

The first proof of an unverified address (`AuthLifecycleService.verifyEmail`, a magic link, an email OTP, an invitation token, or a provider-verified email through OAuth, Google One Tap, FedCM or SSO) hands the account to whoever proved it, since anyone could have signed up with the address first: the password is cleared, the account's phone numbers are removed, verified ones too, its linked OAuth accounts, passkeys, API keys, multi-factor enrolment, trusted devices, the access and refresh tokens the OIDC provider issued it (`OidcTokenStore`) and the consents it gave OIDC clients (`OidcConsentStore`) are deleted (each through its store, when the layer's context provides it), and its sessions are revoked. A verified phone number goes too: until the address is proven, whoever verified it may be the squatter. JWTs already issued (`Jwt`) can't be revoked and expire on their own. The prover enrols their own. An address already verified keeps everything.

**The page at the link sends `Referrer-Policy: no-referrer`.** A verification, password-reset, magic-link, email-change, account-deletion or invitation link carries its token in the URL of a page your app serves. Send `Referrer-Policy: no-referrer` on that page, as the HTTP tier does on the endpoints that redeem the token, so no script, image or outbound link on it receives the token in a `Referer` ([HTTP API](./http-api.md)).

## Delivery

Any [effect-connect](https://github.com/thomasfosterau/effect-connect) provider backs `EmailSender` / `SmsSender` through `EmailSender.layerConnect` / `SmsSender.layerConnect` (or implement either seam yourself), and `emailCallbacks` / `smsCallbacks` derive every feature's send callback from it. Each derived callback awaits its send. A flow that hides whether an account exists hands its send to the host's `DeliveryScheduler` instead, whichever callback it was given. In that flow only a known address gets a message, so an inline send would answer that address later than an unknown one, and answer a vendor failure with an error the unknown address never sees.

```ts
import { Layer, Redacted } from "effect";
import { FetchHttpClient } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Resend from "@thomasfosterau/effect-connect-resend";
import * as Twilio from "@thomasfosterau/effect-connect-twilio";

// `render` (optional) turns a purpose and its params into your own templates.
const Email = Auth.Delivery.EmailSender.layerConnect({
  from: { email: "noreply@example.com", name: "App" },
}).pipe(Layer.provide(Resend.layer({ apiKey: Redacted.make("re_…") })));
const Sms = Auth.Delivery.SmsSender.layerConnect().pipe(
  Layer.provide(
    Twilio.layer({ accountSid: "AC…", authToken: Redacted.make("…"), from: "+61400000000" }),
  ),
);
const Delivery = Layer.mergeAll(Email, Sms).pipe(Layer.provide(FetchHttpClient.layer));
```

**Build links from a configured origin.** The password-reset, magic-link, verification, email-change and invitation callbacks receive a token, not a URL: your `render` function or template builds the link. Take its origin from your configuration (`https://app.example.com/reset-password?token=…`), never from the request's `Host` or `X-Forwarded-Host` header. Those are the caller's to set, so a forged one would mail the real owner a working token on a link to the attacker's site (password-reset poisoning).

| Flow                                                                      | Send                  | Why                                                                                                                                                                                                                                   |
| ------------------------------------------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sign-up: verification email and existing-account notice                   | off the response path | Under `antiEnumeration` a fresh address gets the verification email and a held one the notice (or nothing), so neither answer may wait on the vendor. The send is advisory: a lost one is resent through `POST /email-verifications`. |
| Magic link with `disableSignUp`                                           | off the response path | Only a known address gets the link.                                                                                                                                                                                                   |
| Email OTP `sign-in` with `disableSignUp`, and `forget-password`           | off the response path | Only a known address gets the code.                                                                                                                                                                                                   |
| Phone OTP `sign-in` with `disableSignUp`                                  | off the response path | Only a known number gets the code.                                                                                                                                                                                                    |
| Password reset request                                                    | off the response path | Only a known address gets the link.                                                                                                                                                                                                   |
| Magic link and OTP sign-in with sign-up enabled, OTP `email-verification` | inline                | Every address gets the message, and the user is waiting on it: a failed send is answered, not dropped.                                                                                                                                |
| Verification resend (`POST /email-verifications`)                         | off the response path | Only an unverified account gets the message.                                                                                                                                                                                          |
| Verification email sent directly (`createVerification`)                   | inline                | No account is being hidden.                                                                                                                                                                                                           |
| Change email, delete account, second-factor OTP, organization invitations | inline                | The caller is signed in; nothing is hidden.                                                                                                                                                                                           |

A send off the response path never fails the request. Its failure is logged, counted on `effect_auth_delivery_sends_total` (by purpose and outcome) and passed to the `afterDeliveryFailure` hook, which `AuditPlugin` logs as `auth.deliveryFailure`. The message's parameters (its token or code) are in none of them.

Without a `DeliveryScheduler`, those sends run on a detached fiber, which a long-lived server runs to completion but cannot await when it shuts down. On a long-lived server, provide `DeliveryScheduler.layer()` beside the services: the sends still run off the response path, and closing the layer waits for the ones in flight (10 seconds by default, `shutdownTimeout` to change it), then interrupts the rest. Workers can drop a detached fiber once the response is returned, so on Workers provide `DeliveryScheduler.waitUntil` per request:

```ts
import { Effect } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

// `ctx` is the Worker's ExecutionContext; the scheduler is read per call, so
// providing it per request is enough even when the services are built once.
declare const ctx: { waitUntil(promise: Promise<unknown>): void };
declare const handle: Effect.Effect<Response>;

const response = handle.pipe(
  Effect.provide(
    Auth.DeliveryScheduler.DeliveryScheduler.waitUntil((promise) => ctx.waitUntil(promise)),
  ),
);
```

Detaching does not make the two sign-up answers identical: the fresh branch still writes a verification record that the duplicate branch does not.

**No-op transports.** `EmailSender.logging` and `SmsSender.logging` send nothing and log each message's recipient and purpose. They are for development only, and you opt into them explicitly. Behind them, every flow that waits on a message (magic link, OTP, password reset) is a lockout. The sign-up verification email tolerates being dropped only while verification is advisory, that is, while `requireEmailVerification` does not gate sign-in. effect-connect-resend's `layerConfig` fails at boot when its key is missing rather than falling back to one.
