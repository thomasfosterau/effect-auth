# Security

effect-auth is pre-1.0 and **not production-ready**. Only the latest published `0.x` of each package receives fixes.

## Reporting a vulnerability

Don't open a public issue. Email me@thomasfoster.au with what an attacker can do, the affected packages and versions, and a reproduction. Expect a first response within 48 hours. Fixes are developed privately and released before disclosure.

## The security model

What the library guarantees, and what it leaves to the application, is in [ARCHITECTURE.md → Security Considerations](ARCHITECTURE.md#security-considerations).

### The session cookie cache is an authorization bound

`cookie.cache` serves a request from a signed snapshot of the session and user, without reading the store, for up to `maxAge` (default 5 minutes). Within that window a revoked session keeps working on the device holding the cookie, and a changed user is served as it was. A user holding a server-only attribute (`UserServiceConfig.serverOnlyAttributes`, default `["role"]`) is never snapshotted, so a demoted admin's `role` always comes from the store. Keep `maxAge` short.

To invalidate every cache cookie at once, change `cookie.cache.version` and revoke the affected sessions (a valid session is simply re-cached). Without `cookie.cache.encrypt: true` the cookie is signed, not encrypted, so the browser can read what it carries.

### The CSRF check reads Fetch Metadata first

`Http.make` checks every write (any method but `GET`, `HEAD` and `OPTIONS`) before decoding it, and refuses it with `403`. A browser's `Sec-Fetch-Site` decides first: `same-origin` passes, `same-site` and `cross-site` pass only with an `Origin` that is the request's own or in `trustedOrigins`, and `none` or any other value is refused. Without it (an older browser, a non-browser caller), `Origin` must be the request's own or listed, then the `Referer`'s origin. A request with none of the three passes only when it carries no session cookie: curl and bearer or API-key callers send none. A server-side caller that forwards a browser's session cookie must forward its `Origin` or `Sec-Fetch-Site` with it, as `RemoteSession` and the SvelteKit actions do. The JSON:API routes also answer `415` to the content types a cross-site form can send (`text/plain`, `application/x-www-form-urlencoded`, `multipart/form-data`, with or without parameters). The OAuth token and revocation endpoints, dynamic registration and the SAML ACS are exempt, since cross-site callers post to them by design and each carries its own proof.

To roll the Fetch Metadata check out, set `csrf: { fetchMetadata: "report" }`: each request it would refuse is logged as a warning (`CSRF check (report mode)`, with the reason) and only the `Origin` / `Referer` check is applied, under which a request with no origin signal passes. Switch back to the default, `"enforce"`, once the log is quiet.

### A double-submitted OIDC refresh signs the client out

The OIDC provider rotates refresh tokens and treats any second use of one as reuse (RFC 6819 §5.2.2.3): it revokes the whole token family, every access token with it, and answers `invalid_grant`. That includes two requests that present the same token at once: both are refused, and the tokens the faster one was about to receive go with the family, so timing never decides whether a stolen token's family survives. A client that retries a refresh or sends it from two tabs therefore loses its tokens and must sign in again. Clients should serialize their refreshes.

### JWTs are not revocable; sessions are

A JWT from `POST /tokens` (`JwtService`) is valid until its `exp`, whatever happens to the session it was issued from: there is no deny list ([ADR-0011](adr/0011-jwt-design.md)). Signing out, a ban or a password reset stops new tokens, not the ones already issued. Keep `expiresIn` short (default 15 minutes), and have a service that must see a revocation at once validate the session instead.

### OWASP cheat sheets

A review against the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) (December 2026) found the authentication, session, password storage, multi-factor, forgot-password, OAuth and SAML sheets covered in full or in part by the library's defaults. Two areas are open: transaction authorization (no public guard yet that demands a fresh second factor for one sensitive action) and cookie-theft mitigation (sessions are not bound to the device that created them). Where a sheet's advice is the application's job (security headers, CORS, link origins, session lifetimes) or a deliberate departure (anti-enumeration, OAuth account linking by verified email, JWT revocation), the docs say so: [ARCHITECTURE.md → What the library provides, and what the application must](ARCHITECTURE.md#what-the-library-provides-and-what-the-application-must), [DESIGN.md → D14](DESIGN.md#d14-anti-enumeration-by-default), [ADR-0007](adr/0007-account-linking-policy.md) and [Choosing session lifetimes](guides/getting-started.md#choosing-session-lifetimes).

Post-quantum: every secret the library keeps is protected by 256-bit symmetric primitives, and it does no public-key encryption, so nothing it stores can be recorded now and decrypted later. Signatures are the exposure. Passkeys offer ML-DSA first where the runtime verifies it; JWTs, `id_token`s and third-party tokens stay classical until their verifiers and `effect/jose` support ML-DSA. Run on Node 24 or later for ML-DSA passkeys and hybrid post-quantum TLS ([ADR-0026](adr/0026-post-quantum-and-crypto-agility.md)).

### Rotating the root secret and the JWT signing key

`AUTH_SECRET` keys the OTP and backup-code pepper, the optional password pepper, the PKCE verifier and the sealers for TOTP secrets, OAuth provider tokens, SSO client secrets and JWT private keys. To rotate it without locking anyone out:

1. Generate a new secret (`openssl rand -hex 32`). Set it as `AUTH_SECRET` and move the old one to `AUTH_SECRET_PREVIOUS` (newest first, comma-separated; `RootSecret.layer(secret, { previous })` in code). Everything is sealed, signed and peppered under the new secret from then on; values written under a listed previous secret keep opening and matching.
2. Keep the old secret listed while anything written under it matters. OTPs, magic-link codes and second-factor challenges expire within minutes. OAuth provider tokens are resealed whenever they are written again (each refresh), and an SSO connection's client secret when the connection is updated. A password hash peppered with `Password.pepperedHasher` is re-peppered on its user's next sign-in ([Peppering](guides/argon2.md#peppering)). A TOTP secret is resealed under the new secret the first time its user signs in with a TOTP code. Backup codes are stored only as digests, so they cannot be re-peppered: they stay under the old secret until the user regenerates them, and a user who never signs in again keeps their TOTP secret under it too; an OAuth sign-in already in flight when you rotate fails its PKCE check and has to start again.
3. Drop the old secret from `AUTH_SECRET_PREVIOUS` once you accept that what remains under it stops working.

A leaked secret is the other case: rotate without listing it, and accept that the TOTP enrolments, backup codes and sealed tokens under it are lost (users re-enrol; OAuth links sign in again).

The JWT signing key rotates on its own: `JwtService.rotateKey` stores a new key, which signs from then on, and retires the active one. A retired key stays in the JWKS and keeps verifying until the last token it signed has expired (`retiredAt` plus `expiresIn` and the clock-skew leeway), then drops out. A verifier caching the JWKS refetches on an unknown `kid` (`RemoteJwksVerifier` does), so tokens from the new key verify at once. A custom `JwtKeyStore` implements `retire` and answers `getActive` with the newest key that is not retired. To withdraw a compromised key at once, delete it from the store: every token it signed stops verifying.

### Keeping signing keys in a KMS or HSM

By default `JwtService` keeps its key pairs in the `JwtKeyStore`, sealed at rest under the root secret, and opens a private key in the process to sign. Where policy wants signing keys to stay inside a KMS or HSM (SP 800-53 SC-12, most accreditations), implement `Signer.Signer` over it and build the service with `JwtService.layerWithSigner(config)` instead of `JwtService.layer(config)`. Access tokens and the OIDC provider's `id_token`s then sign through it, and the library sees only key ids, public keys and signatures; `JwtKeyStore`, `algorithm` and `encryptPrivateKey` are not used.

A signer answers four things: the active key, every key that may still verify (with `retiredAt` on a retired one, which drops out of the JWKS once its tokens have expired), a signature over a JWS signing input, and a rotation. Return ECDSA signatures as JWS carries them (`r || s`); most KMS APIs answer DER, which `Signer.ecdsaDerToJose` converts. For AWS KMS, with an `ECC_NIST_P384` key:

```ts
import { KMSClient, SignCommand } from "@aws-sdk/client-kms";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { Signer } from "@thomasfosterau/effect-auth";

const kms = new KMSClient({});
const key: Signer.SignerKey = {
  id: "jwt-2026-12",
  algorithm: "ES384",
  publicKey: publicJwkOfTheKmsKey,
};

const kmsSigner = Layer.succeed(
  Signer.Signer,
  Signer.Signer.of({
    activeKey: Effect.succeed(key),
    keys: Effect.succeed([key]),
    sign: (keyId, data) =>
      Effect.tryPromise({
        try: () =>
          kms.send(
            new SignCommand({
              KeyId: kmsKeyArnFor(keyId),
              Message: data,
              MessageType: "RAW",
              SigningAlgorithm: "ECDSA_SHA_384",
            }),
          ),
        catch: (cause) => new Signer.SignerError({ message: "KMS signing failed", cause }),
      }).pipe(Effect.flatMap((out) => Signer.ecdsaDerToJose(out.Signature!, "ES384"))),
    rotate: Effect.fail(
      new Signer.SignerError({ message: "Rotate the key in KMS, then list it here" }),
    ),
  }),
);
```

The root secret can come from a KMS or secret manager too: `RootSecret.layerEffect(fetchSecret)` runs the fetch once when the layer is built, with the same strength checks and `previous` list as `RootSecret.layer`. To keep the root secret itself out of the process, provide `RootSecret` directly with a `key(purpose)` the KMS derives; only the per-purpose keys are used.

## Supply chain

- pnpm holds new versions for 24 hours (`minimumReleaseAge`), runs dependency build scripts only for `allowBuilds`, and installs from a strict catalog with a frozen lockfile (pnpm's default in CI; the release jobs also pass `--frozen-lockfile`). CI runs `pnpm audit --audit-level high`.
- The core has two runtime dependencies, `@thomasfosterau/effect-connect` (the email and SMS contracts, [ADR-0025](adr/0025-delivery-through-effect-connect.md)) and `@thomasfosterau/effect-domain` (the aggregates, [ADR-0029](adr/0029-aggregates-on-effect-domain.md); it brings `@thomasfosterau/effect-ext`), beside its `effect` peer; its optional peers are reached only from `/http`, `/saml` and `/bcrypt`. Like the other first-party packages, they skip pnpm's 24-hour release-age delay, so a security fix in one can land the same day; Dependabot still applies its cooldown. Database, framework and native dependencies live in separate packages as peers.
- Workflows default to `permissions: {}`, never persist checkout credentials, pin actions to full commit SHAs, and pin the CI and devcontainer images by digest and the Pages theme by commit (`vp run check:pins` fails on a lost digest). CI runs zizmor over the workflows. CI holds no secrets, so Dependabot PRs run it safely.
- Publishing is npm trusted publishing (OIDC), done by `vp pm publish` (pnpm) with provenance from the protected `release` environment; there is no `NPM_TOKEN`. A job without `id-token` installs (with `--ignore-scripts`), builds and packs, and only the merge of the version PR may publish. The publish job waits for the owner's approval, checks each tarball against the digests the build job recorded and against the manifest's names and versions, and publishes from outside the artifact with scripts and pnpmfiles off, with no install, build or cache ([PUBLISHING.md](PUBLISHING.md)). It doesn't stop a dependency that runs during the build from changing what is packed; the digests only stop the artifact changing after the build.
