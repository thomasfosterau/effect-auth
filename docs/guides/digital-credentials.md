# Wallet credentials

A user can prove who they are with a credential an authority issued to their phone's wallet: a mobile driving licence, or a national identity card. The page asks through the browser's [Digital Credentials API](https://www.w3.org/TR/digital-credentials/), the user picks a credential and approves what it shows, and the server verifies it.

| Format                                                                                  | Carries                                               | Protocols                                  |
| --------------------------------------------------------------------------------------- | ----------------------------------------------------- | ------------------------------------------ |
| ISO mdoc (ISO 18013-5)                                                                  | Mobile driving licences (mDL) and other ISO documents | OpenID4VP and ISO 18013-7 (`org-iso-mdoc`) |
| [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) (`dc+sd-jwt`) | European identity wallets and others                  | OpenID4VP                                  |

This library verifies credentials. It does not issue them.

## Configure it

```ts
import { Effect, Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";
import { MDL_DOCTYPE, MDL_NAMESPACE } from "@thomasfosterau/effect-auth/DigitalCredentials";

declare const licenceRoot: string; // PEM
declare const identityRoot: string; // PEM

const VerifierLive = Auth.DigitalCredentials.DigitalCredentialVerifier.layer({
  origins: ["https://app.example"],
  formats: [
    Auth.DigitalCredentials.mdoc({
      issuers: [{ id: "utopia-dmv", certificates: [licenceRoot] }],
      revocation: "none",
    }),
    Auth.DigitalCredentials.sdJwtVc({
      issuers: [
        { id: "utopia-id", issuer: "https://id.utopia.example", certificates: [identityRoot] },
      ],
      revocation: "none",
    }),
  ],
  requests: {
    identity: {
      credentials: [
        Auth.DigitalCredentials.mdocCredential({
          id: "mdl",
          doctype: MDL_DOCTYPE,
          claims: [
            [MDL_NAMESPACE, "document_number"],
            { path: [MDL_NAMESPACE, "age_over_18"], values: [true] },
          ],
          account: { subject: [[MDL_NAMESPACE, "document_number"]] },
        }),
        Auth.DigitalCredentials.sdJwtVcCredential({
          id: "pid",
          types: ["https://id.utopia.example/identity"],
          claims: [["personal_number"]],
          account: { subject: [["personal_number"]] },
        }),
      ],
    },
  },
}).pipe(
  Layer.provide(
    Layer.succeed(
      Auth.OidcProvider.OidcJwtReplayStore,
      Auth.OidcProvider.memoryOidcJwtReplayStore(),
    ),
  ),
);

const WalletLive = Auth.DigitalCredentials.WalletSignInService.layer({
  onVerified: ({ userId, issuerId, validUntil }) =>
    Effect.logInfo("wallet credential verified", { userId, issuerId, validUntil }),
}).pipe(Layer.provide(VerifierLive));
```

`WalletSignInService` also needs the `SessionService`, `UserStore`, `OAuthAccountStore`, `Hooks` and `RootSecret` your app already has. Provide it among the `services` of `Http.make` and its endpoints answer; without it they are `404`.

The replay store is what makes each answer good once. Outside a single process, keep it in your database.

### Requests

A client names a request (`"identity"`) and never its claims, so a page can't ask for more than you configured. The wallet answers with one of the listed credentials. Ask only for what you use: each claim is shown to the user for approval, and `age_over_18` tells you what you need without a birth date.

`values` lists the answers you accept. `account.subject` names the claims that identify the holder and find the account.

## The trust list

A credential is worth as much as the issuers you trust, so there is no default list. A credential from any other issuer is refused with `untrusted`.

- **Get the roots from the authority**, over a channel you trust. For driving licences, [AAMVA](https://aamva.org/identity/mobile-driver-license-digital-trust-service/relying-parties) in North America and [Austroads](https://dts.austroads.gov.au/) in Australia each publish a list of the authorities they have checked. This library reads certificates, not those lists, so extract the roots you want. Check a root's fingerprint before you add it.
- **`id` is your own name for the issuer**, and account links are kept under it. Choose one that will last: a changed `id` orphans every link made under the old one.
- **A root vouches for everything it certifies.** Two authorities under one root are one issuer to this library, so two holders with the same document number would be one person. Trust the narrowest certificate that covers the issuer you mean, or add a claim that separates them (`issuing_authority`) to `account.subject`.
- **Roll a root over by listing both** the old and the new certificate in one entry, until the credentials signed under the old one have expired.
- **An SD-JWT VC issuer without certificates** can be trusted by its keys: give `issuer` and `jwks` instead of `certificates`. Keys are never fetched from an address a credential names.

### Revocation

`revocation` has no default. `"none"` accepts a credential until it expires. To check, give two functions:

```ts
revocation: {
  // The issuer's signing certificate, usually against the authority's CRL.
  certificate: ({ issuerId, serialNumber }) => lookUpCertificate(issuerId, serialNumber),
  // The status reference the issuer signed into the credential, such as a status list entry.
  credential: ({ issuerId, status }) => lookUpStatus(issuerId, status),
},
```

Each answers `"good"`, `"revoked"` or `"unknown"`, and only `"good"` passes. A credential that states no status is not put to `credential`.

Looking up a status list tells its host that you saw a credential from it. Fetch whole lists on a schedule rather than one for each sign-in.

## Sign in with it

A user links a credential first, from a recent session, on an account with a verified address. Signing in with one that is not linked fails.

```ts
import { createAuthClient } from "@thomasfosterau/effect-auth/client";

const client = createAuthClient({ baseUrl: "/api/auth" });

if (client.digitalCredentials.isSupported()) {
  await client.digitalCredentials.link({ request: "identity" });
  // Later, signed out:
  await client.digitalCredentials.signIn({ request: "identity" });
}
```

Call these from a click: browsers show the wallet only after a user gesture. A browser without the API, or a prompt that ends with nothing, rejects with a `WalletError`.

- **An enrolled second factor is still asked for.** A credential proves who was issued it and that their device is present, but not that the wallet checked a PIN or face. `satisfiesSecondFactor: true` skips it, for wallets you know to do so.
- **A sign-in fails one way.** Over HTTP every refusal is the same `401`; the reason goes to the log.
- **`mapping: ["link", "email"]`** also finds an account by a verified email address, when the policy names the claim (`account.email`). It trusts every issuer on your list to have checked the address.
- **It does not count as phishing-resistant**, so an account marked `phishingResistantOnly` can't sign in with one.
- **A renewed credential may have a new document number**, as many driving licences do. Prefer a personal number where there is one. Otherwise the user links the new credential with another sign-in method.

Links are kept in the `OAuthAccountStore` under the provider `wallet:<issuer id>`, so `GET /oauth-accounts` lists them too, and deleting the user deletes them. When you rotate the root secret, keep the old one among the previous secrets for as long as links made under it should work: they are found by it and are not rewritten.

## Step-up

`ReauthenticationService` takes a linked credential as proof, so `client.digitalCredentials.reauthenticate({ request: "identity" })` opens the changes that need a recent sign-in. The session's `authenticationMethods` becomes `["digital-credential"]`, which a policy can read.

For your own OIDC clients, give the method an `acr` in the provider's `assurance`, and a sign-in or step-up with a wallet raises it.

To verify a credential for a reason of your own, such as age at a checkout, use `DigitalCredentialVerifier` directly: `begin(request, { purpose: "checkout" })`, then `complete(state, response, { purpose: "checkout" })`. It answers the claims and stores nothing.

## What is stored

A link holds the issuer's `id` and a keyed digest of the subject claims, never a claim. The claims reach your code in one place, `onVerified`, and only those the request marks `retain: true`. A wallet showing an mdoc request tells the user which claims you mean to keep, so mark each one you store.

## Limits

- **Body size.** `Http.make` refuses a body over 64 KiB, and a portrait does not fit. Raise `maxBodySize` if you ask for one.
- **Requests are unsigned.** The browser tells the wallet your origin, and the answer is bound to it. A wallet that shows only requests signed by a registered verifier will not answer.
- **P-256.** The protocols encrypt the answer to a P-256 key, so the verifier refuses to build under the `cnsa2` [crypto profile](crypto-profiles.md).
- **Device signatures only.** An mdoc that authenticates its device with a MAC is refused.
