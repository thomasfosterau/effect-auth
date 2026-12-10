---
"@thomasfosterau/effect-auth": minor
---

Add smartcard (PIV/CAC) sign-in with an X.509 client certificate forwarded by the TLS-terminating proxy (`./ClientCertificate`, `./ClientCertificateStore`):

- `ClientCertificateVerifier` validates the forwarded chain to configured trust anchors on any runtime (Workers included): signatures under the crypto profile's algorithms, validity, basic constraints and path length, key usage, extended key usage, accepted certificate policies, and revocation through an offline CRL set (static or loaded per verification, with an optional grace period) or the application's own check. It refuses what it cannot judge: name constraints, other unread critical extensions, indirect and reason-partitioned CRLs, RSASSA-PSS and SHA-1. The header is believed only with the proxy's shared secret (`forwarded.proxySecret`) or an explicit `forwarded.trustNetwork`; nginx and AWS ALB PEM headers and Envoy's `x-forwarded-client-cert` are read.
- `ClientCertificateSignInService` maps a certificate to a user by a stored binding (fingerprint, FASC-N, card UUID or UPN, in `ClientCertificateStore`) or a verified email identifier, fires `beforeAuthenticate` with the new `"client-certificate"` method, and signs in through the second-factor gate (`satisfiesSecondFactor` for PIV Authentication keys). `enroll` binds a card as a credential enrolment (verified account, no impersonation, recent session).
- `POST /sessions` takes a `client-certificate` credential (`404` unless the service is mounted, one `401` for any refusal), and the browser client has `signInClientCertificate`.
- A `phishingResistantOnly` account may now sign in or step up with a smartcard as well as a passkey; the first proof of an address and user deletion remove the account's certificate bindings; `AccountLockoutPlugin` exempts certificate attempts, as it does passkeys. `Testing.memoryClientCertificateStore` and `Testing.clientCertificateStoreConformance` cover the store.
