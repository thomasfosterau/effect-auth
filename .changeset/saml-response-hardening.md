---
"@thomasfosterau/effect-auth": minor
---

Harden SAML response checks. `./saml`'s verifier now refuses, before node-saml parses anything, a `SAMLResponse` that is not well-formed XML, nests elements more than 64 deep, carries a `DOCTYPE` or uses an entity other than the five predefined ones: node-saml's parser recovers from each error in superlinear time, so a malformed 48 KB body blocked the event loop for seconds on the unauthenticated ACS. It also now requires a bearer `SubjectConfirmation` with a `Recipient` and a `NotOnOrAfter`, and a `Destination` on the `Response`, where it used to check them only when present; an IdP that omits them is refused. An email attribute naming more than one address is refused rather than returned as an array, and a non-text one is ignored rather than a defect.

`SsoService` keys its `SamlReplayStore` records with the new `samlReplayKey` (an `AuthnRequest` by its connection, an `Assertion` by its verified issuer), so a response naming a spent assertion's id, or another connection's request, as its `InResponseTo` can no longer delete that record. Records written before the upgrade are not found under the new keys: SAML sign-ins started in the few minutes before the deploy must be restarted.
