---
"@thomasfosterau/effect-auth": patch
---

SSO, SCIM and just-in-time membership now read an email address's domain through one parser, `Normalize.emailDomain`, and refuse an address that is not one plain addr-spec (`Normalize.isEmailAddress`). An IdP could assert `x@victim.test@own.test`, pass the managed-user check on its own domain and be given a just-in-time membership in the organization holding `victim.test`.
