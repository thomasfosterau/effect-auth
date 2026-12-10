---
"@thomasfosterau/effect-auth": minor
---

SCIM `createUser` (`POST /Users`) now adopts an account that signed up itself with an address on one of the organization's verified domains and never verified it, instead of answering `409 uniqueness`. It runs the address's first proof (password, other credentials and sessions removed, address verified), then writes the IdP's profile, stamps the account as provisioned and adds it to the organization. Adoption needs an `EmailPasswordStore` in the `ScimService`'s context; without one the answer stays `409`. An address the holder verified is still a conflict.
