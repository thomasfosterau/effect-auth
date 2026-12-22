---
"@thomasfosterau/effect-auth": minor
---

Add `Auth.Domain` (`./Domain`): users, organizations, memberships, API keys and policies as [effect-domain](https://github.com/thomasfosterau/effect-domain) aggregates. `Domain.layer` provides `UserStore`, `UserServiceStore`, `ApiKeyStore`, `OrganizationStore` and `PolicyStore` over any backend that fills effect-domain's `Transaction`, `Outbox` and `Repository` ports and the new `Domain.Records`, and `Testing.memoryDomain()` is an in-memory one. `Domain.OwnedMaterial` is owned access as a trait other libraries' types can include. The core now depends on `@thomasfosterau/effect-domain`; existing stores are unchanged.
