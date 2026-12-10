---
"@thomasfosterau/effect-auth": minor
---

A device session may now create an API key when its device grant carries the new `API_KEY_CREATE_SCOPE` (`"api-keys:create"`), so a CLI can sign in through the device grant and trade its session for a key. The client must be registered for the scope and the user sees it before approving. Updating a key still takes an interactive session, and every other machine session is still refused. `mayCreateApiKey(session)` reads the grant.
