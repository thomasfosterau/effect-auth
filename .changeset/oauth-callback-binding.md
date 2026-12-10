---
"@thomasfosterau/effect-auth": minor
---

**Breaking:** an OAuth link now needs a link state. Start it with `OAuthService.generateAuthorizationUrl(provider, { linkUserId })`: `linkAccount` accepts only a state started for the same user, `handleCallback`'s `linkToUserId` needs one too, and `signInWithCallback` refuses one, so a state someone else started can't attach their provider account to yours. `OAuthState` gains `linkUserId`, which a custom `OAuthStateStore` must persist; `./sql` keeps it in a new `auth_oauth_state_links` table (run `migrate`), which `purgeExpired` sweeps with the states.

`signInWithCallback` and `handleCallback` take the provider whose redirect URI the callback arrived on and the callback's RFC 9207 `iss` (`CallbackBinding`), and `linkAccount` takes `iss`: a callback whose state belongs to another provider, or whose `iss` is not the provider's `issuer`, fails before the code is exchanged, which stops an IdP mix-up. Give each provider its own redirect URI and pass it.
