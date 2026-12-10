---
"@thomasfosterau/effect-auth": minor
---

An email change is confirmed only by the account that asked for it. `AccountManagementService.confirmEmailChange` takes the requester's user id beside the token (breaking) and refuses a token another account asked for as it refuses an unknown one, keeping the token. `POST /email-changes/redemptions` now needs the requester's session (`401` without one), so the holder of the new address, or a mail scanner following the link, can no longer attach it, verified, to someone else's account.
