---
"@thomasfosterau/effect-auth": minor
---

`AccountManagementService.requestEmailChange` no longer tells a taken address from a free one: it writes the same token either way, sends the confirmation off the response path through the `DeliveryScheduler`, and caps requests per new address (`recipientSendLimit`, default 5 an hour, `RateLimitError` past it). The layer now needs a `RateLimitStore`. The `AuthLifecycleService` existing-account notice is capped per address the same way (`AuthLifecycleConfig.recipientSendLimit`); a capped sign-up is answered as any other with the notice unsent.
