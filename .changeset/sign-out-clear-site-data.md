---
"@thomasfosterau/effect-auth": minor
---

Signing out over HTTP (`DELETE /sessions/current`, or `DELETE /sessions/:id` naming the caller's own session) now answers `Clear-Site-Data: "cache", "cookies", "storage"`, so cached pages and client storage do not outlive the session on a shared device. `Http.make`'s new `signOutClearSiteData` option narrows the list or turns it off (`false`); under `multiSession`, `"cookies"` is never sent, so the device's other accounts stay signed in. The exported group layers read the `SignOutClearSiteData` reference (default `DEFAULT_SIGN_OUT_CLEAR_SITE_DATA`).

The endpoints that redeem a token from an emailed link (magic-link sign-in, email verification, password reset, email change, account deletion and invitation answers) now answer `Referrer-Policy: no-referrer`.
