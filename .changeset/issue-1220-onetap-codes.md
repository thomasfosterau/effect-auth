---
"@thomasfosterau/effect-auth": minor
---

`GoogleOneTapError` now carries a stable per-failure `code` (`ONE_TAP_TOKEN_INVALID`, `ONE_TAP_NONCE_UNKNOWN`, `ONE_TAP_NONCE_EXPIRED`, `ONE_TAP_ACCOUNT_UNAVAILABLE`, `ONE_TAP_EMAIL_IN_USE`) instead of only the generic `GOOGLE_ONE_TAP_ERROR`, with matching entries in the default message catalogue. The HTTP tier already forwards `code` on the 401. Breaking for callers that construct or pattern-match `GoogleOneTapError` without `code`.
