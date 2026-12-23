---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
---

The last notes of the security audit are fixed.

- **Device-bound sessions are rate limited by default**: `POST /device-bound-sessions` and `POST /device-bound-sessions/refresh` share 300 requests a minute for each address.
- **A cached session is held to `deviceBoundSessions.required`**: a snapshot of a session that was never bound stops working when the registration window ends, not at the cache's `maxAge`. Binding a session clears its snapshot from the browser.
- **`tokenExchangePolicy` can refuse a DPoP-bound token presented without its key**: the context holds `subjectBound` and `subjectKeyProved`.
- **Remote key sets are capped at 1,000 URLs** for each service, dropping the least recently used, so URLs that tenants and registered clients choose cannot grow memory without end.
- **Read scopes no longer fail the query** where `readScopeWhere` compares a boolean on SQLite, or where it or drizzle's `readScopeFilter` compares an `INTEGER` column on PostgreSQL with a fraction or a number past 32 bits.
