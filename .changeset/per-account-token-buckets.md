---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

Per-account token buckets, on by default. `Hooks.Default` now draws every password and second-factor attempt from a bucket per account, and every email and phone OTP guess from a bucket per address (capacity 5, one token a minute), before any plugin runs; an empty bucket is `RateLimitError` (`429`). The default buckets live in the process, except that `Http.make` keeps them in its `RateLimiter` when `services` has one (`Hooks.AuthenticationBucketStore`); `Hooks.layerRateLimited` keeps them in the `RateLimitStore` anywhere, `Hooks.layer` tunes them and `Hooks.Unthrottled` turns them off. `RateLimiter.takeToken` and the pure `takeFromBucket` are new.

The email and phone OTP send backoff is gone: knowing an address no longer holds its owner's codes back for up to a day. `backoff` is deprecated and ignored, and the OTP stores' failure budgets are no longer written.

Breaking for custom stores: `RateLimitStore` gains `takeToken` (`Testing.tokenBucketStoreConformance` checks it). `./sql` and drizzle keep buckets in the existing rate-limit table, so there is no migration.
