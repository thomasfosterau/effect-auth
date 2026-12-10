---
"@thomasfosterau/effect-auth": minor
---

Every duration option now takes a `Duration.Input` (`"15 minutes"`, `Duration.hours(1)`, or a number of milliseconds as before), decoded once where the layer is built. A value that is not a finite, positive duration (`NaN`, `Infinity`, a negative number, an unparsable string) dies at build with `LifetimeConfigError`, `RateLimiterConfigError` or `SessionConfigError` naming the option, rather than being read as zero.

Breaking: the options whose names carried a unit lose it, and three options counted in seconds now count in milliseconds.

- `RateLimitConfig.windowMs` / `blockDurationMs` → `window` / `blockDuration`; `TokenBucketConfig.refillIntervalMs` → `refillInterval`; `EndpointRateLimitRule.windowMs` / `blockDurationMs` → `window` / `blockDuration`; `RecipientSendLimit.windowMs` → `window`. `RateLimit.windowMillis`, `blockMillis` and `refillIntervalMillis` read them as milliseconds.
- `CloudflareAccessConfig.clockToleranceMs`, `keysTtlMs`, `minRefreshIntervalMs`, `fetchTimeoutMs` → `clockTolerance`, `keysTtl`, `minRefreshInterval`, `fetchTimeout`.
- `OutboundHttp.Limits.timeoutMs` → `timeout`; `RemoteJwksConfig.cacheTtlMs` → `cacheTtl`; `GoogleOneTapConfig.nonceTtlMs` → `nonceTtl`; `AccountLockoutConfig.lockoutDurationMs` → `lockoutDuration`.
- `SsoConfig.samlClockSkewMs` → `samlClockSkew`; `SamlVerifyInput.clockSkewMs` → `clockSkew`.
- `ClientCertificateConfig.clockToleranceMs` → `clockTolerance`; the CRL `RevocationConfig.gracePeriodMs` → `gracePeriod`.
- `DeviceAuthorizationConfig.interval` and `Http.make`'s `deviceBoundSessions.boundCookieMaxAge` / `registrationWindow` were seconds and are now a `Duration.Input` (write `"5 seconds"`); each must be a whole number of seconds, so an old bare `5` fails at build instead of meaning 5 ms.

Store contracts, wire formats and stored records keep their numbers: `ApiKey.rateLimit.windowMs`, `RegisterAttemptOptions.lockoutDurationMs`, the `*_MS` environment variables, TOTP `period` and every `expires_in`.
