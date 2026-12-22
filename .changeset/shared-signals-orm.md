---
"@thomasfosterau/effect-auth-orm": minor
---

Add `SharedSignalsStores`, the Shared Signals stream and replay stores, over new `auth_ssf_*` tables. `Preset.migrate` creates the tables and `Preset.purgeExpired` sweeps old replay records; the store layers stay outside `Preset.layer`.
