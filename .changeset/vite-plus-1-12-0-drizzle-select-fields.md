---
"@thomasfosterau/effect-auth-drizzle": patch
---

Widen `DrizzleSelectFields` to accept `SQL` / `SQL.Aliased` fields (e.g. computed `storedText` projections) and map them in `DrizzleSelected`, so select projections no longer need a cast that `oxlint@1.99.0` rejects.
