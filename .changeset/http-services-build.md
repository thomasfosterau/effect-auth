---
"@thomasfosterau/effect-auth": patch
---

`Http.make` builds `services` on Effect's own scheduler instead of a hand-built dispatcher. It still runs the build synchronously and throws at startup as before. The one difference: it now runs the build's queue until it is empty, so the first slice of a fiber the build forked last may run before `make` returns.
