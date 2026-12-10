---
"@thomasfosterau/effect-auth": patch
---

`makeSessionAtoms`'s `refresh.intervalMs` now polls on a fiber that lives in the session Atom's lifetime instead of a `setInterval`, so it ends with the Atom and leaves no timer to clear. The timing is unchanged: the first refetch comes one interval after the first subscriber, and polling stops with the last.
