---
"@thomasfosterau/effect-auth-svelte": patch
---

Every bundled form is now `method="post"`, so a submit before hydration (or after a script error) no longer puts the email and password in the URL.
