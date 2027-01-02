---
"@thomasfosterau/effect-auth-sveltekit": minor
---

- **`signOutAction`**: a form action that ends the session at the auth handler, clears its cookies and redirects.
- **A taken address is its own failure.** `CredentialFailureKind` gains `conflict` (form status 409) for a sign-up the handler refuses with `409`, which used to read as `unavailable` ("Sign-in is unavailable right now"). Code that matches every kind needs a case for it.
- **`credentialAction` keeps its failure's type with SvelteKit's own `fail`**, so `form.kind`, `form.message` and `form.fields` type-check on the page. They were `unknown`.
