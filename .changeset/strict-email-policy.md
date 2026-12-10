---
"@thomasfosterau/effect-auth": minor
---

Typed email addresses are checked before they are used. Sign-up, sign-in, the email OTP and magic-link sends, password reset, email change and `POST /email-verifications` now refuse an address with more or fewer than one `@`, or longer than 254 characters, with `InvalidInputError` (`400` over HTTP) naming the rule, so these methods' error channels gain `InvalidInputError`; an empty address at a send is now refused too instead of ignored. The new `Normalize.EmailPolicy` reference adds a `"strict"` policy (`Layer.succeed(EmailPolicy, "strict")`) that rewrites nothing: an address must be at most 100 characters with a local part of `[a-z0-9._+-]` and a dotted `[a-z0-9.-]` domain, or it is refused. `Normalize.checkEmail` and `parseEmail` expose the check.
