---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-argon2": minor
---

Passwords are NFC-normalised and new ones meet a stricter default policy.

- Every built-in hasher (PBKDF2, scrypt, Argon2id, and effect-auth-argon2's) hashes the Unicode NFC form of a password, through the new `Password.normalizingHasher`. `verify` tries the NFC form, then the form as typed, so hashes written before still verify; the password sign-ins then replace such a hash. `PasswordHasher` and `MultiAlgorithmVerifier` gain an optional `check` (`{ valid, rehash }`), and `Password.checkPassword` and `Password.normalizePassword` are new.
- **Breaking:** the default minimum length of a new password (sign-up, change, set, reset) is 15, or 8 for an account the `SecondFactorGate` requires a second factor of, judged when the password is set; it was 8 for every account. `minPasswordLength` also accepts `{ withSecondFactor, withoutSecondFactor }`; a number still applies to every account. Existing passwords keep verifying.
- **Breaking:** lengths count Unicode code points of the NFC form, not UTF-16 code units.
- **Breaking:** a new password that starts or ends with whitespace is refused (`PasswordPolicyError` with code `PASSWORD_SURROUNDING_WHITESPACE`; `PasswordResetError` from `resetPassword`), never trimmed. `rejectSurroundingWhitespace: false` turns it off.
- `resetPassword` checks the new password once the token's account is known, and a refusal no longer spends the token.
