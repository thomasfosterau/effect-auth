# Hash all single-use tokens at rest

Following Oslo's guidance, every single-use token effect-auth issues (email verification, password
reset, magic link, email/phone OTP, API key, one-time token) is stored as an HMAC-SHA-256 (or
SHA-256, where no per-deployment secret is configured) of the token, **not as plaintext**. The
plaintext value is returned to the issuer once at creation time so it can be delivered to the user;
the store only ever holds the hash. Verification is by re-hashing the submitted value and
performing a timing-safe comparison.

The trade-off: a leaked database now leaks only hashes, not live tokens. The cost is that
operators cannot inspect or recover tokens from the store; that's the point. This applies
uniformly across all token-bearing feature entities (`EmailVerificationToken`,
`PasswordResetToken`, `MagicLink`, `EmailOtp`, `PhoneOtp`, `ApiKey`, `OneTimeToken`). Token
_Account_ fields holding upstream OAuth `accessToken`/`refreshToken` are outside this rule — those
need to remain usable against the upstream provider; they are encrypted-at-rest concerns, not
hashing concerns.

## Short codes: a pepper, not a slow hash

One-time codes (email and phone OTPs, second-factor codes, backup codes) are short enough to
brute-force from a bare digest: 8 base32 characters are 40 bits. Some guidance asks for a slow
hash (Argon2id, scrypt) instead. effect-auth stores them as HMAC under the root secret's
`otp-pepper` key. A leak of the database alone then reveals nothing a guesser can test offline,
since every guess needs the key; a leak of the database together with `AUTH_SECRET` does allow
offline guessing, which a slow hash would only have slowed. The codes live minutes, die after
`maxAttempts` wrong guesses, and are redeemed on unauthenticated endpoints, where a memory-hard
hash per attempt would hand an attacker a cheap way to exhaust the server. A sign-in or reset
code can also be bound to the request that asked for it (`requesterBinding`), so a code taken
from the mailbox alone redeems nothing.
