# Importing users with bcrypt passwords

Users moved from an older system often arrive with bcrypt hashes (`$2a$`, `$2b$` or `$2y$`). `@thomasfosterau/effect-auth/bcrypt` verifies them, and each user's next sign-in replaces theirs with a hash from your current hasher, so nobody has to reset a password. It never writes a bcrypt hash.

## 1. Install the verifier

```sh
pnpm add @thomasfosterau/bcrypt
```

It is an optional peer of the core that only the `/bcrypt` subpath loads. On Cloudflare Workers it needs a compatibility date of 2025-06-01 or later, or the `allow_eval_during_startup` flag.

## 2. Import the hashes unchanged

Copy each bcrypt string as it is into `auth_users.password_hash`, and each email or username into `auth_identifiers`. The [Better Auth guide](better-auth-migration.md#user--auth_users--auth_identifiers) shows both tables and the rules for identifier values.

## 3. Accept bcrypt beside your hasher

Keep your current hasher as the `PasswordHasher`, which writes every new hash, and list it with the bcrypt hashers in a `MultiAlgorithmVerifier`:

```ts
import { Layer } from "effect";
import { Password } from "@thomasfosterau/effect-auth";
import { bcryptHashers } from "@thomasfosterau/effect-auth/bcrypt";
import { argon2Hasher, argon2HasherLayer } from "@thomasfosterau/effect-auth-argon2/Argon2";

const passwords = Layer.merge(
  argon2HasherLayer(),
  Password.MultiAlgorithmVerifier.layer([argon2Hasher(), ...bcryptHashers()]),
);
```

Provide `passwords` where you provided the hasher. Email and username sign-in then verify an imported hash, see that it needs a rehash, and store an Argon2id hash in its place.

## Limits

- **Cost.** A stored cost above `maxCost` (14 by default) is refused before any work, and sign-in answers invalid credentials. If your old system used a higher cost, pass `bcryptHashers({ maxCost })`. Each step doubles the time: cost 12 takes roughly a quarter of a second, once per user, so check it against your Workers CPU limit.
- **72 bytes.** bcrypt reads only the first 72 bytes of a password, so an imported hash accepts anything that agrees on those. The rehash covers the whole password as typed at that sign-in, and later sign-ins must match all of it.
- **Timing.** A sign-in for an unknown account costs what your current hasher does. One for an account still on bcrypt costs what bcrypt does, so until that user signs in, response times can show that the account exists. [Rate limits](abuse-protection.md) bound the probing.

## Finishing

Count what is left with `SELECT count(*) FROM auth_users WHERE password_hash LIKE '$2%'`. When you no longer want to accept bcrypt, clear the remaining hashes, so those users reset their password, and remove `bcryptHashers()`.
