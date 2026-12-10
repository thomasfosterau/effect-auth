# Account linking policy

> **Amended.** The policy service, the `SignInResolution` union and the option names below
> were never built. What ships is `OAuthService.signInWithCallback` with auto-linking **on** by
> default, for verified matches only:
>
> - A provider identity seen for the first time whose email matches an existing email identifier is
>   linked to that identifier's user only when the provider reports `email_verified: true`, the
>   local identifier is verified, and auto-linking applies to the provider:
>   `autoLinkByVerifiedEmail` (default `true`, env `OAUTH_AUTO_LINK_BY_VERIFIED_EMAIL`) or a
>   `trustedProviders` entry (default `[]`), which auto-links that provider even with
>   `autoLinkByVerifiedEmail: false`. A trusted provider gets no exemption from either verified
>   check.
> - Every other match (an unverified provider email, an unverified local address, auto-linking off
>   for the provider, a dangling identifier) fails with `EmailInUseError` (a conflict). Nothing is
>   linked, no session is minted and the existing account is left as it is. OAuth refuses where
>   magic link, email OTP, Google One Tap and SSO run the first-proof cleanup (`FirstProof.ts`);
>   it never clears a password or revokes sessions.
> - Known consequence: the real holder of an address that someone signed up with unverified cannot
>   use OAuth sign-in until that account is removed or the address is proven another way (the
>   verification link, a magic link or an email OTP, which run the first-proof cleanup).
> - **Amended again.** The refusal of an unverified local address above is withdrawn: one
>   first-proof policy now holds for OAuth, Google One Tap and SSO JIT alike. A
>   provider-verified email that matches an unverified local address proves that address:
>   `signInWithCallback` runs `proveAddress` (clearing the account's password and revoking its
>   sessions, then marking the address verified), links the provider identity and mints the
>   prover's session. It still requires the provider's `email_verified: true` and
>   `autoLinkByVerifiedEmail` or a `trustedProviders` entry; without them the match fails with
>   `EmailInUseError` as before, and an unverified provider email never links or takes over. The
>   known consequence above no longer applies.
> - `linkAccount` (a signed-in user linking a provider) refuses an email other than the user's
>   unless `allowDifferentEmails` is set; `unlinkAccount` refuses to remove the last credential
>   unless `allowUnlinkingAll` is passed.
>
> **Why auto-linking on a verified email is kept.** OWASP's [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
> says to identify a federated user by the issuer and subject (`iss` + `sub`), never by email.
> effect-auth does identify a linked account that way: once linked, a provider identity is found
> by `(provider, provider id)`, and its email is never read again to choose the user. The email
> decides only the first link, and only when the provider vouches for it. A provider-verified
> email proves what a magic link or an email OTP proves, control of the mailbox, and every such
> proof follows the one first-proof policy above. Refusing it would leave a user who signed up
> with a password unable to use "Sign in with Google" for the same address, or with two accounts.
> The risk is a provider whose `email_verified` is wrong, or whose addresses can change hands (a
> lapsed domain, a recycled mailbox, a tenant that lets admins set any address). That is why
> Microsoft never auto-links and a preset reports `email_verified` only where it reads it on
> purpose. A deployment that wants OWASP's rule exactly sets `autoLinkByVerifiedEmail: false`
> (`OAUTH_AUTO_LINK_BY_VERIFIED_EMAIL=false`): a match then fails with `EmailInUseError`, and the
> user links the provider from a signed-in session (`linkAccount`). `trustedProviders` re-enables
> it for the providers it names.
>
> The text below is the original proposal, left as written.

effect-auth ships an `AccountLinkingPolicy` service that resolves what `handleCallback` does when
an OAuth sign-in matches an existing User by email. The toolkit's defaults are deliberately
conservative — the security cost of getting linking wrong (account takeover via a provider that
issues unverified email claims) is much higher than the UX cost of asking a user to link
explicitly.

## Defaults

- `trustedProviders: []` — empty out of the box. Auto-link happens only for providers a deployer
  explicitly opts in (e.g. `['google', 'microsoft', 'apple']`, documented in the README as a
  recommended starter set). We do not ship trust-list defaults; what counts as "verifies emails"
  is a deployment-context judgement, and a provider's policy can change.
- `linkOnVerifiedEmailMatch: false` — one-line shortcut to "auto-link any provider whose
  emailVerified claim is true on both sides." Off by default; flip to `true` for
  better-auth-equivalent behaviour.
- `allowMultiplePerProvider: false` — one Account per provider per User. Multiples are
  configurable for power deployments (personal + work Google).
- `preventLastCredentialUnlink: true` — `unlinkAccount`, `deletePasskey`, and `deleteApiKey`
  return a structured error if the operation would leave the User with zero primary Credentials.
  Counts across all three primary-Credential entities, not just Account.

We deliberately do not offer an "auto-link on any email match" option. Trusting a provider's
`email` claim without verification is a takeover vector and offering it as a config value invites
deployments to enable it accidentally.

## Sign-in resolution

`handleCallback` returns a discriminated `SignInResolution` rather than the existing
`{ isNewUser }` shape:

- `SignInExisting` — User identified by an Account on this provider, or auto-linked under the
  current policy.
- `CreateNewUser` — no matching User; caller creates one and links the Account.
- `LinkableToExistingUser` — verified-email match on a different provider, but the trust policy
  did not auto-link. Caller prompts the user, forces sign-in to the existing account first, or
  treats as collision — the toolkit does not make that UX decision.
- `Blocked` — the provider account is already linked to a _different_ User (genuine collision /
  potential takeover attempt). Never auto-resolved.

The trade-off: callers handle more shapes than they did before, and the `LinkableToExistingUser`
case forces them to think about a flow they could previously ignore. We accept this because the
alternative is the library silently making security-relevant policy decisions on behalf of
deployments that may not realise it.
