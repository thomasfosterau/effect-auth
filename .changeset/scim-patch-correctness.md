---
"@thomasfosterau/effect-auth": minor
---

SCIM PATCH and list fixes, and one fewer session read under `cnsa2`.

- `emails[value eq "…"]` and `emails[type eq "work"]` paths (with or without `.value`) now select the addresses they name. A `remove` on a filtered path unclaims only the selected address, where before it unclaimed every secondary email. Any other `emails[...]` filter is a `400 invalidPath`.
- `replace` on `emails` now replaces: the new addresses are claimed, then the selected addresses not kept are unclaimed (the `userName` address always stays), as `PUT` does. Before, it only added.
- A present `emails` or `members` value that is empty or holds an entry that is neither a string nor `{ value: string }` is a `400 invalidValue`. Before, it was skipped, and an empty result meant "remove every member" or "every address". Only a `remove` with no value at all still clears. `add` and `replace` with no value are a `400 invalidValue`; `replace` on `members` with `[]` still empties the team.
- `displayName eq` group filters compare case-insensitively, as the advertised `caseExact: false` says.
- `listGroups` reads team members for the returned page only, and `listUsers` / `getUser` read each member's identifiers once; the `externalId` filter builds resources only for matching users.
- Under the `cnsa2` crypto profile, `validateSession` reuses the read that found the session's digest instead of reading the session again.
