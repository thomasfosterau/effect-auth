---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

User writes no longer undo a concurrent ban, demotion or SCIM deactivation. `UserServiceStore` and `ScimUserStore` gain `updateProfile` (only the named profile fields) and `updateAttributes` (only the named attribute keys, merged into the bag as it is when the write lands), and `UserService`, `AdminService`, `ScimService` and `AccountManagementService` write through them instead of writing back a user they read earlier. `ScimUserStore` drops `update`. Custom stores must implement both methods: `Auth.User.applyProfileUpdate` / `applyAttributesUpdate` are the contract as pure functions, `Testing.memoryUserUpdates` implements both over a map, and `Testing.userServiceStoreConformance` checks a store, concurrent writers included. The `./sql` and drizzle stores implement `updateAttributes` as a compare-and-set (on the bag's stored text, and on `updatedAt`, respectively), retried when another write landed first.
