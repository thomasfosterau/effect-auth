---
"@thomasfosterau/effect-auth": minor
---

Add `DualAuthorization`: a service that holds a sensitive action until other principals approve it (the two-person rule). `request`, `approve`, `reject`, `cancel` and `execute` each act as the current principal. Approvals, rejections and execution are decided by the `Authorizer`, with the request's approvals in the policy context (`requester`, `approvers`, `approvals`, `approvalCount`), so a policy decides the quorum. The requester can never approve their own request, `minimumApprovals` (default 1) is a floor no policy can lower, the action runs at most once, and every step is logged and reported to `onEvent`. `DualAuthorizationStore` has an in-memory store (`Testing.memoryDualAuthorizationStore`) and a SQL one (`./sql`'s `DualAuthorizationStoreLayer`, over two new tables), with `Testing.dualAuthorizationStoreConformance`.

`Authorizer.authorize` and `check` now drop the context keys `dualAuthorizationRequest`, `requester`, `requestedAction`, `approvers`, `approvals` and `approvalCount` from a call site's context. Code that passed one of those names for its own purposes must rename it.
