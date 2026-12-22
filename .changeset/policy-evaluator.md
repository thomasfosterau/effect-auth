---
"@thomasfosterau/effect-auth": minor
---

Add `PolicyEvaluator`, a seam for deciding declarative policies with another engine, such as Cedar. With one in context, `Authorizer` and `protectedField` ask it about declarative policies and the kernel about custom ones, and a forbid from either denies. Without one, nothing changes.
