---
"@thomasfosterau/effect-auth": minor
---

`DeliveryScheduler.layer({ shutdownTimeout })` runs the sends that stay off the response path on fibers held in the layer's scope. They still outlive the request, but closing the layer now waits for the sends in flight (10 seconds by default) and then interrupts the rest, so a long-lived server no longer drops them, or leaves them running, when it shuts down. `DeliveryScheduler.forkDetach` and the behaviour with no scheduler are unchanged.
