---
"@thomasfosterau/effect-auth": patch
---

The session cache and trusted-device cookies now name their signature scheme: `v1.<body>.<signature>`, with the HMAC-SHA256 taken over `v1.` and the body, so a future MAC can be added beside it without a flag day. Cookies issued before the change, `<body>.<signature>`, are still accepted until they expire.
