---
"@thomasfosterau/effect-auth": minor
---

`./testing`'s `testRootSecretLayer`, and so `memoryStores`, which provides it, now die with `TestingInProductionError` when `NODE_ENV` is `production` (read through the `ConfigProvider`, the environment by default), so the public test root secret can't back a production deployment by mistake.
