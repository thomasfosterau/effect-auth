---
"@thomasfosterau/effect-auth": minor
---

OIDC provider: accept Client ID Metadata Documents (MCP 2026-07-28's preferred registration) under the new `clientIdMetadataDocuments` option. A `client_id` that is a canonical https URL is fetched through the outbound URL policy, checked (matching `client_id`, redirect URIs, no shared secret, size and content type), cached by its `Cache-Control` within a cap, and optionally limited to `allowedHosts`. Discovery advertises `client_id_metadata_document_supported`. The consent page now also gets `redirect_host`, `localhost_redirect`, and for such clients `metadata_document` and `client_host`.
