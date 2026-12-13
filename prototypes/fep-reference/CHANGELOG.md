# FEP Reference Implementation — Changelog

## 0.1.0-alpha

- Added an experimental Python HTTP server for FEP discovery and public/unlisted record retrieval.
- Added SQLite-backed local record storage.
- Added type-specific Humanity Project JSON Schema validation.
- Added opaque cursor pagination and ETag conditional retrieval.
- Added a two-participant demonstration using separate local SQLite databases.
- Added automated unit and HTTP integration tests.
- Added a GitHub Actions workflow for tests and the two-participant demonstration.

This alpha is a development reference only. It is not a production-ready security implementation and does not establish participant identity or trust.

## Publisher API extension (0.1.0-alpha)

- Added optional bearer-token authentication for publisher operations, disabled unless a token is configured.
- Added create, update and logical-withdrawal endpoints scoped to the configured participant publisher ID.
- Added JSON Schema validation, a 256 KiB request-body limit and HTTPS enforcement for non-loopback requests.
- Added optimistic concurrency using the record revision in `If-Match`.
- Added tests for authentication, ownership, stable IDs, revision conflicts and withdrawal.
- Kept the FEP 0.1 read API unchanged; the publisher API is an implementation extension, not a FEP write profile.

Execution of the test suite remains pending CI confirmation. This remains an alpha prototype, not a production authentication or multi-tenant system.
