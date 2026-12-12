# FEP 0.1.1 — Remediation Review

**Status:** Code-level remediation implemented on `fix/fep-0.1.1-review-followups`; CI and final human review pending  
**Baseline:** `foundation/open-source-v1`  
**Parent implementation:** `fix/fep-0.1.1-hardening`  
**Scope:** Non-breaking hardening of the experimental FEP 0.1 reference implementation. No new business functionality, no major record-schema changes, no production-readiness claim, and no Kids & Sparks Hub integration.

## 1. Review outcomes

| ID | Area | Review outcome | Remaining boundary |
|---|---|---|---|
| FEP-01 | Conditional retrieval | Implemented in parent PR: ETag weak/list/wildcard handling and `If-Modified-Since` fallback. | Recheck through CI. |
| FEP-02 | Schema formats | Implemented in parent PR: JSON Schema `FormatChecker` enabled. | Recheck through CI. |
| FEP-03 | Incremental sync | Implemented in parent PR: stored and queried timestamps normalized to UTC. | Query input now also requires the strict RFC 3339 timestamp profile. |
| FEP-04 | Publisher request size | Implemented in parent PR: oversized publisher requests return HTTP 413 above 256 KiB. | Reverse proxies should enforce their own request limits too. |
| FEP-05 | Record-key contract | Implemented in parent PR: OpenAPI aligned to the 1–120 character path-safe key rule. | Recheck schema consistency. |
| FEP-06 | Discovery contract | Implemented in parent PR: unauthenticated profile advertises only public and unlisted visibility. | Restricted records remain unsupported. |
| FEP-07 | Read response size | Added in this follow-up: serialized JSON responses above 1 MiB return HTTP 413. | Reverse proxies and deployments must enforce suitable limits and monitor abuse. |
| FEP-08 | Cursor input validation | Added in this follow-up: cursor fields are type-checked; record keys, record types, timestamps and numeric bounds are validated. | Cursors remain unsigned; tamper protection is not claimed. |
| FEP-09 | Operational protections | Documented as deployment responsibilities. | Rate limiting, abuse monitoring, structured logs and availability controls are not implemented in the reference server. |

## 2. Cursor pagination

The reference cursor is Base64-encoded JSON, bound to the result-shaping query parameters and expires after 15 minutes. The server rejects malformed, expired, query-mismatched and structurally invalid cursor payloads.

The cursor is not signed or authenticated. Base64 encoding is not tamper protection, authorization, or proof of integrity. HMAC/signature protection remains deferred until a safe server-side secret lifecycle is designed.

## 3. Regression coverage added in this follow-up

1. Reject query timestamps outside the documented RFC 3339 profile.
2. Reject cursor keys that are not path-safe.
3. Reject unsupported record types embedded in a cursor.
4. Reject boolean values masquerading as integer cursor limits.
5. Return HTTP 413 when a retrieved record exceeds the 1 MiB response limit.

The parent PR already includes regression coverage for schema formats, UTC-normalized filtering, conditional retrieval, cursor expiry/query binding, oversized publisher request bodies and record-key length.

## 4. Security and deployment boundary

FEP 0.1 explicitly does not provide participant identity verification, signed records, mutual TLS/OAuth, restricted-record authorization, end-to-end encryption, trust/reputation, or conflict-resolution authority.

Before any public deployment, the deployment must additionally provide:
- HTTPS termination with a documented trusted-proxy boundary;
- request and response size limits at the edge;
- rate limiting and abuse monitoring;
- structured operational logs and an abuse-reporting path;
- SSRF-safe outbound fetching by consumers, including redirect and DNS-rebinding protections;
- a privacy and retention policy;
- strict exclusion of children's identifying data, direct contact details, images, consent records, safeguarding records, and precise locations from public federation.

## 5. Scope exclusions

This corrective release does not:
- change the Humanity Record 0.1 data model;
- introduce a central identity or participant directory;
- introduce signatures or a trust score;
- make matching decisions automatically;
- activate restricted records;
- connect ASTER-CORE to the Kids & Sparks Hub;
- claim production readiness or independent federation.

## 6. Acceptance criteria

FEP 0.1.1 is ready for review only when:
- the specification, OpenAPI, server behavior, and tests agree;
- all existing tests pass;
- all new regression tests pass;
- the two-participant local demo still passes;
- limitations and deployment responsibilities remain explicit;
- the change is reviewed in a pull request and is not merged automatically.
