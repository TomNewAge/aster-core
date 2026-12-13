# FEP 0.1.1 — Remediation Review

**Status:** Code-level remediation merged into `foundation/open-source-v1` through PRs #3 and #4; retained as an experimental reference implementation.  
**Baseline:** `foundation/open-source-v1`  
**Parent implementation branch:** `fix/fep-0.1.1-hardening`  
**Follow-up branch:** `fix/fep-0.1.1-review-followups`  
**Scope:** Non-breaking hardening of the experimental FEP 0.1 reference implementation. No new business functionality, no major record-schema changes, no production-readiness claim, and no Kids & Sparks Hub integration.

## 1. Review outcomes

| ID | Area | Implemented outcome | Remaining boundary |
|---|---|---|---|
| FEP-01 | Conditional retrieval | ETag weak/list/wildcard handling and `If-Modified-Since` fallback. | Recheck through CI when the implementation changes. |
| FEP-02 | Schema formats | JSON Schema `FormatChecker` enabled. | Structural validation does not establish identity, truth or trust. |
| FEP-03 | Incremental sync | Stored and queried timestamps normalized to UTC; query input uses a strict RFC 3339 profile. | Consumers should allow for clock skew and periodically reconcile. |
| FEP-04 | Publisher request size | Publisher request bodies above 256 KiB return HTTP 413. | Reverse proxies should enforce their own request limits too. |
| FEP-05 | Record-key contract | OpenAPI aligned to the 1–120 character path-safe key rule. | Keep schema, OpenAPI and implementation aligned. |
| FEP-06 | Discovery contract | Unauthenticated profile advertises only public and unlisted visibility. | Restricted records remain unsupported. |
| FEP-07 | Read response size | Serialized JSON responses above 1 MiB return HTTP 413. | Reverse proxies and deployments must enforce suitable limits and monitor abuse. |
| FEP-08 | Cursor input validation | Cursor fields, keys, types, timestamps and numeric bounds are validated. | Cursors remain unsigned; tamper protection is not claimed. |
| FEP-09 | Operational protections | Deployment responsibilities documented. | Rate limiting, abuse monitoring, structured operational logs and availability controls are not implemented in the reference server. |

## 2. Cursor pagination

The reference cursor is Base64-encoded JSON, bound to result-shaping query parameters and expires after 15 minutes. The server rejects malformed, expired, query-mismatched and structurally invalid cursor payloads.

The cursor is not signed or authenticated. Base64 encoding is not tamper protection, authorization, or proof of integrity. HMAC/signature protection remains deferred until a safe server-side secret lifecycle is designed.

## 3. Regression coverage

The merged implementation includes regression coverage for:
1. Strict RFC 3339 timestamp parsing.
2. Cursor keys that are not path-safe.
3. Unsupported record types embedded in a cursor.
4. Boolean values masquerading as integer cursor limits.
5. Oversized record responses.
6. Schema format validation.
7. UTC-normalized filtering.
8. Conditional retrieval.
9. Cursor expiry and query binding.
10. Oversized publisher request bodies and record-key constraints.

The repository CI workflows remain the source of truth for the current test result on a given commit.

## 4. Security and deployment boundary

FEP 0.1.1 does not provide participant identity verification, signed records, mutual TLS/OAuth, restricted-record authorization, end-to-end encryption, trust/reputation, or conflict-resolution authority.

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

## 6. Historical acceptance criteria and current status

The original review criteria were:
- specification, OpenAPI, server behavior and tests agree;
- existing and new regression tests pass;
- the two-participant local demo passes;
- limitations and deployment responsibilities remain explicit;
- the change is reviewed in a pull request.

PRs #3 and #4 were merged into `foundation/open-source-v1`. This records the repository merge state; it is not a claim of production deployment, independent federation, or production readiness.

FEP 0.1.1 remains the compatibility baseline for the proposed FEP 0.2 work.
