# FEP 0.1.1 — Remediation Plan

**Status:** Implementation in progress — CI passed for the current baseline; final review remains open  
**Baseline:** `foundation/open-source-v1`  
**Working branch:** `fix/fep-0.1.1-hardening`  
**Scope:** Non-breaking hardening of the experimental FEP 0.1 reference implementation. No new business functionality, no major record-schema changes, no production-readiness claim, and no Kids & Sparks Hub integration.

## 1. Confirmed implementation gaps

| ID | Area | Confirmed observation | Planned correction |
|---|---|---|---|
| FEP-01 | Conditional retrieval | The read server evaluates only exact `If-None-Match` equality. It does not implement the documented `If-Modified-Since` fallback. | Implement HTTP conditional request semantics for ETags and Last-Modified; add tests for weak/list/wildcard validators and date fallback. |
| FEP-02 | Schema formats | `validation.py` constructs `Draft202012Validator` without a `FormatChecker`. | Enable format checking and test invalid URI/date-time values. |
| FEP-03 | Incremental sync | `store.py` compares `updated_at` strings lexicographically. | Normalize timestamps to UTC before persistence and filtering; test equivalent instants with different offsets. |
| FEP-04 | Request size | Publisher body size violations are returned as 400, including bodies above 256 KiB. | Return 413 for oversized bodies and retain 400 for malformed or structurally invalid JSON. |
| FEP-05 | Record-key contract | OpenAPI permits keys longer than the server's 120-character regex limit. | Align OpenAPI with the server's 1–120 character path-safe key rule. |
| FEP-06 | Discovery contract | OpenAPI lists `restricted` as a supported visibility although the reference server advertises only `public` and `unlisted`. | Align the OpenAPI discovery schema with the actual v0.1 unauthenticated profile. |
| FEP-07 | Read API protections | The reference read server has no rate limiting or abuse-monitoring implementation. | Keep the reference server explicitly development-only; define deployment-level rate limiting and abuse monitoring requirements before public exposure. |
| FEP-08 | Error contract | OpenAPI documents 429/503 for read endpoints, but the reference read server does not implement those service protections. | Clarify which responses are deployment responsibilities; do not advertise unsupported runtime capabilities. |

## 2. Cursor pagination hardening

The current cursor is Base64-encoded JSON. It contains `after_key`, `type`, and `updated_since`, but it is not authenticated, does not expire, and is not bound to `limit`.

For the corrective release:
- bind the cursor to all result-shaping query parameters, including page size;
- add a documented expiry;
- reject malformed, expired, or query-mismatched cursors;
- explicitly document that this implementation does not sign cursors: Base64 encoding is not tamper protection, authorization, or proof of integrity;
- defer HMAC/signature protection until a safe server-side secret lifecycle is designed.

## 3. Test additions

Add regression tests for:
1. malformed URI and date-time format rejection;
2. UTC-normalized filtering across different RFC 3339 offsets;
3. `If-Modified-Since` fallback and 304 response;
4. ETag list, wildcard, and weak validator handling;
5. malformed cursor encoding, expiry, query mismatch, and page-size mismatch; cursor integrity protection remains deferred and is not claimed;
6. record keys over 120 characters;
7. 413 for oversized publisher request bodies;
8. withdrawn records not being presented as active by a consumer;
9. discovery/OpenAPI visibility consistency;
10. rate-limit behavior at the deployment boundary, if that boundary is added to the reference deployment.

## 4. Security and deployment boundary

FEP 0.1 explicitly does not provide participant identity verification, signed records, mutual TLS/OAuth, restricted-record authorization, end-to-end encryption, trust/reputation, or conflict-resolution authority.

Before any public deployment, the deployment must additionally provide:
- HTTPS termination with a documented trusted-proxy boundary;
- request and response size limits;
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
