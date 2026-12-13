# FEP 0.1 — Interoperability Test Plan

**Status:** Draft test plan  
**Purpose:** Verify that two independently operated implementations can exchange Humanity Project records using the Federated Exchange Protocol.

## Test setup

- Participant A and Participant B operate separate HTTPS origins.
- Each publishes a discovery document.
- Each exposes at least one public record with a valid type-specific schema.
- The test records software versions, test date and operator organisations.
- Use synthetic records only; do not use children's personal information.

## Test cases

| ID | Test | Expected result |
|---|---|---|
| FEP-01 | Retrieve discovery document | Valid JSON and supported protocol version |
| FEP-02 | Discover record endpoint | Endpoint is HTTPS and matches advertised origin |
| FEP-03 | List public records | Only public records are listed |
| FEP-04 | Retrieve listed record | Full record returned and schema-valid |
| FEP-05 | Retrieve unlisted record by known key | Record retrievable but absent from list |
| FEP-06 | Request unknown key | 404 with documented error envelope |
| FEP-07 | Request next page | Cursor is opaque and pagination progresses |
| FEP-08 | Conditional GET with matching ETag | 304 and no response body |
| FEP-09 | Update a record | Revision and updated_at advance; ETag changes |
| FEP-10 | Withdraw a record | Consumer no longer displays it as active |
| FEP-11 | Malformed query | 400 with documented error envelope |
| FEP-12 | Excessive request rate | 429 or equivalent documented protection |
| FEP-13 | Restricted record without authorization | No restricted content is disclosed |
| FEP-14 | Unsafe URL in record | Consumer does not fetch it automatically |

## Pass criteria

The two participants must complete all applicable tests without a shared database or shared administrative account. Any manual configuration must be documented.

A test pass demonstrates only the tested exchange profile. It does not verify publisher identity, truthfulness, trustworthiness, legal compliance, or production security.

## Results

| Field | Value |
|---|---|
| Participant A | Pending |
| Participant B | Pending |
| Implementations | Pending |
| Test date | Pending |
| Result | Not yet run |
| Issues | Pending |
