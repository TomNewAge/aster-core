# FEP 0.2 — Independent Conformance Kit

**Profile:** `fep-record-jws-0.2`  
**Status:** Draft tooling proposal; not a certification programme  
**Compatibility baseline:** FEP 0.1.1 remains unchanged

## Purpose

This kit lets an implementation team run the published FEP 0.2 proof vector and shared negative corpora without depending on the ASTER-CORE application or its runtime services. It is intended for independent interoperability work and review.

Passing this kit is evidence about the tested profile behavior only. It is not a security certification, legal identity check, publisher authorization, safeguarding assessment or production-readiness approval.

## Contents

The minimum portable fixture bundle is:

- `examples/v0.2/record.json` — signed record fixture.
- `examples/v0.2/jwks.json` — public Ed25519 verification key and lifecycle metadata.
- `examples/v0.2/proof-envelope.json` — published compact-JWS proof.
- `examples/v0.2/conformance-key-outcomes.json` — key lifecycle outcome cases and fixed evaluation instant.
- `examples/v0.2/conformance-proof-bindings.json` — negative identity, claim and protected-header mutations.\n- `examples/v0.2/conformance-encoding.json` — shared Base64URL, UTF-8 and malformed JSON cases.
- `examples/v0.2/conformance-jcs.json` — shared RFC 8785 canonicalization vectors for number formatting, IEEE 754 boundaries, overflow rejection, key ordering and string escaping.
- `examples/v0.2/conformance-report.schema.json` — machine-readable report schema.

The fixtures contain public test material only. They are not production credentials.

## Minimum verifier requirements

An independent verifier MUST:

1. Validate the complete record and proof envelope against the applicable FEP 0.2 schemas.
2. Reject duplicate JSON member names before canonicalization.
3. Apply RFC 8785 JCS to the complete record, protected header and claims.
4. Calculate the record digest as unpadded base64url SHA-256 over UTF-8 JCS bytes.
5. Verify the compact JWS using a maintained JOSE implementation restricted to EdDSA/Ed25519.
6. Enforce exact protected-header members and exact required claim set.
7. Enforce issuer, subject, publisher, revision and digest bindings.
8. Execute every applicable case in all shared conformance corpora.
9. Fail closed for invalid, unknown, revoked, expired and unavailable states.
10. Emit an execution report that identifies implementation/runtime, fixture SHA-256 values, expected and actual outcomes, execution time and environment.

A verifier MUST NOT treat the test fixture's signer-asserted `iat` as a trusted timestamp or infer publisher authorization from a participant signature.

## Running the reference implementations

From the repository root, install the pinned Node and Python verification dependencies as described in the workflow, then run:

```sh
npm --prefix tools/fep-v0.2-vector install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund
python -m pip install -r tools/fep-v0.2-python-vector/requirements.txt

npm --prefix tools/fep-v0.2-vector run verify
python tools/fep-v0.2-python-vector/verify.py
GO111MODULE=off go run ./tools/fep-v0.2-go-vector
npm --prefix tools/fep-v0.2-vector run verify-cross-participant
npm --prefix tools/fep-v0.2-vector run verify-http-federation
node tools/fep-v0.2-vector/conformance-runner.mjs fep-v0.2-conformance-report.json
```

The runner invokes the Node vector, Python vector, Go vector, shared encoding and JCS corpora, bidirectional Node/Python participant exchange and localhost HTTP federation suite. It exits non-zero if any suite fails. The report is suite-level evidence; it does not claim per-case execution results unless those are separately emitted by a verifier.

## Independent implementation procedure

An external team should:

1. Copy the eight fixture files and this guide into its own test project.
2. Verify fixture hashes against the values published in its chosen immutable source revision.
3. Implement the minimum verifier requirements without importing ASTER-CORE verifier code.
4. Run all positive and negative fixtures.
5. Exchange a freshly generated ephemeral test proof with another independently implemented verifier.
6. Record implementation name/version, runtime, dependency versions, fixture hashes, test IDs, expected/actual outcomes and timestamp.
7. Publish the report and any deviations for review.

The two-origin localhost harness in this repository is a local integration simulation. It does not satisfy the requirement for two independently operated organisations.

## Report requirements

Execution reports MUST conform to `conformance-report.schema.json`. Every result MUST be marked `passed`, `failed` or `not_run`; omitted tests MUST NOT be counted as passed. Fixture hashes MUST be computed from the exact bytes executed. Reports SHOULD be retained as CI artifacts and associated with an immutable source revision.

A report is invalid as conformance evidence if:
- it omits fixture hashes or implementation identity;
- it records expected outcomes without actual execution;
- it marks skipped or unavailable tests as passed;
- it uses a modified fixture without identifying its hash and provenance;
- it hides a failing suite behind an overall success status.

## Certification boundary

No formal FEP certification authority, mark, registry, audit procedure or revocation mechanism is established by this draft. Until governance and independent review are approved, use wording such as **“passed the published FEP 0.2 conformance test suite at revision …”**, not **“FEP certified”**.

A future certification programme would require governance, versioned test vectors, independent assessor criteria, conflict-of-interest rules, reproducible evidence retention, appeal/correction process and a public status/revocation policy.

## Known limitations

- The Go verifier uses Go's standard-library JSON encoder for the published fixture's limited data model. It is not a general RFC 8785 implementation and MUST NOT be used as evidence for JCS edge-case coverage.
- The shared encoding corpus includes root-level and nested duplicate JSON member cases, escaped-equivalent property names, unpaired high/low surrogate rejection, a valid surrogate-pair control, a valid nested-object control and a valid non-ASCII string. Node, Python and Go reject duplicate cases and accept valid controls. The separate JCS corpus exercises number formatting, Unicode key ordering and string escaping in the RFC 8785 implementations (Node and Python). These are targeted vectors, not a general claim that every parser or canonicalization differential has been eliminated.\n- The current shared proof-binding corpus applies mutations to parsed claims/header objects and checks binding validators. It does not independently generate a freshly signed JWS for every mutated claim/header case.
- The Node/Python cross-participant harness uses ephemeral keys and a subprocess boundary. The HTTP harness uses localhost origins. Neither is a test of independently operated production services.
- Passing these tests does not establish resistance to all SSRF, DNS rebinding, JOSE parser differential, cache intermediary or deployment threats. Deployment-specific security review remains required.
