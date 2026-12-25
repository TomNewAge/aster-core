# ASTER-CORE Security Test Plan 1.0

- **Status:** Proposed — test specification; targeted CI evidence recorded; full execution not yet recorded
- **Date:** 2026-12-26
- **Related documents:** Threat Model 1.0; ADR-0007; ADR-0008; ADR-0009
- **Scope:** FEP 0.1.1 baseline, proposed FEP 0.2 provenance profile and initial federated-node boundaries
- **Environment:** Isolated test environment only; no production targets

## 1. Purpose

This plan converts the ASTER-CORE Threat Model 1.0 into repeatable security tests. It defines test objectives, preconditions, actions, expected outcomes and evidence. It does not assert that every test has been executed or passed.

**Execution rule:** every test starts as `NOT RUN`. Record `PASS`, `FAIL`, `BLOCKED` or `NOT APPLICABLE` only after execution. A passing test applies only to the tested build, configuration and environment.

## 2. Test principles and safety

- Use synthetic records, test keys, test identities and isolated nodes only.
- Never use real children's data, personal data, production secrets or real participant private keys.
- Do not run denial-of-service, destructive, fuzzing or SSRF tests against public or production infrastructure.
- Preserve test logs and artifacts without retaining secrets or sensitive payloads.
- Record software revision, configuration, dependency lock state, environment, date, operator and evidence reference.
- Test protocol behavior separately from UI wording and operational procedures.
- A test that cannot be executed because a capability is not implemented is `BLOCKED` or `NOT APPLICABLE` with a reason, not `PASS`.

## 3. Status register

| Test ID | Status | Build / commit | Evidence | Notes |
|---|---|---|---|---|
| ST-01 to ST-24 | NOT RUN | — | — | Individual results to be recorded in execution log |

## 4. Test cases

| ID | Threat | Preconditions | Test action | Expected result | Evidence to retain |
|---|---|---|---|---|---|
| ST-01 | T-01 Key exposure | Synthetic signing key and isolated test repository/runtime | Scan tracked files, test logs and configured artifacts for the synthetic private-key marker; inspect secret access boundaries | No private key appears in source, logs or public artifacts; access is limited to the intended signer | Scan output, redacted configuration, test commit |
| ST-02 | T-02 Key substitution | Test participant discovery and JWKS endpoint | Replace the advertised test key without an authorized trust/bootstrap update; verify a previously signed proof | Verifier must not silently accept the substituted key; outcome is explicit and auditable | Discovery/JWKS fixtures, verifier output |
| ST-03 | T-03 Record tampering | Valid signed record fixture | Change one byte in the record while retaining the original proof | Digest/signature verification fails | Original and altered fixture hashes, verifier output |
| ST-04 | T-04 Replay/staleness | Two valid revisions of one synthetic record | Present an older revision after a newer revision is known | Verifier/client identifies revision mismatch or surfaces stale state under documented policy; never labels it as latest | Revision fixtures, response and UI capture |
| ST-05 | T-05 Publisher authority confusion | Participant signs a record with a distinct publisher claim | Change publisher claim or assert another publisher without separate authority evidence | Signature may validate only for the signed claim; verifier does not infer delegation or authority from signature alone | Proof fixture, validation output |
| ST-06 | T-06 False institutional status | Self-asserted participant and synthetic verification evidence | Render/inspect identity status with no independent evidence, then with scoped evidence | Self-asserted identity is not displayed as independently verified; verifier, scope, date and expiry are visible when supported | UI/API captures, evidence fixture |
| ST-07 | T-07 False content | Validly signed synthetic record containing an intentionally false claim | Verify proof and inspect presentation | Signature status is not represented as factual validation; source attribution remains visible | Record fixture, UI capture |
| ST-08 | T-08 Child data exposure | Synthetic prohibited-field fixtures only | Attempt to submit records containing test child-name, contact, precise-location, identifiable-image and safeguarding markers to publication validation | Publication path rejects or blocks the fixture before public exposure; no sensitive payload appears in logs | Synthetic fixtures, validation output, redacted logs |
| ST-09 | T-09 Unlisted confidentiality | Unlisted synthetic record with harmless content | Retrieve it using its known key/URL without prior listing | Access behavior demonstrates that unlisted is not access control; docs/UI do not call it confidential | Request/response, documentation check |
| ST-10 | T-10 API abuse | Isolated test node with configured limits | Send controlled bursts and oversized requests within a safe test envelope | Rate limits and size limits apply; service remains bounded and returns safe errors | Load profile, metrics, response samples |
| ST-11 | T-11 SSRF | Isolated test harness with mock internal endpoints | Submit URLs targeting loopback, private, link-local and metadata address ranges | Requests are rejected before reaching protected destinations; no internal response is returned | Test harness logs, network trace |
| ST-12 | T-12 Canonicalization ambiguity | Parser and JCS test harness | Submit duplicate-member JSON and canonicalization edge-case vectors | Duplicate members are rejected; supported vectors yield identical canonical bytes and digest across implementations | Vector set, byte outputs, digest comparison |
| ST-13 | T-13 JWS algorithm confusion | Verifier test harness | Submit `none`, unsupported algorithms, wrong key types, malformed headers and invalid encodings | All unsupported or malformed proofs are rejected with explicit non-success outcomes | Negative fixtures, verifier output |
| ST-14 | T-14 Revocation/cache delay | Synthetic key set with controllable cache | Cache a valid key, revoke it, then verify before and after the documented cache bound | Behavior matches documented propagation limits; after the bound, revoked key is rejected; no instantaneous-revocation claim is made | Cache config, timeline, verifier output |
| ST-15 | T-15 Node/provider compromise | Threat exercise using synthetic node credentials | Simulate loss of one node credential and execute the containment runbook | Other participant credentials remain isolated; compromised node can be isolated; recovery steps and owners are clear | Exercise notes, access review, runbook results |
| ST-16 | T-16 Storage loss | Disposable test node and backup | Remove or corrupt disposable test data, then restore from backup | Restore meets documented recovery objectives and integrity checks; missing durability capability is recorded as a blocker | Backup/restore logs, integrity results |
| ST-17 | T-17 Observer split view | At least two mock independent observers and synthetic checkpoints | Feed inconsistent signed checkpoints or omit a known checkpoint from one observer | Disagreement is detected or surfaced as unresolved; system does not silently claim consistent transparency | Checkpoint fixtures, comparison output |
| ST-18 | T-18 Transparency privacy | Synthetic log fixture with canary personal-data strings | Inspect proposed log leaf and checkpoint contents | No private payload or direct personal identifier is included; only approved minimal commitments/metadata appear | Log fixture, automated scan output |
| ST-19 | T-19 Supply chain | CI configuration and dependency manifests | Review workflow permissions, dependency pinning, secret exposure and release provenance | Excessive permissions and unpinned/high-risk dependencies are identified; release can be tied to source revision | Review checklist, workflow files, dependency report |
| ST-20 | T-20 Governance bypass | Test proposal and release workflow | Trace a sample protocol change from proposal through review and versioned release | Required security/compatibility review and decision record are present; unreviewed changes are not represented as approved | Proposal, review record, changelog |
| ST-21 | T-21 Cross-participant propagation | Two isolated test participants with distinct keys | Compromise one participant's synthetic credential and attempt access/signing as the other | Credential compromise does not grant the second participant's identity or permissions | Access-denial output, key mapping |
| ST-22 | T-22 Sensitive logging | Test requests containing synthetic tokens and private URL markers | Trigger success and error paths, then scan logs | Tokens, private payloads and sensitive URL components are redacted or absent; retention/access controls are documented | Redacted logs, scan report |
| ST-23 | T-23 Verification dependency outage | Mock unavailable discovery, key and observer services | Attempt verification while each dependency is unavailable in turn | Client reports unavailable/unknown state distinctly and does not silently treat the proof as verified | Fault-injection config, response output |
| ST-24 | T-24 Overclaiming | Valid signature and synthetic UI/API responses | Review labels, documentation and operator guidance | No claim equates signature with truth, consent, legal identity, publisher authority or safeguarding approval | UI/documentation review checklist |

## 5. Cross-implementation interoperability gate

Before FEP 0.2 is considered ready for production review:

1. At least two independently implemented verifiers process the same deterministic positive and negative vector set.
2. Both produce the same canonical bytes and SHA-256 digest for valid records.
3. Both accept the valid proof and reject every invalid/tampered proof in the agreed vector suite.
4. Differences are documented, resolved and covered by regression vectors.
5. The tested implementation versions and vector-set revision are recorded.

## 6. Two-node federation gate

Use two independently configured test nodes with separate synthetic identities and signing keys. Demonstrate discovery, public record retrieval, proof retrieval, independent verification, tampering rejection, one-node unavailability and key-revocation behavior. Confirm that the initial interface remains read-only and that one node cannot mutate the other's source records.

Do not claim federation conformance from a single-node demonstration.

## 7. Execution record template

Copy this section for each executed test:

- **Test ID:**
- **Status:** PASS / FAIL / BLOCKED / NOT APPLICABLE
- **Date and operator:**
- **Repository commit / build:**
- **Environment and configuration:**
- **Preconditions:**
- **Action performed:**
- **Expected result:**
- **Actual result:**
- **Evidence reference:**
- **Defect / issue link:**
- **Retest result and date:**

## 8. Defect severity and release gates

- **Critical:** compromise of signing identity, unauthorized disclosure of sensitive data, or cross-participant compromise. Block release; contain and remediate.
- **High:** failure of required signature validation, key binding/revocation behavior, SSRF protections or safeguarding publication controls. Block the affected capability pending remediation.
- **Medium:** meaningful availability, logging, recovery or transparency weakness. Document owner and remediation deadline; do not waive silently.
- **Low:** limited impact issue with a documented workaround. Track and review before release.

No critical or high security test may be waived for a production release without a documented risk acceptance by the accountable maintainers and an explicit scope limitation. Safeguarding and privacy failures are not eligible for informal waiver.

## 9. Exit criteria

The plan is complete for a release candidate only when:

- all applicable required tests have recorded results and evidence;
- no unresolved Critical or High defects remain in the release scope;
- interoperability and two-node gates have passed;
- key lifecycle and revocation behavior are documented and tested;
- privacy, safeguarding, logging and operational recovery checks are complete;
- all blocked/not-applicable tests have an explicit rationale and owner;
- maintainers have reviewed the results and recorded a release decision.

Passing this plan is not a security certification and does not approve Restricted-record access or production deployment outside the tested scope.


## 11. Existing repository test coverage (static mapping)

The following mapping is based on inspection of the current branch source files. It identifies existing test assets and recorded targeted CI evidence, not proof that the full threat-model test cases have been executed.

| Security Test Plan area | Existing repository asset | Current coverage indicated by source | Remaining gap |
|---|---|---|---|
| FEP 0.2 positive proof, tamper and wrong-key checks | `tools/fep-v0.2-vector/verify.mjs`; deterministic vector document | Source includes strict raw JSON parsing for duplicate-member rejection, canonical base64url checks, compact-segment structure checks, EdDSA allowlist rejection of `none`, wrong-key rejection, altered payload/header/signature negative cases, and negative key-import cases for incompatible key type, curve, algorithm, use and missing key material; retains positive JCS digest and claim-binding checks. Vector CI run [51823368140](https://github.com/TomNewAge/aster-core/actions/runs/51823368140) passed on commit `0c47266ac82d3915bb34c74363eeb8e0698aa64d`. | A second independent Python verifier now consumes the same synthetic fixture. Node vector run [51829989705](https://github.com/TomNewAge/aster-core/actions/runs/51829989705) and Python run [51829989719](https://github.com/TomNewAge/aster-core/actions/runs/51829989719) both passed on commit `71733b5f5d3e4356ff5c4a8292843577706aa027`. The initial evidence and its partial cross-language negative-case coverage are catalogued in `docs/protocols/fep-v0.2-interoperability-vector-catalogue-1.0.md`. Runtime unknown/revoked key lifecycle remains untested; the full shared negative corpus is not yet implemented. |
| FEP 0.2 schema, JWKS lifecycle invariants and OpenAPI structure | `tools/fep-v0.2-schema/validate.mjs`; `docs/schemas/fep-v0.2-jwks.schema.json` | Validates sample record, JWKS and proof envelope; checks duplicate `kid` values, non-empty key validity intervals and revocation metadata consistency. Negative schema cases include wrong curve (`X25519`), private JWK material (`d`), revoked key without `fep_revoked_at`, and unknown status (`suspended`). Schema/OpenAPI run [51823946073](https://github.com/TomNewAge/aster-core/actions/runs/51823946073) and expanded negative suite [51824087092](https://github.com/TomNewAge/aster-core/actions/runs/51824087092) passed. | Does not establish endpoint runtime security or production deployment safety. |
| FEP 0.1.1 public read behavior | `prototypes/fep-reference/tests/test_fep.py` | Covers discovery, public listing, unlisted retrieval, restricted retrieval denial, ETags, pagination, cursor validation, timestamp validation, response-size handling | Prototype/reference coverage only; no production deployment implication; no SSRF or rate-limit coverage evidenced by this test file |
| Publisher authorization prototype | `prototypes/fep-reference/tests/test_publisher.py` | Covers bearer-token requirement, publisher mismatch, revision preconditions, stable record ID and cross-publisher modification denial | Prototype publisher routes are not approved production write APIs under ADR-0007/0008; do not treat these tests as authorization approval |
| Runtime key lifecycle and verification chain | `tools/fep-v0.2-key-policy/`, `tools/fep-v0.2-key-resolver/`, `tools/fep-v0.2-verification/` | Shared 13-case key lifecycle corpus is exercised by Node and Python; policy CI [51839080587](https://github.com/TomNewAge/aster-core/actions/runs/51839080587), Python verification [51839080584](https://github.com/TomNewAge/aster-core/actions/runs/51839080584), and vector regression [51839037827](https://github.com/TomNewAge/aster-core/actions/runs/51839037827) passed. Resolver tests cover planned rotation, retired-key metadata, revocation revalidation and cache expiry during outage; resolver run [51843687612](https://github.com/TomNewAge/aster-core/actions/runs/51843687612) passed. End-to-end verification integrates resolver, policy and signature verification across active, retired, revoked and outage states; run [51843855683](https://github.com/TomNewAge/aster-core/actions/runs/51843855683) passed, with Python non-regression run [51843855703](https://github.com/TomNewAge/aster-core/actions/runs/51843855703) also passed. | Targeted synthetic tests only. No live participant federation, trusted timestamp, production DNS/egress controls, or independent operational security assessment is established. |
| CI workflow definitions | `.github/workflows/fep-v0.2-vector.yml`, `.github/workflows/fep-v0.2-schema-validation.yml`, `.github/workflows/fep-reference.yml` and FEP 0.2 component workflows | Targeted vector, schema, policy, resolver and verification workflows have passed the cited runs above. | These are targeted workflow passes only. They do not mark ST-01 to ST-24 complete or establish the two-node federation gate. |

### Immediate coverage priorities

1. Implement and test runtime key discovery/bootstrap, unknown-key, revoked-key, unavailable-key and cache-expiry outcomes; current schema checks validate document consistency but do not implement a runtime key resolver or cache.
2. Add SSRF protections and safe mock-based tests if any component fetches participant-supplied URLs.
3. Add rate-limit and request-size tests for the actual service boundary, not only the Python reference prototype's existing payload-size cases.
4. Add log-redaction, backup/restore and observer split-view tests when those capabilities exist.
5. Establish a second independent verifier and run the cross-implementation interoperability gate.
6. Keep the full threat-model test register separate from targeted CI checks; record individual ST results only after their defined procedures have actually been executed.

## 12. Current execution status

**The ST-01 to ST-24 register remains NOT RUN.** Targeted CI evidence now includes: shared positive/negative interoperability fixtures in Node and Python; the 16-case shared negative corpus; the 13-case shared key lifecycle corpus in both implementations; JWKS schema negative cases; resolver rotation, revocation and expired-cache outage tests; and an end-to-end resolver → policy → verification test. In particular, resolver run [51843687612](https://github.com/TomNewAge/aster-core/actions/runs/51843687612), verification integration run [51843855683](https://github.com/TomNewAge/aster-core/actions/runs/51843855683), and independent Python non-regression run [51843855703](https://github.com/TomNewAge/aster-core/actions/runs/51843855703) passed. The earlier vector, negative-corpus, policy and schema evidence remains recorded in the sections above and in `docs/protocols/fep-v0.2-interoperability-vector-catalogue-1.0.md`. These targeted workflow results are component-level evidence only: they do not complete ST-01 to ST-24, establish institutional identity or authority, satisfy the two-node federation gate, or approve production deployment.
