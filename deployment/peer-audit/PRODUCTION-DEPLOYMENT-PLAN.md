# ASTER Peer Audit — Two-Provider Production Deployment Plan

**Status:** proposal for review; no infrastructure has been provisioned.
**Baseline:** PR #11, reference commit `08a0c14c69022df5405f295d0db02d861f08a40e`.
**Deployment model:** two independently administered receipt operators, one per cloud provider, with independent network, certificate authority, receipt-signing identity, SQLite database, backup domain and monitoring path.

This document is an implementation and decision plan. It is not a deployment script and contains no live hostnames, credentials, cloud resource IDs or production certificates. Do not execute provisioning until the approval gates at the end have been completed.

## 1. Target architecture

### 1.1 Trust and service topology

- **Operator A:** cloud provider A, separate cloud account/subscription, region A, VPC/VNet A, private service identity, SQLite A, receipt Ed25519 key A, mTLS CA A.
- **Operator B:** cloud provider B, separate cloud account/subscription, region B, VPC/VNet B, SQLite B, receipt Ed25519 key B, mTLS CA B.
- **Publisher/orchestrator:** runs outside both operator failure domains (a third provider or an independently administered control environment). It has a distinct client certificate and bearer token for each operator.
- **Witnesses:** 2-of-3 Ed25519 witness threshold. Each private witness key is controlled by its own custodian and is never copied to either receipt operator. Both operators receive the same versioned public witness set.
- **Monitoring:** an external monitoring account polls both operator endpoints independently and alerts without relying on either operator's own host.
- **Backups:** each operator produces its own SQLite online backup. Encrypted copies are retained in a separate account/provider and, ideally, a separate administrative domain.

A receipt operator is not a replica of the other operator. Both independently validate and persist the same publication. The orchestrator accepts a write only when the configured quorum and pinned primary have acknowledged. The two-node deployment therefore has **2-of-2 availability**: if either operator is unavailable, new publication and trusted-head recovery intentionally stop. Do not weaken this to 1-of-2 silently.

### 1.2 Provider selection

Candidate pairings (not selected):

| Option | Provider A | Provider B | Notes |
|---|---|---|---|
| A | AWS | Microsoft Azure | Broad service coverage; separate IAM and billing domains |
| B | AWS | Google Cloud | Separate IAM, network and object-lock ecosystems |
| C | Azure | Google Cloud | Similar independence; validate regional and operational fit |

The selected pair must use distinct legal/admin ownership where practical, distinct billing accounts, separate identity administrators and separate support/escalation channels. Two regions in one provider are not two independent providers. Two projects under one root organization may still share a critical control plane.

**Decision required:** select providers, regions, account ownership, data residency and who administers each operator.

## 2. Network and perimeter

### 2.1 Network segmentation

Create one dedicated network per operator. Do not peer the two operator VPCs/VNets by default.

- Receipt service: one small hardened VM or single-node container host per provider, one process per SQLite file.
- Database and backup directories: encrypted persistent block volume, mounted only by the service identity.
- Management plane: separate admin subnet or identity-aware bastion; no SSH/RDP from the public internet.
- Inbound receipt API: TCP 9443 only from the orchestrator's fixed egress addresses or a private cross-cloud path.
- Monitoring: allow only the external monitoring egress identities/IPs to the protected health/monitoring routes.
- Egress: allow DNS, time synchronization, package/image registry and the selected backup destination only. Deny broad outbound access by default.
- No direct operator-to-operator write path is required. Each receives the publisher's same publication independently.

Prefer private connectivity (provider VPN/interconnect) if the orchestrator has a stable third network. Otherwise expose a narrowly allowlisted public endpoint with mTLS, bearer authentication, provider firewall rules, rate limits and DDoS protection.

A generic HTTPS reverse proxy or WAF must **not** terminate and discard client-certificate identity. Either use TLS pass-through to Node's HTTPS listener, or explicitly design and audit a trusted mTLS-terminating gateway that forwards authenticated identity over a separately protected channel. The current reference server expects the client certificate at the Node TLS endpoint.

### 2.2 Network policy

- Inbound: deny by default; allow TCP 9443 from approved publisher egress and monitoring sources only.
- Admin: just-in-time privileged access with MFA and recorded sessions.
- Outbound: deny by default; explicitly allow required backup and time endpoints.
- Rate limits: retain application throttling and add provider-level connection/request controls.
- DDoS: provider-native network protection; do not rely on the receipt API as the only defence.
- Time: use provider time service plus monitoring for clock drift; receipt timestamps are security-relevant.

**Decision required:** private cross-cloud path versus public mTLS endpoints; fixed egress IP ownership; admin access model; allowed regions.

## 3. DNS and endpoint identity

Use two distinct stable FQDNs, for example:

- `receipt-a.<approved-domain-A>`
- `receipt-b.<approved-domain-B>`

Prefer separately administered DNS zones or registrar/provider control planes. Enable DNSSEC where supported and maintain independent registrar recovery contacts and MFA. Do not place both names behind a single shared load balancer, CDN, DNS failover alias or provider-managed proxy that becomes a common dependency.

The orchestrator must be configured with both endpoint URLs and their own CA/client certificate/token/public receipt key pins. DNS resolution must not change the pinned receipt-signing identity. A DNS change alone must never authorize a new operator key.

Suggested initial TTL: 300 seconds; lower only if there is a tested migration need. Maintain an offline record of the expected FQDN, provider, region, endpoint IP ownership, certificate SAN and public-key fingerprints.

**Decision required:** domain ownership, DNS provider(s), exact hostnames, DNSSEC responsibility and TTL.

## 4. Certificates and cryptographic identities

### 4.1 Separate identities

Each operator gets all of the following, generated and stored separately:

1. Server TLS private key and certificate.
2. Operator-specific CA trust root (or dedicated intermediate under an agreed offline root).
3. Publisher client certificate accepted by that operator.
4. Bearer token unique to that operator.
5. Ed25519 receipt-signing key and independently pinned public key.

The two operators must not share TLS private keys, CA private keys, receipt-signing keys, bearer tokens or database credentials. Witness private keys remain with their custodians and are never deployed to receipt hosts.

### 4.2 mTLS lifecycle

- Issue short-lived certificates (proposed 90 days; approval required).
- Use separate CA trust domains for A and B. Keep CA private keys offline or in a suitable managed HSM/KMS workflow.
- Pin the authorized client certificate fingerprint in each operator configuration in addition to validating the CA chain.
- Rotate with an overlap window: issue new certificate → add new fingerprint → deploy new client/server certificate → validate both directions → remove old fingerprint → revoke old certificate.
- Alert at 30, 14 and 7 days before expiry; alert immediately on unexpected certificate change.
- Keep an offline revocation and emergency replacement procedure. Confirm the Node TLS listener's revocation behaviour before claiming CRL/OCSP enforcement; the current reference code uses CA validation plus explicit fingerprint allowlisting.

The existing helper script is a reference certificate-generation aid, not a production CA lifecycle controller. Production issuance, renewal, revocation and inventory must be managed by the selected certificate authority process.

### 4.3 Ed25519 key lifecycle

- Generate receipt keys separately on each operator host or in an approved HSM/secret-management boundary.
- Export only public keys to the orchestrator's explicit trust configuration.
- Never silently replace a receipt public key behind the same publisher ID. Use a versioned operator identity or explicit dual-pin transition with historical verification.
- Witness rotation creates a new immutable witness-set version and new witness IDs. Both operators must provision the exact same public set before producers switch.
- Retain old public keys and witness sets for verification of historical receipts.
- Test backup/recovery of key metadata and trust pins without copying private keys to the other operator.

**Decision required:** CA model, certificate lifetime, issuance service, HSM/KMS requirements, Ed25519 private-key custody, witness custodians and rotation approval authority.

## 5. Secrets and access control

Use one secrets manager per provider (for example AWS Secrets Manager/KMS for A and Azure Key Vault for B, or the equivalent selected services). Do not use a single cross-cloud secret store as the only authority for both operators.

- Operator A runtime identity can read only A's TLS key, receipt key, bearer token and database encryption material.
- Operator B runtime identity can read only B's corresponding secrets.
- The publisher has separate read access to its A and B client identities/tokens and public receipt-key pins; it cannot read operator private keys.
- Witness custodians do not grant either operator access to witness private keys.
- No secret values in Git, image layers, Compose environment literals, logs, crash dumps or CI output.
- Prefer workload identity over long-lived cloud access keys.
- MFA and just-in-time access for human operators; separate break-glass identities with audited use.
- Quarterly access review and immediate removal of departed personnel.
- Secret versioning, rotation history and restore procedure must be tested.

The current example JSON files are templates only. Replace all placeholder fingerprints and file paths during approved provisioning; never commit populated production configs or secrets.

## 6. Storage and runtime

- One service process and one SQLite database per operator.
- Encrypted persistent block storage with provider-managed encryption; use customer-managed keys if required by the agreed threat model.
- SQLite WAL and FULL synchronous settings remain enabled by the receiver.
- Database and WAL files are writable only by the service account; mount secrets read-only.
- Keep the service image immutable and pinned by digest, not a floating tag.
- Build from a reviewed commit in CI, generate an SBOM, scan dependencies/image and sign the image before release.
- Deploy the same reviewed application version to A and B, but keep independent rollout approval and rollback controls.
- Do not use shared network filesystems or multi-host SQLite access.
- Monitor disk capacity, WAL growth, database integrity and write latency.

The current design is single-writer SQLite per operator. It is not a replicated database or cross-provider consensus system. Do not add a shared writable database to both operators.

## 7. Backup, retention and restoration

### 7.1 Backup policy proposal

Use the existing online SQLite backup CLI; do not copy a live database file while WAL writes are active.

Candidate initial policy (requires approval):

- Online backup every 15 minutes.
- Daily immutable full backup retained 35 days.
- Monthly immutable backup retained 12 months.
- Encrypt before upload; use a distinct backup key per operator.
- Store A backups outside A's primary account/provider and B backups outside B's primary account/provider.
- Enable object versioning and immutable retention/WORM where available.
- Keep backup manifests with operator ID, timestamp, file size, SHA-256 digest, application version and `PRAGMA integrity_check` result.
- Never replicate private receipt or witness keys as part of the database backup.

A backup is not a trusted head. After restore, compare the restored operator's latest durable receipt and checkpoint against the other operator and the pinned public trust configuration. Any mismatch remains quarantined; do not auto-advance trust or use TOFU.

### 7.2 Restore sequence

1. Declare the operator unavailable and freeze its publication writes.
2. Preserve the failed host/database for forensic review if possible.
3. Select the newest verified immutable backup and validate its manifest and SHA-256.
4. Restore to a new database path; run SQLite integrity check.
5. Start the service in an isolated validation network, not public production traffic.
6. Fetch and verify the latest receipt from the other operator; compare participant, publication digest, tree size, Merkle root, witness set and pinned operator key.
7. Reconcile any lag using the existing append-only consistency proof path; never accept a same-size different-root state.
8. Obtain independent operator approval, then switch the endpoint back into service.
9. Record RPO/RTO achieved and retain incident evidence.

### 7.3 Recovery targets

Suggested targets are proposals, not commitments:

| Metric | Initial target for approval |
|---|---:|
| RPO | 15 minutes |
| RTO for one operator | 60 minutes |
| Backup integrity check | Every backup |
| Restore drill | Quarterly |
| Cross-provider backup copy | Within 30 minutes |

**Decision required:** retention, backup cadence, encryption/key custody, backup destination, RPO/RTO and restore approvers.

## 8. Monitoring and alerting

Monitoring must be external to both operator accounts and must poll each endpoint independently. The current protected endpoints provide a starting point:

- `GET /healthz`: service health and durable receipt count.
- `GET /v1/monitor`: database integrity, participant and receipt counts, security alert count.
- `GET /v1/alerts?limit=...`: persisted stale replay, split-view and invalid-extension events.

The endpoints currently provide polling data, not a complete metrics exporter or outbound notification system. A separate monitor/alerting service is required; do not claim Prometheus, PagerDuty, email or SIEM integration until actually configured and tested.

### 8.1 Alert rules proposal

| Signal | Proposed severity / trigger |
|---|---|
| Operator health check fails | Critical after 2 consecutive 30-second checks |
| Quorum unavailable | Critical immediately on failed publication/recovery |
| Split-view or invalid receipt | Critical immediately; freeze publication and investigate |
| Stale replay / invalid extension | High immediately |
| No new receipt when expected | High after 2 expected publication intervals |
| SQLite integrity not `ok` | Critical immediately |
| Disk usage | Warning at 70%, critical at 85% |
| Certificate expiry | Warning 30 days; high 14 days; critical 7 days |
| Backup age | High when older than 2 backup intervals |
| Restore drill missed | High after scheduled window |
| Clock drift | Warning >2 seconds; critical >5 seconds |

The monitor must track both operators and compare their latest trusted heads, not just individual process liveness. Alert delivery itself needs a tested secondary route and an owner/on-call schedule.

**Decision required:** monitoring provider, alert channels, severity thresholds, publication cadence, on-call ownership and incident response time.

## 9. Failover and disaster-recovery playbooks

### Scenario A — Operator A unavailable

- Keep B online but do not lower quorum from 2-of-2.
- Alert publisher and operator owners.
- Stop new publication/trusted-head advancement until A is restored or an explicitly approved quorum policy change is reviewed.
- Restore A from its latest verified backup or rebuild it from the independently validated history.
- Compare A and B heads before resuming.
- Record outage, data-loss window and recovery evidence.

### Scenario B — Operator A/B returns a different head

- Freeze publication immediately.
- Preserve both receipt bundles and security logs.
- Do not choose the newest timestamp or largest tree automatically.
- Verify signatures, participant namespace, witness set, consistency proof and publication digest.
- Escalate to both independent operators and witness custodians.
- Resume only after a documented resolution and explicit trust-anchor decision.

### Scenario C — Receipt key or TLS CA compromise

- Revoke/disable the affected client certificate and bearer token.
- Remove compromised fingerprint from allowlist.
- Freeze that operator's receipts; do not re-pin a replacement key silently.
- Establish a new versioned publisher identity/key pin with dual-control approval.
- Verify historical receipts under the old public key and new receipts under the new key.
- Preserve forensic evidence and rotate any credentials potentially exposed in the same boundary.

### Scenario D — Database corruption or accidental rollback

- Stop the service and preserve the original database/WAL files.
- Restore a verified backup to a new path.
- Compare trusted head against the other operator and pinned checkpoint.
- Reject any rollback or same-size fork; never use local DB contents alone as the authority.
- Conduct a restore drill post-incident.

### Scenario E — DNS or provider control-plane incident

- Do not redirect both names to one surviving provider.
- Keep operator identities and receipt-key pins unchanged.
- Use pre-approved alternate IP/endpoint records only after certificate SAN, mTLS and key pin validation.
- If the provider account is compromised, treat the operator's host and credentials as potentially compromised even if its API responds.

## 10. Acceptance tests before production

Run the following against staging in both provider accounts, with evidence retained:

1. **Isolation:** prove A cannot read B's secrets, disks, backups or control plane; and vice versa.
2. **mTLS:** reject no certificate, wrong CA, expired certificate, unlisted fingerprint and wrong bearer token.
3. **DNS:** verify each FQDN resolves to the intended provider and a DNS change cannot bypass receipt-key pinning.
4. **Quorum:** publish with both operators; remove either operator and confirm publication fails closed.
5. **Split-view:** inject same-size different-root and divergent publication digest; verify critical alert and no trust-head advancement.
6. **Replay:** replay an old receipt and verify rejection/alert.
7. **Key rotation:** rotate A TLS client/server certificate using overlap; confirm B unaffected; rotate receipt key using a versioned identity and verify historical receipts.
8. **Witness rotation:** provision a new immutable 2-of-3 set on both operators; test missing/invalid witness signatures.
9. **Backup:** restore each operator into a clean environment and verify integrity and trusted-head reconciliation.
10. **Provider outage:** simulate complete loss of A and B separately; prove no hidden dependency on one provider for both services.
11. **Monitoring outage:** disable the primary alert channel and confirm the secondary path receives the event.
12. **Recovery drill:** measure actual RPO/RTO and record sign-off from both operator owners.

Release gate: all critical tests pass, security review findings are closed or formally accepted, backup restore evidence is current, and both operators approve the runbook.

## 11. Decisions requiring Tom's approval

No production resources should be provisioned until these choices are confirmed:

| ID | Decision | Proposal / default for discussion |
|---|---|---|
| D1 | Cloud providers | AWS + Azure (alternative: AWS + GCP) |
| D2 | Regions and data residency | One region per provider; approve country/region pair |
| D3 | Operator ownership | Two separately administered teams/accounts; name accountable owners |
| D4 | Network exposure | Private cross-cloud path preferred; otherwise allowlisted public mTLS |
| D5 | DNS/domain | Two distinct FQDNs and separately controlled DNS zones |
| D6 | Certificate authority | Separate operator CA trust domains; 90-day leaf certificates |
| D7 | Key custody | Receipt keys in each operator's approved key boundary; three independent witness custodians |
| D8 | Secret managers | Provider-native secret manager per operator |
| D9 | Storage | Encrypted single-host persistent block volume per operator |
| D10 | Backups | 15-minute cadence; immutable cross-provider copies |
| D11 | Retention | 35 days daily + 12 months monthly |
| D12 | Recovery objectives | RPO 15 minutes; RTO 60 minutes |
| D13 | Quorum | 2-of-2 for initial two-provider deployment; accept loss of write availability if either is down |
| D14 | Monitoring | External service, named on-call owners and alert channels |
| D15 | Budget | Monthly infrastructure, storage, backup, egress, certificates, monitoring and support ceilings |
| D16 | Deployment authorization | Explicit approval before any cloud, DNS, CA, secret or production host changes |

### Approval record

For each decision, record: selected value, owner, approver, date, evidence/constraints and rollback plan. Items D1–D16 are currently **unapproved**. This document does not grant deployment permission.

## 12. Implementation phases after approval

- **P0 — Decisions and threat model:** resolve D1–D16; assign operator and witness custodians.
- **P1 — Infrastructure-as-code:** create reviewed Terraform/OpenTofu modules for the two provider accounts, networks, firewall policy, disks, backup stores and monitoring identities. Keep provider state backends separate and encrypted.
- **P2 — Identity bootstrap:** issue operator-specific CA chains, mTLS identities, bearer tokens and Ed25519 receipt keys; record public pins and witness set.
- **P3 — Staging deployment:** deploy one instance per provider with immutable image digests and external monitoring.
- **P4 — Resilience validation:** execute acceptance tests, restore drills, provider-loss and split-view exercises.
- **P5 — Production authorization:** obtain separate sign-off from both operator owners and Tom; only then schedule production rollout.
- **P6 — Operational handover:** publish runbooks, escalation matrix, rotation calendar, backup evidence and quarterly exercise schedule.

No phase after P0 should begin without the required approval. The existing Compose file remains a local/single-operator reference template; it is not a multi-cloud production orchestrator.
