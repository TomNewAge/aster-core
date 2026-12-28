# ASTER-CORE — Cloud Pair and Network Strategy Evaluation

**Status:** decision support; no provider selected and no infrastructure provisioned or changed.  
**Scope:** compare AWS + Azure, AWS + Google Cloud, Azure + Google Cloud; evaluate public mTLS endpoints versus private connectivity.  
**Baseline:** two independently administered receipt operators, external publisher and monitoring, independent keys, per-operator SQLite, off-provider backups, fail-closed 2-of-2 publication quorum.  
**Currency:** planning estimates in USD/month, before tax; not provider quotes.

## 1. Executive decision

All three provider pairs can implement the required design. There is no defensible universal winner without knowing existing accounts, operator ownership, target regions, data residency, team expertise and support arrangements.

**Provisional recommendation:** select the pair that offers the strongest *administrative independence* and the lowest operational friction, not the pair with the cheapest VM. If no existing organizational constraint decides the matter, AWS + Azure is a reasonable default shortlist because both have mature equivalents for compute, network perimeter, managed secrets/keys, DNS, immutable object storage and monitoring. AWS + GCP is equally credible and may be attractive where GCP operations or pricing are already familiar. Azure + GCP is viable, but should be chosen on the same evidence rather than assumed to be cheaper.

**Network recommendation for the first production stage:** public, fixed-address, allowlisted HTTPS endpoints with end-to-end mTLS, separate bearer credentials, provider firewalls, rate limits and pinned Ed25519 receipt keys. Do not expose a general public API. Do not build a dedicated cross-cloud circuit for this low-volume receipt workload unless a regulatory, contractual or threat-model requirement makes internet transport unacceptable.

This is a recommendation for design review only. It is not approval to deploy.

## 2. Pairing comparison

| Dimension | AWS + Azure | AWS + GCP | Azure + GCP |
|---|---|---|---|
| Compute / small host | EC2 + Azure VM | EC2 + Compute Engine | Azure VM + Compute Engine |
| Network primitives | VPC + VNet; security groups/NSGs; VPN; Direct Connect/ExpressRoute | VPC + VPC; security groups/firewall rules; VPN; Direct Connect/Cloud Interconnect | VNet + VPC; NSGs/firewall rules; VPN; ExpressRoute/Cloud Interconnect |
| Private service access | PrivateLink + Private Link | PrivateLink + Private Service Connect | Private Link + Private Service Connect |
| Secrets / key services | Secrets Manager + KMS / Key Vault | Secrets Manager + KMS / Secret Manager + Cloud KMS | Key Vault + Cloud KMS / Secret Manager |
| Immutable backup object storage | S3 Object Lock | S3 Object Lock + Cloud Storage Bucket Lock | Azure immutable Blob + Cloud Storage Bucket Lock |
| DNS / traffic management | Route 53 + Azure DNS / Traffic Manager | Route 53 + Cloud DNS | Azure DNS / Traffic Manager + Cloud DNS |
| Operational trade-off | Broad mature service coverage; two distinct IAM and networking models | Strong cloud-native primitives; cross-cloud IAM and policy translation still required | Strong primitives; Azure identity/network model must be operated alongside GCP IAM/VPC |
| Main risk | Shared corporate identity, billing, DNS or support ownership can negate provider separation | Shared organization/identity administration or a common publisher/monitoring dependency | Same; plus ensure two teams can competently operate both IAM models |
| Assessment | **Shortlist** | **Shortlist** | **Viable** |

### 2.1 AWS + Azure

**Strengths**
- Mature equivalents for the complete baseline: VM compute, network firewalling, managed secrets and encryption keys, DNS, immutable object storage, audit logs and monitoring.
- S3 Object Lock and Azure Blob immutable storage both support WORM-style retention controls.
- Easy to assign one operator to each cloud with separate billing and access administrators.

**Risks and dependencies**
- IAM is not portable: AWS IAM roles/policies and Azure Entra identities/RBAC need separate least-privilege reviews.
- Network policy, private DNS, certificate integration and logging must be maintained twice.
- A shared Microsoft tenant, central identity team, shared DNS registrar or common privileged administrators can create a hidden common control plane.
- Azure egress and AWS egress must be modelled for the chosen regions and traffic pattern.

**Operational view:** good default if the team already knows both platforms or if organizational separation naturally maps to AWS and Azure accounts.

### 2.2 AWS + Google Cloud

**Strengths**
- Clear separation between AWS IAM/VPC and Google Cloud IAM/VPC.
- S3 Object Lock and Cloud Storage retention/Bucket Lock provide suitable immutable-storage patterns.
- Compute Engine offers per-second billing after the first minute; small general-purpose instance pricing is transparent by vCPU and memory.
- Google documents cross-cloud connectivity options including Cloud VPN and Cloud Interconnect.

**Risks and dependencies**
- Workload identity federation, service-account impersonation and cross-cloud backup permissions need careful design; do not use long-lived access keys as a shortcut.
- GCP VPC firewall, Cloud NAT, Cloud Logging and Cloud Monitoring concepts differ from AWS equivalents.
- Cloud Interconnect is not a cheap substitute for a low-volume HTTPS API: dedicated connectivity carries hourly and data-transfer charges.
- Ensure the selected GCP region satisfies the same residency and recovery objectives as the AWS region.

**Operational view:** attractive where GCP expertise already exists or where the independent operator can own GCP without relying on the AWS administrator.

### 2.3 Azure + Google Cloud

**Strengths**
- Both offer mature VM, VPC/VNet, private service access, managed key, secret, logging and immutable backup services.
- Azure Blob immutability and Google Cloud Storage retention controls can be used for separate off-site backup copies.
- Strong separation is possible if subscriptions/projects, billing and human administrators are genuinely independent.

**Risks and dependencies**
- Azure Entra/RBAC and GCP IAM require separate lifecycle and incident procedures.
- Azure DNS/Traffic Manager and Cloud DNS have different failover semantics; keep operator endpoint identity independent of DNS.
- Cross-cloud backup egress and restoration costs must be measured, not inferred from storage prices alone.
- Confirm that the selected regions and support plans meet the same operational coverage.

**Operational view:** fully viable if these are the two providers with the strongest existing ownership and expertise. No evidence currently supports selecting it on price alone.

## 3. Network strategy evaluation

### Option N1 — Public endpoints with end-to-end mTLS

**Shape**
- One public FQDN and static endpoint per operator, each in its own provider and DNS administration boundary.
- TCP 9443 (or an explicitly approved HTTPS port) permitted only from publisher and monitoring egress addresses.
- TLS client-certificate validation occurs at the Node HTTPS service; separate CA roots and client-certificate fingerprints per operator.
- Separate bearer token per operator, application-level rate limits, provider firewall rules and DDoS controls.
- Ed25519 receipt-signing public keys remain independently pinned by the publisher.
- No operator-to-operator network path; no shared load balancer, CDN or DNS failover alias in front of both.

**Advantages**
- Lowest fixed cost and simplest first deployment.
- No dependency on a third-party network carrier or a dedicated interconnect.
- Easy to test from an external publisher and independent monitoring account.
- Failure domains remain separate if DNS, credentials, accounts and operators are separate.

**Risks**
- Internet routing and source-IP changes can cause availability issues; publisher egress must be stable.
- Public attack surface remains present even when the API is allowlisted.
- IP allowlisting is brittle for dynamic publisher/monitoring egress.
- A proxy/WAF that terminates TLS and drops the client certificate breaks the current service trust boundary unless a separately trusted gateway identity-forwarding design is implemented and audited.
- DNS or certificate misconfiguration can cause outage; DNS alone must never authorize a new receipt key.

**Required controls**
- Static publisher and monitor egress addresses; allowlist changes under change control.
- TLS 1.2+ (prefer TLS 1.3 where compatible), independent CA roots, client certificate fingerprint pinning, independent bearer tokens.
- Provider firewall, application throttling, request-size limits, DDoS protection and alerting.
- No secrets in URLs, logs or health responses.
- External synthetic checks from at least two independent networks.
- Test wrong CA, missing certificate, expired certificate, unpinned fingerprint, wrong token, spoofed forwarded-certificate headers and DNS change.

**Assessment:** preferred initial production transport for this workload, subject to security review and the current Node TLS listener remaining the mTLS trust endpoint.

### Option N2 — Private overlay using site-to-site IPsec VPN

**Shape**
- Publisher/control environment connects separately to each provider over IPsec VPN.
- Each operator endpoint uses private addressing; separate tunnel and routing policy per provider.
- No direct A-to-B peering required.
- Independent public break-glass path is not enabled by default; recovery access is through separately controlled admin access.

**Advantages**
- Reduces public exposure of the receipt API.
- Useful where a publisher has a stable network location and a fixed set of private routes.
- Lower recurring cost than dedicated physical interconnect in many small deployments.
- Can retain mTLS and application authentication as defence in depth.

**Risks**
- VPN gateway availability, tunnel negotiation, routing, MTU and overlapping CIDRs become production dependencies.
- A VPN does not remove the need for mTLS or receipt-key pinning.
- If the publisher is hosted in a third cloud, that cloud becomes a connectivity dependency and must be treated as a separate failure domain.
- Two VPNs, route tables and monitoring systems increase operational complexity.
- Provider gateways may have minimum hourly charges even when traffic is low.

**Assessment:** viable second-stage option if a stable publisher network exists or public API exposure is rejected by policy. Prefer active/standby or redundant tunnels only where the RTO requirement justifies their cost.

### Option N3 — Dedicated private interconnect / cross-cloud carrier

**Shape**
- Dedicated connectivity via provider interconnect services and/or a network carrier, with independent circuits and routing.
- Potentially a neutral network hub, with separate attachments into each provider.

**Advantages**
- More predictable path, latency and bandwidth.
- Avoids ordinary public internet transit for the covered traffic.
- Appropriate for sustained high-volume, latency-sensitive or contractually restricted workloads.

**Risks**
- Fixed recurring port, attachment, carrier and cross-connect charges.
- Provisioning lead time, location availability and carrier dependency.
- Additional routing/BGP and failover expertise required.
- A single carrier or exchange can become a new shared failure domain.
- Excessive for small signed receipt and proof payloads unless volume or compliance requirements change materially.

**Assessment:** not recommended for initial ASTER-CORE production. Revisit only with measured traffic, a compliance requirement or a formal network SLA.

## 4. Network decision matrix

Scores are qualitative for the current workload: 1 = weak, 5 = strong. They are not vendor ratings.

| Criterion | Public mTLS | IPsec VPN overlay | Dedicated interconnect |
|---|---:|---:|---:|
| Initial cost | 5 | 3 | 1 |
| Low ongoing operational burden | 5 | 3 | 1 |
| Minimal public API exposure | 2 | 4 | 5 |
| Predictable latency | 2 | 3 | 5 |
| Suitability for low-volume receipts | 5 | 4 | 1 |
| Ease of external publisher integration | 5 | 3 | 2 |
| Provider independence | 4 | 3 | 3 |
| Recovery simplicity | 4 | 2 | 2 |

**Important:** network privacy is not equivalent to operator independence. A private VPN routed through one shared hub, one DNS provider or one administrator can introduce a common failure domain. Conversely, public endpoints can remain strongly authenticated and isolated when designed correctly.

## 5. Indicative monthly budget

These are planning envelopes, not quotes. They assume:
- Two single-instance receipt operators, each approximately 2 vCPU / 4 GiB RAM.
- One encrypted 100 GiB persistent disk per operator.
- Low-volume API traffic (under 100 GiB/month of cross-cloud and internet transfer combined).
- Modest off-provider object backups, 30-day log retention and basic external synthetic monitoring.
- No managed Kubernetes, no multi-AZ application cluster, no dedicated 24/7 support plan, no paid SOC/on-call labour, no third-party carrier circuit and no production publisher compute included.
- USD, before taxes, negotiated discounts and currency conversion.

| Cost component | Two-provider baseline, per month |
|---|---:|
| Two small Linux VMs | $50–$140 |
| Two encrypted block disks / snapshots | $15–$45 |
| Off-provider immutable object backups | $5–$25 |
| Secrets, KMS/HSM usage and key operations | $10–$50 |
| Public IP, DNS, basic firewall / ingress | $5–$45 |
| Logs, metrics and external synthetic monitoring | $15–$70 |
| Low-volume egress and backup transfer | $5–$40 |
| **Indicative public-mTLS total** | **$105–$415 / month** |
| Contingency (20–30%) | $20–$125 |
| **Planning envelope** | **approximately $125–$540 / month** |

This envelope excludes a separately hosted publisher/orchestrator if it needs dedicated compute. It also excludes human operations and external security audit, which may exceed infrastructure charges.

### Network cost delta (incremental to the baseline)

| Network option | Planning delta | Notes |
|---|---:|---|
| Public mTLS endpoints | $0–$30/month | Assuming direct TLS listener, static public IPs and no premium WAF/load-balancer tier; provider egress still applies. |
| Two site-to-site VPN paths | approximately +$80–$350/month | Highly region/SKU/tunnel dependent; may be higher with redundant gateways, NAT and data processing. |
| Dedicated private connectivity | approximately +$500 to several thousand USD/month | Carrier, ports, attachments and cross-connects can dominate; obtain location-specific quotes. |

**Budget sensitivity:** the main unknown is not CPU. It is network architecture (NAT gateways, managed load balancers, VPN gateways, WAF tiers), log retention, backup retention, cross-provider egress and whether the publisher/monitoring plane requires its own resilient compute. Avoid committing to a provider based on VM sticker price.

### Pricing evidence and caveats
- AWS EC2 pricing varies by region and instance family; the published T3 reference rates are for US East (N. Virginia), not a European quote.
- Google Compute Engine prices vary by region and machine family; disks and networking are billed separately.
- Azure bandwidth pricing varies by source region and destination; the public pricing page explicitly describes estimates and agreement-dependent variation.
- Google Cloud VPN charges include gateway/tunnel hourly fees and traffic; its published example illustrates that low data volume does not eliminate fixed gateway cost.
- AWS and Azure both document immutable object retention controls; the precise storage and request cost depends on region, class, retention and access pattern.

## 6. Transfer-cost sensitivity

Cross-cloud backup replication can cost more than the receipt API itself. Estimate egress from the source provider, any inter-region transfer, destination storage requests, retrieval and restore egress separately.

For illustration only, at a nominal $0.08–$0.12 per GiB egress rate, 100 GiB/month is about $8–$12; 1 TiB/month is about $82–$123 before other fees. Actual rates are provider-, region- and route-specific. The current GCP VPC pricing page publishes regional transfer tables; Azure publishes tiered internet egress rates; AWS advises reviewing transfer patterns and reducing unnecessary cross-region movement.

Do not assume that “private” means “free”: VPN gateways, interconnect attachments, processing and transfer can all be billable.

## 7. Operational independence requirements (non-negotiable)

The chosen pair only counts as independent if all of these are true:

1. Separate cloud organizations/accounts or subscriptions/projects with distinct billing owners.
2. Distinct privileged administrators and MFA/break-glass custodians.
3. No single identity provider administrator can take over both operator control planes.
4. Separate receipt-signing keys, TLS CAs, bearer tokens and secret stores.
5. Separate DNS zones or independently controlled DNS administration; registrar recovery must not depend on one shared mailbox.
6. Each operator's backup copy is outside its own provider/account and protected by a different credential and immutable retention.
7. External monitoring and publisher control plane do not depend solely on either operator.
8. No shared carrier, DNS failover service, reverse proxy, CI credential or IaC state bucket that can disable both operators.
9. Independent restore drills and operator sign-off.
10. The 2-of-2 quorum remains fail-closed; do not silently publish with only one operator.

## 8. Principal risks and mitigations

| Risk | Impact | Mitigation / evidence required |
|---|---|---|
| Common identity or administrator | Both operators compromised together | Separate identity admins, root accounts, MFA, break-glass and quarterly access review |
| Shared DNS / registrar | Both endpoints can be redirected or disabled | Independent zones/registrar recovery, DNSSEC where supported, pinned receipt keys |
| mTLS terminated by proxy | Client identity lost or spoofed | TLS pass-through or audited trusted gateway; negative tests for forged forwarded headers |
| Public endpoint abuse | Availability loss / resource exhaustion | IP allowlist, provider firewall, DDoS controls, app rate limits, payload limits, external alerts |
| VPN gateway or carrier failure | Publisher cannot reach an operator | Redundant tunnels only if justified; separate paths; test failover and keep quorum fail-closed |
| Egress bill spike | Budget overrun | Budgets, anomaly alerts, flow logs, backup volume caps and monthly cost review |
| Backup compromise / deletion | Recovery unavailable | Off-provider copy, immutable retention, separate key custody, restore drills |
| Provider control-plane compromise | Operator host and secrets may be untrusted | Freeze operator, preserve evidence, independent trust-anchor review; do not automatically re-pin keys |
| Region or legal-residency mismatch | Compliance breach / inability to operate | Select approved regions only after data classification and legal review |
| Two-of-two quorum outage | No new trusted publications while either operator is down | Explicitly accept this availability trade-off or design a separately governed quorum change; never degrade silently |

## 9. Dependencies and decisions required

| Decision | Needed input | Why it blocks final design |
|---|---|---|
| D1 — Provider pair | AWS+Azure, AWS+GCP or Azure+GCP | Determines service mapping and billing |
| D2 — Regions / residency | Approved jurisdiction and latency target | Determines data placement, transfer prices and legal controls |
| D3 — Operator ownership | Named independent administrators/custodians | Proves real administrative separation |
| D4 — Network mode | Public mTLS or IPsec VPN overlay; dedicated interconnect only with justification | Determines topology and fixed cost |
| D5 — Publisher location | Existing host/network, egress IP stability and owner | Needed to decide whether VPN is practical |
| D6 — DNS / registrar | Domain owner, DNS operators, recovery contacts | Avoids common control plane |
| D7 — Data volumes | Receipt size, publication frequency, backup growth, retention | Needed for egress and storage estimates |
| D8 — Availability | RPO/RTO and whether single-instance per operator is acceptable | Determines zones, gateways and redundancy |
| D9 — Monitoring | External provider, notification channel, on-call owner | Determines monitoring cost and incident response |
| D10 — Budget ceiling | Monthly cap and one-time security/audit allowance | Enables final costed design |
| D11 — Security policy | Public API prohibition? VPN requirement? HSM mandate? | May override the provisional network recommendation |

## 10. Recommended staged path (approval-gated)

**Stage 0 — Decide:** confirm D1–D11, select exact regions, agree on threat model and record budget ceiling. No resources created.

**Stage 1 — Design review:** produce provider-specific network diagrams, IAM matrix, DNS plan, certificate lifecycle, backup flows, cost calculator exports and threat model. Still no provisioning.

**Stage 2 — Non-production implementation:** only after explicit approval, create isolated staging accounts/resources and prove mTLS, isolation, restore, alerting and provider-loss tests.

**Stage 3 — Production authorization:** separate explicit authorization after staging evidence, security review, budget and operator sign-off. A general approval of this comparison is not production authorization.

## 11. Decision summary

- **Provider pair:** keep all three eligible. Prefer the pair with independent owners and existing operational competence. AWS + Azure is the default shortlist only if no stronger organizational evidence favours another pair.
- **Network:** public allowlisted end-to-end mTLS is the recommended first-stage design. IPsec VPN is the alternative if policy requires private addressing or publisher location makes it straightforward. Do not purchase dedicated interconnect for the current low-volume workload without a specific requirement and quote.
- **Budget:** use $125–$540/month as an early public-mTLS planning envelope for the two operators and basic supporting services only. Treat VPN as an additional fixed-cost line item and dedicated connectivity as quote-only.
- **Security invariant:** no common control plane; no shared operator secrets; 2-of-2 quorum remains fail-closed.
- **Deployment status:** no cloud account, network, VM, DNS record, certificate, secret, backup target, monitoring integration or other infrastructure has been provisioned or modified. No deployment is authorized by this document.

## Sources (official provider documentation)

- AWS EC2 On-Demand pricing: https://aws.amazon.com/ec2/pricing/on-demand/
- AWS T3 instance reference pricing and region caveat: https://aws.amazon.com/ec2/instance-types/t3/
- Google Compute Engine VM pricing: https://cloud.google.com/products/compute/pricing
- Google general-purpose VM pricing: https://cloud.google.com/products/compute/pricing/general-purpose
- Azure bandwidth pricing: https://azure.microsoft.com/en-us/pricing/details/bandwidth/
- Google VPC network pricing: https://cloud.google.com/vpc/pricing
- Google Cloud VPN / Interconnect pricing: https://cloud.google.com/network-connectivity/pricing
- AWS network connectivity guidance: https://docs.aws.amazon.com/solutions/network-connectivity-on-aws/
- Azure VPN vs ExpressRoute: https://learn.microsoft.com/en-us/azure/networking/hybrid-connectivity/hybrid-connectivity
- Google cross-cloud service comparison: https://docs.cloud.google.com/docs/get-started/aws-azure-gcp-service-comparison
- Amazon S3 Object Lock: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- Azure immutable Blob storage: https://learn.microsoft.com/azure/storage/blobs/immutable-storage-overview
- AWS cost optimization for data transfer: https://docs.aws.amazon.com/wellarchitected/latest/framework/cost04-bp03.html
