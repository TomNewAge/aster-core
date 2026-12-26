# FEP 0.2 Local Governance Reference Module

This module evaluates participant-governance decisions against a participant
operator's local policy. It is intentionally local: each participant controls
its own governance membership, roles, action rules, and quorum thresholds.

## Supported actions

- \`activate\`
- \`suspend\`
- \`reactivate\`
- \`rotate_key\`
- \`revoke\`
- \`retire\`

A policy defines the eligible approver roles and minimum approval count for
each action. The requester cannot approve their own request. Approvers must be
distinct, active local members and each approval must be bound to the exact
participant and action. Missing quorum returns \`pending\`; sufficient valid
approvals return \`approved\`.

## Trust boundary

Approval records must already be authenticated by the caller. The boolean
\`authenticated\` field is an asserted input contract, not cryptographic proof.
This module does not authenticate identities, verify signatures, establish
legal authority, distribute policies, or persist decisions. A production
governance service must provide authenticated membership, policy versioning,
approval signing, replay protection, durable audit records, and secure
administration.

No global administrator or universal trust root is defined here. A participant
operator may choose a local quorum and role policy. Federation interoperability
requires a separately agreed governance profile; local policy decisions do
not automatically bind other participants.

## Run tests

\`\`\`sh
node --test tools/fep-v0.2-governance/governance.test.mjs
\`\`\`

This is a reference policy evaluator, not a production governance system or
security certification.
