# FEP 0.2 Independent Witness Network Reference Module

This module lets independent observers sign checkpoint observations with their
own Ed25519 keys and compare observations against a locally trusted witness-key
directory.

## Signed witness statement

A statement binds:
- witness ID and audit log ID;
- checkpoint hash, entry count, and audit head hash;
- checkpoint creation time and witness observation time;
- Ed25519 signature over a deterministic canonical representation.

The verifier accepts a statement only when its witness ID resolves to a locally
trusted public key and the signature verifies. Unknown witnesses are not
silently trusted.

## Conflict detection

The comparison function groups valid statements by audit log ID and entry
count. If trusted witnesses attest different head hashes for the same scope,
it returns \`conflict\` with the competing heads and witness IDs. Invalid and
unknown-witness statements are reported separately and do not count as votes.

This is evidence of disagreement, not an automatic determination of which
witness is correct. Operators must investigate the underlying log and
checkpoint history.

## Decentralization and trust boundaries

Each witness signs with its own key. There is no central signing authority in
this module. However, the local trusted-witness directory remains a governance
input and must be provisioned and reviewed securely. The module does not
discover witnesses, authenticate organizations, distribute keys, enforce
quorums, prevent collusion, or provide network transport.

A production deployment needs independently operated witnesses, authenticated
key enrollment and rotation, durable storage, anti-replay policy, checkpoint
publication, monitoring, and an agreed witness diversity/quorum profile.
Multiple signatures do not guarantee independence if all witnesses share the
same operator or infrastructure.

## Privacy

Witness statements contain checkpoint metadata only. They must not include
personal data, children's identities, private records, credentials, or
safeguarding information.

## Run tests

\`\`\`sh
node --test tools/fep-v0.2-witness-network/witness.test.mjs
\`\`\`

This is a reference implementation, not a production witness network or
security certification.
