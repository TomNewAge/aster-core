# FEP 0.2 Audit and Transparency Reference Module

This module provides an in-memory SHA-256 hash-chained audit log and a separate local durable append-only JSONL adapter for normalized participant lifecycle and governance events.

## Integrity model

Each entry contains a sequence number, previous-entry hash, normalized event,
and SHA-256 entry hash. The verifier recomputes every hash from the genesis
value and checks ordering, sequence continuity, duplicate event IDs, chain
links, and the final head hash. The append operation returns a new log
snapshot and does not mutate the previous snapshot.

The module also creates a deterministic transparency checkpoint descriptor
containing the entry count, current head hash, algorithm, and creation time.

## What this proves — and does not prove

A valid chain detects modifications, reordering, and partial deletion relative
to a retained trusted head hash or checkpoint. It does not by itself prevent
an operator from rewriting the entire log and presenting a new head, nor does
it prove who created an event or whether its claims are true.

The checkpoint is not signed, externally witnessed, or independently
published by this module. The file adapter appends one verified hash-chain
record at a time, fsyncs each append, uses a single-host exclusive lock, and
fails closed on malformed, altered, reordered, or truncated records. It does
not provide multi-host locking, signed checkpoints, independent witnesses,
external publication, backup, or rollback protection against a privileged
operator. Production transparency still requires authenticated checkpoint
signatures, independent witnesses or monitors, durable backup and retention,
and a defined consistency protocol.
A hash chain is not a substitute for governance approval authentication.

## Privacy

Only normalized event metadata is accepted. Do not place child identities,
private records, credentials, personal contact details, private keys, or
sensitive safeguarding information in audit events. Public transparency should
publish minimal proofs and metadata, not private participant data.

## Run tests

\`\`\`sh
node --test tools/fep-v0.2-audit-transparency/audit.test.mjs tools/fep-v0.2-audit-transparency/audit-store.test.mjs
\`\`\`

The file adapter is a single-host reference implementation, not a distributed production transparency log, external timestamping service, or security certification.
