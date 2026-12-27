# FEP 0.2 Participant Registry Reference Module

This module provides an immutable, in-memory registry value for synthetic and
reference use. It combines participant metadata with the lifecycle evaluator
and an ordered audit-event list.

## Stored participant fields

- Participant ID
- Canonical HTTPS origin and same-origin JWKS URI
- Public Ed25519 key fingerprint (never private key material)
- Current lifecycle state
- Registration time and last event sequence

Registration always creates a \`PENDING\` participant. Duplicate participant IDs
and origins are rejected. Lifecycle transitions are delegated to the
Participant Lifecycle evaluator and require its explicit authorization contract.

## Audit events

Accepted transitions append a normalized event with a monotonically increasing
registry-wide sequence. Duplicate event IDs are rejected. Previous registry
snapshots are not mutated. Completing key rotation additionally requires a
well-formed next-key fingerprint and the caller's confirmation that the local
trust anchor was updated.

## Persistence and security boundary

This is not a database, distributed registry, or production trust service.
The registry is an in-memory value and is lost when the process exits. A
production adapter must provide durable transactional writes, concurrency
control, uniqueness constraints, append-only audit retention, backup/recovery,
access control, authenticated governance approvals, and operational recovery procedures. The module does not
authenticate actors or approval evidence, fetch JWKS, or verify key ownership.
Only public metadata and fingerprints belong here; never store private keys.

## Run tests

\`\`\`sh
node --test tools/fep-v0.2-participant-registry/registry.test.mjs
\`\`\`
