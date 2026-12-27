# FEP 0.2 Transactional Federation Core

This reference module coordinates participant lifecycle transitions with the durable participant registry and audit journal through a write-ahead log (WAL).

## Commit and recovery model

1. The coordinator validates the requested transition using the existing participant registry and lifecycle evaluator.
2. It builds the next registry snapshot and matching normalized audit event.
3. It appends one transaction record to the WAL and calls fsync. **This WAL append is the transaction commit point.**
4. It materializes the registry snapshot, then appends the audit event to the audit projection.
5. If the process stops after step 3, recover() replays committed WAL records and reconciles the two projections. Projection writes are idempotently recognized by event sequence and ID.

The WAL record contains a transaction ID, sequence, previous record hash, complete registry snapshot, normalized audit event, and SHA-256 record hash. Malformed, truncated, reordered, or altered WAL records fail closed.

## API

- createTransactionalFederationCore({ walPath, registryStore, auditStore })
- core.applyEvent(participantId, event) — validate and commit one lifecycle transition.
- core.recover() — reconcile projections from committed WAL records.
- core.status() — report WAL, registry and audit counts and current heads.

The optional faultInjector(stage, record) hook is provided for deterministic crash testing. Tests exercise interruption immediately after WAL fsync and between registry and audit projection writes.

## Recovery and consistency engine

`consistency-engine.mjs` provides two operations:

- `inspectFederationConsistency({ walPath, registryStore, auditStore })` performs a read-only cross-check of WAL sequence and hash links, registry snapshots and event history, audit chain integrity, and event-by-event agreement. It returns `consistent` or `inconsistent` with structured issue codes.
- `repairFederationConsistency({ walPath, registryStore, auditStore, core })` invokes WAL-led recovery and then repeats the read-only inspection. It can rebuild missing or behind projections. It deliberately refuses to overwrite a valid-but-divergent projection or a corrupt WAL.

Tests cover a healthy federation, registry divergence, audit entries absent from the WAL, missing projection restoration, WAL corruption, and a valid but divergent audit chain.

## Operational boundaries

This is a single-host reference coordinator. The WAL, registry file and audit file must reside on the same trusted local host and filesystem. The coordinator uses an exclusive lock file; stale locks require operator inspection and recovery. It does not provide distributed transactions, multi-host locking, network consensus, authenticated governance, or protection against a privileged operator rewriting the WAL and all projections. Independent, retained and authenticated checkpoints remain necessary to detect whole-history rollback. Backups and restore procedures must preserve all three files as one consistent set.

The WAL is authoritative after its fsynced commit point; registry and audit files are projections. Do not edit them manually while the coordinator is in use. This module is a reference implementation, not a production-readiness certification.

## Tests

```sh
node --test tools/fep-v0.2-transactional-core/transactional-core.test.mjs tools/fep-v0.2-transactional-core/consistency-engine.test.mjs
node --test tools/fep-v0.2-participant-registry/registry.test.mjs tools/fep-v0.2-participant-registry/file-store.test.mjs tools/fep-v0.2-audit-transparency/audit.test.mjs tools/fep-v0.2-audit-transparency/audit-store.test.mjs
```
