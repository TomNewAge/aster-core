# FEP 0.2 Participant Lifecycle Reference Module

This module evaluates explicit participant state transitions. It is a deterministic,
side-effect-free policy component, not a participant registry or governance service.

## States

- \`PENDING\`: registered locally but not approved for federation.
- \`ACTIVE\`: eligible for policy evaluation and federation.
- \`ROTATING\`: an explicitly approved key rotation is in progress.
- \`SUSPENDED\`: temporarily disabled; reactivation requires explicit reapproval.
- \`REVOKED\`: security or governance withdrawal; terminal.
- \`RETIRED\`: voluntary or administrative departure; terminal.

## Transition policy

- PENDING -> ACTIVE only through \`participant_activated\`; PENDING -> REVOKED.
- ACTIVE -> ROTATING, SUSPENDED, REVOKED, or RETIRED.
- ROTATING -> ACTIVE only after the rotation evaluator approves and the caller
  confirms that the local trust anchor has been updated; also permits SUSPENDED
  or REVOKED.
- SUSPENDED -> ACTIVE only with explicit reapproval; also permits REVOKED or RETIRED.
- REVOKED and RETIRED are terminal.

Every accepted transition requires an authorization object marked approved and
authenticated, with an approval ID and actor binding. This is an input contract:
the module does not authenticate the actor, approval, or evidence. The caller
must verify those through an independent local governance process.

## Audit event

An accepted result includes a normalized event with sequence, event ID,
participant ID, prior and new state, timestamp, actor, approval reference, and
reason code. The caller must enforce unique event IDs, monotonic sequence,
durable append-only storage, access control, and audit retention. This module
does not persist or sign audit events.

## Run tests

\`\`\`sh
node --test tools/fep-v0.2-participant-lifecycle/lifecycle.test.mjs
\`\`\`

This reference module is not a production-ready governance system or security
certification. It does not implement a participant database, event store,
approver authentication, quorum policy, or distributed consensus.
