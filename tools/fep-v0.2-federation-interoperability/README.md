# FEP 0.2 Federation Interoperability Scenario

This module orchestrates a synthetic three-participant / three-witness
checkpoint comparison using the independent witness statement implementation.

## Scenario

Three participants each operate a distinct witness identity and Ed25519 key.
Each witness signs an observation for the same audit log checkpoint. The
scenario verifies all statements against a local public-key directory and
compares the observed heads. A negative mode makes one witness attest a
different head, which must be reported as a conflict.

## What this validates

- Three distinct participant IDs and witness IDs are required.
- Each witness signs with its own generated Ed25519 keypair.
- All statements are verified against the locally constructed witness directory.
- Agreement produces \`consistent\`; competing heads for the same log and
  entry count produce \`conflict\`.

## Interpretation of results

A `consistent` result means the tested statements verified against the supplied local key directory and agreed on the checkpoint head for the compared log and entry count. A `conflict` result proves that trusted statements disagree; it does not identify which witness is correct. The harness does not implement a majority-vote resolution.

## Limitations

This is an in-process synthetic orchestration test. It does not create three
independent organizations, machines, networks, or trust domains. The keys are
ephemeral test keys, and the trusted witness directory is constructed inside
the scenario. It does not implement network transport, persistent witness
enrollment, quorum policy, anti-equivocation gossip, or production key
management. A real multi-organization test must deploy separately operated
instances and exchange signed statements over authenticated transport.

## Run tests

\`\`\`sh
node --test tools/fep-v0.2-federation-interoperability/scenario.test.mjs
\`\`\`
