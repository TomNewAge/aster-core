# FEP 0.2 Federation Interoperability

This module contains two complementary checks: an in-process reference scenario
and a three-process HTTPS witness interoperability demonstration.

## Three-process HTTPS demonstration

The executable demonstration starts three separate Node.js child processes.
Each process generates its own ephemeral Ed25519 witness key, signs an
observation of a synthetic audit checkpoint, and serves the signed statement
over HTTPS. The orchestrator retrieves each statement through TLS with
certificate-chain and hostname verification, then verifies and compares the
statements using the witness-network implementation.

It exercises:
- three separately running witness processes and three distinct keypairs;
- signed checkpoint statements exchanged over HTTPS;
- a consistent checkpoint across all three witnesses;
- a divergent checkpoint statement, reported as a conflict;
- an unavailable endpoint, which must fail rather than be treated as agreement.

For this local test, the orchestrator receives each public key from the process
startup channel and builds a local trust directory. This is explicit test
provisioning, not automatic trust-on-first-use or institutional enrollment.

## In-process reference scenario

`scenario.mjs` orchestrates three synthetic participants and witnesses in one
process. It checks input validation, statement signing, trust-directory
verification, agreement, and conflict reporting. It is not a network transport
test.

## Interpretation

A `consistent` result means the tested statements verified against the supplied
local public-key directory and agreed on the checkpoint head for the compared
log and entry count. A `conflict` result means trusted statements disagree; it
does not identify which witness is correct. The implementation does not apply
majority-vote resolution.

## Limitations

The HTTPS demonstration uses a local test CA, loopback address mapping, and
ephemeral test keys. It does not prove public-network DNS pinning, independent
organizational control, authenticated institutional enrollment, durable key
storage, quorum governance, anti-equivocation gossip, or production operations.
The test startup channel is not a production trust-bootstrap mechanism.
All checkpoint and participant data are synthetic.

## Run

```sh
node tools/fep-v0.2-federation-interoperability/demo.mjs
node --test tools/fep-v0.2-federation-interoperability/scenario.test.mjs
```
