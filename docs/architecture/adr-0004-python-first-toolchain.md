# ADR-0004: Python-first toolchain

- Status: Accepted
- Date: 2026-12-04

## Context

The current ASTER-WAY Core implementation is Python-based. The repository does not contain a Node.js application, package manifest, or frontend build requirement. Introducing Node.js infrastructure at this stage would add operational and maintenance cost without supporting a current requirement.

## Decision

Use Python as the foundation language and retain Python 3.11 as the compatibility baseline.

The root project metadata will use `pyproject.toml`. The existing `jsonschema` dependency remains the only declared runtime dependency at this stage. Existing `requirements.txt` files remain valid during the transition.

Python tooling may be added incrementally for tests, formatting, linting, typing, packaging, and dependency auditing. These tools must not become runtime dependencies of the protocol.

Node.js, npm, pnpm, yarn, or a JavaScript frontend build system will not be introduced unless a concrete application requirement justifies it in a separate decision.

## Consequences

- The current prototypes remain directly runnable with Python.
- CI continues to validate Python 3.11 compatibility.
- The repository avoids an unnecessary second runtime ecosystem.
- A future web application may choose a different frontend stack only after its requirements are documented independently.
