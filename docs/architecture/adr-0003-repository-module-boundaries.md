# ADR-0003: Repository module boundaries

- Status: Accepted
- Date: 2026-12-04

## Context

ASTER-WAY Core is currently a working Python prototype repository containing protocol documentation, JSON schemas, a reference implementation, and a matching-engine prototype. The repository must grow into a modular open-source foundation without coupling the protocol to an application, deployment provider, or commercial platform.

## Decision

Use a modular Python-first monorepo with explicit boundaries:

- Protocol contracts and schemas remain language-independent.
- Reusable Python libraries are separate from executable applications.
- Reference implementations remain distinct from future production services.
- Applications live under an application boundary and consume stable packages.
- Services are introduced only when an independently deployable requirement exists.
- Existing prototype paths remain valid during the normalization and extraction phases.

The target boundaries are:

```text
packages/  reusable protocol, schema, storage, reference, and matching libraries
apps/      executable applications such as the reference server or future web console
services/  independently deployable services introduced only when justified
schemas/   future canonical schema location, subject to a compatibility migration
```

During Phase 1, the current `docs/schemas/` and `prototypes/` paths remain unchanged.

## Consequences

- Protocol code does not depend on web applications or deployment configuration.
- Existing prototypes can continue to serve as behavioral references.
- Future source moves must preserve imports, commands, fixtures, and external paths.
- A later extraction phase will require compatibility wrappers or an explicit migration plan.
