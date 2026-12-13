# ADR-0005: Phase 1 non-breaking normalization

- Status: Accepted
- Date: 2026-12-04

## Context

The current prototypes and their tests are working behavioral references. Repository normalization must improve reproducibility and documentation without changing protocol semantics or breaking existing commands.

## Decision

Phase 1 is additive and non-breaking.

Phase 1 may add:

- Root-level Python project metadata.
- Architecture Decision Records.
- Architecture, contribution, and test documentation.
- Separate CI validation for metadata, syntax, and existing tests.

Phase 1 must not:

- Move or rename existing source files.
- Delete or weaken existing tests or CI jobs.
- Change protocol documents or JSON schema semantics.
- Add deployment configuration.
- Add a web application or independent service.
- Introduce Node.js infrastructure.
- Modify production configuration.

The baseline commit remains the rollback reference. Future source extraction requires its own implementation plan and compatibility review.

## Consequences

- The repository gains reproducible root metadata while the prototype paths remain stable.
- Existing users can continue using the current commands.
- The first extraction phase will be deliberately separate from normalization.
- Rollback is limited to reverting additive commits, with no runtime or data migration required.
