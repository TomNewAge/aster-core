# Prototypes

This directory may contain exploratory implementations once a clear use case and design exist.

A prototype is not a production-ready or validated system. Each prototype should include:
- A problem statement and intended users.
- Architecture and dependency notes.
- Setup and reproducibility instructions.
- Known limitations and security considerations.
- Tests and evidence supporting any capability claims.
- Data handling and privacy notes.
- A clear maturity label.

Do not deploy prototypes with real users or sensitive data without appropriate security, privacy, accessibility and operational review.

## Current prototypes

- [FEP Reference Implementation](./fep-reference/) — experimental Python server, SQLite storage, JSON Schema validation, two-participant demo and automated tests for Federated Exchange Protocol 0.1.
- [Humanity Project Matching Engine](./matching-engine/) — deterministic, explainable need-to-offer ranking prototype with eligibility filters and score breakdown.

Both are alpha development aids only. The FEP server must not be exposed directly to the public internet; the matching engine does not verify identities, claims, trust or suitability.
