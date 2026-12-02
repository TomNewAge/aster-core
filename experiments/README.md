# Experiments

This directory is reserved for small, measurable experiments that test explicit assumptions.

## Initial experiment candidate: Humanity Project exchange

**Status:** Proposed — not yet implemented.

Test whether two independent organisations can exchange and interpret a small set of initiative/resource records using a shared, documented format, without requiring either organisation to surrender custody of its source data to a central platform.

### Proposed success criteria

- Two independent participants can publish and retrieve records.
- Each record identifies its publisher, type, status, update time and source.
- The receiving participant can interpret the record using the published schema.
- A participant can update or withdraw its own record.
- No unnecessary personal data is required.
- The workflow and limitations are documented and reproducible.

### Failure criteria

- Participants must use one proprietary platform to exchange records.
- The format cannot represent provenance, visibility or withdrawal.
- The workflow requires unnecessary personal data.
- One participant cannot independently export or remove its records.

Every experiment should document:
1. The question and hypothesis.
2. The smallest testable scope.
3. Inputs, methods and dependencies.
4. Success and failure criteria defined in advance.
5. Results, including negative results.
6. Limitations, risks and reproducibility steps.
7. A maturity label and follow-up decision.

Experiments must use synthetic or properly authorized data unless a documented privacy and ethics review permits otherwise. Do not use real personal data by default.
