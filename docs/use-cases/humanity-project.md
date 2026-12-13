# The Humanity Project — First Reference Use Case

**ASTER-CORE status:** Concept  
**Use-case status:** Proposed  
**Implementation status:** Not yet implemented

## Purpose

The Humanity Project is the first reference application for ASTER-CORE. It will test whether independent organisations can discover and exchange useful information about initiatives, needs, offers and shared resources through open, portable interfaces.

The aim is not to create another centralised social network or a global database of people. It is to make cooperation easier while preserving the autonomy of participating organisations.

## Example scenario

1. A community organisation publishes an educational initiative.
2. A second organisation discovers it and identifies a way to contribute.
3. The organisations exchange only the information needed to explore collaboration.
4. Each organisation keeps control of its own operational records and decides what to share.
5. Updates and withdrawals remain attributable to the publishing organisation.

Kids & Sparks may serve as an early example of an initiative publisher, but the data model and protocol must remain reusable by organisations unrelated to ASTER-WAY or Kids & Sparks.

## Minimum viable workflow

The first prototype should support:

- publishing an initiative, need, offer or resource record;
- retrieving and displaying a record from another participant;
- identifying the publishing organisation and source;
- recording a creation/update timestamp and status;
- expressing visibility and contact preferences;
- updating or withdrawing a record;
- exporting records in a documented, portable format.

## Minimum record fields — proposal

| Field | Purpose |
|---|---|
| `id` | Stable identifier for the record |
| `type` | initiative, need, offer or resource |
| `title` | Short human-readable title |
| `summary` | Plain-language description |
| `publisher` | Publishing organisation identifier |
| `created_at` | Creation timestamp |
| `updated_at` | Last update timestamp |
| `status` | draft, active, fulfilled, archived or withdrawn |
| `visibility` | Explicit sharing scope |
| `contact` | Optional contact route controlled by publisher |
| `source` | Provenance or canonical source reference |
| `language` | Language tag for the record |

This is a starting proposal, not a final schema. The first technical design review must consider identifier strategy, validation, localization, access control, retention, consent and abuse prevention.

## Federation requirements

- No central account is required for every individual.
- Organisations retain custody of their source records.
- Exchange formats are documented and portable.
- A participant can stop sharing or withdraw its records.
- Trust is explicit and contextual; one successful exchange does not imply universal trust.
- Independent implementations should be possible without permission from a central platform.

## Initial validation

The first meaningful validation is a successful exchange between two genuinely independent organisations. A local mock-up or two accounts controlled by one organisation may help test the interface, but must not be reported as proof of federation.

## Success measure

**Can two independent organisations exchange useful initiative/resource information using a common open format while retaining control of their own data?**

If yes, ASTER-CORE will have demonstrated a narrow, testable foundation for cooperation. It will not yet have demonstrated a global network or ecosystem.

## Out of scope for version 0.1

- global identity or reputation systems;
- payments, fundraising or financial transactions;
- automated matching that makes decisions on behalf of organisations;
- centralised storage of personal profiles;
- AI-generated claims without source attribution and human review;
- production deployment before security and privacy review.

## Next decision

Agree the first record schema and a simple exchange mechanism before selecting a technology stack.
