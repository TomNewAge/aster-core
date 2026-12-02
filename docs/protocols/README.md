# Protocol Research

**Status:** Concept  
**Initial application:** The Humanity Project

ASTER-CORE does not yet define a production protocol. This directory is for investigating how independent systems and communities might exchange information and coordinate without unnecessary centralisation.

## First protocol target

Define a portable, versioned record format for an organisation to publish one of the following:

- an initiative or project;
- a need or request for support;
- an offer of skills, time or infrastructure;
- a knowledge or learning resource.

The record should identify its publisher, provide provenance and timestamps, state its visibility and contact method, and make its status clear. The first version should avoid collecting personal data unless strictly necessary.

## Protocol requirements to investigate

- Clear purpose and scope.
- Open, versioned schemas.
- Transport independence where practical.
- Explicit authentication, authorization and consent.
- Data minimisation and privacy-preserving defaults.
- Provenance, timestamps and source attribution.
- Clear ownership, update and withdrawal semantics.
- Error handling, rate limits and abuse resistance.
- Backwards compatibility and migration paths.
- Human-readable documentation and test vectors.

## First research questions

1. What is the smallest useful exchange between two independent organisations?
2. Which data must be exchanged, and which must remain local?
3. How should participants establish contextual trust without assuming a single global authority?
4. How can consent be represented, revoked and audited?
5. How should conflicting, outdated or disputed information be represented?
6. How can an organisation export or withdraw its records?

No protocol should be described as standardised, secure or interoperable until independently testable specifications and implementations support those claims.
