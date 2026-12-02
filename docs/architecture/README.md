# Architecture — Initial Principles

**Status:** Concept  
**Version:** 0.1  
**Last reviewed:** 2026-12-02

## Objective

Explore a modular, interoperable and independently reusable infrastructure that helps people and organisations exchange knowledge and coordinate voluntary cooperation.

This document describes design principles, not an implemented architecture.

## Design principles

1. **Federation before centralisation:** independent participants should be able to cooperate without surrendering control to one platform.
2. **Modularity:** capabilities should be separable, replaceable and independently testable.
3. **Interoperability:** define explicit, documented interfaces and portable data formats.
4. **Privacy by design:** collect the minimum data necessary; make identity and disclosure choices explicit.
5. **Security by design:** establish threat models, trust boundaries and secure defaults before deployment.
6. **Human oversight:** automated recommendations must not silently become authoritative decisions.
7. **Accessibility:** interfaces and documentation should support diverse abilities, languages and levels of technical expertise.
8. **Observable maturity:** label every component according to demonstrated status.

## Candidate logical layers

- **Identity and participation:** optional identity, authentication and consent mechanisms.
- **Knowledge resources:** source-aware, attributable and versioned knowledge objects.
- **Interoperability interfaces:** documented schemas and APIs for exchanging data.
- **Coordination:** tools for proposals, deliberation, commitments and collaboration.
- **Intelligence assistance:** optional AI capabilities with provenance, limitations and human review.
- **Governance and audit:** decision records, permissions, accountability and change history.

These are candidate areas for research. They are not commitments to a specific technology stack.

## Non-goals at this stage

- Building a universal social network.
- Creating a central global identity database.
- Claiming to deliver AGI or collective intelligence.
- Replacing democratic institutions or existing civil-society networks.
- Deploying production services before threat modelling, testing and governance review.

## Decisions still required

- Primary use cases and first demonstrable user need.
- Data model and portability requirements.
- Federation and trust model.
- Authentication and authorization approach.
- API versioning and compatibility policy.
- Technology stack, deployment model and operational ownership.

## Maturity labels

Use the following labels consistently: **Concept**, **Research**, **Experimental**, **Prototype**, **Validated**, **Operational**. A status change requires documented evidence.
