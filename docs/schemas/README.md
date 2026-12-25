# Humanity Project and FEP schemas

This directory contains the v0.1 JSON Schema definitions for the federated Humanity Project record format and the proposed FEP 0.2 transport proof schemas.

## Humanity Record 0.1

- `humanity-record.schema.json` — shared record envelope and common metadata.
- `initiative.schema.json` — initiative-specific `details`.
- `need.schema.json` — need-specific `details`.
- `offer.schema.json` — offer-specific `details`.
- `resource.schema.json` — resource-specific `details`.
- `examples/` — illustrative JSON records.

## Proposed FEP 0.2 schemas

- `fep-v0.2-humanity-record.schema.json` — FEP 0.2 overlay requiring a positive integer `revision` while retaining the Humanity Record 0.1 base schema.
- `fep-v0.2-jwks.schema.json` — participant public Ed25519 signing key set, including FEP-specific lifecycle metadata.
- `fep-v0.2-proof-envelope.schema.json` — read response envelope containing a Humanity Record and its JWS proof.

These FEP schemas are draft contracts. They do not change Humanity Record Schema 0.1 and are not approved for production use.

## Validation

Validate a Humanity Record against the schema matching its `type`. Each type-specific schema composes the common record schema and then constrains `type` and `details`.

The common schema intentionally permits an open `details` object so that the common envelope remains reusable. The corresponding type-specific schema closes that object with `additionalProperties: false` and defines its supported fields.

All schemas use JSON Schema Draft 2020-12. Validators should enable format validation for fields such as `uri` and `date-time`.

FEP 0.2 implementations additionally need strict duplicate-member rejection and RFC 8785 / I-JSON conformance before canonicalization. JSON Schema validation alone does not provide those protections.

## Federation and privacy

A publisher retains control of its own records and their updates. These schemas define shared data shapes; they do not create a central identity authority or trust framework.

Do not include personal or sensitive information in public records. In particular, do not publish children's names, contact details, images, precise whereabouts, or other identifying information through these examples or records without a lawful basis and appropriate safeguards.

## Versioning

The Humanity Record envelope currently uses `schema_version: "0.1"`. The FEP 0.2 transport proof envelope uses `protocol_version: "0.2"`; these versions are intentionally distinct.

Changes that affect interoperability must be documented and versioned deliberately. Schemas validate structure only; they do not establish the accuracy, legitimacy, availability, or quality of a published record.
