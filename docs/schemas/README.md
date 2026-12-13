# Humanity Project schemas

This directory contains the v0.1 JSON Schema definitions for the federated Humanity Project record format.

## Files

- `humanity-record.schema.json` — shared record envelope and common metadata.
- `initiative.schema.json` — initiative-specific `details`.
- `need.schema.json` — need-specific `details`.
- `offer.schema.json` — offer-specific `details`.
- `resource.schema.json` — resource-specific `details`.
- `examples/` — illustrative JSON records.

## Validation

Validate a record against the schema matching its `type`. Each type-specific schema composes the common record schema and then constrains `type` and `details`.

The common schema intentionally permits an open `details` object so that the common envelope remains reusable. The corresponding type-specific schema closes that object with `additionalProperties: false` and defines its supported fields.

All schemas use JSON Schema Draft 2020-12. Validators should enable format validation for fields such as `uri` and `date-time`.

## Federation and privacy

A publisher retains control of its own records and their updates. These schemas define a shared data shape; they do not prescribe central hosting, identity verification, authentication, authorization, signatures, discovery, transport, or trust.

Do not include personal or sensitive information in public records. In particular, do not publish children's names, contact details, images, precise whereabouts, or other identifying information through these examples or records without a lawful basis and appropriate safeguards.

## Versioning

The envelope currently uses `schema_version: "0.1"`. Changes that affect interoperability must be documented and versioned deliberately. The schemas validate structure only; they do not establish the accuracy, legitimacy, availability, or quality of a published record.
