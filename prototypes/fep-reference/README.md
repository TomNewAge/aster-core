# ASTER-CORE FEP Reference Implementation

**Version:** 0.1.0-alpha  
**Status:** Experimental reference implementation  
**Protocol:** Federated Exchange Protocol 0.1-draft

This Python implementation demonstrates the FEP read-and-discovery profile with independent participant processes and separate SQLite databases. It also includes an optional, separately authenticated publisher API for an operator to manage records belonging to its own participant identity.

This is a development reference, not a production deployment. It does not implement independent participant identity verification, restricted-record authorization, signed records, end-to-end encryption, a global directory, a trust framework, rate limiting, or production-grade audit logging.

## Requirements

- Python 3.11+
- Install dependencies:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Run the two-participant demonstration

From this directory:

```bash
python demo.py
```

The demo uses synthetic records, two independent local databases and loopback HTTP only. It does not contact external services.

## Run one participant

Set a strong random token in the environment. Use a secret manager in real deployments; never commit the token.

```bash
export ASTER_PUBLISHER_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
python server.py --db ./data/participant.sqlite --participant-id https://example.org/organisation --participant-name "Example Organisation" --origin http://127.0.0.1:8101 --port 8101
```

The server accepts the publisher token from the environment variable named by `--publisher-token-env` (default: `ASTER_PUBLISHER_TOKEN`). Tokens shorter than 32 characters are rejected at startup. If no token is configured, the publisher API remains disabled. Publicly reachable deployments MUST use HTTPS; loopback HTTP is permitted for local development.

## Read API (FEP)

- `GET /.well-known/humanity-federation`
- `GET /federation/v1/records`
- `GET /federation/v1/records/{record_key}`

Collection query parameters: `type`, `updated_since`, `limit`, `cursor`.

The read API remains unauthenticated and serves public records in listings and public/unlisted records by key. Restricted records are never served by this profile. Unlisted is not confidentiality or access control.


### Experimental change-feed extension

The reference server also exposes `GET /federation/v1/changes`. Discovery advertises it under `extensions.change_feed`; it is not a normative FEP 0.1 endpoint.

The feed is an append-only sequence of public-record state changes. Each item contains a sequence number, stable record key and ID, type, operation (`upsert`, `withdrawn`, or `removed`), revision and timestamp. It intentionally excludes record bodies. A public record becoming unlisted is reported as `removed`; a logical withdrawal is reported as `withdrawn`. Changes to records that were never public are not exposed.

Use `limit` (1–100) and the opaque `cursor` to resume pagination. Persist the returned `checkpoint` only after processing the page successfully; pass it back as the next request's cursor to resume after interruption. The sequence is local to one participant database and must not be compared across participants. The feed currently has no retention or compaction policy, so deployments must protect and back up the participant database. This is an experimental synchronization aid, not a signed or globally ordered event stream.

### Experimental change-feed extension

The reference server also exposes `GET /federation/v1/changes`. Discovery advertises it under `extensions.change_feed`; it is not a normative FEP 0.1 endpoint.

The feed is an append-only sequence of public-record state changes. Each item contains a sequence number, stable record key and ID, type, operation (`upsert`, `withdrawn`, or `removed`), revision and timestamp. It intentionally excludes record bodies. A public record becoming unlisted is reported as `removed`; a logical withdrawal is reported as `withdrawn`. Changes to records that were never public are not exposed.

Use `limit` (1–100) and the opaque `cursor` to resume pagination. Persist the returned opaque `checkpoint` only after processing the page successfully; pass it back as the next request's `cursor` to resume after interruption and to poll for later changes. The sequence is local to one participant database and must not be compared across participants. The feed currently has no retention or compaction policy, so deployments must protect and back up the participant database. This is an experimental synchronization aid, not a signed or globally ordered event stream.

## Optional Publisher API (implementation extension)

All publisher routes require `Authorization: Bearer <token>`. The token is a shared operator credential for this single-participant prototype, not a verified user identity or a complete multi-tenant authorization system.

- `POST /publisher/v1/records` — validate and publish a new record; the record's `publisher.id` MUST equal the configured participant ID.
- `PUT /publisher/v1/records/{record_key}` — replace an owned record. Requires `If-Match: "revision"`; stable record ID cannot change; revision and timestamp are advanced by the server.
- `DELETE /publisher/v1/records/{record_key}` — logically withdraw an owned record by setting `status: withdrawn`. Requires the current `If-Match` revision. This is not physical erasure.

Updates and withdrawals use optimistic concurrency: a missing `If-Match` returns HTTP 428, and a stale revision returns HTTP 412 without overwriting the newer record. Successful updates and withdrawals increment the revision and return the new revision as the publisher response ETag. Withdrawn records remain retrievable by their known key with their withdrawn status, but are excluded from public collection listings.

Requests must use `application/json` and bodies are limited to 256 KiB. The discovery document reports `publisher_api: true` only when a token is configured; FEP's standard `write_api` capability remains false because this publisher interface is a local implementation extension, not part of FEP 0.1.

## Tests

```bash
python -m unittest discover -s tests -v
```

The suite covers read/discovery behavior and publisher authentication, publisher ownership, schema validation, optimistic concurrency, stable identifiers and logical withdrawal.

## Security and safeguarding notes

- This alpha uses one bearer token for the participant operator. It has no user accounts, token rotation endpoint, per-user roles, delegated publisher permissions, revocation store, rate limiting, or production audit trail.
- Store the token outside source control and restrict access to the host and database.
- Do not expose this development server directly to the public internet.
- Unlisted records can be retrieved by anyone who knows the key.
- Do not publish children's names, direct contact details, precise home/school locations, or identifiable images.
- Schema validation does not verify identity, factual claims, consent, safeguarding or suitability.
- Human review is required before contact, commitment, transfer of resources or work involving children.
