# ASTER-CORE FEP Reference Implementation

**Version:** 0.1.0-alpha  
**Status:** Experimental reference implementation  
**Protocol:** Federated Exchange Protocol 0.1-draft

This Python implementation demonstrates the FEP read-and-discovery profile with two independent participant processes and separate SQLite databases.

It is a development reference, not a production deployment. It does not implement participant identity verification, restricted-record authorization, signed records, a write API, end-to-end encryption, a global directory, or a trust framework.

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

The demo creates two temporary participant data directories, starts two independent HTTP servers on localhost ports 8101 and 8102, publishes a synthetic offer from Participant A and a synthetic need from Participant B, then retrieves each participant's public records from the other. It also exercises schema validation and ETag conditional retrieval.

The demo uses synthetic organisation records only. It does not contact external services.

## Run one participant

```bash
python server.py --db ./data/participant-a.sqlite --participant-id https://example.org/organisation-a --participant-name "Example Organisation A" --origin http://127.0.0.1:8101 --port 8101
```

For local development, HTTP on loopback is permitted by this reference server. A publicly reachable deployment MUST use HTTPS as required by the protocol.

## API

- `GET /.well-known/humanity-federation`
- `GET /federation/v1/records`
- `GET /federation/v1/records/{record_key}`

Collection query parameters: `type`, `updated_since`, `limit`, `cursor`.

The reference server deliberately has no public write endpoint. Seed or publish records through the local SQLite store or a future authenticated publisher interface.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests use local temporary databases and loopback HTTP only.

## Important security notes

- Public records are discoverable and retrievable.
- Unlisted records are not listed, but anyone who knows their URL may retrieve them. This is not access control.
- Restricted records are not served by this unauthenticated profile.
- Do not publish personal data about children, precise home/school locations, direct contact details, or identifiable images.
- The server validates records against the repository's JSON Schemas but does not verify publisher identity or factual claims.
- Do not expose this development server directly to the public internet. Add a reviewed production security profile first.
