# Independent Python FEP 0.2 vector verifier

A second implementation of the published synthetic FEP 0.2 proof vector.
It is intentionally independent of the Node.js verification engine and uses
Python's `rfc8785` and `cryptography` libraries.

## Run

```sh
python -m pip install -r tools/fep-v0.2-python-verification/requirements.txt
python -m unittest discover -s tools/fep-v0.2-python-verification -p 'test_*.py' -v
```

## Scope

- RFC 8785 canonical JSON and SHA-256 record digest.
- Compact JWS parsing and Ed25519 signature verification.
- FEP issuer, subject, publisher, revision, digest and protocol bindings.
- Duplicate JSON member rejection, strict base64url, key profile and negative cases.

This is a deterministic interoperability verifier, not a networked participant,
JWKS resolver, production trust engine, or complete FEP 0.2 implementation.
It does not establish legal identity, delegation, factual truth, consent or trusted time.
