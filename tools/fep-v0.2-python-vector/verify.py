from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "docs" / "protocols" / "examples" / "v0.2"


def reject_duplicate_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def read_json(path: Path):
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=reject_duplicate_members,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON constant: {value}")),
    )


def b64url_decode(value: str) -> bytes:
    if not value or "=" in value:
        raise ValueError("base64url value must be non-empty and unpadded")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def verify_signature(token: str, public_key: Ed25519PublicKey):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("JWS must use compact serialization")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = b64url_decode(parts[2])
    public_key.verify(signature, signing_input)
    header = json.loads(b64url_decode(parts[0]), object_pairs_hook=reject_duplicate_members)
    claims = json.loads(b64url_decode(parts[1]), object_pairs_hook=reject_duplicate_members)
    return header, claims


def main():
    record = read_json(FIXTURES / "record.json")
    jwks = read_json(FIXTURES / "jwks.json")
    envelope = read_json(FIXTURES / "proof-envelope.json")
    assert len(jwks["keys"]) == 1
    jwk = jwks["keys"][0]
    assert jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519"
    assert jwk["alg"] == "EdDSA" and jwk["use"] == "sig"

    canonical_record = rfc8785.dumps(record)
    digest = b64url_encode(hashlib.sha256(canonical_record).digest())
    expected_digest = "NbkCeHQzqj_ieM2vmMhCglFBTSC9g6YvCaTwCZUgvuQ"
    assert digest == expected_digest, "Python RFC 8785 / SHA-256 digest differs from vector"

    token = envelope["proof"]["jws"]
    public_bytes = b64url_decode(jwk["x"])
    assert len(public_bytes) == 32
    public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
    header, claims = verify_signature(token, public_key)

    expected_header = {
        "alg": "EdDSA",
        "kid": "participant-a-test-key-1",
        "typ": "ASTER-FEP-RECORD-PROOF",
    }
    assert header == expected_header
    assert rfc8785.dumps(header) == b64url_decode(token.split(".")[0])
    assert rfc8785.dumps(claims) == b64url_decode(token.split(".")[1])

    expected_claims = {
        "iat": 1796083200,
        "iss": "https://participant-a.example",
        "protocol": "aster-fep",
        "protocol_version": "0.2",
        "publisher_id": record["publisher"]["id"],
        "record_digest": digest,
        "revision": record["revision"],
        "sub": record["id"],
    }
    assert claims == expected_claims
    assert header["kid"] == jwk["kid"]

    # Negative case 1: a distinct public key must not verify the published signature.
    wrong_key = Ed25519PublicKey.from_public_bytes(
        b64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
    )
    try:
        verify_signature(token, wrong_key)
    except InvalidSignature:
        pass
    else:
        raise AssertionError("different Ed25519 public key unexpectedly verified")

    # Negative case 2: changing the JWS payload without re-signing must fail.
    protected, payload, signature = token.split(".")
    changed_claims = dict(claims, publisher_id="https://attacker.example")
    changed_payload = b64url_encode(rfc8785.dumps(changed_claims))
    altered_token = f"{protected}.{changed_payload}.{signature}"
    try:
        verify_signature(altered_token, public_key)
    except InvalidSignature:
        pass
    else:
        raise AssertionError("altered JWS payload unexpectedly verified")

    # Negative case 3: changing the record must invalidate the record digest binding.
    changed_record = dict(record, summary="Modified after signing.")
    changed_digest = b64url_encode(hashlib.sha256(rfc8785.dumps(changed_record)).digest())
    assert changed_digest != claims["record_digest"]

    # Negative case 4: duplicate JSON member names are rejected before JCS.
    try:
        json.loads('{"revision":1,"revision":2}', object_pairs_hook=reject_duplicate_members)
    except ValueError:
        pass
    else:
        raise AssertionError("duplicate JSON members were accepted")

    print("PASS: Python RFC 8785 / SHA-256 reproduces the published digest")
    print("PASS: cryptography verifies the published Ed25519 JWS")
    print("PASS: canonical protected header and claims match the vector")
    print("PASS: kid, issuer, subject, publisher, revision and digest bindings match")
    print("PASS: a different public key is rejected")
    print("PASS: an altered JWS payload is rejected")
    print("PASS: modified record content changes the digest")
    print("PASS: duplicate JSON members are rejected")


if __name__ == "__main__":
    main()
