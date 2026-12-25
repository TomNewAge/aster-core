from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import datetime, timezone

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization


def b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def digest(record: dict) -> str:
    return b64e(hashlib.sha256(rfc8785.dumps(record)).digest())


def verify_participant(data: dict) -> None:
    origin, jwk, record, token = data["origin"], data["jwk"], data["record"], data["token"]
    protected, payload, signature = token.split(".")
    header = json.loads(b64d(protected))
    claims = json.loads(b64d(payload))
    assert rfc8785.dumps(header) == b64d(protected)
    assert rfc8785.dumps(claims) == b64d(payload)
    assert header == {"alg": "EdDSA", "kid": jwk["kid"], "typ": "ASTER-FEP-RECORD-PROOF"}
    assert set(claims) == {"iat", "iss", "protocol", "protocol_version", "publisher_id", "record_digest", "revision", "sub"}
    assert claims["iss"] == origin
    assert claims["sub"] == record["id"]
    assert claims["publisher_id"] == record["publisher"]["id"]
    assert claims["revision"] == record["revision"]
    assert claims["record_digest"] == digest(record)
    assert claims["protocol"] == "aster-fep" and claims["protocol_version"] == "0.2"
    public_key = Ed25519PublicKey.from_public_bytes(b64d(jwk["x"]))
    public_key.verify(b64d(signature), (protected + "." + payload).encode("ascii"))


def create_participant(origin: str, publisher: str, kid: str) -> dict:
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    jwk = {"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid, "x": b64e(public_bytes)}
    record = {
        "created_at": "2026-12-01T00:00:00Z",
        "id": origin + "/records/initiative/001",
        "language": "en",
        "publisher": {"id": publisher, "name": "Ephemeral Test Publisher"},
        "revision": 1,
        "schema_version": "0.1",
        "status": "active",
        "summary": "Ephemeral two-participant interoperability record.",
        "title": "Federated test initiative",
        "type": "initiative",
        "updated_at": "2026-12-02T00:00:00Z",
        "visibility": "public",
    }
    header = {"alg": "EdDSA", "kid": kid, "typ": "ASTER-FEP-RECORD-PROOF"}
    claims = {
        "iat": 1796083200, "iss": origin, "protocol": "aster-fep",
        "protocol_version": "0.2", "publisher_id": publisher,
        "record_digest": digest(record), "revision": 1, "sub": record["id"],
    }
    protected = b64e(rfc8785.dumps(header))
    payload = b64e(rfc8785.dumps(claims))
    signature = private_key.sign((protected + "." + payload).encode("ascii"))
    return {"origin": origin, "jwk": jwk, "record": record, "token": protected + "." + payload + "." + b64e(signature)}



def classify_key_outcome(jwk: dict | None, key_set_fresh: bool = True, at: datetime | None = None) -> str:
    if not key_set_fresh:
        return "unavailable"
    if jwk is None:
        return "unknown_key"
    if jwk.get("fep_status") == "revoked" or "fep_revoked_at" in jwk:
        return "revoked_key"
    if jwk.get("fep_status") not in {"active", "retired"}:
        return "invalid"
    try:
        not_before = datetime.fromisoformat(jwk["fep_not_before"].replace("Z", "+00:00"))
        not_after = datetime.fromisoformat(jwk["fep_not_after"].replace("Z", "+00:00"))
    except (KeyError, ValueError, TypeError):
        return "invalid"
    now = at or datetime.now(timezone.utc)
    if not_before >= not_after:
        return "invalid"
    if now < not_before or now > not_after:
        return "expired_key"
    return "valid"


def verify_expected_outcomes() -> None:
    base = {
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
        "kid": "outcome-key-1", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "fep_status": "active", "fep_not_before": "2026-01-01T00:00:00Z",
        "fep_not_after": "2027-12-31T23:59:59Z",
    }
    evaluation_time = datetime(2026, 12, 25, tzinfo=timezone.utc)
    cases = [
        ("valid", base, True, "valid"),
        ("unknown", None, True, "unknown_key"),
        ("revoked", {**base, "fep_status": "revoked", "fep_revoked_at": "2026-12-24T00:00:00Z"}, True, "revoked_key"),
        ("expired", {**base, "fep_not_after": "2026-01-01T00:00:00Z"}, True, "expired_key"),
        ("unavailable", base, False, "unavailable"),
        ("invalid-state", {**base, "fep_status": "suspended"}, True, "invalid"),
    ]
    for name, jwk, fresh, expected in cases:
        actual = classify_key_outcome(jwk, fresh, evaluation_time)
        if actual != expected:
            raise AssertionError(f"{name}: expected {expected}, got {actual}")
    print("PASS: Python outcome matrix matches valid/unknown/revoked/expired/unavailable/invalid")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--outcomes':
        verify_expected_outcomes()
        return
    participant_a = json.load(sys.stdin)
    verify_participant(participant_a)
    participant_b = create_participant(
        "https://participant-b.example",
        "https://publisher-b.example/org",
        "b-ephemeral-1",
    )
    print(json.dumps(participant_b, separators=(",", ":")))


if __name__ == "__main__":
    main()
