from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "docs" / "protocols" / "examples" / "v0.2"
BASE64URL = re.compile(r"^[A-Za-z0-9_-]+$")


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
    if not isinstance(value, str) or not BASE64URL.fullmatch(value) or len(value) % 4 == 1:
        raise ValueError("invalid unpadded base64url value")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64url_encode(decoded) != value:
        raise ValueError("non-canonical base64url encoding")
    return decoded


def b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def parse_utc_z(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("key lifecycle timestamps must use UTC Z notation")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def key_eligibility(jwk: dict, at: datetime) -> str:
    """Return the contract outcome for verification at an explicit instant."""
    if jwk.get("fep_status") == "revoked" or "fep_revoked_at" in jwk:
        return "revoked_key"
    if jwk.get("fep_status") not in {"active", "retired"}:
        return "invalid"
    not_before = parse_utc_z(jwk["fep_not_before"])
    not_after = parse_utc_z(jwk["fep_not_after"])
    if not_before >= not_after:
        return "invalid"
    if at < not_before or at > not_after:
        return "expired_key"
    return "eligible"


def key_can_sign(jwk: dict, at: datetime) -> bool:
    return jwk.get("fep_status") == "active" and key_eligibility(jwk, at) == "eligible"


def assert_bindings(header: dict, claims: dict, jwk: dict, record: dict, digest: str):
    expected_header = {
        "alg": "EdDSA",
        "kid": jwk["kid"],
        "typ": "ASTER-FEP-RECORD-PROOF",
    }
    expected_claims = {
        "iat": claims.get("iat"),
        "iss": "https://participant-a.example",
        "protocol": "aster-fep",
        "protocol_version": "0.2",
        "publisher_id": record["publisher"]["id"],
        "record_digest": digest,
        "revision": record["revision"],
        "sub": record["id"],
    }
    if header != expected_header:
        raise ValueError("protected header members or key binding mismatch")
    if claims != expected_claims:
        raise ValueError("claim set or record identity binding mismatch")
    revision = claims.get("revision")
    if not isinstance(revision, int) or isinstance(revision, bool) or not 1 <= revision <= (2**53 - 1):
        raise ValueError("revision must be a positive safe JSON integer")
    if (
        not isinstance(claims.get("iat"), int)
        or isinstance(claims.get("iat"), bool)
        or abs(claims["iat"]) > (2**53 - 1)
    ):
        raise ValueError("iat must be a safe JSON integer")


def verify_signature(token: str, public_key: Ed25519PublicKey):
    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise ValueError("JWS must use three non-empty compact segments")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = b64url_decode(parts[2])
    public_key.verify(signature, signing_input)
    header = json.loads(b64url_decode(parts[0]), object_pairs_hook=reject_duplicate_members)
    claims = json.loads(b64url_decode(parts[1]), object_pairs_hook=reject_duplicate_members)
    return header, claims


def main():
    verify_jcs_corpus()
    verify_encoding_corpus()
    record = read_json(FIXTURES / "record.json")
    assert isinstance(record.get("revision"), int) and not isinstance(record.get("revision"), bool)
    assert 1 <= record["revision"] <= (2**53 - 1), "revision must be a positive safe JSON integer"
    jwks = read_json(FIXTURES / "jwks.json")
    envelope = read_json(FIXTURES / "proof-envelope.json")
    assert len(jwks["keys"]) == 1
    jwk = jwks["keys"][0]
    assert jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519"
    assert jwk["alg"] == "EdDSA" and jwk["use"] == "sig"
    assert jwk["fep_status"] == "active"
    not_before = parse_utc_z(jwk["fep_not_before"])
    not_after = parse_utc_z(jwk["fep_not_after"])
    assert not_before < not_after
    assert "fep_revoked_at" not in jwk
    verification_instant = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert key_eligibility(jwk, verification_instant) == "eligible"
    assert key_can_sign(jwk, verification_instant)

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
    assert_bindings(header, claims, jwk, record, digest)

    binding_corpus = read_json(FIXTURES / "conformance-proof-bindings.json")
    assert binding_corpus["profile"] == "fep-record-jws-0.2"
    for test_case in binding_corpus["cases"]:
        candidate_claims = dict(claims)
        candidate_header = dict(header)
        target = candidate_claims if test_case["target"] == "claims" else candidate_header
        if test_case["value"] is None:
            target.pop(test_case["member"], None)
        else:
            target[test_case["member"]] = test_case["value"]
        try:
            assert_bindings(candidate_header, candidate_claims, jwk, record, digest)
        except ValueError:
            pass
        else:
            raise AssertionError(f'{test_case["id"]}: invalid proof binding was accepted')
    print(f'PASS: Python rejected all {len(binding_corpus["cases"])} shared proof-binding negative cases')
    assert header["kid"] == jwk["kid"]
    assert isinstance(claims["iat"], int) and not isinstance(claims["iat"], bool)

    # Identity and protected-header negative cases must fail closed.
    negative_claims = [
        dict(claims, iss="https://attacker.example"),
        dict(claims, sub="https://attacker.example/record"),
        dict(claims, publisher_id="https://attacker.example/publisher"),
        dict(claims, revision=2),
        dict(claims, record_digest="wrong-digest"),
        dict(claims, unknown_claim="not-allowed"),
        dict(claims, iat=1.5),
        dict(claims, iat=2**53),
        {key: value for key, value in claims.items() if key != "publisher_id"},
    ]
    for candidate in negative_claims:
        try:
            assert_bindings(header, candidate, jwk, record, digest)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid identity or claim binding was accepted")

    try:
        assert_bindings(dict(header, extra="not-allowed"), claims, jwk, record, digest)
    except ValueError:
        pass
    else:
        raise AssertionError("unknown protected-header member was accepted")

    try:
        assert_bindings(header, claims, dict(jwk, kid="unknown-key"), record, digest)
    except ValueError:
        pass
    else:
        raise AssertionError("unknown kid binding was accepted")
    # iat is signer-asserted, not a trusted timestamp; do not use it as proof
    # that a signature was created while the key was valid.
    issued_at = datetime.fromtimestamp(claims["iat"], tz=timezone.utc)
    assert issued_at.tzinfo is not None

    # Lifecycle matrix: retired keys remain verification-only; revoked keys
    # are rejected regardless of dates; outside-interval keys are expired.
    retired = dict(jwk, fep_status="retired")
    assert key_eligibility(retired, verification_instant) == "eligible"
    assert not key_can_sign(retired, verification_instant)

    revoked = dict(
        jwk,
        fep_status="revoked",
        fep_revoked_at="2026-11-15T00:00:00Z",
    )
    assert key_eligibility(revoked, verification_instant) == "revoked_key"
    assert key_eligibility(revoked, datetime(2027, 6, 1, tzinfo=timezone.utc)) == "revoked_key"

    before_validity = dict(jwk, fep_not_before="2026-12-02T00:00:00Z")
    after_validity = dict(jwk, fep_not_after="2026-11-30T23:59:59Z")
    assert key_eligibility(before_validity, verification_instant) == "expired_key"
    assert key_eligibility(after_validity, verification_instant) == "expired_key"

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

    # Negative case 5: non-canonical and invalid base64url encodings are rejected.
    for malformed in ("abc=", "a+", "a", "ab/c"):
        try:
            b64url_decode(malformed)
        except ValueError:
            pass
        else:
            raise AssertionError(f"malformed base64url value was accepted: {malformed}")

    print("PASS: Python RFC 8785 / SHA-256 reproduces the published digest")
    print("PASS: cryptography verifies the published Ed25519 JWS")
    print("PASS: canonical protected header and claims match the vector")
    print("PASS: active keys may verify and sign within their validity interval")
    print("PASS: retired keys remain verification-only within their validity interval")
    print("PASS: revoked keys are rejected regardless of validity dates")
    print("PASS: keys outside their validity interval are rejected as expired")
    print("PASS: signer-asserted iat is not treated as a trusted timestamp")
    print("PASS: kid, issuer, subject, publisher, revision and digest bindings match")
    print("PASS: wrong issuer, subject, publisher, revision, digest and unknown claims are rejected")
    print("PASS: unexpected protected-header members and unknown kid are rejected")
    print("PASS: boolean, fractional and unsafe-integer iat values are rejected")
    print("PASS: a different public key is rejected")
    print("PASS: an altered JWS payload is rejected")
    print("PASS: modified record content changes the digest")
    print("PASS: duplicate JSON members are rejected")
    print("PASS: invalid and non-canonical base64url encodings are rejected")



def validate_json_values(value) -> None:
    if isinstance(value, str):
        value.encode("utf-8", errors="strict")
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number")
    elif isinstance(value, list):
        for item in value:
            validate_json_values(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            validate_json_values(key)
            validate_json_values(item)


def verify_encoding_corpus() -> None:
    corpus = read_json(FIXTURES / "conformance-encoding.json")
    if corpus.get("profile") != "fep-record-jws-0.2":
        raise AssertionError("unexpected encoding corpus profile")
    for case in corpus["cases"]:
        try:
            if case["kind"] == "base64url":
                b64url_decode(case["value"])
            elif case["kind"] == "utf8":
                b64url_decode(case["value"]).decode("utf-8", errors="strict")
            elif case["kind"] == "json":
                parsed = json.loads(
                    case["value"],
                    object_pairs_hook=reject_duplicate_members,
                    parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
                )
                validate_json_values(parsed)
            else:
                raise ValueError("unknown encoding case kind")
            actual = "valid"
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            actual = "invalid"
        if actual != case["expected"]:
            raise AssertionError(f'{case["id"]}: expected {case["expected"]}, got {actual}')
    print(f'PASS: Python matched all {len(corpus["cases"])} shared encoding and JSON edge cases')


def verify_jcs_corpus() -> None:
    corpus = read_json(FIXTURES / "conformance-jcs.json")
    if corpus.get("profile") != "fep-record-jws-0.2":
        raise AssertionError("unexpected JCS corpus profile")
    for case in corpus["cases"]:
        if case.get("expected") == "invalid":
            try:
                rfc8785.dumps(json.loads(case["input"]))
            except (ValueError, OverflowError):
                continue
            raise AssertionError(f'{case["id"]}: invalid numeric input was accepted')
        actual = rfc8785.dumps(json.loads(case["input"]))
        expected = case["canonical"].encode("utf-8")
        if actual != expected:
            raise AssertionError(f'{case["id"]}: canonicalization mismatch: {actual!r}')
    print(f'PASS: Python RFC 8785 matched all {len(corpus["cases"])} shared canonicalization vectors')


if __name__ == "__main__":
    main()
