"""Independent Python FEP 0.2 vector verifier.

This implementation intentionally does not import or call the JavaScript verifier.
"""
import base64
import hashlib
import json
import unittest

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from pathlib import Path

FIXTURE_PATH = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "fep-v0.2-interoperability-vector-1.0.json"
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
RECORD = FIXTURE["record"]
EXPECTED_DIGEST = FIXTURE["expected_digest"]
EXPECTED_JWS = FIXTURE["proof_jws"]
JWK = FIXTURE["jwk"]

def reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_member:" + key)
        result[key] = value
    return result

def strict_json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=reject_duplicate_pairs)

def b64url_decode(value):
    if not isinstance(value, str) or not value or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in value):
        raise ValueError("invalid_base64url")
    raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise ValueError("noncanonical_base64url")
    return raw

def verify_vector(record=RECORD, token=EXPECTED_JWS, jwk=JWK):
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or jwk.get("alg") != "EdDSA" or jwk.get("use") != "sig":
        raise ValueError("unsupported_jwk_profile")
    if not isinstance(jwk.get("kid"), str) or not jwk["kid"]:
        raise ValueError("invalid_kid")
    public_bytes = b64url_decode(jwk.get("x"))
    if len(public_bytes) != 32:
        raise ValueError("invalid_ed25519_public_key_length")
    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        raise ValueError("malformed_compact_jws")
    protected_raw = b64url_decode(parts[0])
    payload_raw = b64url_decode(parts[1])
    signature = b64url_decode(parts[2])
    header = strict_json(protected_raw)
    claims = strict_json(payload_raw)
    if header.get("alg") != "EdDSA" or header.get("typ") != "ASTER-FEP-RECORD-PROOF" or header.get("kid") != jwk["kid"]:
        raise ValueError("protected_header_mismatch")
    Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, (parts[0] + "." + parts[1]).encode("ascii"))
    canonical = rfc8785.dumps(record)
    digest = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode("ascii").rstrip("=")
    expected = {
        "iss": "https://participant-a.example",
        "sub": record["id"],
        "publisher_id": record["publisher"]["id"],
        "record_digest": digest,
        "revision": record["revision"],
        "protocol": "aster-fep",
        "protocol_version": "0.2"
    }
    for key, value in expected.items():
        if claims.get(key) != value:
            raise ValueError("claim_binding_mismatch:" + key)
    if not isinstance(claims.get("iat"), int) or isinstance(claims.get("iat"), bool) or claims["iat"] < 0:
        raise ValueError("invalid_iat")
    return {"digest": digest, "claims": claims, "header": header}

class InteroperabilityTests(unittest.TestCase):
    def test_jcs_sha256_matches_published_vector(self):
        digest = base64.urlsafe_b64encode(hashlib.sha256(rfc8785.dumps(RECORD)).digest()).decode().rstrip("=")
        self.assertEqual(digest, EXPECTED_DIGEST)

    def test_ed25519_jws_and_claim_bindings(self):
        result = verify_vector()
        self.assertEqual(result["digest"], EXPECTED_DIGEST)
        self.assertEqual(result["claims"]["publisher_id"], RECORD["publisher"]["id"])

    def test_tampered_record_is_rejected(self):
        altered = dict(RECORD, title="Altered after signing")
        with self.assertRaisesRegex(ValueError, "claim_binding_mismatch:record_digest"):
            verify_vector(record=altered)

    def test_tampered_signature_is_rejected(self):
        parts = EXPECTED_JWS.split(".")
        sig = bytearray(b64url_decode(parts[2]))
        sig[0] ^= 1
        parts[2] = base64.urlsafe_b64encode(bytes(sig)).decode().rstrip("=")
        with self.assertRaises(Exception):
            verify_vector(token=".".join(parts))

    def test_duplicate_json_members_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate_member"):
            strict_json(b'{"iss":"one","iss":"two"}')

    def test_unsupported_algorithm_is_rejected(self):
        parts = EXPECTED_JWS.split(".")
        header = {"alg": "none", "kid": JWK["kid"], "typ": "ASTER-FEP-RECORD-PROOF"}
        raw = json.dumps(header, separators=(",", ":")).encode()
        parts[0] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        with self.assertRaisesRegex(ValueError, "protected_header_mismatch"):
            verify_vector(token=".".join(parts))

    def test_wrong_jwk_curve_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported_jwk_profile"):
            verify_vector(jwk=dict(JWK, crv="X25519"))


    def test_shared_negative_corpus(self):
        corpus_path = FIXTURE_PATH.parent / "fep-v0.2-negative-cases-1.0.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        self.assertEqual(corpus["corpus_version"], "1.0")
        expected_by_operation = {
            "alter_record_title": "digest_mismatch",
            "alter_signature_byte": "signature_invalid",
            "duplicate_payload_member": "duplicate_json_member",
            "unsupported_algorithm_none": "unsupported_algorithm",
            "wrong_jwk_curve_x25519": "unsupported_jwk_profile",
            "malformed_compact_segment_count": "malformed_compact_jws",
            "invalid_base64url_character": "invalid_base64url",
            "wrong_jwk_type": "unsupported_jwk_profile",
            "wrong_jwk_algorithm": "unsupported_jwk_profile",
            "wrong_jwk_use": "unsupported_jwk_profile",
            "missing_jwk_public_material": "unsupported_jwk_profile",
            "wrong_issuer": "issuer_mismatch",
            "wrong_subject": "subject_mismatch",
            "wrong_publisher": "publisher_mismatch",
            "wrong_revision": "revision_mismatch",
            "wrong_record_digest": "digest_mismatch",
        }
        self.assertEqual(len(corpus["cases"]), len(expected_by_operation))
        self.assertEqual(len({case["operation"] for case in corpus["cases"]}), len(corpus["cases"]), "shared corpus operations must be unique")
        self.assertEqual(len({case["id"] for case in corpus["cases"]}), len(corpus["cases"]), "shared corpus IDs must be unique")
        for case in corpus["cases"]:
            operation = case["operation"]
            with self.subTest(case_id=case["id"], operation=operation):
                self.assertEqual(case["severity"], "invalid")
                self.assertEqual(case["expected"], expected_by_operation.get(operation))
                if operation == "alter_record_title":
                    altered = dict(RECORD, title="Altered after signing")
                    with self.assertRaisesRegex(ValueError, "claim_binding_mismatch:record_digest"):
                        verify_vector(record=altered)
                elif operation == "alter_signature_byte":
                    parts = EXPECTED_JWS.split(".")
                    signature = bytearray(b64url_decode(parts[2]))
                    signature[0] ^= 1
                    parts[2] = base64.urlsafe_b64encode(bytes(signature)).decode().rstrip("=")
                    with self.assertRaises(Exception):
                        verify_vector(token=".".join(parts))
                elif operation == "duplicate_payload_member":
                    with self.assertRaisesRegex(ValueError, "duplicate_member"):
                        strict_json(b'{"iss":"one","iss":"two"}')
                elif operation == "unsupported_algorithm_none":
                    parts = EXPECTED_JWS.split(".")
                    header = {"alg": "none", "kid": JWK["kid"], "typ": "ASTER-FEP-RECORD-PROOF"}
                    raw = json.dumps(header, separators=(",", ":")).encode()
                    parts[0] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
                    with self.assertRaisesRegex(ValueError, "protected_header_mismatch"):
                        verify_vector(token=".".join(parts))
                elif operation == "wrong_jwk_curve_x25519":
                    with self.assertRaisesRegex(ValueError, "unsupported_jwk_profile"):
                        verify_vector(jwk=dict(JWK, crv="X25519"))
                elif operation == "malformed_compact_segment_count":
                    with self.assertRaisesRegex(ValueError, "malformed_compact_jws"):
                        verify_vector(token="one.two")
                elif operation == "invalid_base64url_character":
                    with self.assertRaisesRegex(ValueError, "invalid_base64url"):
                        b64url_decode("!.")
                elif operation == "wrong_jwk_type":
                    with self.assertRaisesRegex(ValueError, "unsupported_jwk_profile"):
                        verify_vector(jwk=dict(JWK, kty="EC"))
                elif operation == "wrong_jwk_algorithm":
                    with self.assertRaisesRegex(ValueError, "unsupported_jwk_profile"):
                        verify_vector(jwk=dict(JWK, alg="ES256"))
                elif operation == "wrong_jwk_use":
                    with self.assertRaisesRegex(ValueError, "unsupported_jwk_profile"):
                        verify_vector(jwk=dict(JWK, use="enc"))
                elif operation == "missing_jwk_public_material":
                    altered_jwk = dict(JWK)
                    altered_jwk.pop("x")
                    with self.assertRaises(Exception):
                        verify_vector(jwk=altered_jwk)
                elif operation in ("wrong_issuer", "wrong_subject", "wrong_publisher", "wrong_revision", "wrong_record_digest"):
                    claim_key = {
                        "wrong_issuer": "iss",
                        "wrong_subject": "sub",
                        "wrong_publisher": "publisher_id",
                        "wrong_revision": "revision",
                        "wrong_record_digest": "record_digest",
                    }[operation]
                    with self.assertRaisesRegex(ValueError, "claim_binding_mismatch:" + claim_key):
                        verify_vector(token=case["proof_jws"], jwk=corpus["claim_binding_jwk"])
                else:
                    self.fail("Unknown shared corpus operation: " + operation)

if __name__ == "__main__":
    unittest.main(verbosity=2)
