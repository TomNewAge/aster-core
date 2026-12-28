from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from server import encode_cursor, make_handler
from store import RecordStore
from validation import validate_record


def record(record_type="need", visibility="public", record_id="https://test.example/records/need/1"):
    now = "2026-12-02T00:00:00Z"
    details = {
        "category": "skills",
        "priority": "normal",
        "fulfillment_mode": "volunteer"
    } if record_type == "need" else {
        "category": "skills",
        "offer_mode": "volunteer"
    }
    return {
        "schema_version": "0.1", "id": record_id, "type": record_type,
        "publisher": {"id": "https://test.example/org", "name": "Test Organisation"},
        "title": "Test record", "summary": "A synthetic test record.",
        "language": "en", "status": "active", "visibility": visibility,
        "created_at": now, "updated_at": now, "revision": 1,
        "details": details
    }


class FEPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = RecordStore(Path(self.temp.name) / "records.sqlite")
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(self.store, "https://test.example/org", "Test Organisation",
                         f"http://127.0.0.1:{0}")
        )
        self.port = self.server.server_address[1]
        self.server.RequestHandlerClass = make_handler(
            self.store, "https://test.example/org", "Test Organisation",
            f"http://127.0.0.1:{self.port}"
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def get(self, path, headers=None):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()

    def test_change_feed_reports_public_updates_and_withdrawals(self):
        original = record()
        self.store.put("tracked", original)
        updated = dict(original)
        updated["title"] = "Updated title"
        updated["revision"] = 2
        updated["updated_at"] = "2026-12-03T00:00:00Z"
        self.store.put("tracked", updated)
        withdrawn = dict(updated)
        withdrawn["status"] = "withdrawn"
        withdrawn["revision"] = 3
        withdrawn["updated_at"] = "2026-12-04T00:00:00Z"
        self.store.put("tracked", withdrawn)
        status, _, body = self.get("/federation/v1/changes")
        items = json.loads(body)["items"]
        self.assertEqual(status, 200)
        self.assertEqual([x["operation"] for x in items], ["upsert", "upsert", "withdrawn"])
        self.assertEqual([x["revision"] for x in items], [1, 2, 3])
        self.assertNotIn("title", items[-1])

    def test_change_feed_cursor_resumes_without_replaying_events(self):
        for index in range(3):
            item = record(record_id=f"https://test.example/records/need/{index}")
            item["updated_at"] = f"2026-12-0{index + 2}T00:00:00Z"
            self.store.put(f"need-{index}", item)
        status, _, body = self.get("/federation/v1/changes?limit=2")
        first = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(len(first["items"]), 2)
        self.assertIsNotNone(first["next_cursor"])
        status, _, body = self.get("/federation/v1/changes?limit=2&cursor=" + first["next_cursor"])
        second = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(len(second["items"]), 1)
        self.assertGreater(second["items"][0]["sequence"], first["items"][-1]["sequence"])
        self.assertIsNone(second["next_cursor"])

    def test_change_feed_rejects_malformed_cursor(self):
        status, _, body = self.get("/federation/v1/changes?cursor=%%%")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_query")

    def test_change_feed_records_public_to_unlisted_removal(self):
        public = record()
        self.store.put("visibility-change", public)
        unlisted = dict(public)
        unlisted["visibility"] = "unlisted"
        unlisted["revision"] = 2
        unlisted["updated_at"] = "2026-12-03T00:00:00Z"
        self.store.put("visibility-change", unlisted)
        status, _, body = self.get("/federation/v1/changes")
        self.assertEqual(status, 200)
        self.assertEqual([x["operation"] for x in json.loads(body)["items"]], ["upsert", "removed"])
    def test_schema_accepts_need_and_offer(self):
        validate_record(record("need"))
        validate_record(record("offer", record_id="https://test.example/records/offer/1"))

    def test_schema_rejects_unknown_type(self):
        with self.assertRaises(ValueError):
            validate_record({"type": "unknown"})

    def test_schema_rejects_invalid_uri_format(self):
        invalid = record()
        invalid["id"] = "not a URI"
        with self.assertRaises(ValueError):
            validate_record(invalid)

    def test_schema_rejects_timestamp_without_timezone(self):
        invalid = record()
        invalid["updated_at"] = "2026-12-02T00:00:00"
        with self.assertRaises(ValueError):
            validate_record(invalid)

    def test_discovery_document(self):
        status, _, body = self.get("/.well-known/humanity-federation")
        self.assertEqual(status, 200)
        discovery = json.loads(body)
        self.assertEqual(discovery["protocol"], "aster-fep")
        self.assertFalse(discovery["capabilities"]["restricted_records"])

    def test_public_records_are_listed(self):
        self.store.put("public-need", record())
        status, _, body = self.get("/federation/v1/records")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["items"]), 1)

    def test_unlisted_records_are_not_listed_but_can_be_retrieved(self):
        self.store.put("secret-link", record("need", "unlisted"))
        status, _, body = self.get("/federation/v1/records")
        self.assertEqual(json.loads(body)["items"], [])
        status, _, body = self.get("/federation/v1/records/secret-link")
        self.assertEqual(status, 200)

    def test_restricted_record_is_not_retrievable(self):
        self.store.put("restricted", record("need", "restricted"))
        status, _, _ = self.get("/federation/v1/records/restricted")
        self.assertEqual(status, 404)

    def test_etag_conditional_get(self):
        self.store.put("public-need", record())
        status, headers, _ = self.get("/federation/v1/records/public-need")
        self.assertEqual(status, 200)
        status, _, body = self.get("/federation/v1/records/public-need",
                                   {"If-None-Match": headers["ETag"]})
        self.assertEqual(status, 304)
        self.assertEqual(body, b"")


    def test_public_listing_paginates_with_opaque_cursor(self):
        self.store.put("need-a", record("need", "public", "https://test.example/records/need/a"))
        self.store.put("need-b", record("need", "public", "https://test.example/records/need/b"))
        self.store.put("need-c", record("need", "public", "https://test.example/records/need/c"))
        status, _, body = self.get("/federation/v1/records?limit=2")
        self.assertEqual(status, 200)
        first_page = json.loads(body)
        self.assertEqual(len(first_page["items"]), 2)
        self.assertIsInstance(first_page["next_cursor"], str)
        cursor = first_page["next_cursor"]
        status, _, body = self.get("/federation/v1/records?limit=2&cursor=" + cursor)
        self.assertEqual(status, 200)
        second_page = json.loads(body)
        self.assertEqual(len(second_page["items"]), 1)
        self.assertIsNone(second_page["next_cursor"])
        self.assertNotEqual(first_page["items"][0]["key"], second_page["items"][0]["key"])


    def test_if_modified_since_returns_not_modified(self):
        self.store.put("public-need", record())
        status, headers, _ = self.get("/federation/v1/records/public-need")
        self.assertEqual(status, 200)
        status, _, body = self.get("/federation/v1/records/public-need",
                                   {"If-Modified-Since": headers["Last-Modified"]})
        self.assertEqual(status, 304)
        self.assertEqual(body, b"")

    def test_if_none_match_supports_wildcard_and_weak_validator(self):
        self.store.put("public-need", record())
        status, headers, _ = self.get("/federation/v1/records/public-need")
        self.assertEqual(status, 200)
        etag = headers["ETag"]
        for validator in ("*", "W/" + etag, '"other", ' + etag):
            status, _, _ = self.get("/federation/v1/records/public-need",
                                    {"If-None-Match": validator})
            self.assertEqual(status, 304)

    def test_cursor_is_bound_to_page_size(self):
        for key, suffix in (("need-a", "a"), ("need-b", "b"), ("need-c", "c")):
            self.store.put(key, record("need", "public", f"https://test.example/records/need/{suffix}"))
        status, _, body = self.get("/federation/v1/records?limit=2")
        cursor = json.loads(body)["next_cursor"]
        status, _, _ = self.get("/federation/v1/records?limit=1&cursor=" + cursor)
        self.assertEqual(status, 400)

    def test_malformed_cursor_is_rejected(self):
        status, _, body = self.get("/federation/v1/records?cursor=%%%")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_query")

    def test_expired_cursor_is_rejected(self):
        cursor = encode_cursor({
            "after_key": "need-a",
            "type": None,
            "updated_since": None,
            "limit": 25,
            "expires_at": 1
        })
        status, _, body = self.get("/federation/v1/records?cursor=" + cursor)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_query")

    def test_updated_since_compares_instants_not_timestamp_strings(self):
        self.store.put("offset-record", record())
        status, _, body = self.get("/federation/v1/records?updated_since=2026-12-01T19:00:00-05:00")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["items"]), 0)

    def test_updated_since_requires_timezone(self):
        status, _, _ = self.get("/federation/v1/records?updated_since=2026-12-02T00:00:00")
        self.assertEqual(status, 400)

    def test_record_key_over_120_characters_is_rejected(self):
        key = "a" * 121
        status, _, _ = self.get("/federation/v1/records/" + key)
        self.assertEqual(status, 400)

    def test_unknown_record(self):
        status, _, body = self.get("/federation/v1/records/missing")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["error"]["code"], "record_not_found")

    def test_invalid_type_query(self):
        status, _, _ = self.get("/federation/v1/records?type=person")
        self.assertEqual(status, 400)


    def test_updated_since_rejects_non_rfc3339_timestamp(self):
        for timestamp in ("2026-12-02", "2026-12-02T00:00:00", "2026-12-02 00:00:00Z"):
            status, _, _ = self.get("/federation/v1/records?updated_since=" + timestamp.replace(" ", "%20"))
            self.assertEqual(status, 400)

    def test_cursor_rejects_invalid_internal_fields(self):
        invalid_values = [
            {"after_key": "../escape", "type": None, "updated_since": None, "limit": 25, "expires_at": 4102444800},
            {"after_key": "record-a", "type": "person", "updated_since": None, "limit": 25, "expires_at": 4102444800},
            {"after_key": "record-a", "type": None, "updated_since": None, "limit": True, "expires_at": 4102444800},
        ]
        for value in invalid_values:
            cursor = encode_cursor(value)
            status, _, _ = self.get("/federation/v1/records?cursor=" + cursor)
            self.assertEqual(status, 400)

    def test_shared_protocol_vectors_match_reference_server(self):
        vector_path = Path(__file__).resolve().parents[3] / "tests" / "fep-vectors" / "protocol-cases.json"
        with vector_path.open(encoding="utf-8") as stream:
            cases = json.load(stream)["cases"]

        self.store.put("restricted-vector", record("need", "restricted"))
        for vector in cases:
            with self.subTest(case_id=vector["case_id"]):
                status, headers, body = self.get(vector["path"])
                self.assertEqual(status, vector["expected_status"])
                if "expected_error_code" in vector:
                    self.assertEqual(json.loads(body)["error"]["code"], vector["expected_error_code"])

    def test_record_response_over_one_mib_returns_413(self):
        oversized = record()
        oversized["description"] = "x" * (1024 * 1024)
        self.store.put("oversized-record", oversized)
        status, _, body = self.get("/federation/v1/records/oversized-record")
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(body)["error"]["code"], "response_too_large")

if __name__ == "__main__":
    unittest.main()
