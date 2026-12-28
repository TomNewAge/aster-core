from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from server import make_handler
from store import RecordStore

TOKEN = "test-token-that-is-at-least-thirty-two-characters-long"


def sample_record():
    return {
        "schema_version": "0.1",
        "id": "https://publisher.example/records/need-001",
        "type": "need",
        "publisher": {"id": "https://publisher.example/org", "name": "Publisher Test"},
        "title": "Volunteer photography mentors",
        "summary": "Seeking volunteer mentors for a youth photography workshop.",
        "language": "en",
        "status": "active",
        "visibility": "public",
        "created_at": "2026-12-02T00:00:00Z",
        "updated_at": "2026-12-02T00:00:00Z",
        "revision": 1,
        "details": {"category": "skills", "priority": "normal", "fulfillment_mode": "volunteer"}
    }


class PublisherAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = RecordStore(Path(self.temp.name) / "publisher.sqlite")
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(self.store, "https://publisher.example/org", "Publisher Test",
                         "http://127.0.0.1", TOKEN)
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def request(self, method, path, body=None, token=TOKEN, extra_headers=None):
        headers = dict(extra_headers or {})
        if token:
            headers["Authorization"] = "Bearer " + token
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()


    def test_oversized_request_returns_413(self):
        payload = b"{" + b" " * (262144) + b"}"
        req = urllib.request.Request(
            self.base + "/publisher/v1/records",
            data=payload,
            headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=3)
            self.fail("Expected HTTP 413")
        except urllib.error.HTTPError as error:
            self.assertEqual(error.code, 413)

    def test_publish_requires_authentication(self):
        status, _, _ = self.request("POST", "/publisher/v1/records", sample_record(), token=None)
        self.assertEqual(status, 401)

    def test_publish_valid_record(self):
        status, headers, body = self.request("POST", "/publisher/v1/records", sample_record())
        self.assertEqual(status, 201)
        result = json.loads(body)
        self.assertEqual(result["record"]["id"], sample_record()["id"])
        self.assertTrue(result["key"])
        self.assertIn("Location", headers)

    def test_publisher_cannot_publish_for_another_organisation(self):
        record = sample_record()
        record["publisher"] = {"id": "https://other.example/org", "name": "Other"}
        status, _, body = self.request("POST", "/publisher/v1/records", record)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "publisher_mismatch")

    def test_update_requires_current_revision_and_increments_it(self):
        _, _, body = self.request("POST", "/publisher/v1/records", sample_record())
        key = json.loads(body)["key"]
        updated = sample_record()
        updated["title"] = "Updated workshop need"
        status, _, body = self.request("PUT", f"/publisher/v1/records/{key}", updated,
                                       extra_headers={"If-Match": '"1"'})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["record"]["revision"], 2)
        status, _, _ = self.request("PUT", f"/publisher/v1/records/{key}", updated,
                                    extra_headers={"If-Match": '"1"'})
        self.assertEqual(status, 412)

    def test_update_cannot_change_stable_record_id(self):
        _, _, body = self.request("POST", "/publisher/v1/records", sample_record())
        key = json.loads(body)["key"]
        updated = sample_record()
        updated["id"] = "https://publisher.example/records/replaced"
        status, _, _ = self.request("PUT", f"/publisher/v1/records/{key}", updated,
                                    extra_headers={"If-Match": '"1"'})
        self.assertEqual(status, 400)

    def test_delete_is_logical_withdrawal_and_revisioned(self):
        _, _, body = self.request("POST", "/publisher/v1/records", sample_record())
        key = json.loads(body)["key"]
        status, _, body = self.request("DELETE", f"/publisher/v1/records/{key}",
                                       extra_headers={"If-Match": '"1"'})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "withdrawn")
        self.assertEqual(self.store.get(key)["status"], "withdrawn")

    def test_update_requires_if_match_precondition(self):
        _, _, body = self.request("POST", "/publisher/v1/records", sample_record())
        key = json.loads(body)["key"]
        status, _, body = self.request("PUT", f"/publisher/v1/records/{key}", sample_record())
        self.assertEqual(status, 428)
        self.assertEqual(json.loads(body)["error"]["code"], "precondition_required")

    def test_stale_revision_cannot_overwrite_newer_record(self):
        _, _, body = self.request("POST", "/publisher/v1/records", sample_record())
        key = json.loads(body)["key"]
        updated = sample_record()
        updated["title"] = "First update"
        status, headers, body = self.request(
            "PUT", f"/publisher/v1/records/{key}", updated,
            extra_headers={"If-Match": '"1"'}
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["record"]["revision"], 2)
        self.assertEqual(headers["ETag"], '"2"')

        stale = sample_record()
        stale["title"] = "Stale overwrite"
        status, _, body = self.request(
            "PUT", f"/publisher/v1/records/{key}", stale,
            extra_headers={"If-Match": '"1"'}
        )
        self.assertEqual(status, 412)
        self.assertEqual(json.loads(body)["error"]["code"], "revision_conflict")
        self.assertEqual(self.store.get(key)["title"], "First update")

    def test_withdrawal_increments_revision_and_removes_record_from_public_listing(self):
        _, _, body = self.request("POST", "/publisher/v1/records", sample_record())
        key = json.loads(body)["key"]
        status, headers, body = self.request(
            "DELETE", f"/publisher/v1/records/{key}",
            extra_headers={"If-Match": '"1"'}
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["status"], "withdrawn")
        self.assertEqual(result["revision"], 2)
        self.assertEqual(headers["ETag"], '"2"')
        self.assertEqual(self.store.get(key)["status"], "withdrawn")

        request = urllib.request.Request(self.base + "/federation/v1/records")
        with urllib.request.urlopen(request, timeout=3) as response:
            listing = json.loads(response.read())
        self.assertFalse(any(item["key"] == key for item in listing["items"]))

    def test_publisher_cannot_modify_another_publishers_record(self):
        record = sample_record()
        record["publisher"] = {"id": "https://other.example/org", "name": "Other"}
        self.store.put("foreign-record", record)
        status, _, _ = self.request("DELETE", "/publisher/v1/records/foreign-record",
                                    extra_headers={"If-Match": '"1"'})
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
