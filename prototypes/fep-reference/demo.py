"""Run two isolated FEP participants and exchange synthetic records."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from store import RecordStore
from validation import validate_record

HERE = Path(__file__).resolve().parent


def request(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def wait_for(url, process):
    for _ in range(60):
        if process.poll() is not None:
            raise RuntimeError("Participant server exited unexpectedly")
        try:
            status, _, body = request(url)
            if status == 200:
                return json.loads(body)
        except Exception:
            time.sleep(0.15)
    raise TimeoutError(f"Participant did not become ready: {url}")


def make_record(record_type, record_id, publisher_id, publisher_name, title, summary, details):
    now = "2026-12-02T00:00:00Z"
    return {
        "schema_version": "0.1",
        "id": record_id,
        "type": record_type,
        "publisher": {"id": publisher_id, "name": publisher_name},
        "title": title,
        "summary": summary,
        "language": "en",
        "status": "active",
        "visibility": "public",
        "created_at": now,
        "updated_at": now,
        "revision": 1,
        "details": details
    }


def main():
    with tempfile.TemporaryDirectory(prefix="aster-fep-demo-") as temp:
        root = Path(temp)
        a_db = root / "participant-a" / "records.sqlite"
        b_db = root / "participant-b" / "records.sqlite"
        a = RecordStore(a_db)
        b = RecordStore(b_db)

        offer = make_record(
            "offer", "https://a.example.org/records/offer/photo-mentoring",
            "https://a.example.org/organisation", "Community Studio A",
            "Volunteer photography mentoring",
            "Offering volunteer mentoring for community photography workshops.",
            {"category": "skills", "offer_mode": "volunteer",
             "capacity": {"amount": 8, "unit": "hours per month"},
             "delivery_modes": ["in_person", "online"]}
        )
        need = make_record(
            "need", "https://b.example.org/records/need/photo-mentoring",
            "https://b.example.org/organisation", "Learning Collective B",
            "Seeking photography mentors",
            "Looking for volunteer mentors for a youth photography programme.",
            {"category": "skills", "priority": "normal",
             "fulfillment_mode": "volunteer", "accepts_partial_fulfillment": True}
        )
        validate_record(offer)
        validate_record(need)
        a.put("offer-photo-mentoring", offer)
        b.put("need-photo-mentoring", need)

        common_env = os.environ.copy()
        common_env["PYTHONPATH"] = str(HERE)
        proc_a = subprocess.Popen([
            sys.executable, str(HERE / "server.py"),
            "--db", str(a_db),
            "--participant-id", "https://a.example.org/organisation",
            "--participant-name", "Community Studio A",
            "--origin", "http://127.0.0.1:8101", "--port", "8101"
        ], cwd=HERE, env=common_env, stdout=subprocess.DEVNULL)
        proc_b = subprocess.Popen([
            sys.executable, str(HERE / "server.py"),
            "--db", str(b_db),
            "--participant-id", "https://b.example.org/organisation",
            "--participant-name", "Learning Collective B",
            "--origin", "http://127.0.0.1:8102", "--port", "8102"
        ], cwd=HERE, env=common_env, stdout=subprocess.DEVNULL)

        try:
            a_discovery = wait_for("http://127.0.0.1:8101/.well-known/humanity-federation", proc_a)
            b_discovery = wait_for("http://127.0.0.1:8102/.well-known/humanity-federation", proc_b)

            # A discovers and retrieves B's public need.
            status, _, body = request(b_discovery["records_endpoint"])
            assert status == 200
            b_items = json.loads(body)["items"]
            assert len(b_items) == 1 and b_items[0]["type"] == "need"
            status, headers, body = request(b_items[0]["record_url"])
            assert status == 200
            retrieved_need = json.loads(body)
            validate_record(retrieved_need)

            # B discovers and retrieves A's public offer.
            status, _, body = request(a_discovery["records_endpoint"])
            assert status == 200
            a_items = json.loads(body)["items"]
            assert len(a_items) == 1 and a_items[0]["type"] == "offer"
            status, a_headers, a_body = request(a_items[0]["record_url"])
            assert status == 200
            retrieved_offer = json.loads(a_body)
            validate_record(retrieved_offer)

            # Conditional retrieval must return 304 when the ETag is unchanged.
            etag = a_headers.get("ETag")
            conditional_status, _, _ = request(a_items[0]["record_url"], {"If-None-Match": etag})
            assert conditional_status == 304

            print("ASTER-CORE FEP 0.1 two-participant demo: PASS")
            print(f"- Participant A discovered Participant B: {b_discovery['participant']['name']}")
            print(f"- Participant B discovered Participant A: {a_discovery['participant']['name']}")
            print(f"- A retrieved B's {retrieved_need['type']}: {retrieved_need['title']}")
            print(f"- B retrieved A's {retrieved_offer['type']}: {retrieved_offer['title']}")
            print("- Both records passed their type-specific JSON Schemas")
            print("- Conditional ETag retrieval returned HTTP 304")
            print("- Separate SQLite databases; no central data store")
        finally:
            for process in (proc_a, proc_b):
                process.terminate()
            for process in (proc_a, proc_b):
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main()
