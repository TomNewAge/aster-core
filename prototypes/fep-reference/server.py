"""Experimental HTTP read server for ASTER-CORE FEP 0.1."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import sqlite3
import uuid
from email.utils import format_datetime, parsedate_to_datetime
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from store import RecordStore
from validation import validate_record

KEY_RE = re.compile(r"^[A-Za-z0-9._~-]{1,120}$")
RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
TYPES = {"initiative", "need", "offer", "resource"}
MAX_RESPONSE_BYTES = 1_048_576


def parse_rfc3339(value: str) -> datetime:
    """Parse the FEP RFC 3339 timestamp profile and require an explicit offset."""
    if not isinstance(value, str) or not RFC3339_RE.fullmatch(value):
        raise ValueError("Timestamp must use RFC 3339 with an explicit timezone")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include a timezone")
    return parsed


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def encode_cursor(value: dict) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(value: str) -> dict:
    if len(value) > 2048:
        raise ValueError("Cursor is too long")
    try:
        padded = value + "=" * (-len(value) % 4)
        decoded = base64.b64decode(padded.encode(), altchars=b"-_", validate=True)
        parsed = json.loads(decoded)
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid cursor encoding") from error
    if not isinstance(parsed, dict) or set(parsed) != {"after_key", "type", "updated_since", "limit", "expires_at"}:
        raise ValueError("Invalid cursor")
    if not isinstance(parsed["after_key"], str) or not KEY_RE.fullmatch(parsed["after_key"]):
        raise ValueError("Invalid cursor key")
    if parsed["type"] is not None and parsed["type"] not in TYPES:
        raise ValueError("Invalid cursor record type")
    if parsed["updated_since"] is not None:
        parse_rfc3339(parsed["updated_since"])
    if isinstance(parsed["limit"], bool) or not isinstance(parsed["limit"], int):
        raise ValueError("Invalid cursor limit")
    if parsed["limit"] < 1 or parsed["limit"] > 100:
        raise ValueError("Invalid cursor limit")
    if isinstance(parsed["expires_at"], bool) or not isinstance(parsed["expires_at"], int):
        raise ValueError("Invalid cursor expiry")
    if parsed["expires_at"] < int(datetime.now(timezone.utc).timestamp()):
        raise ValueError("Cursor has expired")
    return parsed


def make_handler(store: RecordStore, participant_id: str, participant_name: str, origin: str, publisher_token=None):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ASTER-FEP-Reference/0.1"

        def log_message(self, fmt, *args):
            # Keep the reference demo quiet; production deployments need structured logs.
            return

        def send_json(self, status: int, payload, headers=None):
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(body) > MAX_RESPONSE_BYTES:
                status = 413
                payload = {"error": {"code": "response_too_large", "message": "Response exceeds the 1 MiB reference-server limit."}}
                body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                headers = None
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def send_error_json(self, status: int, code: str, message: str):
            self.send_json(status, {"error": {"code": code, "message": message}})

        def publisher_auth(self):
            if not publisher_token:
                self.send_error_json(503, 'publisher_api_disabled', 'Publisher API is not configured.')
                return False
            supplied = self.headers.get('Authorization', '')
            if not secrets.compare_digest(supplied, 'Bearer ' + publisher_token):
                self.send_json(401, {'error': {'code': 'unauthorized', 'message': 'A valid bearer token is required.'}}, {'WWW-Authenticate': 'Bearer'})
                return False
            if not origin.startswith('https://') and self.client_address[0] not in {'127.0.0.1', '::1'}:
                self.send_error_json(400, 'https_required', 'Publisher API requests require HTTPS.')
                return False
            return True

        def publisher_body(self):
            if self.headers.get_content_type() != 'application/json':
                self.send_error_json(415, 'unsupported_media_type', 'Content-Type must be application/json.')
                return None
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if length > 262144:
                    self.send_error_json(413, 'request_too_large', 'Request body exceeds 256 KiB.')
                    return None
                if length < 1:
                    raise ValueError('invalid body size')
                body = json.loads(self.rfile.read(length).decode('utf-8'))
                if not isinstance(body, dict):
                    raise ValueError('JSON body must be an object')
                return body
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                self.send_error_json(400, 'invalid_json', 'Expected a JSON object no larger than 256 KiB.')
                return None

        def publisher_valid(self, record):
            try:
                validate_record(record)
            except (ValueError, TypeError) as error:
                self.send_error_json(422, 'record_validation_failed', str(error))
                return False
            if record.get('publisher', {}).get('id') != participant_id:
                self.send_error_json(403, 'publisher_mismatch', 'Records may only be published for this participant.')
                return False
            return True

        def do_POST(self):
            if urlsplit(self.path).path != '/publisher/v1/records':
                return self.send_error_json(404, 'not_found', 'Endpoint not found.')
            if not self.publisher_auth():
                return
            record = self.publisher_body()
            if record is None or not self.publisher_valid(record):
                return
            key = uuid.uuid4().hex
            try:
                store.put(key, record)
            except sqlite3.IntegrityError:
                return self.send_error_json(409, 'record_conflict', 'A record with this identifier already exists.')
            self.send_json(201, {'key': key, 'record': record}, {'Location': origin.rstrip('/') + '/federation/v1/records/' + key, 'ETag': chr(34) + str(record.get('revision', 1)) + chr(34)})

        def do_PUT(self):
            path = urlsplit(self.path).path
            prefix = '/publisher/v1/records/'
            if not path.startswith(prefix) or not KEY_RE.fullmatch(path[len(prefix):]):
                return self.send_error_json(404, 'not_found', 'Endpoint or record not found.')
            if not self.publisher_auth():
                return
            key = path[len(prefix):]
            current = store.get(key)
            if current is None or current.get('publisher', {}).get('id') != participant_id:
                return self.send_error_json(404, 'record_not_found', 'The publisher record was not found.')
            match = self.headers.get('If-Match', '').strip(chr(34))
            if not match.isdigit():
                return self.send_error_json(428, 'precondition_required', 'Send If-Match with the current revision.')
            if int(match) != int(current.get('revision', 1)):
                return self.send_error_json(412, 'revision_conflict', 'Retrieve the latest record before updating.')
            record = self.publisher_body()
            if record is None:
                return
            if record.get('id') != current.get('id'):
                return self.send_error_json(400, 'immutable_record_id', 'The stable record id cannot be changed.')
            if not self.publisher_valid(record):
                return
            record['revision'] = int(current.get('revision', 1)) + 1
            record['updated_at'] = utc_now()
            store.put(key, record)
            self.send_json(200, {'key': key, 'record': record}, {'ETag': chr(34) + str(record['revision']) + chr(34)})

        def do_DELETE(self):
            path = urlsplit(self.path).path
            prefix = '/publisher/v1/records/'
            if not path.startswith(prefix) or not KEY_RE.fullmatch(path[len(prefix):]):
                return self.send_error_json(404, 'not_found', 'Endpoint or record not found.')
            if not self.publisher_auth():
                return
            key = path[len(prefix):]
            record = store.get(key)
            if record is None or record.get('publisher', {}).get('id') != participant_id:
                return self.send_error_json(404, 'record_not_found', 'The publisher record was not found.')
            match = self.headers.get('If-Match', '').strip(chr(34))
            if not match.isdigit():
                return self.send_error_json(428, 'precondition_required', 'Send If-Match with the current revision.')
            if int(match) != int(record.get('revision', 1)):
                return self.send_error_json(412, 'revision_conflict', 'Retrieve the latest record before withdrawing.')
            record['status'] = 'withdrawn'
            record['revision'] = int(record.get('revision', 1)) + 1
            record['updated_at'] = utc_now()
            store.put(key, record)
            self.send_json(200, {'key': key, 'status': 'withdrawn', 'revision': record['revision']}, {'ETag': chr(34) + str(record['revision']) + chr(34)})
        def do_GET(self):
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/.well-known/humanity-federation":
                return self.discovery()
            if path == "/federation/v1/records":
                return self.list_records(parse_qs(parsed.query))
            if path == "/federation/v1/changes":
                return self.list_changes(parse_qs(parsed.query))
            prefix = "/federation/v1/records/"
            if path.startswith(prefix):
                key = path[len(prefix):]
                if not KEY_RE.fullmatch(key):
                    return self.send_error_json(400, "invalid_record_key", "The record key is invalid.")
                return self.get_record(key)
            return self.send_error_json(404, "not_found", "The requested endpoint was not found.")

        def discovery(self):
            payload = {
                "protocol": "aster-fep",
                "protocol_version": "0.1",
                "participant": {"id": participant_id, "name": participant_name},
                "origin": origin,
                "records_endpoint": origin.rstrip("/") + "/federation/v1/records",
                "extensions": {"change_feed": {"version": "0.1-alpha", "endpoint": origin.rstrip("/") + "/federation/v1/changes", "cursor_pagination": True, "scope": "public-record-state-changes"}},
                "supported_record_types": sorted(TYPES),
                "supported_visibility": ["public", "unlisted"],
                "capabilities": {
                    "list_records": True,
                    "retrieve_record": True,
                    "conditional_requests": True,
                    "cursor_pagination": True,
                    "restricted_records": False,
                    "write_api": False,
                    "publisher_api": bool(publisher_token),
                    "signed_records": False
                },
                "updated_at": utc_now()
            }
            self.send_json(200, payload, {"Cache-Control": "public, max-age=60"})

        def list_records(self, query):
            try:
                record_type = query.get("type", [None])[0]
                if record_type and record_type not in TYPES:
                    return self.send_error_json(400, "invalid_type", "Unsupported record type.")
                updated_since = query.get("updated_since", [None])[0]
                if updated_since:
                    parse_rfc3339(updated_since)
                limit_text = query.get("limit", ["25"])[0]
                limit = int(limit_text)
                if not 1 <= limit <= 100:
                    raise ValueError("limit must be between 1 and 100")
                cursor_text = query.get("cursor", [None])[0]
                after_key = None
                if cursor_text:
                    cursor = decode_cursor(cursor_text)
                    if (cursor["type"] != record_type or cursor["updated_since"] != updated_since
                            or cursor["limit"] != limit):
                        raise ValueError("Cursor does not match the current query")
                    after_key = cursor["after_key"]
            except (ValueError, TypeError, json.JSONDecodeError, binascii.Error):
                return self.send_error_json(400, "invalid_query", "One or more query parameters are invalid.")

            rows = store.list_public(record_type, updated_since, limit, after_key)
            has_more = len(rows) > limit
            rows = rows[:limit]
            items = [{
                "key": row["record_key"],
                "record_url": origin.rstrip("/") + "/federation/v1/records/" + row["record_key"],
                "id": row["record_id"],
                "type": row["record_type"],
                "updated_at": row["updated_at"]
            } for row in rows]
            next_cursor = None
            if has_more and rows:
                next_cursor = encode_cursor({
                    "after_key": rows[-1]["record_key"],
                    "type": record_type,
                    "updated_since": updated_since,
                    "limit": limit,
                    "expires_at": int(datetime.now(timezone.utc).timestamp()) + 900
                })
            self.send_json(200, {
                "protocol": "aster-fep",
                "protocol_version": "0.1",
                "items": items,
                "next_cursor": next_cursor
            }, {"Cache-Control": "public, max-age=30"})

        def list_changes(self, query):
            try:
                limit = int(query.get("limit", ["25"])[0])
                if not 1 <= limit <= 100:
                    raise ValueError("invalid limit")
                cursor_text = query.get("cursor", [None])[0]
                after_sequence = 0
                if cursor_text:
                    if len(cursor_text) > 128:
                        raise ValueError("cursor too long")
                    padded = cursor_text + "=" * (-len(cursor_text) % 4)
                    decoded = base64.b64decode(padded.encode(), altchars=b"-_", validate=True).decode("ascii")
                    if not decoded.isdigit() or len(decoded) > 18:
                        raise ValueError("invalid cursor")
                    after_sequence = int(decoded)
            except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
                return self.send_error_json(400, "invalid_query", "One or more change-feed query parameters are invalid.")
            rows = store.list_changes(after_sequence, limit)
            has_more = len(rows) > limit
            rows = rows[:limit]
            items = [{"sequence": row["sequence"], "key": row["record_key"], "id": row["record_id"],
                      "type": row["record_type"], "operation": row["operation"],
                      "revision": row["revision"], "updated_at": row["updated_at"]} for row in rows]
            next_cursor = None
            if has_more and rows:
                next_cursor = base64.urlsafe_b64encode(str(rows[-1]["sequence"]).encode("ascii")).decode("ascii").rstrip("=")
            checkpoint_sequence = rows[-1]["sequence"] if rows else after_sequence
            checkpoint = base64.urlsafe_b64encode(str(checkpoint_sequence).encode("ascii")).decode("ascii").rstrip("=")
            self.send_json(200, {"protocol": "aster-fep", "protocol_version": "0.1",
                                 "items": items, "next_cursor": next_cursor, "checkpoint": checkpoint},
                           {"Cache-Control": "no-store"})
        def is_not_modified(self, etag: str, last_modified: str) -> bool:
            supplied_etags = self.headers.get("If-None-Match")
            if supplied_etags is not None:
                if supplied_etags.strip() == "*":
                    return True
                current = etag.removeprefix("W/")
                for candidate in supplied_etags.split(","):
                    candidate = candidate.strip()
                    if candidate == "*":
                        return True
                    if candidate.removeprefix("W/") == current:
                        return True
                return False

            modified_since = self.headers.get("If-Modified-Since")
            if modified_since:
                try:
                    since = parsedate_to_datetime(modified_since)
                    modified = parsedate_to_datetime(last_modified)
                    if since.tzinfo is None:
                        since = since.replace(tzinfo=timezone.utc)
                    if modified.tzinfo is None:
                        modified = modified.replace(tzinfo=timezone.utc)
                    return modified.replace(microsecond=0) <= since.replace(microsecond=0)
                except (TypeError, ValueError, OverflowError):
                    return False
            return False

        def get_record(self, key):
            record = store.get(key)
            if record is None:
                return self.send_error_json(404, "record_not_found", "The requested record was not found.")
            try:
                validate_record(record)
            except ValueError:
                return self.send_error_json(500, "publisher_record_invalid", "The publisher's stored record is invalid.")
            if record.get("visibility") == "restricted":
                return self.send_error_json(404, "record_not_found", "The requested record was not found.")
            if record.get("visibility") not in {"public", "unlisted"}:
                return self.send_error_json(404, "record_not_found", "The requested record was not found.")

            body = json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if len(body) > MAX_RESPONSE_BYTES:
                return self.send_error_json(413, "response_too_large", "Response exceeds the 1 MiB reference-server limit.")
            etag = '"' + hashlib.sha256(body).hexdigest() + '"'
            last_modified = record.get("updated_at", "")
            try:
                parsed_last_modified = datetime.fromisoformat(last_modified.replace("Z", "+00:00"))
                last_modified = format_datetime(parsed_last_modified.astimezone(timezone.utc), usegmt=True)
            except (TypeError, ValueError):
                last_modified = format_datetime(datetime.now(timezone.utc), usegmt=True)
            headers = {"ETag": etag, "Last-Modified": last_modified, "Cache-Control": "public, max-age=0, must-revalidate"}
            if self.is_not_modified(etag, last_modified):
                self.send_response(304)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main():
    parser = argparse.ArgumentParser(description="ASTER-CORE FEP 0.1 reference server")
    parser.add_argument("--db", required=True)
    parser.add_argument("--participant-id", required=True)
    parser.add_argument("--participant-name", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8101)
    parser.add_argument("--publisher-token-env", default="ASTER_PUBLISHER_TOKEN")
    args = parser.parse_args()
    if not (args.origin.startswith("https://") or args.origin.startswith("http://127.0.0.1") or args.origin.startswith("http://localhost")):
        parser.error("origin must use HTTPS except for loopback development")
    token = os.environ.get(args.publisher_token_env)
    if token is not None and len(token) < 32:
        parser.error('publisher bearer token must contain at least 32 characters')
    store = RecordStore(args.db)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(
        store, args.participant_id, args.participant_name, args.origin, token
    ))
    print(f"FEP participant listening at {args.origin} (bound to {args.host}:{args.port})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
