"""Validate FEP records against the checked-in JSON Schemas."""
from __future__ import annotations

import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "docs" / "schemas"
COMMON_PATH = SCHEMA_DIR / "humanity-record.schema.json"
TYPE_SCHEMA_PATHS = {
    "initiative": SCHEMA_DIR / "initiative.schema.json",
    "need": SCHEMA_DIR / "need.schema.json",
    "offer": SCHEMA_DIR / "offer.schema.json",
    "resource": SCHEMA_DIR / "resource.schema.json",
}


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def validate_record(record: dict) -> None:
    record_type = record.get("type")
    if record_type not in TYPE_SCHEMA_PATHS:
        raise ValueError("Unsupported or missing record type")
    common = load_json(COMMON_PATH)
    typed = load_json(TYPE_SCHEMA_PATHS[record_type])
    registry = Registry().with_resource(
        common["$id"], Resource.from_contents(common)
    )
    validator = Draft202012Validator(typed, registry=registry, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(record), key=lambda error: list(error.path))
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.path) or "$"
        raise ValueError(f"Record schema validation failed at {location}: {first.message}")
