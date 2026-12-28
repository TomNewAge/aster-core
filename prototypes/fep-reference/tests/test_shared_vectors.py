from __future__ import annotations

import json
import unittest
from pathlib import Path

from validation import validate_record


REPO_ROOT = Path(__file__).resolve().parents[3]
VECTOR_DIR = REPO_ROOT / "tests" / "fep-vectors"


class SharedRecordVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (VECTOR_DIR / "valid-records.json").open(encoding="utf-8") as stream:
            cls.valid = json.load(stream)["records"]
        with (VECTOR_DIR / "invalid-records.json").open(encoding="utf-8") as stream:
            cls.invalid = json.load(stream)["records"]

    def test_all_shared_valid_records_pass_schema_validation(self):
        for vector in self.valid:
            with self.subTest(case_id=vector["case_id"]):
                validate_record(vector["record"])

    def test_all_shared_invalid_records_fail_schema_validation(self):
        for vector in self.invalid:
            with self.subTest(case_id=vector["case_id"]):
                with self.assertRaisesRegex(ValueError, vector["expected_error"]):
                    validate_record(vector["record"])


if __name__ == "__main__":
    unittest.main()
