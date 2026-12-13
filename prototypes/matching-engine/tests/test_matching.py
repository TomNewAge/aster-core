"""Tests for the deterministic Humanity Project matching engine."""
import unittest
from datetime import datetime, timezone

from matching import match_need_to_offers


def record(record_type, title, publisher, details, **extra):
    return {
        "id": f"https://example.org/{title.lower().replace(' ', '-')}",
        "type": record_type,
        "title": title,
        "publisher": {"id": f"https://example.org/{publisher}", "name": publisher},
        "status": extra.get("status", "active"),
        "visibility": extra.get("visibility", "public"),
        "tags": extra.get("tags", []),
        "location": extra.get("location", {"country_code": "TH", "region": "Surat Thani", "locality": "Koh Phangan"}),
        "details": details,
    }


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.need = record("need", "Need cameras", "school", {
            "category": "equipment", "priority": "high", "fulfillment_mode": "donation",
            "quantity": {"amount": 5, "unit": "units"}, "accepts_partial_fulfillment": False,
        }, tags=["photography", "education"])
        self.good = record("offer", "Camera donation", "foundation", {
            "category": "equipment", "offer_mode": "donation",
            "capacity": {"amount": 8, "unit": "units"}, "delivery_modes": ["shipping"],
        }, tags=["photography", "education"])
        self.as_of = datetime(2026, 12, 2, tzinfo=timezone.utc)

    def test_exact_match_scores_full_marks(self):
        result = match_need_to_offers(self.need, [self.good], as_of=self.as_of)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["score"], 100)

    def test_category_mismatch_is_excluded(self):
        wrong = {**self.good, "details": {**self.good["details"], "category": "funding"}}
        self.assertEqual(match_need_to_offers(self.need, [wrong], as_of=self.as_of), [])

    def test_incompatible_mode_is_excluded(self):
        wrong = {**self.good, "details": {**self.good["details"], "offer_mode": "loan"}}
        self.assertEqual(match_need_to_offers(self.need, [wrong], as_of=self.as_of), [])

    def test_non_public_or_inactive_offer_is_excluded(self):
        private = {**self.good, "visibility": "unlisted"}
        inactive = {**self.good, "status": "archived"}
        self.assertEqual(match_need_to_offers(self.need, [private, inactive], as_of=self.as_of), [])

    def test_same_publisher_is_excluded(self):
        own = {**self.good, "publisher": self.need["publisher"]}
        self.assertEqual(match_need_to_offers(self.need, [own], as_of=self.as_of), [])

    def test_insufficient_capacity_without_partial_acceptance_is_excluded(self):
        small = {**self.good, "details": {**self.good["details"], "capacity": {"amount": 2, "unit": "units"}}}
        self.assertEqual(match_need_to_offers(self.need, [small], as_of=self.as_of), [])

    def test_partial_capacity_can_match_when_allowed(self):
        self.need["details"]["accepts_partial_fulfillment"] = True
        small = {**self.good, "details": {**self.good["details"], "capacity": {"amount": 2, "unit": "units"}}}
        result = match_need_to_offers(self.need, [small], as_of=self.as_of)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["components"]["capacity"]["score"], 5)

    def test_offer_available_after_deadline_is_excluded(self):
        self.need["details"]["needed_by"] = "2026-12-10T00:00:00Z"
        late = {**self.good, "details": {**self.good["details"], "available_from": "2026-12-11T00:00:00Z"}}
        self.assertEqual(match_need_to_offers(self.need, [late], as_of=self.as_of), [])

    def test_ranking_and_limit(self):
        lower = {**self.good, "id": "https://example.org/other", "tags": []}
        result = match_need_to_offers(self.need, [lower, self.good], limit=1, as_of=self.as_of)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"] if "id" in result[0] else result[0]["offer_id"], self.good["id"])

    def test_invalid_source_and_limit(self):
        with self.assertRaises(ValueError):
            match_need_to_offers(self.good, [])
        with self.assertRaises(ValueError):
            match_need_to_offers(self.need, [], limit=0)


if __name__ == "__main__":
    unittest.main()
