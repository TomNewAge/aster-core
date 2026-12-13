"""Explainable need-to-offer matching for ASTER-CORE Humanity records.

This is a deterministic, rule-based alpha. It ranks public, active offers;
it does not verify identity, truth, suitability, or consent.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

WEIGHTS = {"category": 40, "mode": 20, "tags": 20, "location": 10, "capacity": 10}
MODE_COMPATIBILITY = {
    "donation": {"donation"},
    "loan": {"loan"},
    "volunteer": {"volunteer"},
    "purchase": {"paid"},
    "partnership": {"partnership"},
    "other": {"other"},
}


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalise(values: Any) -> set[str]:
    if not isinstance(values, list):
        return set()
    return {str(value).strip().casefold() for value in values if str(value).strip()}


def _location_score(need: dict, offer: dict) -> tuple[int, str]:
    nloc, oloc = need.get("location") or {}, offer.get("location") or {}
    if not nloc or not oloc:
        return 0, "Location not specified on both records"
    if nloc.get("locality") and oloc.get("locality") and nloc["locality"].casefold() == oloc["locality"].casefold():
        return 10, "Same locality"
    if nloc.get("region") and oloc.get("region") and nloc["region"].casefold() == oloc["region"].casefold():
        return 7, "Same region"
    if nloc.get("country_code") and nloc.get("country_code") == oloc.get("country_code"):
        return 5, "Same country"
    return 0, "Different or unspecified location"


def _capacity_score(need_details: dict, offer_details: dict) -> tuple[int, str, bool]:
    requested, available = need_details.get("quantity"), offer_details.get("capacity")
    if not requested or not available:
        return 5, "Capacity not stated; neutral score", True
    if requested.get("unit", "").casefold() != available.get("unit", "").casefold():
        return 0, "Capacity units differ; cannot compare", True
    wanted, supplied = requested["amount"], available["amount"]
    if supplied >= wanted:
        return 10, "Offer capacity covers the requested quantity", True
    if need_details.get("accepts_partial_fulfillment", False):
        return 5, "Offer can partially fulfil the need", True
    return 0, "Offer capacity is below the need and partial fulfilment is not accepted", False


def match_need_to_offers(
    need: dict[str, Any],
    offers: list[dict[str, Any]],
    *,
    limit: int = 10,
    as_of: datetime | None = None,
) -> list[dict[str, Any]]:
    """Return ranked, explainable matches for one need record."""
    if need.get("type") != "need":
        raise ValueError("The source record must have type='need'")
    if limit < 1:
        raise ValueError("limit must be at least 1")
    now = (as_of or datetime.now(timezone.utc)).astimezone(timezone.utc)
    nd = need.get("details") or {}
    required_mode = nd.get("fulfillment_mode")
    allowed_modes = MODE_COMPATIBILITY.get(required_mode, set())
    need_tags = _normalise(need.get("tags"))
    results = []

    for offer in offers:
        if offer.get("type") != "offer" or offer.get("status") != "active":
            continue
        if offer.get("visibility") != "public":
            continue
        if offer.get("publisher", {}).get("id") == need.get("publisher", {}).get("id"):
            continue

        od = offer.get("details") or {}
        if nd.get("category") != od.get("category"):
            continue
        if od.get("offer_mode") not in allowed_modes:
            continue

        needed_by = _parse_datetime(nd.get("needed_by"))
        available_from = _parse_datetime(od.get("available_from"))
        available_until = _parse_datetime(od.get("available_until"))
        if available_from and needed_by and available_from > needed_by:
            continue
        if available_until and available_until < now:
            continue

        capacity_points, capacity_reason, capacity_ok = _capacity_score(nd, od)
        if not capacity_ok:
            continue

        shared_tags = sorted(need_tags & _normalise(offer.get("tags")))
        tag_points = round(WEIGHTS["tags"] * len(shared_tags) / len(need_tags)) if need_tags else 10
        location_points, location_reason = _location_score(need, offer)

        components = {
            "category": {"score": 40, "max": 40, "reason": "Exact category match"},
            "mode": {"score": 20, "max": 20, "reason": f"Compatible fulfilment mode: {required_mode} / {od.get('offer_mode')}"},
            "tags": {"score": tag_points, "max": 20, "reason": f"Shared tags: {', '.join(shared_tags)}" if shared_tags else "No shared tags"},
            "location": {"score": location_points, "max": 10, "reason": location_reason},
            "capacity": {"score": capacity_points, "max": 10, "reason": capacity_reason},
        }
        total = sum(part["score"] for part in components.values())
        results.append({
            "offer_id": offer.get("id"),
            "title": offer.get("title"),
            "publisher": offer.get("publisher", {}).get("name"),
            "score": total,
            "score_max": 100,
            "components": components,
            "shared_tags": shared_tags,
            "limitations": [
                "A score is a discovery aid, not a recommendation or verification.",
                "Contact, consent, safeguarding and practical suitability require human review."
            ],
        })

    return sorted(results, key=lambda item: (-item["score"], item["offer_id"] or ""))[:limit]
