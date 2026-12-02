# Humanity Project Matching Engine

**Version:** 0.1.0-alpha  
**Status:** Experimental, deterministic matching prototype

A small, explainable rule-based engine that ranks public, active offer records against one need record. It is deliberately not an AI model: the same inputs produce the same ranking and every score component includes a human-readable reason.

## Run

From this directory:

```bash
python -m unittest discover -s tests -v
```

No third-party dependencies are required. Import `match_need_to_offers` from `matching.py`.

## v0.1 matching rules

Hard eligibility filters:
- Candidate must be an active, public `offer`.
- Need and offer categories must match exactly.
- Offer mode must be compatible with the need's fulfilment mode: purchase maps to paid.
- Offers from the same publisher are excluded.
- Expired offers and offers that become available after the need deadline are excluded.
- Insufficient capacity is excluded unless partial fulfilment is explicitly accepted.
- Restricted and unlisted records are not considered.

Ranking (100 points):
| Dimension | Weight | Rule |
|---|---:|---|
| Category | 40 | Exact match (required) |
| Fulfilment mode | 20 | Compatible mode (required) |
| Shared tags | 20 | Proportion of need tags shared; 10 points when no need tags are supplied |
| Location | 10 | Same locality 10, region 7, country 5, otherwise 0 |
| Capacity | 10 | Covers requested quantity 10, partial capacity accepted 5, unspecified 5 |

Capacity is compared only when units match. Different units are not converted; such offers remain eligible but receive zero capacity points. Missing quantity or capacity receives a neutral 5 points.

## Output and safeguards

Each result includes the offer identifier, title, publisher, total score, score breakdown, shared tags and limitations. Results are ranked by score, then stable offer identifier.

A score is a discovery aid, not a recommendation, proof of legitimacy, verification of claims, or an assurance that an offer is safe or suitable. Human review is required before contact, commitment, transfer of resources, or work with children. The engine does not initiate contact or make commitments.

This alpha does not implement semantic matching, translation, unit conversion, geographic distance calculations, trust/reputation scoring, publisher verification, authorization, or safeguarding review. It only processes records supplied by its caller; it does not crawl federation nodes or expose a network endpoint.

Use synthetic or appropriately public data only. Never include children's names, direct contact details, precise home/school locations, or identifiable images in matching inputs.
