# FEP 0.2 key lifecycle policy evaluator

This directory contains an isolated, dependency-free reference policy function and deterministic Node.js tests.

## Scope

The evaluator decides whether a published key is eligible for a requested operation using caller-supplied time and key-set fetch time. It covers:

- active keys: signing and verification are permitted within the validity interval;
- retired keys: historical verification is permitted, new signing is rejected;
- revoked keys: verification is rejected;
- unknown keys and unknown states: explicit non-success outcomes;
- stale key sets: `unavailable` after the 300-second freshness bound;
- validity interval boundaries: `fep_not_before` inclusive and `fep_not_after` exclusive.

## Deliberate limitations

This is not a network key resolver, HTTP cache, signature verifier, trusted timestamp service, or production-ready security component. It does not fetch JWKS, authenticate an origin, validate a JWK's cryptographic material, verify a JWS, or establish when a proof was created. Callers must perform those checks separately. A retired-key verification result does not prove that the signature predates retirement.

Run the isolated tests with:

```sh
node --test tools/fep-v0.2-key-policy/evaluate.test.mjs
```
