# FEP 0.2 verification engine

This module composes the isolated JWKS resolver, key lifecycle policy evaluator, JOSE signature verification, FEP claim binding and JCS/SHA-256 record digest verification.

## Result semantics

The engine returns explicit outcomes and does not convert resolver uncertainty into success. A `valid` result means the signature verifies under the resolved public key, the key is eligible under the supplied lifecycle policy, all required FEP claims bind to the supplied record and participant origin, and the record digest matches.

## Limitations

This remains an isolated reference component, not a production verifier. It relies on the resolver's transport and key-set validation, and does not establish legal identity, publisher delegation, factual truth, consent, or trusted signing time. Retired-key acceptance does not prove that the signature predates retirement. Deployment still requires network egress controls and independent review.

Run tests with:

```sh
node --test tools/fep-v0.2-verification/verify.test.mjs
```
