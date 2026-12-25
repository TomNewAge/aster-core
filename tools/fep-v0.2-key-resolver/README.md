# FEP 0.2 key resolver

This isolated reference component fetches a participant's public JWKS and applies a bounded in-memory cache.

## Security behavior

- Requires HTTPS and an exact same-origin JWKS URL.
- Rejects redirects, unexpected content types, missing or excessive `Cache-Control: max-age`, oversized bodies, malformed key profiles, private JWK material and duplicate `kid` values.
- Uses ETag revalidation after cache expiry.
- Distinguishes a missing key (`unknown_key`) from a fetch failure (`unavailable`).
- Limits accepted freshness to 300 seconds.

## Important limitations

This is not production-ready. Same-origin URL validation alone does not prevent DNS rebinding or access to private IP ranges. Deployments still need strict outbound network controls, DNS/IP validation at connection time, TLS verification, request timeouts, response streaming limits and operational monitoring. The cache is process-local and volatile. The resolver does not authenticate organisational identity, verify JWS signatures, or decide whether a key may sign/verify; pass a successfully resolved key set to the separate policy evaluator. It does not provide trusted timestamps.

Run tests:

```sh
node --test tools/fep-v0.2-key-resolver/resolver.test.mjs
```
