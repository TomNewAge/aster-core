# FEP 0.2 network policy reference module

This isolated module classifies resolved IP addresses and creates a pinned Node.js DNS lookup callback.

## Behavior

- IPv4: rejects private, loopback, link-local, shared address space, documentation, benchmarking, multicast and reserved ranges.
- IPv6: conservatively allows only global-unicast space in `2000::/3`, excluding selected special-use and documentation ranges.
- DNS answer sets: validates every returned address and rejects the entire set if any answer is non-public. This prevents a caller from silently falling back to a private answer.
- Pinned lookup: returns only the vetted, deduplicated address set for the expected hostname and supports Node's `lookup` callback with and without `options.all`.

## Required transport integration

The caller must resolve the hostname once using a trusted resolver, pass the complete answer set to `createPinnedLookup`, and use the returned callback on the actual HTTPS connection. TLS certificate verification and SNI must continue to use the original hostname. Do not perform a second independent DNS lookup between validation and connection.

This module does not perform DNS queries, enforce DNSSEC, validate certificate chains, set connection deadlines, or provide a complete IANA special-purpose registry. It is a conservative reference policy, not a production-ready SSRF defense. Production deployments still need network-level egress restrictions and an independently reviewed address-range policy.

## Run tests

```sh
node --test tools/fep-v0.2-network-policy/network-policy.test.mjs
```
