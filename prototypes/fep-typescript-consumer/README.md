# ASTER-CORE FEP TypeScript Consumer

**Version:** 0.1.0-alpha.1  
**Status:** Experimental independent consumer prototype  
**Protocol:** FEP 0.1-draft

This is a small TypeScript read client intended to act as an implementation independent from the Python reference server. It uses Node.js built-in `fetch`, `URL` and test facilities; it does not import or reuse Python code.

## Scope

- Fetch and validate the FEP 0.1 discovery envelope.
- Enforce same-origin endpoint URLs and HTTPS, with loopback HTTP allowed only when explicitly enabled for local tests.
- List records and validate origin-local record references.
- Retrieve records and support ETag conditional requests.
- Never automatically fetch links embedded in records.
- Reject invalid record keys and restricted records in the unauthenticated profile.

This alpha is a consumer library and test fixture, not a complete publisher server or production SSRF defense. In particular, same-origin checks and redirect rejection do not replace DNS/IP-level outbound network controls for a public deployment. It does not claim full FEP conformance.

## Requirements

- Node.js 20+
- npm

## Run

```bash
npm install
npm test
```

The tests use an isolated loopback fixture server and synthetic records. The next integration step is to point this consumer at the Python reference participant and run the bidirectional exchange suite. The fixture tests alone do not demonstrate cross-implementation interoperability.

## Security boundary

- No arbitrary record links are fetched.
- Redirects are rejected.
- The configured participant origin is the only accepted endpoint origin.
- Loopback HTTP is enabled only in the test setup.
- No children's personal or safeguarding information is used.
- Schema validation against the full Humanity Record type-specific schemas remains a required integration-test step; this consumer currently checks the common record envelope only.
