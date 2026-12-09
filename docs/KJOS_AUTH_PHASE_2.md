# KJOS Authentication — Phase 2

**Status:** provider-independent request primitives and a read-only GitHub adapter boundary added. Not production authentication. Not deployed.

## OIDC

`src/auth/oidc.js` generates cryptographically random state and nonce values, creates a PKCE S256 verifier/challenge pair, validates basic HTTPS endpoint and redirect URI requirements, and builds an Authorization Code request.

The caller must persist the state, nonce, and verifier server-side in a short-lived, single-use login transaction. The callback must compare state in constant time where appropriate, reject reused/expired transactions, exchange the code at the configured token endpoint, and validate the ID token with a maintained OIDC library. Required validation includes signature against trusted issuer keys, issuer, audience/authorized party, expiry, nonce, and PKCE verifier. Do not implement JWT verification by decoding token text.

Provider discovery must be fetched and validated by a trusted server-side component. Pin the configured issuer; require metadata issuer equality; require HTTPS endpoints; defend against SSRF; and do not accept arbitrary issuer or endpoint URLs from browser input.

## GitHub App adapter

`src/integrations/github-app-readonly.js` exposes repository metadata and contents GET operations only. The host injects a function that obtains a short-lived installation access token. The adapter does not persist or issue credentials and does not provide write operations.

Start with an installation scoped to selected repositories and minimum read permissions. Add branch writes only in a separate reviewed change with explicit per-action human approval and audit evidence.

## Tests

Additional Node built-in tests cover PKCE request construction, endpoint policy, read-only HTTP method, repository path validation, and safe API error messages. Run with `npm test` using Node.js 20+.

## Not yet implemented

- OIDC discovery, callback, code exchange, signature/claim verification, session persistence, cookie/CSRF controls, logout, revocation, or refresh-token rotation.
- GitHub App installation registration, private key handling, JWT signing, installation-token exchange, or repository write support.
- Durable audit persistence, production policy mapping, approval workflow, deployment, or penetration testing.
