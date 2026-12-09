# KJOS Authentication — Phase 6

Status: **WebAuthn orchestration boundary, mock-based tests, and CI workflow authored and committed. No passkey provider or CI run has been verified.**

Branch: `kjos/auth-integration-plan`

## Added

- `src/auth/passkey-adapter.js`: orchestration boundary that delegates cryptographic WebAuthn operations to an injected maintained library.
- `test/auth/passkey-adapter.test.js`: mock-based tests for registration, authentication, user verification requirements, credential persistence, and one-time challenges.
- `.github/workflows/kjos-auth-ci.yml`: GitHub Actions workflow configured to run `npm test` on pushes to this branch and pull requests targeting `main`, using Node.js 20 and 22 with read-only repository permissions.

## Required before production

1. Select and pin a supported release of a maintained WebAuthn server library; wire its exact API through an application composition root.
2. Implement durable, atomic challenge storage. Challenges must be scoped to user and ceremony, expire quickly, and be consumed exactly once.
3. Implement encrypted, access-controlled credential storage with unique credential IDs and transactional signature-counter updates.
4. Bind each challenge to a unique browser ceremony identifier, initiating session, user (for registration), and ceremony type; enforce short expiry and atomic one-time consumption in durable storage. The adapter now requires a caller-supplied ceremonyId and passes it to the challenge store.
5. Add real-browser/device tests, negative tests, rate limits, account-enumeration protections, and security review.
6. Observe the GitHub Actions run and fix any failures before treating CI as passing.

## Important limitations

- The WebAuthn library is injected; this commit does not add or pin a dependency and does not itself perform cryptographic verification.
- The challenge and credential stores are interfaces, not production implementations.
- Mock tests prove orchestration expectations only; they do not validate browser authenticators or the WebAuthn protocol.
- The adapter requires a unique ceremonyId, but the application must derive it from the initiating browser session and enforce the binding in durable challenge storage. The mock tests demonstrate ceremony separation only; they do not prove browser-session binding.
- The workflow is committed but has not been observed running.
- No passkeys, credentials, database, cloud service, permissions, or deployment were provisioned.
