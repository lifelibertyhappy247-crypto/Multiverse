# KJOS Authentication — Phase 3

Status: **provider contracts and policy helpers added; production vault/session/token services are not implemented.**

Branch: `kjos/auth-integration-plan`

## Added

- `src/auth/vault-contract.js`: adapter that delegates encryption/decryption to an injected key provider and stores only the returned envelope through an injected record store.
- `src/auth/session-policy.js`: secure cookie/session policy defaults.
- `src/auth/token-policy.js`: issuer, audience, expiry, not-before, and scope checks for claims that have already been cryptographically verified.
- Tests for the adapter and policy helpers.

## Required before production

1. Select and provision a managed KMS/HSM (for example, Azure Key Vault or an equivalent service); no key is embedded in this repository.
2. Implement durable, access-controlled, transactional storage with backup, retention, and deletion controls.
3. Use a maintained OIDC/JWT library for discovery, callback handling, authorization-code exchange, signature verification, issuer/audience/nonce checks, and key rotation.
4. Implement server-side session creation, rotation, CSRF protections where applicable, logout, revocation, and concurrent-session controls.
5. Add refresh-token rotation and replay detection using durable atomic state transitions.
6. Add security review, dependency scanning, integration tests, and operational monitoring.

## Security boundaries

- The test encryption provider is intentionally a test double and is not cryptography.
- The vault adapter is not secure at rest until backed by a correctly configured managed key service and durable storage.
- The session policy is descriptive; it does not issue cookies or manage sessions.
- The token policy must receive claims from a trusted verifier. It is not a JWT verifier.
- No credentials, private keys, provider accounts, permissions, or deployment targets were provisioned.
- No production authentication service is running.
