# KJOS Authentication — Phase 4

Status: **session lifecycle manager added against an injected storage contract; production persistence and concurrency guarantees are not implemented here.**

Branch: `kjos/auth-integration-plan`

## Added

- `src/auth/session-manager.js`: generates opaque random session and refresh tokens, stores only SHA-256 token digests, resolves and revokes sessions, and delegates refresh rotation to an atomic storage operation.
- `test/auth/session-manager.test.js`: uses an in-memory test store to exercise issue, resolve, expiry, revoke, rotation, and replay outcomes.

## Mandatory storage contract

A production adapter must implement:
- `createSession(record)`
- `findSessionByTokenHash(hash)`
- `revokeSessionByTokenHash(hash, at)`
- `createRefreshToken(record)`
- `rotateRefreshTokenAtomic({ oldTokenHash, replacement, now })`

The refresh operation must be a single durable transaction or equivalent atomic primitive. It must consume the old token exactly once, create its replacement, and revoke the entire token family if a consumed token is replayed. A non-atomic read-then-write implementation is not acceptable.

## Security limitations

- The in-memory test store is illustrative only; it is not durable, multi-process safe, or production-ready.
- Session tokens are bearer credentials. A real application must transmit them only over TLS, set cookies according to the Phase 3 policy, protect state-changing requests against CSRF, and avoid logging tokens.
- Refresh token hashes use SHA-256 because tokens are generated with high entropy; passwords must use a dedicated password-hashing scheme instead.
- This manager does not authenticate users, validate OIDC tokens, issue JWTs, or implement passkeys/WebAuthn.
- No production database, key service, secrets, identity provider, GitHub App, or deployment has been configured.

## Verification

Tests are committed but must be run in a supported Node.js 20+ environment with `npm test`. The in-memory tests do not prove the atomicity or durability of a future database adapter.
