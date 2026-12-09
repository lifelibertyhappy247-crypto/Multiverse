# KJOS Authentication — Phase 5

Status: **PostgreSQL adapter and schema authored and committed; no database has been provisioned or connected.**

Branch: `kjos/auth-integration-plan`

## Added

- `src/auth/postgres-session-store.js`: adapter implementing the Phase 4 session-store contract using an injected PostgreSQL Pool.
- `db/migrations/001_kjos_auth_sessions.sql`: tables and indexes for session records and refresh-token families.
- This adapter uses parameterized SQL and a transaction with row locking for refresh-token rotation.
- A consumed or revoked refresh token triggers revocation of its entire token family.

## Setup still required

1. Provision a supported PostgreSQL service and configure network restrictions, TLS, backups, monitoring, and least-privilege database roles.
2. Supply a configured `pg` Pool from the application composition root; this repository does not load or store database credentials.
3. Apply the migration using a reviewed migration process.
4. Add integration tests against a real PostgreSQL instance, including simultaneous refresh attempts and rollback/failure injection.
5. Define retention and cleanup jobs for expired session and refresh-token rows.

## Security and correctness boundaries

- No database URL, password, secret, or cloud resource was added.
- The adapter assumes PostgreSQL semantics for `SELECT ... FOR UPDATE` and transaction isolation. Deployments must test their chosen isolation and retry behavior.
- The adapter is not proof of production concurrency safety until exercised against the real database under concurrent load.
- Refresh tokens remain bearer credentials and must only be sent over TLS, stored as secure HttpOnly cookies where appropriate, protected against CSRF, and excluded from logs.
- The adapter does not implement OIDC, user authentication, passkeys, WebAuthn, or authorization policy.
- No tests were executed as part of this change; source files were committed and fetched back from GitHub.
