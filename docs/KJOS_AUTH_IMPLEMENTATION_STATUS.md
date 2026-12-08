# KJOS Authentication Foundation — Implementation Status

**Status:** partial code foundation; not an authentication service; not deployed.

## Added

- `src/auth/authorization.js`: explicit-permission, deny-by-default authorization decision helper.
- `src/auth/audit.js`: audit event constructor and recursive secret redaction helper.
- `test/auth/*.test.js`: Node built-in tests for the above.
- `package.json`: minimal Node.js test command; requires Node.js 20 or newer.

## Security boundary

These modules assume a trusted application has already authenticated the principal. They do not parse cookies, verify OIDC/JWT signatures, exchange authorization codes, persist sessions, store credentials, implement CSRF protection, or connect to GitHub. Roles intentionally do not grant permissions by themselves. Sensitive actions require an explicit approval marker and request reference; production must additionally verify that approval server-side, bind it to the exact action/resource, enforce expiry and single use, and record the approver.

The audit helper redacts common secret-bearing field names and common bearer/token string patterns. It is defense-in-depth, not a substitute for never passing secrets into logs or using a dedicated structured logging policy.

## Still required before production

1. Select the application runtime/framework and identity provider.
2. Implement OIDC Authorization Code + PKCE S256 with strict issuer, audience, signature, nonce, state, expiry, and redirect validation using a maintained library.
3. Implement server-side sessions, secure cookies, CSRF defenses, session rotation, expiry, logout, and revocation.
4. Implement a trusted role/permission mapping and resource-level authorization.
5. Implement durable append-only audit storage and tamper-evident retention.
6. Implement approval records bound to actor, action, resource, expiry, and one-time nonce.
7. Add a GitHub App adapter with repository-scoped least privilege; begin read-only.
8. Run dependency, static, secret-scanning, integration, and penetration tests.

## Run tests

```sh
npm test
```

No provider credentials, secrets, permissions, deployment, or production changes were created by this work.
