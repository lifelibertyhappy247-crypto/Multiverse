# KenJoe OS Ω³ — Multiverse Authentication Integration Plan

Status: proposed integration design; not yet implemented in application code.
Repository baseline: `main` contains only the project README. No application framework,
authentication routes, credential store, token manager, or auth tests were present during
the initial inspection.

## 1. Security objectives

- Establish a verifiable identity for each human, device, and service.
- Separate authentication (who/what is calling) from authorization (what it may do).
- Keep provider credentials and signing keys out of browser code, source control, logs,
  generated artifacts, and model prompts.
- Use least-privilege, short-lived credentials and explicit revocation.
- Require human approval for consequential actions, privilege changes, deployments,
  spending, and safety-critical operations.
- Make security state inspectable without exposing secret material.

## 2. Proposed components

| Component | Responsibility | Trust boundary |
| --- | --- | --- |
| Guardian Identity Gateway | Login initiation, callback validation, identity mapping, logout | Public edge to trusted backend |
| Identity Provider Adapter | OIDC/OAuth provider integration; GitHub is one provider, not the KJOS identity authority | External provider |
| Credential Vault | Server-side secrets and provider credentials; OS keychain/secure enclave for device-bound secrets where available | Secret storage |
| Token Broker | Token exchange, audience/scope checks, refresh rotation, expiry and revocation | Backend only |
| Authorization Engine | Role/permission and resource-policy decisions | Every protected operation |
| Audit Registry | Append-only security event metadata, correlation IDs, actor and decision | Restricted audit store |
| Approval Gate | Human confirmation for consequential actions | Human authority boundary |

## 3. Request flow

1. Client starts sign-in with the backend. Backend creates a cryptographically random
   state value and OIDC nonce, and uses Authorization Code Flow with PKCE (S256).
2. Browser is redirected to the configured identity provider. Redirect URIs are exact
   allow-listed values; no wildcard or user-supplied redirect target is accepted.
3. Provider returns an authorization code to the registered backend callback.
4. Backend validates state, nonce, issuer, audience, signature, expiry and PKCE verifier;
   exchanges the code server-to-server. Client secrets never enter the browser.
5. Backend maps the verified external subject to a KJOS identity and creates a server
   session. Browser receives only a Secure, HttpOnly, SameSite cookie; state-changing
   requests also receive CSRF protection.
6. Each API request resolves the session, validates expiry/revocation, and asks the
   Authorization Engine for permission on the requested resource and action.
7. Consequential operations are held for explicit human approval. Approval is bound to
   the exact action, target, parameters and expiry; it is not a blanket privilege.
8. Logout/revocation invalidates the server session and relevant refresh credentials.
   Provider tokens are revoked when the provider supports revocation.

## 4. Credentials and tokens

- Human passwords: do not store them if an external OIDC identity provider is used.
  If local passwords are later required, store only an adaptive password hash
  (Argon2id preferred), with unique salts and rate-limited verification.
- OAuth client secrets, GitHub App private keys, signing keys and API keys: backend
  secret manager only; never commit them or put them in frontend environment bundles.
- Access tokens: short lifetime, narrow audience and scopes, held server-side where
  possible. Do not put bearer tokens in URLs, localStorage, analytics, or logs.
- Refresh tokens: encrypted at rest, rotate on use, detect reuse, revoke token families
  on suspected compromise.
- Browser session: opaque random identifier in Secure + HttpOnly + SameSite cookie;
  rotate after authentication and privilege changes; enforce idle and absolute expiry.
- Device credentials: prefer platform passkeys/WebAuthn and hardware-backed key storage.
- Logs: record token identifiers or fingerprints only where justified, never raw tokens,
  passwords, private keys, authorization codes, or client secrets.

## 5. GitHub connector design

For KJOS access to GitHub repositories, prefer a GitHub App installed only on selected
repositories with narrowly scoped permissions. Use installation access tokens for
server-side API operations. Use a user authorization flow only when an operation must
act explicitly as the human user.

Suggested minimum permissions:
- Repository metadata: read.
- Contents: read for inspection.
- Contents: write only for approved branch changes.
- Pull requests: read/write only if KJOS is authorized to open or update PRs.
- Actions, administration, secrets, and deployments: disabled unless separately
  justified and approved.

Do not reuse the GitHub connector's own credential as a KJOS application credential.
Keep provider authorization, KJOS identity, and KJOS authorization as distinct layers.

## 6. Illustrative backend contracts (not wired to an application)

```ts
type Principal = {
  subject: string;
  kind: "human" | "device" | "service";
  roles: string[];
  authenticationTime: number;
};

type ActionRequest = {
  principal: Principal;
  resource: string;
  action: string;
  parametersHash: string;
};

interface SessionService {
  resolve(cookieValue: string): Promise<Principal | null>;
  revoke(sessionId: string): Promise<void>;
}

interface AuthorizationService {
  allow(request: ActionRequest): Promise<boolean>;
}

async function authorizeRequest(
  principal: Principal,
  resource: string,
  action: string,
  parametersHash: string,
  policy: AuthorizationService
): Promise<boolean> {
  return policy.allow({ principal, resource, action, parametersHash });
}
```

The interfaces are design examples only. They do not implement token validation,
cookie parsing, cryptographic verification, persistence, or policy evaluation.

## 7. Required tests before production

- Reject invalid state, nonce, issuer, audience, signature, PKCE verifier and redirect URI.
- Reject expired, revoked, wrong-audience and wrong-scope tokens.
- Verify refresh-token rotation and replay/reuse detection.
- Verify CSRF protection and session fixation resistance.
- Verify role/resource isolation across users, devices and service identities.
- Verify approval is required for privileged writes and cannot be replayed for altered
  parameters.
- Verify secrets and tokens never appear in logs, browser storage, source control or
  error responses.
- Verify logout, account disablement, key rotation and emergency revocation.
- Run dependency, static-analysis, secret-scanning and penetration tests.

## 8. Implementation sequence

1. Select the application framework and deployment target; none is established by the
   current repository contents.
2. Choose the identity provider and define account-linking and recovery rules.
3. Implement Guardian gateway and OIDC Authorization Code + PKCE.
4. Implement server-side sessions, CSRF controls and vault integration.
5. Implement authorization policies and approval gates.
6. Add GitHub App adapter with read-only repository inspection first.
7. Add audited write operations on a dedicated branch after explicit approval.
8. Run the security test suite and independent review before any deployment.

## 9. Explicit non-goals

This document does not create accounts, configure an identity provider, provision
credentials, grant GitHub permissions, deploy services, or claim that authentication
is operational. Those require separate configuration, tests, and approval.
