import { createHash, randomBytes } from "node:crypto";

/**
 * OIDC Authorization Code + PKCE request primitives.
 *
 * This module creates authorization requests only. It does not exchange codes,
 * validate ID-token signatures/claims, manage sessions, or fetch discovery
 * metadata. Those operations must use a maintained OIDC client library.
 */

const randomUrlSafe = (bytes = 32) => randomBytes(bytes).toString("base64url");

export function createPkcePair() {
  const verifier = randomUrlSafe(32);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return Object.freeze({ verifier, challenge, method: "S256" });
}

export function validateOidcConfiguration(config) {
  const required = ["issuer", "authorizationEndpoint", "clientId", "redirectUri"];
  for (const key of required) {
    if (typeof config?.[key] !== "string" || !config[key].trim()) {
      throw new TypeError(`Missing OIDC configuration: ${key}`);
    }
  }

  const issuer = new URL(config.issuer);
  const authorizationEndpoint = new URL(config.authorizationEndpoint);
  const redirectUri = new URL(config.redirectUri);

  if (issuer.protocol !== "https:" || authorizationEndpoint.protocol !== "https:") {
    throw new TypeError("OIDC issuer and authorization endpoint must use HTTPS");
  }
  const localRedirect = ["localhost", "127.0.0.1", "[::1]"].includes(redirectUri.hostname);
  if (redirectUri.protocol !== "https:" && !(redirectUri.protocol === "http:" && localRedirect)) {
    throw new TypeError("OIDC redirect URI must use HTTPS except on loopback development hosts");
  }
  if (redirectUri.username || redirectUri.password || redirectUri.hash) {
    throw new TypeError("OIDC redirect URI must not contain credentials or a fragment");
  }
  return Object.freeze({
    issuer: issuer.origin === config.issuer.replace(/\/$/, "") ? issuer.href.replace(/\/$/, "") : issuer.href.replace(/\/$/, ""),
    authorizationEndpoint: authorizationEndpoint.href,
    clientId: config.clientId,
    redirectUri: redirectUri.href,
    scopes: Array.isArray(config.scopes) ? [...new Set(["openid", ...config.scopes])] : ["openid", "profile", "email"],
  });
}

/**
 * Build an OIDC authorization URL after configuration has been loaded from a
 * trusted, preconfigured provider record. Persist state, nonce, and verifier
 * server-side against a short-lived, single-use login transaction.
 */
export function createAuthorizationRequest(config) {
  const safe = validateOidcConfiguration(config);
  const state = randomUrlSafe();
  const nonce = randomUrlSafe();
  const pkce = createPkcePair();
  const url = new URL(safe.authorizationEndpoint);
  url.searchParams.set("client_id", safe.clientId);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", safe.scopes.join(" "));
  url.searchParams.set("redirect_uri", safe.redirectUri);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", pkce.challenge);
  url.searchParams.set("code_challenge_method", pkce.method);

  return Object.freeze({
    authorizationUrl: url.href,
    transaction: Object.freeze({ state, nonce, codeVerifier: pkce.verifier }),
  });
}
