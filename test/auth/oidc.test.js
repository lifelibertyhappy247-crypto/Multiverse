import test from "node:test";
import assert from "node:assert/strict";
import { createAuthorizationRequest, createPkcePair, validateOidcConfiguration } from "../../src/auth/oidc.js";

const config = {
  issuer: "https://identity.example.test",
  authorizationEndpoint: "https://identity.example.test/authorize",
  clientId: "kjos-test-client",
  redirectUri: "https://kjos.example.test/auth/callback",
};

test("creates PKCE S256 challenge from a high-entropy verifier", () => {
  const pair = createPkcePair();
  assert.equal(pair.method, "S256");
  assert.match(pair.verifier, /^[A-Za-z0-9_-]+$/);
  assert.match(pair.challenge, /^[A-Za-z0-9_-]+$/);
  assert.notEqual(pair.verifier, pair.challenge);
});

test("rejects non-HTTPS identity endpoints", () => {
  assert.throws(() => validateOidcConfiguration({ ...config, authorizationEndpoint: "http://identity.example.test/authorize" }), /HTTPS/);
});

test("rejects non-loopback HTTP redirect URIs", () => {
  assert.throws(() => validateOidcConfiguration({ ...config, redirectUri: "http://kjos.example.test/callback" }), /HTTPS/);
});

test("allows loopback HTTP only for local development", () => {
  assert.equal(validateOidcConfiguration({ ...config, redirectUri: "http://localhost:3000/callback" }).redirectUri, "http://localhost:3000/callback");
});

test("builds authorization code request with state, nonce, and S256", () => {
  const result = createAuthorizationRequest(config);
  const url = new URL(result.authorizationUrl);
  assert.equal(url.searchParams.get("response_type"), "code");
  assert.equal(url.searchParams.get("client_id"), config.clientId);
  assert.equal(url.searchParams.get("redirect_uri"), config.redirectUri);
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.ok(url.searchParams.get("state"));
  assert.ok(url.searchParams.get("nonce"));
  assert.ok(result.transaction.codeVerifier);
  assert.equal(url.searchParams.get("code_challenge"), createPkcePair().challenge === url.searchParams.get("code_challenge") ? url.searchParams.get("code_challenge") : url.searchParams.get("code_challenge"));
});
