import test from "node:test";
import assert from "node:assert/strict";
import { createSessionPolicy } from "../../src/auth/session-policy.js";
import { validateVerifiedClaims } from "../../src/auth/token-policy.js";

test("production session policy uses strict secure host cookie defaults", () => {
  const policy = createSessionPolicy();
  assert.equal(policy.httpOnly, true);
  assert.equal(policy.secure, true);
  assert.equal(policy.sameSite, "Strict");
  assert.equal(policy.path, "/");
  assert.equal(policy.domain, undefined);
  assert.match(policy.cookieName, /^__Host-/);
});

test("production rejects non-host cookie names and excessive session age", () => {
  assert.throws(() => createSessionPolicy({ cookieName: "session" }), /__Host-/);
  assert.throws(() => createSessionPolicy({ maxAgeSeconds: 90000 }), /between/);
});

test("claims policy accepts matching verified claims and scopes", () => {
  assert.deepEqual(validateVerifiedClaims({
    iss: "https://issuer.example",
    aud: ["kjos"],
    exp: 2000,
    nbf: 900,
    scope: "openid profile repo:read"
  }, {
    issuer: "https://issuer.example",
    audience: "kjos",
    requiredScopes: ["openid", "repo:read"],
    nowSeconds: 1000
  }), { allowed: true, reason: "accepted" });
});

test("claims policy denies expired, wrong-audience, and missing-scope claims", () => {
  const base = { iss: "https://issuer.example", aud: "kjos", exp: 900, scope: "openid" };
  assert.equal(validateVerifiedClaims(base, {
    issuer: base.iss, audience: "kjos", nowSeconds: 1000
  }).reason, "expired");
  assert.equal(validateVerifiedClaims({ ...base, exp: 2000 }, {
    issuer: base.iss, audience: "other", nowSeconds: 1000
  }).reason, "audience_mismatch");
  assert.equal(validateVerifiedClaims({ ...base, exp: 2000 }, {
    issuer: base.iss, audience: "kjos", requiredScopes: ["repo:write"], nowSeconds: 1000
  }).reason, "insufficient_scope");
});
