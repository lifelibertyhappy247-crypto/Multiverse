/**
 * Policy checks for claims already verified by a maintained OIDC/JWT library.
 * This module does NOT parse tokens or verify signatures, issuer metadata,
 * key rotation, nonce, or token binding.
 */

export function validateVerifiedClaims(claims, {
  issuer,
  audience,
  requiredScopes = [],
  nowSeconds = Math.floor(Date.now() / 1000),
  clockSkewSeconds = 60
} = {}) {
  if (!claims || typeof claims !== "object") return { allowed: false, reason: "missing_claims" };
  if (!issuer || claims.iss !== issuer) return { allowed: false, reason: "issuer_mismatch" };

  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audience || !audiences.includes(audience)) {
    return { allowed: false, reason: "audience_mismatch" };
  }

  if (!Number.isFinite(claims.exp) || claims.exp <= nowSeconds - clockSkewSeconds) {
    return { allowed: false, reason: "expired" };
  }
  if (Number.isFinite(claims.nbf) && claims.nbf > nowSeconds + clockSkewSeconds) {
    return { allowed: false, reason: "not_yet_valid" };
  }

  const scopes = new Set(typeof claims.scope === "string" ? claims.scope.split(/\\s+/).filter(Boolean) : []);
  if (!requiredScopes.every(scope => scopes.has(scope))) {
    return { allowed: false, reason: "insufficient_scope" };
  }
  return { allowed: true, reason: "accepted" };
}
