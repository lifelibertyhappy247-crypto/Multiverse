import { createHash, randomBytes } from "node:crypto";

const DEFAULT_SESSION_TTL_SECONDS = 8 * 60 * 60;
const DEFAULT_REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60;

function opaqueToken() {
  return randomBytes(32).toString("base64url");
}

function tokenHash(token) {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function requireStoreMethod(store, method) {
  if (!store || typeof store[method] !== "function") {
    throw new TypeError(`sessionStore must implement ${method}()`);
  }
}

function validTtl(value, label) {
  if (!Number.isInteger(value) || value < 60 || value > 60 * 60 * 24 * 90) {
    throw new RangeError(`${label} must be between 60 seconds and 90 days`);
  }
}

export function createSessionManager({
  sessionStore,
  now = () => Date.now(),
  sessionTtlSeconds = DEFAULT_SESSION_TTL_SECONDS,
  refreshTtlSeconds = DEFAULT_REFRESH_TTL_SECONDS
} = {}) {
  for (const method of [
    "createSession",
    "findSessionByTokenHash",
    "revokeSessionByTokenHash",
    "createRefreshToken",
    "rotateRefreshTokenAtomic"
  ]) requireStoreMethod(sessionStore, method);

  validTtl(sessionTtlSeconds, "sessionTtlSeconds");
  validTtl(refreshTtlSeconds, "refreshTtlSeconds");

  return Object.freeze({
    async issueSession({ principalId, metadata = {} } = {}) {
      if (typeof principalId !== "string" || principalId.length === 0) {
        throw new TypeError("principalId is required");
      }
      const token = opaqueToken();
      const issuedAt = now();
      const record = {
        tokenHash: tokenHash(token),
        principalId,
        metadata,
        issuedAt,
        expiresAt: issuedAt + sessionTtlSeconds * 1000,
        revokedAt: null
      };
      await sessionStore.createSession(record);
      return Object.freeze({ token, expiresAt: record.expiresAt });
    },

    async resolveSession(token) {
      if (typeof token !== "string" || token.length < 32) return null;
      const record = await sessionStore.findSessionByTokenHash(tokenHash(token));
      if (!record || record.revokedAt !== null || !Number.isFinite(record.expiresAt) || record.expiresAt <= now()) {
        return null;
      }
      return Object.freeze({
        principalId: record.principalId,
        metadata: record.metadata,
        expiresAt: record.expiresAt
      });
    },

    async revokeSession(token) {
      if (typeof token !== "string" || token.length < 32) return false;
      return sessionStore.revokeSessionByTokenHash(tokenHash(token), now());
    },

    async issueRefreshToken({ principalId, familyId } = {}) {
      if (typeof principalId !== "string" || principalId.length === 0 ||
          typeof familyId !== "string" || familyId.length === 0) {
        throw new TypeError("principalId and familyId are required");
      }
      const token = opaqueToken();
      const issuedAt = now();
      await sessionStore.createRefreshToken({
        tokenHash: tokenHash(token),
        principalId,
        familyId,
        issuedAt,
        expiresAt: issuedAt + refreshTtlSeconds * 1000,
        consumedAt: null
      });
      return Object.freeze({ token, expiresAt: issuedAt + refreshTtlSeconds * 1000 });
    },

    async rotateRefreshToken(token) {
      if (typeof token !== "string" || token.length < 32) {
        return Object.freeze({ status: "invalid" });
      }
      const replacement = opaqueToken();
      const nowMs = now();
      const result = await sessionStore.rotateRefreshTokenAtomic({
        oldTokenHash: tokenHash(token),
        replacement: {
          tokenHash: tokenHash(replacement),
          issuedAt: nowMs,
          expiresAt: nowMs + refreshTtlSeconds * 1000
        },
        now: nowMs
      });
      if (!result || result.status !== "rotated") {
        return Object.freeze({ status: result?.status === "replay" ? "replay" : "invalid" });
      }
      return Object.freeze({ status: "rotated", token: replacement, expiresAt: nowMs + refreshTtlSeconds * 1000 });
    }
  });
}
