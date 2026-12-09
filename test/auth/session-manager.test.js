import test from "node:test";
import assert from "node:assert/strict";
import { createSessionManager } from "../../src/auth/session-manager.js";

function memoryStore() {
  const sessions = new Map();
  const refresh = new Map();
  return {
    sessions,
    refresh,
    async createSession(record) { sessions.set(record.tokenHash, record); },
    async findSessionByTokenHash(hash) { return sessions.get(hash) ?? null; },
    async revokeSessionByTokenHash(hash, at) {
      const record = sessions.get(hash);
      if (!record || record.revokedAt !== null) return false;
      sessions.set(hash, { ...record, revokedAt: at });
      return true;
    },
    async createRefreshToken(record) { refresh.set(record.tokenHash, record); },
    async rotateRefreshTokenAtomic({ oldTokenHash, replacement, now }) {
      const record = refresh.get(oldTokenHash);
      if (!record) return { status: "invalid" };
      if (record.consumedAt !== null) {
        for (const [hash, item] of refresh) {
          if (item.familyId === record.familyId) refresh.delete(hash);
        }
        return { status: "replay" };
      }
      if (record.expiresAt <= now) return { status: "invalid" };
      refresh.set(oldTokenHash, { ...record, consumedAt: now });
      refresh.set(replacement.tokenHash, {
        ...record,
        ...replacement,
        consumedAt: null
      });
      return { status: "rotated" };
    }
  };
}

test("session tokens are opaque, resolvable, and revocable", async () => {
  let now = 1_000_000;
  const store = memoryStore();
  const manager = createSessionManager({ sessionStore: store, now: () => now });
  const issued = await manager.issueSession({ principalId: "user-123" });
  assert.equal(typeof issued.token, "string");
  assert.equal(store.sessions.values().next().value.tokenHash.includes(issued.token), false);
  assert.deepEqual(await manager.resolveSession(issued.token), {
    principalId: "user-123",
    metadata: {},
    expiresAt: issued.expiresAt
  });
  assert.equal(await manager.revokeSession(issued.token), true);
  assert.equal(await manager.resolveSession(issued.token), null);
  now += 1;
});

test("expired sessions do not resolve", async () => {
  let now = 10_000;
  const manager = createSessionManager({
    sessionStore: memoryStore(),
    now: () => now,
    sessionTtlSeconds: 60
  });
  const issued = await manager.issueSession({ principalId: "user-1" });
  now += 61_000;
  assert.equal(await manager.resolveSession(issued.token), null);
});

test("refresh tokens rotate once and replay is reported", async () => {
  const store = memoryStore();
  const manager = createSessionManager({ sessionStore: store });
  const original = await manager.issueRefreshToken({ principalId: "user-1", familyId: "family-1" });
  const rotated = await manager.rotateRefreshToken(original.token);
  assert.equal(rotated.status, "rotated");
  assert.notEqual(rotated.token, original.token);
  assert.equal((await manager.rotateRefreshToken(original.token)).status, "replay");
  assert.equal(store.refresh.size, 0);
});

test("manager requires a complete store contract and valid identifiers", async () => {
  assert.throws(() => createSessionManager(), /createSession/);
  const manager = createSessionManager({ sessionStore: memoryStore() });
  await assert.rejects(manager.issueSession({}), /principalId/);
  await assert.rejects(manager.issueRefreshToken({ principalId: "user-1" }), /familyId/);
});
