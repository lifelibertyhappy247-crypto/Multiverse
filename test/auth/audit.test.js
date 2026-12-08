import test from "node:test";
import assert from "node:assert/strict";
import { createAuditEvent, redactSensitive } from "../../src/auth/audit.js";

test("redacts sensitive object keys recursively", () => {
  const result = redactSensitive({ user: "u1", nested: { refresh_token: "do-not-log", count: 2 } });
  assert.deepEqual(result, { user: "u1", nested: { refresh_token: "[REDACTED]", count: 2 } });
});

test("redacts bearer credentials embedded in strings", () => {
  assert.equal(redactSensitive("Authorization: Bearer abc.def.ghi"), "Authorization: Bearer [REDACTED]");
});

test("requires audit correlation fields", () => {
  assert.throws(() => createAuditEvent({ eventType: "login" }), TypeError);
});

test("creates immutable, redacted audit event", () => {
  const event = createAuditEvent({
    eventType: "authz.decision", subject: "u1", requestId: "req-1",
    timestamp: "2026-12-08T00:00:00.000Z", outcome: "denied",
    details: { access_token: "never-store-this", action: "repo.write" },
  });
  assert.equal(event.details.access_token, "[REDACTED]");
  assert.equal(Object.isFrozen(event), true);
});
