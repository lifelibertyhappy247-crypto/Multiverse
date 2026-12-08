import test from "node:test";
import assert from "node:assert/strict";
import { authorizeAction } from "../../src/auth/authorization.js";

test("denies absent and disabled principals", () => {
  assert.equal(authorizeAction(null, { action: "profile.read" }).reason, "missing_principal");
  assert.equal(authorizeAction({ subject: "u1", disabled: true, permissions: ["*"] }, { action: "profile.read" }).reason, "principal_disabled");
});

test("denies by default when permission is absent", () => {
  const result = authorizeAction({ subject: "u1" }, { action: "profile.read" });
  assert.equal(result.allowed, false);
  assert.equal(result.reason, "permission_not_granted");
});

test("allows an explicitly granted ordinary action", () => {
  const result = authorizeAction({ subject: "u1", permissions: ["profile.read"] }, { action: "profile.read" });
  assert.equal(result.allowed, true);
});

test("requires human approval and a request reference for sensitive actions", () => {
  const principal = { subject: "u1", permissions: ["repository.write"] };
  assert.equal(authorizeAction(principal, { action: "repository.write" }).reason, "human_approval_required");
  assert.equal(authorizeAction(principal, { action: "repository.write", approval: { approved: true } }).reason, "approval_reference_required");
  assert.equal(authorizeAction(principal, { action: "repository.write", approval: { approved: true, requestId: "approval-123" } }).allowed, true);
});

test("does not treat roles as permissions", () => {
  const result = authorizeAction({ subject: "u1", roles: ["admin"] }, { action: "deployment.execute" });
  assert.equal(result.allowed, false);
});
