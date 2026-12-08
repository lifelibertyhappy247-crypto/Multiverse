/**
 * Framework-neutral authorization policy for the KJOS Guardian boundary.
 * This module does not authenticate callers or validate tokens.
 */

const ACTIONS_REQUIRING_APPROVAL = new Set([
  "account.delete",
  "credential.rotate",
  "deployment.execute",
  "repository.write",
  "funds.transfer",
  "device.control",
]);

/**
 * @typedef {{ subject: string, roles?: string[], permissions?: string[], disabled?: boolean }} Principal
 * @typedef {{ action: string, resource?: string, approval?: { approved: boolean, requestId?: string } }} ActionRequest
 */

/**
 * Decide whether an already-authenticated principal may perform an action.
 * Permissions must be explicit; roles are informational until a trusted
 * server-side role-to-permission mapper is supplied by the application.
 *
 * @param {Principal|null|undefined} principal
 * @param {ActionRequest} request
 * @returns {{ allowed: boolean, reason: string, approvalRequired: boolean }}
 */
export function authorizeAction(principal, request) {
  if (!principal || typeof principal.subject !== "string" || !principal.subject.trim()) {
    return decision(false, "missing_principal", false);
  }
  if (principal.disabled === true) {
    return decision(false, "principal_disabled", false);
  }
  if (!request || typeof request.action !== "string" || !request.action.trim()) {
    return decision(false, "invalid_action", false);
  }

  const permissions = Array.isArray(principal.permissions) ? principal.permissions : [];
  const permitted = permissions.includes(request.action) || permissions.includes("*");
  if (!permitted) return decision(false, "permission_not_granted", false);

  const approvalRequired = ACTIONS_REQUIRING_APPROVAL.has(request.action);
  if (approvalRequired && request.approval?.approved !== true) {
    return decision(false, "human_approval_required", true);
  }
  if (approvalRequired && !request.approval?.requestId) {
    return decision(false, "approval_reference_required", true);
  }

  return decision(true, "permitted", approvalRequired);
}

function decision(allowed, reason, approvalRequired) {
  return Object.freeze({ allowed, reason, approvalRequired });
}

export { ACTIONS_REQUIRING_APPROVAL };
