/**
 * Safe audit-event construction. Persist events through an application-owned,
 * append-only store; this helper intentionally performs no I/O.
 */

const SENSITIVE_KEY = /(password|passwd|secret|token|authorization|cookie|private.?key|client.?secret|credential|code_verifier)/i;

/**
 * Redact sensitive fields recursively before an event is sent to an audit sink.
 * @param {unknown} value
 * @returns {unknown}
 */
export function redactSensitive(value) {
  if (Array.isArray(value)) return value.map(redactSensitive);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, child]) => [
        key,
        SENSITIVE_KEY.test(key) ? "[REDACTED]" : redactSensitive(child),
      ]),
    );
  }
  if (typeof value === "string") {
    return value
      .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [REDACTED]")
      .replace(/(access_token|refresh_token|id_token)=([^&\s]+)/gi, "$1=[REDACTED]");
  }
  return value;
}

/**
 * Build a minimal event with a caller-supplied timestamp and correlation ID.
 * The caller must supply trusted identity and time values from its server.
 */
export function createAuditEvent({ eventType, subject = null, requestId, timestamp, outcome, details = {} }) {
  if (!eventType || !requestId || !timestamp || !outcome) {
    throw new TypeError("eventType, requestId, timestamp, and outcome are required");
  }
  return Object.freeze(redactSensitive({
    eventType, subject, requestId, timestamp, outcome, details,
  }));
}
