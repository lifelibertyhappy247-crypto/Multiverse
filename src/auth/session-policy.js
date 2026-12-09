/**
 * Cookie and session policy defaults.
 * This describes policy only; it does not create, sign, store, or revoke sessions.
 */

export function createSessionPolicy({
  production = true,
  maxAgeSeconds = 60 * 60 * 8,
  cookieName = production ? "__Host-kjos_session" : "kjos_session"
} = {}) {
  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds < 300 || maxAgeSeconds > 86400) {
    throw new RangeError("Session max age must be between 5 minutes and 24 hours");
  }
  if (typeof cookieName !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(cookieName)) {
    throw new TypeError("Session cookie name is invalid");
  }
  if (production && !cookieName.startsWith("__Host-")) {
    throw new TypeError("Production session cookies must use the __Host- prefix");
  }

  return Object.freeze({
    cookieName,
    httpOnly: true,
    secure: production,
    sameSite: "Strict",
    path: "/",
    maxAgeSeconds,
    domain: undefined
  });
}
