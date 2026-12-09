/**
 * Guardian Vault adapter contract.
 *
 * Production use requires a managed KMS/HSM-backed keyProvider and a durable,
 * access-controlled recordStore. This module deliberately implements neither.
 * Plaintext is passed only to the injected encryption provider and is never
 * written directly to recordStore by this adapter.
 */

function requireMethod(value, method, label) {
  if (!value || typeof value[method] !== "function") {
    throw new TypeError(`${label} must implement ${method}()`);
  }
}

function validateId(id) {
  if (typeof id !== "string" || !/^[a-zA-Z0-9._:-]{1,200}$/.test(id)) {
    throw new TypeError("Credential id is invalid");
  }
}

export function createCredentialVault({ keyProvider, recordStore } = {}) {
  requireMethod(keyProvider, "encrypt", "keyProvider");
  requireMethod(keyProvider, "decrypt", "keyProvider");
  requireMethod(recordStore, "put", "recordStore");
  requireMethod(recordStore, "get", "recordStore");
  requireMethod(recordStore, "delete", "recordStore");

  return Object.freeze({
    async store({ id, secret, purpose } = {}) {
      validateId(id);
      if (typeof secret !== "string" || secret.length === 0) {
        throw new TypeError("Secret must be a non-empty string");
      }
      if (typeof purpose !== "string" || !/^[a-z][a-z0-9._-]{1,79}$/.test(purpose)) {
        throw new TypeError("Credential purpose is invalid");
      }

      const context = Object.freeze({ credentialId: id, purpose });
      const envelope = await keyProvider.encrypt(secret, context);
      if (!envelope || typeof envelope !== "object") {
        throw new TypeError("Encryption provider returned an invalid envelope");
      }
      await recordStore.put({
        id,
        purpose,
        envelope,
        formatVersion: 1
      });
      return Object.freeze({ id, purpose, formatVersion: 1 });
    },

    async retrieve({ id, purpose } = {}) {
      validateId(id);
      if (typeof purpose !== "string" || purpose.length === 0) {
        throw new TypeError("Credential purpose is required");
      }
      const record = await recordStore.get(id);
      if (!record || record.purpose !== purpose || record.formatVersion !== 1) {
        return null;
      }
      return keyProvider.decrypt(
        record.envelope,
        Object.freeze({ credentialId: id, purpose })
      );
    },

    async remove({ id } = {}) {
      validateId(id);
      await recordStore.delete(id);
    }
  });
}
