import test from "node:test";
import assert from "node:assert/strict";
import { createCredentialVault } from "../../src/auth/vault-contract.js";

test("vault delegates encryption and stores an envelope, not plaintext", async () => {
  const records = new Map();
  const keyProvider = {
    async encrypt(secret, context) {
      return { ciphertext: Buffer.from(secret).toString("base64"), context };
    },
    async decrypt(envelope) {
      return Buffer.from(envelope.ciphertext, "base64").toString();
    }
  };
  const recordStore = {
    async put(record) { records.set(record.id, record); },
    async get(id) { return records.get(id); },
    async delete(id) { records.delete(id); }
  };
  const vault = createCredentialVault({ keyProvider, recordStore });

  await vault.store({ id: "github.installation", secret: "test-secret", purpose: "github.installation" });
  assert.equal(records.get("github.installation").envelope.ciphertext, Buffer.from("test-secret").toString("base64"));
  assert.equal(records.get("github.installation").secret, undefined);
  assert.equal(await vault.retrieve({ id: "github.installation", purpose: "github.installation" }), "test-secret");
});

test("vault refuses a mismatched purpose and supports deletion", async () => {
  const records = new Map();
  const vault = createCredentialVault({
    keyProvider: { encrypt: async value => ({ value }), decrypt: async envelope => envelope.value },
    recordStore: {
      put: async record => records.set(record.id, record),
      get: async id => records.get(id),
      delete: async id => records.delete(id)
    }
  });
  await vault.store({ id: "credential.1", secret: "x", purpose: "github.app" });
  assert.equal(await vault.retrieve({ id: "credential.1", purpose: "other.app" }), null);
  await vault.remove({ id: "credential.1" });
  assert.equal(records.has("credential.1"), false);
});

test("vault rejects invalid providers and empty secrets", async () => {
  assert.throws(() => createCredentialVault(), /keyProvider/);
  const vault = createCredentialVault({
    keyProvider: { encrypt() {}, decrypt() {} },
    recordStore: { put() {}, get() {}, delete() {} }
  });
  await assert.rejects(vault.store({ id: "valid.id", secret: "", purpose: "github.app" }), /non-empty/);
});
