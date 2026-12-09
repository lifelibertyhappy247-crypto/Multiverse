import test from "node:test";
import assert from "node:assert/strict";
import { createPasskeyAdapter } from "../../src/auth/passkey-adapter.js";

function fixture() {
  const challenges = new Map();
  const credentials = new Map();
  const calls = [];
  const webauthn = {
    async generateRegistrationOptions(options) {
      calls.push(["registrationOptions", options]);
      return { challenge: "register-challenge" };
    },
    async verifyRegistrationResponse(options) {
      calls.push(["verifyRegistration", options]);
      return { verified: true, registrationInfo: {
        credential: { id: "cred-1", publicKey: Buffer.from("public-key"), counter: 0 }
      }};
    },
    async generateAuthenticationOptions(options) {
      calls.push(["authenticationOptions", options]);
      return { challenge: "auth-challenge" };
    },
    async verifyAuthenticationResponse(options) {
      calls.push(["verifyAuthentication", options]);
      return { verified: true, authenticationInfo: { newCounter: 1 }};
    }
  };
  const adapter = createPasskeyAdapter({
    webauthn, rpID: "example.test", expectedOrigin: "https://example.test",
    challengeStore: {
      async put(record) { challenges.set(`${record.ceremonyId}:${record.purpose}`, record.challenge); },
      async consume(ceremonyId, purpose) {
        const key = `${ceremonyId}:${purpose}`;
        const value = challenges.get(key);
        challenges.delete(key);
        return value;
      }
    },
    credentialStore: {
      async save(record) { credentials.set(record.credentialId, record); },
      async findByCredentialId(id) { return credentials.get(id) ?? null; },
      async updateCounter(id, counter) { credentials.set(id, { ...credentials.get(id), counter }); }
    }
  });
  return { adapter, calls, credentials };
}

test("registration requires user verification and persists verified credential", async () => {
  const { adapter, calls, credentials } = fixture();
  const ceremonyId = "browser-ceremony-0001";
  const options = await adapter.beginRegistration({ userId: "user-1", userName: "user@example.test", ceremonyId });
  assert.equal(options.challenge, "register-challenge");
  assert.equal(calls[0][1].authenticatorSelection.userVerification, "required");
  assert.deepEqual(await adapter.finishRegistration({
    userId: "user-1", ceremonyId,
    response: { id: "registration-response", response: { transports: ["internal"] } }
  }), { verified: true });
  assert.equal(credentials.get("cred-1").userId, "user-1");
  assert.equal(calls[1][1].requireUserVerification, true);
});

test("registration challenge is one-time and ceremony-bound", async () => {
  const { adapter } = fixture();
  await adapter.beginRegistration({ userId: "user-2", userName: "user2@example.test", ceremonyId: "browser-ceremony-0002" });
  assert.deepEqual(await adapter.finishRegistration({
    userId: "user-2", ceremonyId: "different-ceremony-0002", response: { id: "wrong-ceremony" }
  }), { verified: false });
  assert.deepEqual(await adapter.finishRegistration({
    userId: "user-2", ceremonyId: "browser-ceremony-0002", response: { id: "first" }
  }), { verified: true });
  assert.deepEqual(await adapter.finishRegistration({
    userId: "user-2", ceremonyId: "browser-ceremony-0002", response: { id: "replay" }
  }), { verified: false });
});

test("authentication verifies a known credential and updates its counter", async () => {
  const { adapter, credentials, calls } = fixture();
  const registrationId = "browser-registration-0003";
  await adapter.beginRegistration({ userId: "user-3", userName: "user3@example.test", ceremonyId: registrationId });
  await adapter.finishRegistration({ userId: "user-3", ceremonyId: registrationId, response: { id: "registration" } });
  const authenticationId = "browser-authentication-0003";
  await adapter.beginAuthentication({ ceremonyId: authenticationId });
  const result = await adapter.finishAuthentication({ ceremonyId: authenticationId, response: { id: "cred-1" } });
  assert.deepEqual(result, { verified: true, userId: "user-3" });
  assert.equal(credentials.get("cred-1").counter, 1);
  assert.equal(calls.at(-1)[1].requireUserVerification, true);
});

test("passkey adapter requires secure relying-party configuration and ceremony IDs", async () => {
  assert.throws(() => createPasskeyAdapter(), /webauthn/);
  const { adapter } = fixture();
  await assert.rejects(adapter.beginAuthentication({}), /ceremonyId/);
});
