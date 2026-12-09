/**
 * Passkey/WebAuthn orchestration boundary.
 * Cryptographic operations are delegated to an injected maintained library.
 */
function requireMethod(value, method, label) {
  if (!value || typeof value[method] !== "function") {
    throw new TypeError(`${label} must implement ${method}()`);
  }
}

function requireCeremonyId(ceremonyId) {
  if (typeof ceremonyId !== "string" || ceremonyId.length < 16 || ceremonyId.length > 200) {
    throw new TypeError("A unique browser ceremonyId is required");
  }
}

export function createPasskeyAdapter({
  webauthn, challengeStore, credentialStore, rpID, expectedOrigin
} = {}) {
  for (const method of ["generateRegistrationOptions", "verifyRegistrationResponse",
    "generateAuthenticationOptions", "verifyAuthenticationResponse"]) {
    requireMethod(webauthn, method, "webauthn");
  }
  for (const method of ["put", "consume"]) requireMethod(challengeStore, method, "challengeStore");
  for (const method of ["save", "findByCredentialId", "updateCounter"]) {
    requireMethod(credentialStore, method, "credentialStore");
  }
  if (typeof rpID !== "string" || !rpID || typeof expectedOrigin !== "string" ||
      !expectedOrigin.startsWith("https://")) {
    throw new TypeError("A relying-party ID and HTTPS expectedOrigin are required");
  }

  return Object.freeze({
    async beginRegistration({ userId, userName, ceremonyId, excludeCredentials = [] } = {}) {
      if (!userId || !userName) throw new TypeError("userId and userName are required");
      requireCeremonyId(ceremonyId);
      const options = await webauthn.generateRegistrationOptions({
        rpID, userName, excludeCredentials,
        authenticatorSelection: { residentKey: "required", userVerification: "required" }
      });
      if (!options?.challenge) throw new TypeError("WebAuthn library returned no challenge");
      await challengeStore.put({ ceremonyId, userId, challenge: options.challenge, purpose: "registration" });
      return options;
    },

    async finishRegistration({ userId, ceremonyId, response } = {}) {
      if (!userId || !response || typeof ceremonyId !== "string") return { verified: false };
      const expectedChallenge = await challengeStore.consume(ceremonyId, "registration");
      if (!expectedChallenge) return { verified: false };
      const result = await webauthn.verifyRegistrationResponse({
        response, expectedChallenge, expectedOrigin, expectedRPID: rpID,
        requireUserVerification: true
      });
      if (!result?.verified || !result.registrationInfo) return { verified: false };
      const info = result.registrationInfo;
      await credentialStore.save({
        userId,
        credentialId: info.credential?.id ?? info.credentialID,
        publicKey: info.credential?.publicKey ?? info.credentialPublicKey,
        counter: info.credential?.counter ?? info.counter,
        transports: response.response?.transports ?? []
      });
      return { verified: true };
    },

    async beginAuthentication({ ceremonyId, allowCredentials = [] } = {}) {
      requireCeremonyId(ceremonyId);
      const options = await webauthn.generateAuthenticationOptions({
        rpID, allowCredentials, userVerification: "required"
      });
      if (!options?.challenge) throw new TypeError("WebAuthn library returned no challenge");
      await challengeStore.put({ ceremonyId, userId: null, challenge: options.challenge, purpose: "authentication" });
      return options;
    },

    async finishAuthentication({ ceremonyId, response } = {}) {
      if (typeof ceremonyId !== "string" || !response?.id) return { verified: false };
      const credential = await credentialStore.findByCredentialId(response.id);
      if (!credential) return { verified: false };
      const expectedChallenge = await challengeStore.consume(ceremonyId, "authentication");
      if (!expectedChallenge) return { verified: false };
      const result = await webauthn.verifyAuthenticationResponse({
        response, expectedChallenge, expectedOrigin, expectedRPID: rpID,
        requireUserVerification: true,
        credential: {
          id: credential.credentialId, publicKey: credential.publicKey,
          counter: credential.counter, transports: credential.transports
        }
      });
      if (!result?.verified || !result.authenticationInfo) return { verified: false };
      await credentialStore.updateCounter(credential.credentialId, result.authenticationInfo.newCounter);
      return { verified: true, userId: credential.userId };
    }
  });
}
