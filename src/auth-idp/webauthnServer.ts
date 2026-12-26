/**
 * /src/auth-idp/webauthnServer.ts
 * Full W3C WebAuthn / FIDO2 Level 3 CBOR Attestation & Assertion verification
 * powered by @simplewebauthn/server.
 */

import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type RegistrationResponseJSON,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
} from '@simplewebauthn/server';

export interface WebAuthnStoredCredential {
  id: string;
  publicKey: Uint8Array<ArrayBuffer>;
  counter: number;
  transports?: AuthenticatorTransport[];
}

export async function createWebAuthnRegistrationChallenge(params: {
  rpName: string;
  rpID: string;
  userID: string;
  userName: string;
  userDisplayName: string;
  existingCredentialIds?: string[];
}) {
  return generateRegistrationOptions({
    rpName: params.rpName,
    rpID: params.rpID,
    userID: new TextEncoder().encode(params.userID),
    userName: params.userName,
    userDisplayName: params.userDisplayName,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
    },
    excludeCredentials: (params.existingCredentialIds ?? []).map((id) => ({ id })),
  });
}

export async function verifyWebAuthnRegistration(params: {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string | string[];
  expectedRPID: string;
}) {
  return verifyRegistrationResponse({
    response: params.response,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: params.expectedOrigin,
    expectedRPID: params.expectedRPID,
    requireUserVerification: false,
  });
}

export async function createWebAuthnAuthenticationChallenge(params: {
  rpID: string;
  allowCredentialIds?: string[];
}) {
  return generateAuthenticationOptions({
    rpID: params.rpID,
    userVerification: 'preferred',
    allowCredentials: (params.allowCredentialIds ?? []).map((id) => ({ id })),
  });
}

export async function verifyWebAuthnAssertion(params: {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string | string[];
  expectedRPID: string;
  credential: WebAuthnStoredCredential;
}) {
  return verifyAuthenticationResponse({
    response: params.response,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: params.expectedOrigin,
    expectedRPID: params.expectedRPID,
    credential: {
      id: params.credential.id,
      publicKey: params.credential.publicKey,
      counter: params.credential.counter,
      transports: params.credential.transports,
    },
    requireUserVerification: false,
  });
}
