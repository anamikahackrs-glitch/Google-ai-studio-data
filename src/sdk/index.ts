/**
 * /src/sdk/index.ts
 * Standalone Universal Connect SDK barrel export for third-party integrations.
 */

export { OneTapConnectClient, type TokenBundle } from './client.ts';
export { UniversalConnectButton } from './UniversalConnectButton.tsx';
export { generatePkcePair, verifyPkceS256, type PkcePair } from '../auth-idp/oauth.ts';
