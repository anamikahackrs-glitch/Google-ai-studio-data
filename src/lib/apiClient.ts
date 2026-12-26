/**
 * /src/lib/apiClient.ts
 * Client fetch helper that automatically attaches the signed-in user's
 * verified Firebase Auth ID token as `Authorization: Bearer <idToken>`.
 */

import { auth } from './firebase';

export async function authFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const currentUser = auth.currentUser;
  if (currentUser && !headers.has('Authorization')) {
    try {
      const idToken = await currentUser.getIdToken();
      headers.set('Authorization', `Bearer ${idToken}`);
    } catch {
      // Proceed without token; server will reject protected endpoints with 401
    }
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  return fetch(input, { ...init, headers });
}
