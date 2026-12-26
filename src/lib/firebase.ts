import { initializeApp, getApps, getApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
  type User,
} from 'firebase/auth';
import {
  initializeFirestore,
  doc,
  getDocFromServer,
} from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const isBrowser = typeof window !== 'undefined';
export const db = initializeFirestore(
  app,
  isBrowser ? { experimentalForceLongPolling: true } : {},
  firebaseConfig.firestoreDatabaseId
);
export const auth = getAuth(app);

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

export const WORKSPACE_SCOPES = [
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
  'https://www.googleapis.com/auth/drive.metadata.readonly',
  'https://www.googleapis.com/auth/calendar.readonly',
  'https://www.googleapis.com/auth/gmail.metadata',
  'https://www.googleapis.com/auth/contacts.readonly',
] as const;

const workspaceProvider = new GoogleAuthProvider();
workspaceProvider.setCustomParameters({ prompt: 'consent select_account' });
WORKSPACE_SCOPES.forEach((scope) => workspaceProvider.addScope(scope));

// Strictly in-memory token cache (never stored in localStorage/sessionStorage)
let cachedWorkspaceAccessToken: string | null = null;

export const ADMIN_EMAIL = 'anamikahackrs@gmail.com';

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

export async function testConnection(): Promise<boolean> {
  if (
    !firebaseConfig.projectId ||
    !firebaseConfig.apiKey ||
    !firebaseConfig.firestoreDatabaseId
  ) {
    console.error('Please check your Firebase configuration.');
    return false;
  }

  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    return true;
  } catch (error) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code?: unknown }).code)
        : '';
    const message = error instanceof Error ? error.message : String(error);

    // Permission denied or not-found confirms Firestore responded online
    if (code === 'permission-denied' || code === 'not-found') {
      return true;
    }

    // Genuine browser offline state: do not log a misleading config error
    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      return false;
    }

    if (code === 'unavailable' || message.includes('the client is offline')) {
      try {
        const probeUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
          firebaseConfig.projectId
        )}/databases/${encodeURIComponent(
          firebaseConfig.firestoreDatabaseId
        )}/documents/test/connection?key=${encodeURIComponent(firebaseConfig.apiKey)}`;
        const res = await fetch(probeUrl, { method: 'GET' });
        if (res.status === 200 || res.status === 403) {
          // Database exists and is reachable over HTTPS; transient SDK transport issue
          return true;
        }
        if (res.status === 404) {
          const body = await res.text();
          if (body.includes('does not exist')) {
            console.error('Please check your Firebase configuration.');
            return false;
          }
          return true;
        }
        if (res.status === 400) {
          console.error('Please check your Firebase configuration.');
          return false;
        }
      } catch {
        // Network unreachable; Firestore will operate with offline cache until reconnected
        return false;
      }
      return false;
    }

    return true;
  }
}

export async function signInWithGoogle(): Promise<User> {
  const result = await signInWithPopup(auth, googleProvider);
  const credential = GoogleAuthProvider.credentialFromResult(result);
  if (credential?.accessToken) {
    cachedWorkspaceAccessToken = credential.accessToken;
  }
  return result.user;
}

export async function connectGoogleWorkspace(): Promise<{ user: User; accessToken: string }> {
  const result = await signInWithPopup(auth, workspaceProvider);
  const credential = GoogleAuthProvider.credentialFromResult(result);
  if (!credential?.accessToken) {
    throw new Error('Google did not return an access token. Please allow pop-ups and try again.');
  }
  cachedWorkspaceAccessToken = credential.accessToken;
  return { user: result.user, accessToken: cachedWorkspaceAccessToken };
}

export function getWorkspaceAccessToken(): string | null {
  return cachedWorkspaceAccessToken;
}

export function clearWorkspaceAccessToken(): void {
  cachedWorkspaceAccessToken = null;
}

export async function signOutUser(): Promise<void> {
  cachedWorkspaceAccessToken = null;
  await signOut(auth);
}

onAuthStateChanged(auth, (user) => {
  if (!user) {
    cachedWorkspaceAccessToken = null;
  }
});

export { onAuthStateChanged, type User };
