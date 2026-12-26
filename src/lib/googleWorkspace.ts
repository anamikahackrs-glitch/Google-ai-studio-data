/**
 * /src/lib/googleWorkspace.ts
 * Read-only client-side Google Workspace API connectors using the approved least-privilege scopes:
 * userinfo.email, userinfo.profile, drive.metadata.readonly, calendar.readonly,
 * gmail.metadata, contacts.readonly.
 */

export interface WorkspaceAuthError extends Error {
  status?: number;
}

async function googleGet<T>(url: string, accessToken: string): Promise<T> {
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    const err = new Error(
      res.status === 401
        ? 'Google session expired or permission missing. Please reconnect Google Workspace.'
        : `Google API request failed (${res.status}).`
    ) as WorkspaceAuthError;
    err.status = res.status;
    throw err;
  }
  return res.json() as Promise<T>;
}

export interface GoogleProfileData {
  sub?: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  picture?: string;
}

export interface GoogleDriveFileItem {
  id: string;
  name: string;
  mimeType: string;
  modifiedTime?: string;
}

export interface GoogleCalendarEventItem {
  id: string;
  summary?: string;
  start?: { dateTime?: string; date?: string };
  htmlLink?: string;
}

export interface GoogleGmailMessageItem {
  id: string;
  subject: string;
  from: string;
  date: string;
}

export interface GoogleContactItem {
  resourceName: string;
  displayName: string;
  email: string;
}

export async function fetchGoogleProfile(accessToken: string): Promise<GoogleProfileData> {
  return googleGet<GoogleProfileData>('https://www.googleapis.com/oauth2/v3/userinfo', accessToken);
}

export async function fetchDriveFiles(accessToken: string): Promise<GoogleDriveFileItem[]> {
  const data = await googleGet<{ files?: GoogleDriveFileItem[] }>(
    'https://www.googleapis.com/drive/v3/files?pageSize=8&fields=files(id,name,mimeType,modifiedTime)&orderBy=modifiedTime%20desc',
    accessToken
  );
  return data.files ?? [];
}

export async function fetchCalendarEvents(accessToken: string): Promise<GoogleCalendarEventItem[]> {
  const timeMin = encodeURIComponent(new Date().toISOString());
  const data = await googleGet<{ items?: GoogleCalendarEventItem[] }>(
    `https://www.googleapis.com/calendar/v3/calendars/primary/events?maxResults=8&singleEvents=true&orderBy=startTime&timeMin=${timeMin}`,
    accessToken
  );
  return data.items ?? [];
}

export async function fetchGmailHeaders(accessToken: string): Promise<GoogleGmailMessageItem[]> {
  const list = await googleGet<{ messages?: { id: string }[] }>(
    'https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=6',
    accessToken
  );
  const ids = (list.messages ?? []).slice(0, 6);
  const details = await Promise.all(
    ids.map(async ({ id }) => {
      const msg = await googleGet<{
        id: string;
        payload?: { headers?: { name: string; value: string }[] };
      }>(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date`,
        accessToken
      );
      const getHeader = (n: string) =>
        msg.payload?.headers?.find((h) => h.name.toLowerCase() === n.toLowerCase())?.value || '';
      return {
        id: msg.id,
        subject: getHeader('Subject') || '(No subject)',
        from: getHeader('From') || 'Unknown sender',
        date: getHeader('Date') || '',
      };
    })
  );
  return details;
}

export async function fetchGoogleContacts(accessToken: string): Promise<GoogleContactItem[]> {
  const data = await googleGet<{
    connections?: {
      resourceName: string;
      names?: { displayName?: string }[];
      emailAddresses?: { value?: string }[];
    }[];
  }>(
    'https://people.googleapis.com/v1/people/me/connections?personFields=names,emailAddresses&pageSize=8',
    accessToken
  );
  return (data.connections ?? []).map((c) => ({
    resourceName: c.resourceName,
    displayName: c.names?.[0]?.displayName || 'Unnamed contact',
    email: c.emailAddresses?.[0]?.value || '—',
  }));
}
