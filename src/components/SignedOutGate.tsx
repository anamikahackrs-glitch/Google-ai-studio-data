import { ShieldCheck, KeyRound, Lock, Activity, Fingerprint, FileCheck2 } from 'lucide-react';

interface SignedOutGateProps {
  onSignIn: () => void;
  isSigningIn: boolean;
  error: string | null;
}

const CAPABILITIES = [
  {
    icon: Fingerprint,
    title: 'One-tap passwordless SSO',
    detail: 'Connect web apps, APIs, and enterprise suites with WebAuthn passkeys and trusted-device fallback.',
  },
  {
    icon: KeyRound,
    title: 'Unlimited API keys & SDK',
    detail: 'Issue SHA-256 hashed keys with granular scopes, rotation, and drop-in Web, Mobile, and REST adapters.',
  },
  {
    icon: Lock,
    title: 'Zero-knowledge AES-256 vault',
    detail: 'Client-side PBKDF2-SHA256 encryption before cloud sync and secure encrypted offline caching.',
  },
  {
    icon: Activity,
    title: 'AI threat detection & blocking',
    detail: 'Inspect login anomalies and suspicious payloads with automated containment recommendations.',
  },
  {
    icon: FileCheck2,
    title: 'Compliance & audit trail',
    detail: 'Append-only audit logging with SOC 2, GDPR, HIPAA, and CCPA policy enforcement and CSV exports.',
  },
  {
    icon: ShieldCheck,
    title: 'Granular RBAC & revocation',
    detail: 'Custom role permission matrices and immediate global revocation for apps, keys, and active sessions.',
  },
];

export function SignedOutGate({ onSignIn, isSigningIn, error }: SignedOutGateProps) {
  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Top Bar Contract: Brand — minimal single action */}
      <header className="w-full max-w-[1280px] mx-auto px-6 lg:px-10 h-16 flex items-center justify-between gap-8 border-b border-slate-200/80 dark:border-slate-800/80">
        <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0">
          Keystone
        </span>
        <button
          type="button"
          onClick={onSignIn}
          disabled={isSigningIn}
          className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          {isSigningIn ? 'Signing in...' : 'Sign in'}
        </button>
      </header>

      {/* Main Split-Column Hero */}
      <main className="flex-1 w-full max-w-[1280px] mx-auto px-6 lg:px-10 py-10 lg:py-16 flex flex-col justify-center gap-14">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-center gap-6">
            <p className="text-xs font-medium text-blue-700 dark:text-blue-400 tracking-wide">
              Unified Identity Hub · Zero-Knowledge Architecture · TLS 1.3
            </p>
            <h1
              className="font-display font-bold tracking-tight text-slate-900 dark:text-white leading-[1.12]"
              style={{ fontSize: 'clamp(2.15rem, 3.8vw, 3.35rem)', textWrap: 'balance' }}
            >
              One login to connect every app, API, and platform securely.
            </h1>
            <p className="text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-[54ch]">
              Replace scattered sign-ups and static credentials with a unified single sign-on console, passkey biometric authentication, unlimited SHA-256 hashed API keys, encrypted offline caching, and immutable audit logs.
            </p>

            <div className="pt-2 flex flex-col sm:flex-row sm:items-center gap-4">
              {/* Official-style Sign in with Google button */}
              <button
                type="button"
                onClick={onSignIn}
                disabled={isSigningIn}
                className="inline-flex items-center justify-center gap-3 px-5 py-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <svg className="h-5 w-5 shrink-0" viewBox="0 0 48 48" aria-hidden="true">
                  <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
                  <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
                  <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
                  <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
                </svg>
                <span>{isSigningIn ? 'Authenticating...' : 'Sign in with Google'}</span>
              </button>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Cloud sync via Firebase Auth &amp; Firestore
              </span>
            </div>

            {error && (
              <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 px-4 py-3 text-sm text-red-800 dark:text-red-300">
                {error}
              </div>
            )}
          </div>

          <div className="lg:col-span-6 relative rounded-xl overflow-hidden border border-slate-200 dark:border-slate-800 bg-gradient-to-br from-slate-200 via-slate-100 to-blue-50 dark:from-slate-900 dark:to-slate-950 min-h-[280px] lg:min-h-[390px]">
            <img
              src="/src/assets/images/keystone_vault_hero_1798267652620.jpg"
              alt="Architectural glass security atrium and brushed aluminum vault doors"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
            />
            <div className="absolute inset-0 bg-gradient-to-t from-slate-950/75 via-slate-950/20 to-transparent flex flex-col justify-end p-6 lg:p-8">
              <p className="text-xs font-mono text-slate-200 mb-1">
                AES-256-GCM · PBKDF2-SHA256 · WebAuthn ES256
              </p>
              <p className="text-sm font-medium text-white max-w-md leading-snug">
                Encryption keys are derived strictly inside your browser. Only ciphertext and SHA-256 API key hashes leave your device.
              </p>
            </div>
          </div>
        </div>

        {/* Clean Hairline Capability Grid */}
        <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-6 pt-8 border-t border-slate-200 dark:border-slate-800">
          {CAPABILITIES.map(({ icon: Icon, title, detail }) => (
            <div key={title} className="flex flex-col gap-1.5">
              <div className="flex items-center gap-2 text-slate-900 dark:text-slate-100">
                <Icon className="h-4 w-4 text-blue-700 dark:text-blue-400 shrink-0" />
                <h2 className="text-sm font-semibold">{title}</h2>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{detail}</p>
            </div>
          ))}
        </section>
      </main>

      <footer className="w-full max-w-[1280px] mx-auto px-6 lg:px-10 py-6 border-t border-slate-200/80 dark:border-slate-800/80 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
        <span>Keystone Identity Hub</span>
        <span>SOC 2 · GDPR · HIPAA · CCPA Ready</span>
      </footer>
    </div>
  );
}
