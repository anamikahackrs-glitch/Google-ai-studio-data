import { useState, useEffect } from 'react';
import { ShieldCheck, Users, Plus, Trash2, Save, X } from 'lucide-react';
import { RBAC_PERMISSIONS } from '../data/catalog';
import type { RbacRole, SecurityPolicy, ThreatSeverity } from '../types/keystone';

interface PoliciesRbacViewProps {
  policy: SecurityPolicy;
  roles: RbacRole[];
  onSavePolicy: (next: Omit<SecurityPolicy, 'ownerId' | 'createdAt' | 'updatedAt'>) => Promise<void>;
  onCreateRole: (input: { name: string; description: string; permissions: string[]; memberCount: number }) => Promise<void>;
  onUpdateRole: (roleId: string, input: { name: string; description: string; permissions: string[]; memberCount: number }) => Promise<void>;
  onDeleteRole: (role: RbacRole) => Promise<void>;
}

export function PoliciesRbacView({
  policy,
  roles,
  onSavePolicy,
  onCreateRole,
  onUpdateRole,
  onDeleteRole,
}: PoliciesRbacViewProps) {
  const [subTab, setSubTab] = useState<'policies' | 'rbac'>('policies');
  const [draft, setDraft] = useState({
    mfaMandatory: policy.mfaMandatory,
    biometricFallbackAllowed: policy.biometricFallbackAllowed,
    sessionTimeoutMinutes: policy.sessionTimeoutMinutes,
    passwordExpiryDays: policy.passwordExpiryDays,
    minPasswordLength: policy.minPasswordLength,
    threatAutoBlockThreshold: policy.threatAutoBlockThreshold,
    soc2Enforced: policy.soc2Enforced,
    gdprEnforced: policy.gdprEnforced,
    hipaaEnforced: policy.hipaaEnforced,
    ccpaEnforced: policy.ccpaEnforced,
    auditRetentionDays: policy.auditRetentionDays,
    zeroKnowledgeRequired: policy.zeroKnowledgeRequired,
    offlineCacheEncrypted: policy.offlineCacheEncrypted,
  });
  const [savingPolicy, setSavingPolicy] = useState(false);

  // Role editor state
  const [editingRoleId, setEditingRoleId] = useState<string | null>(null);
  const [roleModalOpen, setRoleModalOpen] = useState(false);
  const [roleName, setRoleName] = useState('');
  const [roleDesc, setRoleDesc] = useState('');
  const [roleMembers, setRoleMembers] = useState(1);
  const [rolePerms, setRolePerms] = useState<string[]>(['apps.connect']);
  const [savingRole, setSavingRole] = useState(false);

  useEffect(() => {
    setDraft({
      mfaMandatory: policy.mfaMandatory,
      biometricFallbackAllowed: policy.biometricFallbackAllowed,
      sessionTimeoutMinutes: policy.sessionTimeoutMinutes,
      passwordExpiryDays: policy.passwordExpiryDays,
      minPasswordLength: policy.minPasswordLength,
      threatAutoBlockThreshold: policy.threatAutoBlockThreshold,
      soc2Enforced: policy.soc2Enforced,
      gdprEnforced: policy.gdprEnforced,
      hipaaEnforced: policy.hipaaEnforced,
      ccpaEnforced: policy.ccpaEnforced,
      auditRetentionDays: policy.auditRetentionDays,
      zeroKnowledgeRequired: policy.zeroKnowledgeRequired,
      offlineCacheEncrypted: policy.offlineCacheEncrypted,
    });
  }, [policy]);

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingPolicy(true);
    try {
      await onSavePolicy(draft);
    } finally {
      setSavingPolicy(false);
    }
  };

  const openNewRole = () => {
    setEditingRoleId(null);
    setRoleName('');
    setRoleDesc('');
    setRoleMembers(1);
    setRolePerms(['apps.connect']);
    setRoleModalOpen(true);
  };

  const openEditRole = (role: RbacRole) => {
    setEditingRoleId(role.id);
    setRoleName(role.name);
    setRoleDesc(role.description);
    setRoleMembers(role.memberCount);
    setRolePerms(role.permissions);
    setRoleModalOpen(true);
  };

  const handleSaveRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!roleName.trim()) return;
    setSavingRole(true);
    try {
      const payload = {
        name: roleName.trim(),
        description: roleDesc.trim(),
        permissions: rolePerms,
        memberCount: roleMembers,
      };
      if (editingRoleId) {
        await onUpdateRole(editingRoleId, payload);
      } else {
        await onCreateRole(payload);
      }
      setRoleModalOpen(false);
    } finally {
      setSavingRole(false);
    }
  };

  const togglePerm = (permId: string) => {
    setRolePerms((prev) =>
      prev.includes(permId) ? prev.filter((p) => p !== permId) : [...prev, permId]
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Security policies &amp; RBAC
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Configure mandatory MFA, password expiration, regulatory compliance controls, and granular role permissions.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => setSubTab('policies')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                subTab === 'policies'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Security policies
            </button>
            <button
              type="button"
              onClick={() => setSubTab('rbac')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                subTab === 'rbac'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              RBAC roles ({roles.length})
            </button>
          </div>
          {subTab === 'rbac' && (
            <button
              type="button"
              onClick={openNewRole}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 cursor-pointer whitespace-nowrap"
            >
              <Plus className="h-3.5 w-3.5" />
              New role
            </button>
          )}
        </div>
      </div>

      {subTab === 'policies' ? (
        <form onSubmit={handleSavePolicy} className="space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-5">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-blue-700 dark:text-blue-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Authentication &amp; encryption controls
              </h2>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {([
                ['mfaMandatory', 'Mandatory MFA for all user accounts', 'Blocks non-MFA sessions across SSO endpoints.'],
                ['biometricFallbackAllowed', 'Allow trusted-device biometric fallback', 'Permits ECDSA device verification when platform biometrics are unavailable.'],
                ['zeroKnowledgeRequired', 'Enforce zero-knowledge AES-256 vault', 'Requires client-side encryption prior to cloud persistence.'],
                ['offlineCacheEncrypted', 'Encrypt local offline caches', 'Stores only ciphertext snapshots when working offline.'],
              ] as const).map(([key, title, desc]) => (
                <label
                  key={key}
                  className="flex items-start gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                >
                  <input
                    type="checkbox"
                    checked={draft[key]}
                    onChange={(e) => setDraft({ ...draft, [key]: e.target.checked })}
                    className="mt-1 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                  />
                  <span>
                    <span className="block text-xs font-semibold text-slate-900 dark:text-white">
                      {title}
                    </span>
                    <span className="block text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {desc}
                    </span>
                  </span>
                </label>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-2">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Session timeout (min)
                </label>
                <input
                  type="number"
                  min={5}
                  max={1440}
                  value={draft.sessionTimeoutMinutes}
                  onChange={(e) => setDraft({ ...draft, sessionTimeoutMinutes: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Password expiry (days)
                </label>
                <input
                  type="number"
                  min={7}
                  max={365}
                  value={draft.passwordExpiryDays}
                  onChange={(e) => setDraft({ ...draft, passwordExpiryDays: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Min password length
                </label>
                <input
                  type="number"
                  min={8}
                  max={64}
                  value={draft.minPasswordLength}
                  onChange={(e) => setDraft({ ...draft, minPasswordLength: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  AI auto-block threshold
                </label>
                <select
                  value={draft.threatAutoBlockThreshold}
                  onChange={(e) =>
                    setDraft({ ...draft, threatAutoBlockThreshold: e.target.value as ThreatSeverity })
                  }
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                >
                  <option value="low">Low &amp; above</option>
                  <option value="medium">Medium &amp; above</option>
                  <option value="high">High &amp; above</option>
                  <option value="critical">Critical only</option>
                </select>
              </div>
            </div>
          </section>

          <section className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-6 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Regulatory compliance frameworks
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {([
                ['soc2Enforced', 'SOC 2 Type II', 'Trust Services Criteria'],
                ['gdprEnforced', 'GDPR', 'EU data privacy controls'],
                ['hipaaEnforced', 'HIPAA', 'Healthcare safeguards'],
                ['ccpaEnforced', 'CCPA', 'California privacy rights'],
              ] as const).map(([key, title, desc]) => (
                <label
                  key={key}
                  className="flex items-start gap-2.5 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={draft[key]}
                    onChange={(e) => setDraft({ ...draft, [key]: e.target.checked })}
                    className="mt-0.5 rounded border-slate-300 text-blue-700"
                  />
                  <span>
                    <span className="block text-xs font-semibold text-slate-900 dark:text-white">
                      {title}
                    </span>
                    <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                      {desc}
                    </span>
                  </span>
                </label>
              ))}
            </div>
            <div className="max-w-xs pt-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Audit log retention (days)
              </label>
              <input
                type="number"
                min={30}
                max={3650}
                value={draft.auditRetentionDays}
                onChange={(e) => setDraft({ ...draft, auditRetentionDays: Number(e.target.value) })}
                className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
              />
            </div>
            <div className="pt-2">
              <button
                type="submit"
                disabled={savingPolicy}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" />
                {savingPolicy ? 'Saving policies...' : 'Save security policies'}
              </button>
            </div>
          </section>
        </form>
      ) : (
        <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {roles.map((role) => (
            <div
              key={role.id}
              className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 p-5 flex flex-col justify-between gap-4"
            >
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                      <Users className="h-3.5 w-3.5 text-slate-400" />
                      {role.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                      {role.isSystem ? 'System role' : 'Custom role'} · {role.memberCount} member(s) ·{' '}
                      {role.permissions.length} permission(s)
                    </p>
                  </div>
                  {!role.isSystem && (
                    <button
                      type="button"
                      onClick={() => onDeleteRole(role)}
                      aria-label={`Delete role ${role.name}`}
                      className="p-1.5 rounded text-slate-400 hover:text-red-600 cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-2.5">
                  {role.description || 'Custom workspace role.'}
                </p>
                <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-3 leading-relaxed">
                  {role.permissions.join(' · ') || 'No permissions'}
                </p>
              </div>
              <div className="pt-3 border-t border-slate-100 dark:border-slate-800 flex justify-end">
                <button
                  type="button"
                  onClick={() => openEditRole(role)}
                  className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                >
                  Edit permissions
                </button>
              </div>
            </div>
          ))}
        </section>
      )}

      {roleModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                {editingRoleId ? 'Edit RBAC role' : 'Create custom RBAC role'}
              </h2>
              <button
                type="button"
                onClick={() => setRoleModalOpen(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleSaveRole} className="space-y-4">
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Role name
                  </label>
                  <input
                    type="text"
                    required
                    value={roleName}
                    onChange={(e) => setRoleName(e.target.value)}
                    placeholder="e.g. Incident Responder"
                    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    Members
                  </label>
                  <input
                    type="number"
                    min={0}
                    max={100000}
                    value={roleMembers}
                    onChange={(e) => setRoleMembers(Number(e.target.value))}
                    className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Description
                </label>
                <input
                  type="text"
                  value={roleDesc}
                  onChange={(e) => setRoleDesc(e.target.value)}
                  className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Granular permissions ({rolePerms.length})
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                  {RBAC_PERMISSIONS.map((p) => (
                    <label key={p.id} className="flex items-start gap-2 text-xs cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rolePerms.includes(p.id)}
                        onChange={() => togglePerm(p.id)}
                        className="mt-0.5 rounded border-slate-300 text-blue-700"
                      />
                      <span className="text-slate-700 dark:text-slate-300">{p.label}</span>
                    </label>
                  ))}
                </div>
              </div>
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setRoleModalOpen(false)}
                  className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingRole}
                  className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-60 cursor-pointer"
                >
                  {savingRole ? 'Saving...' : 'Save role'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
