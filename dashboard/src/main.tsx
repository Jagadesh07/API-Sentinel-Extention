import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

// Only the non-secret backend API base URL is configurable via VITE_*.
// Database credentials and encryption keys must NEVER exist in frontend code or env vars.
const API = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000').replace(/\/+$/, '');

type DbHealth = {
  provider: string;
  status: string;
  ready: boolean;
  latency_ms: number | null;
  mode: string;
  version?: string;
};

type VaultProfile = {
  id?: number;
  username: string;
  provider: 'google' | 'local';
  email?: string;
  name?: string;
  picture?: string;
  requires_google_reauth?: boolean;
};

type Key = {
  id: number;
  provider: string;
  name: string;
  description?: string;
  environment?: string;
  key_origin?: 'imported' | 'generated';
  scopes?: string;
  expiry_date?: string | null;
  status: string;
  lifecycle_status?: string;
  masked_key: string;
  masked_identifier?: string;
  encryption_key_version?: number;
  created_at?: string | null;
  updated_at?: string | null;
  revoked_at?: string | null;
};

type Summary = {
  active: number;
  expiring_soon: number;
  expired: number;
  no_expiry: number;
  revoked?: number;
};

type AuditEvent = {
  id: number;
  action: string;
  outcome: string;
  api_key_id?: number | null;
  actor_auth_method?: string | null;
  metadata?: Record<string, unknown>;
  created_at?: string | null;
};

type Finding = {
  id?: string;
  title: string;
  severity: string;
  category: string;
  endpoint?: string;
  method?: string;
  description?: string;
  remediation?: string;
  risk_explanation?: string;
};

type Consumer = {
  file: string;
  line: string;
  route: string;
  evidence: string;
  confidence?: string;
  affected_property?: string;
};

type FullReport = {
  scan_id?: number;
  summary: {
    impact: string;
    total_findings: number;
    by_severity: Record<string, number>;
    endpoints_analyzed?: number;
    affected_consumers?: number;
    runtime_anomalies?: number;
  };
  api_inventory?: Array<{ path: string; method: string; summary?: string; operation_id?: string; security?: any[] }>;
  correlated_findings?: Finding[];
  findings?: Finding[];
  contract_drift?: { changes: Array<{ classification: string; title: string; endpoint: string; detail: string; consumers?: Consumer[] }> };
  dependencies?: Array<{ source_operation: string; target_operation: string; produced_value: string; consumed_parameter: string; confidence_score: number; reason: string }>;
  sequences?: Array<{ name: string; total_steps: number; steps: any[] }>;
  spec_runtime_mismatches?: Array<{ title: string; severity: string; endpoint: string; observed_behavior: string; specification_expectation?: string }>;
  frontend_impact?: Consumer[];
  recommendations?: Array<{ priority: string; endpoint: string; action: string }>;
};

const emptyVaultForm = {
  provider: '',
  name: '',
  api_key: '',
  description: '',
  environment: 'production',
  expiry_date: '',
  scopes: ''
};

const emptyGenerateForm = {
  provider: 'API-Sentinel',
  name: '',
  description: '',
  environment: 'production',
  expiry_date: '',
  scopes: ''
};

function makeIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `idem-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
}

async function request(path: string, token: string = '', options: RequestInit = {}) {
  const response = await fetch(`${API}${path}`, {
    ...options,
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers || {})
    }
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({ detail: `Request failed (${response.status})` }));
    const error = new Error(err.detail || `Request failed (${response.status})`) as Error & { status?: number };
    error.status = response.status;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}

function App() {
  const [tab, setTab] = useState<'pipeline' | 'vulnerabilities' | 'inventory' | 'drift' | 'tests' | 'dependencies' | 'reconciliation' | 'history' | 'vault'>('pipeline');
  const [report, setReport] = useState<FullReport | null>(null);
  const [historyList, setHistoryList] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');
  const [messageType, setMessageType] = useState<'notice' | 'error'>('notice');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [dbHealth, setDbHealth] = useState<DbHealth | null>(null);

  // Vault state (only the opaque session token lives in sessionStorage; NEVER API keys!)
  const [token, setToken] = useState(sessionStorage.getItem('vaultToken') || '');
  const [profile, setProfile] = useState<VaultProfile | null>(null);
  const [credentials, setCredentials] = useState({ username: '', password: '' });
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [keys, setKeys] = useState<Key[]>([]);
  const [vaultSummary, setVaultSummary] = useState<Summary | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [vaultLoading, setVaultLoading] = useState(false);
  const [vaultSaving, setVaultSaving] = useState(false);
  const [vaultActionMode, setVaultActionMode] = useState<'import' | 'generate'>('import');
  const [form, setForm] = useState(emptyVaultForm);
  const [genForm, setGenForm] = useState(emptyGenerateForm);
  const [editingKey, setEditingKey] = useState<{
    id: number;
    provider: string;
    name: string;
    description: string;
    environment: string;
    expiry_date: string;
    scopes: string;
  } | null>(null);
  const [revealed, setRevealed] = useState<{ label: string; value: string } | null>(null);
  const revealTimerRef = useRef<number | null>(null);
  const vaultAbortRef = useRef<AbortController | null>(null);

  // Scan config
  const [targetUrl, setTargetUrl] = useState('http://localhost:8000');
  const [quickUrl, setQuickUrl] = useState('');
  const [runRuntime, setRunRuntime] = useState(false);
  const [dryRun, setDryRun] = useState(true);

  const notify = useCallback((text: string, type: 'notice' | 'error' = 'notice') => {
    setMessage(text);
    setMessageType(type);
  }, []);

  const clearRevealed = useCallback(() => {
    if (revealTimerRef.current !== null) {
      window.clearTimeout(revealTimerRef.current);
      revealTimerRef.current = null;
    }
    setRevealed(null);
  }, []);

  const showSecretTemporarily = useCallback((label: string, value: string) => {
    if (revealTimerRef.current !== null) {
      window.clearTimeout(revealTimerRef.current);
    }
    setRevealed({ label, value });
    revealTimerRef.current = window.setTimeout(() => {
      setRevealed(null);
      revealTimerRef.current = null;
    }, 60000);
  }, []);

  const resetVaultState = useCallback(() => {
    vaultAbortRef.current?.abort();
    clearRevealed();
    setProfile(null);
    setKeys([]);
    setVaultSummary(null);
    setAuditEvents([]);
    setEditingKey(null);
    setForm(emptyVaultForm);
    setGenForm(emptyGenerateForm);
  }, [clearRevealed]);

  const signOutVault = useCallback(async (notifyUser = true) => {
    const activeToken = token;
    sessionStorage.removeItem('vaultToken');
    setToken('');
    resetVaultState();
    if (activeToken) {
      await request('/vault/auth/logout', activeToken, { method: 'POST' }).catch(() => undefined);
    }
    if (notifyUser) notify('Signed out of API Key Vault. Local display state cleared.');
  }, [token, resetVaultState, notify]);

  const loadHealth = useCallback(async () => {
    try {
      const data = await request('/health');
      if (data?.database) setDbHealth(data.database);
    } catch {
      setDbHealth({ provider: 'postgresql', status: 'backend_unreachable', ready: false, latency_ms: null, mode: 'offline' });
    }
  }, []);

  const loadVault = useCallback(async (overrideToken?: string) => {
    const activeToken = overrideToken ?? token;
    if (!activeToken) return;
    vaultAbortRef.current?.abort();
    const controller = new AbortController();
    vaultAbortRef.current = controller;
    setVaultLoading(true);
    try {
      const opts: RequestInit = { signal: controller.signal };
      const [me, stored, totals, audit] = await Promise.all([
        request('/vault/auth/me', activeToken, opts),
        request('/vault/keys', activeToken, opts),
        request('/vault/summary', activeToken, opts),
        request('/vault/audit?limit=25', activeToken, opts)
      ]);
      if (controller.signal.aborted) return;
      setProfile(me);
      setKeys(stored);
      setVaultSummary(totals);
      setAuditEvents(audit);
    } catch (e: any) {
      if (e?.name === 'AbortError') return;
      if (e?.status === 401) {
        sessionStorage.removeItem('vaultToken');
        setToken('');
        resetVaultState();
        notify('Vault session expired. Please sign in again.', 'error');
      } else {
        notify(`Vault error: ${String(e.message || e)}`, 'error');
      }
    } finally {
      if (!controller.signal.aborted) setVaultLoading(false);
    }
  }, [token, resetVaultState, notify]);

  const loadHistory = useCallback(async () => {
    try {
      const data = await request('/api/history/filter');
      setHistoryList(data);
    } catch {
      // Non-blocking
    }
  }, []);

  useEffect(() => {
    void loadHealth();
    void loadHistory();
    void triggerScan();
    return () => {
      vaultAbortRef.current?.abort();
      if (revealTimerRef.current !== null) window.clearTimeout(revealTimerRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (token) {
      void loadVault(token);
    } else {
      resetVaultState();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  const triggerUrlScan = async () => {
    if (!quickUrl.trim()) {
      notify('Enter an API endpoint or OpenAPI URL to scan.', 'error');
      return;
    }
    setLoading(true);
    setMessage('');
    try {
      const result = await request('/api/full-scan', '', {
        method: 'POST',
        body: JSON.stringify({
          spec_url: quickUrl.trim(),
          run_runtime_tests: true,
          dry_run_runtime: false,
          max_runtime_requests: 20
        })
      });
      setReport(result);
      notify(`URL scan complete: ${result.summary.total_findings} findings detected.`);
      void loadHistory();
    } catch (e: any) {
      notify(`URL scan failed: ${String(e.message || e)}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  const triggerScan = async () => {
    setLoading(true);
    try {
      const result = await request('/api/full-scan', '', {
        method: 'POST',
        body: JSON.stringify({
          old_spec_path: 'demo-project/api-v1/openapi.json',
          new_spec_path: 'demo-project/api-v2/openapi.json',
          source_dir: 'demo-project/frontend',
          run_runtime_tests: runRuntime,
          dry_run_runtime: dryRun,
          target_base_url: targetUrl
        })
      });
      setReport(result);
      notify(`Scan complete: ${result.summary.total_findings} findings detected.`);
      void loadHistory();
    } catch (e: any) {
      notify(`Scan failed: ${String(e.message || e)}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  // Vault Auth
  const authVault = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      if (authMode === 'register') {
        await request('/vault/auth/register', '', { method: 'POST', body: JSON.stringify(credentials) });
        setAuthMode('login');
        notify('Account created in database. Sign in to access the vault.');
        return;
      }
      const result = await request('/vault/auth/login', '', { method: 'POST', body: JSON.stringify(credentials) });
      resetVaultState();
      sessionStorage.setItem('vaultToken', result.access_token);
      setToken(result.access_token);
      setCredentials({ username: '', password: '' });
      notify('Signed in to API Key Vault.');
    } catch (err: any) {
      notify(String(err.message || err), 'error');
    }
  };

  const pollGoogleFlow = async (state: string, purpose: 'login' | 'reauth') => {
    for (let i = 0; i < 45; i++) {
      await new Promise(r => setTimeout(r, 2000));
      const res = await request(`/vault/auth/google/poll?state=${encodeURIComponent(state)}`, '');
      if (res.status === 'pending') continue;
      if (res.status === 'complete') {
        return res;
      }
      throw new Error(res.detail || `Google ${purpose} failed`);
    }
    throw new Error(`Google ${purpose} timed out. Please try again.`);
  };

  const googleAuth = async () => {
    try {
      const start = await request('/vault/auth/google/start', '', { method: 'POST' });
      window.open(start.authorization_url, '_blank', 'noopener,noreferrer');
      notify('Finish Google sign-in in the browser tab…');
      const res = await pollGoogleFlow(start.state, 'login');
      if (res.access_token) {
        resetVaultState();
        sessionStorage.setItem('vaultToken', res.access_token);
        setToken(res.access_token);
        notify('Signed in with Google.');
      }
    } catch (e: any) {
      notify(String(e.message || e), 'error');
    }
  };

  const saveVaultKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (vaultSaving) return;
    setVaultSaving(true);
    try {
      const saved = await request('/vault/keys/import', token, {
        method: 'POST',
        headers: { 'Idempotency-Key': makeIdempotencyKey() },
        body: JSON.stringify({
          ...form,
          expiry_date: form.expiry_date || null
        })
      });
      setForm(emptyVaultForm);
      await loadVault();
      notify(`Encrypted and committed "${saved.name}" to database.`);
      void loadHealth();
    } catch (e: any) {
      notify(`Could not save API key: ${String(e.message || e)}`, 'error');
      void loadHealth();
    } finally {
      setVaultSaving(false);
    }
  };

  const generateInternalKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (vaultSaving) return;
    setVaultSaving(true);
    try {
      const created = await request('/vault/keys/generate', token, {
        method: 'POST',
        headers: { 'Idempotency-Key': makeIdempotencyKey() },
        body: JSON.stringify({
          ...genForm,
          expiry_date: genForm.expiry_date || null
        })
      });
      setGenForm(emptyGenerateForm);
      if (created.api_key) {
        showSecretTemporarily(`Newly Generated Key (${created.name}) — copy now, clears in 60s`, created.api_key);
      }
      await loadVault();
      notify(`Generated and committed internal key "${created.name}" to database.`);
      void loadHealth();
    } catch (e: any) {
      notify(`Could not generate key: ${String(e.message || e)}`, 'error');
      void loadHealth();
    } finally {
      setVaultSaving(false);
    }
  };

  const submitEditKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingKey || vaultSaving) return;
    setVaultSaving(true);
    try {
      await request(`/vault/keys/${editingKey.id}`, token, {
        method: 'PATCH',
        body: JSON.stringify({
          provider: editingKey.provider,
          name: editingKey.name,
          description: editingKey.description,
          environment: editingKey.environment,
          scopes: editingKey.scopes,
          expiry_date: editingKey.expiry_date || null
        })
      });
      const updatedName = editingKey.name;
      setEditingKey(null);
      await loadVault();
      notify(`Updated "${updatedName}" in database.`);
    } catch (e: any) {
      notify(`Could not update key: ${String(e.message || e)}`, 'error');
    } finally {
      setVaultSaving(false);
    }
  };

  const revokeVaultKey = async (k: Key) => {
    if (!confirm(`Revoke "${k.name}"? Revoked keys cannot be revealed or rotated.`)) return;
    try {
      await request(`/vault/keys/${k.id}/revoke`, token, { method: 'POST' });
      await loadVault();
      notify(`Revoked "${k.name}" in database.`);
    } catch (e: any) {
      notify(`Could not revoke key: ${String(e.message || e)}`, 'error');
    }
  };

  const rotateVaultKey = async (k: Key) => {
    try {
      let body: Record<string, string> = {};
      if (k.key_origin !== 'generated') {
        const replacement = prompt(`Enter the new replacement API key from ${k.provider} for "${k.name}":`);
        if (!replacement) return;
        body = { api_key: replacement };
      } else if (!confirm(`Generate a new secret for internal key "${k.name}"? The previous secret will be replaced.`)) {
        return;
      }
      const rotated = await request(`/vault/keys/${k.id}/rotate`, token, {
        method: 'POST',
        body: JSON.stringify(body)
      });
      if (rotated.api_key) {
        showSecretTemporarily(`Rotated Key (${rotated.name}) — copy now, clears in 60s`, rotated.api_key);
      }
      await loadVault();
      notify(`Rotated "${k.name}" and committed to database.`);
    } catch (e: any) {
      notify(`Could not rotate key: ${String(e.message || e)}`, 'error');
    }
  };

  const deleteVaultKey = async (k: Key) => {
    if (!confirm(`Permanently delete "${k.name}" from the database?`)) return;
    try {
      await request(`/vault/keys/${k.id}`, token, { method: 'DELETE' });
      await loadVault();
      notify(`Deleted "${k.name}" from database.`);
    } catch (e: any) {
      notify(`Could not delete key: ${String(e.message || e)}`, 'error');
    }
  };

  const revealKey = async (k: Key) => {
    try {
      if (profile?.requires_google_reauth) {
        const start = await request('/vault/auth/google/reauth/start', token, { method: 'POST' });
        window.open(start.authorization_url, '_blank', 'noopener,noreferrer');
        notify('Complete Google re-verification in your browser tab to reveal the key…');
        await pollGoogleFlow(start.state, 'reauth');
      } else {
        const password = prompt('Re-enter your vault password to reveal key:');
        if (!password) return;
        await request('/vault/auth/reauth', token, { method: 'POST', body: JSON.stringify({ username: '', password }) });
      }
      const result = await request(`/vault/keys/${k.id}/reveal`, token, { method: 'POST' });
      showSecretTemporarily(`Decrypted Key (${k.provider} · ${k.name}) — auto-clears in 60s`, result.api_key);
      await navigator.clipboard?.writeText(result.api_key).catch(() => undefined);
      notify('Key revealed and copied to clipboard. Clear clipboard after use.');
      void loadVault();
    } catch (e: any) {
      notify(`Reveal failed: ${String(e.message || e)}`, 'error');
    }
  };

  const findingsList = report?.correlated_findings || report?.findings || [];
  const filteredFindings = severityFilter === 'ALL'
    ? findingsList
    : findingsList.filter(f => f.severity.toUpperCase() === severityFilter);

  const dbBadgeLabel = () => {
    if (!dbHealth) return 'Connecting to Neon…';
    if (dbHealth.status === 'connected') {
      const label = dbHealth.provider === 'postgresql' ? 'Neon Connected' : 'SQLite Override';
      return `${label}${dbHealth.latency_ms !== null ? ` (${dbHealth.latency_ms}ms)` : ''}`;
    }
    if (dbHealth.status === 'migration_required') return 'Migration Required';
    if (dbHealth.status === 'not_configured') return 'Configuration Required';
    if (dbHealth.status === 'backend_unreachable') return 'Backend Unreachable';
    return 'Database Unavailable';
  };

  return (
    <main>
      <aside>
        <h1>API-SENTINEL</h1>
        <span className="subtitle">Security &amp; Vulnerability Platform</span>
        <div
          className={`db-status-pill ${dbHealth?.ready ? 'connected' : 'disconnected'}`}
          title="Live vault database readiness from /health"
          onClick={() => void loadHealth()}
        >
          <span className="db-dot" />
          <span>{dbBadgeLabel()}</span>
        </div>
        <nav>
          <ul>
            <li><button className={tab === 'pipeline' ? 'selected' : ''} onClick={() => setTab('pipeline')}>Security Pipeline</button></li>
            <li><button className={tab === 'vulnerabilities' ? 'selected' : ''} onClick={() => setTab('vulnerabilities')}>Vulnerabilities ({findingsList.length})</button></li>
            <li><button className={tab === 'inventory' ? 'selected' : ''} onClick={() => setTab('inventory')}>API Inventory ({report?.api_inventory?.length || 0})</button></li>
            <li><button className={tab === 'drift' ? 'selected' : ''} onClick={() => setTab('drift')}>Contract Drift</button></li>
            <li><button className={tab === 'dependencies' ? 'selected' : ''} onClick={() => setTab('dependencies')}>Dependencies ({report?.dependencies?.length || 0})</button></li>
            <li><button className={tab === 'reconciliation' ? 'selected' : ''} onClick={() => setTab('reconciliation')}>Reconciliation ({report?.spec_runtime_mismatches?.length || 0})</button></li>
            <li><button className={tab === 'history' ? 'selected' : ''} onClick={() => setTab('history')}>Scan History</button></li>
            <li><button className={tab === 'vault' ? 'selected' : ''} onClick={() => setTab('vault')}>API Key Vault</button></li>
          </ul>
        </nav>
        {token && (
          <button className="logout-btn" onClick={() => void signOutVault()}>Sign Out Vault</button>
        )}
      </aside>

      <section className="content">
        {message && <div className={messageType === 'error' ? 'error' : 'notice'}>{message}</div>}

        {/* 1. PIPELINE TAB */}
        {tab === 'pipeline' && (
          <div>
            <h1 className="page-title">4-Stage API Security Testing Pipeline</h1>
            <p className="lead">Continuous API Discovery, Specification Analysis, Automated Test Generation, and Reconciliation.</p>

            <div className="scan-box">
              <h2>Test Any API by URL</h2>
              <label>API Endpoint or OpenAPI Spec URL
                <input value={quickUrl} onChange={e => setQuickUrl(e.target.value)} placeholder="https://jsonplaceholder.typicode.com/users or https://petstore3.swagger.io/api/v3/openapi.json" />
              </label>
              <button className="primary" onClick={triggerUrlScan} disabled={loading}>
                {loading ? 'Testing URL…' : '▶ Test URL Now'}
              </button>
            </div>

            <div className="scan-box">
              <h2>Demo Project Pipeline</h2>
              <label>Target API URL (Authorized Local/Allowlisted Only)
                <input value={targetUrl} onChange={e => setTargetUrl(e.target.value)} placeholder="http://localhost:8000" />
              </label>
              <div style={{ display: 'flex', gap: '16px', margin: '12px 0' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 'normal' }}>
                  <input type="checkbox" checked={runRuntime} onChange={e => setRunRuntime(e.target.checked)} style={{ width: 'auto' }} />
                  Enable Runtime Fuzzing / Tests
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 'normal' }}>
                  <input type="checkbox" checked={dryRun} onChange={e => setDryRun(e.target.checked)} style={{ width: 'auto' }} />
                  Dry-Run Mode (Safe simulation)
                </label>
              </div>
              <button className="primary" onClick={triggerScan} disabled={loading}>
                {loading ? 'Running Security Pipeline…' : '▶ Execute Full Security Pipeline'}
              </button>
            </div>

            {report && (
              <>
                <h2>Pipeline Snapshot</h2>
                <div className="cards">
                  <article>
                    <b>Overall Impact</b>
                    <strong className={`impact-${report.summary.impact}`}>{report.summary.impact}</strong>
                  </article>
                  <article>
                    <b>Correlated Findings</b>
                    <strong>{report.summary.total_findings}</strong>
                  </article>
                  <article>
                    <b>Endpoints Discovered</b>
                    <strong>{report.summary.endpoints_analyzed || report.api_inventory?.length || 0}</strong>
                  </article>
                  <article>
                    <b>Consumers Affected</b>
                    <strong>{report.summary.affected_consumers || 0}</strong>
                  </article>
                  <article>
                    <b>Operation Dependencies</b>
                    <strong>{report.dependencies?.length || 0}</strong>
                  </article>
                </div>

                <h2>Prioritized Remediation Recommendations</h2>
                <table>
                  <thead><tr><th>Priority</th><th>Endpoint</th><th>Recommended Action</th></tr></thead>
                  <tbody>
                    {(report.recommendations || []).map((rec, i) => (
                      <tr key={i}>
                        <td><span className={`badge ${rec.priority}`}>{rec.priority}</span></td>
                        <td><code>{rec.endpoint}</code></td>
                        <td>{rec.action}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </div>
        )}

        {/* 2. VULNERABILITIES TAB */}
        {tab === 'vulnerabilities' && (
          <div>
            <h1 className="page-title">Correlated Security &amp; Contract Findings</h1>
            <p className="lead">Deduplicated findings with transparent rule-based risk scoring and code remediation guidance.</p>

            <div style={{ margin: '16px 0', display: 'flex', gap: '8px' }}>
              {['ALL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
                <button
                  key={sev}
                  className={severityFilter === sev ? 'primary' : 'secondary'}
                  onClick={() => setSeverityFilter(sev)}
                >
                  {sev} {sev !== 'ALL' && report?.summary?.by_severity?.[sev] ? `(${report.summary.by_severity[sev]})` : ''}
                </button>
              ))}
            </div>

            {filteredFindings.map((f, i) => (
              <div key={i} className={`finding-card ${f.severity}`}>
                <h3>
                  <span className={`badge ${f.severity}`}>{f.severity}</span>
                  {f.title}
                  {f.endpoint && <code style={{ fontSize: '12px', fontWeight: 'normal', color: '#666' }}>({f.method ? f.method + ' ' : ''}{f.endpoint})</code>}
                </h3>
                <p>{f.description}</p>
                {f.risk_explanation && (
                  <div className="risk-reason">
                    <strong>Scoring Rationale:</strong> {f.risk_explanation}
                  </div>
                )}
                {f.remediation && (
                  <div className="remediation">
                    <strong>Remediation:</strong> {f.remediation}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {/* 3. API INVENTORY TAB */}
        {tab === 'inventory' && (
          <div>
            <h1 className="page-title">Normalized API Inventory</h1>
            <p className="lead">Discovered routes, parameters, request/response schemas, and authentication schemes.</p>
            <table>
              <thead>
                <tr><th>Method</th><th>Path</th><th>Operation ID</th><th>Security Required</th><th>Summary</th></tr>
              </thead>
              <tbody>
                {(report?.api_inventory || []).map((ep, i) => (
                  <tr key={i}>
                    <td><b>{ep.method}</b></td>
                    <td><code>{ep.path}</code></td>
                    <td><small>{ep.operation_id || '—'}</small></td>
                    <td>{ep.security && ep.security.length > 0 ? '✓ Protected' : 'Anonymous'}</td>
                    <td>{ep.summary || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 4. CONTRACT DRIFT TAB */}
        {tab === 'drift' && (
          <div>
            <h1 className="page-title">Version-Aware Contract Drift &amp; Consumer Mapping</h1>
            <p className="lead">Categorized mutations (BREAKING, POTENTIALLY BREAKING, NON BREAKING, SECURITY RELEVANT) linked to frontend callers.</p>
            <table>
              <thead><tr><th>Classification</th><th>Endpoint</th><th>Mutation Detail</th><th>Frontend Impact</th></tr></thead>
              <tbody>
                {(report?.contract_drift?.changes || []).map((ch, i) => (
                  <tr key={i}>
                    <td><span className={`badge ${ch.classification}`}>{ch.classification}</span></td>
                    <td><code>{ch.endpoint}</code></td>
                    <td>{ch.detail}</td>
                    <td>
                      {ch.consumers && ch.consumers.length > 0 ? (
                        ch.consumers.map((c, ci) => (
                          <div key={ci}><small>{c.file}:{c.line} <code>{c.evidence}</code></small></div>
                        ))
                      ) : <small style={{ color: '#888' }}>No consumer evidence</small>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 5. DEPENDENCIES & SEQUENCES TAB */}
        {tab === 'dependencies' && (
          <div>
            <h1 className="page-title">API Operation Dependencies &amp; Stateful Sequences</h1>
            <p className="lead">Inferred producer-consumer graphs and stateful operational workflows (CRUD lifecycles).</p>
            <h2>Dependency Graph Edges</h2>
            <table>
              <thead><tr><th>Source Operation</th><th>Target Operation</th><th>Produced Value</th><th>Consumed Parameter</th><th>Confidence</th><th>Reason</th></tr></thead>
              <tbody>
                {(report?.dependencies || []).map((dep, i) => (
                  <tr key={i}>
                    <td><b>{dep.source_operation}</b></td>
                    <td><b>{dep.target_operation}</b></td>
                    <td><code>{dep.produced_value}</code></td>
                    <td><code>{dep.consumed_parameter}</code></td>
                    <td>{Math.round(dep.confidence_score * 100)}%</td>
                    <td><small>{dep.reason}</small></td>
                  </tr>
                ))}
              </tbody>
            </table>

            <h2>Stateful Operational Sequences</h2>
            {(report?.sequences || []).map((seq, i) => (
              <div key={i} className="scan-box">
                <h3>{seq.name} ({seq.total_steps} steps)</h3>
                <ol>
                  {seq.steps.map((st: any, si: number) => (
                    <li key={si}><b>{st.action}</b> on <code>{st.operation}</code>: {st.description}</li>
                  ))}
                </ol>
              </div>
            ))}
          </div>
        )}

        {/* 6. RECONCILIATION TAB */}
        {tab === 'reconciliation' && (
          <div>
            <h1 className="page-title">Specification vs Runtime Reconciliation</h1>
            <p className="lead">Dynamic reconciliation detecting status code mismatches, missing fields, undocumented properties, and unauthenticated bypasses.</p>
            {(!report?.spec_runtime_mismatches || report.spec_runtime_mismatches.length === 0) ? (
              <div className="notice">No dynamic mismatches observed or runtime tests have not been executed yet. Run the pipeline with runtime testing enabled.</div>
            ) : (
              <table>
                <thead><tr><th>Severity</th><th>Endpoint</th><th>Mismatch</th><th>Observed Behavior</th></tr></thead>
                <tbody>
                  {report.spec_runtime_mismatches.map((m, i) => (
                    <tr key={i}>
                      <td><span className={`badge ${m.severity}`}>{m.severity}</span></td>
                      <td><code>{m.endpoint}</code></td>
                      <td><b>{m.title}</b></td>
                      <td>{m.observed_behavior}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* 7. SCAN HISTORY TAB */}
        {tab === 'history' && (
          <div>
            <h1 className="page-title">Historical Scan Reports</h1>
            <p className="lead">Persistent SQLite scan logs with severity breakdown and findings.</p>
            <table>
              <thead><tr><th>ID</th><th>Created Date</th><th>Impact</th><th>Findings</th><th>Actions</th></tr></thead>
              <tbody>
                {historyList.map(h => (
                  <tr key={h.id}>
                    <td>#{h.id}</td>
                    <td>{h.created_at}</td>
                    <td><span className={`badge ${h.summary?.impact || 'LOW'}`}>{h.summary?.impact || 'LOW'}</span></td>
                    <td>{h.summary?.total_findings || h.summary?.findings || 0}</td>
                    <td><button className="secondary" onClick={async () => {
                      const loaded = await request(`/api/scans/${h.id}`);
                      setReport(loaded);
                      setTab('vulnerabilities');
                    }}>Load Report</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 8. API KEY VAULT TAB (NEON POSTGRESQL-BACKED) */}
        {tab === 'vault' && (
          <div>
            <h1 className="page-title">Secure API Key Vault</h1>
            <p className="lead">
              Server-side Fernet-encrypted vault backed by {dbHealth?.provider === 'postgresql' ? 'Neon PostgreSQL' : 'configured backend database'}.
              API secrets are never stored in browser storage.
            </p>

            {dbHealth && !dbHealth.ready && (
              <div className="error">
                <strong>Vault Database Not Ready:</strong>{' '}
                {dbHealth.status === 'not_configured'
                  ? 'Set DATABASE_URL (Neon pooled PostgreSQL) and DIRECT_DATABASE_URL in the backend .env, run Alembic migrations, and restart the backend.'
                  : dbHealth.status === 'migration_required'
                    ? 'Connected to PostgreSQL, but required vault schema migrations have not been applied yet. Run: python -m alembic upgrade head'
                    : 'The backend cannot reach the configured database. Vault writes are blocked until connectivity is restored (no silent local fallback).'}
              </div>
            )}

            {!token ? (
              <div className="scan-box" style={{ maxWidth: '520px' }}>
                <h2>{authMode === 'login' ? 'Sign in to Vault' : 'Create Vault Account'}</h2>
                <form onSubmit={authVault}>
                  <label>Username
                    <input
                      required
                      minLength={3}
                      autoComplete="username"
                      value={credentials.username}
                      onChange={e => setCredentials({ ...credentials, username: e.target.value })}
                    />
                  </label>
                  <label>Password {authMode === 'register' ? '(12+ characters)' : ''}
                    <input
                      required
                      type="password"
                      minLength={authMode === 'register' ? 12 : 1}
                      autoComplete={authMode === 'register' ? 'new-password' : 'current-password'}
                      value={credentials.password}
                      onChange={e => setCredentials({ ...credentials, password: e.target.value })}
                    />
                  </label>
                  <div className="button-row">
                    <button className="primary" type="submit">{authMode === 'login' ? 'Sign In' : 'Create Account'}</button>
                    <button className="secondary" type="button" onClick={() => setAuthMode(authMode === 'login' ? 'register' : 'login')}>
                      {authMode === 'login' ? 'Need an account?' : 'Have an account?'}
                    </button>
                  </div>
                </form>
                <div className="divider-line"><span>or</span></div>
                <button className="secondary" style={{ marginLeft: 0, width: '100%' }} onClick={googleAuth}>Sign In with Google</button>
              </div>
            ) : (
              <div>
                {profile && (
                  <div className="notice" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span>
                      Signed in as <strong>{profile.name || profile.username}</strong>
                      {profile.email ? ` (${profile.email})` : ''} · Auth: <code>{profile.provider}</code>
                    </span>
                    <button className="secondary" onClick={() => { void loadVault(); void loadHealth(); }}>
                      {vaultLoading ? 'Refreshing…' : 'Refresh'}
                    </button>
                  </div>
                )}

                {vaultSummary && (
                  <div className="cards">
                    <article><b>Active Keys</b><strong>{vaultSummary.active}</strong></article>
                    <article><b>Expiring Soon</b><strong>{vaultSummary.expiring_soon}</strong></article>
                    <article><b>Expired</b><strong>{vaultSummary.expired}</strong></article>
                    <article><b>No Expiry</b><strong>{vaultSummary.no_expiry}</strong></article>
                    <article><b>Revoked</b><strong>{vaultSummary.revoked ?? 0}</strong></article>
                  </div>
                )}

                {revealed && (
                  <div className="revealed">
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
                      <div>
                        <strong>{revealed.label}:</strong>
                        <div style={{ marginTop: '6px', wordBreak: 'break-all' }}>{revealed.value}</div>
                      </div>
                      <div className="button-row" style={{ flexShrink: 0 }}>
                        <button
                          className="secondary"
                          type="button"
                          onClick={() => {
                            void navigator.clipboard?.writeText(revealed.value);
                            notify('Copied secret to clipboard.');
                          }}
                        >
                          Copy
                        </button>
                        <button className="danger" type="button" onClick={clearRevealed}>Hide &amp; Clear</button>
                      </div>
                    </div>
                  </div>
                )}

                <div className="scan-box">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
                    <h2 style={{ margin: 0 }}>
                      {vaultActionMode === 'import' ? 'Import Third-Party API Key' : 'Generate API-Sentinel Internal Key'}
                    </h2>
                    <div className="button-row">
                      <button
                        type="button"
                        className={vaultActionMode === 'import' ? 'primary' : 'secondary'}
                        onClick={() => setVaultActionMode('import')}
                      >
                        Import Key
                      </button>
                      <button
                        type="button"
                        className={vaultActionMode === 'generate' ? 'primary' : 'secondary'}
                        onClick={() => setVaultActionMode('generate')}
                      >
                        Generate Internal Key
                      </button>
                    </div>
                  </div>

                  {vaultActionMode === 'import' ? (
                    <form onSubmit={saveVaultKey}>
                      <div className="form-grid">
                        <label>Provider
                          <input required value={form.provider} onChange={e => setForm({ ...form, provider: e.target.value })} placeholder="e.g. GitHub, OpenAI, Stripe" />
                        </label>
                        <label>Key Name
                          <input required value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} placeholder="e.g. CI Deploy Token" />
                        </label>
                        <label>Environment
                          <select value={form.environment} onChange={e => setForm({ ...form, environment: e.target.value })}>
                            <option value="production">production</option>
                            <option value="staging">staging</option>
                            <option value="development">development</option>
                            <option value="testing">testing</option>
                          </select>
                        </label>
                        <label>Expiry Date
                          <input type="date" value={form.expiry_date} onChange={e => setForm({ ...form, expiry_date: e.target.value })} />
                        </label>
                      </div>
                      <label>API Key Secret (encrypted on backend before DB commit)
                        <input required type="password" value={form.api_key} onChange={e => setForm({ ...form, api_key: e.target.value })} />
                      </label>
                      <div className="form-grid">
                        <label>Scopes / Permissions
                          <input value={form.scopes} onChange={e => setForm({ ...form, scopes: e.target.value })} placeholder="e.g. read:repo, write:issues" />
                        </label>
                        <label>Description
                          <input value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} placeholder="Purpose or owner notes" />
                        </label>
                      </div>
                      <button className="primary" type="submit" disabled={vaultSaving}>
                        {vaultSaving ? 'Encrypting & Committing…' : 'Encrypt and Save to Database'}
                      </button>
                    </form>
                  ) : (
                    <form onSubmit={generateInternalKey}>
                      <p className="lead" style={{ marginBottom: '12px' }}>
                        Mints a cryptographically random <code>asv_…</code> key issued by API-Sentinel. External provider credentials (OpenAI, GitHub, Google, Stripe) must be imported instead.
                      </p>
                      <div className="form-grid">
                        <label>Service Label
                          <input required value={genForm.provider} onChange={e => setGenForm({ ...genForm, provider: e.target.value })} />
                        </label>
                        <label>Key Name
                          <input required value={genForm.name} onChange={e => setGenForm({ ...genForm, name: e.target.value })} placeholder="e.g. Internal Automation Client" />
                        </label>
                        <label>Environment
                          <select value={genForm.environment} onChange={e => setGenForm({ ...genForm, environment: e.target.value })}>
                            <option value="production">production</option>
                            <option value="staging">staging</option>
                            <option value="development">development</option>
                            <option value="testing">testing</option>
                          </select>
                        </label>
                        <label>Expiry Date
                          <input type="date" value={genForm.expiry_date} onChange={e => setGenForm({ ...genForm, expiry_date: e.target.value })} />
                        </label>
                      </div>
                      <div className="form-grid">
                        <label>Scopes / Permissions
                          <input value={genForm.scopes} onChange={e => setGenForm({ ...genForm, scopes: e.target.value })} />
                        </label>
                        <label>Description
                          <input value={genForm.description} onChange={e => setGenForm({ ...genForm, description: e.target.value })} />
                        </label>
                      </div>
                      <button className="primary" type="submit" disabled={vaultSaving}>
                        {vaultSaving ? 'Generating & Committing…' : 'Generate & Save Internal Key'}
                      </button>
                    </form>
                  )}
                </div>

                {editingKey && (
                  <div className="scan-box">
                    <h2>Edit API Key Metadata</h2>
                    <form onSubmit={submitEditKey}>
                      <div className="form-grid">
                        <label>Provider
                          <input required value={editingKey.provider} onChange={e => setEditingKey({ ...editingKey, provider: e.target.value })} />
                        </label>
                        <label>Name
                          <input required value={editingKey.name} onChange={e => setEditingKey({ ...editingKey, name: e.target.value })} />
                        </label>
                        <label>Environment
                          <select value={editingKey.environment} onChange={e => setEditingKey({ ...editingKey, environment: e.target.value })}>
                            <option value="production">production</option>
                            <option value="staging">staging</option>
                            <option value="development">development</option>
                            <option value="testing">testing</option>
                          </select>
                        </label>
                        <label>Expiry Date
                          <input type="date" value={editingKey.expiry_date} onChange={e => setEditingKey({ ...editingKey, expiry_date: e.target.value })} />
                        </label>
                      </div>
                      <div className="form-grid">
                        <label>Scopes
                          <input value={editingKey.scopes} onChange={e => setEditingKey({ ...editingKey, scopes: e.target.value })} />
                        </label>
                        <label>Description
                          <input value={editingKey.description} onChange={e => setEditingKey({ ...editingKey, description: e.target.value })} />
                        </label>
                      </div>
                      <div className="button-row">
                        <button className="primary" type="submit" disabled={vaultSaving}>Save Changes</button>
                        <button className="secondary" type="button" onClick={() => setEditingKey(null)}>Cancel</button>
                      </div>
                    </form>
                  </div>
                )}

                <h2>Stored Encrypted Keys ({keys.length})</h2>
                {vaultLoading && keys.length === 0 ? (
                  <div className="notice">Loading encrypted keys from database…</div>
                ) : keys.length === 0 ? (
                  <div className="notice">No API keys stored for this account yet. Import a third-party key or generate an internal key above.</div>
                ) : (
                  <table>
                    <thead>
                      <tr>
                        <th>Provider</th>
                        <th>Name</th>
                        <th>Env / Origin</th>
                        <th>Masked Key</th>
                        <th>Status</th>
                        <th>Expiry</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {keys.map(k => (
                        <tr key={k.id}>
                          <td>{k.provider}</td>
                          <td>
                            <strong>{k.name}</strong>
                            {k.description && <div><small style={{ color: '#64748b' }}>{k.description}</small></div>}
                          </td>
                          <td>
                            <small>{k.environment || 'production'} · {k.key_origin || 'imported'}</small>
                          </td>
                          <td><code>{k.masked_identifier || k.masked_key}</code></td>
                          <td>
                            <span className={`badge ${k.status === 'ACTIVE' ? 'LOW' : k.status === 'EXPIRED' || k.status === 'REVOKED' ? 'HIGH' : 'MEDIUM'}`}>
                              {k.status}
                            </span>
                          </td>
                          <td>{k.expiry_date || 'No expiry'}</td>
                          <td>
                            <div className="action-buttons">
                              {k.status !== 'REVOKED' && (
                                <button className="secondary btn-sm" onClick={() => void revealKey(k)}>Reveal</button>
                              )}
                              <button
                                className="secondary btn-sm"
                                onClick={() => setEditingKey({
                                  id: k.id,
                                  provider: k.provider,
                                  name: k.name,
                                  description: k.description || '',
                                  environment: k.environment || 'production',
                                  expiry_date: k.expiry_date || '',
                                  scopes: k.scopes || ''
                                })}
                              >
                                Edit
                              </button>
                              {k.status !== 'REVOKED' && (
                                <>
                                  <button className="secondary btn-sm" onClick={() => void rotateVaultKey(k)}>Rotate</button>
                                  <button className="secondary btn-sm" onClick={() => void revokeVaultKey(k)}>Revoke</button>
                                </>
                              )}
                              <button className="danger btn-sm" onClick={() => void deleteVaultKey(k)}>Delete</button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}

                {auditEvents.length > 0 && (
                  <>
                    <h2>Recent Vault Audit Activity</h2>
                    <table>
                      <thead><tr><th>Time (UTC)</th><th>Action</th><th>Outcome</th><th>Auth</th><th>Key ID</th></tr></thead>
                      <tbody>
                        {auditEvents.map(ev => (
                          <tr key={ev.id}>
                            <td><small>{ev.created_at ? new Date(ev.created_at).toLocaleString() : '—'}</small></td>
                            <td><code>{ev.action}</code></td>
                            <td><span className={`badge ${ev.outcome === 'success' ? 'LOW' : 'HIGH'}`}>{ev.outcome}</span></td>
                            <td><small>{ev.actor_auth_method || '—'}</small></td>
                            <td>{ev.api_key_id ?? '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </>
                )}
              </div>
            )}
          </div>
        )}
      </section>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<App />);
