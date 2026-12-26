import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

const API = 'http://localhost:8000';

type Key = { id: number; provider: string; name: string; description?: string; scopes?: string; expiry_date?: string; status: string; masked_key: string; created_at?: string; updated_at?: string };
type Summary = { active: number; expiring_soon: number; expired: number; no_expiry: number };
type VaultProfile = { username: string; provider: string; email?: string; name?: string; picture?: string };
type SecretFinding = { title: string; kind: string; file: string; line: number; value: string; severity: string; recommendation: string };
type Finding = { id?: string; title: string; severity: string; category: string; endpoint?: string; method?: string; description?: string; remediation?: string; risk_explanation?: string };
type Consumer = { file: string; line: string; route: string; evidence: string; confidence?: string; affected_property?: string };
type FullReport = {
  scan_id?: number;
  summary: { impact: string; total_findings: number; by_severity: Record<string, number>; endpoints_analyzed?: number; affected_consumers?: number; runtime_anomalies?: number };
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

const emptyVaultForm = { provider: '', name: '', api_key: '', description: '', expiry_date: '', scopes: '' };

async function request(path: string, token: string = '', options: RequestInit = {}) {
  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    }
  });
  if (!response.ok) {
    const err = await response.json().catch(() => ({ detail: 'Request failed' }));
    throw new Error(err.detail || 'Request failed');
  }
  return response.status === 204 ? null : response.json();
}

function App() {
  const [tab, setTab] = useState<'pipeline' | 'vulnerabilities' | 'inventory' | 'drift' | 'tests' | 'dependencies' | 'reconciliation' | 'history' | 'vault'>('pipeline');
  const [report, setReport] = useState<FullReport | null>(null);
  const [historyList, setHistoryList] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  // Vault state
  const [token, setToken] = useState(sessionStorage.getItem('vaultToken') || '');
  const [profile, setProfile] = useState<VaultProfile | null>(null);
  const [keys, setKeys] = useState<Key[]>([]);
  const [vaultSummary, setVaultSummary] = useState<Summary>();
  const [form, setForm] = useState(emptyVaultForm);
  const [showAddKey, setShowAddKey] = useState(false);
  const [showSecretInput, setShowSecretInput] = useState(false);
  const [editingKey, setEditingKey] = useState<Key | null>(null);
  const [vaultSearch, setVaultSearch] = useState('');
  const [vaultStatusFilter, setVaultStatusFilter] = useState('ALL');
  const [revealed, setRevealed] = useState<{ id: number; name: string; value: string } | null>(null);
  const [scanDir, setScanDir] = useState('demo-project');
  const [secretFindings, setSecretFindings] = useState<SecretFinding[]>([]);

  // Scan config
  const [targetUrl, setTargetUrl] = useState('http://localhost:8000');
  const [quickUrl, setQuickUrl] = useState('');
  const [runRuntime, setRunRuntime] = useState(false);
  const [dryRun, setDryRun] = useState(true);

  // Load vault data
  const loadVault = async () => {
    if (!token) {
      setProfile(null);
      return;
    }
    try {
      const [me, stored, totals] = await Promise.all([
        request('/vault/auth/me', token),
        request('/vault/keys', token),
        request('/vault/summary', token)
      ]);
      setProfile(me);
      setKeys(stored);
      setVaultSummary(totals);
    } catch (e) {
      setMessage(String(e));
    }
  };

  const loadHistory = async () => {
    try {
      const data = await request('/api/history/filter');
      setHistoryList(data);
    } catch (e) {
      // Fallback
    }
  };

  useEffect(() => {
    if (token) void loadVault();
    void loadHistory();
    // Auto-run baseline demo scan on startup
    void triggerScan();
  }, [token]);

  const triggerUrlScan = async () => {
    if (!quickUrl.trim()) {
      setMessage('Enter an API endpoint or OpenAPI URL to scan.');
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
      setMessage(`URL scan complete: ${result.summary.total_findings} findings detected.`);
      void loadHistory();
    } catch (e) {
      setMessage(`URL scan failed: ${String(e)}`);
    } finally {
      setLoading(false);
    }
  };
  const triggerScan = async () => {
    setLoading(true);
    setMessage('');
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
      setMessage(`Scan complete: ${result.summary.total_findings} findings detected.`);
      void loadHistory();
    } catch (e) {
      setMessage(`Scan failed: ${String(e)}`);
    } finally {
      setLoading(false);
    }
  };

  // Vault Auth
  const googleAuth = async () => {
    try {
      const start = await request('/vault/auth/google/start', '', { method: 'POST' });
      window.open(start.authorization_url, '_blank', 'noopener,noreferrer');
      setMessage('Finish Google sign-in in browser…');
      for (let i = 0; i < 45; i++) {
        await new Promise(r => setTimeout(r, 2000));
        const res = await request(`/vault/auth/google/poll?state=${encodeURIComponent(start.state)}`, '');
        if (res.status === 'pending') continue;
        if (res.status === 'complete' && res.access_token) {
          sessionStorage.setItem('vaultToken', res.access_token);
          setToken(res.access_token);
          return;
        }
        throw new Error(res.detail || 'Google sign-in failed');
      }
    } catch (e) {
      setMessage(String(e));
    }
  };

  const saveVaultKey = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await request('/vault/keys', token, { method: 'POST', body: JSON.stringify({ ...form, expiry_date: form.expiry_date || null }) });
      setForm(emptyVaultForm);
      setShowAddKey(false);
      setMessage('Key encrypted and stored.');
      await loadVault();
    } catch (e) {
      setMessage(String(e));
    }
  };

  const updateVaultKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingKey) return;
    try {
      await request(`/vault/keys/${editingKey.id}`, token, {
        method: 'PATCH',
        body: JSON.stringify({
          provider: editingKey.provider,
          name: editingKey.name,
          description: editingKey.description ?? '',
          scopes: editingKey.scopes ?? '',
          expiry_date: editingKey.expiry_date || null
        })
      });
      setEditingKey(null);
      setMessage('API key metadata updated.');
      await loadVault();
    } catch (e) {
      setMessage(String(e));
    }
  };

  const revealKey = async (k: Key) => {
    try {
      const result = await request(`/vault/keys/${k.id}/reveal`, token, { method: 'POST' });
      setRevealed({ id: k.id, name: `${k.provider} / ${k.name}`, value: result.api_key });
      await navigator.clipboard?.writeText(result.api_key).catch(() => undefined);
      setMessage(`Key "${k.name}" revealed and copied to clipboard.`);
    } catch (e) {
      setMessage(String(e));
    }
  };

  const scanSecrets = async () => {
    try {
      const res = await request('/vault/scan-project', token, {
        method: 'POST',
        body: JSON.stringify({ source_dir: scanDir })
      });
      setSecretFindings(res.findings || []);
      setMessage(`Secret scan complete: ${(res.findings || []).length} potential exposure(s) found.`);
    } catch (e) {
      setMessage(String(e));
    }
  };

  const logoutVault = async () => {
    await request('/vault/auth/logout', token, { method: 'POST' }).catch(() => undefined);
    sessionStorage.removeItem('vaultToken');
    setToken('');
    setProfile(null);
    setKeys([]);
    setRevealed(null);
  };

  const filteredKeys = keys.filter(k => {
    const matchesStatus = vaultStatusFilter === 'ALL' || k.status === vaultStatusFilter;
    const q = vaultSearch.trim().toLowerCase();
    const matchesSearch = !q || [k.provider, k.name, k.description || '', k.scopes || ''].some(v => v.toLowerCase().includes(q));
    return matchesStatus && matchesSearch;
  });

  const findingsList = report?.correlated_findings || report?.findings || [];
  const filteredFindings = severityFilter === 'ALL'
    ? findingsList
    : findingsList.filter(f => f.severity.toUpperCase() === severityFilter);

  return (
    <main>
      <aside>
        <h1>API-SENTINEL</h1>
        <span className="subtitle">Security &amp; Vulnerability Platform</span>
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
        {profile && (
          <div className="sidebar-user">
            {profile.picture
              ? <img className="vault-avatar" src={profile.picture} alt={profile.name || profile.email || profile.username} referrerPolicy="no-referrer" />
              : <span className="vault-avatar">{(profile.name || profile.email || profile.username).charAt(0).toUpperCase()}</span>}
            <div className="sidebar-user-meta">
              <strong>{profile.name || profile.username}</strong>
              {profile.email && <small>{profile.email}</small>}
            </div>
          </div>
        )}
        {token && (
          <button className="logout-btn" onClick={logoutVault}>Sign Out Vault</button>
        )}
      </aside>

      <section className="content">
        {message && <div className={message.toLowerCase().includes('fail') ? 'error' : 'notice'}>{message}</div>}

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

        {/* 8. API KEY VAULT TAB */}
        {tab === 'vault' && (
          <div>
            <h1 className="page-title">API Key Storage Vault</h1>
            <p className="lead">Encrypted API key management with Fernet encryption at rest, expiry tracking, metadata editing, and secret leak scanning.</p>

            {!token ? (
              <div className="scan-box" style={{ maxWidth: '500px' }}>
                <h2>Sign in to Vault</h2>
                <p className="lead" style={{ marginBottom: '14px' }}>Authenticate with your Google account to manage your encrypted API keys.</p>
                <button className="primary" onClick={googleAuth}>Sign In with Google</button>
              </div>
            ) : (
              <div>
                {profile && (
                  <div className="vault-header-card">
                    <div className="vault-user">
                      {profile.picture
                        ? <img className="vault-avatar" src={profile.picture} alt={profile.name || profile.email || profile.username} referrerPolicy="no-referrer" />
                        : <span className="vault-avatar">{(profile.name || profile.email || profile.username).charAt(0).toUpperCase()}</span>}
                      <div>
                        <strong style={{ display: 'block', fontSize: '15px' }}>{profile.name || profile.username}</strong>
                        <span style={{ fontSize: '12.5px', color: 'var(--muted)' }}>{profile.email || 'Google authenticated session'}</span>
                      </div>
                    </div>
                    <div className="action-group">
                      <button className="primary" onClick={() => setShowAddKey(v => !v)}>
                        {showAddKey ? 'Close Form' : '+ Add API Key'}
                      </button>
                      <button className="secondary" onClick={logoutVault}>Sign Out</button>
                    </div>
                  </div>
                )}

                {vaultSummary && (
                  <div className="cards">
                    <article><b>Total Keys</b><strong>{keys.length}</strong></article>
                    <article><b>Active Keys</b><strong className="impact-LOW">{vaultSummary.active}</strong></article>
                    <article><b>Expiring Soon</b><strong className="impact-MEDIUM">{vaultSummary.expiring_soon}</strong></article>
                    <article><b>Expired</b><strong className="impact-HIGH">{vaultSummary.expired}</strong></article>
                    <article><b>No Expiry</b><strong>{vaultSummary.no_expiry}</strong></article>
                  </div>
                )}

                {showAddKey && (
                  <div className="scan-box">
                    <h2>Add Encrypted API Key</h2>
                    <div className="provider-chips">
                      {['OpenAI', 'GitHub', 'Google', 'Stripe', 'AWS', 'Anthropic'].map(p => (
                        <button type="button" key={p} className="provider-chip" onClick={() => setForm({ ...form, provider: p })}>{p}</button>
                      ))}
                    </div>
                    <form onSubmit={saveVaultKey}>
                      <div className="form-grid">
                        <label>Provider *
                          <input required placeholder="e.g. OpenAI" value={form.provider} onChange={e => setForm({ ...form, provider: e.target.value })} />
                        </label>
                        <label>Key Name *
                          <input required placeholder="e.g. Production Backend" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
                        </label>
                        <label>API Key Secret *
                          <div style={{ display: 'flex', gap: '6px' }}>
                            <input required type={showSecretInput ? 'text' : 'password'} placeholder="sk-..." value={form.api_key} onChange={e => setForm({ ...form, api_key: e.target.value })} />
                            <button type="button" className="secondary" style={{ marginLeft: 0 }} onClick={() => setShowSecretInput(s => !s)}>{showSecretInput ? 'Hide' : 'Show'}</button>
                          </div>
                        </label>
                        <label>Expiry Date
                          <input type="date" value={form.expiry_date} onChange={e => setForm({ ...form, expiry_date: e.target.value })} />
                        </label>
                        <label>Scopes
                          <input placeholder="read:users, write:keys" value={form.scopes} onChange={e => setForm({ ...form, scopes: e.target.value })} />
                        </label>
                        <label>Description
                          <input placeholder="Where this key is used" value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} />
                        </label>
                      </div>
                      <div style={{ marginTop: '12px' }}>
                        <button className="primary">Encrypt and Save Securely</button>
                        <button type="button" className="secondary" onClick={() => setShowAddKey(false)}>Cancel</button>
                      </div>
                    </form>
                  </div>
                )}

                {editingKey && (
                  <div className="scan-box">
                    <h2>Edit Key Metadata — {editingKey.name}</h2>
                    <form onSubmit={updateVaultKey}>
                      <div className="form-grid">
                        <label>Provider
                          <input required value={editingKey.provider} onChange={e => setEditingKey({ ...editingKey, provider: e.target.value })} />
                        </label>
                        <label>Name
                          <input required value={editingKey.name} onChange={e => setEditingKey({ ...editingKey, name: e.target.value })} />
                        </label>
                        <label>Expiry Date
                          <input type="date" value={editingKey.expiry_date || ''} onChange={e => setEditingKey({ ...editingKey, expiry_date: e.target.value })} />
                        </label>
                        <label>Scopes
                          <input value={editingKey.scopes || ''} onChange={e => setEditingKey({ ...editingKey, scopes: e.target.value })} />
                        </label>
                        <label>Description
                          <input value={editingKey.description || ''} onChange={e => setEditingKey({ ...editingKey, description: e.target.value })} />
                        </label>
                      </div>
                      <div style={{ marginTop: '12px' }}>
                        <button className="primary">Save Changes</button>
                        <button type="button" className="secondary" onClick={() => setEditingKey(null)}>Cancel</button>
                      </div>
                    </form>
                  </div>
                )}

                <div className="vault-toolbar">
                  <input
                    className="vault-search"
                    placeholder="Search by provider, name, scopes, or description…"
                    value={vaultSearch}
                    onChange={e => setVaultSearch(e.target.value)}
                  />
                  <div className="filter-pills">
                    {['ALL', 'ACTIVE', 'EXPIRING SOON', 'EXPIRED', 'NO EXPIRY'].map(st => (
                      <button
                        key={st}
                        type="button"
                        className={`filter-pill ${vaultStatusFilter === st ? 'active' : ''}`}
                        onClick={() => setVaultStatusFilter(st)}
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                </div>

                {revealed && (
                  <div className="revealed">
                    <div><strong>{revealed.name}:</strong> <code>{revealed.value}</code></div>
                    <div className="action-group">
                      <button className="secondary" onClick={() => { void navigator.clipboard?.writeText(revealed.value); setMessage('Copied to clipboard.'); }}>Copy</button>
                      <button className="secondary" onClick={() => setRevealed(null)}>Hide</button>
                    </div>
                  </div>
                )}

                <table>
                  <thead><tr><th>Provider</th><th>Name &amp; Description</th><th>Scopes</th><th>Masked Key</th><th>Status</th><th>Expiry</th><th>Actions</th></tr></thead>
                  <tbody>
                    {filteredKeys.length === 0 ? (
                      <tr><td colSpan={7} style={{ textAlign: 'center', color: 'var(--muted)', padding: '24px' }}>No API keys match the current filter. Click <strong>+ Add API Key</strong> to store one.</td></tr>
                    ) : filteredKeys.map(k => (
                      <tr key={k.id}>
                        <td><strong>{k.provider}</strong></td>
                        <td>
                          <div>{k.name}</div>
                          {k.description && <small style={{ color: 'var(--muted)' }}>{k.description}</small>}
                        </td>
                        <td>{k.scopes ? <code>{k.scopes}</code> : <span style={{ color: 'var(--muted)' }}>—</span>}</td>
                        <td><code>{k.masked_key}</code></td>
                        <td><span className={`badge ${k.status === 'ACTIVE' ? 'LOW' : k.status === 'EXPIRED' ? 'HIGH' : 'MEDIUM'}`}>{k.status}</span></td>
                        <td>{k.expiry_date || 'No expiry'}</td>
                        <td>
                          <div className="action-group">
                            <button className="secondary" onClick={() => revealKey(k)}>Reveal</button>
                            <button className="secondary" onClick={() => setEditingKey(k)}>Edit</button>
                            <button className="danger" onClick={async () => {
                              if (confirm(`Delete ${k.name}?`)) {
                                await request(`/vault/keys/${k.id}`, token, { method: 'DELETE' });
                                if (revealed?.id === k.id) setRevealed(null);
                                await loadVault();
                              }
                            }}>Delete</button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                <div className="scan-box" style={{ marginTop: '24px' }}>
                  <h2>Project Secret Leak Scanner</h2>
                  <p className="lead" style={{ marginBottom: '12px' }}>Scan a workspace directory for hardcoded API keys or tokens before committing.</p>
                  <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
                    <input style={{ flex: 1, minWidth: '240px', marginTop: 0 }} value={scanDir} onChange={e => setScanDir(e.target.value)} placeholder="demo-project" />
                    <button type="button" className="primary" onClick={scanSecrets}>Scan Directory</button>
                  </div>
                  {secretFindings.length > 0 && (
                    <table>
                      <thead><tr><th>Severity</th><th>Type</th><th>File &amp; Line</th><th>Masked Value</th></tr></thead>
                      <tbody>
                        {secretFindings.map((sf, idx) => (
                          <tr key={idx}>
                            <td><span className={`badge ${sf.severity}`}>{sf.severity}</span></td>
                            <td>{sf.kind}</td>
                            <td><code>{sf.file}:{sf.line}</code></td>
                            <td><code>{sf.value}</code></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </section>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<App />);
