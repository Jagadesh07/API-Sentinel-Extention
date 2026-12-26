"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.activate = activate;
exports.deactivate = deactivate;
const vscode = __importStar(require("vscode"));
class SentinelDashboard {
    view;
    report;
    status = 'Ready. Run a scan to discover and audit API endpoints.';
    profile;
    onViewReady;
    setOnViewReady(handler) {
        this.onViewReady = handler;
    }
    resolveWebviewView(view) {
        this.view = view;
        view.webview.options = { enableScripts: true };
        view.webview.onDidReceiveMessage(message => {
            if (typeof message.command === 'string') {
                void vscode.commands.executeCommand(`apiSentinel.${message.command}`);
            }
        });
        this.render();
        this.onViewReady?.();
    }
    setProfile(profile) {
        this.profile = profile;
        this.render();
    }
    showReport(report) {
        this.report = report;
        const count = report.summary.total_findings ?? report.summary.findings ?? report.findings.length;
        this.status = `Analysis complete: ${count} findings identified.`;
        this.render();
    }
    showError(message) {
        this.status = message;
        this.render();
    }
    render() {
        if (this.view) {
            this.view.webview.html = modernDashboardHtml(this.report, this.status, this.profile);
        }
    }
}
const safe = (value) => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
function modernDashboardHtml(report, status, profile) {
    const counts = report?.summary.by_severity ?? {};
    const findings = report?.findings ?? [];
    const severityOrder = { HIGH: 0, MEDIUM: 1, LOW: 2 };
    const sortedFindings = [...findings].sort((a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9));
    const impact = report?.summary.impact ?? 'NOT SCANNED';
    const consumers = report?.frontend_impact ?? report?.consumers ?? [];
    const inventory = report?.api_inventory ?? [];
    const driftChanges = report?.contract_drift?.changes ?? [];
    const genTests = report?.generated_tests;
    const dependencies = report?.dependencies ?? [];
    const runtimeResults = report?.runtime_results;
    const mismatches = report?.spec_runtime_mismatches ?? [];
    return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
:root{
  --critical:var(--vscode-testing-iconFailed,#f14c4c);
  --warning:var(--vscode-editorWarning-foreground,#e5a93c);
  --stable:var(--vscode-testing-iconPassed,#4ec994);
  --accent:var(--vscode-charts-blue,#3b82f6);
  --surface:var(--vscode-sideBar-background,var(--vscode-editor-background));
  --card:var(--vscode-editor-background);
  --line:var(--vscode-panel-border,rgba(128,128,128,.22));
  --muted:var(--vscode-descriptionForeground);
  --radius:8px;
}
*{box-sizing:border-box}
body{margin:0;padding:0 12px 24px;background:var(--surface);color:var(--vscode-foreground);font-family:var(--vscode-font-family);font-size:12px;-webkit-font-smoothing:antialiased}
.topline{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:12px 0 10px;border-bottom:1px solid var(--line);margin-bottom:10px}
.product{display:flex;gap:8px;align-items:center;min-width:0}
.mark{width:26px;height:26px;border-radius:7px;background:linear-gradient(135deg,#2563eb,#06b6d4);color:#fff;display:inline-flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;flex-shrink:0;box-shadow:0 2px 6px rgba(37,99,235,.28)}
.product strong{display:block;font-size:13px;letter-spacing:-.01em}.product small{display:block;font-size:10px;color:var(--muted)}
button{font:inherit;color:var(--vscode-button-foreground);background:var(--vscode-button-background);border:1px solid transparent;border-radius:6px;padding:6px 10px;cursor:pointer;font-weight:600;width:100%;margin-bottom:6px;transition:background .15s ease,border-color .15s ease,transform .08s ease}
button:hover{background:var(--vscode-button-hoverBackground)}
button:active{transform:translateY(1px)}
.btn-primary{background:linear-gradient(135deg,#2563eb,#1d4ed8);color:#fff;border-radius:var(--radius);padding:8px 12px;font-size:12px;box-shadow:0 2px 8px rgba(37,99,235,.25);margin-bottom:8px}
.btn-primary:hover{background:linear-gradient(135deg,#1d4ed8,#1e40af)}
.actions-grid{display:grid;grid-template-columns:1fr 1fr;gap:5px;margin:0 0 10px}
.actions-grid button{margin-bottom:0;font-size:11px;font-weight:500;padding:6px 8px;background:var(--card);color:var(--vscode-foreground);border:1px solid var(--line);border-radius:6px}
.actions-grid button:hover{border-color:var(--accent);background:var(--vscode-list-hoverBackground)}
.status{margin:0 0 10px;padding:7px 9px;border-radius:6px;background:var(--card);border:1px solid var(--line);border-left:3px solid var(--accent);color:var(--muted);line-height:1.4;font-size:11px}
.metrics{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:12px}
.metric{padding:9px 10px;border:1px solid var(--line);border-radius:var(--radius);background:var(--card)}
.metric span,.section-title{display:block;color:var(--muted);font-size:10px;font-weight:700;letter-spacing:.05em;text-transform:uppercase}
.metric strong{display:block;margin-top:3px;font-family:var(--vscode-editor-font-family);font-size:17px;font-variant-numeric:tabular-nums}
.impact-high{color:var(--critical)}.impact-medium{color:var(--warning)}.impact-low{color:var(--stable)}
.section-title{padding:8px 0 5px;border-bottom:1px solid var(--line);margin-top:12px;flex:1}
details>summary .section-title{border-bottom:0;padding:0;margin-top:0}
section>details>summary{padding:8px 2px;border-bottom:1px solid var(--line);margin-top:8px}
.legend{display:flex;gap:10px;padding:6px 0;color:var(--muted);font-size:10px}.legend b{font-family:var(--vscode-editor-font-family);font-size:11px}
.legend .high{color:var(--critical)}.legend .medium{color:var(--warning)}.legend .low{color:var(--stable)}
.finding{border:1px solid var(--line);border-left:3px solid var(--muted);border-radius:var(--radius);margin:0 0 6px;background:var(--card);overflow:hidden}
.finding.high{border-left-color:var(--critical)}.finding.medium{border-left-color:var(--warning)}.finding.low{border-left-color:var(--stable)}
summary{display:flex;align-items:center;gap:7px;padding:7px 9px;cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}
.severity-icon{width:16px;height:16px;border-radius:4px;font-size:10px;font-weight:700;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0}
.high .severity-icon{background:rgba(241,76,76,.14);color:var(--critical)}.medium .severity-icon{background:rgba(229,169,60,.14);color:var(--warning)}.low .severity-icon{background:rgba(78,201,148,.14);color:var(--stable)}
.high .severity-label{color:var(--critical)}.medium .severity-label{color:var(--warning)}.low .severity-label{color:var(--stable)}
.finding-copy{min-width:0;flex:1}.finding-copy strong,.finding-copy code{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.finding-copy strong{font-size:11.5px;font-weight:600}.finding-copy code,.evidence code{font-family:var(--vscode-editor-font-family);font-size:10px;color:var(--muted)}
.severity-label{font-family:var(--vscode-editor-font-family);font-size:9.5px;font-weight:700;letter-spacing:.04em}.chevron{font-size:14px;color:var(--muted);transition:transform .15s ease}
details[open]>summary .chevron{transform:rotate(90deg)}.finding-detail{border-top:1px solid var(--line);padding:8px 10px;color:var(--vscode-foreground);line-height:1.45;font-size:11px}
.finding-detail p{margin:0 0 6px}.evidence,.remediation{margin-top:6px;padding:6px 8px;border-radius:6px;background:var(--vscode-textBlockQuote-background,rgba(128,128,128,.08));font-size:10.5px}
.evidence span,.remediation span{display:block;font-size:9px;font-weight:700;letter-spacing:.05em;color:var(--muted);margin-bottom:2px}
.remediation{border-left:2px solid var(--accent)}
.remediation p{margin:2px 0 0;font-size:10.5px;color:var(--vscode-foreground)}
.empty-state{border:1px dashed var(--line);border-radius:var(--radius);padding:12px;color:var(--muted);text-align:center;font-size:11px;margin-top:6px}
.pill{display:inline-block;padding:2px 6px;font-size:9px;border-radius:999px;font-weight:700;margin-right:4px}
.pill-breaking{background:rgba(241,76,76,.18);color:var(--critical)}
.pill-potentially_breaking{background:rgba(229,169,60,.18);color:var(--warning)}
.pill-non_breaking{background:rgba(78,201,148,.18);color:var(--stable)}
.pill-security_relevant{background:rgba(59,130,246,.18);color:var(--accent)}
.item-row{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 2px;border-bottom:1px solid var(--line);font-size:11px}
.vault{margin-top:14px;border-top:1px solid var(--line);padding-top:10px}
.vault-grid{display:grid;grid-template-columns:1fr 1fr;gap:5px}
.vault-grid button{background:var(--card);color:var(--vscode-foreground);border:1px solid var(--line);font-size:10.5px;font-weight:500;text-align:left;padding:6px 8px;border-radius:6px;margin-bottom:0}
.vault-grid button:hover{border-color:var(--accent);background:var(--vscode-list-hoverBackground)}
.account-chip{display:flex;align-items:center;gap:6px;max-width:160px;padding:2px 8px 2px 3px;border-radius:999px;background:var(--card);border:1px solid var(--line)}
.avatar{width:22px;height:22px;border-radius:50%;object-fit:cover;border:1px solid var(--line);flex-shrink:0;background:linear-gradient(135deg,#2563eb,#06b6d4);color:#fff;display:inline-flex;align-items:center;justify-content:center;font-size:10px;font-weight:700}
.account-meta{min-width:0;line-height:1.15}
.account-meta strong{display:block;font-size:10.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.account-meta small{display:block;font-size:9px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.btn-compact{width:auto;margin:0;padding:4px 9px;font-size:10.5px;border-radius:999px;background:var(--card);color:var(--vscode-foreground);border:1px solid var(--line)}
.btn-compact:hover{border-color:var(--accent);background:var(--vscode-list-hoverBackground)}
.vault-account-card{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;margin:8px 0;border:1px solid var(--line);border-radius:var(--radius);background:var(--card)}
.vault-account-card .account-chip{border:0;padding:0;background:transparent;max-width:none}
.vault-account-card .avatar{width:28px;height:28px;font-size:12px}
</style></head><body>

<header class="topline">
  <div class="product"><span class="mark" aria-hidden="true">◈</span><div><strong>API Sentinel</strong><small>vulnerability monitor</small></div></div>
  ${profile ? `
    <div class="account-chip" title="${safe(profile.email || profile.username)}">
      ${profile.picture
        ? `<img class="avatar" src="${safe(profile.picture)}" alt="${safe(profile.name || profile.email || profile.username)}" referrerpolicy="no-referrer" />`
        : `<span class="avatar">${safe((profile.name || profile.email || profile.username).charAt(0).toUpperCase())}</span>`}
      <div class="account-meta">
        <strong>${safe(profile.name || profile.username)}</strong>
        ${profile.email ? `<small>${safe(profile.email)}</small>` : ''}
      </div>
    </div>
  ` : `<button class="btn-compact" id="headerGoogle">Google Sign In</button>`}
</header>

<button class="btn-primary" id="fullScan">▶ Run Full Security Scan</button>
<div class="actions-grid">
  <button id="scanUrl">Scan URL</button>
  <button id="scan">Scan Demo</button>
  <button id="discoverApi">Discover API</button>
  <button id="analyzeSpec">Analyze Spec</button>
  <button id="generateInputs">Gen Tests</button>
  <button id="analyzeDependencies">Dependencies</button>
  <button id="runRuntimeTests">Runtime Tests</button>
  <button id="reconcileSpec">Reconcile</button>
  <button id="cancelScan">Cancel Scan</button>
</div>

<p class="status" role="status">${safe(status)}</p>

<!-- SNAPSHOT METRICS -->
<section aria-label="Scan snapshot">
  <div class="metrics">
    <div class="metric"><span>RISK LEVEL</span><strong class="impact-${safe(impact).toLowerCase()}">${safe(impact)}</strong></div>
    <div class="metric"><span>FINDINGS</span><strong>${sortedFindings.length}</strong></div>
    <div class="metric"><span>ENDPOINTS</span><strong>${inventory.length || (report?.summary.endpoints_analyzed ?? 0)}</strong></div>
    <div class="metric"><span>CONSUMERS</span><strong>${consumers.length}</strong></div>
  </div>
</section>

<!-- 1. SECURITY FINDINGS -->
<section aria-label="Security Findings">
  <span class="section-title">1. SECURITY FINDINGS (${sortedFindings.length})</span>
  <div class="legend">
    <span class="high">! HIGH <b>${counts.HIGH ?? 0}</b></span>
    <span class="medium">▲ MED <b>${counts.MEDIUM ?? 0}</b></span>
    <span class="low">• LOW <b>${counts.LOW ?? 0}</b></span>
  </div>
  ${sortedFindings.length ? sortedFindings.slice(0, 10).map((f, i) => `
    <details class="finding ${safe(f.severity).toLowerCase()}" ${i === 0 ? 'open' : ''}>
      <summary>
        <span class="severity-icon">${f.severity === 'HIGH' ? '!' : f.severity === 'MEDIUM' ? '▲' : '•'}</span>
        <span class="finding-copy"><strong>${safe(f.title)}</strong><code>${safe(f.method || '')} ${safe(f.endpoint || f.path || '*')}</code></span>
        <span class="severity-label">${safe(f.severity)}</span>
        <span class="chevron">›</span>
      </summary>
      <div class="finding-detail">
        <p>${safe(f.description || f.detail || '')}</p>
        ${f.risk_explanation ? `<div class="evidence"><span>RISK RATIONALE</span><code>${safe(f.risk_explanation)}</code></div>` : ''}
        ${f.remediation ? `<div class="remediation"><span>REMEDIATION</span><p>${safe(f.remediation)}</p></div>` : ''}
      </div>
    </details>
  `).join('') : '<div class="empty-state">No security findings recorded. Run a scan.</div>'}
</section>

<!-- 2. API INVENTORY -->
<section aria-label="API Inventory">
  <details ${inventory.length ? 'open' : ''}>
    <summary><span class="section-title">2. API INVENTORY (${inventory.length})</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${inventory.length ? inventory.map(ep => `
        <div class="item-row">
          <div><b>${safe(ep.method)}</b> <code>${safe(ep.path)}</code></div>
          <small>${ep.security && ep.security.length ? '🔒 Auth' : 'Public'}</small>
        </div>
      `).join('') : '<div class="empty-state">Run "Discover API" to view inventory.</div>'}
    </div>
  </details>
</section>

<!-- 3. CONTRACT DRIFT -->
<section aria-label="Contract Drift">
  <details ${driftChanges.length ? 'open' : ''}>
    <summary><span class="section-title">3. CONTRACT DRIFT (${driftChanges.length})</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${driftChanges.length ? driftChanges.map(ch => `
        <div class="item-row">
          <div><span class="pill pill-${safe(ch.classification).toLowerCase()}">${safe(ch.classification)}</span> <strong>${safe(ch.title)}</strong> <code>${safe(ch.endpoint)}</code></div>
          <small>${ch.consumers?.length ? `${ch.consumers.length} caller(s)` : ''}</small>
        </div>
      `).join('') : '<div class="empty-state">No version contract drift detected.</div>'}
    </div>
  </details>
</section>

<!-- 4. GENERATED TESTS -->
<section aria-label="Generated Tests">
  <details>
    <summary><span class="section-title">4. GENERATED TESTS (${genTests?.total_test_cases ?? 0})</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${genTests ? `
        <p style="margin:4px 0 6px;color:var(--muted)">Deterministic test cases covering valid baseline, boundary integers, string lengths, missing required fields, and safe injection canaries.</p>
        ${Object.entries(genTests.statistics?.by_category ?? {}).map(([cat, c]) => `
          <div class="item-row"><span>${safe(cat)}</span><b>${c}</b></div>
        `).join('')}
      ` : '<div class="empty-state">Run "Generate Tests" to inspect test cases.</div>'}
    </div>
  </details>
</section>

<!-- 5. DEPENDENCIES -->
<section aria-label="Dependencies">
  <details>
    <summary><span class="section-title">5. DEPENDENCIES (${dependencies.length})</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${dependencies.length ? dependencies.map(dep => `
        <div class="item-row">
          <div><b>${safe(dep.source_operation)}</b> → <b>${safe(dep.target_operation)}</b></div>
          <small>${Math.round(dep.confidence_score * 100)}%</small>
        </div>
        <div style="font-size:10px;color:var(--muted);padding-bottom:4px;">Produces <code>${safe(dep.produced_value)}</code> consumed as <code>${safe(dep.consumed_parameter)}</code></div>
      `).join('') : '<div class="empty-state">No operation dependencies detected.</div>'}
    </div>
  </details>
</section>

<!-- 6. RUNTIME RESULTS -->
<section aria-label="Runtime Results">
  <details ${runtimeResults ? 'open' : ''}>
    <summary><span class="section-title">6. RUNTIME RESULTS (${runtimeResults?.total_executed ?? 0} executed)</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${runtimeResults ? `
        <div class="item-row"><span>Target Tested</span><code>${safe(runtimeResults.status)}</code></div>
        <div class="item-row"><span>Anomalies Detected</span><b>${runtimeResults.anomalies_detected}</b></div>
      ` : '<div class="empty-state">Runtime testing is disabled by default. Click "Runtime Tests" to execute.</div>'}
    </div>
  </details>
</section>

<!-- 7. SPECIFICATION MISMATCHES -->
<section aria-label="Specification Mismatches">
  <details ${mismatches.length ? 'open' : ''}>
    <summary><span class="section-title">7. SPECIFICATION MISMATCHES (${mismatches.length})</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${mismatches.length ? mismatches.map(m => `
        <div class="finding high" style="margin-bottom:6px;">
          <summary><span class="severity-icon">!</span><span class="finding-copy"><strong>${safe(m.title)}</strong><code>${safe(m.endpoint)}</code></span></summary>
          <div class="finding-detail"><p>${safe(m.observed_behavior)}</p></div>
        </div>
      `).join('') : '<div class="empty-state">No dynamic contract mismatches detected.</div>'}
    </div>
  </details>
</section>

<!-- 8. FRONTEND IMPACT -->
<section aria-label="Frontend Impact">
  <details ${consumers.length ? 'open' : ''}>
    <summary><span class="section-title">8. FRONTEND IMPACT (${consumers.length})</span><span class="chevron">›</span></summary>
    <div style="padding-top:6px;">
      ${consumers.length ? consumers.map(c => `
        <div class="item-row">
          <div><code>${safe(c.file.split(/[\\\\/]/).pop())}:${safe(c.line)}</code> → <code>${safe(c.route)}</code></div>
          <small>${safe(c.confidence ?? 'HIGH')}</small>
        </div>
        <div style="font-size:10px;font-family:var(--vscode-editor-font-family);color:var(--muted);padding-bottom:4px;">${safe(c.evidence)}</div>
      `).join('') : '<div class="empty-state">No affected frontend consumers identified.</div>'}
    </div>
  </details>
</section>

<!-- VAULT SECTION -->
<section class="vault" aria-label="API Key Vault">
  <span class="section-title">API KEY VAULT</span>
  ${profile ? `
    <div class="vault-account-card">
      <div class="account-chip" style="max-width:none;flex:1;min-width:0;">
        ${profile.picture
        ? `<img class="avatar" src="${safe(profile.picture)}" alt="${safe(profile.name || profile.email || profile.username)}" referrerpolicy="no-referrer" />`
        : `<span class="avatar">${safe((profile.name || profile.email || profile.username).charAt(0).toUpperCase())}</span>`}
        <div class="account-meta">
          <strong>${safe(profile.name || profile.username)}</strong>
          <small>${safe(profile.email || (profile.provider === 'google' ? 'Google account' : 'Local vault account'))}</small>
        </div>
      </div>
      <button class="btn-compact" id="logout">Sign out</button>
    </div>
  ` : ''}
  <div class="vault-grid">
    ${!profile ? `<button id="google">Google sign in</button>` : ''}
    <button id="add">Import API key</button>
    <button id="generateKey">Generate key</button>
    <button id="manage">Manage keys</button>
    <button id="expiry">Check expiry</button>
    <button id="secrets">Scan secrets</button>
  </div>
</section>

<script>
const vscode = acquireVsCodeApi();
const commands = {
  fullScan: 'fullScan',
  scanUrl: 'scanUrl',
  scan: 'scan',
  discoverApi: 'discoverApi',
  analyzeSpec: 'analyzeSpec',
  generateInputs: 'generateInputs',
  analyzeDependencies: 'analyzeDependencies',
  runRuntimeTests: 'runRuntimeTests',
  reconcileSpec: 'reconcileSpec',
  cancelScan: 'cancelScan',
  google: 'vaultGoogleLogin',
  headerGoogle: 'vaultGoogleLogin',
  logout: 'vaultLogout',
  add: 'vaultAddKey',
  generateKey: 'vaultGenerateKey',
  manage: 'vaultManageKeys',
  expiry: 'vaultCheckExpiry',
  secrets: 'vaultScanSecrets'
};
Object.entries(commands).forEach(([id, command]) => {
  const el = document.getElementById(id);
  if (el) el.addEventListener('click', () => vscode.postMessage({ command }));
});
</script>
</body></html>`;
}
function activate(context) {
    const dashboard = new SentinelDashboard();
    const diagnostics = vscode.languages.createDiagnosticCollection('api-sentinel');
    context.subscriptions.push(vscode.window.registerWebviewViewProvider('apiSentinel.findings', dashboard), diagnostics);
    const getBackend = () => vscode.workspace.getConfiguration('apiSentinel').get('backendUrl') || 'http://localhost:8000';
    const vaultToken = () => context.secrets.get('apiSentinel.vaultToken');
    const syncVaultProfile = async () => {
        const token = await vaultToken();
        if (!token) {
            dashboard.setProfile(undefined);
            return;
        }
        try {
            const res = await fetch(`${getBackend()}/vault/auth/me`, { headers: { Authorization: `Bearer ${token}` } });
            if (res.ok) {
                const profile = (await res.json());
                if (profile.picture && /^https?:\/\//i.test(profile.picture)) {
                    try {
                        const imgRes = await fetch(profile.picture);
                        if (imgRes.ok) {
                            const mime = imgRes.headers.get('content-type') || 'image/jpeg';
                            const buf = Buffer.from(await imgRes.arrayBuffer());
                            profile.picture = `data:${mime};base64,${buf.toString('base64')}`;
                        }
                    }
                    catch {
                        // Fall back to direct URL if fetch fails
                    }
                }
                dashboard.setProfile(profile);
            }
            else if (res.status === 401) {
                await context.secrets.delete('apiSentinel.vaultToken');
                dashboard.setProfile(undefined);
            }
        }
        catch {
            // Keep existing state if backend is unreachable
        }
    };
    dashboard.setOnViewReady(() => {
        void syncVaultProfile();
    });
    void syncVaultProfile();
    const formatBackendError = (err, backendUrl) => {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('fetch failed') || msg.includes('ECONNREFUSED') || msg.includes('ENOTFOUND')) {
            return `Backend server is unreachable at ${backendUrl}. Start the server: python -m uvicorn backend.app.main:app --port 8000`;
        }
        return msg;
    };
    const updateDiagnosticsFromReport = (report) => {
        diagnostics.clear();
        const byFile = new Map();
        for (const consumer of report.frontend_impact ?? report.consumers ?? []) {
            if (consumer.file && consumer.line) {
                const line = Math.max(0, Number(consumer.line) - 1);
                let propSuffix = '';
                if (consumer.affected_property) {
                    if (consumer.property_status === 'removed') {
                        propSuffix = ` Removed property: ${consumer.affected_property}`;
                    }
                    else if (consumer.property_status === 'retained') {
                        propSuffix = ` Route changed (property retained: ${consumer.affected_property})`;
                    }
                    else {
                        propSuffix = ` Property: ${consumer.affected_property}`;
                    }
                }
                const message = `API-Sentinel: Consumer affected by API change (${consumer.method ? consumer.method + ' ' : ''}${consumer.route}).${propSuffix}`;
                const list = byFile.get(consumer.file) ?? [];
                list.push(new vscode.Diagnostic(new vscode.Range(line, 0, line, 500), message, vscode.DiagnosticSeverity.Warning));
                byFile.set(consumer.file, list);
            }
        }
        for (const [file, items] of byFile.entries()) {
            diagnostics.set(vscode.Uri.file(file), items);
        }
    };
    // 0. Scan Any URL
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.scanUrl', async () => {
        const url = await vscode.window.showInputBox({
            prompt: 'Enter an API endpoint URL or OpenAPI spec URL',
            placeHolder: 'https://jsonplaceholder.typicode.com/users'
        });
        if (!url)
            return;
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/api/full-scan`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    spec_url: url.trim(),
                    run_runtime_tests: true,
                    dry_run_runtime: false,
                    max_runtime_requests: 20
                })
            });
            if (!response.ok)
                throw new Error(await response.text());
            const report = (await response.json());
            updateDiagnosticsFromReport(report);
            dashboard.showReport(report);
            vscode.window.showInformationMessage(`API-Sentinel URL scan complete: ${report.summary.total_findings ?? report.findings.length} findings.`);
        }
        catch (error) {
            const msg = formatBackendError(error, backend);
            dashboard.showError(`URL scan failed: ${msg}`);
            vscode.window.showErrorMessage(`API-Sentinel: ${msg}`);
        }
    }));
    // 1. Scan Demo
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.scan', async () => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root) {
            vscode.window.showErrorMessage('API-Sentinel: Open the project folder first.');
            return;
        }
        const backend = getBackend();
        const oldSpec = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v1', 'openapi.json').fsPath;
        const newSpec = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v2', 'openapi.json').fsPath;
        const srcDir = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'frontend').fsPath;
        try {
            const response = await fetch(`${backend}/scan`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ old_spec: oldSpec, new_spec: newSpec, source_dir: srcDir })
            });
            if (!response.ok)
                throw new Error(await response.text());
            const report = (await response.json());
            updateDiagnosticsFromReport(report);
            dashboard.showReport(report);
            vscode.window.showInformationMessage(`API-Sentinel found ${report.findings.length} findings.`);
        }
        catch (error) {
            const msg = formatBackendError(error, backend);
            dashboard.showError(`Scan failed: ${msg}`);
            vscode.window.showErrorMessage(`API-Sentinel: ${msg}`);
        }
    }));
    // 2. Full Security Scan
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.fullScan', async () => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root) {
            vscode.window.showErrorMessage('API-Sentinel: Open a workspace folder first.');
            return;
        }
        const backend = getBackend();
        const oldSpec = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v1', 'openapi.json').fsPath;
        const newSpec = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v2', 'openapi.json').fsPath;
        const srcDir = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'frontend').fsPath;
        dashboard.showError('Executing 4-stage API security pipeline…');
        try {
            const response = await fetch(`${backend}/api/full-scan`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    old_spec_path: oldSpec,
                    new_spec_path: newSpec,
                    source_dir: srcDir,
                    run_runtime_tests: false
                })
            });
            if (!response.ok)
                throw new Error(await response.text());
            const report = (await response.json());
            updateDiagnosticsFromReport(report);
            dashboard.showReport(report);
            vscode.window.showInformationMessage(`Full security scan complete: ${report.summary.total_findings ?? report.findings.length} findings identified.`);
        }
        catch (error) {
            const msg = formatBackendError(error, backend);
            dashboard.showError(`Full scan failed: ${msg}`);
            vscode.window.showErrorMessage(`API-Sentinel: ${msg}`);
        }
    }));
    // 3. Discover API
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.discoverApi', async () => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root)
            return;
        const backend = getBackend();
        const specPath = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v1', 'openapi.json').fsPath;
        try {
            const res = await fetch(`${backend}/api/discover`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ spec_path: specPath })
            });
            if (!res.ok)
                throw new Error(await res.text());
            const data = (await res.json());
            const selected = await vscode.window.showQuickPick(data.endpoints.map(e => ({ label: `${e.method} ${e.path}`, description: e.summary || (e.security?.length ? '🔒 Auth' : 'Public') })), { placeHolder: `Discovered ${data.total_endpoints} API operations in ${specPath}` });
            if (selected) {
                vscode.window.showInformationMessage(`Selected endpoint: ${selected.label}`);
            }
        }
        catch (err) {
            vscode.window.showErrorMessage(`API Discovery failed: ${formatBackendError(err, backend)}`);
        }
    }));
    // 4. Analyze Specification
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.analyzeSpec', async () => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root)
            return;
        const backend = getBackend();
        const specPath = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v2', 'openapi.json').fsPath;
        try {
            const res = await fetch(`${backend}/api/analyze-spec`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ spec_path: specPath })
            });
            if (!res.ok)
                throw new Error(await res.text());
            const data = (await res.json());
            const pick = await vscode.window.showQuickPick(data.findings.map(f => ({ label: `[${f.severity}] ${f.title}`, description: `${f.method || ''} ${f.endpoint || ''}`, finding: f })), { placeHolder: `Specification Analysis: ${data.total_findings} findings` });
            if (pick) {
                vscode.window.showInformationMessage(`Remediation: ${pick.finding.remediation || pick.finding.description || ''}`);
            }
        }
        catch (err) {
            vscode.window.showErrorMessage(`Spec analysis failed: ${formatBackendError(err, backend)}`);
        }
    }));
    // 5. Generate Test Cases
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.generateInputs', async () => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root)
            return;
        const backend = getBackend();
        const specPath = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v1', 'openapi.json').fsPath;
        try {
            const res = await fetch(`${backend}/api/generate-inputs`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ spec_path: specPath, max_cases_per_endpoint: 10 })
            });
            if (!res.ok)
                throw new Error(await res.text());
            const data = (await res.json());
            vscode.window.showInformationMessage(`Generated ${data.total_test_cases} deterministic test inputs (baseline, boundary, and canaries).`);
        }
        catch (err) {
            vscode.window.showErrorMessage(`Input generation failed: ${formatBackendError(err, backend)}`);
        }
    }));
    // 6. Analyze Dependencies
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.analyzeDependencies', async () => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root)
            return;
        const backend = getBackend();
        const specPath = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v1', 'openapi.json').fsPath;
        try {
            const res = await fetch(`${backend}/api/dependencies`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ spec_path: specPath })
            });
            if (!res.ok)
                throw new Error(await res.text());
            const data = (await res.json());
            await vscode.window.showQuickPick(data.dependencies.map(d => ({
                label: `${d.source_operation} → ${d.target_operation}`,
                description: `Produces '${d.produced_value}' (confidence: ${Math.round(d.confidence_score * 100)}%)`,
                detail: d.reason
            })), { placeHolder: `${data.total_dependencies} Producer-Consumer Dependencies Identified` });
        }
        catch (err) {
            vscode.window.showErrorMessage(`Dependency analysis failed: ${formatBackendError(err, backend)}`);
        }
    }));
    // 7. Run Safe Runtime Tests (With confirmation modal)
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.runRuntimeTests', async () => {
        const confirm = await vscode.window.showWarningMessage('Run safe runtime test suite? Target execution is strictly restricted to authorized localhost and allowlisted endpoints.', { modal: true }, 'Run Safe Tests');
        if (confirm !== 'Run Safe Tests')
            return;
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root)
            return;
        const backend = getBackend();
        const targetUrl = await vscode.window.showInputBox({
            prompt: 'Enter authorized target base URL (e.g. http://localhost:8000)',
            value: 'http://localhost:8000'
        });
        if (!targetUrl)
            return;
        try {
            dashboard.showError('Executing safe runtime tests against authorized target…');
            const response = await fetch(`${backend}/api/full-scan`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    new_spec_path: vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v2', 'openapi.json').fsPath,
                    source_dir: vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'frontend').fsPath,
                    run_runtime_tests: true,
                    dry_run_runtime: false,
                    target_base_url: targetUrl,
                    max_runtime_requests: 25
                })
            });
            if (!response.ok)
                throw new Error(await response.text());
            const report = (await response.json());
            dashboard.showReport(report);
            vscode.window.showInformationMessage(`Runtime testing complete: ${report.summary.runtime_anomalies ?? 0} anomalies detected.`);
        }
        catch (err) {
            const msg = formatBackendError(err, backend);
            dashboard.showError(`Runtime testing error: ${msg}`);
            vscode.window.showErrorMessage(`API-Sentinel: ${msg}`);
        }
    }));
    // 8. Compare Specification With Runtime (Reconcile)
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.reconcileSpec', async () => {
        const backend = getBackend();
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root)
            return;
        try {
            const specPath = vscode.Uri.joinPath(vscode.Uri.file(root), 'demo-project', 'api-v2', 'openapi.json').fsPath;
            const res = await fetch(`${backend}/api/reconcile`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ spec_path: specPath, runtime_observations: [] })
            });
            if (!res.ok)
                throw new Error(await res.text());
            const data = (await res.json());
            vscode.window.showInformationMessage(`Specification vs Runtime: ${data.total_mismatches} mismatches recorded.`);
        }
        catch (err) {
            vscode.window.showErrorMessage(`Reconciliation failed: ${formatBackendError(err, backend)}`);
        }
    }));
    // 9. Cancel Active Scan
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.cancelScan', async () => {
        const backend = getBackend();
        try {
            await fetch(`${backend}/api/scan-cancel`, { method: 'POST' });
            vscode.window.showInformationMessage('Cancellation signal sent to active scan.');
        }
        catch (err) {
            vscode.window.showErrorMessage(`Cancellation failed: ${formatBackendError(err, backend)}`);
        }
    }));
    // Preserved Vault Commands
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultRegister', async () => {
        const username = await vscode.window.showInputBox({ prompt: 'Choose a vault username', ignoreFocusOut: true });
        const password = await vscode.window.showInputBox({ prompt: 'Choose a vault password (12+ characters)', password: true, ignoreFocusOut: true });
        if (!username || !password)
            return;
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/auth/register`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
            if (!response.ok) {
                const body = (await response.json().catch(() => ({ detail: 'Vault account creation failed.' })));
                vscode.window.showErrorMessage(`API-Sentinel: ${body.detail ?? 'Vault account creation failed.'}`);
                return;
            }
            vscode.window.showInformationMessage('Vault account created. Sign in to begin storing encrypted keys.');
        }
        catch (err) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(err, backend)}`);
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultLogin', async () => {
        const username = await vscode.window.showInputBox({ prompt: 'Vault username' });
        const password = await vscode.window.showInputBox({ prompt: 'Vault password', password: true });
        if (!username || !password)
            return;
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
            if (!response.ok) {
                vscode.window.showErrorMessage('API-Sentinel vault sign-in failed.');
                return;
            }
            await context.secrets.store('apiSentinel.vaultToken', (await response.json()).access_token);
            await syncVaultProfile();
            vscode.window.showInformationMessage('API-Sentinel vault unlocked.');
        }
        catch (err) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(err, backend)}`);
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultGoogleLogin', async () => {
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/auth/google/start`, { method: 'POST' });
            if (!response.ok)
                throw new Error((await response.json().catch(() => ({ detail: 'Google sign-in is unavailable.' }))).detail);
            const start = (await response.json());
            await vscode.env.openExternal(vscode.Uri.parse(start.authorization_url));
            vscode.window.showInformationMessage('Finish Google sign-in in your browser. Waiting for confirmation…');
            for (let attempt = 0; attempt < 45; attempt++) {
                await new Promise(resolve => setTimeout(resolve, 2000));
                const poll = await fetch(`${backend}/vault/auth/google/poll?state=${encodeURIComponent(start.state)}`);
                if (!poll.ok)
                    throw new Error('Google sign-in expired or was rejected.');
                const result = (await poll.json());
                if (result.status === 'pending')
                    continue;
                if (result.status === 'complete' && result.access_token) {
                    await context.secrets.store('apiSentinel.vaultToken', result.access_token);
                    await syncVaultProfile();
                    vscode.window.showInformationMessage('API-Sentinel vault unlocked with Google.');
                    return;
                }
                throw new Error(result.detail ?? 'Google sign-in failed.');
            }
            vscode.window.showWarningMessage('Google sign-in timed out. Please try again.');
        }
        catch (error) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(error, backend)}`);
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultLogout', async () => {
        const token = await vaultToken();
        if (token) {
            await fetch(`${getBackend()}/vault/auth/logout`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } }).catch(() => undefined);
        }
        await context.secrets.delete('apiSentinel.vaultToken');
        dashboard.setProfile(undefined);
        vscode.window.showInformationMessage('Signed out of API-Sentinel vault.');
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultCheckExpiry', async () => {
        try {
            const token = await vaultToken();
            if (!token)
                return;
            const backend = getBackend();
            const response = await fetch(`${backend}/vault/keys`, { headers: { Authorization: `Bearer ${token}` } });
            if (!response.ok)
                return;
            const keys = (await response.json());
            for (const key of keys.filter(item => item.status === 'EXPIRED' || item.status === 'EXPIRING SOON')) {
                const noticeId = `${key.id}:${key.status}:${key.expiry_date}`;
                if (context.globalState.get(noticeId))
                    continue;
                await context.globalState.update(noticeId, true);
                vscode.window.showWarningMessage(key.status === 'EXPIRED' ? `${key.provider} ${key.name} API key has expired.` : `${key.provider} ${key.name} API key is expiring soon.`);
            }
        }
        catch {
            // Silently ignore background check if backend server is unreachable
        }
    }));
    const extractApiError = async (response, fallback) => {
        try {
            const body = (await response.json());
            return body.detail || fallback;
        }
        catch {
            return fallback;
        }
    };
    const makeIdempotencyKey = () => typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `vscode-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
    const completeGoogleReauth = async (backend, token) => {
        const startResp = await fetch(`${backend}/vault/auth/google/reauth/start`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${token}` }
        });
        if (!startResp.ok) {
            throw new Error(await extractApiError(startResp, 'Google re-verification is unavailable.'));
        }
        const start = (await startResp.json());
        await vscode.env.openExternal(vscode.Uri.parse(start.authorization_url));
        vscode.window.showInformationMessage('Complete Google re-verification in your browser to reveal the key…');
        for (let attempt = 0; attempt < 45; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 2000));
            const poll = await fetch(`${backend}/vault/auth/google/poll?state=${encodeURIComponent(start.state)}`);
            if (!poll.ok)
                throw new Error(await extractApiError(poll, 'Google re-verification expired or failed.'));
            const result = (await poll.json());
            if (result.status === 'pending')
                continue;
            if (result.status === 'complete')
                return true;
            throw new Error(result.detail ?? 'Google re-verification failed.');
        }
        throw new Error('Google re-verification timed out.');
    };
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultAddKey', async () => {
        const token = await vaultToken();
        if (!token) {
            vscode.window.showWarningMessage('Sign in to the API-Sentinel vault first.');
            return;
        }
        const provider = await vscode.window.showInputBox({ prompt: 'Provider (e.g. GitHub)', ignoreFocusOut: true });
        const name = await vscode.window.showInputBox({ prompt: 'Key name (e.g. Production)', ignoreFocusOut: true });
        const api_key = await vscode.window.showInputBox({ prompt: 'API key secret', password: true, ignoreFocusOut: true });
        if (!provider || !name || !api_key)
            return;
        const environment = (await vscode.window.showQuickPick(['production', 'staging', 'development', 'testing'], { placeHolder: 'Select environment' })) || 'production';
        const expiry_date = await vscode.window.showInputBox({ prompt: 'Expiry date (YYYY-MM-DD, optional)', ignoreFocusOut: true });
        const scopes = await vscode.window.showInputBox({ prompt: 'Scopes/permissions (optional)', ignoreFocusOut: true });
        const description = await vscode.window.showInputBox({ prompt: 'Description (optional)', ignoreFocusOut: true });
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/keys/import`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${token}`,
                    'Idempotency-Key': makeIdempotencyKey()
                },
                body: JSON.stringify({
                    provider,
                    name,
                    api_key,
                    environment,
                    description: description || '',
                    expiry_date: expiry_date || null,
                    scopes: scopes || ''
                })
            });
            if (!response.ok) {
                if (response.status === 401) {
                    await context.secrets.delete('apiSentinel.vaultToken');
                    dashboard.setProfile(undefined);
                }
                vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(response, 'Could not securely store the API key.')}`);
                return;
            }
            vscode.window.showInformationMessage(`${provider} ${name} was encrypted and committed to the vault database.`);
        }
        catch (err) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(err, backend)}`);
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultGenerateKey', async () => {
        const token = await vaultToken();
        if (!token) {
            vscode.window.showWarningMessage('Sign in to the API-Sentinel vault first.');
            return;
        }
        const name = await vscode.window.showInputBox({ prompt: 'Internal API-Sentinel key name', ignoreFocusOut: true });
        if (!name)
            return;
        const environment = (await vscode.window.showQuickPick(['production', 'staging', 'development', 'testing'], { placeHolder: 'Select environment' })) || 'production';
        const expiry_date = await vscode.window.showInputBox({ prompt: 'Expiry date (YYYY-MM-DD, optional)', ignoreFocusOut: true });
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/keys/generate`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${token}`,
                    'Idempotency-Key': makeIdempotencyKey()
                },
                body: JSON.stringify({ provider: 'API-Sentinel', name, environment, expiry_date: expiry_date || null })
            });
            if (!response.ok) {
                vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(response, 'Could not generate internal API key.')}`);
                return;
            }
            const created = (await response.json());
            if (created.api_key) {
                await vscode.env.clipboard.writeText(created.api_key);
                vscode.window.showWarningMessage(`Generated internal key "${created.name}" saved to vault and copied to clipboard. Clear clipboard after saving.`);
            }
            else {
                vscode.window.showInformationMessage(`Internal key "${created.name}" saved to vault.`);
            }
        }
        catch (err) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(err, backend)}`);
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultManageKeys', async () => {
        const token = await vaultToken();
        if (!token) {
            vscode.window.showWarningMessage('Sign in to the API-Sentinel vault first.');
            return;
        }
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/keys`, { headers: { Authorization: `Bearer ${token}` } });
            if (!response.ok) {
                if (response.status === 401) {
                    await context.secrets.delete('apiSentinel.vaultToken');
                    dashboard.setProfile(undefined);
                }
                vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(response, 'Could not load vault keys.')}`);
                return;
            }
            const keys = (await response.json());
            if (!keys.length) {
                vscode.window.showInformationMessage('No API keys stored in the vault yet.');
                return;
            }
            const selected = await vscode.window.showQuickPick(keys.map(k => ({
                label: `${k.provider}: ${k.name}`,
                description: `${k.masked_identifier || k.masked_key} · ${k.environment || 'production'} · ${k.status}`,
                key: k
            })), { placeHolder: 'Select a masked API key to manage' });
            if (!selected)
                return;
            const options = selected.key.status === 'REVOKED'
                ? ['Edit metadata', 'Delete']
                : ['Reveal and copy', 'Edit metadata', 'Rotate', 'Revoke', 'Delete'];
            const action = await vscode.window.showQuickPick(options, { placeHolder: `${selected.key.provider} ${selected.key.name}` });
            if (!action)
                return;
            if (action === 'Edit metadata') {
                const name = await vscode.window.showInputBox({ prompt: 'Key name', value: selected.key.name, ignoreFocusOut: true });
                if (!name)
                    return;
                const description = await vscode.window.showInputBox({ prompt: 'Description', value: selected.key.description || '', ignoreFocusOut: true });
                const scopes = await vscode.window.showInputBox({ prompt: 'Scopes', value: selected.key.scopes || '', ignoreFocusOut: true });
                const expiry_date = await vscode.window.showInputBox({ prompt: 'Expiry date (YYYY-MM-DD, blank to clear)', value: selected.key.expiry_date || '', ignoreFocusOut: true });
                const patchResp = await fetch(`${backend}/vault/keys/${selected.key.id}`, {
                    method: 'PATCH',
                    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
                    body: JSON.stringify({ name, description: description ?? '', scopes: scopes ?? '', expiry_date: expiry_date || null })
                });
                if (!patchResp.ok) {
                    vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(patchResp, 'Could not update vault key.')}`);
                    return;
                }
                vscode.window.showInformationMessage('Vault key updated in database.');
                return;
            }
            if (action === 'Revoke') {
                const confirm = await vscode.window.showWarningMessage(`Revoke ${selected.key.name}? Revoked keys cannot be revealed or rotated.`, { modal: true }, 'Revoke');
                if (confirm !== 'Revoke')
                    return;
                const revResp = await fetch(`${backend}/vault/keys/${selected.key.id}/revoke`, {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${token}` }
                });
                if (!revResp.ok) {
                    vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(revResp, 'Could not revoke vault key.')}`);
                    return;
                }
                vscode.window.showInformationMessage('Vault key revoked.');
                return;
            }
            if (action === 'Rotate') {
                let payload = {};
                if (selected.key.key_origin !== 'generated') {
                    const replacement = await vscode.window.showInputBox({ prompt: `Enter replacement API key from ${selected.key.provider}`, password: true, ignoreFocusOut: true });
                    if (!replacement)
                        return;
                    payload = { api_key: replacement };
                }
                const rotResp = await fetch(`${backend}/vault/keys/${selected.key.id}/rotate`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
                    body: JSON.stringify(payload)
                });
                if (!rotResp.ok) {
                    vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(rotResp, 'Could not rotate vault key.')}`);
                    return;
                }
                const rotated = (await rotResp.json());
                if (rotated.api_key) {
                    await vscode.env.clipboard.writeText(rotated.api_key);
                    vscode.window.showWarningMessage(`Rotated "${rotated.name}" and copied new secret to clipboard.`);
                }
                else {
                    vscode.window.showInformationMessage(`Rotated "${rotated.name}" in vault database.`);
                }
                return;
            }
            if (action === 'Delete') {
                const confirm = await vscode.window.showWarningMessage(`Permanently delete ${selected.key.name}?`, { modal: true }, 'Delete');
                if (confirm !== 'Delete')
                    return;
                const delResp = await fetch(`${backend}/vault/keys/${selected.key.id}`, {
                    method: 'DELETE',
                    headers: { Authorization: `Bearer ${token}` }
                });
                if (!delResp.ok) {
                    vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(delResp, 'Could not delete vault key.')}`);
                    return;
                }
                vscode.window.showInformationMessage('Vault key permanently deleted.');
                return;
            }
            if (action === 'Reveal and copy') {
                const meResp = await fetch(`${backend}/vault/auth/me`, { headers: { Authorization: `Bearer ${token}` } });
                const profile = meResp.ok ? (await meResp.json()) : undefined;
                if (profile?.requires_google_reauth) {
                    await completeGoogleReauth(backend, token);
                }
                else {
                    const password = await vscode.window.showInputBox({ prompt: 'Re-enter vault password to reveal', password: true });
                    if (!password)
                        return;
                    const reauth = await fetch(`${backend}/vault/auth/reauth`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
                        body: JSON.stringify({ username: '', password })
                    });
                    if (!reauth.ok) {
                        vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(reauth, 'Re-authentication failed.')}`);
                        return;
                    }
                }
                const reveal = await fetch(`${backend}/vault/keys/${selected.key.id}/reveal`, {
                    method: 'POST',
                    headers: { Authorization: `Bearer ${token}` }
                });
                if (!reveal.ok) {
                    vscode.window.showErrorMessage(`API-Sentinel: ${await extractApiError(reveal, 'Could not reveal vault key.')}`);
                    return;
                }
                const val = (await reveal.json()).api_key;
                await vscode.env.clipboard.writeText(val);
                vscode.window.showWarningMessage('API key copied to clipboard. Clear it after use.');
            }
        }
        catch (err) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(err, backend)}`);
        }
    }));
    context.subscriptions.push(vscode.commands.registerCommand('apiSentinel.vaultScanSecrets', async () => {
        const token = await vaultToken();
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!token || !root) {
            vscode.window.showWarningMessage(!token ? 'Sign in to the API-Sentinel vault first.' : 'Open a workspace folder first.');
            return;
        }
        const backend = getBackend();
        try {
            const response = await fetch(`${backend}/vault/scan-project`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify({ source_dir: root }) });
            if (!response.ok) {
                vscode.window.showErrorMessage('Project secret scan failed.');
                return;
            }
            const findings = (await response.json()).findings;
            if (!findings.length) {
                vscode.window.showInformationMessage('No supported secret patterns found.');
                return;
            }
            const pick = await vscode.window.showQuickPick(findings.map(f => ({ label: 'Potential Secret Exposure', description: `${f.file}:${f.line} ${f.value}`, finding: f })), { placeHolder: `${findings.length} masked exposure finding(s)` });
            if (pick) {
                await vscode.window.showTextDocument(vscode.Uri.file(pick.finding.file), { selection: new vscode.Range(pick.finding.line - 1, 0, pick.finding.line - 1, 500) });
            }
        }
        catch (err) {
            vscode.window.showErrorMessage(`API-Sentinel: ${formatBackendError(err, backend)}`);
        }
    }));
    void vscode.commands.executeCommand('apiSentinel.vaultCheckExpiry');
}
function deactivate() { }
//# sourceMappingURL=extension.js.map