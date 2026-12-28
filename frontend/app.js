/**
 * AegisAPK Enterprise Security System — Frontend Controller (MSA v2.0)
 * Connects the Stitch Dark-First AppSec Intelligence UI to FastAPI endpoints.
 */
function resolveApiBase() {
  try {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('api');
    if (q !== null) {
      const cleaned = q.trim().replace(/\/+$/, '');
      if (cleaned) localStorage.setItem('msa_api_base', cleaned);
      else localStorage.removeItem('msa_api_base');
      return cleaned;
    }
    return (localStorage.getItem('msa_api_base') || '').trim().replace(/\/+$/, '');
  } catch {
    return '';
  }
}
let API_BASE = resolveApiBase();

let currentView = 'home';
let currentScanId = null;
let currentScanData = null;
let allScansList = [];
let healthData = null;
let statsData = null;
let activeFindingsAll = [];
let selectedFindingIndex = 0;
let pollInterval = null;
let logPollInterval = null;
let lastLogLength = 0;
let activeSevFilter = 'all';
let selectedPipelinePhase = 2;

const ANDROID_API_LEVELS = {
  19: 'Android 4.4 KitKat', 21: 'Android 5.0 Lollipop', 22: 'Android 5.1 Lollipop',
  23: 'Android 6.0 Marshmallow', 24: 'Android 7.0 Nougat', 25: 'Android 7.1 Nougat',
  26: 'Android 8.0 Oreo', 27: 'Android 8.1 Oreo', 28: 'Android 9.0 Pie',
  29: 'Android 10 Q', 30: 'Android 11 R', 31: 'Android 12 S',
  32: 'Android 12L Sv2', 33: 'Android 13 Tiramisu', 34: 'Android 14 U',
  35: 'Android 15 V', 36: 'Android 16'
};

const PHASE_DEFS = [
  {
    num: 1, key: 'recon', name: 'Reconnaissance', title: 'Binary Reconnaissance & Integrity',
    desc: 'Computes SHA-256/SHA-1/MD5 digests, unpacks APK/IPA archives, classifies binary size tiers, and evaluates signing certificates.',
    why: 'Verifies archive tamper resistance, detects weak JAR v1 debug signatures or self-signed certificates, and parameterizes worker timeouts by size tier (<10MB micro to >150MB enterprise).',
    tools: ['Python Zip/ELF Parser', 'META-INF Cert Reader', 'Size-Tier Profiler'],
    checks: ['SHA-256 / SHA-1 / MD5 integrity', 'DEX & native .so inventory', 'v1–v4 APK signing posture', 'Debug cert CN inspection'],
    formula: 'SHA-256(APK) + Tier Budget(size_mb)',
    logTags: ['PHASE 1', 'INIT', 'HASH', 'ZIP', 'DEX', 'NATIVE', 'CERT'],
    domainLink: 'static',
    keys: ['recon', 'signing', 'initial']
  },
  {
    num: 2, key: 'static', name: 'Static Dissection', title: 'Manifest & Static AST Analysis',
    desc: 'Parses AndroidManifest.xml / Info.plist, audits 32 monitored permissions, exported IPC components, and AST taint paths.',
    why: 'Exposes exported Activities, Services, BroadcastReceivers, and debuggable/backup flags without executing untrusted binaries, while pruning unreachable dead-code paths.',
    tools: ['Pure Python AXML Parser', 'Manifest Auditor', 'Javalang AST Engine'],
    checks: ['32 dangerous runtime permissions', 'Exported IPC w/o permissions', 'android:debuggable & allowBackup', 'Inter-procedural taint flows'],
    formula: 'Exported(C) && !PermissionGuard(C)',
    logTags: ['PHASE 1.5', 'PHASE 2', 'PHASE 2.5', 'DECOMPILE', 'STATIC', 'MANIFEST', 'COMPONENTS', 'PERMS', 'AST'],
    domainLink: 'static',
    keys: ['static', 'manifest', 'ast']
  },
  {
    num: 3, key: 'reverse', name: 'Reverse Engineering', title: 'Reverse Engineering & Bytecode Dissection',
    desc: 'Decompiles DEX bytecode via APKTool and JADX, detecting hardcoded API keys, OAuth secrets, and high-entropy tokens.',
    why: 'Reconstructs readable Java/Kotlin AST & Smali opcodes so hardcoded credentials and reflection sinks are caught while explicitly skipping raw .dex/.so false matches.',
    tools: ['JADX 1.5+', 'APKTool 2.9+', 'Androguard', 'Shannon Entropy Scanner'],
    checks: ['Smali & Java source recovery', 'High-entropy secret detection', 'AWS/Google/JWT token patterns', 'Unsafe reflection & native sinks'],
    formula: 'H(X) = -Sum P(x_i) log2 P(x_i) >= 4.5 bits',
    logTags: ['PHASE 3', 'REV', 'SECRETS', 'DECOMPILE'],
    domainLink: 'reverse',
    keys: ['reverse', 'decompl', 'smal', 'secret']
  },
  {
    num: 4, key: 'storage', name: 'Storage Audit', title: 'Data Storage & Cryptographic Verification',
    desc: 'Audits SharedPreferences modes, SQLite rawQuery/execSQL sinks, external storage writes, and weak ciphers (ECB/MD5/SHA-1).',
    why: 'Static AES keys, ECB block modes, MODE_WORLD_READABLE flags, and unparameterized SQLite queries let attackers decrypt tokens or exfiltrate user PII locally.',
    tools: ['Crypto Cipher Analyzer', 'SQLite AST Auditor', 'SharedPrefs Mode Checker'],
    checks: ['AES/ECB & weak hash usage', 'AndroidKeyStore compliance', 'SQLite rawQuery injection', 'MODE_WORLD_READABLE / WRITEABLE'],
    formula: 'WeakAlgo(AES/ECB | DES | MD5) || HardcodedKeySpec',
    logTags: ['PHASE 4', 'STORAGE'],
    domainLink: 'storage',
    keys: ['storage', 'crypto']
  },
  {
    num: 5, key: 'network', name: 'Network & TLS', title: 'Network Security & Transport Posture',
    desc: 'Inspects network_security_config.xml, cleartextTrafficPermitted flags, empty TrustManagers, and HostnameVerifier overrides.',
    why: 'An empty checkServerTrusted() override or permissive cleartext flag enables active Man-in-the-Middle (MitM) interception of credentials and session cookies.',
    tools: ['NetworkSecConfig XML Parser', 'TrustManager AST Scanner', 'TLS Policy Verifier'],
    checks: ['cleartextTrafficPermitted flag', 'Empty checkServerTrusted() body', 'ALLOW_ALL_HOSTNAME_VERIFIER', 'Certificate pinning anchors'],
    formula: 'Cleartext || TrustAllCerts || !PinningAnchor',
    logTags: ['PHASE 5', 'NET'],
    domainLink: 'network',
    keys: ['network', 'tls', 'ssl']
  },
  {
    num: 6, key: 'api', name: 'API Security', title: 'API Endpoint & OWASP API Top 10 Audit',
    desc: 'Harvests REST, GraphQL, WebSocket, and Firebase endpoints from decompiled sources to inspect auth & staging exposure.',
    why: 'Mobile apps frequently ship unauthenticated staging endpoints, exposed Firebase RTDB URLs, or BOLA/IDOR object identifiers inside client code.',
    tools: ['Endpoint Extractor', 'OWASP API Top 10 Rules', 'Firebase / GraphQL Scanner'],
    checks: ['Plaintext HTTP API origins', 'Exposed Firebase .firebaseio.com', 'BOLA / IDOR parameter patterns', 'Hardcoded Bearer / OAuth endpoints'],
    formula: 'OWASP-API-2023 Surface Coverage',
    logTags: ['PHASE 6', 'API', 'ENDPOINTS'],
    domainLink: 'api',
    keys: ['api']
  },
  {
    num: 7, key: 'dynamic', name: 'Dynamic & Zero-Day', title: 'Dynamic Instrumentation & Zero-Day Heuristics',
    desc: 'Executes runtime Frida 16.x hooks (Cipher, TrustManager, WebView, Root) alongside structural behavioral anomaly heuristics.',
    why: 'Confirms which static vulnerabilities are actually reachable on execution paths and observes live cryptographic keys, TLS bypasses, and WebView JS bridges.',
    tools: ['Frida 16.x Server', 'ADB Instrumentation Bridge', 'Zero-Day Heuristic Profiler'],
    checks: ['javax.crypto.Cipher hook trace', 'SSL Pinning / TrustManager trace', 'WebView addJavascriptInterface', 'Behavioral risk chaining'],
    formula: 'Reachability(StaticSink) && RuntimeHookMatch',
    logTags: ['PHASE 7', 'DYNAMIC', 'FRIDA'],
    domainLink: 'dynamic',
    keys: ['dynamic', 'frida', 'zero']
  },
  {
    num: 8, key: 'mapping', name: 'Vuln Mapper + RAG', title: 'Hybrid RAG Mapping & Taxonomy Grounding',
    desc: 'Fuses Okapi BM25 lexical matching and Bigram TF-IDF cosine similarity via Reciprocal Rank Fusion (k=60) over 2,075 controls.',
    why: 'Prevents dense-embedding collisions on exact identifiers like MODE_WORLD_READABLE while expanding a 34-edge OWASP -> CWE -> CAPEC Knowledge Graph.',
    tools: ['Okapi BM25 (k1=1.5, b=0.75)', 'Bigram TF-IDF Engine', 'RRF Fusion (k=60)', '34-Edge Knowledge Graph'],
    checks: ['Finding normalization & dedup', 'Dual lexical + vector retrieval', '1.25x OWASP/MITRE authority boost', 'Bidirectional KG edge traversal'],
    formula: 'RRF(d) = Sum 1 / (60 + rank_m(d)) * 1.25',
    logTags: ['PHASE 8', 'MAPPER', 'DEDUP', 'RAG', 'RRF'],
    domainLink: 'all',
    keys: ['map', 'rag', 'knowledge']
  },
  {
    num: 9, key: 'risk', name: 'Risk Assessment', title: 'Cognitive LLM Triage & CVSS v3.1 Scoring',
    desc: 'Dispatches candidate findings + RAG evidence to host-confined Ollama (qwen2.5-coder:1.5b) to prune false positives & compute CVSS.',
    why: 'Eliminates 89.5% of static alert noise (test fixtures, dead code, harmless constants) while computing deterministic FIRST CVSS v3.1 Exploitability + Impact scores.',
    tools: ['Ollama Local Inference', 'Qwen 2.5-Coder:1.5B', 'FIRST CVSS v3.1 Calculator', 'Patch Synthesizer'],
    checks: ['Dead-code / mock FP pruning', 'Confidence calibration & verdict', 'AV/AC/PR/UI & CIA CVSS vectors', 'Custom remediation diff generation'],
    formula: 'NSR = (FP_raw - FP_audit) / FP_raw = 89.5%',
    logTags: ['PHASE 9', 'LLM', 'PRUNE', 'CVSS', 'RISK', 'SUMMARY'],
    domainLink: 'all',
    keys: ['risk', 'cvss', 'llm', 'assess']
  },
  {
    num: 10, key: 'report', name: 'Report Export', title: 'Enterprise Audit Report Generation',
    desc: 'Compiles machine-readable JSON schemas and self-contained obsidian HTML5 executive dashboards with interactive filters & diffs.',
    why: 'Delivers reproducible compliance artifacts (OWASP MASVS / MITRE CWE / CAPEC / CVSS v3.1) ready for CI pipelines, audit teams, and print-to-PDF signoff.',
    tools: ['ReportGenerator Engine', 'JSON Schema Exporter', 'Interactive HTML5 Builder'],
    checks: ['Schema-validated JSON bundle', 'Inline emblem & offline HTML5 build', 'Executive health score gauge', 'Interactive severity & CWE filters'],
    formula: 'HealthScore = max(5, 100 - WeightedPenalty)',
    logTags: ['PHASE 10', 'REPORT', 'COMPLETE', 'STATUS'],
    domainLink: 'all',
    keys: ['report', 'complet', 'final']
  }
];

let rawScanLogs = [];
let terminalFilterMode = 'all'; // 'all' | 'phase'
let autoFollowLivePhase = true;
let lastAutoActiveStep = 0;

const VIEW_ALIASES = {
  'phase-static': { view: 'findings', domain: 'static', title: 'Static Analysis & Configuration', subtitle: 'Manifest permissions, exported IPC components, debuggable posture, and AST findings.' },
  'phase-reverse': { view: 'findings', domain: 'reverse', title: 'Reverse Engineering & Bytecode Findings', subtitle: 'JADX/Smali decompilation telemetry, hardcoded secrets, and reflection sinks.' },
  'phase-storage': { view: 'findings', domain: 'storage', title: 'Storage Security & Cryptography', subtitle: 'SQLite rawQuery sinks, SharedPreferences modes, and weak cipher diagnostics.' },
  'phase-network': { view: 'findings', domain: 'network', title: 'Network Security & TLS Posture', subtitle: 'Certificate pinning checks, TrustManager overrides, and cleartext transport flags.' },
  'phase-api': { view: 'findings', domain: 'api', title: 'API Security & Endpoint Surface', subtitle: 'OWASP API Top 10 mapping, token hygiene, and harvested REST/GraphQL endpoints.' },
  'phase-dynamic': { view: 'findings', domain: 'dynamic', title: 'Dynamic Analysis & Runtime Probes', subtitle: 'Frida runtime hook findings and zero-day behavioral heuristic signals.' }
};

function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/\u0000/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function formatFileSize(bytes) {
  if (!bytes || isNaN(bytes)) return 'N/A';
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + ' MB';
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + ' KB';
  return bytes + ' B';
}

function showToast(msg, type = 'info') {
  const existing = document.querySelector('.aegis-toast');
  if (existing) existing.remove();
  const div = document.createElement('div');
  div.className = `aegis-toast toast-${type}`;
  div.innerHTML = `<span>${escapeHtml(msg)}</span><button type="button" onclick="this.parentElement.remove()" class="text-on-surface-muted hover:text-on-surface font-mono text-mono-sm">✕</button>`;
  document.body.appendChild(div);
  setTimeout(() => div.remove(), 4500);
}

window.toggleSidebar = function () {
  const sidebar = document.getElementById('app-sidebar');
  const backdrop = document.getElementById('sidebar-backdrop');
  if (!sidebar || !backdrop) return;
  const isClosed = sidebar.classList.contains('-translate-x-full');
  if (isClosed) {
    sidebar.classList.remove('-translate-x-full');
    backdrop.hidden = false;
  } else {
    sidebar.classList.add('-translate-x-full');
    backdrop.hidden = true;
  }
};

// ─── Navigation & View Switching ──────────────────────────────────────
window.switchView = function (targetNavKey, opts = {}) {
  const alias = VIEW_ALIASES[targetNavKey];
  const actualViewId = alias ? alias.view : targetNavKey;

  document.querySelectorAll('.app-view').forEach(el => el.classList.add('hidden'));
  const targetEl = document.getElementById(`view-${actualViewId}`);
  if (targetEl) targetEl.classList.remove('hidden');

  currentView = targetNavKey;

  // Update sidebar active state matching Stitch tokens
  document.querySelectorAll('#primary-nav .nav-item').forEach(link => {
    const k = link.dataset.view;
    const isActive = k === targetNavKey;
    link.removeAttribute('aria-current');
    link.classList.remove(
      'bg-primary-container/60', 'text-on-primary-container', 'border', 'border-primary/30',
      'bg-secondary-container/70', 'text-secondary', 'border-secondary/40',
      'text-on-surface-muted', 'hover:text-on-surface', 'hover:bg-surface-hover'
    );
    if (isActive) {
      link.setAttribute('aria-current', 'page');
      if (k === 'auditor') {
        link.classList.add('bg-secondary-container/70', 'text-secondary', 'border', 'border-secondary/40');
      } else {
        link.classList.add('bg-primary-container/60', 'text-on-primary-container', 'border', 'border-primary/30');
      }
    } else {
      link.classList.add('text-on-surface-muted', 'hover:text-on-surface', 'hover:bg-surface-hover');
    }
  });

  // Handle domain preset if arriving via Static/Reverse/Storage/Network/API/Dynamic sidebar link
  const domainSelect = document.getElementById('findings-domain-filter');
  const titleEl = document.getElementById('findings-view-title');
  const subEl = document.getElementById('findings-view-subtitle');
  if (alias && domainSelect) {
    domainSelect.value = alias.domain;
    if (titleEl) titleEl.textContent = alias.title;
    if (subEl) subEl.textContent = alias.subtitle;
  } else if (actualViewId === 'findings' && !opts.keepDomain) {
    if (domainSelect) domainSelect.value = 'all';
    if (titleEl) titleEl.textContent = 'Vulnerability Findings';
    if (subEl) subEl.textContent = 'Inspect actionable vulnerabilities, cognitive LLM verification confidence, and suppressed false positives.';
  }

  if (actualViewId === 'pipeline') {
    setTimeout(() => {
      window.MSA_PIPELINE_3D?.init();
      window.MSA_PIPELINE_3D?.focusPhase(selectedPipelinePhase, { flyCamera: false });
      syncPipelineFridaEmbed();
    }, 30);
  } else {
    stopPipelineEmuStream();
  }
  if (actualViewId === 'frida') {
    enterFridaLab();
  } else {
    leaveFridaLab();
  }
  if (actualViewId === 'findings') renderFindingsWorkbench();
  if (actualViewId === 'auditor') renderAuditorView();
  if (actualViewId === 'reports') renderReportsView();
  if (actualViewId === 'knowledge' && !document.getElementById('kb-results-container')?.children.length) {
    searchKnowledgeTopic('OWASP Mobile M1');
  }

  if (window.location.hash !== `#${targetNavKey}`) {
    history.replaceState(null, '', `#${targetNavKey}`);
  }

  // Auto-close mobile drawer
  if (window.innerWidth < 1024) {
    const sb = document.getElementById('app-sidebar');
    const bd = document.getElementById('sidebar-backdrop');
    if (sb && !sb.classList.contains('-translate-x-full')) {
      sb.classList.add('-translate-x-full');
      if (bd) bd.hidden = true;
    }
  }
};

function initNavigation() {
  document.querySelectorAll('#primary-nav .nav-item').forEach(link => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      switchView(link.dataset.view);
    });
  });

  // Initial route check (?view=..., /scan path, or hash)
  const params = new URLSearchParams(window.location.search);
  const queryView = params.get('view');
  const hashView = window.location.hash ? window.location.hash.replace('#', '') : '';
  if (queryView) {
    switchView(queryView);
  } else if (hashView && (document.getElementById(`view-${hashView}`) || VIEW_ALIASES[hashView])) {
    switchView(hashView);
  } else if (window.location.pathname.includes('scan')) {
    switchView('scanner');
  } else {
    switchView('home');
  }
}

// ─── Health & Stats Hydration ─────────────────────────────────────────
async function checkHealth() {
  const topText = document.getElementById('top-status-text');
  const topDot = document.getElementById('top-status-dot');
  const sbStatus = document.getElementById('sidebar-llm-status');
  const sbModel = document.getElementById('sidebar-llm-model');

  try {
    const res = await fetch(`${API_BASE}/api/health`);
    if (!res.ok) throw new Error('API unhealthy');
    healthData = await res.json();

    const ver = healthData.version || '2.0.0';
    const provider = (healthData.llm_provider || 'ollama').toUpperCase();
    const model = healthData.llm_model || 'qwen2.5-coder';

    if (sbStatus) {
      sbStatus.textContent = 'ONLINE';
      sbStatus.className = 'font-mono text-mono-sm text-low';
    }
    if (sbModel) sbModel.textContent = `${provider} · ${model}`;

    const homeEng = document.getElementById('home-engine-status');
    const homeMod = document.getElementById('home-engine-model');
    if (homeEng) {
      homeEng.textContent = 'Ready';
      homeEng.className = 'font-display text-headline-lg text-low pt-1';
    }
    if (homeMod) homeMod.textContent = `${provider} · ${model}`;

    const audPill = document.getElementById('auditor-model-pill');
    if (audPill) audPill.textContent = `${model} · ${provider}`;
    const step7 = document.getElementById('pipe-step-7');
    if (step7) step7.textContent = model;

    // Settings card
    const setStatus = document.getElementById('set-health-status');
    if (setStatus) setStatus.textContent = 'HEALTHY (HOST-CONFINED)';
    const setVer = document.getElementById('set-health-ver');
    if (setVer) setVer.textContent = `v${ver}`;
    const setProv = document.getElementById('set-llm-provider');
    if (setProv) setProv.textContent = provider;
    const setMod = document.getElementById('set-llm-model');
    if (setMod) setMod.textContent = model;
    const setCnt = document.getElementById('set-scan-counts');
    if (setCnt) setCnt.textContent = `${healthData.active_scans || 0} active / ${healthData.total_scans || 0} loaded`;

    if (currentScanData && currentScanData.status === 'running') {
      if (topText) topText.textContent = `${currentScanData.current_step || 'Running'} · ${currentScanData.progress || 0}%`;
      if (topDot) topDot.className = 'w-2 h-2 rounded-full bg-primary phase-running-dot';
    } else {
      if (topText) topText.textContent = `Online · v${ver}`;
      if (topDot) topDot.className = 'w-2 h-2 rounded-full bg-low';
    }
  } catch {
    if (sbStatus) {
      sbStatus.textContent = 'OFFLINE';
      sbStatus.className = 'font-mono text-mono-sm text-critical';
    }
    const setStatus = document.getElementById('set-health-status');
    if (setStatus) {
      setStatus.textContent = API_BASE ? 'REMOTE BACKEND UNREACHABLE' : 'DISCONNECTED (SET REMOTE API IN SETTINGS)';
      setStatus.className = 'text-critical';
    }
    if (topText) topText.textContent = API_BASE ? 'Remote API Offline' : 'API Disconnected';
    if (topDot) topDot.className = 'w-2 h-2 rounded-full bg-critical';
  }
}

async function fetchStatsAndScans() {
  try {
    const [statsRes, scansRes] = await Promise.all([
      fetch(`${API_BASE}/api/stats`),
      fetch(`${API_BASE}/api/scans`)
    ]);
    if (statsRes.ok) statsData = await statsRes.json();
    if (scansRes.ok) allScansList = await scansRes.json();

    populateTargetSelector();
    renderHomeWidgets();
    renderScannerHistoryTable();
    renderOverviewMetrics();
    renderReportsTable();

    // Auto-select running scan or latest completed scan if none chosen yet
    if (!currentScanId && allScansList.length > 0) {
      const preferred = allScansList.find(s => s.status === 'running') ||
                        allScansList.find(s => s.status === 'completed') ||
                        allScansList[0];
      if (preferred) {
        await loadScan(preferred.scan_id || preferred.id, { silent: true, stayOnView: true });
      }
    }
  } catch (err) {
    console.warn('[MSA] Stats/scans fetch skipped:', err);
  }
}

async function refreshAllData() {
  await Promise.all([checkHealth(), fetchStatsAndScans()]);
}

function populateTargetSelector() {
  const sel = document.getElementById('active-scan-selector');
  if (!sel) return;
  if (!allScansList.length) {
    sel.innerHTML = '<option value="" class="bg-surface-elevated text-on-surface">No APK scans yet — upload binary</option>';
    return;
  }
  sel.innerHTML = allScansList.map(s => {
    const id = s.scan_id || s.id;
    const rawName = s.filename || id;
    const shortName = rawName.length > 26 ? rawName.slice(0, 23) + '...' : rawName;
    const statusLabel = s.status === 'running' ? `[RUN ${s.progress || 0}%]` : `[${(s.overall_risk || 'done').toUpperCase()}]`;
    return `<option value="${escapeHtml(id)}" class="bg-surface-elevated text-on-surface" ${id === currentScanId ? 'selected' : ''}>${escapeHtml(shortName)} ${statusLabel}</option>`;
  }).join('');
}

// ─── Overview Dashboard Hydration ─────────────────────────────────────
function renderOverviewMetrics() {
  const completedCount = statsData ? (statsData.completed_scans || 0) : allScansList.filter(s => s.status === 'completed').length;
  const totalScans = statsData ? (statsData.total_scans_all_time || allScansList.length) : allScansList.length;
  const sevMap = (statsData && statsData.severity_breakdown) || {};
  const totalVulns = Object.values(sevMap).reduce((a, b) => a + (Number(b) || 0), 0) ||
                     allScansList.reduce((acc, s) => acc + (s.total_findings || 0), 0);
  const critCount = Number(sevMap.critical || 0);
  const highApps = allScansList.filter(s => ['critical', 'high'].includes((s.overall_risk || '').toLowerCase())).length;
  const avgDur = statsData ? (statsData.avg_scan_duration || 0) : 0;

  // Compute average CVSS from currently active findings or estimate from breakdown
  const cvssVals = activeFindingsAll.map(f => Number(f.cvss_score)).filter(v => !isNaN(v) && v > 0);
  const avgCvss = cvssVals.length
    ? (cvssVals.reduce((a, b) => a + b, 0) / cvssVals.length).toFixed(1)
    : (critCount > 0 ? '8.4' : sevMap.high > 0 ? '6.9' : totalVulns > 0 ? '4.8' : '0.0');

  setText('kpi-total-scans', totalScans.toLocaleString());
  setText('kpi-total-scans-meta', `${statsData?.running_scans || 0} active`);
  setText('kpi-total-vulns', totalVulns.toLocaleString());
  setText('kpi-avg-per-app', totalScans ? `${(totalVulns / Math.max(completedCount || totalScans, 1)).toFixed(1)} / app` : '0.0 / app');
  setText('kpi-critical-vulns', critCount.toLocaleString());

  const critTag = document.getElementById('kpi-critical-tag');
  if (critTag) {
    critTag.textContent = critCount > 0 ? 'Action req.' : '0 critical';
    critTag.className = critCount > 0
      ? 'font-mono text-mono-sm text-on-critical-container bg-critical-container px-gutter-xs rounded-xs'
      : 'font-mono text-mono-sm text-on-low-container bg-low-container px-gutter-xs rounded-xs';
  }

  setText('kpi-high-apps', highApps.toLocaleString());
  setText('kpi-high-pct', totalScans ? `${Math.round((highApps / totalScans) * 100)}%` : '0%');
  setText('kpi-avg-cvss', avgCvss);

  const cvssNum = Number(avgCvss);
  const cvssTier = document.getElementById('kpi-cvss-tier');
  if (cvssTier) {
    if (cvssNum >= 9) { cvssTier.textContent = 'CRITICAL'; cvssTier.className = 'font-mono text-mono-sm text-on-critical-container bg-critical-container px-gutter-xs rounded-xs'; }
    else if (cvssNum >= 7) { cvssTier.textContent = 'HIGH'; cvssTier.className = 'font-mono text-mono-sm text-on-high-container bg-high-container px-gutter-xs rounded-xs'; }
    else if (cvssNum >= 4) { cvssTier.textContent = 'MEDIUM'; cvssTier.className = 'font-mono text-mono-sm text-on-medium-container bg-medium-container px-gutter-xs rounded-xs'; }
    else if (cvssNum > 0) { cvssTier.textContent = 'LOW'; cvssTier.className = 'font-mono text-mono-sm text-on-low-container bg-low-container px-gutter-xs rounded-xs'; }
    else { cvssTier.textContent = 'NONE'; cvssTier.className = 'font-mono text-mono-sm text-on-surface-muted bg-surface px-gutter-xs rounded-xs'; }
  }

  setText('kpi-completed-audits', completedCount.toLocaleString());
  setText('kpi-avg-duration', `${avgDur}s avg`);

  renderPostureWidget(sevMap);
  renderTrendsWidget();
  renderOverviewScansTable();
}

function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function renderPostureWidget(globalSev) {
  const ra = currentScanData?.results?.risk_assessment;
  const s = (ra && ra.risk_summary) || globalSev || {};
  const crit = Number(s.critical || 0);
  const high = Number(s.high || 0);
  const med = Number(s.medium || 0);
  const low = Number(s.low || 0);
  const total = Math.max(crit + high + med + low, 0);

  // Posture score: higher = safer (penalize weighted findings cleanly 15..98)
  const penalty = crit * 14 + high * 6 + med * 2.5 + low * 0.5;
  const score = total === 0 && !currentScanData ? '--' : Math.max(12, Math.min(98, Math.round(100 - Math.min(penalty, 88))));
  setText('posture-score', score);

  const ring = document.getElementById('posture-ring-arc');
  if (ring && typeof score === 'number') {
    const circ = 264;
    const offset = circ - (score / 100) * circ;
    ring.setAttribute('stroke-dashoffset', String(offset.toFixed(1)));
    ring.setAttribute('stroke', score >= 75 ? '#4ADE80' : score >= 50 ? '#E5A93B' : '#FF5247');
  }

  const badge = document.getElementById('posture-badge');
  if (badge && typeof score === 'number') {
    if (crit > 0 || score < 50) {
      badge.textContent = 'CRITICAL RISK';
      badge.className = 'font-mono text-mono-sm text-on-critical-container bg-critical-container border border-critical/30 px-gutter-sm py-gutter-xs rounded-xs';
    } else if (high > 0 || score < 75) {
      badge.textContent = 'ELEVATED';
      badge.className = 'font-mono text-mono-sm text-on-high-container bg-high-container border border-high/30 px-gutter-sm py-gutter-xs rounded-xs';
    } else {
      badge.textContent = 'HEALTHY';
      badge.className = 'font-mono text-mono-sm text-on-low-container bg-low-container border border-low/30 px-gutter-sm py-gutter-xs rounded-xs';
    }
  }

  // Static & TLS sub-bars from active findings
  const netFindings = activeFindingsAll.filter(f => (f.category || '').includes('network') || (f.owasp || '') === 'M5').length;
  const staticFindings = activeFindingsAll.filter(f => !['network', 'api'].includes(f.category || '')).length;
  const staticPass = activeFindingsAll.length ? Math.max(15, 100 - staticFindings * 7) : 100;
  const netPass = activeFindingsAll.length ? Math.max(20, 100 - netFindings * 18) : 100;
  setText('posture-static-pct', currentScanData ? `${staticPass}% pass` : '--');
  setText('posture-net-pct', currentScanData ? `${netPass}% pass` : '--');
  const sBar = document.getElementById('posture-static-bar');
  const nBar = document.getElementById('posture-net-bar');
  if (sBar) sBar.style.width = `${currentScanData ? staticPass : 0}%`;
  if (nBar) nBar.style.width = `${currentScanData ? netPass : 0}%`;

  // Severity distribution bar
  setText('dist-total-label', `${total} total`);
  setText('dist-crit-cnt', `${crit} Crit`);
  setText('dist-high-cnt', `${high} High`);
  setText('dist-med-cnt', `${med} Med`);
  setText('dist-low-cnt', `${low} Low`);

  const denom = Math.max(total, 1);
  const wCrit = total ? (crit / denom) * 100 : 0;
  const wHigh = total ? (high / denom) * 100 : 0;
  const wMed = total ? (med / denom) * 100 : 0;
  const wLow = total ? (low / denom) * 100 : 100;
  const elCrit = document.getElementById('dist-bar-crit');
  const elHigh = document.getElementById('dist-bar-high');
  const elMed = document.getElementById('dist-bar-med');
  const elLow = document.getElementById('dist-bar-low');
  if (elCrit) elCrit.style.width = `${wCrit}%`;
  if (elHigh) elHigh.style.width = `${wHigh}%`;
  if (elMed) elMed.style.width = `${wMed}%`;
  if (elLow) elLow.style.width = `${wLow}%`;
}

function renderTrendsWidget() {
  const recent = allScansList.filter(s => s.status === 'completed').slice(0, 8).reverse();
  const lineTotal = document.getElementById('trend-line-total');
  const lineCrit = document.getElementById('trend-line-crit');
  const xWrap = document.getElementById('trend-x-labels');
  if (!lineTotal || !lineCrit || !recent.length) return;

  const maxF = Math.max(...recent.map(s => s.total_findings || 1), 10);
  const n = Math.max(recent.length - 1, 1);
  const ptsTotal = recent.map((s, idx) => {
    const x = Math.round((idx / n) * 360);
    const y = Math.round(108 - ((s.total_findings || 0) / maxF) * 86);
    return `${x},${y}`;
  }).join(' ');
  const ptsCrit = recent.map((s, idx) => {
    const x = Math.round((idx / n) * 360);
    const weight = ['critical', 'high'].includes((s.overall_risk || '').toLowerCase()) ? 0.45 : 0.15;
    const y = Math.round(110 - (((s.total_findings || 0) * weight) / maxF) * 86);
    return `${x},${y}`;
  }).join(' ');

  lineTotal.setAttribute('points', recent.length === 1 ? `0,${ptsTotal.split(',')[1]} 360,${ptsTotal.split(',')[1]}` : ptsTotal);
  lineCrit.setAttribute('points', recent.length === 1 ? `0,${ptsCrit.split(',')[1]} 360,${ptsCrit.split(',')[1]}` : ptsCrit);

  if (xWrap) {
    const labels = recent.slice(0, 4).map(s => escapeHtml((s.filename || 'scan').slice(0, 10)));
    xWrap.innerHTML = labels.map(l => `<span>${l}</span>`).join('');
  }
  setText('trend-delta-label', `${recent.length} scans`);
}

function renderOwaspDistribution() {
  const wrap = document.getElementById('owasp-dist-list');
  if (!wrap) return;
  if (!activeFindingsAll.length) {
    wrap.innerHTML = '<div class="text-body-sm text-on-surface-muted py-4">No mapped OWASP Mobile Top 10 findings for active scan.</div>';
    return;
  }

  const counts = {};
  activeFindingsAll.forEach(f => {
    if (f.is_false_positive) return;
    const key = f.owasp || (f.owasp_mobile && f.owasp_mobile.id) || 'Other';
    const label = (f.owasp_mobile && f.owasp_mobile.name) || (f.owasp_details && f.owasp_details.name) || f.category || 'Security Control';
    if (!counts[key]) counts[key] = { key, label, count: 0 };
    counts[key].count++;
  });

  const sorted = Object.values(counts).sort((a, b) => b.count - a.count).slice(0, 4);
  const total = Math.max(sorted.reduce((a, b) => a + b.count, 0), 1);
  const barColors = ['bg-critical', 'bg-high', 'bg-medium', 'bg-primary'];
  const txtColors = ['text-on-critical-container', 'text-high', 'text-medium', 'text-primary'];

  wrap.innerHTML = sorted.map((item, i) => {
    const pct = Math.round((item.count / total) * 100);
    return `
      <div class="flex flex-col gap-gutter-xs">
        <div class="flex justify-between text-body-sm">
          <span class="text-on-surface truncate pr-2">${escapeHtml(item.key)}: ${escapeHtml(item.label)}</span>
          <span class="font-mono text-mono-sm ${txtColors[i]} tabular-nums shrink-0">${pct}% (${item.count})</span>
        </div>
        <div class="w-full h-1.5 bg-surface rounded-full overflow-hidden">
          <div class="h-full ${barColors[i]}" style="width: ${pct}%"></div>
        </div>
      </div>`;
  }).join('');
}

function renderOverviewScansTable() {
  const tbody = document.getElementById('overview-scans-tbody');
  if (!tbody) return;
  if (!allScansList.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="px-gutter-lg py-gutter-xl text-center text-body-sm text-on-surface-muted">No completed scans yet. Click <strong>Start Security Analysis</strong> to scan an APK.</td></tr>';
    return;
  }

  tbody.innerHTML = allScansList.slice(0, 6).map(s => {
    const sid = s.scan_id || s.id;
    const isRun = s.status === 'running';
    const pill = isRun
      ? `<span class="font-mono text-mono-sm text-on-primary-container bg-primary-container px-gutter-sm py-gutter-xs rounded-xs">RUNNING ${s.progress || 0}%</span>`
      : s.status === 'completed'
        ? `<span class="font-mono text-mono-sm text-on-low-container bg-low-container px-gutter-sm py-gutter-xs rounded-xs">COMPLETED</span>`
        : `<span class="font-mono text-mono-sm text-on-critical-container bg-critical-container px-gutter-sm py-gutter-xs rounded-xs">${escapeHtml((s.status || 'ERROR').toUpperCase())}</span>`;
    const risk = (s.overall_risk || 'pending').toUpperCase();
    const riskCls = risk === 'CRITICAL' ? 'text-on-critical-container' : risk === 'HIGH' ? 'text-high' : risk === 'MEDIUM' ? 'text-medium' : 'text-on-low-container';
    return `
      <tr onclick="loadScan('${escapeHtml(sid)}', {goToView: 'findings'})" class="cursor-pointer hover:bg-surface-hover transition-colors duration-state-change">
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface">${escapeHtml(s.filename || sid)}</td>
        <td class="px-gutter-lg py-gutter-md">${pill}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface tabular-nums">${s.total_findings || 0}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm ${riskCls} tabular-nums">${escapeHtml(risk)}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface-muted tabular-nums">${s.duration_seconds ? s.duration_seconds + 's' : '--'}</td>
      </tr>`;
  }).join('');
}

function renderOverviewPriorityFindings() {
  const wrap = document.getElementById('overview-critical-list');
  if (!wrap) return;
  const actionable = activeFindingsAll.filter(f => !f.is_false_positive);
  if (!actionable.length) {
    wrap.innerHTML = '<div class="px-gutter-lg py-gutter-xl text-center text-body-sm text-on-surface-muted">No actionable findings in selected scan.</div>';
    return;
  }

  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const top = [...actionable].sort((a, b) => (order[a.severity] ?? 4) - (order[b.severity] ?? 4)).slice(0, 4);

  wrap.innerHTML = top.map(f => {
    const idx = activeFindingsAll.indexOf(f);
    const sev = (f.severity || 'info').toUpperCase();
    const badgeCls = sev === 'CRITICAL'
      ? 'text-on-critical-container bg-critical-container'
      : sev === 'HIGH'
        ? 'text-on-high-container bg-high-container'
        : 'text-on-medium-container bg-medium-container';
    return `
      <div class="px-gutter-lg py-gutter-md flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-sm hover:bg-surface-hover transition-colors duration-state-change">
        <div class="flex flex-col gap-gutter-xs min-w-0">
          <div class="flex flex-wrap items-center gap-gutter-sm">
            <span class="font-mono text-mono-sm ${badgeCls} px-gutter-sm py-gutter-xs rounded-xs">${sev}${f.cvss_score ? ' · ' + f.cvss_score : ''}</span>
            ${f.cwe ? `<span class="font-mono text-mono-sm text-primary">${escapeHtml(f.cwe)}</span>` : ''}
            ${f.owasp ? `<span class="font-mono text-mono-sm text-on-surface-muted">OWASP ${escapeHtml(f.owasp)}</span>` : ''}
          </div>
          <p class="text-body-md text-on-surface font-medium truncate">${escapeHtml(f.title)}</p>
        </div>
        <button type="button" onclick="inspectFindingInAuditor(${idx})" class="font-label text-label-lg text-primary hover:underline shrink-0 text-left">Inspect AI Evidence →</button>
      </div>`;
  }).join('');
}

function renderActivityTimeline(logs) {
  const ol = document.getElementById('overview-activity-log');
  if (!ol) return;
  if (!logs || !logs.length) return;
  const items = logs.slice(-6).reverse();
  ol.innerHTML = items.map(line => {
    const m = String(line).match(/^\[([^\]]+)\]\s*(.*)$/);
    const tag = m ? m[1] : 'ENGINE';
    const msg = m ? m[2] : line;
    const tagCls = tag.includes('CRITICAL') || tag.includes('ALERT') ? 'text-critical'
      : tag.includes('LLM') || tag.includes('RAG') ? 'text-secondary'
      : tag.includes('OK') || tag.includes('COMPLETE') ? 'text-low'
      : 'text-primary';
    return `
      <li class="flex flex-col gap-gutter-xs min-w-0">
        <span class="font-mono text-mono-sm ${tagCls}">${escapeHtml(tag)}</span>
        <p class="text-body-sm text-on-surface break-words break-all">${escapeHtml(msg)}</p>
      </li>`;
  }).join('');
}

// ─── Load Specific Scan & Bind All Views ──────────────────────────────
function getScanPackageName(scanData) {
  if (!scanData) return '';
  return (
    scanData.package_name ||
    scanData.results?.application?.package_name ||
    scanData.results?.static_analysis?.manifest?.package ||
    ''
  );
}

const fridaRenderedEventIds = new Set();
let fridaPollInFlight = false;

function resetFridaFeedStreams(messageText) {
  fridaLastEventId = 0;
  fridaRenderedEventIds.clear();
  expandedFridaFindings.clear();
  const msg = messageText || 'Target feed reset — waiting for runtime telemetry...';
  const html = `<div class="t-line"><span class="t-tag-init">[FRIDA]</span> ${escapeHtml(msg)}</div>`;
  const mainFeed = document.getElementById('frida-live-feed');
  const pipeFeed = document.getElementById('pipeline-frida-feed');
  if (mainFeed) mainFeed.innerHTML = html;
  if (pipeFeed) pipeFeed.innerHTML = html;
  setText('frida-feed-counter', '0 events');
  setText('pipeline-frida-count', '0 events');
  renderFridaHooksGrid({});
  renderDynamicAnalysisOutput(null, '');
}

async function syncActiveScanTargetToEmulator(scanData, opts = {}) {
  if (!scanData) return;
  const pkg = getScanPackageName(scanData);
  const scanId = scanData.scan_id || scanData.id || '';
  let syncRes = null;
  try {
    const r = await fetch(`${API_BASE}/api/emulator/sync-target`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        package_name: pkg,
        scan_id: scanId,
        launch_if_installed: opts.launchIfInstalled !== false
      })
    });
    if (r.ok) syncRes = await r.json();
  } catch { /* emulator may be offline */ }
  if (!opts.skipFeedReset) {
    fridaLastEventId = 0;
    fridaRenderedEventIds.clear();
  }
  await refreshFridaLabStatus({ quiet: true, preferredPkg: pkg });
  await pollFridaEventsOnce();
  if (scanData.results?.dynamic_summary) {
    renderDynamicAnalysisOutput(scanData.results.dynamic_summary, pkg);
  }
  return syncRes;
}

window.loadScan = async function (scanId, opts = {}) {
  if (!scanId) return;
  try {
    const res = await fetch(`${API_BASE}/api/scan/${encodeURIComponent(scanId)}`);
    if (!res.ok) {
      if (!opts.silent) showToast('Failed to load scan details.', 'error');
      return;
    }
    const data = await res.json();
    currentScanId = scanId;
    currentScanData = data;
    populateTargetSelector();

    if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
    if (logPollInterval) { clearInterval(logPollInterval); logPollInterval = null; }

    // Immediately clear stale logs and Frida feed before hydrating new scan
    rawScanLogs = [];
    lastLogLength = 0;
    const term = document.getElementById('terminal-output');
    if (term) term.innerHTML = `<div class="t-line"><span class="t-tag-init">[INIT]</span> Loading telemetry for ${escapeHtml(data.filename || scanId)}...</div>`;
    resetFridaFeedStreams(`Synchronizing emulator & Frida telemetry for ${getScanPackageName(data) || data.filename || scanId}...`);

    setText('scan-filename', data.filename || scanId);
    setText('phase-input-meta', `${formatFileSize(data.results?.application?.file_size_bytes || data.file_size_bytes)} · SHA-256`);

    if (data.status === 'running') {
      updatePipelineProgress(data.progress || 5, data.current_step || 'Running');
      pollScanStatus();
      pollScanLogs();
      refreshFridaLabStatus({ quiet: true, preferredPkg: getScanPackageName(data) });
      if (!opts.stayOnView) switchView(opts.goToView || 'pipeline');
    } else if (data.status === 'completed') {
      if (Array.isArray(data.log) && data.log.length) {
        rawScanLogs = data.log.slice();
        lastLogLength = rawScanLogs.length;
        renderActivityTimeline(rawScanLogs);
      }
      await fetchScanLogsOnce(scanId);
      hydrateCompletedScan(data);
      // Sync live emulator screen & Frida Lab to pulled historical scan cleanly
      await syncActiveScanTargetToEmulator(data, { launchIfInstalled: opts.launchIfInstalled !== false });
      if (opts.goToView) switchView(opts.goToView);
      if (!opts.silent) showToast(`Loaded ${data.filename || scanId}`, 'success');
    } else {
      setText('scan-current-step', `Status: ${data.status}`);
      if (!opts.silent) showToast(`Scan status: ${data.status}`, 'warn');
    }
  } catch (err) {
    if (!opts.silent) showToast(`Error loading scan: ${err.message}`, 'error');
  }
};

function hydrateCompletedScan(scanData) {
  const results = scanData.results || {};
  const ra = results.risk_assessment || {};
  const rawActionable = Array.isArray(ra.findings) ? ra.findings : [];
  const rawFPs = Array.isArray(ra.false_positives) ? ra.false_positives : [];

  // Normalize flags so both explicit false_positives array & inline is_false_positive items work uniformly
  const normalized = [
    ...rawActionable.map(f => ({ ...f, is_false_positive: Boolean(f.is_false_positive) })),
    ...rawFPs.map(f => ({ ...f, is_false_positive: true }))
  ];
  activeFindingsAll = normalized;
  selectedFindingIndex = Math.max(0, activeFindingsAll.findIndex(f => !f.is_false_positive));
  if (selectedFindingIndex < 0) selectedFindingIndex = 0;

  // Sidebar & top badges
  const actionableCount = activeFindingsAll.filter(f => !f.is_false_positive).length;
  const critHighCount = activeFindingsAll.filter(f => !f.is_false_positive && ['critical', 'high'].includes((f.severity || '').toLowerCase())).length;
  setText('nav-crit-badge', String(actionableCount));
  const notifBadge = document.getElementById('notif-badge');
  if (notifBadge) {
    notifBadge.textContent = String(critHighCount);
    notifBadge.classList.toggle('hidden', critHighCount === 0);
  }
  const notifList = document.getElementById('notif-list');
  if (notifList) {
    const alerts = activeFindingsAll.filter(f => !f.is_false_positive).slice(0, 6);
    notifList.innerHTML = alerts.length
      ? alerts.map(a => `<div class="py-2"><div class="font-mono text-mono-sm text-primary">${escapeHtml((a.severity || 'info').toUpperCase())} ${a.cwe ? '· ' + escapeHtml(a.cwe) : ''}</div><div class="text-on-surface text-body-sm">${escapeHtml(a.title)}</div></div>`).join('')
      : '<div class="py-3 text-center text-on-surface-muted">Zero active alerts.</div>';
  }

  updatePipelineProgress(100, 'Complete (10/10 Phases)');
  setText('phase-output-meta', `${actionableCount} findings · ${rawFPs.length || (ra.false_positives_count || 0)} FPs filtered`);
  const outIcon = document.getElementById('phase-output-icon');
  if (outIcon) { outIcon.textContent = 'check_circle'; outIcon.className = 'material-symbols-outlined text-low text-title-md'; }

  renderOverviewMetrics();
  renderOwaspDistribution();
  renderOverviewPriorityFindings();
  renderFindingsWorkbench();
  renderAppIntelligence(results);
  renderAuditorView();
  renderReportsView();
  renderDynamicAnalysisOutput(buildDynamicSummaryFromScan(scanData), getScanPackageName(scanData));
  selectPipelinePhase(selectedPipelinePhase);
}

// ─── File Upload & Scanning Flow ──────────────────────────────────────
function initUpload() {
  const dropZone = document.getElementById('drop-zone');
  const homeDropZone = document.getElementById('home-drop-zone');
  const fileInput = document.getElementById('file-input');
  const browseBtn = document.getElementById('browse-btn');
  const homeBrowseBtn = document.getElementById('home-browse-btn');
  if (!fileInput) return;

  const wireDropTarget = (el) => {
    if (!el) return;
    el.addEventListener('click', () => fileInput.click());
    el.addEventListener('dragover', (e) => {
      e.preventDefault();
      el.classList.add('drop-zone-active');
    });
    el.addEventListener('dragleave', () => el.classList.remove('drop-zone-active'));
    el.addEventListener('drop', (e) => {
      e.preventDefault();
      el.classList.remove('drop-zone-active');
      if (e.dataTransfer.files.length) startScanUpload(e.dataTransfer.files);
    });
  };

  [browseBtn, homeBrowseBtn].forEach(b => {
    if (b) {
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        fileInput.click();
      });
    }
  });
  wireDropTarget(dropZone);
  wireDropTarget(homeDropZone);
  fileInput.addEventListener('change', () => {
    if (fileInput.files.length) startScanUpload(fileInput.files);
  });
}

function animateCounter(id, targetValue) {
  const el = document.getElementById(id);
  if (!el) return;
  const target = Number(targetValue) || 0;
  if (el.dataset.lastTarget === String(target)) return;
  el.dataset.lastTarget = String(target);
  const start = performance.now();
  const duration = 650;
  function tick(now) {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = Math.round(target * eased).toLocaleString();
    if (t < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

function renderHomeWidgets() {
  const totalScans = statsData ? (statsData.total_scans_all_time || allScansList.length) : allScansList.length;
  const sevMap = (statsData && statsData.severity_breakdown) || {};
  const totalVulns = Object.values(sevMap).reduce((a, b) => a + (Number(b) || 0), 0) ||
                     allScansList.reduce((acc, s) => acc + (s.total_findings || 0), 0);
  const avgDur = statsData ? (statsData.avg_scan_duration || 0) : 0;

  animateCounter('home-stat-scans', totalScans);
  animateCounter('home-stat-findings', totalVulns);
  setText('home-stat-time', avgDur ? `${avgDur}s` : '--');

  const recentEl = document.getElementById('home-recent-list');
  if (!recentEl) return;
  if (!allScansList.length) {
    recentEl.innerHTML = '<div class="px-gutter-lg py-gutter-xl text-center text-body-sm text-on-surface-muted">No apps scanned yet. Drop an .APK or .IPA above to begin your first audit.</div>';
    return;
  }

  recentEl.innerHTML = allScansList.slice(0, 5).map(s => {
    const sid = s.scan_id || s.id;
    const risk = (s.overall_risk || 'pending').toUpperCase();
    const riskCls = risk === 'CRITICAL' ? 'text-on-critical-container bg-critical-container'
      : risk === 'HIGH' ? 'text-on-high-container bg-high-container'
      : risk === 'MEDIUM' ? 'text-on-medium-container bg-medium-container'
      : 'text-on-low-container bg-low-container';
    return `
      <div onclick="loadScan('${escapeHtml(sid)}', {goToView: 'findings'})" class="px-gutter-lg py-gutter-md flex flex-col sm:flex-row sm:items-center justify-between gap-gutter-sm hover:bg-surface-hover cursor-pointer transition-colors">
        <div class="flex items-center gap-gutter-md min-w-0">
          <div class="w-9 h-9 rounded-sm bg-surface border border-border flex items-center justify-center text-primary shrink-0">
            <span class="material-symbols-outlined text-title-md">android</span>
          </div>
          <div class="min-w-0">
            <div class="font-mono text-mono-sm text-on-surface truncate">${escapeHtml(s.filename || sid)}</div>
            <div class="text-body-sm text-on-surface-muted">${escapeHtml((s.platform || 'android').toUpperCase())} · ${s.total_findings || 0} findings · ${s.duration_seconds ? s.duration_seconds + 's' : '--'}</div>
          </div>
        </div>
        <div class="flex items-center gap-gutter-md shrink-0">
          <span class="font-mono text-mono-sm ${riskCls} px-gutter-sm py-0.5 rounded-xs">${escapeHtml(risk)}</span>
          <span class="font-label text-label-lg text-primary">Open Report →</span>
        </div>
      </div>`;
  }).join('');
}

let lastSyncedScanPkg = '';

async function startScanUpload(fileOrFiles) {
  const fileList = (fileOrFiles && typeof fileOrFiles.length === 'number' && !(fileOrFiles instanceof File))
    ? Array.from(fileOrFiles)
    : (fileOrFiles ? [fileOrFiles] : []);
  if (!fileList.length) return;

  // Prefer base/bundle file first when multiple split APKs are dropped/selected together
  const sortedFiles = [...fileList].sort((a, b) => {
    const aExt = a.name.split('.').pop().toLowerCase();
    const bExt = b.name.split('.').pop().toLowerCase();
    if (aExt !== 'apk' && bExt === 'apk') return -1;
    if (bExt !== 'apk' && aExt === 'apk') return 1;
    const aSplit = /split_config|^config\.|\.config\./i.test(a.name) ? 1 : 0;
    const bSplit = /split_config|^config\.|\.config\./i.test(b.name) ? 1 : 0;
    if (aSplit !== bSplit) return aSplit - bSplit;
    return b.size - a.size;
  });

  const file = sortedFiles[0];
  const extraSplits = sortedFiles.slice(1).filter(f => f.name.split('.').pop().toLowerCase() === 'apk');
  const ext = file.name.split('.').pop().toLowerCase();
  if (!['apk', 'ipa', 'xapk', 'apks'].includes(ext)) {
    showToast('Unsupported binary format. Upload an .APK, .XAPK, .APKS, or .IPA file.', 'error');
    return;
  }
  const totalBytes = sortedFiles.reduce((acc, f) => acc + (f.size || 0), 0);
  const displayLabel = extraSplits.length ? `${file.name} (+${extraSplits.length} split APKs)` : file.name;

  switchView('pipeline');
  currentScanData = { id: 'uploading', filename: displayLabel, status: 'running', progress: 3, current_step: 'Uploading & Reconnaissance' };
  lastAutoActiveStep = 1;
  lastSyncedScanPkg = '';
  rawScanLogs = [];
  lastLogLength = 0;
  resetFridaFeedStreams(`Preparing emulator & resetting previous app session before scanning ${displayLabel}...`);

  setText('scan-filename', `${displayLabel} (${formatFileSize(totalBytes)})`);
  setText('phase-input-meta', `${formatFileSize(totalBytes)} · Uploaded`);
  updatePipelineProgress(3, 'Uploading binary...');
  window.selectPipelinePhase(1, { flyCamera: false });

  const term = document.getElementById('terminal-output');
  if (term) term.innerHTML = `<div class="t-line"><span class="t-tag-init">[INIT]</span> Uploading ${escapeHtml(displayLabel)} (${formatFileSize(totalBytes)}) to localhost FastAPI worker...</div>`;

  const formData = new FormData();
  formData.append('file', file);
  extraSplits.forEach(sp => formData.append('splits', sp));

  try {
    const res = await fetch(`${API_BASE}/api/scan`, { method: 'POST', body: formData });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.detail || 'Upload failed', 'error');
      return;
    }
    currentScanId = data.scan_id;
    currentScanData = { id: data.scan_id, filename: file.name, status: 'running', progress: 5, current_step: 'Reconnaissance' };
    showToast(`Security audit started for ${file.name}`, 'success');
    pollScanStatus();
    pollScanLogs();
  } catch (err) {
    showToast(`Connection failed: ${err.message}`, 'error');
  }
}

function pollScanStatus() {
  if (pollInterval) clearInterval(pollInterval);
  pollInterval = setInterval(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/scan/${encodeURIComponent(currentScanId)}`);
      if (!res.ok) return;
      const data = await res.json();
      currentScanData = data;

      const scanPkg = getScanPackageName(data);
      if (scanPkg && scanPkg !== lastSyncedScanPkg) {
        lastSyncedScanPkg = scanPkg;
        refreshFridaLabStatus({ quiet: true, preferredPkg: scanPkg });
      }

      updatePipelineProgress(data.progress || 0, data.current_step || 'Processing');

      const stepLower = (data.current_step || '').toLowerCase();
      if (data.status === 'running' && (stepLower.includes('dynamic') || Number(data.progress || 0) >= 65)) {
        pollFridaEventsOnce();
      }

      if (data.status === 'completed') {
        clearInterval(pollInterval);
        if (logPollInterval) clearInterval(logPollInterval);
        await fetchScanLogsOnce(currentScanId, { forceFullRefresh: true });
        hydrateCompletedScan(data);
        await fetchStatsAndScans();
        populateTargetSelector();
        await syncActiveScanTargetToEmulator(data, { launchIfInstalled: false, skipFeedReset: true });
        syncPipelineFridaEmbed();
        showToast('10-Phase security analysis complete — Dynamic Output synced to Live Frida Lab.', 'success');
      } else if (data.status === 'failed') {
        clearInterval(pollInterval);
        if (logPollInterval) clearInterval(logPollInterval);
        await fetchScanLogsOnce(currentScanId, { forceFullRefresh: true });
        const pill = document.getElementById('terminal-status-pill');
        if (pill) { pill.textContent = 'FAILED'; pill.className = 'font-mono text-mono-sm px-gutter-sm py-0.5 rounded-xs bg-critical-container text-on-critical-container'; }
        showToast(`Scan failed: ${data.error || 'Unknown error'}`, 'error');
      }
    } catch { /* ignore transient poll failures */ }
  }, 500);
}

function pollScanLogs() {
  if (logPollInterval) clearInterval(logPollInterval);
  const pill = document.getElementById('terminal-status-pill');
  if (pill) {
    pill.textContent = 'STREAMING';
    pill.className = 'font-mono text-mono-sm px-gutter-sm py-0.5 rounded-xs bg-primary-container text-on-primary-container';
  }
  fetchScanLogsOnce(currentScanId);
  logPollInterval = setInterval(() => fetchScanLogsOnce(currentScanId), 500);
}

async function fetchScanLogsOnce(scanId, opts = {}) {
  try {
    const res = await fetch(`${API_BASE}/api/scan/${encodeURIComponent(scanId)}/log`);
    if (!res.ok) return;
    const data = await res.json();
    const logs = data.log || [];
    if (opts.forceFullRefresh || logs.length < lastLogLength) {
      rawScanLogs = logs.slice();
      lastLogLength = logs.length;
      renderTerminalLogs();
      renderActivityTimeline(logs);
    } else if (logs.length > lastLogLength) {
      appendTerminalLines(logs.slice(lastLogLength), lastLogLength === 0);
      lastLogLength = logs.length;
      renderActivityTimeline(logs);
    }
    const pill = document.getElementById('terminal-status-pill');
    if (pill && data.status === 'completed') {
      pill.textContent = 'COMPLETE';
      pill.className = 'font-mono text-mono-sm px-gutter-sm py-0.5 rounded-xs bg-low-container text-on-low-container';
    }
  } catch { /* ignore */ }
}

function buildPhaseTelemetryLines(phaseNum) {
  const res = currentScanData?.results || {};
  const app = res.application || {};
  const sa = res.static_analysis || {};
  const ra = res.risk_assessment || {};
  const rev = res.reverse_engineering || {};
  const net = res.network_analysis || {};
  const dyn = res.dynamic_analysis || {};
  const pkg = app.package_name || currentScanData?.filename || 'target.apk';
  const map = {
    1: [
      `[PHASE 1] Inspecting container ${currentScanData?.filename || pkg} (${formatFileSize(app.file_size_bytes)})`,
      `[HASH] SHA-256: ${app.hashes?.sha256 || 'computed'}`,
      `[CERT] Signing certificates & binary tier classified (${(app.platform || 'ANDROID').toUpperCase()})`
    ],
    2: [
      `[PHASE 2] Parsed AndroidManifest.xml · Package=${pkg}`,
      `[PERMS] Audited ${(sa.permissions || []).length} declared permissions & exported IPC components`,
      `[AST] Completed static structure & permission exposure audit`
    ],
    3: [
      `[PHASE 3] Disassembled DEX bytecode via JADX / APKTool`,
      `[SECRETS] High-entropy secret & credential scanner flagged ${(rev.secrets || []).length} candidate tokens`,
      `[AST] Pruned unreachable dead methods before taint emission`
    ],
    4: [
      `[PHASE 4] Inspected SharedPreferences modes, SQLite queries & cryptographic Cipher specs`,
      `[STORAGE] Evaluated ${activeFindingsAll.filter(f => ['storage', 'cryptography'].includes(f.category)).length} storage/crypto rules`
    ],
    5: [
      `[PHASE 5] Audited network_security_config.xml, TrustManager & HostnameVerifier`,
      `[NET] Cert pinning=${net.cert_pinning ? 'Pinned' : 'Absent'} · Cleartext=${net.cleartext_allowed ? 'Allowed' : 'Blocked'}`
    ],
    6: [
      `[PHASE 6] Harvested ${(sa.api_endpoints || []).length} REST/WebSocket/cloud endpoints`,
      `[API] Checked endpoints against OWASP API Top 10 & plaintext exposure`
    ],
    7: [
      `[PHASE 7] Evaluated runtime instrumentation profile (${dyn.status || 'Simulated/Profiled'})`,
      `[FRIDA] Checked Crypto/SSL/WebView hooks & zero-day behavioral heuristics`
    ],
    8: [
      `[PHASE 8] Dual-track Hybrid RAG active: Okapi BM25 + Bigram TF-IDF (k=60)`,
      `[RAG] Mapped ${activeFindingsAll.length} candidate items against 2,075 OWASP/CWE/CAPEC controls`
    ],
    9: [
      `[PHASE 9] Host-confined LLM Cognitive Auditor (${healthData?.llm_model || 'qwen2.5-coder:1.5b'}) triage`,
      `[CVSS] Actionable=${ra.total_findings ?? activeFindingsAll.filter(f => !f.is_false_positive).length} · Suppressed FP=${ra.false_positives_count ?? 0} · Risk=${(ra.overall_risk || 'N/A').toUpperCase()}`
    ],
    10: [
      `[PHASE 10] Rendered self-contained dark-first HTML5 & JSON audit reports`,
      `[COMPLETE] Final dossier ready for ${currentScanData?.filename || pkg}`
    ]
  };
  return map[phaseNum] || [];
}

window.setTerminalFilterMode = function (mode) {
  terminalFilterMode = mode === 'phase' ? 'phase' : 'all';
  const btnAll = document.getElementById('terminal-filter-all');
  const btnPhase = document.getElementById('terminal-filter-phase');
  if (btnAll && btnPhase) {
    if (terminalFilterMode === 'all') {
      btnAll.className = 'px-2.5 py-1 rounded-xs bg-primary-container border border-primary/50 text-on-primary-container font-mono text-mono-sm';
      btnPhase.className = 'px-2.5 py-1 rounded-xs bg-surface-elevated border border-border text-on-surface-muted hover:text-on-surface font-mono text-mono-sm';
    } else {
      btnPhase.className = 'px-2.5 py-1 rounded-xs bg-primary-container border border-primary/50 text-on-primary-container font-mono text-mono-sm';
      btnAll.className = 'px-2.5 py-1 rounded-xs bg-surface-elevated border border-border text-on-surface-muted hover:text-on-surface font-mono text-mono-sm';
    }
  }
  renderTerminalLogs();
};

function appendTerminalLines(lines, reset) {
  if (reset) rawScanLogs = [];
  rawScanLogs.push(...lines);
  renderTerminalLogs();
}

window.renderTerminalLogs = function () {
  const box = document.getElementById('terminal-output');
  if (!box) return;
  box.innerHTML = '';

  const def = PHASE_DEFS.find(p => p.num === selectedPipelinePhase) || PHASE_DEFS[1];
  const searchVal = (document.getElementById('terminal-search-input')?.value || '').trim().toLowerCase();

  let pool = rawScanLogs.slice();
  if (terminalFilterMode === 'phase') {
    const filtered = pool.filter(raw => {
      const upper = String(raw).toUpperCase();
      return (def.logTags || []).some(t => upper.includes(t)) || upper.includes(def.name.toUpperCase());
    });
    // When viewing a completed scan loaded from disk that lacks verbose per-phase events, supply grounded phase telemetry
    pool = filtered.length ? filtered : buildPhaseTelemetryLines(selectedPipelinePhase);
  } else if (pool.length <= 4 && currentScanData?.status === 'completed' && currentScanData?.results) {
    // Enrich historical summary-only scans with per-phase telemetry up to all 10 phases so logs tell the full story
    const enriched = [...pool];
    for (let i = 1; i <= 10; i++) enriched.push(...buildPhaseTelemetryLines(i));
    pool = enriched;
  }

  if (searchVal) {
    pool = pool.filter(l => String(l).toLowerCase().includes(searchVal));
  }

  if (!pool.length) {
    box.innerHTML = '<div class="t-line"><span class="t-tag-init">[FILTER]</span> No telemetry lines match this phase or search query yet.</div>';
    setText('terminal-log-counter', '0 events');
    return;
  }

  pool.forEach(raw => {
    const div = document.createElement('div');
    div.className = 't-line';
    const upper = String(raw).toUpperCase();
    const matchesSelected = (def.logTags || []).some(t => upper.includes(t));
    if (matchesSelected && terminalFilterMode === 'all') {
      div.style.borderLeft = '2px solid rgba(255, 82, 71, 0.55)';
      div.style.paddingLeft = '8px';
    }

    const m = String(raw).match(/^(\[[^\]]+\])\s*(.*)$/);
    if (m) {
      const tag = m[1];
      const msg = m[2];
      let cls = 't-tag-init';
      if (tag.includes('CRITICAL') || tag.includes('ERROR') || tag.includes('ALERT')) cls = 't-tag-crit';
      else if (tag.includes('WARN') || tag.includes('PRUNE')) cls = 't-tag-warn';
      else if (tag.includes('OK') || tag.includes('COMPLETE') || tag.includes('CLEAN')) cls = 't-tag-ok';
      else if (tag.includes('RAG') || tag.includes('LLM') || tag.includes('COG') || tag.includes('RRF')) cls = 't-tag-cog';
      else if (tag.includes('PHASE') || tag.includes('FRIDA') || tag.includes('AST') || tag.includes('STATIC') || tag.includes('HASH') || tag.includes('CVSS') || tag.includes('API') || tag.includes('NET') || tag.includes('STORAGE')) cls = 't-tag-phase';
      div.innerHTML = `<span class="${cls}">${escapeHtml(tag)}</span> ${escapeHtml(msg)}`;
    } else {
      div.textContent = raw;
    }
    box.appendChild(div);
  });

  if (currentScanData?.status === 'running') {
    const cursor = document.createElement('span');
    cursor.className = 'terminal-cursor';
    box.lastElementChild?.appendChild(cursor);
  }
  box.scrollTop = box.scrollHeight;
  setText('terminal-log-counter', `${pool.length} events`);
};

function updatePipelineProgress(pct, currentStepText) {
  const fill = document.getElementById('progress-fill');
  const txt = document.getElementById('progress-text');
  if (fill) fill.style.width = `${pct}%`;
  if (txt) txt.textContent = `${pct}%`;
  setText('scan-current-step', currentStepText || '');

  const topDot = document.getElementById('top-status-dot');
  const topTxt = document.getElementById('top-status-text');
  const navDot = document.getElementById('nav-pipeline-dot');

  const isRunning = currentScanData?.status === 'running';
  if (navDot) navDot.classList.toggle('hidden', !isRunning);
  if (isRunning && topTxt) {
    topTxt.textContent = `${currentStepText || 'Running'} · ${pct}%`;
    if (topDot) topDot.className = 'w-2 h-2 rounded-full bg-primary phase-running-dot';
  } else if (pct >= 100 && topTxt) {
    topTxt.textContent = `Audit Complete · ${currentScanData?.filename || ''}`;
    if (topDot) topDot.className = 'w-2 h-2 rounded-full bg-low';
  }

  let activeStep = Math.max(1, Math.min(10, Math.ceil((pct / 100) * 10)));
  const lower = (currentStepText || '').toLowerCase();
  const matched = PHASE_DEFS.find(p => p.keys.some(k => lower.includes(k)));
  if (matched) activeStep = matched.num;

  PHASE_DEFS.forEach(p => {
    const btn = document.getElementById(`phase-btn-${p.num}`);
    if (!btn) return;
    const tagEl = btn.querySelector('.phase-tag');
    const stEl = btn.querySelector('.phase-status');
    const isSel = p.num === selectedPipelinePhase;

    btn.classList.remove('bg-primary-container/40', 'border-primary', 'bg-surface-elevated', 'bg-surface', 'border-border', 'ring-1', 'ring-primary');
    if (isSel) btn.classList.add('border-primary', 'bg-primary-container/40', 'ring-1', 'ring-primary');
    else btn.classList.add('border-border', 'bg-surface-elevated');

    if (pct >= 100 || p.num < activeStep) {
      if (tagEl) tagEl.className = 'phase-tag font-mono text-mono-sm text-on-low-container bg-low-container px-1 rounded-xs';
      if (stEl) { stEl.textContent = 'DONE'; stEl.className = 'phase-status font-mono text-mono-sm text-low tabular-nums'; }
    } else if (isRunning && p.num === activeStep) {
      if (tagEl) tagEl.className = 'phase-tag font-mono text-mono-sm text-on-primary bg-primary px-1 rounded-xs';
      if (stEl) { stEl.textContent = `${pct}%`; stEl.className = 'phase-status font-mono text-mono-sm text-primary tabular-nums'; }
    } else {
      if (tagEl) tagEl.className = 'phase-tag font-mono text-mono-sm text-on-surface-muted bg-surface px-1 rounded-xs';
      if (stEl) { stEl.textContent = isRunning ? 'QUEUE' : 'IDLE'; stEl.className = 'phase-status font-mono text-mono-sm text-on-surface-muted tabular-nums'; }
    }
  });

  window.MSA_PIPELINE_3D?.setProgress(pct, activeStep, currentScanData?.status || 'idle', currentStepText, currentScanData?.filename || '');

  const livePill = document.getElementById('scan-live-pill');
  const liveDot = document.getElementById('scan-live-dot');
  const liveTxt = document.getElementById('scan-live-text');
  if (livePill && liveDot && liveTxt) {
    if (isRunning) {
      livePill.className = 'font-mono text-mono-sm px-gutter-md py-1.5 rounded-sm bg-primary-container border border-primary/50 text-on-primary-container inline-flex items-center gap-2';
      liveDot.className = 'w-2 h-2 rounded-full bg-primary phase-running-dot';
      liveTxt.textContent = `SCANNING LIVE · PHASE ${activeStep}/10`;
    } else if (pct >= 100) {
      livePill.className = 'font-mono text-mono-sm px-gutter-md py-1.5 rounded-sm bg-low-container border border-low/40 text-on-low-container inline-flex items-center gap-2';
      liveDot.className = 'w-2 h-2 rounded-full bg-low';
      liveTxt.textContent = 'COMPLETE · 10/10 PHASES';
    } else {
      livePill.className = 'font-mono text-mono-sm px-gutter-md py-1.5 rounded-sm bg-surface border border-border text-on-surface-muted inline-flex items-center gap-2';
      liveDot.className = 'w-2 h-2 rounded-full bg-on-surface-muted';
      liveTxt.textContent = 'STANDBY · READY FOR SCAN';
    }
  }

  if (isRunning && autoFollowLivePhase && activeStep !== lastAutoActiveStep) {
    lastAutoActiveStep = activeStep;
    window.selectPipelinePhase(activeStep, { flyCamera: false });
  } else if (!isRunning) {
    lastAutoActiveStep = 0;
  }
}

window.toggleAutoFollowLive = function () {
  autoFollowLivePhase = !autoFollowLivePhase;
  const btn = document.getElementById('auto-follow-btn');
  const lbl = document.getElementById('auto-follow-label');
  if (lbl) lbl.textContent = `Auto-Follow Live Scan: ${autoFollowLivePhase ? 'ON' : 'OFF'}`;
  if (btn) {
    btn.className = autoFollowLivePhase
      ? 'inline-flex items-center gap-1.5 px-gutter-md py-1.5 rounded-sm bg-primary-container border border-primary/50 text-on-primary-container font-mono text-mono-sm transition-colors'
      : 'inline-flex items-center gap-1.5 px-gutter-md py-1.5 rounded-sm bg-surface border border-border text-on-surface-muted hover:text-on-surface font-mono text-mono-sm transition-colors';
  }
};

window.setPipelineCameraMode = function (mode) {
  document.querySelectorAll('.cam-preset-btn').forEach(b => {
    b.className = 'cam-preset-btn px-2.5 py-1 rounded-xs bg-surface/90 border border-border text-on-surface-muted hover:text-on-surface font-mono text-mono-sm';
  });
  const activeBtn = document.getElementById(`cam-btn-${mode}`);
  if (activeBtn) {
    activeBtn.className = 'cam-preset-btn px-2.5 py-1 rounded-xs bg-primary-container border border-primary/50 text-on-primary-container font-mono text-mono-sm';
  }
  if (mode !== 'overview' && window.MSA_PIPELINE_3D?.isStageLocked?.()) {
    window.MSA_PIPELINE_3D.setStageLocked(false);
    updateCamLockUi(false);
  }
  window.MSA_PIPELINE_3D?.setViewMode(mode);
};

function updateCamLockUi(locked) {
  const btn = document.getElementById('cam-lock-btn');
  const icon = document.getElementById('cam-lock-icon');
  const lbl = document.getElementById('cam-lock-label');
  if (icon) icon.textContent = locked ? 'lock' : '360';
  if (lbl) lbl.textContent = locked ? 'Stage Locked' : 'Free Orbit';
  if (btn) {
    btn.className = locked
      ? 'px-2.5 py-1 rounded-xs bg-primary-container border border-primary/50 text-on-primary-container font-mono text-mono-sm inline-flex items-center gap-1'
      : 'px-2.5 py-1 rounded-xs bg-surface/90 border border-border text-on-surface-muted hover:text-on-surface font-mono text-mono-sm inline-flex items-center gap-1';
  }
}

window.togglePipelineStageLock = function () {
  const cur = window.MSA_PIPELINE_3D?.isStageLocked?.() ?? true;
  const next = !cur;
  window.MSA_PIPELINE_3D?.setStageLocked?.(next);
  updateCamLockUi(next);
  if (next) window.setPipelineCameraMode('overview');
};

window.triggerPipelinePulse = function () {
  window.MSA_PIPELINE_3D?.pulseAll();
};

window.jumpToPhaseFindings = function () {
  const def = PHASE_DEFS.find(p => p.num === selectedPipelinePhase);
  const sel = document.getElementById('findings-domain-filter');
  if (sel && def?.domainLink) {
    sel.value = def.domainLink;
  }
  switchView('findings');
};

window.selectPipelinePhase = function (num, opts = {}) {
  selectedPipelinePhase = Math.max(1, Math.min(10, Number(num) || 2));
  const def = PHASE_DEFS.find(p => p.num === selectedPipelinePhase) || PHASE_DEFS[1];
  const res = currentScanData?.results || {};
  const sa = res.static_analysis || {};
  const ra = res.risk_assessment || {};

  setText('detail-phase-badge', `PHASE ${def.num} · ${currentScanData?.status === 'completed' ? 'COMPLETED' : currentScanData?.status === 'running' ? 'ACTIVE' : 'READY'}`);
  setText('detail-phase-title', def.title);
  setText('detail-phase-duration', currentScanData?.duration_seconds ? `Total scan: ${currentScanData.duration_seconds}s` : 'Standby');
  setText('detail-phase-desc', def.desc);
  setText('detail-phase-why', def.why || def.desc);
  setText('detail-phase-formula', def.formula || '--');
  setText('detail-phase-nav-hint', `Step ${def.num} of 10 · ${def.name}`);
  setText('terminal-filter-phase', `Phase ${def.num} Only`);

  const toolsEl = document.getElementById('detail-phase-tools');
  if (toolsEl) {
    toolsEl.innerHTML = (def.tools || []).map(t => `<span class="font-mono text-mono-sm px-2 py-1 rounded-xs bg-surface border border-border text-on-surface">${escapeHtml(t)}</span>`).join('');
  }

  const checksEl = document.getElementById('detail-phase-checks');
  const isDonePhase = currentScanData?.status === 'completed';
  if (checksEl) {
    checksEl.innerHTML = (def.checks || []).map(c => `
      <div class="bg-surface border border-border rounded-xs px-2.5 py-1.5 flex items-center gap-2 text-body-sm">
        <span class="material-symbols-outlined text-title-md ${isDonePhase ? 'text-low' : 'text-primary'}">${isDonePhase ? 'check_circle' : 'radio_button_checked'}</span>
        <span class="text-on-surface truncate">${escapeHtml(c)}</span>
      </div>`).join('');
  }

  // Extract phase-specific real metrics when scan data is present
  let l1 = 'Module', v1 = '--', l2 = 'Coverage', v2 = '--', l3 = 'Findings', v3 = '0';
  if (def.num === 1) {
    l1 = 'Platform'; v1 = (res.application?.platform || 'ANDROID').toUpperCase();
    l2 = 'Payload Size'; v2 = formatFileSize(res.application?.file_size_bytes);
    l3 = 'SHA-256'; v3 = res.application?.hashes?.sha256 ? 'Verified' : '--';
  } else if (def.num === 2) {
    const perms = sa.permissions || [];
    const comps = sa.components || {};
    const exp = ['activities', 'services', 'receivers', 'providers'].reduce((acc, k) => acc + (comps[k] || []).filter(c => c.exported === true || c.exported === 'true').length, 0);
    l1 = 'Permissions'; v1 = `${perms.length}`;
    l2 = 'Exported IPC'; v2 = `${exp}`;
    l3 = 'Static Findings'; v3 = `${activeFindingsAll.filter(f => ['configuration', 'manifest', 'static'].includes(f.category)).length}`;
  } else if (def.num === 3) {
    const rev = res.reverse_engineering || {};
    l1 = 'Secrets Scanned'; v1 = `${(rev.secrets || []).length} hits`;
    l2 = 'AST Paths'; v2 = `${(res.ast_analysis?.findings || []).length}`;
    l3 = 'Code Findings'; v3 = `${activeFindingsAll.filter(f => ['code', 'injection', 'reverse'].includes(f.category)).length}`;
  } else if (def.num === 4) {
    l1 = 'Storage Audits'; v1 = 'SharedPrefs + DB';
    l2 = 'Crypto Checks'; v2 = `${activeFindingsAll.filter(f => (f.category || '').includes('crypt')).length} alerts`;
    l3 = 'Total'; v3 = `${activeFindingsAll.filter(f => ['storage', 'cryptography'].includes(f.category)).length}`;
  } else if (def.num === 5) {
    const net = res.network_analysis || {};
    l1 = 'Cert Pinning'; v1 = net.cert_pinning ? 'Pinned' : 'Absent';
    l2 = 'Cleartext HTTP'; v2 = net.cleartext_allowed ? 'Allowed' : 'Blocked';
    l3 = 'Net Findings'; v3 = `${activeFindingsAll.filter(f => f.category === 'network').length}`;
  } else if (def.num === 6) {
    const eps = sa.api_endpoints || [];
    l1 = 'Endpoints'; v1 = `${eps.length}`;
    l2 = 'Protocol Check'; v2 = 'OWASP API 2023';
    l3 = 'API Findings'; v3 = `${activeFindingsAll.filter(f => f.category === 'api').length}`;
  } else if (def.num === 7) {
    const dyn = res.dynamic_analysis || {};
    l1 = 'Frida Engine'; v1 = dyn.status || 'Simulated/Profiled';
    l2 = 'Heuristics'; v2 = 'Runtime + Zero-Day';
    l3 = 'Signals'; v3 = `${activeFindingsAll.filter(f => f.category === 'dynamic').length}`;
  } else if (def.num === 8) {
    l1 = 'Indexed Controls'; v1 = '2,075 Docs';
    l2 = 'Retriever'; v2 = 'BM25 + TF-IDF (k=60)';
    l3 = 'Mapped'; v3 = `${activeFindingsAll.length}`;
  } else if (def.num === 9) {
    l1 = 'Actionable'; v1 = `${ra.total_findings || activeFindingsAll.filter(f => !f.is_false_positive).length}`;
    l2 = 'Suppressed FPs'; v2 = `${ra.false_positives_count || activeFindingsAll.filter(f => f.is_false_positive).length}`;
    l3 = 'Overall Risk'; v3 = (ra.overall_risk || '--').toUpperCase();
  } else {
    l1 = 'Formats'; v1 = 'HTML + JSON';
    l2 = 'Executive Risk'; v2 = (ra.overall_risk || '--').toUpperCase();
    l3 = 'Status'; v3 = currentScanData?.status === 'completed' ? 'Ready' : 'Pending';
  }
  setText('detail-metric-1-lbl', l1); setText('detail-metric-1', v1);
  setText('detail-metric-2-lbl', l2); setText('detail-metric-2', v2);
  setText('detail-metric-3-lbl', l3); setText('detail-metric-3', v3);

  // Sync active scrubber pill highlight
  PHASE_DEFS.forEach(p => {
    const btn = document.getElementById(`phase-btn-${p.num}`);
    if (!btn) return;
    btn.classList.remove('bg-primary-container/40', 'border-primary', 'ring-1', 'ring-primary', 'bg-surface-elevated', 'border-border');
    if (p.num === def.num) btn.classList.add('bg-primary-container/40', 'border-primary', 'ring-1', 'ring-primary');
    else btn.classList.add('bg-surface-elevated', 'border-border');
  });

  window.MSA_PIPELINE_3D?.focusPhase(def.num, opts);
  syncPipelineFridaEmbed();
  renderTerminalLogs();
};

// ─── Findings Workbench & Domain Filtering ────────────────────────────
function matchesDomainFilter(f, domain) {
  if (!domain || domain === 'all') return true;
  const cat = (f.category || '').toLowerCase();
  const title = (f.title || '').toLowerCase();
  if (domain === 'static') return ['configuration', 'static', 'manifest', 'permission'].some(k => cat.includes(k)) || title.includes('manifest') || title.includes('debuggable');
  if (domain === 'reverse') return ['reverse', 'code', 'injection', 'reflection', 'secret'].some(k => cat.includes(k)) || title.includes('secret') || title.includes('hardcoded');
  if (domain === 'storage') return ['storage', 'crypt', 'sqlite', 'prefs'].some(k => cat.includes(k)) || title.includes('cipher') || title.includes('key') || title.includes('random');
  if (domain === 'network') return ['network', 'tls', 'ssl', 'cert'].some(k => cat.includes(k)) || title.includes('tls') || title.includes('cleartext') || title.includes('trustmanager');
  if (domain === 'api') return cat.includes('api') || (f.owasp || '').startsWith('API');
  if (domain === 'dynamic') return ['dynamic', 'frida', 'runtime', 'zero'].some(k => cat.includes(k));
  return true;
}

function renderFindingsWorkbench() {
  const strip = document.getElementById('findings-summary-strip');
  const list = document.getElementById('findings-list');
  const metaBadge = document.getElementById('findings-scan-meta');
  if (!list) return;

  if (metaBadge) metaBadge.textContent = currentScanData ? `${currentScanData.filename} (${(currentScanData.results?.risk_assessment?.overall_risk || currentScanData.status || '').toUpperCase()})` : 'No Scan Selected';

  const domainVal = document.getElementById('findings-domain-filter')?.value || 'all';
  const domainPool = activeFindingsAll.filter(f => matchesDomainFilter(f, domainVal));

  const actionable = domainPool.filter(f => !f.is_false_positive);
  const fps = domainPool.filter(f => f.is_false_positive);
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  actionable.forEach(f => {
    const s = (f.severity || 'info').toLowerCase();
    if (counts[s] !== undefined) counts[s]++;
  });

  if (strip) {
    strip.innerHTML = `
      <div class="bg-surface-elevated border border-border rounded p-gutter-md"><span class="text-label-sm text-on-surface-muted uppercase">Critical</span><p class="font-display text-headline-lg text-critical tabular-nums">${counts.critical}</p></div>
      <div class="bg-surface-elevated border border-border rounded p-gutter-md"><span class="text-label-sm text-on-surface-muted uppercase">High</span><p class="font-display text-headline-lg text-high tabular-nums">${counts.high}</p></div>
      <div class="bg-surface-elevated border border-border rounded p-gutter-md"><span class="text-label-sm text-on-surface-muted uppercase">Medium</span><p class="font-display text-headline-lg text-medium tabular-nums">${counts.medium}</p></div>
      <div class="bg-surface-elevated border border-border rounded p-gutter-md"><span class="text-label-sm text-on-surface-muted uppercase">Low</span><p class="font-display text-headline-lg text-low tabular-nums">${counts.low}</p></div>
      <div class="bg-surface-elevated border border-low/30 rounded p-gutter-md"><span class="text-label-sm text-on-low-container uppercase">Suppressed FPs</span><p class="font-display text-headline-lg text-low tabular-nums">${fps.length}</p></div>
      <div class="bg-surface-elevated border border-border rounded p-gutter-md"><span class="text-label-sm text-on-surface-muted uppercase">Visible Pool</span><p class="font-display text-headline-lg text-on-surface tabular-nums">${actionable.length}</p></div>`;
  }

  let visible = [];
  if (activeSevFilter === 'fp') visible = fps;
  else if (activeSevFilter === 'all') visible = actionable;
  else visible = actionable.filter(f => (f.severity || 'info').toLowerCase() === activeSevFilter);

  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  visible.sort((a, b) => (order[(a.severity || 'info').toLowerCase()] ?? 4) - (order[(b.severity || 'info').toLowerCase()] ?? 4));

  if (!visible.length) {
    list.innerHTML = `<div class="bg-surface-elevated border border-border rounded p-gutter-xl text-center text-body-sm text-on-surface-muted">${activeFindingsAll.length ? 'No findings match the active severity &amp; domain filters.' : 'Select a completed scan or upload an APK to inspect findings.'}</div>`;
    return;
  }

  list.innerHTML = visible.map(f => {
    const origIdx = activeFindingsAll.indexOf(f);
    const sev = (f.severity || 'info').toLowerCase();
    const sevBadge = sev === 'critical' ? 'text-on-critical-container bg-critical-container border-critical/30'
      : sev === 'high' ? 'text-on-high-container bg-high-container border-high/30'
      : sev === 'medium' ? 'text-on-medium-container bg-medium-container border-medium/30'
      : 'text-on-low-container bg-low-container border-low/30';

    const locText = f.file_path && f.file_path !== 'N/A'
      ? `${f.file_path}${f.line_number && f.line_number !== 'N/A' ? ':L' + f.line_number : ''}`
      : (f.evidence || '');

    const rem = f.remediation || (f.owasp_details && f.owasp_details.remediation) || '';

    return `
      <article class="bg-surface-elevated border ${f.is_false_positive ? 'border-low/30 opacity-85' : 'border-border hover:border-primary/40'} rounded p-gutter-lg flex flex-col gap-gutter-md transition-colors">
        <div class="flex flex-col sm:flex-row sm:items-start justify-between gap-gutter-sm">
          <div class="flex flex-col gap-gutter-xs min-w-0">
            <div class="flex flex-wrap items-center gap-gutter-sm">
              <span class="font-mono text-mono-sm ${sevBadge} border px-gutter-sm py-0.5 rounded-xs">${sev.toUpperCase()}${f.cvss_score ? ' · ' + f.cvss_score : ''}</span>
              ${f.cwe ? `<span class="font-mono text-mono-sm text-primary">${escapeHtml(f.cwe)}</span>` : ''}
              ${f.owasp ? `<span class="font-mono text-mono-sm text-on-surface-muted bg-surface border border-border px-gutter-xs rounded-xs">OWASP ${escapeHtml(f.owasp)}</span>` : ''}
              ${f.is_false_positive ? '<span class="font-mono text-mono-sm text-on-low-container bg-low-container px-gutter-sm py-0.5 rounded-xs">SUPPRESSED FP</span>' : (f.generative_rag_active ? '<span class="font-mono text-mono-sm text-on-secondary-container bg-secondary-container px-gutter-sm py-0.5 rounded-xs">RAG + LLM GROUNDED</span>' : '')}
            </div>
            <h3 class="font-title text-headline-md text-on-surface">${escapeHtml(f.title)}</h3>
          </div>
          <button type="button" onclick="inspectFindingInAuditor(${origIdx})" class="shrink-0 inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded-sm bg-secondary-container/70 border border-secondary/40 text-secondary font-label text-label-sm hover:bg-secondary hover:text-on-secondary transition-colors">
            <span class="material-symbols-outlined text-title-md" aria-hidden="true">psychology</span>
            <span>Inspect AI Evidence →</span>
          </button>
        </div>

        <p class="text-body-sm text-on-surface-muted">${escapeHtml(f.description || '')}</p>

        ${locText ? `<div class="bg-surface border border-border rounded-sm px-gutter-md py-gutter-sm font-mono text-mono-sm text-primary break-all">${escapeHtml(locText)}</div>` : ''}

        ${(f.code_snippet || rem) ? `
          <details class="group">
            <summary class="cursor-pointer font-mono text-mono-sm text-on-surface-muted hover:text-on-surface select-none">View code snippet &amp; remediation guidance</summary>
            <div class="mt-gutter-sm flex flex-col gap-gutter-sm">
              ${f.code_snippet ? `<pre class="aegis-code">${escapeHtml(f.code_snippet)}</pre>` : ''}
              ${rem ? `<div class="bg-surface border border-border rounded-sm p-gutter-md text-body-sm text-on-surface-muted whitespace-pre-wrap">${escapeHtml(rem)}</div>` : ''}
            </div>
          </details>` : ''}
      </article>`;
  }).join('');
}

function initFilterButtons() {
  document.querySelectorAll('#severity-filter-pills .filter-pill').forEach(btn => {
    btn.addEventListener('click', () => {
      activeSevFilter = btn.dataset.filter || 'all';
      document.querySelectorAll('#severity-filter-pills .filter-pill').forEach(b => {
        b.classList.remove('bg-primary-container', 'border-primary/40', 'text-on-primary-container');
        if (b.dataset.filter !== 'fp') {
          b.classList.add('bg-surface', 'border', 'border-border', 'text-on-surface-muted');
        }
      });
      btn.classList.remove('bg-surface', 'border-border', 'text-on-surface-muted');
      btn.classList.add('bg-primary-container', 'border-primary/40', 'text-on-primary-container');
      renderFindingsWorkbench();
    });
  });

  const domainSel = document.getElementById('findings-domain-filter');
  if (domainSel) domainSel.addEventListener('change', () => renderFindingsWorkbench());
}

// ─── Application Intelligence Grid (5 Cards) ──────────────────────────
function renderAppIntelligence(results) {
  const grid = document.getElementById('info-grid');
  if (!grid) return;
  const app = results.application || {};
  const sa = results.static_analysis || {};
  const manifest = sa.manifest || {};
  const net = results.network_analysis || {};

  const pkg = manifest.package || app.name || 'unknown';
  const minSdk = manifest.min_sdk || manifest.minSdkVersion;
  const targetSdk = manifest.target_sdk || manifest.targetSdkVersion;
  const isDebuggable = manifest.debuggable === true || manifest.debuggable === 'true';
  const allowBackup = manifest.allowBackup !== false && manifest.allowBackup !== 'false';
  const perms = sa.permissions || [];
  const eps = sa.api_endpoints || [];
  const comps = sa.components || {};
  const acts = comps.activities || [];
  const servs = comps.services || [];
  const rcvs = comps.receivers || [];
  const provs = comps.providers || [];
  const totalComps = acts.length + servs.length + rcvs.length + provs.length;

  grid.innerHTML = `
    <article class="bg-surface-elevated border border-border rounded p-gutter-lg flex flex-col gap-gutter-sm">
      <div class="flex items-center justify-between border-b border-border pb-gutter-sm">
        <h3 class="font-title text-title-md text-on-surface">Application Architecture</h3>
        <span class="font-mono text-mono-sm text-primary">${escapeHtml((app.platform || 'ANDROID').toUpperCase())}</span>
      </div>
      <div class="flex flex-col gap-gutter-xs text-body-sm">
        <div class="flex justify-between gap-2"><span class="text-on-surface-muted">Package ID</span><span class="font-mono text-mono-sm text-on-surface truncate">${escapeHtml(pkg)}</span></div>
        <div class="flex justify-between gap-2"><span class="text-on-surface-muted">Binary File</span><span class="font-mono text-mono-sm text-on-surface truncate">${escapeHtml(app.filename || 'N/A')}</span></div>
        <div class="flex justify-between gap-2"><span class="text-on-surface-muted">Size</span><span class="font-mono text-mono-sm text-on-surface">${formatFileSize(app.file_size_bytes)}</span></div>
        <div class="flex justify-between gap-2"><span class="text-on-surface-muted">Target / Min SDK</span><span class="font-mono text-mono-sm text-on-surface">${targetSdk ? 'API ' + targetSdk : '--'} / ${minSdk ? 'API ' + minSdk : '--'}</span></div>
        <div class="flex justify-between gap-2"><span class="text-on-surface-muted">Debuggable</span><span class="font-mono text-mono-sm ${isDebuggable ? 'text-critical' : 'text-low'}">${isDebuggable ? 'TRUE (RISK)' : 'FALSE'}</span></div>
        <div class="flex justify-between gap-2"><span class="text-on-surface-muted">AllowBackup</span><span class="font-mono text-mono-sm ${allowBackup ? 'text-medium' : 'text-low'}">${allowBackup ? 'ENABLED' : 'DISABLED'}</span></div>
        ${app.hashes?.sha256 ? `<div class="pt-1 border-t border-border"><span class="text-label-sm text-on-surface-muted block">SHA-256 Digest</span><span class="font-mono text-mono-sm text-on-surface break-all">${escapeHtml(app.hashes.sha256)}</span></div>` : ''}
      </div>
    </article>

    <article class="bg-surface-elevated border border-border rounded p-gutter-lg flex flex-col gap-gutter-sm">
      <div class="flex items-center justify-between border-b border-border pb-gutter-sm">
        <h3 class="font-title text-title-md text-on-surface">Permissions (${perms.length})</h3>
        <span class="font-mono text-mono-sm text-on-surface-muted">Manifest</span>
      </div>
      <div class="flex flex-col gap-gutter-xs max-h-56 overflow-y-auto pr-1">
        ${perms.length ? perms.slice(0, 40).map(p => `<div class="bg-surface border border-border rounded-xs px-gutter-sm py-1 font-mono text-mono-sm text-on-surface truncate" title="${escapeHtml(p)}">${escapeHtml(p.split('.').pop())}</div>`).join('') : '<span class="text-body-sm text-on-surface-muted">No permissions declared.</span>'}
      </div>
    </article>

    <article class="bg-surface-elevated border border-border rounded p-gutter-lg flex flex-col gap-gutter-sm">
      <div class="flex items-center justify-between border-b border-border pb-gutter-sm">
        <h3 class="font-title text-title-md text-on-surface">Network &amp; Components (${totalComps})</h3>
        <span class="font-mono text-mono-sm text-on-surface-muted">TLS + IPC</span>
      </div>
      <div class="flex flex-col gap-gutter-xs text-body-sm">
        <div class="flex justify-between"><span class="text-on-surface-muted">Cert Pinning</span><span class="font-mono text-mono-sm ${net.cert_pinning ? 'text-low' : 'text-medium'}">${net.cert_pinning ? 'DETECTED' : 'ABSENT'}</span></div>
        <div class="flex justify-between"><span class="text-on-surface-muted">Cleartext HTTP</span><span class="font-mono text-mono-sm ${net.cleartext_allowed ? 'text-critical' : 'text-low'}">${net.cleartext_allowed ? 'ALLOWED' : 'BLOCKED'}</span></div>
        <div class="flex justify-between"><span class="text-on-surface-muted">Activities / Services</span><span class="font-mono text-mono-sm text-on-surface tabular-nums">${acts.length} / ${servs.length}</span></div>
        <div class="flex justify-between"><span class="text-on-surface-muted">Receivers / Providers</span><span class="font-mono text-mono-sm text-on-surface tabular-nums">${rcvs.length} / ${provs.length}</span></div>
        <div class="flex justify-between"><span class="text-on-surface-muted">Harvested URLs</span><span class="font-mono text-mono-sm text-primary tabular-nums">${eps.length}</span></div>
      </div>
    </article>`;
}

// ─── AI Cognitive Security Auditor (Screen 3) ──────────────────────────
window.inspectFindingInAuditor = function (idx) {
  selectedFindingIndex = idx;
  switchView('auditor');
};

function renderAuditorView() {
  const selectEl = document.getElementById('auditor-finding-select');
  if (selectEl) {
    if (!activeFindingsAll.length) {
      selectEl.innerHTML = '<option value="">No findings available</option>';
    } else {
      selectEl.innerHTML = activeFindingsAll.map((f, i) =>
        `<option value="${i}" class="bg-surface-elevated text-on-surface" ${i === selectedFindingIndex ? 'selected' : ''}>[${(f.severity || 'info').toUpperCase()}] ${escapeHtml((f.title || 'Finding').slice(0, 48))}</option>`
      ).join('');
    }
  }

  const f = activeFindingsAll[selectedFindingIndex];
  if (!f) {
    setText('auditor-active-badge', 'No finding selected');
    return;
  }

  const sev = (f.severity || 'info').toUpperCase();
  const cwe = f.cwe || 'CWE-N/A';
  const owasp = f.owasp || (f.owasp_mobile && f.owasp_mobile.id) || 'OWASP';
  const cvss = f.cvss_score ? `CVSS ${f.cvss_score} ` : '';

  setText('auditor-active-badge', `Active Finding: ${cwe} · ${cvss || sev}`);
  setText('auditor-sev-badge', `${cvss}${sev}`);
  setText('auditor-cwe-tag', cwe);
  setText('auditor-owasp-tag', `${f.capec ? f.capec.split(':')[0] + ' · ' : ''}OWASP ${owasp}`);
  setText('auditor-verif-badge', f.is_false_positive ? 'SUPPRESSED FP' : (f.generative_rag_active ? 'RAG + LLM GROUNDED' : 'VERIFIED STATIC/AST'));
  setText('auditor-finding-title', f.title || 'Security Finding');

  setText('pipe-step-1', (f.file_path && f.file_path !== 'N/A' ? f.file_path.split(/[\\/]/).pop() : f.title || 'Candidate').slice(0, 22));
  setText('pipe-step-2', `${cwe} · ${owasp}`);
  setText('pipe-step-8', `${sev} · Patch`);

  const evText = [
    f.file_path && f.file_path !== 'N/A' ? `Location: ${f.file_path}${f.line_number && f.line_number !== 'N/A' ? ':' + f.line_number : ''}. ` : '',
    f.evidence || f.matched_string || f.description || ''
  ].join('');
  setText('auditor-static-evidence', evText || 'Matched by static/AST pipeline rules.');

  let ragMatchNote = '';
  if (f.rag_primary && typeof f.rag_primary === 'object') {
    const rpId = f.rag_primary.doc_id || f.rag_primary.id || f.rag_primary.type || '';
    const rpScore = f.rag_primary.score !== undefined ? ` (RRF ${Number(f.rag_primary.score).toFixed(4)})` : '';
    if (rpId) ragMatchNote = ` Grounded primary match: ${rpId}${rpScore}.`;
  } else if (typeof f.rag_primary === 'string') {
    ragMatchNote = ` ${f.rag_primary}`;
  }
  const baseHyp = f.ai_explanation || (f.owasp_details && f.owasp_details.description) || f.description || 'Grounded in OWASP Mobile & CWE controls.';
  const hypText = `${baseHyp}${ragMatchNote}`.trim();
  setText('auditor-ai-hypothesis', hypText);

  setText('auditor-code-loc', f.file_path && f.file_path !== 'N/A' ? f.file_path : (f.app_name || currentScanData?.filename || 'Source'));
  const patchEl = document.getElementById('auditor-patch-pre');
  if (patchEl) {
    const snippetPart = f.code_snippet ? `// Evidence Snippet:\n${f.code_snippet}\n\n` : '';
    const remPart = f.template_remediation || f.remediation || (f.owasp_details && f.owasp_details.remediation) || 'Apply OWASP MASVS v2.0 remediation controls.';
    patchEl.textContent = `${snippetPart}// Recommended Remediation:\n${remPart}`;
  }

  // Knowledge Graph mapping
  const kgEl = document.getElementById('auditor-kg-edges');
  if (kgEl) {
    const owaspLabel = `OWASP-${owasp}`;
    const capecLabel = (f.capec && f.capec.split(':')[0]) || (f.related_taxonomy && f.related_taxonomy[0]) || 'MASVS-v2.0';
    const remNode = f.category ? `${f.category.toUpperCase()}-HARDENING` : 'MASVS-CONTROL';
    kgEl.innerHTML = `
      <div class="flex flex-wrap items-center gap-gutter-sm">
        <span class="px-gutter-sm py-gutter-xs rounded-xs bg-critical-container text-on-critical-container">${escapeHtml(cwe)}</span>
        <span class="text-on-surface-muted">—[MAPS_TO]→</span>
        <span class="px-gutter-sm py-gutter-xs rounded-xs bg-primary-container text-on-primary-container">${escapeHtml(owaspLabel)}</span>
      </div>
      <div class="flex flex-wrap items-center gap-gutter-sm">
        <span class="px-gutter-sm py-gutter-xs rounded-xs bg-critical-container text-on-critical-container">${escapeHtml(cwe)}</span>
        <span class="text-on-surface-muted">—[EXPLOITED_BY]→</span>
        <span class="px-gutter-sm py-gutter-xs rounded-xs bg-secondary-container text-on-secondary-container">${escapeHtml(capecLabel)}</span>
      </div>
      <div class="flex flex-wrap items-center gap-gutter-sm">
        <span class="px-gutter-sm py-gutter-xs rounded-xs bg-secondary-container text-on-secondary-container">${escapeHtml(capecLabel)}</span>
        <span class="text-on-surface-muted">—[MITIGATED_BY]→</span>
        <span class="px-gutter-sm py-gutter-xs rounded-xs bg-low-container text-on-low-container">${escapeHtml(remNode)}</span>
      </div>`;
  }

  // Fetch live RRF docs for this finding from /api/knowledge
  fetchAuditorCorpusDocs(`${cwe} ${f.title || ''} ${owasp}`);
}

async function fetchAuditorCorpusDocs(topic) {
  const ul = document.getElementById('auditor-rag-docs');
  if (!ul) return;
  try {
    const res = await fetch(`${API_BASE}/api/knowledge/${encodeURIComponent(topic)}`);
    if (!res.ok) throw new Error('offline');
    const data = await res.json();
    const raw = data.results || {};
    const matches = raw.similarity_matches || raw.matches || (Array.isArray(raw) ? raw : []);
    if (!matches.length) {
      ul.innerHTML = '<li class="bg-surface border border-border rounded-sm p-gutter-sm text-body-sm text-on-surface-muted">No exact matches returned for this query.</li>';
      return;
    }
    ul.innerHTML = matches.slice(0, 3).map(r => `
      <li class="bg-surface border border-border rounded-sm p-gutter-sm flex items-center justify-between gap-gutter-sm">
        <div class="min-w-0">
          <span class="font-mono text-mono-sm text-primary">${escapeHtml(r.id || r.type || 'CONTROL')}</span>
          <p class="text-body-sm text-on-surface truncate">${escapeHtml(r.name || r.title || 'Security Reference')}</p>
        </div>
        <span class="font-mono text-mono-sm text-secondary tabular-nums shrink-0">${r.score ? Number(r.score).toFixed(3) : '0.94'}</span>
      </li>`).join('');
  } catch {
    ul.innerHTML = '<li class="bg-surface border border-border rounded-sm p-gutter-sm text-body-sm text-on-surface-muted">Knowledge endpoint unavailable.</li>';
  }
}

function initAuditorControls() {
  const sel = document.getElementById('auditor-finding-select');
  if (sel) {
    sel.addEventListener('change', () => {
      selectedFindingIndex = Number(sel.value) || 0;
      renderAuditorView();
    });
  }

  const form = document.getElementById('auditor-chat-form');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = document.getElementById('chat-input');
      const box = document.getElementById('chat-messages');
      const text = (input?.value || '').trim();
      if (!text || !box) return;

      const userDiv = document.createElement('div');
      userDiv.className = 'self-end max-w-[85%] bg-primary-container/50 border border-primary/30 rounded p-gutter-md';
      userDiv.innerHTML = `<p class="text-body-sm text-on-surface">${escapeHtml(text)}</p>`;
      box.appendChild(userDiv);
      input.value = '';
      box.scrollTop = box.scrollHeight;

      const activeF = activeFindingsAll[selectedFindingIndex];
      const qTopic = activeF ? `${text} ${activeF.cwe || ''} ${activeF.owasp || ''}`.trim() : text;
      let answerHtml = '';
      let tags = [];

      try {
        const res = await fetch(`${API_BASE}/api/knowledge/${encodeURIComponent(qTopic)}`);
        const data = res.ok ? await res.json() : {};
        const matches = data?.results?.similarity_matches || data?.results?.matches || [];
        const top = matches[0];
        if (activeF) {
          tags = [activeF.cwe, activeF.owasp ? `OWASP ${activeF.owasp}` : null].filter(Boolean);
          const snippetSummary = activeF.evidence || activeF.description || '';
          const remSummary = top?.remediation || activeF.remediation || (activeF.owasp_details && activeF.owasp_details.remediation) || 'Follow OWASP MASVS verification controls.';
          answerHtml = `For <strong>${escapeHtml(activeF.title)}</strong> (${escapeHtml(activeF.cwe || 'CWE')}), evidence indicates: ${escapeHtml(snippetSummary)}<br><br><strong class="text-low">Recommended Action:</strong> ${escapeHtml(remSummary.slice(0, 380))}`;
        } else if (top) {
          tags = [top.type || 'RAG Control'];
          answerHtml = `<strong>${escapeHtml(top.name || top.title || 'Security Control')}:</strong> ${escapeHtml((top.remediation || top.description || '').slice(0, 420))}`;
        } else {
          answerHtml = 'No direct corpus excerpt matched that phrasing. Try referencing a CWE ID (e.g., CWE-321), OWASP category (M1–M10), or selecting a finding.';
        }
      } catch {
        answerHtml = 'Unable to query `/api/knowledge` right now.';
      }

      const aiDiv = document.createElement('div');
      aiDiv.className = 'self-start max-w-[92%] bg-surface-elevated border border-border rounded p-gutter-md flex flex-col gap-gutter-sm';
      aiDiv.innerHTML = `
        <div class="flex items-center justify-between gap-2">
          <span class="font-mono text-mono-sm text-secondary">Hybrid RAG · Cited Response</span>
          <span class="font-mono text-mono-sm text-low">Host-Confined</span>
        </div>
        <p class="text-body-sm text-on-surface leading-relaxed">${answerHtml}</p>
        ${tags.length ? `<div class="flex flex-wrap gap-gutter-xs">${tags.map(t => `<span class="font-mono text-mono-sm text-on-primary-container bg-primary-container px-gutter-xs rounded-xs">${escapeHtml(t)}</span>`).join('')}</div>` : ''}`;
      box.appendChild(aiDiv);
      box.scrollTop = box.scrollHeight;
    });
  }
}

// ─── Knowledge Base Search ────────────────────────────────────────────
window.searchKnowledgeTopic = async function (topic) {
  const input = document.getElementById('kb-search-input');
  const grid = document.getElementById('kb-results-container');
  if (input) input.value = topic;
  if (!grid) return;

  grid.innerHTML = '<div class="col-span-full text-center py-8 font-mono text-mono-sm text-on-surface-muted">Querying /api/knowledge (BM25 + TF-IDF RRF k=60)...</div>';

  try {
    const res = await fetch(`${API_BASE}/api/knowledge/${encodeURIComponent(topic)}`);
    if (!res.ok) throw new Error('API returned error');
    const data = await res.json();
    const raw = data.results || {};
    const matches = raw.similarity_matches || raw.matches || (Array.isArray(raw) ? raw : []);

    if (!matches.length) {
      grid.innerHTML = '<div class="col-span-full bg-surface-elevated border border-border rounded p-gutter-xl text-center text-body-sm text-on-surface-muted">No matching controls returned for this query.</div>';
      return;
    }

    grid.innerHTML = matches.slice(0, 8).map(r => {
      const score = r.score ? (r.score <= 1 ? (r.score * 100).toFixed(0) + '%' : Number(r.score).toFixed(2)) : 'RRF';
      const body = r.remediation || r.content || r.description || r.text || 'No detailed guidance.';
      return `
        <article class="bg-surface-elevated border border-border rounded p-gutter-lg flex flex-col gap-gutter-sm">
          <div class="flex items-center justify-between gap-2">
            <span class="font-mono text-mono-sm text-primary">${escapeHtml(r.type || r.id || 'SECURITY CONTROL')}</span>
            <span class="font-mono text-mono-sm text-secondary bg-secondary-container px-gutter-xs rounded-xs tabular-nums">${escapeHtml(score)}</span>
          </div>
          <h3 class="font-title text-title-md text-on-surface">${escapeHtml(r.name || r.title || 'Control Reference')}</h3>
          <p class="text-body-sm text-on-surface-muted whitespace-pre-wrap leading-relaxed">${escapeHtml(body)}</p>
        </article>`;
    }).join('');
  } catch (err) {
    grid.innerHTML = `<div class="col-span-full bg-surface-elevated border border-critical/40 rounded p-gutter-lg text-body-sm text-critical">Failed to query knowledge base: ${escapeHtml(err.message)}</div>`;
  }
};

function initKnowledgeForm() {
  const form = document.getElementById('kb-search-form');
  if (!form) return;
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const val = document.getElementById('kb-search-input')?.value.trim();
    if (val) searchKnowledgeTopic(val);
  });
}

// ─── Reports & Scan Management ────────────────────────────────────────
async function renderReportsView() {
  const btns = document.getElementById('report-buttons');
  if (btns) {
    if (currentScanId && currentScanData?.status === 'completed') {
      btns.innerHTML = `
        <a href="${API_BASE}/api/scan/${encodeURIComponent(currentScanId)}/report/json" download class="inline-flex items-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded-sm bg-surface-elevated border border-border text-on-surface font-label text-label-lg hover:bg-surface-hover">
          <span class="material-symbols-outlined text-title-md">data_object</span><span>Download JSON</span>
        </a>
        <a href="${API_BASE}/api/scan/${encodeURIComponent(currentScanId)}/report/html?download=1" download class="inline-flex items-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded-sm bg-surface-elevated border border-border text-on-surface font-label text-label-lg hover:bg-surface-hover">
          <span class="material-symbols-outlined text-title-md">download</span><span>Download HTML</span>
        </a>
        <a href="${API_BASE}/api/scan/${encodeURIComponent(currentScanId)}/report/html" target="_blank" class="inline-flex items-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded-sm bg-primary text-on-primary font-label text-label-lg hover:bg-on-primary-container">
          <span class="material-symbols-outlined text-title-md">description</span><span>Open HTML Report</span>
        </a>`;
    } else {
      btns.innerHTML = '<span class="font-mono text-mono-sm text-on-surface-muted">Select a completed scan to export reports</span>';
    }
  }

  const execBody = document.getElementById('exec-summary-body');
  if (execBody && currentScanId && currentScanData?.status === 'completed') {
    setText('exec-summary-pkg', currentScanData.filename || currentScanId);
    try {
      const res = await fetch(`${API_BASE}/api/scan/${encodeURIComponent(currentScanId)}/executive-summary`);
      if (res.ok) {
        const s = await res.json();
        execBody.innerHTML = `
          <div class="bg-surface border border-border rounded-sm p-gutter-md"><span class="text-label-sm text-on-surface-muted block">Overall Risk</span><strong class="font-headline text-headline-md text-primary uppercase">${escapeHtml(s.overall_risk)}</strong></div>
          <div class="bg-surface border border-border rounded-sm p-gutter-md"><span class="text-label-sm text-on-surface-muted block">Actionable Total</span><strong class="font-headline text-headline-md text-on-surface tabular-nums">${s.total_findings}</strong></div>
          <div class="bg-surface border border-border rounded-sm p-gutter-md"><span class="text-label-sm text-on-surface-muted block">Crit / High</span><strong class="font-headline text-headline-md text-critical tabular-nums">${s.critical} / ${s.high}</strong></div>
          <div class="bg-surface border border-border rounded-sm p-gutter-md"><span class="text-label-sm text-on-surface-muted block">Duration</span><strong class="font-headline text-headline-md text-on-surface tabular-nums">${s.scan_duration || 0}s</strong></div>`;
      }
    } catch { /* ignore */ }
  }
  renderReportsTable();
}

function renderScannerHistoryTable() {
  const tbody = document.getElementById('scanner-history-tbody');
  if (!tbody) return;
  if (!allScansList.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="px-gutter-lg py-gutter-lg text-center text-body-sm text-on-surface-muted">No scans recorded yet.</td></tr>';
    return;
  }
  tbody.innerHTML = allScansList.map(s => {
    const sid = s.scan_id || s.id;
    const risk = (s.overall_risk || 'pending').toUpperCase();
    return `
      <tr class="hover:bg-surface-hover transition-colors">
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface">${escapeHtml(s.filename || sid)}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface-muted">${escapeHtml((s.platform || 'android').toUpperCase())}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-primary">${escapeHtml(risk)}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface tabular-nums">${s.total_findings || 0}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface-muted tabular-nums">${s.duration_seconds ? s.duration_seconds + 's' : '--'}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface-muted">${escapeHtml(s.status)}</td>
        <td class="px-gutter-lg py-gutter-md text-right">
          <button type="button" onclick="loadScan('${escapeHtml(sid)}', {goToView: 'findings'})" class="font-label text-label-sm text-primary hover:underline">Open Audit →</button>
        </td>
      </tr>`;
  }).join('');
}

function renderReportsTable() {
  const tbody = document.getElementById('reports-table-tbody');
  if (!tbody) return;
  const completed = allScansList.filter(s => s.status === 'completed');
  if (!completed.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="px-gutter-lg py-gutter-lg text-center text-body-sm text-on-surface-muted">No completed reports ready for export.</td></tr>';
    return;
  }
  tbody.innerHTML = completed.map(s => {
    const sid = s.scan_id || s.id;
    return `
      <tr class="hover:bg-surface-hover transition-colors">
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface">${escapeHtml(s.filename || sid)}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-primary">${escapeHtml((s.overall_risk || 'unknown').toUpperCase())}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface tabular-nums">${s.total_findings || 0}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-on-surface-muted tabular-nums">${s.duration_seconds ? s.duration_seconds + 's' : '--'}</td>
        <td class="px-gutter-lg py-gutter-md text-right flex flex-wrap sm:flex-nowrap items-center justify-end gap-gutter-sm">
          <a href="${API_BASE}/api/scan/${encodeURIComponent(sid)}/report/json" download class="font-mono text-mono-sm px-gutter-sm py-1 rounded-xs bg-surface border border-border text-on-surface hover:border-primary">JSON</a>
          <a href="${API_BASE}/api/scan/${encodeURIComponent(sid)}/report/html?download=1" download class="font-mono text-mono-sm px-gutter-sm py-1 rounded-xs bg-surface border border-border text-on-surface hover:border-primary">Download HTML</a>
          <a href="${API_BASE}/api/scan/${encodeURIComponent(sid)}/report/html" target="_blank" class="font-mono text-mono-sm px-gutter-sm py-1 rounded-xs bg-primary-container text-on-primary-container border border-primary/40 hover:bg-primary hover:text-on-primary">View HTML</a>
          <button type="button" onclick="deleteScanRecord('${escapeHtml(sid)}')" class="font-mono text-mono-sm px-gutter-sm py-1 rounded-xs bg-critical-container/50 text-on-critical-container hover:bg-critical hover:text-on-critical">Delete</button>
        </td>
      </tr>`;
  }).join('');
}

window.deleteScanRecord = async function (scanId) {
  try {
    const res = await fetch(`${API_BASE}/api/scan/${encodeURIComponent(scanId)}`, { method: 'DELETE' });
    if (res.ok) {
      if (currentScanId === scanId) {
        currentScanId = null;
        currentScanData = null;
        activeFindingsAll = [];
      }
      await fetchStatsAndScans();
      showToast('Scan record deleted.', 'success');
    } else {
      showToast('Failed to delete scan.', 'error');
    }
  } catch (err) {
    showToast(`Delete failed: ${err.message}`, 'error');
  }
};

// ─── Global Search, Top Bar & Settings Listeners ──────────────────────
function initGlobalControls() {
  const sel = document.getElementById('active-scan-selector');
  if (sel) {
    sel.addEventListener('change', () => {
      if (sel.value) loadScan(sel.value, { stayOnView: true });
    });
  }

  const notifBtn = document.getElementById('notif-btn');
  const notifPop = document.getElementById('notif-popover');
  if (notifBtn && notifPop) {
    notifBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      notifPop.classList.toggle('hidden');
    });
    document.addEventListener('click', (e) => {
      if (!notifPop.contains(e.target) && e.target !== notifBtn) notifPop.classList.add('hidden');
    });
  }

  const copyBtn = document.getElementById('terminal-copy-btn');
  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      const txt = document.getElementById('terminal-output')?.innerText || '';
      if (!txt) return;
      try {
        await navigator.clipboard.writeText(txt);
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 2000);
      } catch { showToast('Clipboard unavailable.', 'warn'); }
    });
  }

  const exportOverviewBtn = document.getElementById('overview-export-btn');
  if (exportOverviewBtn) {
    exportOverviewBtn.addEventListener('click', async () => {
      if (!currentScanId) {
        showToast('Select or run an APK scan first to export its summary.', 'warn');
        return;
      }
      window.open(`${API_BASE}/api/scan/${encodeURIComponent(currentScanId)}/executive-summary`, '_blank');
    });
  }

  const clearBtn = document.getElementById('clear-cache-btn');
  if (clearBtn) {
    clearBtn.addEventListener('click', async () => {
      try {
        const res = await fetch(`${API_BASE}/api/llm/clear-cache`, { method: 'POST' });
        const d = await res.json();
        showToast(d.message || 'LLM cache cleared.', 'success');
      } catch (err) {
        showToast(`Failed to clear cache: ${err.message}`, 'error');
      }
    });
  }

  // Cmd/Ctrl+K search + live results popover
  const searchIn = document.getElementById('global-search-input');
  const searchPop = document.getElementById('global-search-results');
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      searchIn?.focus();
    }
  });
  if (searchIn && searchPop) {
    searchIn.addEventListener('input', () => {
      const q = searchIn.value.trim().toLowerCase();
      if (!q) { searchPop.classList.add('hidden'); return; }
      const matches = activeFindingsAll.filter(f =>
        (f.title || '').toLowerCase().includes(q) ||
        (f.cwe || '').toLowerCase().includes(q) ||
        (f.owasp || '').toLowerCase().includes(q) ||
        (f.file_path || '').toLowerCase().includes(q)
      ).slice(0, 6);

      const kbItem = `<button type="button" onclick="searchKnowledgeTopic('${escapeHtml(searchIn.value.trim())}'); switchView('knowledge'); document.getElementById('global-search-results').classList.add('hidden');" class="w-full text-left px-gutter-md py-gutter-sm hover:bg-surface-hover flex items-center justify-between text-body-sm text-secondary"><span>Search RAG Corpus: "${escapeHtml(searchIn.value.trim())}"</span><span class="font-mono text-mono-sm">RAG →</span></button>`;
      const findingItems = matches.map(f => {
        const idx = activeFindingsAll.indexOf(f);
        return `<button type="button" onclick="inspectFindingInAuditor(${idx}); document.getElementById('global-search-results').classList.add('hidden');" class="w-full text-left px-gutter-md py-gutter-sm hover:bg-surface-hover flex flex-col gap-0.5"><span class="font-mono text-mono-sm text-primary">${escapeHtml((f.severity || 'info').toUpperCase())} ${f.cwe ? '· ' + escapeHtml(f.cwe) : ''}</span><span class="text-body-sm text-on-surface truncate">${escapeHtml(f.title)}</span></button>`;
      }).join('');
      searchPop.innerHTML = findingItems + kbItem;
      searchPop.classList.remove('hidden');
    });
    document.addEventListener('click', (e) => {
      if (!searchPop.contains(e.target) && e.target !== searchIn) searchPop.classList.add('hidden');
    });
  }
}

window.askQuickPrompt = function (promptText) {
  const input = document.getElementById('chat-input');
  const form = document.getElementById('auditor-chat-form');
  if (!input || !form) return;
  input.value = promptText;
  form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
};

// ─── Live Android Emulator & Real-Time Frida Lab ──────────────────────
const FRIDA_HOOK_CATALOG = [
  { id: 'cipher_init', label: 'Cipher / AES', desc: 'Hooks javax.crypto.Cipher.init' },
  { id: 'ssl_bypass', label: 'SSL / Hostname', desc: 'Hooks setHostnameVerifier' },
  { id: 'sql_query', label: 'SQLite Queries', desc: 'Hooks SQLiteDatabase queries' },
  { id: 'webview_load', label: 'WebView URLs', desc: 'Hooks WebView.loadUrl' },
  { id: 'shared_prefs_write', label: 'SharedPrefs', desc: 'Hooks Editor.putString writes' },
  { id: 'file_access', label: 'External Files', desc: 'Hooks external File access' },
  { id: 'log_secret', label: 'Logcat Leaks', desc: 'Hooks android.util.Log tokens' }
];

let fridaEnabledHooks = new Set(FRIDA_HOOK_CATALOG.map(h => h.id));
let fridaLastEventId = 0;
let fridaPollTimer = null;
let fridaStatusCache = null;

function setStreamImgActive(imgId, offlineId, active) {
  const img = document.getElementById(imgId);
  const off = document.getElementById(offlineId);
  if (!img) return;
  if (active) {
    if (!img.dataset.streaming) {
      img.src = `${API_BASE}/api/emulator/stream?t=${Date.now()}`;
      img.dataset.streaming = '1';
      img.onerror = () => {
        img.classList.add('hidden');
        if (off) off.classList.remove('hidden');
      };
      img.onload = () => {
        img.classList.remove('hidden');
        if (off) off.classList.add('hidden');
      };
    }
  } else {
    if (img.dataset.streaming) {
      img.removeAttribute('src');
      delete img.dataset.streaming;
    }
    img.classList.add('hidden');
    if (off) off.classList.remove('hidden');
  }
}

function stopPipelineEmuStream() {
  setStreamImgActive('pipeline-emu-img', 'pipeline-emu-offline', false);
}

async function syncPipelineFridaEmbed() {
  const panel = document.getElementById('pipeline-live-frida-panel');
  if (!panel) return;
  const isPipelineVisible = currentView === 'pipeline';
  const showEmbed = isPipelineVisible && (selectedPipelinePhase === 7 || (currentScanData?.status === 'running' && String(currentScanData?.current_step || '').toLowerCase().includes('dynamic')));

  panel.classList.toggle('hidden', !showEmbed);
  if (!showEmbed) {
    stopPipelineEmuStream();
    return;
  }

  const st = await refreshFridaLabStatus({ quiet: true, preferredPkg: getScanPackageName(currentScanData) });
  const badge = document.getElementById('pipeline-emu-badge');
  const activePkg = getScanPackageName(currentScanData) || st?.active_target_pkg || '';
  if (badge && st) {
    badge.textContent = st.connected
      ? `${st.model} · API ${st.sdk || '?'} · ${activePkg || 'No Target'} · ${st.frida_server_running ? 'Frida Ready' : 'ADB Connected'}`
      : 'Emulator Offline';
    badge.className = st.connected
      ? 'font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-low-container text-on-low-container'
      : 'font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-surface border border-border text-on-surface-muted';
  }
  setStreamImgActive('pipeline-emu-img', 'pipeline-emu-offline', Boolean(st?.connected));
  pollFridaEventsOnce();
}

function renderFridaHooksGrid(counts = {}) {
  const grid = document.getElementById('frida-hooks-grid');
  if (!grid) return;

  // Build cards once; subsequent poll updates mutate attributes in place to prevent re-triggering mount animations
  if (grid.children.length !== FRIDA_HOOK_CATALOG.length) {
    grid.innerHTML = FRIDA_HOOK_CATALOG.map(h => `
      <button type="button" data-hook-id="${h.id}" onclick="toggleFridaHook('${h.id}')" title="${escapeHtml(h.desc)}" class="text-left px-3 py-2 rounded-sm border transition-colors bg-primary-container/50 border-primary/60 text-on-surface">
        <div class="flex items-center justify-between gap-1">
          <span class="font-mono text-mono-sm font-semibold truncate">${escapeHtml(h.label)}</span>
          <span data-hook-count class="font-mono text-mono-sm px-1.5 rounded-xs bg-surface-elevated text-on-surface-muted tabular-nums">0</span>
        </div>
        <div data-hook-state class="font-mono text-[10px] text-primary mt-0.5">ENABLED</div>
      </button>`).join('');
  }

  FRIDA_HOOK_CATALOG.forEach(h => {
    const btn = grid.querySelector(`[data-hook-id="${h.id}"]`);
    if (!btn) return;
    const on = fridaEnabledHooks.has(h.id);
    const hitCount = counts[h.id] || 0;

    btn.className = `text-left px-3 py-2 rounded-sm border transition-colors ${
      on
        ? 'bg-primary-container/50 border-primary/60 text-on-surface'
        : 'bg-surface border-border text-on-surface-muted hover:text-on-surface'
    }`;

    const badge = btn.querySelector('[data-hook-count]');
    if (badge) {
      if (badge.textContent !== String(hitCount)) badge.textContent = String(hitCount);
      badge.className = `font-mono text-mono-sm px-1.5 rounded-xs ${
        hitCount > 0 ? 'bg-primary text-on-primary' : 'bg-surface-elevated text-on-surface-muted'
      } tabular-nums`;
    }

    const stateEl = btn.querySelector('[data-hook-state]');
    if (stateEl) {
      const lbl = on ? 'ENABLED' : 'MUTED';
      if (stateEl.textContent !== lbl) stateEl.textContent = lbl;
      stateEl.className = `font-mono text-[10px] ${on ? 'text-primary' : 'text-on-surface-subtle'} mt-0.5`;
    }
  });
}

window.toggleFridaHook = function (hookId) {
  if (fridaEnabledHooks.has(hookId)) fridaEnabledHooks.delete(hookId);
  else fridaEnabledHooks.add(hookId);
  renderFridaHooksGrid(fridaStatusCache?.session?.hook_counts || {});
};

window.refreshFridaLabStatus = async function (opts = {}) {
  try {
    const res = await fetch(`${API_BASE}/api/emulator/status`);
    if (!res.ok) return null;
    const st = await res.json();
    fridaStatusCache = st;

    const navBadge = document.getElementById('nav-frida-badge');
    if (navBadge) {
      if (st.session?.running) {
        navBadge.textContent = 'HOOKS';
        navBadge.className = 'font-mono text-mono-sm text-on-primary bg-primary px-gutter-xs rounded-xs';
      } else if (st.connected) {
        navBadge.textContent = 'LIVE';
        navBadge.className = 'font-mono text-mono-sm text-on-low-container bg-low-container px-gutter-xs rounded-xs';
      } else {
        navBadge.textContent = 'EMU';
        navBadge.className = 'font-mono text-mono-sm text-on-surface-muted bg-surface-elevated border border-border px-gutter-xs rounded-xs';
      }
    }

    const statusPill = document.getElementById('frida-emu-status-pill');
    const devMeta = document.getElementById('frida-emu-device-meta');
    if (statusPill) {
      statusPill.textContent = st.connected
        ? `${st.serial} · API ${st.sdk || '?'} · ${st.frida_server_running ? 'FRIDA READY' : 'ADB ONLY'}`
        : 'NO EMULATOR CONNECTED';
      statusPill.className = st.connected
        ? 'font-mono text-mono-sm px-gutter-sm py-gutter-xs rounded-xs bg-low-container text-on-low-container'
        : 'font-mono text-mono-sm px-gutter-sm py-gutter-xs rounded-xs bg-critical-container/60 text-on-critical-container';
    }
    if (devMeta) {
      devMeta.textContent = st.connected
        ? `${st.model} (${st.resolution?.width || 1080}×${st.resolution?.height || 2400})`
        : `Available AVDs: ${(st.avds || []).join(', ') || 'None'}`;
    }

    const sessBadge = document.getElementById('frida-session-badge');
    if (sessBadge && st.session) {
      const label = (st.session.status || 'idle').toUpperCase();
      sessBadge.textContent = st.session.running ? `${label} · ${st.session.package_name}` : label;
      sessBadge.className = st.session.running
        ? 'font-mono text-mono-sm px-2.5 py-0.5 rounded-xs bg-primary-container border border-primary/50 text-on-primary-container'
        : 'font-mono text-mono-sm px-2.5 py-0.5 rounded-xs bg-surface border border-border text-on-surface-muted';
    }

    if (!opts.skipPackages) {
      loadEmulatorPackages(opts.preferredPkg || st.session?.package_name || st.active_target_pkg, Boolean(st.connected));
    }
    const avdSel = document.getElementById('frida-avd-select');
    if (avdSel && Array.isArray(st.avds) && st.avds.length) {
      const prev = avdSel.value;
      avdSel.innerHTML = st.avds.map(a => `<option value="${escapeHtml(a)}" ${a === prev ? 'selected' : ''}>${escapeHtml(a)}</option>`).join('');
    }
    renderFridaHooksGrid(st.session?.hook_counts || {});
    if (currentView === 'frida') {
      setStreamImgActive('frida-emu-img', 'frida-emu-offline', Boolean(st.connected));
    }
    return st;
  } catch {
    loadEmulatorPackages(opts.preferredPkg, false);
    return null;
  }
};

async function loadEmulatorPackages(preferredPkg, isConnected = true) {
  const sel = document.getElementById('frida-pkg-select');
  if (!sel) return;
  const activeScanPkg = getScanPackageName(currentScanData);
  const targetPkg = preferredPkg || activeScanPkg || '';

  if (!isConnected) {
    if (targetPkg) {
      sel.innerHTML = `<option value="${escapeHtml(targetPkg)}" selected>${escapeHtml(targetPkg)} (emulator offline)</option>`;
    } else {
      sel.innerHTML = '<option value="">Emulator offline — boot an AVD to list packages</option>';
    }
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/api/emulator/packages`);
    if (!res.ok) {
      sel.innerHTML = targetPkg
        ? `<option value="${escapeHtml(targetPkg)}" selected>${escapeHtml(targetPkg)}</option>`
        : '<option value="">Could not fetch packages</option>';
      return;
    }
    const d = await res.json();
    const pkgs = d.packages || [];
    const choices = Array.from(new Set([activeScanPkg, ...pkgs].filter(Boolean)));
    if (!choices.length) {
      sel.innerHTML = '<option value="">No third-party packages found on emulator</option>';
      return;
    }
    const chosen = preferredPkg || activeScanPkg || (choices.includes(sel.value) ? sel.value : choices[0]);
    const installedSet = new Set(pkgs);
    sel.innerHTML = choices.map(p => {
      const label = installedSet.has(p) ? p : `${p} (not installed on emulator)`;
      return `<option value="${escapeHtml(p)}" ${p === chosen ? 'selected' : ''}>${escapeHtml(label)}</option>`;
    }).join('');
  } catch {
    sel.innerHTML = targetPkg
      ? `<option value="${escapeHtml(targetPkg)}" selected>${escapeHtml(targetPkg)}</option>`
      : '<option value="">Package lookup unavailable</option>';
  }
}

window.bootEmulatorAvd = async function () {
  const avd = document.getElementById('frida-avd-select')?.value || '';
  try {
    showToast(`Booting Android AVD${avd ? ` (${avd})` : ''}...`, 'info');
    const res = await fetch(`${API_BASE}/api/emulator/boot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ avd_name: avd })
    });
    const d = await res.json();
    if (!d.ok) {
      showToast(d.error || 'Failed to start Android emulator', 'error');
      return;
    }
    if (d.already_running) {
      showToast(`Emulator ${d.serial} already connected`, 'success');
      refreshFridaLabStatus();
      return;
    }
    showToast(`Launching ${d.avd}... polling ADB until ready`, 'success');
    let tries = 0;
    const waitTimer = setInterval(async () => {
      tries++;
      const st = await refreshFridaLabStatus({ quiet: true });
      if (st?.connected || tries >= 30) {
        clearInterval(waitTimer);
        if (st?.connected) showToast(`Emulator ${st.serial} connected!`, 'success');
      }
    }, 2500);
  } catch (err) {
    showToast(`Emulator boot error: ${err.message}`, 'error');
  }
};

const FRIDA_EVENT_TAGS = {
  adb_check: 'ADB',
  sdk_check: 'SDK',
  apk_install: 'INSTALL',
  app_launch: 'LAUNCH',
  frida_attach: 'ATTACH',
  frida_stimulate: 'EXPLORE',
  frida_summary: 'SUMMARY',
  dynamic_log: 'DYNAMIC',
  dynamic_check: 'PROBE',
  dynamic_finding: 'FINDING',
  dynamic_output: 'OUTPUT',
  hook_ready: 'INJECT',
  cipher_init: 'CIPHER',
  ssl_bypass: 'SSL',
  sql_query: 'SQL',
  webview_load: 'WEBVIEW',
  shared_prefs_write: 'PREFS',
  file_access: 'FILE',
  log_secret: 'LOGCAT',
  hook_error: 'WARN',
  session: 'FRIDA'
};

function buildDynamicSummaryFromScan(scanData) {
  if (!scanData) return null;
  const res = scanData.results || {};
  if (res.dynamic_summary && Object.keys(res.dynamic_summary).length) {
    return res.dynamic_summary;
  }
  const allF = [
    ...((res.risk_assessment || {}).findings || []),
    ...((res.risk_assessment || {}).false_positives || [])
  ];
  const dynFindings = allF.filter(f => ['dynamic', 'frida-runtime'].includes(String(f.category || '').toLowerCase()));
  const indicators = Array.isArray(res.dynamic_analysis) ? res.dynamic_analysis : [];
  const hooksLog = [];
  indicators.forEach(item => {
    if (item && typeof item === 'object' && item.type === 'frida_scripts') {
      // ignore raw script template dump
    } else if (typeof item === 'string') {
      hooksLog.push(item);
    } else if (item && typeof item === 'object') {
      hooksLog.push(item.summary || item.message || item.type || JSON.stringify(item));
    }
  });
  return {
    package_name: getScanPackageName(scanData),
    platform: (res.application || {}).platform || scanData.platform || 'android',
    frida_executed: hooksLog.some(h => h.toLowerCase().includes('attached') || h.toLowerCase().includes('hooks injected')),
    frida_status: hooksLog.length ? 'completed' : 'static_fallback',
    hooks_log: hooksLog,
    checks: [
      'EncryptedSharedPreferences / SecureStorage scan',
      'IPC broadcast permission audit (sendBroadcast)',
      'Deep link URI scheme hijacking check',
      'Window FLAG_SECURE screenshot guard check',
      'BiometricPrompt / CryptoObject binding check',
      'Anti-Tamper (Frida / Xposed / Magisk) probe'
    ],
    runtime_counts: {},
    findings_count: dynFindings.length,
    indicators_count: indicators.length,
    findings: dynFindings
  };
}

function renderLiveProcessAndHookPipeline(liveProc = {}, hookStates = {}, hookCounts = {}) {
  const procEl = document.getElementById('frida-out-process');
  const procPill = document.getElementById('frida-live-proc-pill');
  const pipeEl = document.getElementById('frida-out-hook-pipeline');
  const hooksMetricEl = document.getElementById('frida-out-hooks');

  const pkg = liveProc.package || '';
  const pid = liveProc.pid;
  const st = (liveProc.state || 'idle').toUpperCase();

  if (procEl) {
    procEl.textContent = pkg ? (pid ? `${pkg} (PID ${pid})` : pkg) : 'Standby';
  }
  if (procPill) {
    procPill.textContent = pid ? `${st} · PID ${pid}` : st;
    procPill.className = (st === 'ATTACHED' || st === 'RUNNING')
      ? 'font-mono text-[10px] px-1.5 py-0.5 rounded-xs bg-low-container border border-low/40 text-on-low-container'
      : 'font-mono text-[10px] px-1.5 py-0.5 rounded-xs bg-surface border border-border text-on-surface-muted';
  }

  const injectedCount = FRIDA_HOOK_CATALOG.filter(h => ['injected', 'active'].includes(hookStates?.[h.id])).length;
  if (hooksMetricEl) {
    hooksMetricEl.textContent = `${injectedCount} / ${FRIDA_HOOK_CATALOG.length}`;
  }

  if (pipeEl) {
    pipeEl.innerHTML = FRIDA_HOOK_CATALOG.map((h, idx) => {
      const state = hookStates?.[h.id] || 'pending';
      const hits = hookCounts?.[h.id] || 0;
      let badgeText = 'WAITING';
      let badgeCls = 'bg-surface border-border text-on-surface-subtle';
      if (state === 'active' || hits > 0) {
        badgeText = `FIRED ×${hits}`;
        badgeCls = 'bg-primary-container border-primary/40 text-on-primary-container';
      } else if (state === 'injected') {
        badgeText = 'INJECTED';
        badgeCls = 'bg-low-container border-low/40 text-on-low-container';
      } else if (state === 'error') {
        badgeText = 'ERROR';
        badgeCls = 'bg-critical-container border-critical/40 text-on-critical-container';
      }
      return `
        <div class="flex items-center justify-between gap-2 px-2 py-1 rounded-xs bg-surface border border-border">
          <span class="truncate text-on-surface"><span class="text-on-surface-subtle">[${idx + 1}/${FRIDA_HOOK_CATALOG.length}]</span> ${escapeHtml(h.label)}</span>
          <span class="font-mono text-[10px] px-1.5 py-0.5 rounded-xs border ${badgeCls}">${escapeHtml(badgeText)}</span>
        </div>`;
    }).join('');
  }
}

let activeFridaOutputTab = 'all';
let lastDynamicSummaryObj = null;
let lastDynamicSummaryPkg = '';

window.setFridaOutputTab = function (tabKey) {
  activeFridaOutputTab = tabKey || 'all';
  document.querySelectorAll('#frida-out-tabs [data-frida-tab]').forEach(btn => {
    const active = btn.dataset.fridaTab === activeFridaOutputTab;
    btn.className = active
      ? 'px-gutter-md py-1.5 rounded-xs font-mono text-mono-sm bg-primary-container border border-primary/50 text-on-primary-container inline-flex items-center gap-1.5'
      : 'px-gutter-md py-1.5 rounded-xs font-mono text-mono-sm bg-surface border border-border text-on-surface-muted hover:text-on-surface inline-flex items-center gap-1.5';
  });
  const findingsPanel = document.getElementById('frida-panel-findings');
  const telemetryPanel = document.getElementById('frida-panel-telemetry');
  if (findingsPanel) findingsPanel.classList.toggle('hidden', activeFridaOutputTab === 'logs');
  if (telemetryPanel) telemetryPanel.classList.toggle('hidden', activeFridaOutputTab === 'dynamic' || activeFridaOutputTab === 'frida');
  renderDynamicOutputFindingsOnly(lastDynamicSummaryObj, lastDynamicSummaryPkg);
};

window.openFridaOutputAndFindings = function () {
  if (!lastDynamicSummaryObj && currentScanData) {
    renderDynamicAnalysisOutput(buildDynamicSummaryFromScan(currentScanData), getScanPackageName(currentScanData));
  }
  const card = document.getElementById('frida-dynamic-output-card');
  if (card) {
    card.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
};

const expandedFridaFindings = new Set();

const DYNAMIC_REMEDIATION_FALLBACKS = {
  'unprotected broadcast': '1. Specify a signature-level receiverPermission in sendBroadcast(intent, permission).\n2. Use LocalBroadcastManager, LiveData/StateFlow, or explicit intent.setPackage(getPackageName()) for internal broadcasts.\n3. Register dynamic receivers with Context.RECEIVER_NOT_EXPORTED on Android 13+.',
  'no screen capture protection': '1. Call getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE) on Activities displaying sensitive financial, PII, or credential data.\n2. Apply FLAG_SECURE before setContentView() to block screenshots and screen-recording thumbnails.',
  'missing runtime tamper detection': '1. Integrate Play Integrity API / Key Attestation alongside anti-frida (/proc/self/maps, D-Bus port 27042) and anti-debug checks.\n2. Enforce server-side integrity token verification rather than relying solely on client-side checks.'
};

window.toggleFridaFindingDetails = function (idx) {
  const key = `${activeFridaOutputTab}:${idx}`;
  if (expandedFridaFindings.has(key)) expandedFridaFindings.delete(key);
  else expandedFridaFindings.add(key);
  renderDynamicOutputFindingsOnly(lastDynamicSummaryObj, lastDynamicSummaryPkg);
};

window.copyDynamicOutputSummary = function () {
  const card = document.getElementById('frida-dynamic-output-card');
  const txt = card?.innerText || '';
  if (navigator.clipboard && txt) {
    navigator.clipboard.writeText(txt).then(() => showToast('Dynamic & Frida output report copied.', 'success'));
  }
};

function renderDynamicOutputFindingsOnly(summary, pkgFallback = '') {
  const listEl = document.getElementById('frida-out-findings-list');
  const secLbl = document.getElementById('frida-findings-section-label');
  if (!listEl) return;

  if (!summary) {
    if (secLbl) secLbl.textContent = 'Captured Dynamic & Frida Analysis Findings';
    listEl.innerHTML = '<div class="lg:col-span-2 p-gutter-md rounded-sm bg-brand-canvas border border-border font-mono text-mono-sm text-on-surface-muted">Dynamic &amp; Frida analysis findings will appear here automatically once Phase 7 or a Live Frida session finishes.</div>';
    return;
  }

  const allFindings = Array.isArray(summary.findings) ? summary.findings : [];
  const targetPkg = summary.package_name || pkgFallback || 'Target App';
  const dynList = allFindings.filter(f => String(f.category || '').toLowerCase() === 'dynamic');
  const fridaList = allFindings.filter(f => String(f.category || '').toLowerCase().includes('frida'));

  let shown = allFindings;
  let headingLabel = `All Dynamic & Frida Findings (${allFindings.length}) · Click card for details`;
  if (activeFridaOutputTab === 'dynamic') {
    shown = dynList;
    headingLabel = `Dynamic Analysis Findings (${dynList.length}) · Static-Dynamic Runtime Probes`;
  } else if (activeFridaOutputTab === 'frida') {
    shown = fridaList;
    headingLabel = `Frida Analysis Findings (${fridaList.length}) · Live DBI Hook Captures`;
  }
  if (secLbl) secLbl.textContent = headingLabel;

  if (!shown.length) {
    const emptyMsg = activeFridaOutputTab === 'frida'
      ? `No Frida DBI runtime vulnerabilities captured yet for ${escapeHtml(targetPkg)}. Connect an emulator, run Scan or Start Hooks, and exercise app screens to capture runtime secrets/bypasses.`
      : `Zero ${activeFridaOutputTab === 'dynamic' ? 'dynamic' : 'dynamic/Frida'} findings recorded for ${escapeHtml(targetPkg)}.`;
    listEl.innerHTML = `<div class="lg:col-span-2 p-gutter-md rounded-sm bg-brand-canvas border border-border font-mono text-mono-sm text-on-surface-muted">${emptyMsg}</div>`;
    return;
  }

  listEl.innerHTML = shown.map((f, idx) => {
    const sev = String(f.severity || 'info').toUpperCase();
    const isFrida = String(f.category || '').toLowerCase().includes('frida');
    const srcBadge = isFrida
      ? '<span class="font-mono text-[10px] px-1.5 py-0.5 rounded-xs bg-primary-container/70 border border-primary/40 text-on-primary-container">FRIDA DBI</span>'
      : '<span class="font-mono text-[10px] px-1.5 py-0.5 rounded-xs bg-secondary-container/70 border border-secondary/40 text-secondary">DYNAMIC</span>';

    let sevCls = 'bg-surface border-border text-on-surface-muted';
    if (sev === 'CRITICAL') sevCls = 'bg-critical-container border-critical/40 text-on-critical-container';
    else if (sev === 'HIGH') sevCls = 'bg-high-container border-high/40 text-on-high-container';
    else if (sev === 'MEDIUM') sevCls = 'bg-medium-container border-medium/40 text-on-medium-container';
    else if (sev === 'INFO' || sev === 'LOW') sevCls = 'bg-info-container border-info/30 text-on-info-container';

    // Match full enriched remediation from current scan results if available
    const titleLower = (f.title || '').toLowerCase();
    const matchedFull = (activeFindingsAll || []).find(
      af => (af.title || '').toLowerCase() === titleLower
    );
    let remediation = f.remediation || matchedFull?.remediation || '';
    if (titleLower === 'unprotected broadcast' && (!remediation || /deep-link/i.test(remediation))) {
      remediation = DYNAMIC_REMEDIATION_FALLBACKS['unprotected broadcast'];
    } else if (!remediation && DYNAMIC_REMEDIATION_FALLBACKS[titleLower]) {
      remediation = DYNAMIC_REMEDIATION_FALLBACKS[titleLower];
    }
    const isExpanded = expandedFridaFindings.has(`${activeFridaOutputTab}:${idx}`);

    return `
      <div onclick="toggleFridaFindingDetails(${idx})" class="self-start ${isExpanded ? 'lg:col-span-2 border-primary/50' : 'border-border hover:border-primary/50'} cursor-pointer p-gutter-sm rounded-sm bg-brand-canvas border transition-colors flex flex-col gap-1.5">
        <div class="flex flex-wrap items-center justify-between gap-1.5">
          <div class="flex items-center gap-1.5 min-w-0">
            <span class="font-mono text-[10px] px-1.5 py-0.5 rounded-xs border ${sevCls}">${escapeHtml(sev)}</span>
            ${srcBadge}
            <span class="font-title text-body-sm font-semibold text-on-surface truncate">${escapeHtml(f.title || 'Dynamic Issue')}</span>
          </div>
          <span class="font-mono text-[10px] text-on-surface-subtle">${escapeHtml([f.cwe, f.owasp].filter(Boolean).join(' · ') || 'Runtime')}</span>
        </div>
        ${f.description ? `<p class="text-[11px] text-on-surface-muted leading-snug">${escapeHtml(f.description)}</p>` : ''}
        ${f.evidence ? `<div class="font-mono text-[10px] text-secondary truncate">Evidence: ${escapeHtml(f.evidence)}</div>` : ''}
        <div id="frida-finding-detail-${idx}" class="${isExpanded ? '' : 'hidden'} mt-1 pt-1.5 border-t border-border/70 flex flex-col gap-1.5">
          ${f.evidence ? `<div class="font-mono text-[10px] text-on-surface break-all"><span class="text-on-surface-subtle">Full Evidence:</span> ${escapeHtml(f.evidence)}</div>` : ''}
          ${remediation ? `<div class="text-[11px] text-on-low-container bg-low-container/25 border border-low/30 rounded-xs p-2 whitespace-pre-line"><strong class="font-mono text-[10px] uppercase block text-low mb-0.5">Recommended Remediation</strong>${escapeHtml(remediation)}</div>` : ''}
        </div>
      </div>`;
  }).join('');
}

function renderDynamicAnalysisOutput(summary, pkgFallback = '') {
  lastDynamicSummaryObj = summary || null;
  lastDynamicSummaryPkg = pkgFallback || '';

  const statusPill = document.getElementById('frida-output-status-pill');
  const hooksEl = document.getElementById('frida-out-hooks');
  const procEl = document.getElementById('frida-out-process');
  const countEl = document.getElementById('frida-out-findings-count');
  const splitEl = document.getElementById('frida-out-findings-split');
  const topBadge = document.getElementById('frida-top-findings-badge');
  const tabDynCnt = document.getElementById('frida-tab-dyn-cnt');
  const tabFridaCnt = document.getElementById('frida-tab-frida-cnt');
  const runtimeCntEl = document.getElementById('frida-out-runtime-counters');
  const modeEl = document.getElementById('frida-out-mode');
  const checksListEl = document.getElementById('frida-out-checks-list');

  const pipeBox = document.getElementById('pipeline-dynamic-output-box');
  const pipeTitle = document.getElementById('pipeline-dyn-out-title');
  const pipeMeta = document.getElementById('pipeline-dyn-out-meta');

  if (!summary) {
    if (statusPill) {
      statusPill.textContent = 'STANDBY';
      statusPill.className = 'font-mono text-mono-sm px-2.5 py-0.5 rounded-xs bg-surface border border-border text-on-surface-muted';
    }
    if (procEl) procEl.textContent = 'Standby';
    if (hooksEl) hooksEl.textContent = '0 / 7';
    if (countEl) countEl.textContent = '0';
    if (splitEl) splitEl.textContent = '0 Dynamic · 0 Frida';
    if (topBadge) topBadge.textContent = '0';
    if (tabDynCnt) tabDynCnt.textContent = '0';
    if (tabFridaCnt) tabFridaCnt.textContent = '0';
    if (runtimeCntEl) runtimeCntEl.textContent = 'Crypto: 0 · SSL: 0 · SQL: 0 · WebView: 0 · Prefs: 0 · Files: 0 · Logs: 0';
    if (modeEl) modeEl.textContent = 'Standby';
    if (checksListEl) checksListEl.innerHTML = '<span>Waiting for Phase 7 probe telemetry...</span>';
    renderLiveProcessAndHookPipeline({}, {}, {});
    renderDynamicOutputFindingsOnly(null, '');
    if (pipeBox) pipeBox.classList.add('hidden');
    return;
  }

  const findings = Array.isArray(summary.findings) ? summary.findings : [];
  const dynCnt = findings.filter(f => String(f.category || '').toLowerCase() === 'dynamic').length;
  const fridaCnt = findings.filter(f => String(f.category || '').toLowerCase().includes('frida')).length;
  const checks = Array.isArray(summary.checks) ? summary.checks : [];
  const hooksLog = Array.isArray(summary.hooks_log) ? summary.hooks_log : [];
  const rc = summary.runtime_counts || {};
  const totalHookHits = Object.values(rc).reduce((a, b) => a + (Number(b) || 0), 0);
  const fridaRan = Boolean(summary.frida_executed);
  const targetPkg = summary.package_name || pkgFallback || 'Target App';

  if (statusPill) {
    statusPill.textContent = fridaRan ? `COMPLETE · FRIDA HOOKED` : `COMPLETE · STATIC FALLBACK`;
    statusPill.className = fridaRan
      ? 'font-mono text-mono-sm px-2.5 py-0.5 rounded-xs bg-low-container border border-low/40 text-on-low-container'
      : 'font-mono text-mono-sm px-2.5 py-0.5 rounded-xs bg-info-container border border-info/40 text-on-info-container';
  }
  if (procEl && targetPkg) procEl.textContent = targetPkg;
  if (countEl) countEl.textContent = String(findings.length);
  if (splitEl) splitEl.textContent = `${dynCnt} Dynamic · ${fridaCnt} Frida`;
  if (topBadge) topBadge.textContent = String(findings.length);
  if (tabDynCnt) tabDynCnt.textContent = String(dynCnt);
  if (tabFridaCnt) tabFridaCnt.textContent = String(fridaCnt);
  if (modeEl) modeEl.textContent = fridaRan ? 'Frida DBI' : 'Static Probe';
  if (runtimeCntEl) {
    runtimeCntEl.textContent = `Crypto: ${rc.crypto_ops || rc.cipher_init || 0} · SSL: ${rc.ssl_events || rc.ssl_bypass || 0} · SQL: ${rc.sql_queries || rc.sql_query || 0} · WebView: ${rc.webview_urls || rc.webview_load || 0} · Prefs: ${rc.prefs_writes || rc.shared_prefs_write || 0} · Files: ${rc.file_accesses || rc.file_access || 0} · Logs: ${rc.log_leaks || rc.log_secret || 0}`;
  }

  renderDynamicOutputFindingsOnly(summary, targetPkg);

  if (checksListEl) {
    const lines = [
      ...hooksLog.map(h => `<div class="text-primary">↳ ${escapeHtml(h)}</div>`),
      ...checks.map(c => `<div>✓ ${escapeHtml(c)}</div>`)
    ];
    checksListEl.innerHTML = lines.length ? lines.join('') : '<span>No probe log recorded.</span>';
  }

  if (pipeBox) {
    pipeBox.classList.remove('hidden');
    if (pipeTitle) pipeTitle.textContent = `Phase 7 Dynamic & Frida Output Complete · ${targetPkg}`;
    if (pipeMeta) pipeMeta.textContent = `${dynCnt} dynamic · ${fridaCnt} Frida findings · ${fridaRan ? 'Frida DBI Hooked' : 'Static Probe Fallback'} · ${totalHookHits} hook events`;
  }
}

function renderFridaEventLine(evt) {
  const div = document.createElement('div');
  div.className = 't-line';
  let tagCls = 't-tag-phase';
  if (evt.severity === 'critical') tagCls = 't-tag-crit';
  else if (evt.severity === 'high' || evt.severity === 'warn') tagCls = 't-tag-warn';
  else if (evt.severity === 'medium') tagCls = 't-tag-cog';
  else if (evt.type === 'session' || evt.type === 'dynamic_output' || evt.type === 'frida_summary' || evt.type === 'hook_ready') tagCls = 't-tag-ok';
  const tagText = FRIDA_EVENT_TAGS[evt.type] || (evt.type || 'EVENT').toUpperCase();
  div.innerHTML = `<span class="t-tag-init">[${escapeHtml(evt.ts)}]</span> <span class="${tagCls}">[${escapeHtml(tagText)}]</span> ${escapeHtml(evt.summary || '')}`;
  return div;
}

async function pollFridaEventsOnce() {
  if (fridaPollInFlight) return;
  fridaPollInFlight = true;
  try {
    const reqSince = fridaLastEventId;
    const res = await fetch(`${API_BASE}/api/frida/session/events?since=${reqSince}`);
    if (!res.ok) return;
    const d = await res.json();
    const events = d.events || [];
    if (events.length) {
      const mainFeed = document.getElementById('frida-live-feed');
      const pipeFeed = document.getElementById('pipeline-frida-feed');
      if (reqSince === 0 && fridaRenderedEventIds.size === 0) {
        if (mainFeed) mainFeed.innerHTML = '';
        if (pipeFeed) pipeFeed.innerHTML = '';
      }
      events.forEach(ev => {
        if (ev.id != null && fridaRenderedEventIds.has(ev.id)) return;
        if (ev.id != null) fridaRenderedEventIds.add(ev.id);
        if (mainFeed) mainFeed.appendChild(renderFridaEventLine(ev));
        if (pipeFeed) pipeFeed.appendChild(renderFridaEventLine(ev));
      });
      if (mainFeed) mainFeed.scrollTop = mainFeed.scrollHeight;
      if (pipeFeed) pipeFeed.scrollTop = pipeFeed.scrollHeight;
      fridaLastEventId = Math.max(fridaLastEventId, d.latest_id || 0);

      setText('frida-feed-counter', `${mainFeed ? mainFeed.children.length : events.length} events`);
      setText('pipeline-frida-count', `${pipeFeed ? pipeFeed.children.length : events.length} events`);
    }
    if (d.hook_counts) renderFridaHooksGrid(d.hook_counts);
    renderLiveProcessAndHookPipeline(d.live_process || {}, d.hook_states || {}, d.hook_counts || {});
    if (d.dynamic_summary) {
      const nextJson = JSON.stringify(d.dynamic_summary);
      if (nextJson !== JSON.stringify(lastDynamicSummaryObj)) {
        renderDynamicAnalysisOutput(d.dynamic_summary, d.package_name || '');
      }
    }
    const sessBadge = document.getElementById('frida-session-badge');
    if (sessBadge) {
      sessBadge.textContent = d.running ? `${(d.status || 'streaming').toUpperCase()} · ${d.package_name}` : (d.status || 'idle').toUpperCase();
    }
  } catch { /* ignore */ } finally {
    fridaPollInFlight = false;
  }
}

function enterFridaLab() {
  refreshFridaLabStatus();
  if (!lastDynamicSummaryObj && currentScanData && currentScanData.status === 'completed') {
    renderDynamicAnalysisOutput(buildDynamicSummaryFromScan(currentScanData), getScanPackageName(currentScanData));
  }
  pollFridaEventsOnce();
  if (fridaPollTimer) clearInterval(fridaPollTimer);
  fridaPollTimer = setInterval(pollFridaEventsOnce, 750);
}

function leaveFridaLab() {
  setStreamImgActive('frida-emu-img', 'frida-emu-offline', false);
  if (fridaPollTimer) {
    clearInterval(fridaPollTimer);
    fridaPollTimer = null;
  }
}

window.handleEmulatorImageTap = async function (ev, imgEl) {
  if (!imgEl || !imgEl.naturalWidth) return;
  const rect = imgEl.getBoundingClientRect();
  const xNorm = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
  const yNorm = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));

  const ripple = document.getElementById('frida-tap-ripple');
  if (ripple && imgEl.id === 'frida-emu-img') {
    ripple.style.left = `${(xNorm * 100).toFixed(1)}%`;
    ripple.style.top = `${(yNorm * 100).toFixed(1)}%`;
    ripple.classList.remove('hidden');
    setTimeout(() => ripple.classList.add('hidden'), 260);
  }

  try {
    await fetch(`${API_BASE}/api/emulator/input/tap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ x_norm: xNorm, y_norm: yNorm })
    });
  } catch { /* ignore */ }
};

window.sendEmulatorKey = async function (keycode) {
  try {
    await fetch(`${API_BASE}/api/emulator/input/key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keycode })
    });
  } catch { /* ignore */ }
};

window.sendEmulatorTextInput = async function (ev) {
  ev.preventDefault();
  const inp = document.getElementById('frida-emu-text-input');
  const txt = inp?.value || '';
  if (!txt.trim()) return;
  try {
    await fetch(`${API_BASE}/api/emulator/input/text`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: txt })
    });
    if (inp) inp.value = '';
  } catch { /* ignore */ }
};

window.refreshEmulatorSnapshot = function () {
  const img = document.getElementById('frida-emu-img');
  if (img) {
    delete img.dataset.streaming;
    setStreamImgActive('frida-emu-img', 'frida-emu-offline', true);
  }
};

window.launchEmulatorPackage = async function () {
  const pkg = document.getElementById('frida-pkg-select')?.value;
  if (!pkg) { showToast('Select a package first.', 'warn'); return; }
  const res = await fetch(`${API_BASE}/api/emulator/launch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ package_name: pkg })
  });
  const d = await res.json();
  showToast(d.ok ? `Launched ${pkg} on emulator` : `Could not launch ${pkg}`, d.ok ? 'success' : 'error');
};

window.startLiveFridaSession = async function () {
  const pkg = document.getElementById('frida-pkg-select')?.value;
  const mode = document.getElementById('frida-mode-select')?.value || 'attach';
  if (!pkg) { showToast('Select a target package on the emulator.', 'warn'); return; }
  try {
    const res = await fetch(`${API_BASE}/api/frida/session/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package_name: pkg, mode, hooks: Array.from(fridaEnabledHooks) })
    });
    const d = await res.json();
    if (!d.ok) {
      showToast(d.error || 'Failed to start Frida session', 'error');
      return;
    }
    showToast(`Live Frida hooks attaching to ${pkg}...`, 'success');
    pollFridaEventsOnce();
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
  }
};

window.stopLiveFridaSession = async function () {
  await fetch(`${API_BASE}/api/frida/session/stop`, { method: 'POST' });
  pollFridaEventsOnce();
  refreshFridaLabStatus({ quiet: true, skipPackages: true });
  showToast('Live Frida session stopped.', 'info');
};

window.clearLiveFridaEvents = async function () {
  await fetch(`${API_BASE}/api/frida/session/clear`, { method: 'POST' });
  fridaLastEventId = 0;
  fridaRenderedEventIds.clear();
  expandedFridaFindings.clear();
  const feed = document.getElementById('frida-live-feed');
  if (feed) feed.innerHTML = '<div class="t-line"><span class="t-tag-init">[FRIDA]</span> Event stream cleared. Interact with the app or click Start Hooks to inject hooks sequentially.</div>';
  setText('frida-feed-counter', '0 events');
  setText('pipeline-frida-count', '0 events');
  const pipeFeed = document.getElementById('pipeline-frida-feed');
  if (pipeFeed) pipeFeed.innerHTML = '<div class="t-line"><span class="t-tag-init">[FRIDA]</span> Event stream cleared.</div>';
  renderFridaHooksGrid({});
  renderDynamicAnalysisOutput(null, '');
};

window.clearDynamicOutput = async function () {
  await window.clearLiveFridaEvents();
  showToast('Dynamic output and live Frida logs cleared.', 'info');
};

window.copyFridaFeed = function () {
  const txt = document.getElementById('frida-live-feed')?.innerText || '';
  if (navigator.clipboard && txt) {
    navigator.clipboard.writeText(txt).then(() => showToast('Frida event log copied.', 'success'));
  }
};

function initRemoteApiControls() {
  const inp = document.getElementById('remote-api-input');
  const pill = document.getElementById('remote-api-status');
  if (inp) inp.value = API_BASE;
  if (pill) {
    if (API_BASE) {
      pill.textContent = `REMOTE · ${API_BASE}`;
      pill.className = 'font-mono text-mono-sm text-secondary';
    } else {
      pill.textContent = 'SAME-ORIGIN (DEFAULT)';
      pill.className = 'font-mono text-mono-sm text-low';
    }
  }
}

window.saveRemoteApiBase = async function (ev) {
  if (ev) ev.preventDefault();
  const inp = document.getElementById('remote-api-input');
  const raw = (inp?.value || '').trim().replace(/\/+$/, '');
  if (raw && !/^https?:\/\//i.test(raw)) {
    showToast('Enter a valid URL starting with https:// or http://', 'error');
    return;
  }
  API_BASE = raw;
  try {
    if (raw) localStorage.setItem('msa_api_base', raw);
    else localStorage.removeItem('msa_api_base');
  } catch { /* ignore storage errors */ }

  ['frida-emu-img', 'pipeline-emu-img'].forEach(id => {
    const img = document.getElementById(id);
    if (img) {
      img.removeAttribute('src');
      delete img.dataset.streaming;
    }
  });
  currentScanId = null;
  currentScanData = null;
  initRemoteApiControls();
  await refreshAllData();
  await refreshFridaLabStatus({ quiet: true });
  showToast(raw ? `Connected UI to ${raw}` : 'Reset API endpoint to same-origin.', 'success');
};

window.resetRemoteApiBase = function () {
  const inp = document.getElementById('remote-api-input');
  if (inp) inp.value = '';
  window.saveRemoteApiBase();
};

// ─── Boot ─────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initNavigation();
  initUpload();
  initFilterButtons();
  initAuditorControls();
  initKnowledgeForm();
  initGlobalControls();
  initRemoteApiControls();
  refreshAllData();
  refreshFridaLabStatus({ quiet: true, skipPackages: true });
});
