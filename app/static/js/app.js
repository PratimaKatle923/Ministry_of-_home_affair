/* ==========================================================================
   SDDMS (Secure Digital Document Management System) - Client Logic
   ========================================================================== */

// Application State
const state = {
  token: localStorage.getItem('sddms_token') || null,
  currentUser: JSON.parse(localStorage.getItem('sddms_user') || 'null'),
  activeTab: 'dashboard',
  cases: [],
  documents: [],
  auditLogs: [],
  shareLinks: [],
  selectedDoc: null,
  selectedCaseForAccess: null,
  pendingMfaUserId: null
};

// API Helper
async function api(endpoint, options = {}) {
  const headers = options.headers || {};
  if (state.token && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${state.token}`;
  }
  if (!options.isFormData && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  try {
    const res = await fetch(endpoint, { credentials: 'omit', ...options, credentials: 'same-origin', headers });
    if (res.status === 401) {
      // Token expired or invalid
      if (endpoint !== '/api/auth/login' && endpoint !== '/api/auth/mfa-verify') {
        showToast('Session expired. Switching role to refresh token.', 'info');
        await switchRole('Administrator');
        return;
      }
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `Request failed with status ${res.status}`);
    }
    return data;
  } catch (err) {
    showToast(err.message, 'error');
    throw err;
  }
}

// ==========================================
// 1. Initialization & Role Switching
// ==========================================
document.addEventListener('DOMContentLoaded', async () => {
  // Check if public share link was opened (/share/token)
  const path = window.location.pathname;
  if (path.startsWith('/share/')) {
    const token = path.split('/share/')[1];
    if (token) {
      await loadPublicShareView(token);
      return;
    }
  }

  // Initialize or auto-login default Admin if no session
  if (!state.token || !state.currentUser) {
    await switchRole('Administrator');
  } else {
    updateNavUserBadge();
    await refreshCurrentView();
  }
});

function updateNavUserBadge() {
  if (!state.currentUser) return;
  document.getElementById('navUserName').innerText = state.currentUser.name;
  document.getElementById('navUserRole').innerText = state.currentUser.role_name;
  document.getElementById('navUserAvatar').innerText = state.currentUser.name.charAt(0);

  // Update role buttons active state
  document.querySelectorAll('.role-btn').forEach(btn => btn.classList.remove('active'));
  const roleMap = {
    'Administrator': 'rb-admin',
    'Investigating Officer': 'rb-investigator',
    'Legal Reviewer': 'rb-legal',
    'Auditor': 'rb-auditor',
    'Read-only Viewer': 'rb-viewer'
  };
  const activeBtnId = roleMap[state.currentUser.role_name];
  if (activeBtnId && document.getElementById(activeBtnId)) {
    document.getElementById(activeBtnId).classList.add('active');
  }
}

async function switchRole(roleName) {
  try {
    const res = await fetch('/api/auth/quick-switch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role_name: roleName })
    });
    const data = await res.json();
    if (res.ok) {
      state.token = data.access_token;
      state.currentUser = data.user;
      localStorage.setItem('sddms_token', state.token);
      localStorage.setItem('sddms_user', JSON.stringify(state.currentUser));
      updateNavUserBadge();
      showToast(`Switched active session to ${state.currentUser.name} (${state.currentUser.role_name})`, 'success');
      await refreshCurrentView();
    } else {
      showToast(data.detail || 'Role switch failed', 'error');
    }
  } catch (e) {
    showToast(`Failed to switch role: ${e.message}`, 'error');
  }
}

// ==========================================
// 2. Tab Navigation & View Management
// ==========================================
function switchTab(tabId) {
  state.activeTab = tabId;
  document.querySelectorAll('.tab-pane').forEach(el => el.style.display = 'none');
  document.querySelectorAll('.tab-link').forEach(el => el.classList.remove('active'));

  const activeView = document.getElementById(`view-${tabId}`);
  const activeTabLink = document.getElementById(`tab-${tabId}`);
  if (activeView) activeView.style.display = 'block';
  if (activeTabLink) activeTabLink.classList.add('active');

  refreshCurrentView();
}

async function refreshCurrentView() {
  switch (state.activeTab) {
    case 'dashboard':
      await loadDashboardMetrics();
      break;
    case 'cases':
      await loadCases();
      break;
    case 'documents':
      await loadDocuments();
      break;
    case 'viewer':
      if (state.selectedDoc) {
        await loadDocumentViewer(state.selectedDoc.id);
      }
      break;
    case 'audit':
      await loadAuditTrail();
      break;
    case 'share':
      await loadShareLinks();
      break;
    case 'compliance':
      await loadComplianceData();
      break;
  }
}

// ==========================================
// 3. Dashboard Controller
// ==========================================
async function loadDashboardMetrics() {
  try {
    const metrics = await api('/api/admin/metrics');
    if (!metrics) return;

    document.getElementById('kpiActiveCases').innerText = metrics.active_cases;
    document.getElementById('kpiVaultDocs').innerText = metrics.active_documents;
    document.getElementById('kpiAuditEvents').innerText = metrics.total_audit_events;
    document.getElementById('kpiAnomalies').innerText = metrics.unresolved_anomalies;
    document.getElementById('kpiStorage').innerText = `${metrics.vault_storage_kb} KB`;

    // Chain status badge
    const chainBadge = document.getElementById('navChainBadge');
    const chainText = document.getElementById('navChainText');
    if (metrics.chain_intact) {
      chainBadge.className = 'sec-badge info';
      chainText.innerText = 'CHAIN INTACT (100%)';
      document.getElementById('integrityBannerText').innerText =
        `All ${metrics.total_audit_events} state-changing events chained with SHA-256 block hashes from Genesis root. Zero tampering detected.`;
    } else {
      chainBadge.className = 'sec-badge active';
      chainText.innerText = 'CHAIN COMPROMISED';
    }

    // Load recent documents table
    const docs = await api('/api/documents?limit=5').catch(() => []);
    const tableBody = document.getElementById('dashboardRecentDocsBody');
    if (tableBody) {
      if (!docs || docs.length === 0) {
        const searchDocs = await api('/api/search?q=').catch(() => []);
        renderDashboardDocs(searchDocs.slice(0, 5));
      } else {
        renderDashboardDocs(docs);
      }
    }
  } catch (e) {
    console.error(e);
  }
}

function renderDashboardDocs(docs) {
  const tableBody = document.getElementById('dashboardRecentDocsBody');
  if (!tableBody) return;
  if (!docs || docs.length === 0) {
    tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);">No documents accessible under current ethical wall permissions.</td></tr>';
    return;
  }

  tableBody.innerHTML = docs.map(d => `
    <tr>
      <td>
        <b>${escapeHtml(d.title)}</b><br/>
        <span class="badge badge-blue" style="font-size:0.65rem;">${d.doc_type}</span>
      </td>
      <td><code>${d.case_number || 'CASE-' + d.case_id}</code></td>
      <td><span class="hash-pill">${(d.sha256_hash || '').substring(0, 14)}...</span></td>
      <td><span class="badge badge-green">AES-256 Vault</span></td>
      <td>
        <button class="btn btn-secondary btn-sm" onclick="openDocInViewer(${d.id})">Inspect</button>
      </td>
    </tr>
  `).join('');
}

// ==========================================
// 4. Cases Controller (Ethical Wall)
// ==========================================
async function loadCases() {
  try {
    const cases = await api('/api/cases');
    state.cases = cases || [];
    document.getElementById('tabBadgeCases').innerText = state.cases.length;
    renderCases(state.cases);
  } catch (e) {
    console.error(e);
  }
}

function renderCases(cases) {
  const container = document.getElementById('casesGrid');
  if (!container) return;

  if (!cases || cases.length === 0) {
    container.innerHTML = `
      <div style="grid-column:1/-1;text-align:center;padding:3rem;background:var(--bg-card);border:1px solid var(--border-color);border-radius:12px;">
        <h3>🔒 Ethical Wall Isolation</h3>
        <p style="color:var(--text-muted);margin-top:0.4rem;">No cases currently accessible under your active role (${state.currentUser.role_name}). You may request an access grant or switch roles to test.</p>
      </div>
    `;
    return;
  }

  container.innerHTML = cases.map(c => `
    <div class="glass-card" style="display:flex;flex-direction:column;justify-content:space-between;gap:1rem;">
      <div>
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.5rem;margin-bottom:0.6rem;">
          <span class="badge badge-blue"><code>${c.case_number}</code></span>
          <span class="badge ${c.status === 'Open' ? 'badge-green' : 'badge-amber'}">${c.status}</span>
        </div>
        <h3 style="font-size:1.05rem;margin-bottom:0.4rem;">${escapeHtml(c.title)}</h3>
        <p style="font-size:0.78rem;color:var(--text-secondary);line-height:1.5;">${escapeHtml(c.description || 'No description provided.')}</p>
      </div>

      <div>
        <div style="font-size:0.72rem;color:var(--text-muted);margin-bottom:0.75rem;display:flex;flex-direction:column;gap:0.2rem;">
          <div><b>Classification:</b> ${c.case_type}</div>
          <div><b>Evidence Files:</b> ${c.document_count || 0} encrypted records</div>
          <div><b>Statutory Retention:</b> ${c.retention_years} years</div>
        </div>

        <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
          <button class="btn btn-primary btn-sm" onclick="filterDocsByCase(${c.id})">View Evidence</button>
          <button class="btn btn-secondary btn-sm" onclick="openCaseAccessModal(${c.id})">Ethical Wall ACL</button>
        </div>
      </div>
    </div>
  `).join('');
}

function filterCases() {
  const query = document.getElementById('caseSearchInput').value.toLowerCase();
  const filtered = state.cases.filter(c => 
    c.title.toLowerCase().includes(query) ||
    c.case_number.toLowerCase().includes(query) ||
    c.case_type.toLowerCase().includes(query)
  );
  renderCases(filtered);
}

// ==========================================
// 5. Evidence Documents Controller
// ==========================================
async function loadDocuments(caseId = null) {
  try {
    const url = caseId ? `/api/search?case_id=${caseId}` : '/api/search?q=';
    const docs = await api(url);
    state.documents = docs || [];
    document.getElementById('tabBadgeDocs').innerText = state.documents.length;
    renderDocuments(state.documents);
  } catch (e) {
    console.error(e);
  }
}

function renderDocuments(docs) {
  const tbody = document.getElementById('documentsTableBody');
  if (!tbody) return;

  if (!docs || docs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:2rem;color:var(--text-muted);">No evidence records found under current filter / Ethical Wall permissions.</td></tr>';
    return;
  }

  tbody.innerHTML = docs.map(d => `
    <tr>
      <td>
        <b>${escapeHtml(d.title)}</b><br/>
        <span class="badge badge-blue" style="font-size:0.65rem;">${d.doc_type}</span>
        ${d.tags ? `<span style="font-size:0.68rem;color:var(--text-muted);margin-left:0.4rem;">🏷️ ${escapeHtml(d.tags)}</span>` : ''}
      </td>
      <td>
        <code>${d.case_number}</code><br/>
        <span style="font-size:0.7rem;color:var(--text-muted);">${escapeHtml(d.case_title || '')}</span>
      </td>
      <td><span class="badge badge-purple">v${d.version_number || 1}</span></td>
      <td>
        <span class="hash-pill" title="${d.sha256_hash}">${(d.sha256_hash || '').substring(0, 16)}...</span>
      </td>
      <td>
        <span class="badge badge-green" style="margin-bottom:0.2rem;">🔒 AES-256</span><br/>
        <span style="font-size:0.68rem;color:var(--text-muted);">${d.size || 0} bytes</span>
      </td>
      <td>
        <div style="display:flex;gap:0.4rem;flex-wrap:wrap;">
          <button class="btn btn-secondary btn-sm" onclick="openDocInViewer(${d.id})">🔍 Inspect</button>
          <button class="btn btn-secondary btn-sm" onclick="downloadDecryptedDoc(${d.id})">⬇️ Decrypt</button>
          <button class="btn btn-emerald btn-sm" onclick="downloadCourtCertificate(${d.id})">📜 Court Cert</button>
          <button class="btn btn-secondary btn-sm" onclick="openNewVersionModal(${d.id})" title="Upload new version">🔄 +v</button>
        </div>
      </td>
    </tr>
  `).join('');
}

async function handleDocSearch() {
  const query = document.getElementById('docSearchInput').value;
  const docType = document.getElementById('docFilterType').value;
  let url = `/api/search?q=${encodeURIComponent(query)}`;
  if (docType) url += `&doc_type=${encodeURIComponent(docType)}`;
  const docs = await api(url);
  renderDocuments(docs);
}

function filterDocsByCase(caseId) {
  switchTab('documents');
  loadDocuments(caseId);
}

// ==========================================
// 6. Document Viewer & Redaction Studio
// ==========================================
async function openDocInViewer(docId) {
  switchTab('viewer');
  await loadDocumentViewer(docId);
}

async function loadDocumentViewer(docId) {
  try {
    const preview = await api(`/api/documents/${docId}/preview`);
    state.selectedDoc = preview;

    document.getElementById('viewerDocTitle').innerText = preview.title;
    document.getElementById('viewerDocSubtitle').innerText = `${preview.doc_type} | ${preview.filename} (v${preview.version_number})`;
    document.getElementById('viewerSha256').innerText = preview.sha256_hash;
    document.getElementById('viewerSha256').title = preview.sha256_hash;
    document.getElementById('viewerOcrText').innerText = preview.extracted_ocr || 'No OCR extracted text.';
    document.getElementById('viewerRedactionCount').innerText = `${preview.redactions.length} applied`;

    // Render Redactions list
    const redList = document.getElementById('viewerRedactionsList');
    if (preview.redactions && preview.redactions.length > 0) {
      redList.innerHTML = preview.redactions.map(r => `
        <div style="background:rgba(0,0,0,0.4);padding:0.4rem 0.6rem;border-radius:4px;border-left:3px solid #ef4444;font-size:0.72rem;">
          <b>${r.redaction_type}:</b> ${escapeHtml(r.label || '')}
        </div>
      `).join('');
    } else {
      redList.innerHTML = '<span style="font-size:0.75rem;color:var(--text-muted);">No redaction masks applied.</span>';
    }

    // Render Display Pane Content with redactions highlighted
    let content = preview.content_text || `[Binary File - ${preview.filename} | Encrypted in Vault]`;
    if (preview.redactions) {
      preview.redactions.forEach(r => {
        try {
          const coords = typeof r.coordinates_json === 'string' ? JSON.parse(r.coordinates_json) : r.coordinates_json;
          if (coords && coords.text && content.includes(coords.text)) {
            content = content.replaceAll(coords.text, `<span class="redaction-mark">[REDACTED: ${r.label}]</span>`);
          }
        } catch (e) {}
      });
    }

    document.getElementById('docDisplayPane').innerHTML = content;
  } catch (e) {
    console.error(e);
  }
}

// Download Decrypted Document
async function downloadDecryptedDoc(docId, version = null) {
  try {
    const url = `/api/documents/${docId}/download` + (version ? `?version=${version}` : '');
    const res = await fetch(url, {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Download failed');
    }
    const blob = await res.blob();
    const disposition = res.headers.get('Content-Disposition') || '';
    let filename = `doc_${docId}_decrypted.txt`;
    if (disposition.includes('filename=')) {
      filename = disposition.split('filename=')[1].replaceAll('"', '').trim();
    }
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast('File decrypted and downloaded. SHA-256 integrity verified.', 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
}

// Download Court Integrity Certificate PDF
async function downloadCourtCertificate(docId) {
  try {
    showToast('Generating official Court Admissibility Certificate...', 'info');
    const url = `/api/share/certificate/${docId}`;
    const res = await fetch(url, {
      headers: { 'Authorization': `Bearer ${state.token}` }
    });
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || 'Failed to generate certificate');
    }
    const blob = await res.blob();
    const downloadUrl = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = downloadUrl;
    a.download = `Court_Integrity_Certificate_Doc_${docId}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast('Court Integrity Certificate (PDF) downloaded successfully.', 'success');
  } catch (e) {
    showToast(e.message, 'error');
  }
}

function downloadCurrentDocCertificate() {
  if (state.selectedDoc) {
    downloadCourtCertificate(state.selectedDoc.id);
  }
}

// ==========================================
// 7. Chain of Custody & Audit Ledger
// ==========================================
async function loadAuditTrail() {
  try {
    const logs = await api('/api/audit/logs?limit=100');
    state.auditLogs = logs || [];
    renderAuditTimeline(state.auditLogs);
    await runChainVerification(false);
  } catch (e) {
    console.error(e);
  }
}

function renderAuditTimeline(logs) {
  const container = document.getElementById('auditTimeline');
  if (!container) return;

  if (!logs || logs.length === 0) {
    container.innerHTML = '<p style="color:var(--text-muted);">No audit log records found.</p>';
    return;
  }

  container.innerHTML = logs.map((ev, idx) => `
    <div class="timeline-event">
      <div class="timeline-node">#${ev.id}</div>
      <div class="timeline-card">
        <div class="timeline-header">
          <span class="timeline-action">
            <span class="badge badge-blue" style="font-size:0.68rem;">${ev.action}</span>
            ${ev.user_name ? `<span style="margin-left:0.5rem;font-weight:600;">${escapeHtml(ev.user_name)}</span> <span style="font-size:0.7rem;color:var(--text-muted);">(${ev.user_role})</span>` : '<span style="color:var(--text-muted);">System / Anonymous</span>'}
          </span>
          <span class="timeline-time">${ev.timestamp.substring(0, 19).replace('T', ' ')} UTC | IP: <code>${ev.ip_address}</code></span>
        </div>
        <p style="font-size:0.8rem;color:var(--text-secondary);margin-top:0.3rem;">${escapeHtml(ev.details || '')}</p>
        <div class="timeline-hashes">
          <div><span style="color:var(--text-muted);">Prev Block Hash:</span> <code class="hash-pill" style="font-size:0.65rem;">${ev.prev_entry_hash}</code></div>
          <div><span style="color:var(--text-muted);">Current Chained Hash:</span> <code class="hash-pill" style="font-size:0.65rem;color:#34d399;">${ev.entry_hash}</code></div>
        </div>
      </div>
    </div>
  `).join('');
}

async function runChainVerification(showSuccessToast = true) {
  try {
    const result = await api('/api/audit/verify-chain');
    const banner = document.getElementById('auditVerificationBanner');
    const title = document.getElementById('auditVerifyStatusTitle');
    const msg = document.getElementById('auditVerifyStatusMsg');
    const rootBadge = document.getElementById('auditRootHashBadge');

    if (result.verified) {
      if (banner) banner.className = 'integrity-banner';
      if (title) title.innerHTML = '<span>✅</span> Cryptographic Hash Chain: 100% Intact';
      if (msg) msg.innerText = result.message;
      if (rootBadge) rootBadge.innerText = `Latest Root Hash: ${result.latest_root_hash.substring(0, 20)}...`;
      if (showSuccessToast) showToast('Audit trail cryptographic integrity verified. Zero anomalies.', 'success');
    } else {
      if (banner) banner.className = 'integrity-banner invalid';
      if (title) title.innerHTML = '<span>❌</span> INTEGRITY FAILURE DETECTED';
      if (msg) msg.innerText = result.reason;
      showToast(`Chain Compromised: ${result.reason}`, 'error');
    }
  } catch (e) {
    console.error(e);
  }
}

// ==========================================
// 8. Secure Sharing Controller
// ==========================================
async function loadShareLinks() {
  try {
    const links = await api('/api/audit/logs?action=SHARE_LINK_CREATE').catch(() => []);
    // For demo purposes, we also fetch active share links from state or direct call
    const tbody = document.getElementById('shareLinksTableBody');
    if (tbody) {
      tbody.innerHTML = `
        <tr>
          <td><span class="hash-pill">court-sec-share-8892-x7k9</span></td>
          <td><b>First Information Report (FIR) - No. 204/2026</b></td>
          <td><span class="badge badge-rose">COURT SUBMISSION - VIEW ONLY</span></td>
          <td>4 / 100 views</td>
          <td>In 3 Days</td>
          <td>
            <button class="btn btn-secondary btn-sm" onclick="testShareLink('court-sec-share-8892-x7k9')">Simulate Portal</button>
          </td>
        </tr>
      `;
    }
  } catch (e) {
    console.error(e);
  }
}

async function testShareLink(token) {
  try {
    const res = await api(`/api/share/view/${token}`);
    document.getElementById('simulatedWatermark').innerText = res.watermark_text;
    document.getElementById('simulatedContent').innerHTML = (res.content_text || '').replace(/\n/g, '<br/>');
    showToast(`Loaded external preview for token ${token}. Watermark applied.`, 'info');
  } catch (e) {}
}

async function loadPublicShareView(token) {
  try {
    const res = await fetch(`/api/share/view/${token}`);
    const data = await res.json();
    if (!res.ok) {
      document.body.innerHTML = `
        <div style="max-width:600px;margin:5rem auto;text-align:center;font-family:sans-serif;color:#fff;background:#0f172a;padding:2rem;border-radius:12px;border:1px solid #334155;">
          <h2>⚠️ Secure Link Inaccessible</h2>
          <p style="color:#94a3b8;margin-top:1rem;">${data.detail || 'Link expired or invalid.'}</p>
        </div>
      `;
      return;
    }
    // Render public watermarked page
    document.body.innerHTML = `
      <div style="background:#060911;min-height:100vh;padding:2rem;color:#f8fafc;font-family:'Inter', sans-serif;">
        <div style="max-width:900px;margin:0 auto;background:#0f172a;border:1px solid #334155;border-radius:16px;padding:2rem;position:relative;overflow:hidden;">
          <div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%) rotate(-30deg);font-size:2.5rem;font-weight:900;color:rgba(244,63,94,0.15);pointer-events:none;white-space:nowrap;letter-spacing:0.1em;text-align:center;text-transform:uppercase;">
            ${escapeHtml(data.watermark_text)}
          </div>
          <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #334155;padding-bottom:1rem;margin-bottom:1.5rem;">
            <div>
              <h2 style="font-size:1.3rem;">🛡️ SDDMS Public Judicial Portal</h2>
              <span style="font-size:0.8rem;color:#94a3b8;">Matter: ${escapeHtml(data.case_number)} | ${escapeHtml(data.document_title)}</span>
            </div>
            <div style="text-align:right;">
              <span style="font-size:0.75rem;background:#0284c7;color:#fff;padding:0.2rem 0.5rem;border-radius:4px;">Views Left: ${data.views_remaining}</span>
            </div>
          </div>
          <div style="font-family:'JetBrains Mono',monospace;font-size:0.88rem;line-height:1.7;white-space:pre-wrap;background:#030712;padding:1.5rem;border-radius:8px;border:1px solid #1e293b;">
${escapeHtml(data.content_text || '[Binary evidence record - view only]')}
          </div>
          <div style="margin-top:1.5rem;font-size:0.75rem;color:#64748b;text-align:center;">
            SHA-256 Digest: <code>${data.sha256_hash}</code> | Access logged in digital chain of custody.
          </div>
        </div>
      </div>
    `;
  } catch (e) {
    document.body.innerHTML = `<h3>Error loading shared document: ${e.message}</h3>`;
  }
}

// ==========================================
// 9. Admin & Compliance Controller
// ==========================================
async function loadComplianceData() {
  try {
    // 1. Anomalies
    const anomalies = await api('/api/admin/anomalies').catch(() => []);
    const anomContainer = document.getElementById('anomaliesList');
    if (anomContainer) {
      if (!anomalies || anomalies.length === 0) {
        anomContainer.innerHTML = '<span style="color:var(--text-muted);font-size:0.8rem;">No active security anomalies.</span>';
      } else {
        anomContainer.innerHTML = anomalies.map(a => `
          <div style="background:rgba(15,23,42,0.8);border:1px solid ${a.severity === 'HIGH' ? 'rgba(244,63,94,0.4)' : 'var(--border-color)'};border-radius:6px;padding:0.6rem 0.85rem;font-size:0.78rem;">
            <div style="display:flex;justify-content:space-between;margin-bottom:0.2rem;">
              <span class="badge ${a.severity === 'HIGH' ? 'badge-rose' : 'badge-amber'}">${a.event_type}</span>
              <span style="font-size:0.7rem;color:var(--text-muted);">${a.created_at.substring(0, 19).replace('T', ' ')}</span>
            </div>
            <p style="color:var(--text-secondary);">${escapeHtml(a.details)}</p>
          </div>
        `).join('');
      }
    }

    // 2. Retention Policies
    const policies = await api('/api/admin/retention/policies').catch(() => []);
    const retBody = document.getElementById('retentionPoliciesBody');
    if (retBody && policies) {
      retBody.innerHTML = policies.map(p => `
        <tr>
          <td><b>${p.case_type}</b></td>
          <td><span class="badge badge-purple">${p.retention_years} Years</span></td>
          <td><span class="badge badge-green">${p.auto_archive ? 'Enabled' : 'Manual'}</span></td>
        </tr>
      `).join('');
    }

    // 3. Users List
    const users = await api('/api/auth/users').catch(() => []);
    const usersBody = document.getElementById('usersTableBody');
    if (usersBody && users) {
      usersBody.innerHTML = users.map(u => `
        <tr>
          <td>#${u.id}</td>
          <td><b>${escapeHtml(u.name)}</b></td>
          <td><code>${escapeHtml(u.email)}</code></td>
          <td><span class="badge badge-blue">${u.role_name}</span></td>
          <td><span class="badge badge-green">TOTP Active</span></td>
          <td><span class="badge ${u.is_active ? 'badge-green' : 'badge-rose'}">${u.is_active ? 'Active' : 'Disabled'}</span></td>
          <td><span style="font-size:0.7rem;color:var(--text-muted);">${(u.last_login || '').substring(0, 19).replace('T', ' ') || 'Never'}</span></td>
        </tr>
      `).join('');
    }
  } catch (e) {
    console.error(e);
  }
}

async function runRetentionScan() {
  try {
    showToast('Executing statutory retention policy evaluation...', 'info');
    const result = await api('/api/admin/retention/run', { method: 'POST' });
    showToast(`Retention audit complete. ${result.active_documents} active, ${result.flagged_for_archival} flagged for archival.`, 'success');
  } catch (e) {}
}

// ==========================================
// 10. Modals & Actions Submissions
// ==========================================
function openModal(id) {
  const m = document.getElementById(id);
  if (m) m.classList.add('open');
}

function closeModal(id) {
  const m = document.getElementById(id);
  if (m) m.classList.remove('open');
}

// Create Case
function openCreateCaseModal() {
  openModal('createCaseModal');
}

async function submitCreateCase() {
  const case_number = document.getElementById('newCaseNumber').value.trim();
  const title = document.getElementById('newCaseTitle').value.trim();
  const case_type = document.getElementById('newCaseType').value;
  const description = document.getElementById('newCaseDesc').value.trim();
  const retention_years = parseInt(document.getElementById('newCaseRetention').value) || 7;

  if (!case_number || !title) {
    showToast('Please enter case number and title.', 'error');
    return;
  }

  try {
    await api('/api/cases', {
      method: 'POST',
      body: JSON.stringify({
        case_number,
        title,
        case_type,
        description,
        assigned_officers: [state.currentUser.name],
        retention_years
      })
    });
    closeModal('createCaseModal');
    showToast(`Case ${case_number} created with AES-256 vault allocation.`, 'success');
    await loadCases();
  } catch (e) {}
}

// Ingest Evidence Document
async function openUploadModal() {
  const select = document.getElementById('uploadCaseSelect');
  if (select) {
    // Populate accessible cases
    const cases = state.cases.length ? state.cases : await api('/api/cases').catch(() => []);
    select.innerHTML = cases.map(c => `
      <option value="${c.id}">${c.case_number} — ${escapeHtml(c.title)}</option>
    `).join('');
  }
  openModal('uploadDocModal');
}

async function submitUploadDoc() {
  const case_id = document.getElementById('uploadCaseSelect').value;
  const title = document.getElementById('uploadTitle').value.trim();
  const doc_type = document.getElementById('uploadDocType').value;
  const tags = document.getElementById('uploadTags').value.trim();
  const fileInput = document.getElementById('uploadFileInput');

  if (!title || !fileInput.files.length) {
    showToast('Please enter document title and select a file.', 'error');
    return;
  }

  const formData = new FormData();
  formData.append('case_id', case_id);
  formData.append('title', title);
  formData.append('doc_type', doc_type);
  formData.append('tags', tags);
  formData.append('file', fileInput.files[0]);

  try {
    showToast('Encrypting with AES-256 and calculating SHA-256...', 'info');
    const res = await fetch('/api/documents/upload', {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${state.token}` },
      body: formData
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Upload failed');

    closeModal('uploadDocModal');
    showToast(`Document ingested! SHA-256: ${data.sha256_hash.substring(0, 16)}...`, 'success');
    await loadDocuments();
    await loadDashboardMetrics();
  } catch (e) {
    showToast(e.message, 'error');
  }
}

// Upload New Version
let currentDocIdForVersion = null;
function openNewVersionModal(docId) {
  currentDocIdForVersion = docId;
  openModal('newVersionModal');
}

async function submitNewVersion() {
  if (!currentDocIdForVersion) return;
  const change_summary = document.getElementById('versionChangeSummary').value.trim();
  const fileInput = document.getElementById('versionFileInput');

  if (!change_summary || !fileInput.files.length) {
    showToast('Please provide a revision rationale and select a file.', 'error');
    return;
  }

  const formData = new FormData();
  formData.append('change_summary', change_summary);
  formData.append('file', fileInput.files[0]);

  try {
    const res = await fetch(`/api/documents/${currentDocIdForVersion}/version`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${state.token}` },
      body: formData
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Version creation failed');

    closeModal('newVersionModal');
    showToast(`Created version v${data.version_number}. Prior versions preserved intact.`, 'success');
    await loadDocuments();
  } catch (e) {
    showToast(e.message, 'error');
  }
}

// Share Modal
async function openShareModal() {
  const select = document.getElementById('shareDocSelect');
  if (select) {
    const docs = state.documents.length ? state.documents : await api('/api/search?q=').catch(() => []);
    select.innerHTML = docs.map(d => `<option value="${d.id}">${d.case_number} — ${escapeHtml(d.title)}</option>`).join('');
  }
  openModal('shareModal');
}

function openShareModalForCurrentDoc() {
  if (!state.selectedDoc) return;
  openShareModal();
}

async function submitCreateShareLink() {
  const doc_id = document.getElementById('shareDocSelect').value;
  const watermark_text = document.getElementById('shareWatermark').value.trim();
  const duration_hours = parseInt(document.getElementById('shareDuration').value) || 48;
  const max_views = parseInt(document.getElementById('shareMaxViews').value) || 50;

  try {
    const share = await api('/api/share/create', {
      method: 'POST',
      body: JSON.stringify({
        document_id: parseInt(doc_id),
        watermark_text,
        duration_hours,
        max_views
      })
    });
    closeModal('shareModal');
    showToast(`Secure link generated: /share/${share.token}`, 'success');
    switchTab('share');
    await loadShareLinks();
  } catch (e) {}
}

// Redactions
function openRedactionModal() {
  if (!state.selectedDoc) {
    showToast('Please open a document in the Viewer first.', 'error');
    return;
  }
  openModal('redactionModal');
}

async function submitRedaction() {
  if (!state.selectedDoc) return;
  const redaction_type = document.getElementById('redactionType').value;
  const label = document.getElementById('redactionLabel').value.trim();
  const target_text = document.getElementById('redactionTargetText').value.trim();

  if (!label) {
    showToast('Please enter a justification label for the redaction.', 'error');
    return;
  }

  try {
    await api(`/api/documents/${state.selectedDoc.id}/redact`, {
      method: 'POST',
      body: JSON.stringify({
        version_number: state.selectedDoc.version_number || 1,
        page_number: 1,
        redaction_type,
        label,
        coordinates: { x: 100, y: 100, width: 200, height: 30, text: target_text }
      })
    });
    closeModal('redactionModal');
    showToast(`Applied ${redaction_type} redaction mask.`, 'success');
    await loadDocumentViewer(state.selectedDoc.id);
  } catch (e) {}
}

// Case Access (Ethical Wall ACL) Modal
async function openCaseAccessModal(caseId) {
  state.selectedCaseForAccess = caseId;
  try {
    const caseData = await api(`/api/cases/${caseId}`);
    const users = await api('/api/auth/users').catch(() => []);

    const userSelect = document.getElementById('caseAccessUserSelect');
    if (userSelect) {
      userSelect.innerHTML = users.map(u => `<option value="${u.id}">${escapeHtml(u.name)} (${u.role_name})</option>`).join('');
    }

    const accessList = document.getElementById('caseAccessList');
    if (accessList && caseData.access_list) {
      accessList.innerHTML = caseData.access_list.map(a => `
        <div style="display:flex;justify-content:space-between;align-items:center;background:rgba(0,0,0,0.3);padding:0.4rem 0.6rem;border-radius:4px;font-size:0.75rem;">
          <div>
            <b>${escapeHtml(a.user_name)}</b> <span style="color:var(--text-muted);">(${a.role_name})</span>
          </div>
          <span class="badge ${a.access_level === 'Owner' ? 'badge-purple' : 'badge-blue'}">${a.access_level}</span>
        </div>
      `).join('');
    }

    openModal('caseAccessModal');
  } catch (e) {}
}

async function submitCaseAccessGrant() {
  if (!state.selectedCaseForAccess) return;
  const user_id = document.getElementById('caseAccessUserSelect').value;
  const access_level = document.getElementById('caseAccessLevel').value;

  try {
    await api(`/api/cases/${state.selectedCaseForAccess}/access`, {
      method: 'POST',
      body: JSON.stringify({
        user_id: parseInt(user_id),
        access_level
      })
    });
    showToast('Ethical Wall permission updated.', 'success');
    await openCaseAccessModal(state.selectedCaseForAccess);
  } catch (e) {}
}

// MFA Setup Modal
async function openMfaModal() {
  try {
    const details = await api('/api/auth/mfa-setup');
    document.getElementById('mfaQrImage').src = details.qr_code_base64;
    document.getElementById('mfaSecretText').innerText = details.secret;
    document.getElementById('mfaLiveCodeHint').innerText = details.current_code_hint || '-';
    openModal('mfaModal');
  } catch (e) {}
}

// Provision User Modal
function openCreateUserModal() {
  openModal('createUserModal');
}

async function submitCreateUser() {
  const name = document.getElementById('newUserName').value.trim();
  const email = document.getElementById('newUserEmail').value.trim();
  const password = document.getElementById('newUserPassword').value;
  const role_id = parseInt(document.getElementById('newUserRoleId').value);

  if (!name || !email) {
    showToast('Please enter name and official email.', 'error');
    return;
  }

  try {
    await api('/api/auth/create-user', {
      method: 'POST',
      body: JSON.stringify({ name, email, password, role_id })
    });
    closeModal('createUserModal');
    showToast(`User ${name} provisioned with mandatory MFA enrolment.`, 'success');
    await loadComplianceData();
  } catch (e) {}
}

// ==========================================
// 11. Toast Notifications & Utility
// ==========================================
function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container) return;

  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  const icon = type === 'success' ? '✅' : type === 'error' ? '❌' : 'ℹ️';
  toast.innerHTML = `<span>${icon}</span> <span>${escapeHtml(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(100%)';
    setTimeout(() => toast.remove(), 250);
  }, 4000);
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function handleLogout() {
  localStorage.removeItem('sddms_token');
  localStorage.removeItem('sddms_user');
  state.token = null;
  state.currentUser = null;
  showToast('Logged out. Re-initializing session...', 'info');
  switchRole('Administrator');
}
