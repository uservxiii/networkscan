const NETWORKSCAN_TOKEN = document.querySelector('meta[name="networkscan-token"]').content;

function apiFetch(path, options = {}) {
  const headers = Object.assign({}, options.headers, { 'X-NetworkScan-Token': NETWORKSCAN_TOKEN });
  return fetch(path, Object.assign({}, options, { headers }));
}

const btnScan = document.getElementById('btnScan');
const connStatus = document.getElementById('connStatus');
const connLabel = document.getElementById('connLabel');
const progressPanel = document.getElementById('progressPanel');
const progressFill = document.getElementById('progressFill');
const progressPct = document.getElementById('progressPct');
const progressLabel = document.getElementById('progressLabel');
const summaryPanel = document.getElementById('summaryPanel');
const currentExportBar = document.getElementById('currentExportBar');
const devicesPanel = document.getElementById('devicesPanel');
const devicesBody = document.getElementById('devicesBody');
const deviceSearch = document.getElementById('deviceSearch');
const auditPanel = document.getElementById('auditPanel');
const auditCard = document.getElementById('auditCard');
const radarWrap = document.getElementById('radarWrap');
const radarBlips = document.getElementById('radarBlips');

let currentRunId = null;
let currentDevices = [];

radarWrap.classList.add('idle');

function setBusy(isBusy, label) {
  connStatus.classList.toggle('busy', isBusy);
  connLabel.textContent = label.toUpperCase();
  radarWrap.classList.toggle('idle', !isBusy);
}

function setProgress(done, total, text) {
  const safeTotal = Math.max(total || 1, 1);
  const pct = Math.min(100, Math.round((done / safeTotal) * 100));
  progressFill.style.width = pct + '%';
  progressPct.textContent = pct + '%';
  if (text) progressLabel.textContent = text;
}

function placeBlip(index, total, isGateway) {
  const angle = (index / Math.max(total, 1)) * Math.PI * 2;
  const r = 24 + (index % 3) * 18 + Math.random() * 14;
  const cx = Math.round(90 + Math.cos(angle) * r);
  const cy = Math.round(90 + Math.sin(angle) * r);
  const size = isGateway ? 10 : 7;
  const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
  rect.setAttribute('x', cx - Math.floor(size / 2));
  rect.setAttribute('y', cy - Math.floor(size / 2));
  rect.setAttribute('width', size);
  rect.setAttribute('height', size);
  rect.setAttribute('class', 'blip' + (isGateway ? ' gateway' : ''));
  radarBlips.appendChild(rect);
}

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

function brandInitial(brand) {
  if (!brand || brand === 'Unknown') return '?';
  return brand.trim()[0].toUpperCase();
}

function renderDevicesTable(filterText = '') {
  const q = filterText.trim().toLowerCase();
  const filtered = currentDevices.filter(d => {
    if (!q) return true;
    return (
      String(d.ip || '').toLowerCase().includes(q) ||
      String(d.mac || '').toLowerCase().includes(q) ||
      String(d.vendor || '').toLowerCase().includes(q)
    );
  });

  devicesBody.innerHTML = '';
  if (filtered.length === 0) {
    devicesBody.innerHTML = `<tr><td colspan="5" class="muted" style="text-align:center;">Tidak ada perangkat yang cocok.</td></tr>`;
    return;
  }

  filtered.forEach(d => {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><code>${escapeHtml(d.ip)}</code></td>
      <td><code class="muted">${escapeHtml(d.mac)}</code></td>
      <td><span class="vendor-cell"><span class="vendor-avatar small">${escapeHtml(brandInitial(d.vendor))}</span>${escapeHtml(d.vendor)}</span></td>
      <td>${d.is_gateway ? '<span class="badge badge-gateway">GATEWAY</span>' : '<span class="badge badge-device">PERANGKAT</span>'}</td>
      <td>${d.is_gateway ? `<button class="btn btn-small" data-ip="${escapeHtml(d.ip)}">Analisis Router</button>` : '<span class="muted">—</span>'}</td>
    `;
    devicesBody.appendChild(tr);
  });

  devicesBody.querySelectorAll('button[data-ip]').forEach(btn => {
    btn.addEventListener('click', () => analyzeRouter(btn.dataset.ip));
  });
}

deviceSearch.addEventListener('input', () => renderDevicesTable(deviceSearch.value));

async function downloadExport(runId, fmt) {
  try {
    const res = await apiFetch(`/api/runs/${encodeURIComponent(runId)}/export?format=${encodeURIComponent(fmt)}`);
    if (!res.ok) {
      alert('Gagal mengekspor laporan.');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `networkscan-${runId}.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    alert('Gagal ekspor: ' + err);
  }
}

document.getElementById('btnExportCsv').addEventListener('click', () => currentRunId && downloadExport(currentRunId, 'csv'));
document.getElementById('btnExportMd').addEventListener('click', () => currentRunId && downloadExport(currentRunId, 'md'));
document.getElementById('btnExportJson').addEventListener('click', () => currentRunId && downloadExport(currentRunId, 'json'));

function applyScanResult(data) {
  currentRunId = data.run_id || null;
  currentDevices = data.devices || [];

  document.getElementById('sumLocalIp').textContent = data.local_ip || '—';
  document.getElementById('sumSubnet').textContent = data.subnet || '—';
  document.getElementById('sumGateway').textContent = data.gateway || 'Tidak terdeteksi';
  document.getElementById('sumCount').textContent = currentDevices.length;
  summaryPanel.style.display = 'block';
  currentExportBar.style.display = currentRunId ? 'flex' : 'none';

  radarBlips.innerHTML = '';
  currentDevices.forEach((d, i) => placeBlip(i, currentDevices.length, d.is_gateway));

  deviceSearch.value = '';
  renderDevicesTable('');
  devicesPanel.style.display = 'block';

  const gw = currentDevices.find(d => d.is_gateway);
  if (gw) analyzeRouter(gw.ip);
}

async function runScan() {
  btnScan.disabled = true;
  radarBlips.innerHTML = '';
  summaryPanel.style.display = 'none';
  devicesPanel.style.display = 'none';
  auditPanel.style.display = 'none';
  progressPanel.style.display = 'block';
  setProgress(0, 100, 'Memulai job pemindaian jaringan...');
  setBusy(true, 'MEMINDAI');

  try {
    const startRes = await apiFetch('/api/jobs/scan', { method: 'POST' });
    const startData = await startRes.json();

    if (!startRes.ok) {
      alert(startData.message || 'Gagal memulai pemindaian.');
      progressPanel.style.display = 'none';
      return;
    }

    const jobId = startData.job_id;
    let done = false;
    while (!done) {
      await new Promise(r => setTimeout(r, 450));
      const pollRes = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}`);
      const job = await pollRes.json();
      if (!pollRes.ok) {
        alert(job.message || 'Gagal membaca status job.');
        break;
      }
      if (job.status === 'running' || job.status === 'queued') {
        setProgress(job.progress || 0, job.total || 254, `Memindai host (${job.progress || 0}/${job.total || 254})...`);
      } else if (job.status === 'done') {
        setProgress(100, 100, 'Pemindaian selesai!');
        applyScanResult(job.result || {});
        setTimeout(() => { progressPanel.style.display = 'none'; }, 500);
        done = true;
      } else if (job.status === 'failed') {
        alert('Pemindaian gagal: ' + (job.error || 'unknown error'));
        progressPanel.style.display = 'none';
        done = true;
      }
    }
  } catch (err) {
    progressPanel.style.display = 'none';
    alert('Gagal memindai jaringan: ' + err);
  } finally {
    setBusy(false, 'SIAP');
    btnScan.disabled = false;
  }
}


function riskBadge(auditResult) {
  if (!auditResult) return `<span class="risk-badge risk-unknown">BELUM DIUJI</span>`;
  if (auditResult.tested_mode === 'not_basic_auth') return `<span class="risk-badge risk-manual">CEK MANUAL</span>`;
  if (auditResult.vulnerable === true) return `<span class="risk-badge risk-vuln">RENTAN</span>`;
  if (auditResult.vulnerable === false) return `<span class="risk-badge risk-safe">AMAN</span>`;
  return `<span class="risk-badge risk-unknown">BELUM DIUJI</span>`;
}

async function analyzeRouter(ip) {
  auditPanel.style.display = 'block';
  auditCard.innerHTML = `<div class="audit-card"><span class="spinner"></span> Mengidentifikasi perangkat ${escapeHtml(ip)}...</div>`;
  auditPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });

  let info;
  try {
    const res = await apiFetch('/api/fingerprint?ip=' + encodeURIComponent(ip));
    info = await res.json();
  } catch (err) {
    auditCard.innerHTML = `<div class="audit-card">Gagal mengidentifikasi perangkat: ${escapeHtml(err)}</div>`;
    return;
  }
  renderAuditCard(ip, info, null);
}

function renderAuditCard(ip, info, auditResult) {
  const brand = info.brand_guess || 'Unknown';
  const reachable = info.reachable;
  const adminUrl = reachable ? `${info.scheme}://${ip}:${info.port}/` : null;

  let body = `
    <div class="audit-card">
      <div class="audit-head">
        <div class="audit-head-title">
          <span class="vendor-avatar">${escapeHtml(brandInitial(brand))}</span>
          <div>
            <h4>${escapeHtml(ip)}</h4>
            <span class="vendor-name">${escapeHtml(brand)}</span>
          </div>
        </div>
        ${riskBadge(auditResult)}
      </div>
  `;

  if (reachable) {
    body += `
      <p class="audit-desc">
        Panel admin web ditemukan di <code>${escapeHtml(adminUrl)}</code>${info.title ? ` — judul: <em>"${escapeHtml(info.title)}"</em>` : ''}.
        <a class="link-open" href="${escapeHtml(adminUrl)}" target="_blank" rel="noopener">Buka panel admin ↗</a>
      </p>
    `;
  } else {
    body += `<p class="audit-desc">Tidak ada panel admin web di port umum (80/443/8080/8443).</p>`;
  }

  if (reachable) {
    if (!auditResult) {
      body += `
        <div class="consent-row">
          <input type="checkbox" id="consentBox">
          <label for="consentBox">Saya mengonfirmasi perangkat/jaringan ini milik saya sendiri atau saya memiliki izin eksplisit untuk mengujinya.</label>
        </div>
        <button class="btn btn-small" id="btnAudit" data-ip="${escapeHtml(ip)}" data-scheme="${escapeHtml(info.scheme)}" data-port="${info.port}" data-brand="${escapeHtml(brand)}">
          Uji Username/Password Default
        </button>
      `;
    } else if (auditResult.tested_mode === 'not_basic_auth') {
      body += renderManualCheck(auditResult, adminUrl);
    } else {
      body += renderAttempts(auditResult);
    }
  }

  body += `</div>`;
  auditCard.innerHTML = body;

  const btn = document.getElementById('btnAudit');
  if (btn) {
    btn.addEventListener('click', async () => {
      const consent = document.getElementById('consentBox').checked;
      if (!consent) {
        alert('Mohon centang konfirmasi kepemilikan jaringan terlebih dahulu.');
        return;
      }
      btn.disabled = true;
      btn.innerHTML = '<span class="spinner"></span> Menguji...';
      try {
        const res = await apiFetch('/api/audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ip: btn.dataset.ip,
            scheme: btn.dataset.scheme,
            port: parseInt(btn.dataset.port, 10),
            brand: btn.dataset.brand,
            consent: true,
          }),
        });
        const result = await res.json();
        if (result.error) {
          alert('Tidak bisa menguji: ' + (result.message || result.error));
          return;
        }
        renderAuditCard(ip, info, result);
      } catch (err) {
        alert('Gagal menguji kredensial: ' + err);
      }
    });
  }
}

function renderAttempts(result) {
  let html = `<p class="section-label">Hasil uji HTTP Basic-Auth:</p><div class="attempt-list">`;
  result.attempts.forEach(a => {
    html += `<div class="attempt-row ${a.success ? 'success' : ''}">
      <span class="attempt-icon">${a.success ? '✓' : '✗'}</span>
      <code>${escapeHtml(a.username)} / ${escapeHtml(a.password || '(kosong)')}</code>
      <span class="muted">${a.success ? 'BERHASIL' : (a.status ? `Ditolak (${a.status})` : 'No response')}</span>
    </div>`;
  });
  html += `</div>`;
  if (result.vulnerable) {
    html += `<div class="verdict verdict-bad">Router masih memakai kredensial default: <strong>${escapeHtml(result.found_credentials.username)} / ${escapeHtml(result.found_credentials.password || '(kosong)')}</strong>. Segera ganti password!</div>`;
  } else {
    html += `<div class="verdict verdict-good">Tidak ada kombinasi default umum yang berhasil login.</div>`;
  }
  html += `<p class="footnote">${escapeHtml(result.note)}</p>`;
  return html;
}

function renderManualCheck(result, adminUrl) {
  const creds = result.manual_candidates || [];
  let html = `
    <p class="audit-desc">${escapeHtml(result.note)}</p>
    <p class="section-label">Coba manual (klik untuk salin):</p>
    <div class="manual-cred-grid">
      ${creds.map(([u, p]) => `
        <button class="manual-cred" data-copy="${escapeHtml(u)}:${escapeHtml(p || '')}">
          <code>${escapeHtml(u)} / ${escapeHtml(p || '(kosong)')}</code>
          <span class="copy-hint">salin</span>
        </button>
      `).join('')}
    </div>
    ${adminUrl ? `<a class="btn btn-small" href="${escapeHtml(adminUrl)}" target="_blank" rel="noopener" style="margin-top:12px;">Buka panel admin ↗</a>` : ''}
  `;
  setTimeout(() => {
    document.querySelectorAll('.manual-cred').forEach(btn => {
      btn.addEventListener('click', () => {
        navigator.clipboard?.writeText(btn.dataset.copy).catch(() => {});
        const hint = btn.querySelector('.copy-hint');
        hint.textContent = 'disalin!';
        setTimeout(() => { hint.textContent = 'salin'; }, 1200);
      });
    });
  }, 0);
  return html;
}

btnScan.addEventListener('click', runScan);
