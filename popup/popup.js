'use strict';

// ── Helpers ───────────────────────────────────────────────────────────────────
function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function tag(cls, text) {
  return `<span class="tag tag-${cls}">${esc(text)}</span>`;
}

function resourceTag(type) {
  const map = {
    script: 'script', image: 'image', imageset: 'image',
    sub_frame: 'iframe', object: 'iframe',
    font: 'font', stylesheet: 'stylesheet',
    xmlhttprequest: 'xhr', fetch: 'xhr', beacon: 'xhr',
    other: 'other', main_frame: 'other'
  };
  const cls = map[type] || 'other';
  return tag(cls, type || 'other');
}

function formatBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1024 / 1024).toFixed(1) + ' MB';
}

// ── Privacy Score calculation ─────────────────────────────────────────────────
/**
 * Methodology (documented):
 *
 * Score = 100 − sum of deductions (floor at 0).
 *
 * Third-party requests:
 *   −1 per unique domain          (cap −15)
 *   −3 per tracker domain         (cap −15)
 *   −3 per cookie-sync request    (cap −9)
 *
 * Cookies:
 *   −2 per third-party cookie     (cap −10)
 *   −5 per supercookie            (cap −10)
 *
 * Fingerprinting:
 *   −10 if canvas fingerprinting detected
 *   −10 if WebGL fingerprinting detected
 *   −10 if AudioContext fingerprinting detected
 *
 * Hijacking:
 *   −5 per suspicious script      (cap −15)
 *   −8 per unauthorised redirect  (cap −16)
 *
 * Storage:
 *   −1 per 5 localStorage items   (cap −5)
 *
 * Ranges: 80-100 Excelente | 60-79 Bom | 40-59 Moderado | 20-39 Ruim | 0-19 Crítico
 */
function calculateScore(data) {
  if (!data) return { score: 100, cls: 'excellent', label: 'Excelente' };

  let deduct = 0;

  // Third-party requests
  const uniqueDomains = new Set(data.thirdPartyRequests.map(r => r.host));
  deduct += Math.min(uniqueDomains.size, 15);
  const trackers    = data.thirdPartyRequests.filter(r => r.suspicious);
  deduct += Math.min(trackers.length * 3, 15);
  const cookieSync  = data.thirdPartyRequests.filter(r => r.cookieSync);
  deduct += Math.min(cookieSync.length * 3, 9);

  // Cookies
  deduct += Math.min((data.cookies.thirdParty || []).length * 2, 10);
  deduct += Math.min((data.cookies.supercookies || []).length * 5, 10);

  // Fingerprinting
  if ((data.fingerprinting.canvas || []).length  > 0) deduct += 10;
  if ((data.fingerprinting.webgl  || []).length  > 0) deduct += 10;
  if ((data.fingerprinting.audio  || []).length  > 0) deduct += 10;

  // Hijacking
  deduct += Math.min((data.hijacking.suspiciousScripts || []).length * 5, 15);
  deduct += Math.min((data.hijacking.redirections || []).length * 8, 16);

  // Storage
  deduct += Math.min(Math.floor((data.storage.localStorage || []).length / 5), 5);

  const score = Math.max(0, 100 - deduct);
  let cls, label;
  if      (score >= 80) { cls = 'excellent'; label = 'Excelente'; }
  else if (score >= 60) { cls = 'good';      label = 'Bom';       }
  else if (score >= 40) { cls = 'moderate';  label = 'Moderado';  }
  else if (score >= 20) { cls = 'poor';      label = 'Ruim';      }
  else                  { cls = 'critical';  label = 'Crítico';   }

  return { score, cls, label };
}

// ── Render helpers ────────────────────────────────────────────────────────────
function renderRequests(data) {
  const list    = document.getElementById('reqList');
  const empty   = document.getElementById('reqEmpty');
  const summary = document.getElementById('reqSummary');
  const badge   = document.getElementById('badgeRequests');

  const reqs = data.thirdPartyRequests || [];
  badge.textContent = reqs.length;
  if (reqs.length > 0) badge.classList.add(reqs.some(r => r.suspicious) ? 'danger' : 'warn');

  if (reqs.length === 0) { empty.style.display = ''; list.innerHTML = ''; return; }
  empty.style.display = 'none';

  const uniqueDomains = new Set(reqs.map(r => r.host));
  const trackers = reqs.filter(r => r.suspicious).length;
  summary.textContent = `${uniqueDomains.size} domínio(s) único(s) de terceiros — ${trackers} tracker(s) identificado(s)`;

  list.innerHTML = reqs.map(r => `
    <li>
      <span class="item-host">${esc(r.host)}</span>
      <span class="item-sub">
        ${resourceTag(r.type)}
        ${r.suspicious ? tag('tracker', '⚠ tracker') : ''}
        ${r.cookieSync ? tag('sync', '↔ cookie-sync') : ''}
        <span>${esc(r.url.substring(0, 60))}${r.url.length > 60 ? '…' : ''}</span>
      </span>
    </li>`).join('');
}

function renderCookies(data) {
  const list  = document.getElementById('cookieList');
  const empty = document.getElementById('cookieEmpty');
  const stats = document.getElementById('cookieStats');
  const badge = document.getElementById('badgeCookies');

  const cookies = data.cookies || {};
  const all = cookies.all || [];
  badge.textContent = all.length;
  if ((cookies.thirdParty || []).length > 0) badge.classList.add('warn');
  if ((cookies.supercookies || []).length > 0) badge.classList.add('danger');

  if (all.length === 0) { empty.style.display = ''; list.innerHTML = ''; stats.innerHTML = ''; return; }
  empty.style.display = 'none';

  stats.innerHTML = `
    <div class="stat-chip"><strong>${all.length}</strong>Total</div>
    <div class="stat-chip"><strong>${(cookies.firstParty  || []).length}</strong>1ª Parte</div>
    <div class="stat-chip"><strong>${(cookies.thirdParty  || []).length}</strong>3ª Parte</div>
    <div class="stat-chip"><strong>${(cookies.session     || []).length}</strong>Sessão</div>
    <div class="stat-chip"><strong>${(cookies.persistent  || []).length}</strong>Persist.</div>
    <div class="stat-chip"><strong>${(cookies.supercookies|| []).length}</strong>Super</div>
  `;

  list.innerHTML = all.map(c => `
    <li>
      <span class="item-host">${esc(c.name)}</span>
      <span class="item-sub">
        ${tag(c.isThirdParty ? '3rd' : '1st', c.isThirdParty ? '3ª parte' : '1ª parte')}
        ${tag(c.session ? 'session' : 'persist', c.session ? 'sessão' : 'persistente')}
        ${c.isSupercookie ? tag('super', '⚠ supercookie') : ''}
        ${c.secure   ? tag('other', '🔒 secure')   : ''}
        ${c.httpOnly ? tag('other', 'httpOnly') : ''}
        <span>${esc(c.domain)}</span>
      </span>
    </li>`).join('');
}

function renderStorage(data) {
  const badge = document.getElementById('badgeStorage');
  const ls  = data.storage.localStorage   || [];
  const ss  = data.storage.sessionStorage || [];
  const idb = data.storage.indexedDB      || [];
  const total = ls.length + ss.length + idb.length;
  badge.textContent = total;
  if (total > 0) badge.classList.add('warn');

  document.getElementById('lsCount').textContent  = ls.length;
  document.getElementById('ssCount').textContent  = ss.length;
  document.getElementById('idbCount').textContent = idb.length;

  function renderList(id, items, idb = false) {
    const el = document.getElementById(id);
    if (items.length === 0) { el.innerHTML = '<li style="color:#4a5568;font-size:11px;padding:4px 10px">Vazio</li>'; return; }
    el.innerHTML = items.map(item => idb
      ? `<li>
           <span class="item-host">${esc(item.name || '(sem nome)')}</span>
           <span class="item-sub">
             <span>versão ${esc(item.version || '?')}</span>
             <span>${esc(item.domain)}</span>
           </span>
         </li>`
      : `<li>
           <span class="item-host">${esc(item.key)}</span>
           <span class="item-sub">
             <span>${formatBytes(item.size || 0)}</span>
             <span>${esc(item.domain)}</span>
           </span>
         </li>`
    ).join('');
  }

  renderList('lsList',  ls);
  renderList('ssList',  ss);
  renderList('idbList', idb, true);
}

function renderFingerprinting(data) {
  const fp    = data.fingerprinting || {};
  const badge = document.getElementById('badgeFingerprint');
  const empty = document.getElementById('fpEmpty');
  const summary = document.getElementById('fpSummary');

  const canvas = fp.canvas || [];
  const webgl  = fp.webgl  || [];
  const audio  = fp.audio  || [];
  const total  = canvas.length + webgl.length + audio.length;

  badge.textContent = total;
  if (total > 0) badge.classList.add('danger');

  const cats = [canvas.length > 0, webgl.length > 0, audio.length > 0].filter(Boolean).length;
  if (cats > 0) {
    summary.textContent = `${cats} categoria(s) de fingerprinting detectada(s) nesta página.`;
    empty.style.display = 'none';
  } else {
    summary.textContent = '';
    empty.style.display = '';
  }

  document.getElementById('fpCanvasBadge').textContent = canvas.length;
  document.getElementById('fpWebglBadge').textContent  = webgl.length;
  document.getElementById('fpAudioBadge').textContent  = audio.length;

  function renderFpList(id, items) {
    const el = document.getElementById(id);
    if (items.length === 0) { el.innerHTML = '<li style="color:#4a5568;font-size:11px;padding:4px 10px">Não detectado</li>'; return; }
    el.innerHTML = items.map(e => `
      <li>
        <span class="item-host">${esc(e.method)}</span>
        <span class="item-sub">
          ${e.details ? Object.entries(e.details).map(([k, v]) =>
            `<span>${esc(k)}: ${esc(v)}</span>`).join('') : ''}
        </span>
      </li>`).join('');
  }

  renderFpList('fpCanvasList', canvas);
  renderFpList('fpWebglList',  webgl);
  renderFpList('fpAudioList',  audio);
}

function renderHijacking(data) {
  const hij   = data.hijacking || {};
  const badge = document.getElementById('badgeHijacking');
  const empty = document.getElementById('hijEmpty');

  const scripts = hij.suspiciousScripts || [];
  const redirs  = hij.redirections      || [];
  const total   = scripts.length + redirs.length;

  badge.textContent = total;
  if (total > 0) badge.classList.add('danger');

  document.getElementById('hijScriptCount').textContent = scripts.length;
  document.getElementById('hijRedirCount').textContent  = redirs.length;

  if (total === 0) { empty.style.display = ''; }
  else             { empty.style.display = 'none'; }

  const scriptList = document.getElementById('hijScriptList');
  if (scripts.length === 0) {
    scriptList.innerHTML = '<li style="color:#4a5568;font-size:11px;padding:4px 10px">Nenhum detectado</li>';
  } else {
    scriptList.innerHTML = scripts.map(s => `
      <li>
        <span class="item-host">${esc(s.host)}</span>
        <span class="item-sub">
          ${tag('tracker', s.reason)}
          <span>${esc(s.src.substring(0, 60))}${s.src.length > 60 ? '…' : ''}</span>
        </span>
      </li>`).join('');
  }

  const redirList = document.getElementById('hijRedirList');
  if (redirs.length === 0) {
    redirList.innerHTML = '<li style="color:#4a5568;font-size:11px;padding:4px 10px">Nenhum detectado</li>';
  } else {
    redirList.innerHTML = redirs.map(r => `
      <li>
        <span class="item-host">${esc(r.fromHost)} → ${esc(r.toHost)}</span>
        <span class="item-sub">
          <span>${esc(r.from.substring(0, 50))}…</span>
        </span>
      </li>`).join('');
  }
}

// ── Tab switching ─────────────────────────────────────────────────────────────
document.getElementById('tabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.tab');
  if (!btn) return;
  const name = btn.dataset.tab;

  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('panel-' + name).classList.add('active');
});

// ── Methodology toggle ────────────────────────────────────────────────────────
document.getElementById('methodologyBtn').addEventListener('click', () => {
  const panel = document.getElementById('methodologyPanel');
  panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
});

// ── Main: fetch data and render ───────────────────────────────────────────────
async function main() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;

  document.getElementById('pageHost').textContent = tab.url
    ? new URL(tab.url).hostname
    : '—';

  const data = await browser.runtime.sendMessage({ type: 'GET_TAB_DATA', tabId: tab.id });

  if (!data) {
    document.getElementById('scoreValue').textContent = '?';
    document.getElementById('scoreLabel').textContent = 'Sem dados';
    return;
  }

  // Score
  const { score, cls, label } = calculateScore(data);
  const badge = document.getElementById('scoreBadge');
  badge.className = 'score-badge score-' + cls;
  document.getElementById('scoreValue').textContent = score;
  document.getElementById('scoreLabel').textContent = label;

  // Panels
  renderRequests(data);
  renderCookies(data);
  renderStorage(data);
  renderFingerprinting(data);
  renderHijacking(data);
}

main().catch(console.error);
