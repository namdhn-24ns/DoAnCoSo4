/* PDFChecker web UI - phần lõi: tiện ích, định tuyến, sidebar lịch sử, dashboard, cài đặt. */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV = { high: 'Cao', medium: 'Trung bình', low: 'Thấp', info: 'Thông tin' };
const VERDICT_COLOR = { SAFE: '#4F8A5B', SUSPICIOUS: '#C98A2B', MALICIOUS: '#B5473A' };
const VERDICT_VI = { SAFE: 'An toàn', SUSPICIOUS: 'Nghi ngờ', MALICIOUS: 'Nguy hiểm cao' };
const ICON_COPY = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>';

const S = { scans: [], currentId: null, tab: 'overview', charts: [], settings: null, poll: null };

/* ------------------------------------------------------------ tiện ích */
async function api(path, opts = {}) {
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (_) { /* phản hồi không phải JSON */ }
  if (!res.ok) throw new Error((data && data.detail) || `Lỗi ${res.status}`);
  return data;
}
const jsonOpts = (method, body) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

function toast(msg, err = false) {
  const el = document.createElement('div');
  el.textContent = msg;
  if (err) el.className = 'err';
  $('#toast').appendChild(el);
  setTimeout(() => el.remove(), err ? 6000 : 3200);
}

function copyText(text) {
  const done = () => toast('Đã sao chép');
  if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done, () => toast('Không sao chép được', true)); return; }
  const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch (_) { toast('Không sao chép được', true); }
  ta.remove();
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-copy]');
  if (b) { e.preventDefault(); copyText(b.dataset.copy); }
});
const copyBtn = v => `<button class="icon-btn" data-copy="${esc(v)}" title="Sao chép" aria-label="Sao chép">${ICON_COPY}</button>`;

function fmtDate(iso) {
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString('vi-VN', { dateStyle: 'short', timeStyle: 'short' });
}
function groupLabel(iso) {
  const days = (Date.now() - new Date(iso).getTime()) / 864e5;
  return days < 1 ? 'Hôm nay' : days < 7 ? '7 ngày qua' : 'Cũ hơn';
}
const sevBadge = s => `<span class="badge b-${esc(s)}">${SEV[s] || esc(s)}</span>`;
const verdictBadge = v => `<span class="badge b-${esc(v)}">${esc(VERDICT_VI[v] || v)}</span>`;
const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const view = () => $('#view');

function destroyCharts() { S.charts.forEach(c => { try { c.destroy(); } catch (_) { /* đã huỷ */ } }); S.charts = []; if (S.poll) { clearInterval(S.poll); S.poll = null; } }

/* ------------------------------------------------------------ đồng hồ rủi ro (Chart.js) */
function drawGauge(canvas, score, verdict) {
  if (!canvas) return;
  if (!window.Chart) {
    canvas.replaceWith(Object.assign(document.createElement('div'), { className: 'serif', style: 'font-size:44px;text-align:center', textContent: `${score}/100` }));
    return;
  }
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const color = VERDICT_COLOR[verdict] || '#8A8780';
  S.charts.push(new Chart(canvas, {
    type: 'doughnut',
    data: { datasets: [{ data: [score, 100 - score], backgroundColor: [color, '#EEEBE3'], borderWidth: 0, borderRadius: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, rotation: -90, circumference: 180, cutout: '76%', animation: { duration: reduce ? 0 : 800 }, plugins: { legend: { display: false }, tooltip: { enabled: false } } },
    plugins: [{
      id: 'center', afterDraw(c) {
        const { ctx, chartArea: { left, right, bottom } } = c; const cx = (left + right) / 2;
        ctx.save(); ctx.textAlign = 'center'; ctx.fillStyle = '#1F1E1D'; ctx.font = '600 42px Newsreader, Georgia, serif'; ctx.fillText(score, cx, bottom - 24);
        ctx.fillStyle = '#6B6A66'; ctx.font = '13px Inter, sans-serif'; ctx.fillText('trên 100', cx, bottom - 4); ctx.restore();
      }
    }]
  }));
}

/* ------------------------------------------------------------ sidebar lịch sử */
async function loadHistory() {
  const q = $('#hist-search').value.trim();
  try {
    const d = await api('/api/scans?limit=200' + (q ? `&q=${encodeURIComponent(q)}` : ''));
    S.scans = d.items; renderSidebar();
  } catch (e) { toast(e.message, true); }
}
function renderSidebar() {
  const box = $('#history');
  if (!S.scans.length) { box.innerHTML = '<p class="muted text-sm px-3 py-4">Chưa có lần quét nào. Các file đã phân tích sẽ xuất hiện ở đây để bạn xem lại.</p>'; return; }
  let html = '', last = '';
  for (const s of S.scans) {
    const g = groupLabel(s.scanned_at);
    if (g !== last) { html += `<div class="hist-group">${g}</div>`; last = g; }
    html += `<a class="hist-item ${S.currentId === s.id ? 'active' : ''}" href="#/scan/${s.id}" title="${esc(s.file_name)} - ${fmtDate(s.scanned_at)}">
      <span class="dot dot-${esc(s.verdict)}"></span><span class="flex-1 truncate text-sm">${esc(s.file_name)}</span>
      <span class="muted text-xs">${s.risk_score}</span>
      <button class="icon-btn del" data-del="${s.id}" aria-label="Xoá khỏi lịch sử">×</button></a>`;
  }
  box.innerHTML = html;
}
$('#history').addEventListener('click', async e => {
  const b = e.target.closest('[data-del]');
  if (!b) return;
  e.preventDefault(); e.stopPropagation();
  if (!confirm('Xoá bản ghi này khỏi lịch sử?')) return;
  try {
    await api(`/api/scans/${b.dataset.del}`, { method: 'DELETE' });
    if (S.currentId === +b.dataset.del) location.hash = '#/';
    await loadHistory(); toast('Đã xoá bản ghi');
  } catch (err) { toast(err.message, true); }
});
$('#hist-search').addEventListener('input', debounce(loadHistory));
$('#menu-btn').addEventListener('click', () => $('#sidebar').classList.toggle('open'));

/* ------------------------------------------------------------ định tuyến */
function route() {
  destroyCharts();
  const h = location.hash || '#/';
  S.currentId = null;
  $('#nav-settings').classList.toggle('active', h === '#/settings');
  if (h.startsWith('#/scan/')) { S.currentId = +h.split('/')[2]; renderScan(S.currentId); }
  else if (h === '#/settings') renderSettings();
  else renderDashboard();
  renderSidebar();
  $('#sidebar').classList.remove('open');
  $('#main').scrollTo({ top: 0 });
}
window.addEventListener('hashchange', route);
window.addEventListener('DOMContentLoaded', async () => { await loadHistory(); route(); });

/* ------------------------------------------------------------ dashboard */
async function renderDashboard() {
  view().innerHTML = '<div class="empty"><span class="spin"></span></div>';
  let stats, settings;
  try { [stats, settings] = await Promise.all([api('/api/stats'), api('/api/settings')]); S.settings = settings; }
  catch (e) { view().innerHTML = `<div class="card card-pad">${esc(e.message)}</div>`; return; }
  const h = stats.history, latest = stats.latest, hasKey = settings.api_key_set;
  view().innerHTML = `
  <header class="mb-6"><h1 class="text-3xl font-semibold">Phân tích file PDF</h1>
    <p class="muted">Kéo thả file hoặc cả thư mục. Việc phân tích tĩnh diễn ra trên máy của bạn và không làm thay đổi dấu vết thời gian của file gốc.</p></header>
  <section class="grid lg:grid-cols-3 gap-5">
    <div class="lg:col-span-2 card card-pad">
      <div id="drop" class="dropzone" tabindex="0" role="button" aria-label="Thả file PDF vào đây">
        <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#D97757" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" style="margin:0 auto 10px"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M12 17v-6m0 0-2.5 2.5M12 11l2.5 2.5"/></svg>
        <p class="serif text-xl" style="margin:0 0 4px">Thả file PDF hoặc thư mục vào đây</p>
        <p class="muted" style="margin:0 0 14px">Quét được nhiều file một lúc, tối đa 100 MB mỗi file</p>
        <div class="flex gap-2 justify-center flex-wrap">
          <button class="btn btn-primary" id="pick-files">Chọn file</button>
          <button class="btn" id="pick-folder">Chọn thư mục</button></div>
        <input type="file" id="in-files" multiple hidden><input type="file" id="in-folder" webkitdirectory multiple hidden>
      </div>
      <div class="flex flex-wrap items-center gap-x-6 gap-y-3 mt-4">
        <label class="flex items-center gap-3" ${hasKey ? '' : 'title="Cần API key trong Cài đặt"'}>
          <span class="switch"><input type="checkbox" id="opt-vt" ${hasKey ? 'checked' : 'disabled'}><span></span></span>
          <span>Tra cứu VirusTotal${hasKey ? '' : ' <a href="#/settings" class="muted" style="text-decoration:underline">(chưa có API key)</a>'}</span></label>
      </div>
      <div class="mt-4 flex gap-2 flex-wrap items-center">
        <input id="path-in" class="input" style="flex:1;min-width:220px" placeholder="Hoặc nhập đường dẫn thư mục/file trên máy, ví dụ D:\\mau-nghi-ngo" aria-label="Đường dẫn cần quét">
        <label class="flex items-center gap-2 muted"><input type="checkbox" id="path-rec" checked> Gồm thư mục con</label>
        <button class="btn" id="path-go">Quét đường dẫn</button></div>
      <div id="job-box" class="mt-5"></div>
    </div>
    <div class="card card-pad flex flex-col">
      <h2 class="section-title">Lần quét gần nhất</h2>
      ${latest ? `<div style="height:150px"><canvas id="g-latest"></canvas></div>
        <div class="text-center mt-2">${verdictBadge(latest.verdict)}</div>
        <p class="text-center mt-2" style="margin-bottom:0"><a href="#/scan/${latest.id}" class="truncate" style="display:block;color:var(--accent-d)">${esc(latest.file_name)}</a>
        <span class="muted text-sm">${fmtDate(latest.scanned_at)}</span></p>`
        : '<div class="empty">Chưa có kết quả. Điểm rủi ro của file bạn phân tích đầu tiên sẽ hiện ở đây.</div>'}
    </div>
  </section>
  <section class="grid grid-cols-2 lg:grid-cols-4 gap-4 mt-5">
    ${[['Tổng số lần quét', h.total, 'var(--ink)'], ['Nguy hiểm cao', h.malicious, 'var(--high)'], ['Nghi ngờ', h.suspicious, 'var(--medium)'], ['An toàn', h.safe, 'var(--safe)']]
      .map(([l, n, c]) => `<div class="card card-pad"><div class="serif" style="font-size:34px;line-height:1.1;color:${c}">${n}</div><div class="muted">${l}</div></div>`).join('')}
  </section>
  <section class="grid lg:grid-cols-3 gap-5 mt-5">
    <div class="lg:col-span-2 card card-pad"><h2 class="section-title">Gần đây</h2>${recentTable()}</div>
    <div class="card card-pad"><h2 class="section-title">VirusTotal và cache</h2>
      <dl class="kv" style="grid-template-columns:140px 1fr">
        <dt>API key</dt><dd>${hasKey ? '<span class="chip chip-ok">Đã cấu hình</span>' : '<span class="chip chip-warn">Chưa cấu hình</span>'}</dd>
        <dt>Request hôm nay</dt><dd>${stats.vt_usage.requests} <span class="muted">(gói miễn phí: 500/ngày, 4/phút)</span></dd>
        <dt>Lượt dùng cache</dt><dd>${stats.vt_usage.cache_hits} lượt, tiết kiệm quota</dd>
        <dt>Mục trong cache</dt><dd>${stats.cache.entries}</dd>
        <dt>Điểm trung bình</dt><dd>${h.average_score}</dd></dl></div>
  </section>`;
  if (latest) drawGauge($('#g-latest'), latest.risk_score, latest.verdict);
  bindDrop();
}
function recentTable() {
  const rows = S.scans.slice(0, 6);
  if (!rows.length) return '<div class="empty">Danh sách trống.</div>';
  return `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>File</th><th>Điểm</th><th>Kết luận</th><th>Thời gian</th></tr></thead><tbody>${rows.map(s =>
    `<tr><td><a href="#/scan/${s.id}" style="color:var(--ink)">${esc(s.file_name)}</a></td><td>${s.risk_score}</td><td>${verdictBadge(s.verdict)}</td><td class="muted">${fmtDate(s.scanned_at)}</td></tr>`).join('')}</tbody></table></div>`;
}

/* ------------------------------------------------------------ kéo thả & tải lên */
async function filesFromDrop(dt) {
  const entries = [...dt.items].map(i => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  if (!entries.length) return [...dt.files];
  const out = [];
  const readAll = reader => new Promise((res, rej) => {
    const acc = []; (function next() { reader.readEntries(b => b.length ? (acc.push(...b), next()) : res(acc), rej); })();
  });
  async function walk(entry, top) {
    if (entry.isFile) {
      const f = await new Promise((res, rej) => entry.file(res, rej));
      if (top || f.name.toLowerCase().endsWith('.pdf')) out.push(f);
    } else if (entry.isDirectory) {
      for (const child of await readAll(entry.createReader())) await walk(child, false);
    }
  }
  for (const e of entries) await walk(e, true);
  return out;
}
function bindDrop() {
  const drop = $('#drop'), inFiles = $('#in-files'), inFolder = $('#in-folder');
  $('#pick-files').onclick = e => { e.stopPropagation(); inFiles.click(); };
  $('#pick-folder').onclick = e => { e.stopPropagation(); inFolder.click(); };
  inFiles.onchange = () => startScan([...inFiles.files]);
  inFolder.onchange = () => startScan([...inFolder.files].filter(f => f.name.toLowerCase().endsWith('.pdf')));
  drop.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); inFiles.click(); } };
  ['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', async e => startScan(await filesFromDrop(e.dataTransfer)));
  $('#path-go').onclick = () => {
    const p = $('#path-in').value.trim();
    if (!p) { toast('Hãy nhập đường dẫn cần quét', true); return; }
    runJob(api('/api/scan-path', jsonOpts('POST', { path: p, recursive: $('#path-rec').checked, check_vt: $('#opt-vt').checked })));
  };
}
function startScan(files) {
  if (!files.length) { toast('Không có file PDF nào để quét', true); return; }
  const fd = new FormData();
  files.forEach(f => { fd.append('files', f, f.name); fd.append('last_modified', String(f.lastModified || '')); });
  fd.append('check_vt', $('#opt-vt').checked ? 'true' : 'false');
  runJob(api('/api/scan', { method: 'POST', body: fd }));
}
const STAGES = { hash: 'Tính mã băm', virustotal: 'Tra cứu VirusTotal', metadata: 'Đọc metadata', structure: 'Quét cấu trúc', javascript: 'Tìm JavaScript', embedded: 'Phân tích file nhúng', links: 'Kiểm tra liên kết', yara: 'Quét YARA', score: 'Chấm điểm rủi ro' };

async function runJob(promise) {
  const box = $('#job-box');
  box.innerHTML = '<div class="flex items-center gap-3"><span class="spin"></span><span>Đang tải lên và khởi tạo…</span></div>';
  let job;
  try { job = await promise; } catch (e) { box.innerHTML = ''; toast(e.message, true); return; }
  const tick = async () => {
    let j;
    try { j = await api(`/api/jobs/${job.id}`); } catch (e) { clearInterval(S.poll); toast(e.message, true); return; }
    box.innerHTML = `<div class="flex justify-between text-sm mb-1"><span class="truncate">${esc(j.current || '…')}<span class="muted"> ${esc(STAGES[j.stage] || '')}</span></span><span>${j.done}/${j.total}</span></div>
      <div class="bar"><i style="width:${Math.max(j.overall, 3)}%"></i></div>`;
    if (['done', 'error', 'cancelled'].includes(j.status)) {
      clearInterval(S.poll); S.poll = null;
      await loadHistory();
      if (j.status === 'error') { box.innerHTML = ''; toast(j.error || 'Quét thất bại', true); return; }
      if (j.results.length === 1) { location.hash = `#/scan/${j.results[0].scan_id}`; return; }
      box.innerHTML = `<h3 class="section-title" style="font-size:16px">Kết quả (${j.results.length} file)</h3><div class="tbl-wrap"><table class="tbl"><tbody>${j.results.map(r =>
        `<tr><td><a href="#/scan/${r.scan_id}" style="color:var(--ink)">${esc(r.name)}</a></td><td>${r.score}</td><td>${verdictBadge(r.verdict)}</td></tr>`).join('')}</tbody></table></div>`;
    }
  };
  S.poll = setInterval(tick, 700); tick();
}

/* ------------------------------------------------------------ cài đặt */
async function renderSettings() {
  view().innerHTML = '<div class="empty"><span class="spin"></span></div>';
  let s;
  try { s = await api('/api/settings'); S.settings = s; } catch (e) { view().innerHTML = `<div class="card card-pad">${esc(e.message)}</div>`; return; }
  const y = s.yara, c = s.cache;
  view().innerHTML = `
  <header class="mb-6"><h1 class="text-3xl font-semibold">Cài đặt</h1><p class="muted">API key được lưu trong kho bảo mật của hệ điều hành, không bao giờ ghi ra file văn bản.</p></header>
  <div class="grid lg:grid-cols-2 gap-5">
    <section class="card card-pad"><h2 class="section-title">VirusTotal API key</h2>
      <p>${s.api_key_set ? `<span class="chip chip-ok">Đã cấu hình${s.api_key_source ? ' (' + (s.api_key_source === 'env' ? 'biến môi trường' : 'keyring') + ')' : ''}</span> <span class="mono muted">${esc(s.api_key_masked)}</span>` : '<span class="chip chip-warn">Chưa cấu hình</span>'}</p>
      <label class="muted text-sm" for="key-in">Nhập hoặc thay API key (64 ký tự hex)</label>
      <input id="key-in" type="password" autocomplete="off" class="input mono mt-1" placeholder="Dán API key tại đây">
      <div class="flex gap-2 flex-wrap mt-3">
        <button class="btn btn-primary" id="key-save" ${s.backend_available ? '' : 'disabled'}>Lưu API key</button>
        <button class="btn" id="key-test" ${s.api_key_set ? '' : 'disabled'}>Kiểm tra trạng thái</button>
        <button class="btn btn-danger" id="key-del" ${s.api_key_set && s.api_key_source === 'keyring' ? '' : 'disabled'}>Xoá API key</button></div>
      <div id="key-result" class="mt-3 text-sm"></div>
      ${s.backend_available ? '' : '<p class="chip chip-bad mt-3">Không có keyring backend an toàn trên máy này. Hãy cài dịch vụ keyring hoặc đặt biến môi trường VT_API_KEY.</p>'}
    </section>
    <section class="card card-pad"><h2 class="section-title">Giới hạn và cache</h2>
      <label class="muted text-sm" for="lim">Giới hạn tra cứu VirusTotal mỗi lần quét (URL và file nhúng)</label>
      <input id="lim" type="number" min="1" max="${s.max_api_limit}" class="input mt-1" value="${s.api_limit}">
      <label class="flex items-center gap-3 mt-4"><span class="switch"><input type="checkbox" id="cache-on" ${s.cache_enabled ? 'checked' : ''}><span></span></span><span>Dùng cache SQLite để tránh tốn quota</span></label>
      <div class="grid grid-cols-2 gap-3 mt-3">
        <div><label class="muted text-sm" for="ttl-f">Lưu hash (giờ)</label><input id="ttl-f" type="number" min="1" class="input mt-1" value="${s.cache_ttl_file_hours}"></div>
        <div><label class="muted text-sm" for="ttl-u">Lưu URL (giờ)</label><input id="ttl-u" type="number" min="1" class="input mt-1" value="${s.cache_ttl_url_hours}"></div></div>
      <div class="mt-4"><button class="btn btn-primary" id="set-save">Lưu cài đặt</button></div>
    </section>
    <section class="card card-pad"><h2 class="section-title">Cache VirusTotal</h2>
      <dl class="kv"><dt>Hash đã lưu</dt><dd>${c.files}</dd><dt>URL đã lưu</dt><dd>${c.urls}</dd><dt>Request hôm nay</dt><dd>${c.usage_today.requests}</dd>
      <dt>Lượt cache hôm nay</dt><dd>${c.usage_today.cache_hits}</dd><dt>Dung lượng</dt><dd>${(c.size_bytes / 1024).toFixed(1)} KB</dd></dl>
      <div class="mt-4"><button class="btn" id="cache-clear">Xoá toàn bộ cache</button></div></section>
    <section class="card card-pad"><h2 class="section-title">Hệ thống</h2>
      <dl class="kv"><dt>Phiên bản</dt><dd>${esc(s.version)}</dd><dt>Keyring backend</dt><dd>${esc(s.backend_type)}</dd>
      <dt>Luật YARA</dt><dd>${y.available ? `<span class="chip chip-ok">${y.rule_files.length} file luật đã nạp</span>` : `<span class="chip chip-warn">Không khả dụng</span> <span class="muted">${esc(y.reason)}</span>`}</dd>
      ${y.errors.length ? `<dt>Lỗi luật</dt><dd class="mono">${y.errors.map(esc).join('<br>')}</dd>` : ''}
      <dt>Thư mục dữ liệu</dt><dd class="mono hash">${esc(s.data_dir)}</dd></dl></section>
  </div>`;
  const out = (html, ok) => { $('#key-result').innerHTML = `<span class="chip ${ok ? 'chip-ok' : 'chip-bad'}">${html}</span>`; };
  $('#key-save').onclick = async () => {
    const v = $('#key-in').value.trim(); if (!v) { out('Hãy nhập API key', false); return; }
    try { const r = await api('/api/settings/api-key', jsonOpts('PUT', { api_key: v })); toast(r.message); renderSettings(); } catch (e) { out(esc(e.message), false); }
  };
  $('#key-test').onclick = async () => {
    $('#key-result').innerHTML = '<span class="spin"></span>';
    try {
      const r = await api('/api/settings/api-key/test', { method: 'POST' });
      out(r.valid ? `API key hợp lệ${r.daily ? `, hôm nay đã dùng ${r.daily.used}/${r.daily.allowed} request` : ''}` : esc(r.message), r.valid);
    } catch (e) { out(esc(e.message), false); }
  };
  $('#key-del').onclick = async () => {
    if (!confirm('Xoá VirusTotal API key khỏi keyring?')) return;
    try { const r = await api('/api/settings/api-key', { method: 'DELETE' }); toast(r.message); renderSettings(); } catch (e) { toast(e.message, true); }
  };
  $('#set-save').onclick = async () => {
    try {
      const r = await api('/api/settings', jsonOpts('PUT', { api_limit: +$('#lim').value, cache_enabled: $('#cache-on').checked, cache_ttl_file_hours: +$('#ttl-f').value, cache_ttl_url_hours: +$('#ttl-u').value }));
      toast(r.message);
    } catch (e) { toast(e.message, true); }
  };
  $('#cache-clear').onclick = async () => {
    if (!confirm('Xoá toàn bộ cache VirusTotal?')) return;
    try { const r = await api('/api/cache', { method: 'DELETE' }); toast(`Đã xoá ${r.deleted} mục`); renderSettings(); } catch (e) { toast(e.message, true); }
  };
}
