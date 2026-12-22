/* PDFChecker web UI - màn hình phân tích chi tiết (5 tab). Dùng chung tiện ích từ core.js. */
'use strict';

const TABS = [['overview', 'Tổng quan và IoCs'], ['structure', 'Cấu trúc và keywords'], ['js', 'JavaScript và giải mã'], ['links', 'Links và file nhúng'], ['meta', 'Metadata và pháp y']];
const S2 = { result: null, jsIndex: 0, defang: true };
const kv = (pairs) => `<dl class="kv">${pairs.filter(p => p[1] !== undefined && p[1] !== null && p[1] !== '').map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
const yesNo = v => v ? '<span class="chip chip-warn">Có</span>' : '<span class="chip">Không</span>';
const card = (title, body, cls = '') => `<section class="card card-pad ${cls}">${title ? `<h2 class="section-title">${title}</h2>` : ''}${body}</section>`;
const hashRow = (k, v) => `<div class="flex items-start gap-2 py-1"><span class="muted" style="width:64px;flex:none">${esc(k)}</span><span class="mono hash flex-1">${esc(v)}</span>${copyBtn(v)}</div>`;

async function renderScan(id) {
  view().innerHTML = '<div class="empty"><span class="spin"></span></div>';
  let r;
  try { r = await api(`/api/scans/${id}`); } catch (e) { view().innerHTML = card('Không mở được bản ghi', `<p>${esc(e.message)}</p><a class="btn" href="#/">Về trang chính</a>`); return; }
  S2.result = r; S2.jsIndex = 0;
  const risk = r.risk, f = r.file;
  view().innerHTML = `
  <div class="mb-4"><a href="#/" class="muted text-sm" style="text-decoration:none">Phân tích mới</a></div>
  <section class="grid lg:grid-cols-3 gap-5 mb-6">
    <div class="lg:col-span-2">
      <h1 class="text-3xl font-semibold" style="word-break:break-all">${esc(f.name)}</h1>
      <p class="muted mt-1">${esc(f.size_human)} · ${esc(f.detected_type || 'không rõ loại')} · quét lúc ${fmtDate(r.scanned_at)} · ${r.duration_ms} ms</p>
      <div class="flex items-center gap-3 mt-4 flex-wrap">${verdictBadge(risk.verdict)}
        <span class="muted">${risk.high_count} chỉ báo mức cao, ${risk.medium_count} trung bình, ${risk.low_count} thấp</span></div>
      <p class="mt-3" style="max-width:62ch">${esc(risk.summary)}</p>
      ${f.analysis_failed ? `<p class="mt-3"><span class="chip chip-bad">Phân tích không hoàn tất: ${esc((r.errors || []).join(' '))}</span></p>` : f.valid_pdf === false ? `<p class="mt-3"><span class="chip chip-bad">${esc(f.invalid_reason || 'Không phải PDF hợp lệ')}</span></p>` : ''}
      <div class="flex gap-2 mt-4 flex-wrap">
        <a class="btn btn-primary" href="/api/scans/${r.scan_id}/report?fmt=pdf" download>Xuất báo cáo PDF</a>
        <a class="btn" href="/api/scans/${r.scan_id}/report?fmt=html" download>HTML</a>
        <a class="btn" href="/api/scans/${r.scan_id}/report?fmt=json" download>JSON</a></div>
    </div>
    <div class="card card-pad"><div style="height:150px"><canvas id="g-main"></canvas></div>
      <p class="text-center muted text-sm" style="margin:8px 0 0">Ngưỡng: nghi ngờ từ ${risk.thresholds.suspicious}, nguy hiểm từ ${risk.thresholds.malicious}</p></div>
  </section>
  <nav class="tabs mb-5" role="tablist" aria-label="Nhóm kết quả">${TABS.map(([k, l]) => `<button class="tab" role="tab" data-tab="${k}">${l}</button>`).join('')}</nav>
  <div id="tab-body"></div>`;
  drawGauge($('#g-main'), risk.score, risk.verdict);
  $$('.tab').forEach(b => b.onclick = () => { S.tab = b.dataset.tab; showTab(); });
  showTab();
}

function showTab() {
  const r = S2.result; if (!r) return;
  S.charts.filter(c => c.canvas && c.canvas.id !== 'g-main').forEach(c => { c.destroy(); S.charts.splice(S.charts.indexOf(c), 1); });
  $$('.tab').forEach(b => { const on = b.dataset.tab === S.tab; b.classList.toggle('active', on); b.setAttribute('aria-selected', on); });
  const body = $('#tab-body');
  const fn = { overview: tabOverview, structure: tabStructure, js: tabJs, links: tabLinks, meta: tabMeta }[S.tab] || tabOverview;
  body.innerHTML = fn(r);
  if (S.tab === 'structure') drawKeywordChart(r);
  if (S.tab === 'js') bindJs();
  if (S.tab === 'links') $('#defang') && ($('#defang').onchange = e => { S2.defang = e.target.checked; showTab(); });
}

/* ------------------------------------------------------------ tab 1: tổng quan */
function indicatorList(inds) {
  if (!inds.length) return '<p><span class="chip chip-ok">Không phát hiện chỉ báo nguy hiểm nào</span></p>';
  return inds.map(i => `<div class="flex gap-3 py-3" style="border-top:1px solid var(--line)"><div style="width:88px;flex:none">${sevBadge(i.severity)}</div>
    <div class="flex-1 min-w-0"><div class="font-medium">${esc(i.title)}${i.points ? ` <span class="muted text-sm">+${i.points}</span>` : ''}</div>
    ${i.detail ? `<div class="muted text-sm">${esc(i.detail)}</div>` : ''}${i.evidence ? `<div class="mono muted hash mt-1">${esc(i.evidence)}</div>` : ''}</div></div>`).join('');
}
function vtCard(r) {
  const vt = r.virustotal.file;
  if (!vt) return card('VirusTotal', '<p class="muted">Lần quét này không tra cứu VirusTotal. Bật tuỳ chọn tra cứu ở trang chính (cần API key) để đối chiếu hash.</p>');
  if (vt.status !== 'ok') return card('VirusTotal', `<p><span class="chip ${vt.status === 'not_found' ? 'chip' : 'chip-warn'}">${esc(vt.status === 'not_found' ? 'Chưa có trong cơ sở dữ liệu' : vt.status)}</span></p><p class="muted text-sm">${esc(vt.message)}</p>`);
  const t = Math.max(vt.total, 1), pct = n => (n / t * 100).toFixed(1);
  const flagged = vt.engines_flagged.map(e => `<tr><td>${esc(e.engine)}</td><td class="muted">${esc(e.result || e.category)}</td></tr>`).join('');
  return card('VirusTotal', `
    <div class="seg" role="img" aria-label="Phân bố kết quả của ${vt.total} engine"><i style="width:${pct(vt.malicious)}%;background:var(--high)"></i><i style="width:${pct(vt.suspicious)}%;background:var(--medium)"></i><i style="width:${pct(vt.harmless)}%;background:var(--safe)"></i><i style="width:${pct(vt.undetected)}%;background:#BDB9AE"></i></div>
    <p class="mt-3"><b style="color:var(--high)">${vt.malicious}</b> độc hại, <b style="color:var(--medium)">${vt.suspicious}</b> nghi ngờ, ${vt.harmless} vô hại, ${vt.undetected} không phát hiện (tổng ${vt.total} engine)</p>
    <div class="flex gap-2 flex-wrap">${vt.threat_label ? `<span class="chip chip-bad">${esc(vt.threat_label)}</span>` : ''}${vt.cached ? '<span class="chip">Từ cache</span>' : ''}</div>
    ${flagged ? `<div class="tbl-wrap mt-3" style="max-height:220px;overflow:auto"><table class="tbl"><tbody>${flagged}</tbody></table></div>` : ''}
    ${vt.permalink ? `<p class="mt-3" style="margin-bottom:0"><a href="${esc(vt.permalink)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent-d)">Xem báo cáo đầy đủ trên VirusTotal</a></p>` : ''}`);
}
function tabOverview(r) {
  const risk = r.risk;
  const bars = risk.breakdown.map(b => `<div class="mb-3"><div class="flex justify-between text-sm"><span>${esc(b.label)}</span><span class="muted">${b.contribution}/${b.cap}</span></div><div class="bar"><i style="width:${Math.min(100, b.contribution / b.cap * 100)}%"></i></div></div>`).join('');
  return `<div class="grid lg:grid-cols-3 gap-5">
    <div class="lg:col-span-2 flex flex-col gap-5">
      ${card(`Chỉ báo rủi ro <button class="btn" style="float:right;font-size:13px;padding:4px 12px" data-copy="${esc(JSON.stringify(r.iocs, null, 2))}">Sao chép IoC (JSON)</button>`,
    (risk.overrides.length ? risk.overrides.map(o => `<p class="chip chip-bad" style="display:flex;margin-bottom:8px">${esc(o)}</p>`).join('') : '') + indicatorList(risk.indicators))}
      ${card('Đóng góp theo nhóm', bars || '<p class="muted">Không có nhóm nào đóng góp điểm.</p>')}
    </div>
    <div class="flex flex-col gap-5">
      ${card('Mã băm', Object.entries(r.hashes || {}).map(([k, v]) => hashRow(k, v)).join('') || '<p class="muted">Không có.</p>')}
      ${vtCard(r)}
      ${card('Bảo toàn chứng cứ', r.forensics ? `<p>${r.forensics.integrity_ok ? '<span class="chip chip-ok">Dấu vết thời gian và nội dung không đổi</span>' : '<span class="chip chip-bad">Phát hiện thay đổi trong lúc quét</span>'}</p><p class="muted text-sm" style="margin:0">Chi tiết ở tab Metadata và pháp y.</p>` : '<p class="muted">Không có dữ liệu.</p>')}
    </div></div>`;
}

/* ------------------------------------------------------------ tab 2: cấu trúc */
const SEV_COLOR = { high: '#B5473A', medium: '#C98A2B', low: '#7A8F5B', info: '#8A8780' };
function drawKeywordChart(r) {
  const cv = $('#kw-chart'); if (!cv || !window.Chart) return;
  const ks = r.structure.keywords.filter(k => k.count > 0 && k.severity !== 'info');
  S.charts.push(new Chart(cv, { type: 'bar', data: { labels: ks.map(k => k.name), datasets: [{ data: ks.map(k => k.count), backgroundColor: ks.map(k => SEV_COLOR[k.severity]), borderRadius: 6 }] },
    options: { indexAxis: 'y', maintainAspectRatio: false, animation: { duration: matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 600 }, plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: '#EEEBE3' } }, y: { grid: { display: false } } } } }));
}
function tabStructure(r) {
  const st = r.structure;
  if (!st) return card('Cấu trúc', '<p class="muted">Không có dữ liệu cấu trúc.</p>');
  const present = st.keywords.filter(k => k.count > 0 && k.severity !== 'info');
  const chart = present.length ? `<div style="height:${60 + present.length * 30}px"><canvas id="kw-chart"></canvas></div>` : '<p><span class="chip chip-ok">Không có keyword nguy hiểm nào</span></p>';
  const rows = st.keywords.map(k => `<tr class="${k.count ? '' : 'zero'}"><td class="mono">${esc(k.name)}</td><td>${sevBadge(k.severity)}</td><td>${k.raw_count}</td><td>${k.parsed_count}</td>
    <td>${k.hidden_in_objstm ? `<span class="chip chip-warn">+${k.hidden_in_objstm}</span>` : ''}${k.obfuscated_count ? `<span class="chip chip-bad">tên bị mã hoá ${k.obfuscated_count}</span>` : ''}</td><td class="muted">${esc(k.description)}</td></tr>`).join('');
  const bc = Object.entries(st.basic_counts).map(([k, v]) => `<span class="chip"><span class="mono">${esc(k)}</span> ${v}</span>`).join(' ');
  const an = st.anomalies.map(a => `<div class="py-2" style="border-top:1px solid var(--line)">${sevBadge(a.severity)} <b>${esc(a.title)}</b><div class="muted text-sm">${esc(a.detail)}</div></div>`).join('');
  const obf = st.obfuscated_names.map(o => `<p class="mono"><span class="chip chip-bad">${esc(o.written)}</span> giải mã thành ${esc(o.decoded)} (×${o.count})</p>`).join('');
  const s = st.streams;
  const srows = s.top.slice(0, 15).map(x => `<tr><td>${x.xref}</td><td>${esc(x.type)}</td><td class="mono">${esc(x.filters.join(', ') || '-')}</td><td style="min-width:150px"><div class="ent"><i style="width:${x.entropy_decoded / 8 * 100}%;background:${x.suspicious ? 'var(--high)' : 'var(--accent)'}"></i><b style="left:${s.threshold / 8 * 100}%"></b></div></td><td>${x.entropy_decoded}</td><td class="muted text-sm">${esc(x.reasons.join(' '))}</td></tr>`).join('');
  const y = r.yara || {};
  const ymatches = (y.matches || []).map(m => `<div class="py-3" style="border-top:1px solid var(--line)">${sevBadge(m.severity)} <b class="mono">${esc(m.rule)}</b><div class="muted text-sm">${esc(m.description)}</div>
    <div class="text-sm mt-1">Khớp trên: ${m.scanned.map(x => `<span class="chip">${esc(x)}</span>`).join(' ')}</div>
    ${m.strings.length ? `<div class="mono muted mt-1 hash">${m.strings.slice(0, 3).map(x => esc(x.id + ' @' + x.offset + ': ' + x.data)).join('<br>')}</div>` : ''}</div>`).join('');
  return `<div class="flex flex-col gap-5">
    ${card('Số lần xuất hiện của thẻ nguy hiểm', chart)}
    ${card('Bảng keywords (kiểu pdfid)', `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Keyword</th><th>Mức độ</th><th>Raw</th><th>Parsed</th><th>Ẩn/làm rối</th><th>Ý nghĩa</th></tr></thead><tbody>${rows}</tbody></table></div>
      <p class="muted text-sm mt-3">Raw là số lần đếm trên byte thô, Parsed là sau khi giải nén object stream. Parsed lớn hơn Raw nghĩa là keyword đang bị giấu trong ObjStm.</p><div class="flex gap-2 flex-wrap mt-2">${bc}</div>`)}
    ${(an || obf) ? card('Bất thường cấu trúc', obf + an) : ''}
    ${card(`Entropy của stream (${s.analyzed}/${s.total} stream)`, `<p class="muted text-sm">Vạch đen là ngưỡng ${s.threshold} bit/byte. Entropy cao sau giải nén gợi ý payload mã hoá hoặc nén nhiều lớp. Ảnh và font được bỏ qua.</p>
      <p>${s.suspicious_count ? `<span class="chip chip-bad">${s.suspicious_count} stream đáng ngờ</span>` : '<span class="chip chip-ok">Không có stream đáng ngờ</span>'} <span class="muted">entropy cao nhất ${s.max_entropy}</span></p>
      ${srows ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>XRef</th><th>Loại</th><th>Filter</th><th>Thang 0 đến 8</th><th>Entropy</th><th>Ghi chú</th></tr></thead><tbody>${srows}</tbody></table></div>` : ''}`)}
    ${card('Luật YARA', y.enabled === false ? '<p><span class="chip">Đã tắt</span> <span class="muted">YARA không được bật trong lần quét này.</span></p>' : y.available ? (ymatches || '<p><span class="chip chip-ok">Không có luật nào khớp</span></p>') : `<p><span class="chip chip-warn">YARA không khả dụng</span> <span class="muted">${esc((y.status && y.status.reason) || 'Chưa chạy YARA trong lần quét này.')}</span></p>`)}
  </div>`;
}

/* ------------------------------------------------------------ tab 3: JavaScript */
const JS_DANGER = 'eval|unescape|fromCharCode|ActiveXObject|WScript|exportDataObject|launchURL|printf|collectEmailInfo|getIcon|newPlayer|getAnnots|customDictionaryOpen|submitForm|execMenuItem|mailDoc';
const JS_RE = new RegExp(`(\\/\\*[\\s\\S]*?\\*\\/|\\/\\/[^\\n]*)|("(?:\\\\.|[^"\\\\\\n])*"|'(?:\\\\.|[^'\\\\\\n])*')|\\b(0x[0-9a-fA-F]+|\\d+(?:\\.\\d+)?)\\b|\\b(var|let|const|function|return|if|else|for|while|do|new|this|try|catch|throw|switch|case|break|continue|typeof|in|true|false|null|undefined)\\b|\\b(${JS_DANGER})\\b|([A-Za-z_$][\\w$]*)(?=\\s*\\()`, 'g');
function highlightJS(code) {
  code = String(code || '').slice(0, 60000);
  let out = '', last = 0, m; JS_RE.lastIndex = 0;
  while ((m = JS_RE.exec(code))) {
    out += esc(code.slice(last, m.index));
    const cls = m[1] ? 't-c' : m[2] ? 't-s' : m[3] ? 't-n' : m[4] ? 't-k' : m[5] ? 't-w' : 't-f';
    out += `<span class="${cls}">${esc(m[0])}</span>`; last = m.index + m[0].length;
    if (m[0].length === 0) JS_RE.lastIndex++;
  }
  return out + esc(code.slice(last));
}
function tabJs(r) {
  const js = r.javascript;
  if (!js || !js.has_javascript) return card('JavaScript', `<p><span class="chip chip-ok">Không phát hiện JavaScript trong file này</span></p><p class="muted text-sm">Đã kiểm tra mọi object (khoá /JS), Names tree, OpenAction, form, annotation và script XFA.</p>${js && js.extraction_errors.length ? `<p class="muted text-sm">${js.extraction_errors.map(esc).join('<br>')}</p>` : ''}`);
  const src = js.javascript_sources, cur = src[Math.min(S2.jsIndex, src.length - 1)];
  const list = src.map((s, i) => `<button class="hist-item w-full ${i === S2.jsIndex ? 'active' : ''}" data-js="${i}" style="border:0;background:${i === S2.jsIndex ? 'var(--accent-soft)' : 'transparent'};text-align:left;font:inherit">
    <span class="dot dot-${s.auto_execute || s.heap_spray ? 'MALICIOUS' : s.deobfuscation.changed ? 'SUSPICIOUS' : 'SAFE'}"></span><span class="flex-1 truncate">#${s.id} ${esc(s.source)}</span><span class="muted text-xs">${s.size} B</span></button>`).join('');
  const techs = Object.entries(cur.deobfuscation.techniques).map(([k, v]) => `<span class="chip chip-accent">${esc(k)} ×${v}</span>`).join(' ');
  const apis = cur.dangerous_apis.map(a => `<span class="chip ${a.severity === 'high' ? 'chip-bad' : 'chip-warn'}" title="${esc(a.description)}">${esc(a.api)}${a.cve ? ' · ' + esc(a.cve) : ''}</span>`).join(' ');
  const iocUrls = cur.iocs.urls.map(u => `<div class="mono hash">${esc(defangLocal(u))}</div>`).join('');
  const pats = js.suspicious_patterns.filter(p => p.source_id === cur.id).map(p => `<tr><td>${esc(p.type)}</td><td class="mono">${esc(p.pattern)}</td><td>${sevBadge(p.severity.toLowerCase())}</td></tr>`).join('');
  return `<div class="grid lg:grid-cols-4 gap-5">
    <div class="card card-pad" style="align-self:start"><h2 class="section-title">Đoạn mã (${src.length})</h2><div class="flex flex-col gap-1">${list}</div>
      ${js.auto_execute ? '<p class="mt-3"><span class="chip chip-bad">Có mã tự chạy khi mở file</span></p>' : ''}${js.heap_spray ? '<p><span class="chip chip-bad">Dấu hiệu heap spray</span></p>' : ''}</div>
    <div class="lg:col-span-3 flex flex-col gap-5">
      ${card(`Đoạn #${cur.id}`, `${kv([['Nguồn', esc(cur.source)], ['Vị trí', esc(cur.location)], ['Kích hoạt', esc(cur.trigger) + (cur.auto_execute ? ' <span class="chip chip-bad">tự chạy</span>' : '')], ['SHA-256', `<span class="mono hash">${cur.sha256}</span> ${copyBtn(cur.sha256)}`]])}
        ${techs ? `<p class="mt-3 mb-1 muted text-sm">Kỹ thuật làm rối đã giải mã (${cur.deobfuscation.layers} lớp):</p><div class="flex gap-2 flex-wrap">${techs}</div>` : '<p class="mt-3 muted text-sm">Không phát hiện kỹ thuật làm rối nào có thể giải mã tĩnh.</p>'}
        ${apis ? `<p class="mt-3 mb-1 muted text-sm">API đáng ngờ:</p><div class="flex gap-2 flex-wrap">${apis}</div>` : ''}`)}
      <div class="grid md:grid-cols-2 gap-5">
        ${card(`Mã gốc ${copyBtn(cur.full_content)}`, `<pre class="code">${highlightJS(cur.full_content)}</pre>`)}
        ${card(`Sau giải mã ${copyBtn(cur.deobfuscated)}`, cur.deobfuscation.changed ? `<pre class="code">${highlightJS(cur.deobfuscated)}</pre>` : '<p class="muted">Mã không thay đổi sau giải mã, nên không có lớp làm rối nào được bóc.</p>')}
      </div>
      ${iocUrls ? card('URL lộ ra trong mã (đã defang)', iocUrls) : ''}
      ${pats ? card('Mẫu đáng ngờ', `<div class="tbl-wrap"><table class="tbl"><tbody>${pats}</tbody></table></div>`) : ''}
    </div></div>`;
}
function defangLocal(u) {
  // Giống link_extractor.defang_url: chỉ bọc dấu chấm và @ ở phần host, giữ nguyên đường dẫn.
  const out = String(u).replace(/^http/i, 'hxxp').replace(/^ftp:\/\//i, 'fxp://');
  const i = out.indexOf('://');
  if (i < 0) return out.replace(/\./g, '[.]');
  const rest = out.slice(i + 3), slash = rest.indexOf('/');
  const host = slash < 0 ? rest : rest.slice(0, slash), tail = slash < 0 ? '' : rest.slice(slash);
  return out.slice(0, i + 3) + host.replace(/\./g, '[.]').replace(/@/g, '[@]') + tail;
}
function bindJs() { $$('[data-js]').forEach(b => b.onclick = () => { S2.jsIndex = +b.dataset.js; showTab(); }); }

/* ------------------------------------------------------------ tab 4: links & file nhúng */
function vtMini(vt) {
  if (!vt) return '<span class="muted">Chưa tra cứu</span>';
  if (vt.status !== 'ok') return `<span class="muted text-sm">${esc(vt.status === 'limit_reached' ? 'Quá giới hạn' : vt.message || vt.status)}</span>`;
  const cls = vt.malicious ? 'chip-bad' : vt.suspicious ? 'chip-warn' : 'chip-ok';
  return `<a href="${esc(vt.permalink)}" target="_blank" rel="noopener noreferrer" class="chip ${cls}" style="text-decoration:none">${vt.malicious}/${vt.total}</a>`;
}
function embBadge(risk) {
  return risk === 'high' ? '<span class="chip chip-bad">Nguy hiểm</span>' : risk === 'medium' ? '<span class="chip chip-warn">Nghi ngờ</span>' : '<span class="chip chip-ok">An toàn</span>';
}
function tabLinks(r) {
  const lk = r.links || { links: [], count: 0 }, emb = r.embedded || { files: [], count: 0 };
  const lrows = lk.links.map(l => `<tr><td style="max-width:420px"><div class="mono hash">${esc(S2.defang ? l.defanged : l.url)}</div><div class="muted text-xs mt-1">${l.sources.map(esc).join(', ')}${l.pages.length ? ' · trang ' + l.pages.join(', ') : ''}</div></td>
    <td>${sevBadge(l.risk)}</td><td class="text-sm">${l.flags.length ? l.flags.map(esc).join('<br>') : '<span class="muted">Không có</span>'}</td><td>${vtMini(l.vt)}</td></tr>`).join('');
  const erows = emb.files.map(f => `<tr><td><div class="font-medium">${esc(f.filename)}</div><div class="muted text-xs">${esc(f.source)}${f.page ? ', trang ' + f.page : ''}</div>
    ${f.reasons.length ? `<ul class="text-sm" style="margin:6px 0 0;padding-left:18px">${f.reasons.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}${f.extracted_to ? `<div class="muted text-xs mt-1">Đã trích ra: <span class="mono">${esc(f.extracted_to)}</span></div>` : ''}</td>
    <td>${embBadge(f.risk)}</td><td class="text-sm">${esc(f.detected_type)}<div class="muted text-xs">${esc(f.size_human)}${f.magic_mismatch ? ' · lệch đuôi' : ''}</div></td>
    <td><span class="mono hash">${f.sha256}</span> ${copyBtn(f.sha256)}</td><td>${vtMini(f.vt)}</td></tr>`).join('');
  return `<div class="flex flex-col gap-5">
    ${card(`Liên kết (${lk.count})`, `<label class="flex items-center gap-3 mb-3"><span class="switch"><input type="checkbox" id="defang" ${S2.defang ? 'checked' : ''}><span></span></span><span>Defang URL (hxxp, [.]) để tránh bấm nhầm</span></label>
      ${lrows ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>URL</th><th>Mức độ</th><th>Cờ cảnh báo</th><th>VirusTotal</th></tr></thead><tbody>${lrows}</tbody></table></div>` : '<p class="muted">Không có liên kết nào.</p>'}
      ${lk.vt_skipped ? `<p class="muted text-sm mt-3">${lk.vt_skipped} URL bị bỏ qua vì đạt giới hạn tra cứu. Tăng giới hạn trong Cài đặt nếu cần.</p>` : ''}`)}
    ${card(`Tệp nhúng (${emb.count})`, erows ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Tệp</th><th>Trạng thái</th><th>Loại thật</th><th>SHA-256</th><th>VirusTotal</th></tr></thead><tbody>${erows}</tbody></table></div>` : '<p><span class="chip chip-ok">Không có tệp đính kèm hay stream ẩn</span></p>')}
  </div>`;
}

/* ------------------------------------------------------------ tab 5: metadata & forensics */
function tabMeta(r) {
  const m = r.metadata, fo = r.forensics;
  const fsys = m ? m.file_system : null;
  const ts = (label, a, b) => `<tr><td>${label}</td><td class="mono">${esc(a || '-')}</td><td class="mono">${esc(b || '-')}</td></tr>`;
  return `<div class="flex flex-col gap-5">
    ${m ? `<div class="grid lg:grid-cols-2 gap-5">
      ${card('Thông tin tài liệu', kv(Object.entries(m.document_info).map(([k, v]) => [k, esc(v)])) || '<p class="muted">Không có metadata.</p>')}
      ${card('Cấu trúc và lịch sử chỉnh sửa', kv([['Phiên bản PDF', esc(m.structural_info.pdf_version)], ['Số trang', m.structural_info.page_count], ['Mã hoá', yesNo(m.structural_info.is_encrypted)], ['Quyền', esc(m.structural_info.permissions)],
        ['Cập nhật tăng dần', m.edit_history.incremental_updates], ['Số marker %%EOF', m.edit_history.eof_markers], ['Số phiên bản', m.edit_history.version_count], ['Header lệch byte 0', m.edit_history.header_offset || 'Không'],
        ['PDF/A', yesNo(m.structural_info.is_pdfa)], ['Linearized', yesNo(m.additional_properties.is_linearized)], ['Bị sửa chữa khi mở', yesNo(m.additional_properties.is_repaired)], ['Document ID', `<span class="mono hash">${esc(m.additional_properties.document_id)}</span>`]]))}
    </div>
    ${m.anomalies.length ? card('Bất thường metadata', m.anomalies.map(a => `<div class="py-2" style="border-top:1px solid var(--line)">${sevBadge(a.severity)} <b>${esc(a.title)}</b><div class="muted text-sm">${esc(a.detail)}</div></div>`).join('')) : card('Bất thường metadata', '<p><span class="chip chip-ok">Không phát hiện bất thường</span></p>')}
    ${card('Thuộc tính trên hệ thống file', kv(Object.entries(fsys).map(([k, v]) => [k.replace(/_/g, ' '), esc(v)])))}` : card('Metadata', '<p class="muted">Không đọc được metadata (PDF hỏng hoặc không phải PDF hợp lệ).</p>')}
    ${fo ? card('Bảo toàn chứng cứ số', `
      <div class="flex gap-2 flex-wrap mb-4">
        <span class="chip ${fo.mtime_unchanged ? 'chip-ok' : 'chip-bad'}">mtime ${fo.mtime_unchanged ? 'không đổi' : 'đã đổi'}</span>
        <span class="chip ${fo.atime_restored ? 'chip-ok' : 'chip-warn'}">atime ${fo.atime_restored ? 'đã khôi phục' : 'chưa khôi phục'}</span>
        <span class="chip ${fo.size_unchanged ? 'chip-ok' : 'chip-bad'}">kích thước ${fo.size_unchanged ? 'không đổi' : 'đã đổi'}</span>
        <span class="chip ${fo.hash_unchanged ? 'chip-ok' : fo.hash_unchanged === false ? 'chip-bad' : ''}">SHA-256 trước và sau ${fo.hash_unchanged ? 'khớp' : fo.hash_unchanged === false ? 'KHÔNG khớp' : 'không kiểm tra'}</span></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Mốc</th><th>Trước khi quét</th><th>Sau khi khôi phục</th></tr></thead><tbody>
        ${ts('atime (truy cập)', fo.before && fo.before.atime, fo.after && fo.after.atime)}${ts('mtime (chỉnh sửa)', fo.before && fo.before.mtime, fo.after && fo.after.mtime)}${ts('ctime / ngày tạo', fo.before && fo.before.ctime_or_created, fo.after && fo.after.ctime_or_created)}</tbody></table></div>
      <p class="muted text-sm mt-3" style="margin-bottom:0">Phương pháp: ${esc(fo.method)}. ${esc(fo.ctime_note)}</p>`) : ''}
  </div>`;
}
