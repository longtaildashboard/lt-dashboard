/* Long Tail Dashboard. Data is AES-GCM encrypted; the password unlocks it in the browser. */
'use strict';

const DATA = 'data/';
const START = '2026-12-01';              // the calendar's normal first day (earlier months show if loaded)
const FILL_GAP = 0.7, ADH_GAP = 0.6, MIN_DAYS = 4.5;
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const S = { key: null, index: null, snaps: {}, snap: null, tab: 'overview', sort: {}, chainCause: '' };

/* ------------------------------------------------------------------ format */
const nf = new Intl.NumberFormat('en-IN', { maximumFractionDigits: 0 });
const n0 = v => v == null || isNaN(v) ? '' : nf.format(Math.round(v));
const pc = v => v == null || !isFinite(v) ? '' : Math.round(v * 100) + '%';
const d1 = v => v == null || !isFinite(v) ? '' : v.toFixed(1);
const ratio = (a, b) => b ? a / b : null;
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const MONTH = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const iso = d => d.toISOString().slice(0, 10);
const parse = s => new Date(s + 'T00:00:00Z');
const addDays = (s, k) => { const d = parse(s); d.setUTCDate(d.getUTCDate() + k); return iso(d); };
const pretty = s => { const d = parse(s); return `${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
const daysIn = s => { const d = parse(s); return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate(); };
const todayIST = () => iso(new Date(Date.now() + 5.5 * 3600e3));
const hourIST = () => new Date(Date.now() + 5.5 * 3600e3).getUTCHours();
const isHub = b => b.trim().toUpperCase().endsWith('HUB');
const cls = (v, good = 0.8, bad = 0.78) => v == null ? '' : v >= good ? 'good' : v < bad ? 'bad' : '';
const gapCls = (v, amberTop) => v == null ? '' : v < 0.25 ? 'bad' : v <= amberTop ? 'amber' : '';

/* ------------------------------------------------------------------ crypto */
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');

// Tries six times (about 10 seconds), so a short network drop goes unnoticed. err.network marks "site not reachable".
async function get(name, cache) {
  for (let i = 0; ; i++) {
    try {
      const res = await fetch(DATA + name, { cache });
      if (!res.ok) throw new Error(`${name}: ${res.status}`);
      return await res.arrayBuffer();
    } catch (e) {
      if (!(e instanceof TypeError)) throw e;
      if (i === 5) { const n = new Error('This network could not reach the dashboard website. The data is safe. Try again, or use another network such as mobile data.'); n.network = true; throw n; }
      await new Promise(ok => setTimeout(ok, 700 * (i + 1)));
    }
  }
}
async function deriveKey(password) {
  const info = JSON.parse(new TextDecoder().decode(await get('keyinfo.json', 'no-store')));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(info.salt), iterations: info.iterations }, base, 256);
  if (hex(await crypto.subtle.digest('SHA-256', bits)).slice(0, 16) !== info.check) throw new Error('Wrong password.');
  return bits;
}
async function load(name) {
  const raw = new Uint8Array(await get(name, 'no-cache'));
  const key = await crypto.subtle.importKey('raw', S.key, 'AES-GCM', false, ['decrypt']);
  let gz;
  try { gz = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(4, 16) }, key, raw.slice(16)); }
  catch { const n = new Error('The dashboard password has been changed. Refresh the page and type the new one.'); n.changed = true; throw n; }
  const text = await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
  return JSON.parse(text);
}

/* ------------------------------------------------------------------ unlock */
async function unlock(password, remember) {
  const bits = await deriveKey(password);
  S.key = bits;
  const keep = btoa(String.fromCharCode(...new Uint8Array(bits)));
  (remember ? localStorage : sessionStorage).setItem('ltkey', keep);
  await start();
}
$('#lockForm').addEventListener('submit', async e => {
  e.preventDefault();
  $('#lockMsg').textContent = 'Opening…';
  try { await unlock($('#pw').value, $('#remember').checked); }
  catch (err) { $('#lockMsg').textContent = err.network ? err.message : err.changed ? 'The new data is still being published. Try again in a few minutes.' : err.message.includes('password') ? 'Wrong password.' : 'Could not open the data: ' + err.message; }
});
$('#logout').addEventListener('click', () => { localStorage.removeItem('ltkey'); sessionStorage.removeItem('ltkey'); location.reload(); });
(async () => {
  const saved = localStorage.getItem('ltkey') || sessionStorage.getItem('ltkey');
  if (!saved) return;
  S.key = b64(saved).buffer;
  try { await start(); } catch (e) {
    if (e.network) { $('#lockMsg').textContent = e.message + ' Your password is still remembered: just refresh the page.'; return; }
    localStorage.removeItem('ltkey'); sessionStorage.removeItem('ltkey'); S.key = null; $('#lock').hidden = false; $('#app').hidden = true;
    if (e.changed) $('#lockMsg').textContent = 'The password has been changed. Type the new one.'; }
})();

/* ------------------------------------------------------------------ start */
async function start() {
  S.index = await load('index.bin');
  $('#lock').hidden = true; $('#app').hidden = false;
  $('#updated').textContent = 'Last checked for new data: ' + (S.index.updated || '');
  const dates = Object.keys(S.index.dates).sort();
  const first = dates.length && dates[0] < START ? dates[0].slice(0, 8) + '01' : START;
  const today = todayIST();
  const fd = $('#fDate');
  fd.min = first; fd.max = addDays(today, 60);
  const url = new URLSearchParams(location.hash.slice(1));
  fd.value = url.get('d') || latestBefore(today) || addDays(today, -1);
  for (const [id, k] of [['#fZone', 'z'], ['#fBranch', 'b'], ['#fProduct', 'p'], ['#fSearch', 'q']]) S['init_' + k] = url.get(k) || '';
  S.tab = url.get('t') || 'overview';
  fd.addEventListener('change', () => selectDate());
  for (const id of ['#fZone', '#fBranch', '#fProduct']) $(id).addEventListener('change', () => { if (id === '#fZone') { $('#fBranch').value = ''; fillBranches(); } render(); });
  let t; $('#fSearch').addEventListener('input', () => { clearTimeout(t); t = setTimeout(render, 250); });
  document.querySelectorAll('.tabs button').forEach(b => b.addEventListener('click', () => { S.tab = b.dataset.tab; render(); }));
  await selectDate(true);
}
function latestBefore(day) {
  const ds = Object.keys(S.index.dates).filter(d => d < day).sort();
  return ds[ds.length - 1];
}

/* ------------------------------------------------------------------ date logic */
async function selectDate(first) {
  const want = $('#fDate').value;
  const today = todayIST();
  const banner = $('#banner');
  banner.className = 'banner';
  S.snap = null; S.missing = null;
  if (!want) return;
  const monthStart = want.slice(0, 8) + '01';
  const dim = daysIn(want), day = +want.slice(8);
  const label = `${MONTH[+want.slice(5, 7) - 1]} ${want.slice(0, 4)}`;
  const rangeText = day === dim ? `full month of ${label}` : `1–${day} ${label} (${day} of ${dim} days)`;
  if (want >= today) {
    banner.classList.add('warn');
    const next = pretty(addDays(want, 1));
    banner.innerHTML = want === today
      ? `<b>${pretty(want)} is going on.</b> Its figures are not complete yet, so they cannot be shown. They will be here tomorrow (${next}) after the morning data mail is loaded, around 7 AM.`
      : `<b>${pretty(want)} is in the future.</b> Its data will be here on ${next}, after that morning's data mail.`;
    banner.innerHTML += latestBtn(today);
    S.missing = 'future';
  } else if (S.index.dates[want]) {
    const s = S.index.dates[want];
    banner.innerHTML = `Showing <b>${rangeText}</b> &middot; data as on ${pretty(want)}` +
      (s.full ? ' &middot; <b>month complete</b>' : ` &middot; expected = plan or allocation &times; ${day}/${dim}`) +
      (s.warnings.length ? ` &middot; <a href="#" id="seeChecks">${s.warnings.length} check(s) by hand</a>` : '');
    if (s.warnings.length) banner.classList.add('warn');
    if (s.detail !== false) {
      try { S.snap = S.snaps[want] || (S.snaps[want] = await load(want + '.bin')); }
      catch (e) { banner.innerHTML += `<br><b>Details for this day did not load.</b> ${esc(e.message)} <button data-go="${want}">Try again</button>`; }
    } else banner.innerHTML += '<br>Detail for this older day has been archived: only zone totals and trend are kept. The month-end day still has full detail.';
  } else {
    banner.classList.add('bad');
    const yday = addDays(today, -1);
    const why = want === yday && hourIST() < 9
      ? `It comes in this morning's data mail and should be here by about 7–9 AM.`
      : S.index.missed?.[want] ? esc(S.index.missed[want])
      : want < START && !Object.keys(S.index.dates).some(d => d.startsWith(want.slice(0, 7))) ? 'The dashboard keeps data from 1 Dec 2026.'
      : `The data mail for this day was not received or could not be read (see Data status). Because the figures are month-to-date, this day cannot be rebuilt from other days.`;
    const prev = Object.keys(S.index.dates).filter(d => d < want && d >= monthStart).sort().pop();
    banner.innerHTML = `<b>No data for ${pretty(want)} (${rangeText}).</b> ${why}` +
      (prev ? ` <button data-go="${prev}">Show ${pretty(prev)} instead</button>` : latestBtn(today));
    S.missing = 'none';
  }
  banner.querySelectorAll('[data-go]').forEach(b => b.addEventListener('click', () => { $('#fDate').value = b.dataset.go; selectDate(); }));
  const sc = $('#seeChecks'); if (sc) sc.addEventListener('click', e => { e.preventDefault(); S.tab = 'status'; render(); });
  fillFilters(first);
  render();
}
function latestBtn(today) {
  const l = latestBefore(today);
  return l ? ` <button data-go="${l}">Show latest (${pretty(l)})</button>` : '';
}

/* ------------------------------------------------------------------ rows and filters */
function unpack(p) {
  if (!p) return [];
  const s = p.strings, keys = p.keys, txt = new Set(['zone', 'code', 'branch', 'product', 'sku', 'desc', 'hub']);
  return p.rows.map(a => { const o = {}; keys.forEach((k, i) => o[k] = txt.has(k) ? s[a[i]] : a[i]); return o; });
}
function rows() {
  const sn = S.snap; if (!sn) return { z: [], m: [] };
  if (!sn._z) { sn._z = unpack(sn.zone); sn._m = unpack(sn.mu); sn._hubZone = {}; sn._z.forEach(r => { if (isHub(r.branch)) sn._hubZone[r.code] = r.zone; }); sn._m.forEach(r => r.zone = sn._hubZone[r.code] || ''); }
  return { z: sn._z, m: sn._m };
}
const F = () => ({ zone: $('#fZone').value, branch: $('#fBranch').value, product: $('#fProduct').value, q: $('#fSearch').value.trim().toLowerCase() });
function match(r, f, useBranch = true) {
  if (f.zone && r.zone !== f.zone) return false;
  if (useBranch && f.branch && r.branch !== undefined && r.branch !== '' && r.branch !== f.branch) return false;
  if (f.product && r.product !== f.product) return false;
  if (f.q && !((r.sku || '').toLowerCase().includes(f.q) || (r.desc || '').toLowerCase().includes(f.q))) return false;
  return true;
}
function setOptions(sel, values, keep, all) {
  const cur = keep ?? sel.value;
  sel.innerHTML = `<option value="">${all}</option>` + values.map(v => `<option${v === cur ? ' selected' : ''}>${esc(v)}</option>`).join('');
  if (!values.includes(cur)) sel.value = '';
}
function fillFilters(first) {
  const { z } = rows();
  const zones = z.length ? [...new Set(z.map(r => r.zone))].sort() : Object.keys(Object.values(S.index.dates).pop()?.zones || {}).sort();
  setOptions($('#fZone'), zones, first ? S.init_z : undefined, 'All zones');
  setOptions($('#fProduct'), [...new Set(z.map(r => r.product))].sort(), first ? S.init_p : undefined, 'All products');
  if (first) $('#fSearch').value = S.init_q;
  fillBranches(first ? S.init_b : undefined);
}
function fillBranches(keep) {
  const zone = $('#fZone').value;
  const { z } = rows();
  setOptions($('#fBranch'), [...new Set(z.filter(r => !zone || r.zone === zone).map(r => r.branch))].sort(), keep, 'All branches');
}

/* ------------------------------------------------------------------ render */
function render() {
  document.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === S.tab));
  const f = F();
  const h = new URLSearchParams({ d: $('#fDate').value, t: S.tab });
  if (f.zone) h.set('z', f.zone); if (f.branch) h.set('b', f.branch); if (f.product) h.set('p', f.product); if (f.q) h.set('q', f.q);
  history.replaceState(null, '', '#' + h);
  const view = $('#view');
  if (S.tab === 'status') return viewStatus(view);
  if (S.missing) { view.innerHTML = `<div class="card empty">Nothing to show for this date. Pick another date, or see <a href="#" id="toStatus">Data status</a> for the days that are loaded.</div>`; $('#toStatus').onclick = e => { e.preventDefault(); S.tab = 'status'; render(); }; return; }
  if (!S.snap) { if (S.tab === 'overview') return viewOverviewSummaryOnly(view); view.innerHTML = '<div class="card empty">Detail for this day is archived. Pick the month-end day for full detail.</div>'; return; }
  ({ overview: viewOverview, branch: viewBranch, hub: viewHub, sku: viewSku, mu: viewMu, chain: viewChain, explorer: viewExplorer }[S.tab] || viewOverview)(view, f);
}

/* ------------------------------------------------------------------ totals */
function totals(z, m) {
  const t = { plan: 0, cmcy: 0, cmly: 0, alloc: 0, disp: 0, inv: 0, mu_alloc: 0, mu_disp: 0 };
  for (const r of z) { t.plan += r.plan; t.cmcy += r.cmcy; t.cmly += r.cmly; if (!isHub(r.branch)) { t.alloc += r.alloc; t.disp += r.disp; t.inv += r.inv; } }
  for (const r of m) { t.mu_alloc += r.alloc; t.mu_disp += r.disp; }
  return t;
}
function measures(t, per) {
  const f = per.factor;
  return { ...t, exp_sales: t.plan * f, adh: ratio(t.cmcy, t.plan * f), exp_disp: t.alloc * f, fill: ratio(t.disp, t.alloc * f),
    inv_days: t.plan ? t.inv / t.plan * per.in_month : null, mu_exp: t.mu_alloc * f, mu_fill: ratio(t.mu_disp, t.mu_alloc * f) };
}
const badge = (v, good = 0.8, bad = 0.78) => { const c = cls(v, good, bad); return v == null ? '' : `<span class="badge ${c || 'mid'}">${c === 'good' ? '▲ on target (≥ 80%)' : c === 'bad' ? '▼ below 78%' : '● just under 80%'}</span>`; };

/* ------------------------------------------------------------------ overview */
/* a headline figure with a ring that fills up to 100%; the notch on the ring is the 80% target */
function kpi(label, scope, v, badgeHtml, key, f, lines) {
  const C = 2 * Math.PI * 30, c = cls(v), col = c === 'good' ? 'var(--good)' : c === 'bad' ? 'var(--bad)' : 'var(--warn)';
  const a = 0.8 * 2 * Math.PI - Math.PI / 2, pt = r => `${(38 + r * Math.cos(a)).toFixed(1)}" y$="${(38 + r * Math.sin(a)).toFixed(1)}`;
  const ring = v == null ? '' : `<svg class="ring" viewBox="0 0 76 76" role="img" aria-label="${pc(v)}, target 80%"><circle cx="38" cy="38" r="30" class="track"/>
    <circle cx="38" cy="38" r="30" stroke="${col}" stroke-dasharray="${Math.max(0, Math.min(v, 1)) * C} ${C}" transform="rotate(-90 38 38)"/>
    <line x1="${pt(24).replace('y$', 'y1')}" x2="${pt(36).replace('y$', 'y2')}"/></svg>`;
  return `<div class="kpi"><div class="label">${label}<small>${esc(scope)}</small></div>
    <div class="kpi-main"><div><div class="big">${pc(v)}</div>${badgeHtml}${v == null ? '' : change(key, f)}</div>${ring}</div>
    <div class="rows">${lines.filter(Boolean).map(([a, b]) => `<span>${a}</span><span>${n0(b)}</span>`).join('')}</div></div>`;
}
/* points gained or lost since the previous loaded day of the month (zone or All India only) */
function change(key, f) {
  if (f.branch || f.product || f.q) return '';
  const want = $('#fDate').value, prev = Object.keys(S.index.dates).filter(d => d < want && d.slice(0, 7) === want.slice(0, 7)).sort().pop();
  if (!prev || (key === 'mu_fill' && !S.index.dates[prev].has_mu)) return '';
  const now = zoneSum(S.index.dates[want], f.zone)[key], was = zoneSum(S.index.dates[prev], f.zone)[key];
  if (now == null || was == null) return '';
  const p = Math.round((now - was) * 1000) / 10;
  return `<div class="delta">${p > 0 ? '▲ +' : p < 0 ? '▼ −' : '● '}${Math.abs(p).toFixed(1)} pts since ${+prev.slice(8)} ${MON[+prev.slice(5, 7) - 1]}</div>`;
}
/* one line per question a manager asks first */
function glance(el, items, what) {
  const by = k => items.filter(i => i[k] != null).sort((a, b) => b[k] - a[k]);
  const a = by('adh'), b = by('fill');
  if (a.length < 2) { el.innerHTML = ''; return; }
  const card = (icon, head, text) => `<div><i>${icon}</i><p><b>${head}</b>${text}</p></div>`;
  const name = (i, k) => `${esc(i.label)} (${pc(i[k])})`;
  const ok = a.filter(i => i.adh >= 0.8).length, low = a.slice(-3).reverse();
  const short = [...a].sort((x, y) => (y.exp_sales - y.cmcy) - (x.exp_sales - x.cmcy))[0];
  el.innerHTML = card('🎯', `${ok} of ${a.length} ${what} at 80% or more`, `Best: ${name(a[0], 'adh')}`) +
    card('⚠️', 'Lowest sales vs plan', low.map(i => name(i, 'adh')).join(', ')) +
    (short.exp_sales > short.cmcy ? card('📦', 'Most cases short of plan', `${esc(short.label)}: ${n0(short.exp_sales - short.cmcy)} cases`) : '') +
    (b.length > 1 ? card('🚚', 'Lowest hub → branch fill', b.slice(-3).reverse().map(i => name(i, 'fill')).join(', ')) : '');
}
function viewOverview(view, f) {
  const per = S.snap.per, { z, m } = rows();
  const zf = z.filter(r => match(r, f)), mf = m.filter(r => match(r, f, false));
  const k = measures(totals(zf, mf), per);
  const scope = f.branch ? `${f.branch} branch` : f.zone ? `${f.zone} zone` : 'All India';
  const part = !per.full;
  view.innerHTML = `
  <div class="kpis">
    ${kpi(`Sales vs plan`, scope, k.adh, badge(k.adh), 'adh', f, [['Plan (month)', k.plan], part && ['Expected so far', k.exp_sales], ['Actual sales', k.cmcy], ['Last year, full month', k.cmly]])}
    ${kpi('MU → zonal hub fill', f.branch ? 'whole zone' : scope, S.snap.mu ? k.mu_fill : null, S.snap.mu ? badge(k.mu_fill) : '<span class="badge mid">MU file not in</span>', 'mu_fill', f, [['Allocation', k.mu_alloc], part && ['Expected dispatch', k.mu_exp], ['Actual dispatch', k.mu_disp]])}
    ${kpi('Zonal hub → branch fill', scope, k.fill, badge(k.fill), 'fill', f, [['Allocation', k.alloc], part && ['Expected dispatch', k.exp_disp], ['Actual dispatch', k.disp]])}
    <div class="kpi"><div class="label">Branch stock<small>${esc(scope)}</small></div><div class="kpi-main"><div><div class="big">${d1(k.inv_days)}<span class="unit"> days</span></div>
      ${k.inv_days == null ? '' : `<span class="badge ${k.inv_days <= 13 ? 'good' : k.inv_days > 17 ? 'bad' : 'mid'}">${k.inv_days <= 13 ? '▲ healthy' : k.inv_days > 17 ? '▼ too much stock' : '● watch'}</span>`}</div></div>
      <div class="rows"><span>Stock in cases</span><span>${n0(k.inv)}</span><span>Days = stock ÷ plan × ${per.in_month}</span><span></span></div></div>
  </div>
  <div id="glance" class="glance"></div>
  <div class="grid2">
    <div class="card"><h2 id="rankTitle"></h2><h3>Adherence to Long Tail sales plan. Green ≥ 80%, red &lt; 78%.</h3><div id="rankAdh"></div></div>
    <div class="card"><h2 id="rankTitle2"></h2><h3>Zonal hub → branch fill rate. Green ≥ 80%, red &lt; 78%.</h3><div id="rankFill"></div></div>
  </div>
  <div class="card"><h2>How the month is building up</h2><h3>Each point is month-to-date up to that day · ${esc(f.zone || 'All India')}${f.branch || f.product || f.q ? ' (zone level: branch, product and search filters do not apply here)' : ''}</h3><div id="trend"></div></div>
  <div class="card"><h2>By product</h2><h3>${esc(scope)}. Click a column to sort.</h3><div id="prodTable"></div></div>
  <div class="card"><h2>Month by month</h2><h3>Last loaded day of each month · ${esc(f.zone || 'All India')}</h3><div id="months"></div></div>`;

  // ranking: zones, or the zone's branches, or the branch's products
  let groups, key, title;
  if (f.branch) { key = r => r.product; title = `Products in ${f.branch}`; }
  else if (f.zone) { key = r => r.branch; title = `Branches of ${f.zone}`; }
  else { key = r => r.zone; title = 'Zones'; }
  groups = {};
  zf.forEach(r => { const g = key(r); if (f.zone && !f.branch && isHub(r.branch)) return; (groups[g] = groups[g] || []).push(r); });
  const items = Object.entries(groups).map(([g, rs]) => ({ label: g, ...measures(totals(rs, []), per) }));
  glance($('#glance'), items, f.branch ? 'products' : f.zone ? 'branches' : 'zones');
  $('#rankTitle').textContent = title + ': sales vs plan'; $('#rankTitle2').textContent = title + ': hub → branch fill';
  hbars($('#rankAdh'), items.filter(i => i.adh != null).sort((a, b) => b.adh - a.adh), 'adh',
    i => `Plan ${n0(i.plan)}<br>${part ? `Expected ${n0(i.exp_sales)}<br>` : ''}Actual ${n0(i.cmcy)}`, f.zone ? null : drillZone);
  hbars($('#rankFill'), items.filter(i => i.fill != null).sort((a, b) => b.fill - a.fill), 'fill',
    i => `Allocation ${n0(i.alloc)}<br>${part ? `Expected ${n0(i.exp_disp)}<br>` : ''}Dispatched ${n0(i.disp)}`, f.zone ? null : drillZone);

  trendChart($('#trend'), f.zone);
  monthsTable($('#months'), f.zone);

  // product table
  const byP = {};
  zf.forEach(r => (byP[r.product] = byP[r.product] || { z: [], m: [] }).z.push(r));
  mf.forEach(r => (byP[r.product] = byP[r.product] || { z: [], m: [] }).m.push(r));
  const prod = Object.entries(byP).map(([p, g]) => ({ product: p, ...measures(totals(g.z, g.m), per) }));
  table($('#prodTable'), 'prod', [
    ['Product', 'product', 't'], ['Plan', 'plan'], ...(part ? [['Expected sales', 'exp_sales']] : []), ['Actual sales', 'cmcy'], ['Adherence', 'adh', 'pct'],
    ['Hub→branch allocation', 'alloc'], ['Dispatched', 'disp'], ['Fill rate', 'fill', 'pct'], ['Branch stock', 'inv'], ['Stock days', 'inv_days', 'days'],
    ['MU→hub allocation', 'mu_alloc'], ['MU dispatched', 'mu_disp'], ['MU fill rate', 'mu_fill', 'pct']], prod, { sort: ['plan', -1], name: 'By product' });
}
function drillZone(label) { $('#fZone').value = label; fillBranches(); render(); }

function viewOverviewSummaryOnly(view) {
  view.innerHTML = `<div class="card"><h2>How the month built up</h2><div id="trend"></div></div><div class="card"><h2>Month by month</h2><div id="months"></div></div>`;
  trendChart($('#trend'), F().zone); monthsTable($('#months'), F().zone);
}

/* index-based: trend & months */
function zoneSum(s, zone) {
  const t = { plan: 0, cmcy: 0, cmly: 0, alloc: 0, disp: 0, inv: 0, mu_alloc: 0, mu_disp: 0 };
  for (const [z, v] of Object.entries(s.zones)) if (!zone || z === zone) for (const k in t) t[k] += v[k] || 0;
  return measures(t, s);
}
function trendChart(el, zone) {
  const want = $('#fDate').value, ms = want.slice(0, 8) + '01';
  const ds = Object.keys(S.index.dates).filter(d => d >= ms && d <= want).sort();
  if (ds.length < 2) { el.innerHTML = `<div class="empty">The trend appears once two or more days of this month are loaded (${ds.length} so far).</div>`; return; }
  const pts = ds.map(d => ({ d, ...zoneSum(S.index.dates[d], zone), has_mu: S.index.dates[d].has_mu }));
  lineChart(el, [
    { name: 'Sales adherence', color: 'var(--s1)', pts: pts.map(p => [p.d, p.adh]) },
    { name: 'Hub → branch fill', color: 'var(--s2)', pts: pts.map(p => [p.d, p.fill]) },
    { name: 'MU → hub fill', color: 'var(--s3)', pts: pts.filter(p => p.has_mu).map(p => [p.d, p.mu_fill]) }], daysIn(want), ms);
}
function monthsTable(el, zone) {
  const last = {};
  Object.keys(S.index.dates).sort().forEach(d => last[d.slice(0, 7)] = d);
  const items = Object.values(last).reverse().map(d => { const s = S.index.dates[d]; const k = zoneSum(s, zone);
    return { month: `${MONTH[+d.slice(5, 7) - 1]} ${d.slice(0, 4)}`, upto: s.full ? 'full month' : `${s.day} of ${s.in_month} days`, ...k }; });
  table(el, 'months', [['Month', 'month', 't'], ['Up to', 'upto', 't'], ['Plan', 'plan'], ['Sales', 'cmcy'], ['Adherence', 'adh', 'pct'],
    ['Hub→branch fill', 'fill', 'pct'], ['MU→hub fill', 'mu_fill', 'pct'], ['Stock days', 'inv_days', 'days']], items, { noExport: true });
}

/* ------------------------------------------------------------------ zone & branch report */
function viewBranch(view, f) {
  const per = S.snap.per, part = !per.full, mo = MONTH[+per.as_of.slice(5, 7) - 1], n = per.day;
  let rs = S.snap.reports.branch || [];
  // the report rows carry the zone on its first branch and on its total; give every row its zone
  let zone = '';
  rs = rs.map(r => { if (r.label && r.label !== 'ALL-INDIA' && !r.label.endsWith(' Total')) zone = r.label; if (r.label.endsWith(' Total')) zone = r.label.slice(0, -6); return { ...r, zone: r.label === 'ALL-INDIA' ? '' : zone }; });
  if (f.zone) rs = rs.filter(r => r.zone === f.zone).map((r, i) => i === 0 ? { ...r, label: r.label || f.zone } : r);
  if (f.branch) rs = rs.filter(r => r.branch === f.branch || r.label === `${f.zone} Total`);
  const title = part ? `ZONE-WISE BRANCH-WISE LONG TAIL PERFORMANCE: FIRST ${n} DAYS OF ${mo.toUpperCase()} ${per.year}` : `ZONE-WISE BRANCH-WISE LONG TAIL PERFORMANCE: ${mo.toUpperCase()} ${per.year}`;
  view.innerHTML = `<div class="card"><h2>${title}</h2><h3>Same as the "Long Tail Hub-to-Branch" report. Yellow = zone total, pink = All-India, blue = zonal hub. ${f.product || f.q ? '<b>Product and search filters do not apply to this report.</b>' : ''}</h3><div id="t"></div></div>`;
  const cols = [['Zone', 'label', 't'], ['Branch', 'branch', 't'], [`LT branch sales plan ${per.label}`, 'plan'], [`Hub → branch: allocation ${per.label}`, 'alloc'],
    ...(part ? [[`Hub → branch: expected, first ${n} days`, 'exp_disp']] : []), [part ? `Hub → branch: actual, first ${n} days` : `Hub → branch: actual dispatch ${per.label}`, 'disp'],
    ['Hub → branch fill rate', 'fill', 'pct'], ['Branch stock (cases)', 'inv'], ['Branch stock (days)', 'inv_days', 'days'],
    ...(part ? [[`Expected LT sales, first ${n} days`, 'exp_sales']] : []), [part ? `Actual LT sales, first ${n} days` : `LT sales CMCY ${per.label}`, 'cmcy'],
    ['Adherence to LT sales plan', 'adherence', 'pct'], [`Base LT sales CMLY ${per.prev_label}`, 'cmly']];
  table($('#t'), 'branch', cols, rs, { keepOrder: true, name: 'Zone-Branch report', rowClass: r => r.label === 'ALL-INDIA' ? 'india' : r.label.endsWith(' Total') ? 'total' : isHub(r.branch || '') ? 'hub' : '', title });
}

/* ------------------------------------------------------------------ gap reports */
function gapView(view, f, kind) {
  const per = kind === 'mu' ? (S.snap.mu_per || S.snap.per) : S.snap.per, part = !per.full;
  const data = S.snap.reports[kind];
  const asOn = `AS ON ${pretty(per.as_of).toUpperCase()}`;
  const conf = {
    hub: { title: `ZONAL HUB TO BRANCH – SLOW FILL RATE SKUs: TOP 20 PER ZONE – ${asOn}`, note: 'SKUs whose hub → branch fill rate is under 70% while the zonal hub holds at least 4.5 days of stock. Red &lt; 25%, amber 25–50%.', amber: 0.5,
      cols: [['Zone', 'zone', 't'], ['Product', 'product', 't'], ['SKU code', 'sku', 't'], ['SKU description', 'desc', 't wrap'], ['LT sales plan', 'plan'], ['Stock at zonal hub', 'stock'], ['Hub → branch allocation', 'alloc'], ...(part ? [['Expected dispatch', 'expected']] : []), ['Actual dispatch', 'disp'], ['Fill rate', 'ratio', 'gap']] },
    sku: { title: `LONG TAIL SLOW-SELLING SKUs IN STOCK: TOP 20 PER BRANCH – ${asOn}`, note: 'SKUs lying in the branch (at least 4.5 days of stock) whose sales are under 60% of plan so far. Red &lt; 25%, amber 25–45%.', amber: 0.45,
      cols: [['Zone', 'zone', 't'], ['Branch', 'branch', 't'], ['Product', 'product', 't'], ['SKU code', 'sku', 't'], ['SKU description', 'desc', 't wrap'], ['LT branch sales plan', 'plan'], ['Stock in branch (cases)', 'inv'], ...(part ? [['Expected sales', 'expected']] : []), ['Actual sales', 'cmcy'], ['Adherence', 'ratio', 'gap']] },
    mu: { title: `MU TO HUB – SLOW FILL RATE SKUs: TOP 20 PER PRODUCT PER ZONAL HUB – ${asOn}`, note: 'SKUs whose MU → zonal hub fill rate is under 70%. Red &lt; 25%, amber 25–50%.', amber: 0.5,
      cols: [['Product', 'product', 't'], ['Zonal hub', 'hub', 't'], ['SKU code', 'sku', 't'], ['SKU description', 'desc', 't wrap'], ['LT sales plan', 'plan'], ['MU → hub allocation', 'alloc'], ...(part ? [['Expected dispatch', 'expected']] : []), ['Actual dispatch', 'disp'], ['Fill rate', 'ratio', 'gap']] },
  }[kind];
  if (!data) { view.innerHTML = `<div class="card empty">This report was not made for this day. ${kind === 'mu' && !S.snap.mu ? 'The MU to hub file has not come.' : 'Zonal hub rows are missing from the BI files.'} See Data status.</div>`; return; }
  const hubZone = rows().z.reduce((a, r) => (isHub(r.branch) && (a[r.code] = r.zone), a), {});
  const rs = data.map(r => kind === 'mu' ? { ...r, zone: hubZone[r.code] } : r).filter(r => match(r, f, kind === 'sku'));
  const counts = { bad: rs.filter(r => r.ratio < 0.25).length, amber: rs.filter(r => r.ratio >= 0.25 && r.ratio <= conf.amber).length };
  view.innerHTML = `<div class="card"><h2>${conf.title}</h2><h3>${conf.note}</h3>
    <div class="toolbar"><span class="badge bad">▼ ${counts.bad} red</span><span class="badge mid">● ${counts.amber} amber</span><span class="muted small">${rs.length} rows${f.zone || f.branch || f.product || f.q ? ' after filters' : ''}</span></div><div id="t"></div></div>`;
  table($('#t'), kind, conf.cols, rs, { keepOrder: true, amber: conf.amber, name: { hub: 'Hub to Branch gaps', sku: 'Slow-selling SKUs', mu: 'MU to Hub gaps' }[kind], title: conf.title, splitBy: kind === 'mu' ? 'product' : kind === 'sku' ? 'branch' : 'zone' });
}
const viewHub = (v, f) => gapView(v, f, 'hub');
const viewSku = (v, f) => gapView(v, f, 'sku');
const viewMu = (v, f) => gapView(v, f, 'mu');

/* ------------------------------------------------------------------ where the chain breaks */
const CAUSES = [
  ['branch', 'Stock at branch, not selling', 'Branch holds ≥ 4.5 days of stock but sales are under 60% of plan: a market / WD issue.'],
  ['hub', 'Stock at hub, not sent to branches', 'Zonal hub holds ≥ 4.5 days of stock but hub → branch fill rate is under 70%.'],
  ['mu', 'MU not supplying the hub', 'MU → hub fill rate is under 70% and neither hub nor branch has stock.'],
  ['alloc', 'Allocation below plan', 'Hub → branch allocation is under 80% of the sales plan, so supply was never planned in full.'],
  ['other', 'Other – check', 'Sales short with no clear supply cause (e.g. stock just arrived, or a part-month timing effect).']];
function chainRows(f) {
  const per = S.snap.per, fac = per.factor, days = per.in_month, { z, m } = rows();
  const g = {}, get = (zone, r) => g[zone + '|' + r.sku] = g[zone + '|' + r.sku] || { zone, sku: r.sku, desc: r.desc, product: r.product, plan: 0, cmcy: 0, alloc: 0, disp: 0, inv: 0, hub_stock: 0, mu_alloc: 0, mu_disp: 0 };
  for (const r of z) {
    if (!match(r, { ...f, branch: '' }, false)) continue;
    const x = get(r.zone, r);
    if (isHub(r.branch)) { x.hub_stock += r.inv; x.plan += r.plan; x.cmcy += r.cmcy; continue; }
    if (f.branch && r.branch !== f.branch) continue;
    x.plan += r.plan; x.cmcy += r.cmcy; x.alloc += r.alloc; x.disp += r.disp; x.inv += r.inv;
  }
  for (const r of m) { const k = r.zone + '|' + r.sku; if (g[k]) { g[k].mu_alloc += r.alloc; g[k].mu_disp += r.disp; } }
  const out = [];
  for (const x of Object.values(g)) {
    if (!(x.plan > 0)) continue;
    x.expected = x.plan * fac; x.adh = x.cmcy / x.expected; x.short = Math.max(0, x.expected - x.cmcy);
    x.br_days = x.inv / x.plan * days; x.hub_days = x.hub_stock / x.plan * days;
    x.fill = ratio(x.disp, x.alloc * fac); x.mu_fill = ratio(x.mu_disp, x.mu_alloc * fac);
    if (x.adh >= ADH_GAP) continue;
    x.cause = x.br_days >= MIN_DAYS ? 'branch'
      : x.hub_days >= MIN_DAYS && (x.fill == null || x.fill < FILL_GAP) ? 'hub'
      : x.mu_fill != null && x.mu_fill < FILL_GAP ? 'mu'
      : x.alloc < x.plan * 0.8 ? 'alloc' : 'other';
    out.push(x);
  }
  return out;
}
function viewChain(view, f) {
  const rs = chainRows(f);
  const scope = f.branch ? `${f.branch} branch (hub and MU figures are the whole zone's)` : f.zone || 'All India';
  const byZ = {};
  rs.forEach(r => { const zz = byZ[r.zone] = byZ[r.zone] || { zone: r.zone, n: 0, short: 0 }; zz.n++; zz.short += r.short; zz[r.cause] = (zz[r.cause] || 0) + 1; zz[r.cause + '_s'] = (zz[r.cause + '_s'] || 0) + r.short; });
  const tot = CAUSES.map(([k, name, why]) => ({ k, name, why, n: rs.filter(r => r.cause === k).length, short: rs.filter(r => r.cause === k).reduce((a, r) => a + r.short, 0) }));
  const all = tot.reduce((a, t) => a + t.short, 0);
  view.innerHTML = `
  <div class="card"><h2>Where the supply chain breaks · ${esc(scope)}</h2>
   <h3>Every zone × SKU whose Long Tail sales are under 60% of plan so far, put on the first link of the chain that explains it: branch stock → hub stock and dispatch → MU supply → allocation. "Cases short" = expected sales − actual sales. Click a row to list its SKUs.</h3>
   ${S.snap.reports.hub ? '' : '<p class="banner bad"><b>Not reliable for this day:</b> zonal hub stock is missing from the BI files, so "Stock at hub" is understated. See Data status.</p>'}<div id="causes"></div></div>
  <div class="card"><h2>By zone</h2><h3>Cases short by cause</h3><div id="zt"></div></div>
  <div class="card"><h2 id="dt"></h2><h3>Sorted by cases short. Hub and MU columns are for the zone.</h3><div id="d"></div></div>`;
  table($('#causes'), 'causes', [['Cause', 'name', 't'], ['What it means', 'why', 't wrap'], ['SKUs', 'n'], ['Cases short', 'short'], ['Share', 'share', 'share']],
    tot.map(t => ({ ...t, share: ratio(t.short, all) })), { keepOrder: true, noExport: true, onRow: r => { S.chainCause = S.chainCause === r.k ? '' : r.k; viewChain(view, f); }, rowClass: r => r.k === S.chainCause ? 'total' : '' });
  table($('#zt'), 'chainz', [['Zone', 'zone', 't'], ['SKUs short', 'n'], ['Cases short', 'short'], ...CAUSES.map(([k, name]) => [name, k + '_s'])], Object.values(byZ), { sort: ['short', -1], name: 'Chain by zone' });
  const det = rs.filter(r => !S.chainCause || r.cause === S.chainCause);
  $('#dt').textContent = (S.chainCause ? CAUSES.find(c => c[0] === S.chainCause)[1] : 'All causes') + ` – ${det.length} SKUs`;
  const causeName = Object.fromEntries(CAUSES.map(c => [c[0], c[1]]));
  table($('#d'), 'chaind', [['Zone', 'zone', 't'], ['Product', 'product', 't'], ['SKU', 'sku', 't'], ['Description', 'desc', 't wrap'], ['Cause', 'cause_n', 't'],
    ['Plan', 'plan'], ['Expected', 'expected'], ['Sales', 'cmcy'], ['Adherence', 'adh', 'pct'], ['Cases short', 'short'], ['Branch stock days', 'br_days', 'days'],
    ['Hub stock days', 'hub_days', 'days'], ['Hub→branch fill', 'fill', 'pct'], ['MU→hub fill', 'mu_fill', 'pct']],
    det.map(r => ({ ...r, cause_n: causeName[r.cause] })), { sort: ['short', -1], limit: 500, name: 'Chain breaks', onRow: r => { $('#fSearch').value = r.sku; S.tab = 'explorer'; render(); } });
}

/* ------------------------------------------------------------------ SKU explorer */
function viewExplorer(view, f) {
  const per = S.snap.per, fac = per.factor, days = per.in_month, { z, m } = rows();
  const q = f.q;
  if (!q) {
    view.innerHTML = `<div class="card empty">Type a SKU code or part of its name in <b>Search SKU</b> above to see it all along the chain: MU → each zonal hub → each branch → sales.</div>`; return;
  }
  const skus = [...new Set(z.filter(r => match(r, { ...f, zone: '', branch: '' }, false)).map(r => r.sku))];
  if (!skus.length) { view.innerHTML = `<div class="card empty">No SKU matches "${esc(q)}".</div>`; return; }
  if (skus.length > 1 && !skus.some(s => s.toLowerCase() === q)) {
    const list = skus.slice(0, 60).map(s => { const r = z.find(x => x.sku === s); return { sku: s, desc: r.desc, product: r.product }; });
    view.innerHTML = `<div class="card"><h2>${skus.length} SKUs match – pick one</h2><div id="l"></div></div>`;
    table($('#l'), 'pick', [['SKU', 'sku', 't'], ['Description', 'desc', 't wrap'], ['Product', 'product', 't']], list, { keepOrder: true, noExport: true, onRow: r => { $('#fSearch').value = r.sku; render(); } });
    return;
  }
  const sku = skus.find(s => s.toLowerCase() === q) || skus[0];
  const zr = z.filter(r => r.sku === sku), mr = m.filter(r => r.sku === sku), d = zr[0];
  const byZone = {};
  zr.forEach(r => { const x = byZone[r.zone] = byZone[r.zone] || { zone: r.zone, plan: 0, cmcy: 0, alloc: 0, disp: 0, inv: 0, hub_stock: 0, mu_alloc: 0, mu_disp: 0 };
    x.plan += r.plan; x.cmcy += r.cmcy; if (isHub(r.branch)) x.hub_stock += r.inv; else { x.alloc += r.alloc; x.disp += r.disp; x.inv += r.inv; } });
  mr.forEach(r => { const x = byZone[r.zone]; if (x) { x.mu_alloc += r.alloc; x.mu_disp += r.disp; } });
  const fin = x => ({ ...x, adh: ratio(x.cmcy, x.plan * fac), fill: ratio(x.disp, x.alloc * fac), mu_fill: ratio(x.mu_disp, x.mu_alloc * fac), days: x.plan ? x.inv / x.plan * days : null, hub_days: x.plan ? x.hub_stock / x.plan * days : null });
  view.innerHTML = `<div class="card"><h2>${esc(sku)} · ${esc(d.desc)}</h2><h3>${esc(d.product)}</h3><div id="zt"></div></div>
    <div class="card"><h2>Branches${f.zone ? ' of ' + esc(f.zone) : ''}</h2><h3>Pick a zone above to narrow down.</h3><div id="bt"></div></div>`;
  table($('#zt'), 'xz', [['Zone', 'zone', 't'], ['MU→hub allocation', 'mu_alloc'], ['MU dispatched', 'mu_disp'], ['MU fill', 'mu_fill', 'pct'], ['Hub stock', 'hub_stock'], ['Hub stock days', 'hub_days', 'days'],
    ['Hub→branch allocation', 'alloc'], ['Dispatched', 'disp'], ['Fill', 'fill', 'pct'], ['Branch stock', 'inv'], ['Branch stock days', 'days', 'days'], ['Plan', 'plan'], ['Sales', 'cmcy'], ['Adherence', 'adh', 'pct']],
    Object.values(byZone).map(fin).filter(x => !f.zone || x.zone === f.zone), { sort: ['plan', -1], name: sku + ' by zone', onRow: r => { $('#fZone').value = r.zone; fillBranches(); render(); } });
  const br = zr.filter(r => !isHub(r.branch) && (!f.zone || r.zone === f.zone)).map(r => ({ ...r, adh: ratio(r.cmcy, r.plan * fac), fill: ratio(r.disp, r.alloc * fac), days: r.plan ? r.inv / r.plan * days : null }));
  table($('#bt'), 'xb', [['Zone', 'zone', 't'], ['Branch', 'branch', 't'], ['Plan', 'plan'], ['Allocation', 'alloc'], ['Dispatched', 'disp'], ['Fill', 'fill', 'pct'], ['Stock', 'inv'], ['Stock days', 'days', 'days'], ['Sales', 'cmcy'], ['Adherence', 'adh', 'pct'], ['CMLY', 'cmly']],
    br, { sort: ['plan', -1], name: sku + ' by branch' });
}

/* ------------------------------------------------------------------ data status */
function viewStatus(view) {
  const want = $('#fDate').value || todayIST(), ms = want.slice(0, 8) + '01', dim = daysIn(want), today = todayIST();
  const first = (parse(ms).getUTCDay() + 6) % 7;
  let cal = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].map(d => `<div class="h">${d}</div>`).join('') + '<div></div>'.repeat(first);
  for (let i = 1; i <= dim; i++) {
    const d = ms.slice(0, 8) + String(i).padStart(2, '0');
    const c = S.index.dates[d] ? 'ok' : d >= today ? 'fut' : 'miss';
    cal += `<div class="${c}${d === want ? ' sel' : ''}" data-d="${d}" title="${c === 'ok' ? 'loaded' : c === 'fut' ? 'not yet' : 'missing'}">${i}</div>`;
  }
  const s = S.index.dates[want];
  view.innerHTML = `<div class="grid2">
    <div class="card"><h2>${MONTH[+want.slice(5, 7) - 1]} ${want.slice(0, 4)}</h2><h3>Green = loaded (click to open) · red = missing · grey = not yet</h3><div class="cal">${cal}</div></div>
    <div class="card"><h2>Check by hand · ${pretty(want)}</h2>${s ? (s.warnings.length ? '<ul>' + s.warnings.map(w => `<li>${esc(w)}</li>`).join('') + '</ul>' : '<p>All clear: nothing to check by hand.</p>') + `<p class="muted small">Built ${esc(s.built)} · MU file ${s.has_mu ? 'in' : '<b>not in</b>'}</p>` : '<p class="muted">No data for this day.</p>'}</div></div>
    <div class="card"><h2>Loading log</h2><h3>Newest first. Every mail read and every file loaded or skipped.</h3><div class="log">${(S.index.log || []).map(esc).join('\n')}</div></div>`;
  view.querySelectorAll('.cal .ok').forEach(c => c.addEventListener('click', () => { $('#fDate').value = c.dataset.d; S.tab = 'overview'; selectDate(); }));
}

/* ------------------------------------------------------------------ table */
function table(el, id, cols, data, o = {}) {
  let rs = data.slice();
  const st = S.sort[id] || (o.sort ? { k: o.sort[0], dir: o.sort[1] } : null);
  if (st && !(o.keepOrder && !S.sort[id])) rs.sort((a, b) => { const x = a[st.k], y = b[st.k]; return (typeof x === 'string' ? x.localeCompare(y) : (x ?? -1e18) - (y ?? -1e18)) * st.dir; });
  const shown = o.limit ? rs.slice(0, o.limit) : rs;
  const fmt = (v, t) => t === 'pct' || t === 'gap' || t === 'share' ? pc(v) : t === 'days' ? d1(v) : t && t.startsWith('t') ? esc(v) : n0(v);
  const cellCls = (v, k, t) => (t || '').split(' ').filter(x => x === 't' || x === 'wrap').join(' ') + ' ' + (t === 'pct' ? cls(v) : t === 'gap' ? gapCls(v, o.amber ?? 0.5) : t === 'days' && (k === 'inv_days') ? (v == null ? '' : v <= 13 ? 'good' : v > 17 ? 'bad' : '') : '');
  if (!data.length) { el.innerHTML = '<div class="empty">Nothing here: no rows match.</div>'; return; }
  el.innerHTML = (o.noExport ? '' : `<div class="toolbar"><span class="spacer"></span>${o.limit && rs.length > o.limit ? `<span class="muted small">first ${o.limit} of ${rs.length} shown; export has all</span>` : ''}<button class="ghost xl">Download Excel</button>${o.splitBy ? `<button class="ghost xs">One file per ${o.splitBy}</button>` : ''}</div>`) +
    `<div class="tablewrap"><table><thead><tr>${cols.map(([h, k, t]) => `<th class="${(t || '').startsWith('t') ? 't' : ''}" data-k="${k}">${esc(h)}${st && st.k === k && S.sort[id] ? (st.dir > 0 ? ' ▲' : ' ▼') : ''}</th>`).join('')}</tr></thead><tbody>` +
    shown.map((r, i) => `<tr data-i="${i}" class="${o.rowClass ? o.rowClass(r) : ''}">${cols.map(([, k, t]) => `<td class="${cellCls(r[k], k, t)}${o.onRow && cols[0][1] === k ? ' click' : ''}">${/good|bad|amber/.test(cellCls(r[k], k, t)) ? `<span class="pill">${fmt(r[k], t)}</span>` : fmt(r[k], t)}</td>`).join('')}</tr>`).join('') + '</tbody></table></div>';
  el.querySelectorAll('th').forEach(th => th.addEventListener('click', () => { const k = th.dataset.k, cur = S.sort[id]; S.sort[id] = { k, dir: cur && cur.k === k ? -cur.dir : (typeof data[0][k] === 'string' ? 1 : -1) }; table(el, id, cols, data, o); }));
  if (o.onRow) el.querySelectorAll('tbody tr').forEach(tr => tr.addEventListener('click', () => o.onRow(shown[+tr.dataset.i])));
  const xl = el.querySelector('.xl'); if (xl) xl.addEventListener('click', () => exportXlsx([[o.name || id, rs]], cols, o));
  const xs = el.querySelector('.xs'); if (xs) xs.addEventListener('click', () => {
    const groups = {}; rs.forEach(r => (groups[r[o.splitBy]] = groups[r[o.splitBy]] || []).push(r));
    exportXlsx(Object.entries(groups).map(([g, r]) => [g, r]), cols, o, true);
  });
}

/* ------------------------------------------------------------------ excel */
let xlsxLib;
async function exportXlsx(sheets, cols, o, oneSheetEach) {
  if (!xlsxLib) await new Promise((ok, bad) => { const s = document.createElement('script'); s.src = 'https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js'; s.onload = ok; s.onerror = () => bad(new Error('Could not load the Excel library (no internet?)')); document.head.appendChild(s); }).catch(e => alert(e.message));
  xlsxLib = window.XLSX; if (!xlsxLib) return;
  const wb = xlsxLib.utils.book_new();
  const date = $('#fDate').value;
  for (const [name, rs] of sheets) {
    const aoa = [[(o.title || name) + (oneSheetEach ? ` – ${name}` : '')], cols.map(c => c[0]),
      ...rs.map(r => cols.map(([, k, t]) => { const v = r[k]; return v == null ? '' : t === 'pct' || t === 'gap' ? Math.round(v * 1000) / 1000 : typeof v === 'number' ? Math.round(v * 10) / 10 : v; }))];
    const ws = xlsxLib.utils.aoa_to_sheet(aoa);
    ws['!cols'] = cols.map(([h, , t]) => ({ wch: t && t.includes('wrap') ? 38 : Math.min(Math.max(10, h.length * 0.6), 20) }));
    cols.forEach(([, , t], j) => { if (t === 'pct' || t === 'gap') for (let i = 2; i < aoa.length; i++) { const c = ws[xlsxLib.utils.encode_cell({ r: i, c: j })]; if (c && c.t === 'n') c.z = '0%'; } });
    xlsxLib.utils.book_append_sheet(wb, ws, String(name).replace(/[\\/?*[\]:]/g, ' ').slice(0, 31) || 'Sheet');
  }
  xlsxLib.writeFile(wb, `${o.name || 'Long Tail'} ${date}.xlsx`);
}

/* ------------------------------------------------------------------ charts */
const tip = $('#tip');
function showTip(e, html) { tip.innerHTML = html; tip.hidden = false; const x = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8), y = Math.min(e.clientY + 14, innerHeight - tip.offsetHeight - 8); tip.style.left = x + 'px'; tip.style.top = y + 'px'; }
const hideTip = () => tip.hidden = true;

/* horizontal bars, one per group, coloured by status; 80% target line */
function hbars(el, items, key, extra, onClick) {
  if (!items.length) { el.innerHTML = '<div class="empty">No figures.</div>'; return; }
  const W = 560, rowH = 26, padL = 150, padR = 56, H = items.length * rowH + 26;
  const max = Math.max(1.2, ...items.map(i => i[key]));
  const x = v => padL + (W - padL - padR) * Math.min(v, max) / max;
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img">`;
  for (const t of [0, 0.5, 1]) s += `<line class="grid" x1="${x(t)}" x2="${x(t)}" y1="0" y2="${H - 18}"/><text x="${x(t)}" y="${H - 4}" text-anchor="middle">${t * 100}%</text>`;
  items.forEach((it, i) => {
    const v = it[key], y = i * rowH + 4, c = cls(v);
    const col = c === 'good' ? 'var(--good)' : c === 'bad' ? 'var(--bad)' : 'var(--warn)';
    s += `<g class="bar" data-i="${i}" style="cursor:${onClick ? 'pointer' : 'default'}"><rect x="0" y="${y - 2}" width="${W}" height="${rowH}" fill="transparent"/>
      <text class="lab" x="${padL - 8}" y="${y + 14}" text-anchor="end">${esc(it.label.length > 22 ? it.label.slice(0, 21) + '…' : it.label)}</text>
      <rect x="${padL}" y="${y + 4}" width="${x(1) - padL}" height="12" rx="4" fill="var(--track)"/><rect x="${padL}" y="${y + 4}" width="${Math.max(2, x(v) - padL)}" height="12" rx="4" fill="${col}"/>
      <text class="lab val" x="${Math.max(x(v), x(1)) + 7}" y="${y + 14}">${pc(v)}</text></g>`;
  });
  s += `<line x1="${x(0.8)}" x2="${x(0.8)}" y1="0" y2="${H - 18}" stroke="var(--text-2)" stroke-width="1.5"/><text x="${x(0.8)}" y="${H - 4}" text-anchor="middle" class="lab">80%</text></svg>`;
  el.innerHTML = `<div class="legend"><span><i style="background:var(--good)"></i>≥ 80%</span><span><i style="background:var(--warn)"></i>78–80%</span><span><i style="background:var(--bad)"></i>&lt; 78%</span>${onClick ? '<span>Click a bar to open it</span>' : ''}</div>` + s;
  el.querySelectorAll('.bar').forEach(g => {
    const it = items[+g.dataset.i];
    g.addEventListener('mousemove', e => showTip(e, `<b>${esc(it.label)}</b>${pc(it[key])}<br>${extra(it)}`));
    g.addEventListener('mouseleave', hideTip);
    if (onClick) g.addEventListener('click', () => { hideTip(); onClick(it.label); });
  });
}

/* month-to-date lines on one % axis */
function lineChart(el, series, dim, ms) {
  const W = Math.max(560, Math.min(1300, el.clientWidth || 900)), H = 280, L = 44, R = 170, T = 12, B = 26;
  const all = series.flatMap(s => s.pts.map(p => p[1])).filter(v => v != null && isFinite(v));
  const top = Math.max(1.1, Math.ceil(Math.max(...all) * 10) / 10), bot = Math.min(0, Math.floor(Math.min(...all) * 10) / 10);
  const x = d => L + (W - L - R) * (+d.slice(8) - 1) / (dim - 1), y = v => T + (H - T - B) * (top - v) / (top - bot);
  let s = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img">`;
  for (let v = bot; v <= top + 1e-9; v += 0.2) s += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end">${Math.round(v * 100)}%</text>`;
  for (const d of [1, 8, 15, 22, dim]) s += `<text x="${x(ms.slice(0, 8) + String(d).padStart(2, '0'))}" y="${H - 6}" text-anchor="middle">${d} ${MON[+ms.slice(5, 7) - 1]}</text>`;
  s += `<line x1="${L}" x2="${W - R}" y1="${y(0.8)}" y2="${y(0.8)}" stroke="var(--text-2)" stroke-width="1"/><text x="${L + 4}" y="${y(0.8) - 4}">target 80%</text>`;
  const ends = [];
  series.forEach(se => {
    const p = se.pts.filter(q => q[1] != null && isFinite(q[1]));
    if (!p.length) return;
    s += `<polyline fill="none" stroke="${se.color}" stroke-width="2" stroke-linejoin="round" points="${p.map(q => `${x(q[0])},${y(q[1])}`).join(' ')}"/>`;
    p.forEach(q => s += `<circle cx="${x(q[0])}" cy="${y(q[1])}" r="3.5" fill="${se.color}" stroke="var(--surface)" stroke-width="2"/>`);
    ends.push({ y: y(p[p.length - 1][1]), x: x(p[p.length - 1][0]), t: `${se.name} ${pc(p[p.length - 1][1])}`, c: se.color });
  });
  ends.sort((a, b) => a.y - b.y); for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 14) ends[i].y = ends[i - 1].y + 14;
  ends.forEach(e => s += `<text class="lab" x="${e.x + 8}" y="${e.y + 4}">${esc(e.t)}</text>`);
  s += `<line id="xh" y1="${T}" y2="${H - B}" stroke="var(--text-2)" stroke-width="1" visibility="hidden"/><rect id="hit" x="${L}" y="${T}" width="${W - L - R}" height="${H - T - B}" fill="transparent"/></svg>`;
  el.innerHTML = `<div class="legend">${series.map(se => `<span><i style="background:${se.color}"></i>${se.name}</span>`).join('')}</div>` + s;
  const svg = el.querySelector('svg'), hit = el.querySelector('#hit'), xh = el.querySelector('#xh');
  const days = [...new Set(series.flatMap(se => se.pts.map(p => p[0])))].sort();
  hit.addEventListener('mousemove', e => {
    const pt = svg.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY; const sx = pt.matrixTransform(svg.getScreenCTM().inverse()).x;
    const d = days.reduce((a, b) => Math.abs(x(b) - sx) < Math.abs(x(a) - sx) ? b : a);
    xh.setAttribute('x1', x(d)); xh.setAttribute('x2', x(d)); xh.setAttribute('visibility', 'visible');
    showTip(e, `<b>1–${+d.slice(8)} ${MON[+d.slice(5, 7) - 1]}</b>` + series.map(se => { const p = se.pts.find(q => q[0] === d); return `<span style="color:${se.color}">■</span> ${se.name}: ${p ? pc(p[1]) : '–'}`; }).join('<br>'));
  });
  hit.addEventListener('mouseleave', () => { hideTip(); xh.setAttribute('visibility', 'hidden'); });
}
