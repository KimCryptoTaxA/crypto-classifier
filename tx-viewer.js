/*
 * Crypto Transaction Classifier — "View transactions" window.
 * openTxViewer({rows, cols, wallets, title, closable})
 *   rows    – objects with the CoinTracking columns (same as the Excel Transactions sheet)
 *   cols    – column order
 *   wallets – [{wallet, chain, addr, rows, note}] for the Wallets sheet (optional)
 * Search filters while you type (hash, currency, type, category, wallet name, comments, chain, address);
 * dropdowns narrow by type, category, wallet, currency and group; "Date from / Date to" open a calendar.
 * Every column header has an Excel-style filter menu: sort, search, tick the values to keep.
 * Buttons download every row, or only the rows that match, as an Excel file (excel-export.js).
 */
(function () {
  const GROUPS = () => window.CLASSIFIER_GROUPS || ['Transfers', 'DeFi & Swaps', 'Bridges', 'Staking', 'NFTs', 'Prediction markets', 'Spam', 'Fees & other'];
  const groupOf = r => (window.classifierGroupOf ? window.classifierGroupOf(r) : 'Other');
  const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
  const short = a => !a ? '' : a.length <= 16 ? a : a.slice(0, 6) + '…' + a.slice(-4);
  const fmtNum = n => (n === 0 ? '0' : Math.abs(n) >= 1 ? n.toLocaleString('en-US', {maximumFractionDigits: 6}) : Number(n).toPrecision(6).replace(/0+$/, '').replace(/\.$/, ''));
  // Date column is "MM-DD-YYYY HH:MM:SS" → "YYYY-MM-DD" (compares with <input type=date> values)
  // Date column is "MM-DD-YYYY HH:MM:SS" → "YYYY-MM-DD HH:MM:SS" (sorts and compares as text)
  const isoKey = d => { d = String(d || ''); const m = /^(\d{2})-(\d{2})-(\d{4})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/.exec(d); if (m) return `${m[3]}-${m[1]}-${m[2]} ${m[4] || '00'}:${m[5] || '00'}:${m[6] || '00'}`; const i = /^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/.exec(d); return i ? `${i[1]} ${i[2] || '00'}:${i[3] || '00'}:${i[4] || '00'}` : ''; };
  const p2 = n => String(n).padStart(2, '0');
  // typed / picked value "MM/DD/YYYY HH:MM:SS" (time optional) → "YYYY-MM-DD HH:MM:SS"; null when it can't be read
  const parseField = (v, end) => {
    v = String(v || '').trim(); if (!v) return '';
    const m = /^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4})(?:[ T,]+(\d{1,2})(?::(\d{1,2}))?(?::(\d{1,2}))?)?$/.exec(v); if (!m) return null;
    const [mo, d, y] = [+m[1], +m[2], +m[3]]; if (mo < 1 || mo > 12 || d < 1 || d > 31) return null;
    const t = m[4] == null ? (end ? ['23', '59', '59'] : ['00', '00', '00']) : [m[4], m[5] ?? (end ? 59 : 0), m[6] ?? (end ? 59 : 0)].map(p2);
    if (+t[0] > 23 || +t[1] > 59 || +t[2] > 59) return null;
    return `${y}-${p2(mo)}-${p2(d)} ${t.join(':')}`;
  };
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const CAL_ICON = '<svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><rect x="2.5" y="4" width="15" height="13" rx="2" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M2.5 8h15M6.5 2.5v3M13.5 2.5v3" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><rect x="11.5" y="11" width="3" height="3" rx=".5" fill="currentColor"/></svg>';

  /* Pop-up calendar with Hour / Minute / Second sliders, "Now" and "Done". Writes MM/DD/YYYY HH:MM:SS into the input. */
  function openPicker(input, anchor, {end, minYear, maxYear, fallback, onChange}) {
    document.querySelector('.txv-pick')?.remove();
    const key = parseField(input.value, end) || fallback || '';
    const now = new Date();
    let [y, mo, d, h, mi, se] = key ? [+key.slice(0, 4), +key.slice(5, 7) - 1, +key.slice(8, 10), +key.slice(11, 13), +key.slice(14, 16), +key.slice(17, 19)]
      : [now.getFullYear(), now.getMonth(), now.getDate(), end ? 23 : 0, end ? 59 : 0, end ? 59 : 0];
    let vy = y, vm = mo; // month shown
    const lo = Math.min(minYear, y, now.getFullYear()) - 1, hi = Math.max(maxYear, y, now.getFullYear()) + 1;
    const el = document.createElement('div'); el.className = 'txv-pick'; el.setAttribute('role', 'dialog'); el.setAttribute('aria-label', 'Choose date and time');
    el.innerHTML = `<div class="tp-nav"><button type="button" class="tp-arrow" data-step="-1" aria-label="Previous month">&#9664;</button>
      <select class="tp-m" aria-label="Month">${MONTHS.map((n, i) => `<option value="${i}">${n}</option>`).join('')}</select>
      <select class="tp-y" aria-label="Year">${Array.from({length: hi - lo + 1}, (_, i) => `<option>${lo + i}</option>`).join('')}</select>
      <button type="button" class="tp-arrow" data-step="1" aria-label="Next month">&#9654;</button></div>
      <div class="tp-grid"></div>
      <div class="tp-time"><span>Time</span><b class="tp-tv"></b></div>
      <label class="tp-sl"><span>Hour</span><input type="range" min="0" max="23" class="tp-h"></label>
      <label class="tp-sl"><span>Minute</span><input type="range" min="0" max="59" class="tp-mi"></label>
      <label class="tp-sl"><span>Second</span><input type="range" min="0" max="59" class="tp-s"></label>
      <div class="tp-foot"><button type="button" class="tp-now">Now</button><button type="button" class="tp-clear">Clear</button><button type="button" class="tp-done">Done</button></div>`;
    document.body.appendChild(el);
    const $p = c => el.querySelector(c);
    const write = () => { input.value = `${p2(mo + 1)}/${p2(d)}/${y} ${p2(h)}:${p2(mi)}:${p2(se)}`; input.classList.remove('bad'); onChange(); };
    const draw = () => {
      $p('.tp-m').value = vm; $p('.tp-y').value = vy;
      const first = new Date(vy, vm, 1).getDay(), n = new Date(vy, vm + 1, 0).getDate();
      $p('.tp-grid').innerHTML = ['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'].map(w => `<span class="tp-wd">${w}</span>`).join('') + '<span></span>'.repeat(first) +
        Array.from({length: n}, (_, i) => `<button type="button" class="tp-d${vy === y && vm === mo && i + 1 === d ? ' on' : ''}" data-d="${i + 1}">${i + 1}</button>`).join('');
      $p('.tp-h').value = h; $p('.tp-mi').value = mi; $p('.tp-s').value = se; $p('.tp-tv').textContent = `${p2(h)}:${p2(mi)}:${p2(se)}`;
    };
    const place = () => { const r = anchor.getBoundingClientRect(), w = el.offsetWidth, ht = el.offsetHeight;
      let top = r.bottom + 4; if (top + ht > innerHeight - 8) top = Math.max(8, r.top - ht - 4);
      el.style.top = top + 'px'; el.style.left = Math.max(8, Math.min(r.left, innerWidth - w - 8)) + 'px'; };
    const shift = k => { vm += k; if (vm < 0) { vm = 11; vy--; } if (vm > 11) { vm = 0; vy++; } draw(); };
    el.addEventListener('click', e => {
      const a = e.target.closest('.tp-arrow'); if (a) return shift(+a.dataset.step);
      const b = e.target.closest('.tp-d'); if (b) { y = vy; mo = vm; d = +b.dataset.d; draw(); write(); }
    });
    $p('.tp-m').onchange = e => { vm = +e.target.value; draw(); };
    $p('.tp-y').onchange = e => { vy = +e.target.value; draw(); };
    [['.tp-h', v => h = v], ['.tp-mi', v => mi = v], ['.tp-s', v => se = v]].forEach(([c, set]) => $p(c).addEventListener('input', e => { set(+e.target.value); $p('.tp-tv').textContent = `${p2(h)}:${p2(mi)}:${p2(se)}`; write(); }));
    const close = () => { el.remove(); document.removeEventListener('mousedown', outside, true); document.removeEventListener('keydown', esc, true); removeEventListener('resize', place); };
    const outside = e => { if (!el.contains(e.target) && !anchor.contains(e.target)) close(); };
    const esc = e => { if (e.key === 'Escape') { e.stopPropagation(); close(); input.focus(); } };
    $p('.tp-now').onclick = () => { const t = new Date(); [y, mo, d, h, mi, se] = [t.getFullYear(), t.getMonth(), t.getDate(), t.getHours(), t.getMinutes(), t.getSeconds()]; vy = y; vm = mo; draw(); write(); };
    $p('.tp-clear').onclick = () => { input.value = ''; input.classList.remove('bad'); onChange(); close(); input.focus(); };
    $p('.tp-done').onclick = () => { write(); close(); input.focus(); };
    draw(); place();
    setTimeout(() => { document.addEventListener('mousedown', outside, true); document.addEventListener('keydown', esc, true); addEventListener('resize', place); });
    $p('.tp-d.on, .tp-d')?.focus();
    return close;
  }
  // Column widths (px), Excel-style: compact by default, drag a header edge to resize, remembered in this browser.
  const COL_W = {'Type': 105, 'Category': 170, 'Buy Amount': 95, 'Buy Currency': 104, 'Sell Amount': 95, 'Sell Currency': 104, 'Fee Amount': 95, 'Fee Currency': 104,
    'Exchange/Wallet Name': 148, 'Comments': 260, 'Date': 140, 'Liquidity Pool Address': 110, 'Transaction Hash': 130, 'Chain': 95, 'Wallet Address': 130, 'Explorer Link': 100};
  const W_KEY = 'cls_colw';
  const savedW = () => { try { return JSON.parse(localStorage.getItem(W_KEY) || '{}') || {}; } catch { return {}; } };
  const colW = c => { const s = savedW()[c]; return s >= 40 && s <= 1200 ? s : COL_W[c] || 110; };
  const SEARCH_COLS = ['Transaction Hash', 'Buy Currency', 'Sell Currency', 'Fee Currency', 'Type', 'Category', 'Exchange/Wallet Name', 'Comments', 'Chain', 'Wallet Address', 'Liquidity Pool Address', 'Date'];
  const PAGE = 300;
  // exchange named in the category by the exchange-label lookup → {name, dir: 'to' | 'from'}
  const exchangeOf = r => {
    const c = String(r.Category || '');
    let m = /^Transfer (from|to) (?:Instant )?Exchange \(([^)]+)\)/.exec(c); if (m) return {name: m[2].trim(), dir: m[1]};
    m = /^Instant Exchange (Swap|Payout) \(([^)]+)\)/.exec(c); if (m) return {name: m[2].trim(), dir: m[1] === 'Swap' ? 'to' : 'from'};
    m = / — (from|to) (?:Instant )?Exchange \(([^)]+)\)$/.exec(c); if (m) return {name: m[2].trim(), dir: m[1]};
    m = /^Internal - (.+) payout$/.exec(c); if (m && !/swap|order/i.test(m[1])) return {name: m[1].trim(), dir: 'from'};
    return null;
  };
  // received (green) / sent (red) / trade (navy) / fee only (grey), from the amounts in the row
  const amt = v => v !== '' && v != null && Number(v) !== 0;
  const kindOf = r => { if (/fee/i.test(r.Type)) return 'fee'; const b = amt(r['Buy Amount']), s = amt(r['Sell Amount']); return b && s ? 'tr' : b ? 'rx' : s ? 'tx' : /trade/i.test(r.Type) ? 'tr' : 'fee'; };

  const CSS = `
.txv-back{position:fixed;inset:0;background:rgba(10,14,20,.55);z-index:1000;display:flex;align-items:stretch;justify-content:center;padding:clamp(8px,2vh,24px) clamp(8px,1.5vw,24px)}
.txv,.txv-pick{--bg:#f4f6fa;--card:#fff;--ink:#17202b;--mute:#566170;--line:#d9dfe7;--acc:#2f5bd3;--accInk:#fff;--bad:#b42318;--chip:#eaeff6;--head:#f6f8fc;--thBg:#eef2f8;--hover:#f5f8ff;--rx:#15803d;--rxBg:#e3f4e9;--tx:#c0262d;--txBg:#fce8e8;--tr:#1f2a44;--trInk:#fff;--mark:#ffe58a;color-scheme:light}\n[data-theme="dark"] .txv,[data-theme="dark"] .txv-pick{--bg:#121417;--card:#1b1e22;--ink:#e7e9ec;--mute:#9aa3ad;--line:#2d3238;--acc:#6f93ff;--accInk:#0c0e10;--bad:#ff7b72;--chip:#252a30;--head:#20242a;--thBg:#23282f;--hover:#232a35;--rx:#4ac08a;--rxBg:rgba(74,192,138,.16);--tx:#ff7b72;--txBg:rgba(255,123,114,.16);--tr:#a9bcff;--trInk:#0c0e10;--mark:#7a6420;color-scheme:dark}\n@media (prefers-color-scheme:dark){[data-theme="auto"] .txv,[data-theme="auto"] .txv-pick{--bg:#121417;--card:#1b1e22;--ink:#e7e9ec;--mute:#9aa3ad;--line:#2d3238;--acc:#6f93ff;--accInk:#0c0e10;--bad:#ff7b72;--chip:#252a30;--head:#20242a;--thBg:#23282f;--hover:#232a35;--rx:#4ac08a;--rxBg:rgba(74,192,138,.16);--tx:#ff7b72;--txBg:rgba(255,123,114,.16);--tr:#a9bcff;--trInk:#0c0e10;--mark:#7a6420;color-scheme:dark}}
.txv{background:var(--card,#fff);color:var(--ink,#1b1f24);border:1px solid var(--line,#dde1e6);border-radius:12px;width:100%;max-width:2200px;display:flex;flex-direction:column;overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,.3);font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.txv-head{display:flex;align-items:center;gap:12px;padding:14px 18px;border-bottom:1px solid var(--line,#dde1e6);flex-wrap:wrap;background:var(--head)}
.txv-head h2{margin:0;font-size:17px;flex:1;min-width:200px}
.txv .themesw{display:inline-flex;border:1px solid var(--line);border-radius:999px;background:var(--card);padding:3px;gap:2px}
.txv .themesw button{border:0;background:transparent;color:var(--mute);padding:5px 10px;border-radius:999px;font-weight:600;font-size:12px}
.txv .themesw button[aria-pressed="true"]{background:var(--acc);color:var(--accInk)}
.txv-body{overflow-x:hidden}
.txv-wrap{max-width:100%}
.txv-x{background:transparent;border:0;color:var(--mute,#5d6570);font-size:22px;cursor:pointer;padding:2px 8px;line-height:1}
.txv-body{overflow:auto;padding:14px 18px 14px;flex:1;min-height:0;display:flex;flex-direction:column}
.txv-body>*{flex:none}
.txv-body>.txv-tbl{flex:1 1 0;min-height:clamp(260px,45vh,420px)}
.txv-matwrap{max-height:min(28vh,330px)}
.txv-matwrap th{position:sticky;top:0}
.txv-mat tr.tot td{position:sticky;bottom:0;background:var(--thBg);z-index:1}
.txv-toth{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}
.txv-toth button.link{margin-left:auto;text-transform:none;letter-spacing:0;font-size:13px}
.txv-filters{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:8px;align-items:end}
.txv-filters>div{min-width:0}
.txv-filters .txv-q{grid-column:span 2}
@media (max-width:1100px){.txv-filters{grid-template-columns:repeat(2,minmax(0,1fr))}.txv-filters .txv-q{grid-column:1/-1}}
@media (max-width:560px){.txv-back{padding:0}.txv{border-radius:0}.txv-filters{grid-template-columns:minmax(0,1fr)}}
.txv-filters label{display:block;font-size:12px;font-weight:600;color:var(--mute,#5d6570);margin:0 0 3px}
.txv-filters input,.txv-filters select{width:100%;padding:7px 9px;border:1px solid var(--line,#dde1e6);border-radius:7px;background:var(--bg,#f6f7f9);color:var(--ink,#1b1f24);font:inherit;font-size:13px}
.txv-filters input:focus,.txv-filters select:focus{outline:2px solid var(--acc,#2f5bd3);outline-offset:-1px}
.txv-q input{font-size:14px;padding:8px 10px}
.txv-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:12px 0}
.txv-count{font-weight:600;flex:1;min-width:200px}
.txv-count small{font-weight:400;color:var(--mute,#5d6570)}
.txv button{font:inherit;font-weight:600;padding:8px 14px;border-radius:7px;border:1px solid var(--acc,#2f5bd3);background:var(--acc,#2f5bd3);color:var(--accInk,#fff);cursor:pointer}
.txv button.sec{background:transparent;color:var(--acc,#2f5bd3)}
.txv button.link{border:0;background:transparent;color:var(--acc,#2f5bd3);padding:4px 6px;font-weight:500}
.txv button:disabled{opacity:.45;cursor:not-allowed}
.txv h3{font-size:13px;margin:16px 0 6px;text-transform:uppercase;letter-spacing:.04em;color:var(--mute,#5d6570)}
.txv-wrap{overflow:auto;border:1px solid var(--line,#dde1e6);border-radius:8px}
.txv table{border-collapse:collapse;font-size:12px;width:100%}
.txv th,.txv td{padding:5px 8px;border-bottom:1px solid var(--line,#dde1e6);text-align:left;vertical-align:top;white-space:nowrap}
.txv th{position:sticky;top:0;background:var(--thBg);z-index:1;font-weight:700;color:var(--ink)}\n.txv tbody tr:hover td{background:var(--hover)}
.txv td.cm{white-space:nowrap;max-width:460px;overflow:hidden;text-overflow:ellipsis;cursor:pointer}
.txv td.cm.open,.txv-tbl.wrapcm td.cm{white-space:normal;min-width:340px;max-width:560px;text-overflow:clip}
.txv-tbl.wrapcm td{vertical-align:top}
.txv th.cmh{white-space:nowrap}
.txv button.txv-eye{display:inline-flex;align-items:center;gap:5px;margin-left:8px;padding:2px 8px;border-radius:999px;border:1px solid var(--line);background:var(--card);color:var(--mute);font-size:11.5px;font-weight:600;vertical-align:middle;cursor:pointer}
.txv button.txv-eye:hover{border-color:var(--acc);color:var(--acc)}
.txv button.txv-eye[aria-pressed="true"]{background:var(--acc);border-color:var(--acc);color:var(--accInk)}
.txv td{vertical-align:middle}
.txv th,.txv td{padding:4px 8px}
.txv td.num{text-align:right;font-variant-numeric:tabular-nums}
.txv tr.spam td{color:var(--mute,#5d6570)}
.txv mark{background:var(--mark);color:inherit;border-radius:2px}
.txv-mat td,.txv-mat th{text-align:center}
.txv-mat td:first-child,.txv-mat th:first-child,.txv-mat td:nth-child(2),.txv-mat th:nth-child(2){text-align:left}
.txv-mat td.c{cursor:pointer}
.txv-mat td.c:hover{background:var(--chip,#eef1f5)}
.txv-mat td.on{outline:2px solid var(--acc,#2f5bd3);outline-offset:-2px}
.txv-mat td.z{color:var(--mute,#5d6570)}
.txv-mat td.spam{color:var(--bad,#b42318);font-weight:700}
.txv-mat tr.tot td{font-weight:700;border-top:2px solid var(--acc,#2f5bd3)}
.txv-tbl{max-height:none}
.txv-empty-wrap{max-width:640px;margin:6vh auto;display:flex;flex-direction:column;gap:12px;text-align:center}
.txv-drop{border:2px dashed var(--line);border-radius:14px;background:var(--bg);padding:48px 20px;display:flex;flex-direction:column;align-items:center;gap:8px;cursor:pointer;color:var(--acc);transition:border-color .15s,background .15s}
.txv-drop:hover,.txv-drop.over,.txv-drop:focus-visible{border-color:var(--acc);outline:none;background:var(--hover)}
.txv-drop b{color:var(--ink);font-size:17px}
.txv-drop span{color:var(--mute)}
.txv-upmsg.bad{color:var(--bad)}
.txv td.rx{color:var(--rx);font-weight:600}
.txv td.tx{color:var(--tx);font-weight:600}
.txv tr.k-rx td:first-child{box-shadow:inset 3px 0 0 var(--rx)}
.txv tr.k-tx td:first-child{box-shadow:inset 3px 0 0 var(--tx)}
.txv tr.k-tr td:first-child{box-shadow:inset 3px 0 0 var(--tr)}
.txv tr.k-fee td:first-child{box-shadow:inset 3px 0 0 #9aa3ad}
.txv-pill{display:inline-block;border-radius:10px;padding:1px 8px;font-weight:700;font-size:11.5px}
.txv-pill.rx{background:var(--rxBg);color:var(--rx)}
.txv-pill.tx{background:var(--txBg);color:var(--tx)}
.txv-pill.tr{background:var(--tr);color:var(--trInk)}
.txv-pill.fee{background:var(--chip);color:var(--mute)}
.txv-legend{display:inline-flex;gap:12px;margin-left:10px;text-transform:none;letter-spacing:0;font-weight:400}
.txv tr.spam td.rx,.txv tr.spam td.tx{opacity:.6}
.txv td.mono{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;cursor:copy}
.txv td.mono:hover{background:var(--hover);outline:1px dashed var(--acc);outline-offset:-2px}
.txv tr.band td{background:var(--chip,#eef1f5)}
.txv-badge{font-family:system-ui,sans-serif;font-size:11px;font-weight:700;color:var(--accInk,#fff);background:var(--acc,#2f5bd3);border-radius:10px;padding:0 6px;margin-left:4px;user-select:none}
.txv button.sec.on{background:var(--acc,#2f5bd3);color:var(--accInk,#fff)}
.txv-dtf{position:relative}
.txv-dtf input{padding-right:36px!important;font-variant-numeric:tabular-nums}
.txv-dtf input.bad{outline:2px solid var(--bad,#b42318);outline-offset:-1px}
.txv .txv-cal{position:absolute;right:3px;top:50%;transform:translateY(-50%);background:transparent;border:0;color:var(--acc,#2f5bd3);padding:4px 6px;display:flex}
.txv-pick{position:fixed;z-index:1100;width:300px;background:var(--card,#fff);color:var(--ink,#1b1f24);border:1px solid var(--line,#dde1e6);border-radius:12px;box-shadow:0 12px 40px rgba(0,0,0,.35);padding:10px;font:14px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.txv-pick button{font:inherit;cursor:pointer;color:inherit}
.tp-nav{display:flex;gap:6px;align-items:center;background:var(--chip,#eef1f5);border-radius:8px;padding:6px}
.tp-nav select{flex:1;min-width:0;padding:4px 6px;border:1px solid var(--line,#dde1e6);border-radius:6px;background:var(--card,#fff);color:var(--ink,#1b1f24);font:inherit}
.tp-arrow{border:0;background:var(--ink,#1b1f24);color:var(--card,#fff)!important;border-radius:50%;width:24px;height:24px;font-size:10px;display:grid;place-items:center;padding:0}
.tp-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:4px;margin:10px 0}
.tp-wd{text-align:center;font-weight:700;font-size:12px;color:var(--mute,#5d6570)}
.tp-d{border:0;background:var(--chip,#eef1f5);border-radius:7px;padding:6px 0;font-weight:600;font-size:13px}
.tp-d:hover{outline:1px solid var(--acc,#2f5bd3)}
.tp-d.on{background:var(--acc,#2f5bd3);color:var(--accInk,#fff)!important}
.tp-time{display:flex;justify-content:space-between;padding:6px 2px;border-top:1px solid var(--line,#dde1e6)}
.tp-time b{font-variant-numeric:tabular-nums;font-size:16px;letter-spacing:.04em}
.tp-sl{display:grid;grid-template-columns:64px 1fr;align-items:center;gap:8px;margin:4px 2px;font-weight:400;font-size:13px}
.tp-sl input{width:100%;accent-color:var(--acc,#2f5bd3)}
.tp-foot{display:flex;gap:8px;justify-content:space-between;margin-top:10px;padding-top:8px;border-top:1px solid var(--line,#dde1e6)}
.tp-foot button{border:1px solid var(--line,#dde1e6);background:transparent;border-radius:7px;padding:6px 14px}
.tp-foot .tp-done{font-weight:700;background:var(--acc,#2f5bd3);border-color:var(--acc,#2f5bd3);color:var(--accInk,#fff)!important;margin-left:auto}
.txv-incl{display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:500;color:var(--ink);cursor:pointer;margin-right:4px}
.txv-incl input{width:16px;height:16px;accent-color:var(--acc)}
.txv-notice{margin:0 0 10px;padding:8px 10px;border-radius:7px;background:var(--rxBg);color:var(--ink);font-size:13px}
.txv-empty{padding:24px;text-align:center;color:var(--mute,#5d6570)}
.txv-hint{color:var(--mute,#5d6570);font-size:12px}
.txv .txv-tbl thead th{padding-right:30px;white-space:normal;vertical-align:middle}
.txv .txv-tbl thead th.cmh{white-space:nowrap}
.txv button.txv-fb{position:absolute;right:10px;top:50%;transform:translateY(-50%);width:17px;height:17px;padding:0;display:grid;place-items:center;border:1px solid var(--line);border-radius:4px;background:var(--card);color:var(--mute);z-index:2}
.txv button.txv-fb:hover,.txv button.txv-fb[aria-expanded="true"]{border-color:var(--acc);color:var(--acc)}
.txv button.txv-fb.on{background:var(--acc);border-color:var(--acc);color:var(--accInk)}
.txv-cf{width:280px;padding:6px;font-size:13px;display:flex;flex-direction:column;max-height:calc(100vh - 16px)}
.txv-cf .cf-act{display:flex;align-items:center;gap:8px;width:100%;text-align:left;border:0;background:transparent;border-radius:6px;padding:6px 8px}
.txv-cf .cf-act span{width:16px;text-align:center;color:var(--acc)}
.txv-cf .cf-act:hover:not(:disabled){background:var(--hover)}
.txv-cf .cf-act[aria-pressed="true"]{background:var(--chip);font-weight:700}
.txv-cf .cf-act:disabled{opacity:.45;cursor:default}
.txv-cf hr{border:0;border-top:1px solid var(--line);margin:5px 0;width:100%}
.txv-cf .cf-q{width:100%;box-sizing:border-box;padding:7px 9px;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--ink);font:inherit}
.txv-cf .cf-list{overflow:auto;height:220px;flex:0 1 auto;min-height:70px;border:1px solid var(--line);border-radius:7px;margin-top:6px;padding:3px}
.txv-cf .cf-list label{display:flex;align-items:center;gap:7px;padding:3px 5px;border-radius:5px;cursor:pointer}
.txv-cf .cf-list label:hover{background:var(--hover)}
.txv-cf .cf-list input{flex:none;margin:0;width:15px;height:15px;accent-color:var(--acc)}
.txv-cf .cf-list span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.txv-cf .cf-list small{color:var(--mute);font-variant-numeric:tabular-nums}
.txv-cf .cf-note{margin:5px 4px 0;font-size:12px;color:var(--mute)}
.txv-cf .tp-foot{justify-content:flex-end}
.txv-cf .tp-foot .tp-done{margin-left:0}
.txv-cf .tp-done:disabled{opacity:.45;cursor:not-allowed}
`;

  /* ---------- Excel-style column filters ---------- */
  const ICON_DOWN = '<svg viewBox="0 0 10 10" width="8" height="8" aria-hidden="true"><path d="M1 3h8L5 8z" fill="currentColor"/></svg>';
  const ICON_FUNNEL = '<svg viewBox="0 0 12 12" width="10" height="10" aria-hidden="true"><path d="M1 1.5h10L7.2 6.2V11L4.8 9.6V6.2z" fill="currentColor"/></svg>';
  const collator = new Intl.Collator('en', {numeric: true, sensitivity: 'base'});
  // value a row is listed under in a column's menu: dates by month, explorer links by site, '' = (Blanks)
  const cfKey = (x, c) => {
    const v = x.r[c];
    if (c === 'Date') return x.day.slice(0, 7);
    if (v === '' || v == null) return '';
    if (typeof v === 'number') return fmtNum(v);
    if (c === 'Explorer Link') { try { return new URL(v).host; } catch {} }
    return String(v).trim();
  };
  const cfLabel = (k, c) => k === '' ? '(Blanks)' : c === 'Date' ? `${MONTHS[+k.slice(5, 7) - 1]} ${k.slice(0, 4)}` : k;
  const sortVal = (x, c) => c === 'Date' ? x.day : typeof x.r[c] === 'number' ? x.r[c] : String(x.r[c] ?? '').trim();
  const cmpVal = (a, b) => typeof a === 'number' && typeof b === 'number' ? a - b : typeof a === 'number' ? -1 : typeof b === 'number' ? 1 : collator.compare(a, b);
  const CF_MAX = 1000; // values drawn at once; the search box reaches the rest
  /* items: [{k, label, n}] · sel: Set of kept values, or null when the column has no filter · onApply(Set | null) */
  function openColFilter(btn, {col, kind, items, sel, sort, onSort, onApply}) {
    document.querySelector('.txv-pick')?.remove(); hideTip();
    const names = {num: ['Sort smallest to largest', 'Sort largest to smallest'], date: ['Sort oldest to newest', 'Sort newest to oldest'], text: ['Sort A to Z', 'Sort Z to A']}[kind];
    const el = document.createElement('div'); el.className = 'txv-pick txv-cf'; el.setAttribute('role', 'dialog'); el.setAttribute('aria-label', `Sort and filter ${col}`);
    el.innerHTML = `<button type="button" class="cf-act" data-s="1" aria-pressed="${sort === 1}"><span>↑</span>${names[0]}</button>
      <button type="button" class="cf-act" data-s="-1" aria-pressed="${sort === -1}"><span>↓</span>${names[1]}</button><hr>
      <button type="button" class="cf-act cf-clear" ${sel ? '' : 'disabled'}><span>${ICON_FUNNEL}</span>Clear filter from ${esc(col)}</button><hr>
      <input type="search" class="cf-q" placeholder="Search ${kind === 'date' ? 'month or year' : 'values'}…" aria-label="Search values in ${esc(col)}" autocomplete="off">
      <div class="cf-list"></div><p class="cf-note" hidden></p>
      <div class="tp-foot"><button type="button" class="tp-done">OK</button><button type="button" class="cf-cancel">Cancel</button></div>`;
    document.body.appendChild(el); btn.setAttribute('aria-expanded', 'true');
    const $p = c => el.querySelector(c);
    const base = new Set(items.filter(i => !sel || sel.has(i.k)).map(i => i.k)); // ticks while the search box is empty
    let ticks = base, list = items;
    const sync = () => {
      const n = list.reduce((a, i) => a + ticks.has(i.k), 0), all = $p('.cf-all');
      if (all) { all.checked = n > 0 && n === list.length; all.indeterminate = n > 0 && n < list.length; }
      $p('.tp-done').disabled = !n;
    };
    const draw = () => {
      const q = $p('.cf-q').value.trim().toLowerCase();
      $p('.cf-list').innerHTML = list.length ? `<label><input type="checkbox" class="cf-all"><span>${q ? '(Select all search results)' : '(Select all)'}</span></label>` +
        list.slice(0, CF_MAX).map((i, n) => `<label title="${esc(i.label)}"><input type="checkbox" data-n="${n}"${ticks.has(i.k) ? ' checked' : ''}><span>${esc(i.label)}</span><small>${i.n.toLocaleString()}</small></label>`).join('') : '<p class="cf-note">No matching values.</p>';
      const more = list.length > CF_MAX; $p('.cf-list + .cf-note').hidden = !more;
      if (more) $p('.cf-list + .cf-note').textContent = `First ${CF_MAX.toLocaleString()} of ${list.length.toLocaleString()} values. Search to find the others.`;
      sync();
    };
    // like Excel: searching ticks every match, and OK keeps only the ticked matches
    $p('.cf-q').addEventListener('input', () => {
      const q = $p('.cf-q').value.trim().toLowerCase();
      list = q ? items.filter(i => i.label.toLowerCase().includes(q)) : items; ticks = q ? new Set(list.map(i => i.k)) : base; draw();
    });
    $p('.cf-list').addEventListener('change', e => {
      if (e.target.classList.contains('cf-all')) { const on = e.target.checked; list.forEach(i => on ? ticks.add(i.k) : ticks.delete(i.k)); draw(); return; }
      const k = list[+e.target.dataset.n].k; e.target.checked ? ticks.add(k) : ticks.delete(k); sync();
    });
    const place = () => { const r = btn.getBoundingClientRect(); el.style.maxHeight = Math.min(innerHeight - 16, Math.max(320, innerHeight - r.bottom - 12)) + 'px'; // shorten the list before covering the header
      const w = el.offsetWidth, ht = el.offsetHeight;
      el.style.top = Math.max(8, Math.min(r.bottom + 4, innerHeight - ht - 8)) + 'px'; el.style.left = Math.max(8, Math.min(r.right - w, innerWidth - w - 8)) + 'px'; };
    const close = () => { el.remove(); btn.setAttribute('aria-expanded', 'false'); document.removeEventListener('mousedown', outside, true); document.removeEventListener('keydown', key, true); removeEventListener('resize', place); };
    const outside = e => { if (!el.contains(e.target) && !btn.contains(e.target)) close(); };
    const apply = () => {
      const keep = list.filter(i => ticks.has(i.k)).map(i => i.k); if (!keep.length) return;
      close(); onApply(keep.length === items.length ? null : new Set(keep)); btn.focus({preventScroll: true});
    };
    const key = e => {
      if (!el.isConnected) return close();
      if (e.key === 'Escape') { e.stopPropagation(); close(); btn.focus({preventScroll: true}); }
      else if (e.key === 'Enter' && e.target.matches?.('.txv-cf input')) { e.preventDefault(); apply(); }
    };
    el.querySelectorAll('[data-s]').forEach(b => b.onclick = () => { close(); onSort(+b.dataset.s); });
    $p('.cf-clear').onclick = () => { close(); onApply(null); };
    $p('.tp-done').onclick = apply; $p('.cf-cancel').onclick = close;
    draw(); place(); $p('.cf-q').focus({preventScroll: true});
    document.addEventListener('mousedown', outside, true); document.addEventListener('keydown', key, true); addEventListener('resize', place);
  }

  function injectCss() { if (document.getElementById('txv-css')) return; const s = document.createElement('style'); s.id = 'txv-css'; s.textContent = CSS; document.head.appendChild(s); }

  async function download(rows, cols, wallets, suffix) {
    const d = new Date(), p = x => String(x).padStart(2, '0');
    const name = `crypto-transactions-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}${suffix ? '-' + suffix : ''}.xlsx`;
    const plain = rows.map(r => { const o = {}; cols.forEach(c => o[c] = r[c]); return o; });
    if (window.ExcelJS && window.exportClassifierWorkbook) return window.exportClassifierWorkbook(plain, cols, wallets || [], name);
    if (window.XLSX) { const wb = XLSX.utils.book_new(); const ws = XLSX.utils.json_to_sheet(plain, {header: cols}); if (window.classifierSheetDates) classifierSheetDates(ws, cols); XLSX.utils.book_append_sheet(wb, ws, 'Transactions'); return XLSX.writeFile(wb, name); }
    alert('The Excel library did not load (offline?). Reload the page when online and try again.');
  }

  const CT_COLS = ['Type', 'Category', 'Buy Amount', 'Buy Currency', 'Sell Amount', 'Sell Currency', 'Fee Amount', 'Fee Currency',
    'Exchange/Wallet Name', 'Comments', 'Date', 'Liquidity Pool Address', 'Transaction Hash', 'Chain', 'Wallet Address', 'Explorer Link'];
  // Excel date cells come back as serial numbers (days since 1899-12-30): turn them back into MM-DD-YYYY HH:MM:SS
  function fixDates(rows) {
    const p = n => String(n).padStart(2, '0');
    rows.forEach(r => { const v = r.Date; if (typeof v === 'number' && v > 20000 && v < 80000) { const d = new Date(Math.round((v - 25569) * 86400) * 1000); r.Date = `${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}-${d.getUTCFullYear()} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`; } });
    return rows;
  }
  // Read an Excel file the classifier downloaded earlier (Transactions sheet + Wallets sheet). Read in the browser only.
  async function readClassifierExcel(file) {
    if (typeof XLSX === 'undefined') throw new Error('the Excel reader did not load (offline?) — reload the page when online');
    const wb = XLSX.read(await file.arrayBuffer(), {type: 'array'});
    const name = wb.SheetNames.find(n => /^transactions$/i.test(n)) || wb.SheetNames[0];
    const rows = XLSX.utils.sheet_to_json(wb.Sheets[name], {defval: ''});
    if (!rows.length) throw new Error(`no rows found in the "${name}" sheet`);
    fixDates(rows);
    const cols = CT_COLS.every(c => c in rows[0]) ? CT_COLS : Object.keys(rows[0]);
    const ws = wb.SheetNames.find(n => /^wallets$/i.test(n));
    const wallets = ws ? XLSX.utils.sheet_to_json(wb.Sheets[ws], {defval: ''}).map(w => ({wallet: w['Exchange/Wallet Name'], chain: w.Chain, addr: w['Wallet Address'], rows: w.Rows, note: w.Notes})) : [];
    return {rows, cols, wallets};
  }
  // Wire an "Upload previous data" button (+ optional drop area) inside the window
  // Rows already in the window + rows from an uploaded file. Exact duplicates (every column the same) are kept once.
  const rowKey = (r, cols) => cols.map(c => { const v = r[c]; return typeof v === 'number' ? String(+v.toPrecision(12)) : String(v ?? '').trim(); }).join('\u0001');
  function mergeRows(base, add) {
    const cols = base.cols, seen = new Set(base.rows.map(r => rowKey(r, cols)));
    let dup = 0; const rows = base.rows.slice();
    add.rows.forEach(r => { const o = {}; cols.forEach(c => o[c] = r[c] ?? ''); const k = rowKey(o, cols); if (seen.has(k)) { dup++; return; } seen.add(k); rows.push(o); });
    const wk = w => [w.wallet, w.chain, String(w.addr || '').toLowerCase()].join('|'), wseen = new Set((base.wallets || []).map(wk));
    const wallets = (base.wallets || []).concat((add.wallets || []).filter(w => !wseen.has(wk(w)) && wseen.add(wk(w))));
    return {rows, cols, wallets, dup};
  }
  const srcLabel = s => s.map(x => x === 'fetch' ? 'fetched' : x).join(' + ');
  function wireUpload(root, closable, dropEl, base = null) {
    const inp = document.createElement('input'); inp.type = 'file'; inp.accept = '.xlsx,.xls'; inp.hidden = true; root.appendChild(inp);
    const msg = root.querySelector('.txv-upmsg');
    const load = async f => {
      if (!f) return; if (msg) { msg.textContent = 'Reading ' + f.name + '…'; msg.classList.remove('bad'); }
      try {
        const d = await readClassifierExcel(f);
        const incl = base && base.rows.length && root.querySelector('#txv-incl')?.checked;
        if (incl) {
          const m = mergeRows(base, d), sources = [...base.sources, f.name];
          openTxViewer({rows: m.rows, cols: m.cols, wallets: m.wallets, sources, closable,
            title: `${srcLabel(sources)} — ${m.rows.length.toLocaleString()} rows`,
            notice: `Added ${(d.rows.length - m.dup).toLocaleString()} rows from ${f.name} to the ${base.rows.length.toLocaleString()} already here${m.dup ? ` (${m.dup.toLocaleString()} rows were already here, so they were skipped)` : ''}.`});
        } else openTxViewer({...d, sources: [f.name], title: `${f.name} — ${d.rows.length.toLocaleString()} rows`, closable});
      }
      catch (e) { if (msg) { msg.textContent = `Could not read "${f.name}": ${e.message}`; msg.classList.add('bad'); } else alert(`Could not read "${f.name}": ${e.message}`); }
    };
    inp.onchange = () => { const f = inp.files[0]; inp.value = ''; load(f); };
    root.querySelectorAll('[data-upload]').forEach(b => b.onclick = () => inp.click());
    if (dropEl) {
      ['dragenter', 'dragover'].forEach(t => dropEl.addEventListener(t, e => { e.preventDefault(); dropEl.classList.add('over'); }));
      ['dragleave', 'drop'].forEach(t => dropEl.addEventListener(t, e => { e.preventDefault(); dropEl.classList.remove('over'); }));
      dropEl.addEventListener('drop', e => load(e.dataTransfer.files[0]));
      dropEl.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); inp.click(); } });
    }
    return load;
  }
  function closeHandlers(back, closable) {
    const close = () => { document.querySelector('.txv-pick')?.remove(); back.remove(); document.removeEventListener('keydown', onKey); document.body.style.overflow = ''; };
    const onKey = e => { if (e.key === 'Escape' && !document.querySelector('.txv-pick') && closable && document.contains(back)) close(); };
    if (closable) {
      back.querySelector('.txv-x').onclick = close;
      back.addEventListener('mousedown', e => { if (e.target === back) close(); });
      document.addEventListener('keydown', onKey);
      document.body.style.overflow = 'hidden';
    }
    return close;
  }
  // Nothing fetched yet: the same window, with an upload area for a previous fetch's Excel file
  function openEmpty({title = 'View transactions', closable = true, note = ''}) {
    const back = document.createElement('div'); back.className = 'txv-back';
    back.innerHTML = `<div class="txv" role="dialog" aria-modal="true" aria-labelledby="txv-title">
  <div class="txv-head"><h2 id="txv-title">${esc(title)}</h2>
    <div class="themesw txv-theme" role="group" aria-label="Colour theme"></div>
    ${closable ? '<button class="txv-x" aria-label="Close" title="Close (Esc)">×</button>' : ''}</div>
  <div class="txv-body" id="txv-body"><div class="txv-empty-wrap">
    <div class="txv-drop" tabindex="0" role="button" data-upload aria-label="Upload an Excel file from a previous fetch">
      <svg viewBox="0 0 24 24" width="40" height="40" aria-hidden="true"><path d="M12 15V4m0 0-4 4m4-4 4 4M5 15v3a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-3" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>
      <b>Upload previous data</b>
      <span>Drop an Excel file from a previous fetch here, or click to choose it.</span>
    </div>
    <p class="txv-upmsg txv-hint">${esc(note || 'No transactions fetched yet. Fetch wallets first, or upload an Excel file the classifier downloaded before.')}</p>
    <p class="txv-hint">The file is read in this browser only. Nothing is uploaded to a server.</p>
  </div></div></div>`;
    document.body.appendChild(back);
    const close = closeHandlers(back, closable);
    if (window.mountThemeSwitch) mountThemeSwitch(back.querySelector('.txv-theme'));
    wireUpload(back, closable, back.querySelector('.txv-drop'));
    back.querySelector('.txv-drop').focus();
    return {close, element: back};
  }

  /* ---------- Excel-style columns, shared by "View transactions" and the Results table ----------
   * resizableCols(wrap, cols): every header gets a divider you can drag (or double-click to fit the widest value);
   * widths are remembered in this browser. cellTips(wrap): hover a cut-off cell to read all of it. */
  const RZ_CSS = `
.rz-tbl table{table-layout:fixed!important;min-width:0!important}
.rz-tbl th,.rz-tbl td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rz-tbl th{position:sticky;top:0;padding-right:14px;border-right:1px solid var(--line,#d9dfe7)}
.rz-tbl td{border-right:1px solid var(--line,#d9dfe7)}
.rz-tbl td.cm{min-width:0;max-width:none}
.rz-tbl td.cm.open,.rz-tbl.wrapcm td.cm{white-space:normal;overflow-wrap:anywhere}
.txv-rz{position:absolute;top:0;right:-1px;bottom:0;width:11px;cursor:col-resize;user-select:none;touch-action:none;z-index:3}
.txv-rz::before{content:'';position:absolute;top:50%;right:4px;height:14px;transform:translateY(-50%);border-left:1.5px solid var(--mute,#8a94a3);border-right:1.5px solid var(--mute,#8a94a3);width:2px;opacity:.5}
.txv-rz::after{content:'';position:absolute;top:0;bottom:0;right:0;width:3px}
.txv-rz:hover::before,.txv-rz.on::before{opacity:1;border-color:var(--acc,#2f5bd3)}
.txv-rz:hover::after,.txv-rz.on::after{background:var(--acc,#2f5bd3)}
.rz-tbl.rzing,.rz-tbl.rzing *{cursor:col-resize!important;user-select:none}
.txv-tip{position:fixed;z-index:2100;max-width:min(560px,90vw);padding:6px 9px;border-radius:7px;background:#17202b;color:#fff;font:12px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;box-shadow:0 6px 20px rgba(0,0,0,.3);pointer-events:none;white-space:pre-wrap;overflow-wrap:anywhere;display:none}
.txv-tip small{display:block;opacity:.7;margin-top:2px}`;
  const injectRzCss = () => { if (document.getElementById('rz-css')) return; const s = document.createElement('style'); s.id = 'rz-css'; s.textContent = RZ_CSS; document.head.appendChild(s); };
  const defW = c => COL_W[c] || 110;
  function resizableCols(wrap, cols) {
    injectRzCss(); wrap.classList.add('rz-tbl');
    const tbl = wrap.querySelector('table'); tbl._rzCols = cols;
    let cg = tbl.querySelector('colgroup'); if (!cg) { cg = document.createElement('colgroup'); tbl.prepend(cg); }
    cg.innerHTML = cols.map(c => `<col style="width:${colW(c)}px">`).join('');
    tbl.querySelectorAll('thead th').forEach((th, i) => {
      if (!th.title) th.title = cols[i] || '';
      if (!th.querySelector('.txv-rz')) th.insertAdjacentHTML('beforeend', `<span class="txv-rz" data-i="${i}" title="Drag to resize · double-click to fit" aria-hidden="true"></span>`);
    });
    const colEls = () => [...tbl.querySelectorAll('colgroup col')];
    const fit = () => { tbl.style.setProperty('width', colEls().reduce((n, el) => n + parseFloat(el.style.width), 0) + 'px', 'important'); };
    const setW = (i, w) => { const el = colEls()[i]; if (!el) return; el.style.width = Math.max(40, Math.min(1200, Math.round(w))) + 'px'; fit(); };
    const save = () => { try { const s = savedW(); colEls().forEach((el, i) => { const c = tbl._rzCols[i], w = parseFloat(el.style.width); if (w === defW(c)) delete s[c]; else s[c] = w; }); localStorage.setItem(W_KEY, JSON.stringify(s)); } catch {} };
    fit();
    if (!tbl._rzWired) {
      tbl._rzWired = true;
      tbl.addEventListener('pointerdown', e => {
        const h = e.target.closest('.txv-rz'); if (!h || e.button !== 0) return;
        e.preventDefault(); e.stopPropagation();
        const i = +h.dataset.i, x0 = e.clientX, w0 = parseFloat(colEls()[i].style.width);
        h.classList.add('on'); wrap.classList.add('rzing'); hideTip();
        const move = ev => setW(i, w0 + ev.clientX - x0);
        const up = () => { h.classList.remove('on'); wrap.classList.remove('rzing'); removeEventListener('pointermove', move); removeEventListener('pointerup', up); save(); };
        addEventListener('pointermove', move); addEventListener('pointerup', up);
      });
      tbl.addEventListener('click', e => { if (e.target.closest('.txv-rz')) e.stopPropagation(); }, true);
      tbl.addEventListener('dblclick', e => {
        const h = e.target.closest('.txv-rz'); if (!h) return;
        const i = +h.dataset.i, th = tbl.querySelectorAll('thead th')[i], m = document.createElement('span');
        m.style.cssText = 'position:absolute;visibility:hidden;white-space:nowrap'; document.body.appendChild(m);
        let w = 0;
        [th, ...[...tbl.tBodies[0].rows].slice(0, 400).map(tr => tr.cells[i])].forEach(c => { if (!c) return; const cs = getComputedStyle(c); m.style.font = cs.font; m.textContent = c === th ? tbl._rzCols[i] : c.textContent; w = Math.max(w, m.offsetWidth); });
        m.remove(); setW(i, w + (tbl._rzCols[i] === 'Comments' ? 120 : 40)); save();
      });
    }
    return {reset: () => { colEls().forEach((el, i) => { el.style.width = defW(tbl._rzCols[i]) + 'px'; }); fit(); try { localStorage.removeItem(W_KEY); } catch {} }};
  }
  let tipTd = null, tipT;
  const tipEl = () => { let t = document.querySelector('.txv-tip'); if (!t) { injectRzCss(); t = document.createElement('div'); t.className = 'txv-tip'; t.setAttribute('role', 'tooltip'); document.body.appendChild(t); } return t; };
  function hideTip() { clearTimeout(tipT); tipTd = null; const t = document.querySelector('.txv-tip'); if (t) t.style.display = 'none'; }
  function cellTips(wrap) {
    if (wrap._tips) return; wrap._tips = true;
    wrap.addEventListener('mouseover', e => {
      const td = e.target.closest('tbody td'); if (td === tipTd) return; hideTip();
      if (!td || wrap.classList.contains('rzing')) return;
      const open = td.classList.contains('cm') && (td.classList.contains('open') || wrap.classList.contains('wrapcm'));
      if (open || td.scrollWidth <= td.clientWidth + 1) return;
      tipTd = td;
      tipT = setTimeout(() => {
        if (tipTd !== td || !td.isConnected) return;
        const tip = tipEl(); tip.textContent = td.dataset.copy || td.textContent.trim();
        const hint = td.dataset.copy ? 'Click to copy' : td.classList.contains('cm') && wrap.classList.contains('txv-tbl') ? 'Click to open the full comment in the row' : '';
        if (hint) { const s = document.createElement('small'); s.textContent = hint; tip.appendChild(s); }
        tip.style.display = 'block';
        const r = td.getBoundingClientRect(), w = tip.offsetWidth, ht = tip.offsetHeight;
        tip.style.left = Math.max(8, Math.min(r.left, innerWidth - w - 8)) + 'px';
        tip.style.top = (r.bottom + 4 + ht > innerHeight - 8 ? Math.max(8, r.top - ht - 4) : r.bottom + 4) + 'px';
      }, 250);
    });
    wrap.addEventListener('mouseleave', hideTip); wrap.addEventListener('scroll', hideTip);
  }
  window.resizableCols = resizableCols; window.cellTips = cellTips;

  function openTxViewer({rows, cols, wallets = [], title = 'Transactions', closable = true, mount = null, sources = null, notice = ''}) {
    sources = sources || ['fetch'];
    let inclOn = true; try { inclOn = localStorage.getItem('cls_inclfetch') !== '0'; } catch {}
    injectCss();
    document.querySelector('.txv-back')?.remove(); document.querySelector('.txv-tip')?.remove(); document.body.style.overflow = '';
    if (!rows || !rows.length) return openEmpty({closable});
    const G = GROUPS();
    // pre-compute search text, day and group once
    const data = rows.map(r => ({r, hay: SEARCH_COLS.map(c => r[c] ?? '').join(' ').toLowerCase(), day: isoKey(r.Date), h: String(r['Transaction Hash'] || '').trim().toLowerCase(), g: groupOf(r), ex: exchangeOf(r), cur: [r['Buy Currency'], r['Sell Currency'], r['Fee Currency']].filter(v => v !== '' && v != null).map(v => String(v).toLowerCase())}));
    const curSet = new Set(data.flatMap(x => x.cur));
    const hashN = {}; data.forEach(x => { if (x.h) hashN[x.h] = (hashN[x.h] || 0) + 1; });
    const dupRows = data.filter(x => x.h && hashN[x.h] > 1).length, dupHashes = Object.values(hashN).filter(n => n > 1).length;
    const uniq = f => [...new Set(data.flatMap(f).filter(v => v !== '' && v != null).map(String))].sort((a, b) => a.localeCompare(b));
    const lists = {
      type: uniq(x => [x.r.Type]), cat: uniq(x => [x.r.Category]), wal: uniq(x => [x.r['Exchange/Wallet Name']]),
      cur: uniq(x => [x.r['Buy Currency'], x.r['Sell Currency'], x.r['Fee Currency']]),
      chain: uniq(x => [x.r.Chain]),
    };
    const days = data.map(x => x.day.slice(0, 10)).filter(Boolean).sort();
    const exCount = {}; data.forEach(x => { if (!x.ex) return; const e = exCount[x.ex.name] = exCount[x.ex.name] || {to: 0, from: 0}; e[x.ex.dir]++; });
    const exNames = Object.keys(exCount).sort((a, b) => a.localeCompare(b)), exAll = {to: 0, from: 0}; exNames.forEach(n => { exAll.to += exCount[n].to; exAll.from += exCount[n].from; });
    const exLine = (val, label, n) => `<option value="${esc(val)}"${n ? '' : ' disabled'}>${esc(label)} (${n})</option>`;
    const exOpts = '<option value="">All rows</option>' + (exNames.length
      ? exLine('*|', 'Any exchange', exAll.to + exAll.from) + exNames.map(n => exLine(n + '|', n, exCount[n].to + exCount[n].from)).join('')
      : '<option value="" disabled>No exchange transfers found</option>');
    const chainN = {}; data.forEach(x => { const c = x.r.Chain; if (c) chainN[c] = (chainN[c] || 0) + 1; });
    const chainOpts = '<option value="">All blockchains</option>' + lists.chain.map(c => `<option value="${esc(c)}">${esc(c)} (${chainN[c].toLocaleString()})</option>`).join('');
    const opt = (arr, all) => `<option value="">${all}</option>` + arr.map(v => `<option>${esc(v)}</option>`).join('');

    const fbtn = (c, i) => `<button type="button" class="txv-fb" data-f="${i}" aria-haspopup="dialog" aria-expanded="false" aria-label="Sort and filter ${esc(c)}">${ICON_DOWN}</button>`;

    const back = document.createElement('div'); back.className = 'txv-back';
    back.innerHTML = `<div class="txv" role="dialog" aria-modal="true" aria-labelledby="txv-title">
  <div class="txv-head"><h2 id="txv-title">${esc(title)}</h2>
    <button class="sec" data-upload title="Open an Excel file from a previous fetch in this window (read in this browser only)">Upload previous data</button>
    <label class="txv-incl" title="Ticked: the uploaded file is added to the transactions in this window (rows that are already here are skipped). Unticked: the file replaces them."><input type="checkbox" id="txv-incl"${inclOn ? ' checked' : ''}> ${sources.length === 1 && sources[0] === 'fetch' ? `Include the fetched transactions (${rows.length.toLocaleString()})` : `Keep the ${rows.length.toLocaleString()} rows already here`} when uploading</label>
    <button class="sec" data-dl="all">Download all results (${rows.length.toLocaleString()})</button>
    <button data-dl="some">Download these results</button>
    <div class="themesw txv-theme" role="group" aria-label="Colour theme"></div>
    ${closable ? '<button class="txv-x" aria-label="Close" title="Close (Esc)">×</button>' : ''}</div>
  <div class="txv-body" id="txv-body">
    <div class="txv-filters">
      <div class="txv-q"><label for="txv-q">Search</label><input id="txv-q" type="search" placeholder="Hash, currency, type, category, wallet, comment…" autocomplete="off"></div>
      <div><label for="txv-type">Type</label><select id="txv-type">${opt(lists.type, 'All types')}</select></div>
      <div><label for="txv-cat">Category</label><select id="txv-cat">${opt(lists.cat, 'All categories')}</select></div>
      <div><label for="txv-wal">Exchange/Wallet</label><select id="txv-wal">${opt(lists.wal, 'All wallets')}</select></div>
      <div><label for="txv-chain">Blockchain</label><select id="txv-chain">${chainOpts}</select></div>
      <div><label for="txv-cur">Currency</label><input id="txv-cur" type="search" list="txv-curlist" placeholder="Type e.g. ETH, USDC…" autocomplete="off" title="Type a currency. Pick one from the list for an exact match, or type part of a name (e.g. USD finds USDC, USDT…)"><datalist id="txv-curlist">${lists.cur.map(v => `<option value="${esc(v)}">`).join('')}</datalist></div>
      <div><label for="txv-grp">Group</label><select id="txv-grp">${opt(G, 'All groups')}</select></div>
      <div><label for="txv-ex">Exchange transfers</label><select id="txv-ex" ${exNames.length ? '' : 'title="No transfers to or from a known exchange were found"'}>${exOpts}</select></div>
      <div><label for="txv-from">Date &amp; time from</label><div class="txv-dtf"><input id="txv-from" type="text" inputmode="numeric" placeholder="MM/DD/YYYY HH:MM:SS" autocomplete="off" title="Click the calendar, or type e.g. 08/03/2025 11:47:10 (time is optional)"><button type="button" class="txv-cal" data-for="from" aria-label="Choose date and time from">${CAL_ICON}</button></div></div>
      <div><label for="txv-to">Date &amp; time to</label><div class="txv-dtf"><input id="txv-to" type="text" inputmode="numeric" placeholder="MM/DD/YYYY HH:MM:SS" autocomplete="off" title="Click the calendar, or type e.g. 08/31/2025 23:59:59 (time is optional)"><button type="button" class="txv-cal" data-for="to" aria-label="Choose date and time to">${CAL_ICON}</button></div></div>
    </div>
    <div class="txv-bar"><span class="txv-count" id="txv-count"></span>
      <button class="sec" id="txv-dup" aria-pressed="false" ${dupHashes ? '' : 'disabled'} title="Show only rows whose transaction hash appears more than once">Duplicate hashes (${dupHashes.toLocaleString()} hash${dupHashes === 1 ? '' : 'es'} · ${dupRows.toLocaleString()} rows)</button>
      <button class="link" id="txv-clear">Clear search</button></div>
    <p class="txv-hint" id="txv-dupnote" hidden>Showing rows that share a transaction hash, grouped together. Some are normal — one transaction can give several rows (e.g. a swap plus its fee, or a multi-token transfer). Look for groups where the same amount and currency appear twice: those are real duplicates.</p>
    <h3 class="txv-toth">Totals <span class="txv-hint" style="text-transform:none;letter-spacing:0">— of the rows shown; click a number to show those rows</span><button type="button" class="link" id="txv-tottoggle" aria-expanded="true" aria-controls="txv-matwrap">Hide</button></h3>
    <div class="txv-wrap txv-matwrap" id="txv-matwrap"><table class="txv-mat" id="txv-mat"></table></div>
    <h3 class="txv-toth">Transactions <span class="txv-legend"><span class="txv-pill rx">Received</span><span class="txv-pill tx">Sent</span><span class="txv-pill tr">Trade</span><span class="txv-pill fee">Fee only</span></span><span class="txv-hint" style="text-transform:none;letter-spacing:0">Click ▾ in a header to sort or filter · hover a cell to see all of it · drag a column edge to resize · double-click an edge to fit</span><button type="button" class="link" id="txv-rzreset" title="Put every column back to its starting width">Reset column widths</button></h3>
    <div class="txv-wrap txv-tbl" id="txv-tblwrap"><table><thead><tr>${cols.map((c, i) => c === 'Comments' ? `<th class="cmh" data-i="${i}" title="Comments">Comments <button type="button" class="txv-eye" id="txv-eye" aria-pressed="false" title="Show all comments in full"><svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="12" r="3" fill="none" stroke="currentColor" stroke-width="1.8"/></svg><span>Show all</span></button>${fbtn(c, i)}</th>` : `<th data-i="${i}" title="${esc(c)}">${esc(c)}${fbtn(c, i)}</th>`).join('')}</tr></thead><tbody id="txv-tbody"></tbody></table></div>
    <div class="txv-bar"><span class="txv-hint" id="txv-more-note"></span><button class="sec" id="txv-more" hidden>Show more</button></div>
  </div></div>`;
    (mount || document.body).appendChild(back);
    const q = id => back.querySelector('#txv-' + id);
    const F = {q: q('q'), type: q('type'), cat: q('cat'), wal: q('wal'), chain: q('chain'), cur: q('cur'), grp: q('grp'), ex: q('ex'), from: q('from'), to: q('to')};
    let shown = PAGE, current = data, dupOnly = false;
    const colF = new Map(); let sortBy = null; // header menus: column → Set of kept values; {col, dir}

    function filter(skipCol) {
      const words = F.q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const exSel = F.ex.value, t = F.type.value, c = F.cat.value, w = F.wal.value, ch = F.chain.value, g = F.grp.value;
      const cuQ = F.cur.value.trim().toLowerCase(), cuExact = cuQ && curSet.has(cuQ);
      let from = parseField(F.from.value, false), to = parseField(F.to.value, true);
      F.from.classList.toggle('bad', from === null); F.to.classList.toggle('bad', to === null); from = from || ''; to = to || '';
      if (from && to && from > to) [from, to] = [to, from];
      const out = data.filter(x => {
        if (dupOnly && !(x.h && hashN[x.h] > 1)) return false;
        const r = x.r;
        if (t && r.Type !== t) return false;
        if (c && r.Category !== c) return false;
        if (w && r['Exchange/Wallet Name'] !== w) return false;
        if (ch && r.Chain !== ch) return false;
        if (cuQ && !x.cur.some(v => cuExact ? v === cuQ : v.includes(cuQ))) return false;
        if (g && x.g !== g) return false;
        if (exSel) { if (!x.ex) return false; const [en, ed] = exSel.split('|'); if (en !== '*' && x.ex.name !== en) return false; if (ed && x.ex.dir !== ed) return false; }
        if (from && (!x.day || x.day < from)) return false;
        if (to && (!x.day || x.day > to)) return false;
        for (const wd of words) if (!x.hay.includes(wd)) return false;
        for (const [col, keep] of colF) if (col !== skipCol && !keep.has(cfKey(x, col))) return false;
        return true;
      });
      if (sortBy && skipCol === undefined) { // blanks always last, like Excel
        const {col, dir} = sortBy, v = new Map(out.map(x => [x, sortVal(x, col)]));
        out.sort((a, b) => { const p = v.get(a), q = v.get(b); return p === '' || q === '' ? (p === '') - (q === '') : dir * cmpVal(p, q); });
      }
      if (dupOnly) { const first = {}; out.forEach((x, i) => { if (!(x.h in first)) first[x.h] = i; }); out.sort((a, b) => first[a.h] - first[b.h]); }
      return out;
    }
    const hl = (s, words) => { let h = esc(s); for (const wd of words) if (wd.length > 1) h = h.replace(new RegExp(esc(wd).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), m => `<mark>${m}</mark>`); return h; };

    function renderMatrix() {
      const M = {}, tot = {}; current.forEach(x => { const w = x.r['Exchange/Wallet Name'] || '(none)'; (M[w] = M[w] || {})[x.g] = (M[w][x.g] || 0) + 1; tot[x.g] = (tot[x.g] || 0) + 1; });
      const chainOf = w => (wallets.find(x => x.wallet === w) || data.find(x => x.r['Exchange/Wallet Name'] === w)?.r || {}).chain || (data.find(x => x.r['Exchange/Wallet Name'] === w)?.r.Chain) || '';
      const cell = (w, g, n) => `<td class="c${n ? '' : ' z'}${g === 'Spam' && n ? ' spam' : ''}${F.wal.value === w && F.grp.value === g ? ' on' : ''}" data-w="${esc(w)}" data-g="${esc(g)}">${n.toLocaleString()}</td>`;
      const ws = Object.keys(M).sort();
      q('mat').innerHTML = `<thead><tr><th>Exchange/Wallet Name</th><th>Chain</th>${G.map(g => `<th>${esc(g)}</th>`).join('')}<th>Total</th></tr></thead><tbody>` +
        (ws.length ? ws.map(w => `<tr><td>${esc(w)}</td><td>${esc(chainOf(w))}</td>${G.map(g => cell(w, g, (M[w] || {})[g] || 0)).join('')}<td class="c" data-w="${esc(w)}" data-g=""><b>${Object.values(M[w]).reduce((a, b) => a + b, 0).toLocaleString()}</b></td></tr>`).join('') : '') +
        `<tr class="tot"><td>TOTAL</td><td></td>${G.map(g => cell('', g, tot[g] || 0)).join('')}<td>${current.length.toLocaleString()}</td></tr></tbody>`;
    }

    function renderRows() {
      const words = F.q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const show = current.slice(0, shown);
      let band = 0, prev = null;
      q('tbody').innerHTML = show.length ? show.map(({r, h}) => { if (dupOnly && h !== prev) { band ^= 1; prev = h; } const k = kindOf(r); return `<tr class="k-${k}${r.Category === 'Scam/Spam' ? ' spam' : ''}${dupOnly && band ? ' band' : ''}">` + cols.map(c => {
        const v = r[c];
        if (c === 'Type') return `<td><span class="txv-pill ${k}">${hl(v, words)}</span></td>`;
        if (c === 'Buy Amount' || c === 'Buy Currency' || c === 'Sell Amount' || c === 'Sell Currency') {
          const cls = c.startsWith('Buy') ? 'rx' : 'tx', num = typeof v === 'number';
          return `<td class="${cls}${num ? ' num' : ''}">${num ? fmtNum(v) : hl(v, words)}</td>`;
        }
        if (c === 'Explorer Link') return `<td>${v ? `<a href="${esc(v)}" target="_blank" rel="noopener">open</a>` : ''}</td>`;
        if (c === 'Transaction Hash' || c === 'Liquidity Pool Address' || c === 'Wallet Address') {
          return `<td class="mono" data-copy="${esc(v)}">${hl(v, words)}${c === 'Transaction Hash' && dupOnly && v ? ` <span class="txv-badge">×${hashN[String(v).trim().toLowerCase()]}</span>` : ''}</td>`;
        }
        if (typeof v === 'number') return `<td class="num">${fmtNum(v)}</td>`;
        return c === 'Comments' ? `<td class="cm">${hl(v, words)}</td>` : `<td>${hl(v, words)}</td>`;
      }).join('') + '</tr>'; }).join('') : `<tr><td colspan="${cols.length}" class="txv-empty">No matching transactions. Try fewer words, or clear a box or a column filter.</td></tr>`;
      const more = current.length - show.length;
      q('more').hidden = more <= 0; q('more').textContent = `Show ${Math.min(more, PAGE * 5).toLocaleString()} more`;
      q('more-note').textContent = more > 0 ? `Showing ${show.length.toLocaleString()} of ${current.length.toLocaleString()} rows; more load as you scroll the table. Downloads always include all of them.` : (current.length > 12 ? 'Click a comment to see all of it.' : '');
    }

    function update() {
      current = filter(); shown = PAGE;
      const any = dupOnly || colF.size > 0 || Object.values(F).some(el => el.value);
      q('count').innerHTML = any ? `${current.length.toLocaleString()} matching <small>of ${data.length.toLocaleString()} transactions</small>` : `${data.length.toLocaleString()} transactions <small>— type or pick something to narrow them down</small>`;
      const btn = back.querySelector('[data-dl="some"]'); btn.disabled = !current.length || !(any || sortBy); btn.textContent = `Download these results (${current.length.toLocaleString()})`;
      q('clear').hidden = !(any || sortBy); syncHeads();
      renderMatrix(); renderRows(); q('tblwrap').scrollTop = 0;
    }

    function syncHeads() {
      back.querySelectorAll('.txv-fb').forEach(b => {
        const c = cols[+b.dataset.f], f = colF.has(c), s = sortBy?.col === c ? sortBy.dir : 0;
        b.classList.toggle('on', f || !!s);
        b.innerHTML = f ? ICON_FUNNEL : s ? (s > 0 ? '↑' : '↓') : ICON_DOWN;
        b.title = [f ? `Filtered: ${colF.get(c).size.toLocaleString()} value${colF.get(c).size === 1 ? '' : 's'} kept` : '', s ? `Sorted ${s > 0 ? 'ascending' : 'descending'}` : ''].filter(Boolean).join(' · ') || 'Sort and filter';
        b.closest('th').setAttribute('aria-sort', s ? (s > 0 ? 'ascending' : 'descending') : 'none');
      });
    }
    back.querySelectorAll('.txv-fb').forEach(b => b.onclick = e => {
      e.stopPropagation();
      if (b.getAttribute('aria-expanded') === 'true' && document.querySelector('.txv-cf')) { document.dispatchEvent(new MouseEvent('mousedown')); return; }
      const c = cols[+b.dataset.f], found = new Map(); let nums = 0, texts = 0;
      filter(c).forEach(x => { // only values left by the other filters, like Excel
        const k = cfKey(x, c), v = x.r[c], it = found.get(k);
        if (it) it.n++; else found.set(k, {k, label: cfLabel(k, c), n: 1, v: c === 'Date' || c === 'Explorer Link' ? k : sortVal(x, c)});
        if (k !== '') typeof v === 'number' ? nums++ : texts++;
      });
      const items = [...found.values()].sort((a, b) => a.k === '' || b.k === '' ? (a.k === '') - (b.k === '') : c === 'Date' ? cmpVal(b.v, a.v) : cmpVal(a.v, b.v));
      openColFilter(b, {col: c, kind: c === 'Date' ? 'date' : nums > texts ? 'num' : 'text', items, sel: colF.get(c) || null, sort: sortBy?.col === c ? sortBy.dir : 0,
        onSort: dir => { sortBy = {col: c, dir}; update(); },
        onApply: keep => { keep ? colF.set(c, keep) : colF.delete(c); update(); }});
    });
    q('tblwrap').addEventListener('scroll', () => document.querySelector('.txv-cf') && document.dispatchEvent(new MouseEvent('mousedown')));
    let timer; F.q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(update, 80); });
    ['type', 'cat', 'wal', 'chain', 'grp', 'ex'].forEach(k => F[k].addEventListener('change', update));
    let curTimer; F.cur.addEventListener('input', () => { clearTimeout(curTimer); curTimer = setTimeout(update, 120); });
    const years = days.map(x => +x.slice(0, 4)), nowY = new Date().getFullYear();
    let dtTimer;
    const showPick = k => openPicker(F[k], F[k].parentElement, {end: k === 'to', minYear: years[0] || nowY, maxYear: years[years.length - 1] || nowY,
      fallback: days.length ? (k === 'to' ? days[days.length - 1] + ' 23:59:59' : days[0] + ' 00:00:00') : '', onChange: () => { clearTimeout(dtTimer); dtTimer = setTimeout(update, 60); }});
    ['from', 'to'].forEach(k => {
      F[k].addEventListener('input', () => { clearTimeout(dtTimer); dtTimer = setTimeout(update, 250); });
      F[k].addEventListener('keydown', e => { if (e.key === 'ArrowDown' || (e.key === 'Enter' && !F[k].value)) { e.preventDefault(); showPick(k); } });
    });
    back.querySelectorAll('.txv-cal').forEach(b => b.onclick = () => document.querySelector('.txv-pick') ? document.querySelector('.txv-pick').remove() : showPick(b.dataset.for));
    q('body').addEventListener('scroll', () => document.querySelector('.txv-pick')?.remove());
    const setDup = on => { dupOnly = on; q('dup').setAttribute('aria-pressed', on); q('dup').classList.toggle('on', on); q('dupnote').hidden = !on; };
    q('dup').onclick = () => { setDup(!dupOnly); update(); };
    q('clear').onclick = () => { Object.values(F).forEach(el => el.value = ''); colF.clear(); sortBy = null; setDup(false); update(); F.q.focus(); };
    const setTot = open => { q('matwrap').hidden = !open; q('tottoggle').textContent = open ? 'Hide' : 'Show'; q('tottoggle').setAttribute('aria-expanded', open); try { localStorage.setItem('cls_totals', open ? '1' : '0'); } catch {} };
    q('tottoggle').onclick = () => setTot(q('matwrap').hidden);
    try { if (localStorage.getItem('cls_totals') === '0') setTot(false); } catch {}
    const loadMore = () => { if (shown >= current.length) return; const w = q('tblwrap'), top = w.scrollTop; shown += PAGE * 5; renderRows(); w.scrollTop = top; };
    q('more').onclick = loadMore;
    q('tblwrap').addEventListener('scroll', () => { const w = q('tblwrap'); if (w.scrollTop + w.clientHeight > w.scrollHeight - 400) loadMore(); });
    const setWrap = on => { q('tblwrap').classList.toggle('wrapcm', on); const b = q('eye'); if (!b) return; b.setAttribute('aria-pressed', on); b.querySelector('span').textContent = on ? 'Hide' : 'Show all'; b.title = on ? 'Show comments on one line' : 'Show all comments in full'; try { localStorage.setItem('cls_wrapcm', on ? '1' : '0'); } catch {} };
    if (q('eye')) { q('eye').onclick = e => { e.stopPropagation(); setWrap(!q('tblwrap').classList.contains('wrapcm')); }; try { if (localStorage.getItem('cls_wrapcm') === '1') setWrap(true); } catch {} }
    q('tbody').addEventListener('click', e => { const td = e.target.closest('td.cm'); if (td && !getSelection().toString()) td.classList.toggle('open'); });

    /* Excel-style columns (drag a header edge, double-click to fit) and hover tooltips for cut-off cells */
    const rz = resizableCols(q('tblwrap'), cols); cellTips(q('tblwrap'));
    q('rzreset').onclick = rz.reset;
    q('mat').addEventListener('click', e => {
      const td = e.target.closest('td.c'); if (!td) return;
      const same = F.wal.value === td.dataset.w && F.grp.value === td.dataset.g;
      F.wal.value = same ? '' : td.dataset.w; F.grp.value = same ? '' : td.dataset.g; update();
    });
    back.querySelectorAll('[data-dl]').forEach(b => b.onclick = async () => {
      const all = b.dataset.dl === 'all', old = b.textContent; b.disabled = true; b.textContent = 'Preparing…';
      try { await download(all ? rows : current.map(x => x.r), cols, wallets, all ? '' : 'search'); }
      catch (e) { alert('Excel download failed: ' + e.message); }
      b.textContent = old; b.disabled = false; if (!all) update();
    });
    const close = closeHandlers(back, closable);
    wireUpload(back, closable, null, {rows: rows.map(r => { const o = {}; cols.forEach(c => o[c] = r[c]); return o; }), cols, wallets, sources});
    q('incl').onchange = () => { try { localStorage.setItem('cls_inclfetch', q('incl').checked ? '1' : '0'); } catch {} };
    if (notice) { const n = document.createElement('p'); n.className = 'txv-hint txv-notice'; n.setAttribute('role', 'status'); n.textContent = notice; q('body').prepend(n); }
    if (window.mountThemeSwitch) mountThemeSwitch(back.querySelector('.txv-theme'));
    update(); F.q.focus();
    return {close, element: back};
  }

  // Light / Dark / Auto switch: sets <html data-theme>, remembered in this browser
  function mountThemeSwitch(el) {
    if (!el) return;
    const cur = () => document.documentElement.dataset.theme || 'light';
    const opts = [['light', '☀ Light'], ['dark', '☾ Dark'], ['auto', 'Auto']];
    el.innerHTML = opts.map(([v, t]) => `<button type="button" data-theme-set="${v}" title="${v === 'auto' ? 'Follow the computer setting' : t.slice(2) + ' colours'}">${t}</button>`).join('');
    const sync = () => el.querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', b.dataset.themeSet === cur()));
    el.onclick = e => { const b = e.target.closest('[data-theme-set]'); if (!b) return; document.documentElement.dataset.theme = b.dataset.themeSet; try { localStorage.setItem('cls_theme', b.dataset.themeSet); } catch {} document.dispatchEvent(new Event('cls-theme')); };
    document.addEventListener('cls-theme', sync);
    sync();
  }
  window.mountThemeSwitch = mountThemeSwitch;

  // Click a hash / address cell → copy exactly that one value (plain text, so Excel pastes one cell).
  function copyValue(text, near) {
    text = String(text || '').trim(); if (!text) return;
    const done = ok => {
      let t = document.getElementById('cls-copied');
      if (!t) { t = document.createElement('div'); t.id = 'cls-copied'; t.setAttribute('role', 'status'); t.style.cssText = 'position:fixed;z-index:2000;padding:6px 10px;border-radius:7px;font:600 12px system-ui,sans-serif;background:#17202b;color:#fff;box-shadow:0 4px 14px rgba(0,0,0,.25);pointer-events:none;transition:opacity .2s'; document.body.appendChild(t); }
      t.textContent = ok ? 'Copied: ' + (text.length > 22 ? text.slice(0, 10) + '…' + text.slice(-8) : text) : 'Press Cmd/Ctrl+C to copy';
      const r = near?.getBoundingClientRect?.() || {left: innerWidth / 2, top: 20, bottom: 40};
      t.style.left = Math.max(8, Math.min(r.left, innerWidth - 260)) + 'px'; t.style.top = (r.bottom + 6 > innerHeight - 40 ? r.top - 34 : r.bottom + 6) + 'px'; t.style.opacity = '1';
      clearTimeout(t._h); t._h = setTimeout(() => { t.style.opacity = '0'; }, 1400);
    };
    const fallback = () => { const ta = document.createElement('textarea'); ta.value = text; ta.style.cssText = 'position:fixed;opacity:0'; document.body.appendChild(ta); ta.select(); let ok = false; try { ok = document.execCommand('copy'); } catch {} ta.remove(); done(ok); };
    if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(() => done(true), fallback); else fallback();
  }
  // one delegated handler for every table with data-copy cells (viewer + classifier results)
  document.addEventListener('click', e => {
    const td = e.target.closest('td[data-copy]'); if (!td) return;
    const sel = getSelection(); if (sel && !sel.isCollapsed && sel.toString().trim()) return; // user is selecting text on purpose
    copyValue(td.dataset.copy, td);
  });
  window.copyValue = copyValue;
  window.openTxViewer = openTxViewer;
  window.readClassifierExcel = readClassifierExcel;
  window.fixClassifierDates = fixDates;
  window.downloadClassifierRows = download;
})();
