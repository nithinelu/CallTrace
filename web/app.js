/* Copyright (c) 2026 Nithin Eluvathingal. MIT License - see LICENSE.
   CallTrace UI - ladder diagram, issues, audio. Works inside the pywebview app (window.pywebview.api)
   and as an exported standalone report (window.CALLTRACE_DATA). */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SEV = { critical: 0, warning: 1, info: 2, ok: 3 };
const KINDS = [["all", "All"], ["call", "Calls"], ["problem", "Problems"], ["register", "REGISTER"], ["options", "OPTIONS"], ["other", "Other"]];
const CALL_COLORS = ["#3b5bdb", "#0b8a8a", "#ae3ec9", "#e8590c", "#2b8a3e", "#c2255c", "#5f3dc4", "#1971c2"];

const S = {
  data: null, sel: [], kind: "all", q: "", tab: "ladder", withRelated: true, msg: null, stream: null,
  showRtp: true, showRetrans: true, timeScale: false, issueScope: "sel", sevOn: { critical: true, warning: true, info: true },
  report: false,
};

const VERSION = "1.1";
const LICENSE_TEXT = `MIT License

Copyright (c) 2026 Nithin Eluvathingal

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`;

const api = () => (window.pywebview && window.pywebview.api) || null;

/* ------------------------------------------------------------------ formatting */
function fmtTime(ts, withDate) {
  const d = S.data;
  if (!d) return "";
  if (d.summary.time_only) {
    const s = ((ts % 86400) + 86400) % 86400;
    const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), sec = s % 60;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${sec.toFixed(3).padStart(6, "0")}`;
  }
  const dt = new Date(ts * 1000);
  const p = (n, l = 2) => String(n).padStart(l, "0");
  const t = `${p(dt.getHours())}:${p(dt.getMinutes())}:${p(dt.getSeconds())}.${p(dt.getMilliseconds(), 3)}`;
  return withDate ? `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())} ${t}` : t;
}
const fmtDur = s => s == null ? "–" : s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
const fmtMs = ms => ms == null ? "–" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`;
const shortUA = ua => (ua || "").replace(/\s*\(.*?\)/g, "").slice(0, 30);

function msgColor(m) {
  if (m.req) return "var(--req)";
  if (m.status < 200) return "var(--prov)";
  if (m.status < 300) return "var(--ok)";
  if (m.status < 400) return "var(--redir)";
  return "var(--err)";
}

/* ------------------------------------------------------------------ data helpers */
function issuesFor(filterSel) {
  const d = S.data;
  if (!d) return [];
  if (!filterSel || !S.sel.length) return d.issues;
  const cs = new Set(selectedCalls());
  const ss = new Set(selectedStreams().map(s => s.id));
  return d.issues.filter(i => i.gw != null || (i.call != null && cs.has(i.call)) || i.streams.some(s => ss.has(s))
    || (i.call == null && i.msgs.some(m => cs.has(S.msgCall[m]))));
}

function selectedCalls() {
  const d = S.data;
  const out = new Set();
  for (const id of S.sel) {
    out.add(id);
    if (S.withRelated && d.calls[id].related) d.calls[id].related.forEach(r => out.add(r));
  }
  return [...out].sort((a, b) => a - b);
}

function selectedStreams() {
  const d = S.data;
  const cs = new Set(selectedCalls());
  if (!S.sel.length) return d.streams;
  return d.streams.filter(s => s.call != null && cs.has(s.call));
}

function callMatches(c) {
  const d = S.data;
  if (S.kind === "problem" && !(c.worst === "critical" || c.worst === "warning")) return false;
  if (S.kind === "other" && !["subscribe", "message", "other"].includes(c.kind)) return false;
  if (!["all", "problem", "other"].includes(S.kind) && c.kind !== S.kind) return false;
  if (S.q) {
    const q = S.q.toLowerCase();
    const hay = [c.from, c.to, c.call_id, c.caller, c.callee, c.state, c.from_display, c.ruri].join(" ").toLowerCase();
    if (!hay.includes(q)) {
      // search inside raw messages of the dialog as a fallback
      if (!c.msgs.some(i => d.messages[i].raw.toLowerCase().includes(q))) return false;
    }
  }
  return true;
}

/* ------------------------------------------------------------------ load */
function load(data) {
  S.data = data;
  S.msgCall = {};
  data.calls.forEach(c => c.msgs.forEach(i => S.msgCall[i] = c.id));
  S.sel = [];
  S.msg = null;
  $("#welcome").classList.add("hidden");
  const srcs = data.sources.map(s => s.name).join(", ");
  $("#srcInfo").textContent = `${srcs}${data.summary.start_text ? " · " + data.summary.start_text : ""}`;
  $("#srcInfo").title = srcs;
  $("#genInfo").textContent = S.report ? `Report generated ${data.generated}` : `Analysed ${data.generated}`;
  // pick the first problematic call by default
  const calls = data.calls.filter(c => c.kind === "call");
  const first = calls.find(c => c.worst === "critical") || calls[0] || data.calls[0];
  if (first) S.sel = [first.id];
  const h = new URLSearchParams(location.hash.slice(1));  // deep link: #tab=audio&call=3
  const gw = data.gateway || [];
  S.tab = !data.messages.length && gw.length ? "gateway" : "ladder";
  if (h.get("tab")) S.tab = h.get("tab");
  if (h.get("call") && data.calls[+h.get("call")]) S.sel = [+h.get("call")];
  if (h.get("theme")) document.documentElement.dataset.theme = h.get("theme");
  renderAll();
}

function renderAll() {
  renderSummary();
  renderKinds();
  renderList();
  renderTab();
}

/* ------------------------------------------------------------------ summary */
function renderSummary() {
  const s = S.data.summary;
  const ic = s.issues;
  const mos = s.mos_avg == null ? "–" : s.mos_avg.toFixed(2);
  const mosCls = s.mos_min == null ? "" : s.mos_min < 3.1 ? "crit" : s.mos_min < 3.6 ? "warn" : "good";
  $("#summary").innerHTML = `
    <div class="card"><div class="k">Calls</div><div class="v">${s.calls || s.gateway || 0}</div><div class="s">${s.calls || !s.gateway ? `${s.answered} answered · ${s.failed} failed` : "from CCAPI debugs"}</div></div>
    <div class="card"><div class="k">Dialogs / messages</div><div class="v">${s.dialogs}</div><div class="s">${s.messages} SIP messages</div></div>
    <div class="card ${ic.critical ? "crit" : ic.warning ? "warn" : "good"}"><div class="k">Issues</div>
      <div class="sevrow"><b class="c">${ic.critical}</b><span>critical</span><b class="w">${ic.warning}</b><span>warning</span><b class="i">${ic.info}</b><span>info</span></div></div>
    <div class="card"><div class="k">RTP streams</div><div class="v">${s.streams}</div><div class="s">${s.has_pcap ? (s.streams ? "audio analysed" : "no RTP in capture") : "text log: no media"}</div></div>
    <div class="card ${mosCls}"><div class="k">MOS avg / min (est.)</div><div class="v">${mos}</div><div class="s">min ${s.mos_min == null ? "–" : s.mos_min.toFixed(2)}</div></div>
    <div class="card"><div class="k">Trace span</div><div class="v">${fmtDur(s.end - s.start)}</div><div class="s">${fmtTime(s.start)} → ${fmtTime(s.end)}</div></div>`;
}

function renderKinds() {
  const d = S.data;
  const count = k => d.calls.filter(c => k === "all" || (k === "problem" ? ["critical", "warning"].includes(c.worst) : k === "other" ? ["subscribe", "message", "other"].includes(c.kind) : c.kind === k)).length;
  $("#kindFilter").innerHTML = KINDS.map(([k, l]) => {
    const n = count(k);
    return n || k === "all" ? `<span class="chip ${S.kind === k ? "on" : ""}" data-k="${k}">${l} ${n}</span>` : "";
  }).join("");
  $$("#kindFilter .chip").forEach(el => el.onclick = () => { S.kind = el.dataset.k; renderKinds(); renderList(); });
}

/* ------------------------------------------------------------------ call list */
function renderList() {
  const d = S.data;
  const rel = new Set(selectedCalls());
  const items = d.calls.filter(callMatches);
  const head = `<div class="listhead"><span>${items.length} dialog${items.length === 1 ? "" : "s"}</span>
    <span><a id="selAll">select all shown</a> · <a id="selNone">clear</a></span></div>`;
  $("#callList").innerHTML = head + items.map(c => {
    const iss = c.issues.map(i => d.issues[i]);
    const nC = iss.filter(i => i.severity === "critical").length, nW = iss.filter(i => i.severity === "warning").length;
    const on = S.sel.includes(c.id);
    const label = c.kind === "call" ? `${esc(c.from_display ? c.from_display + " " : "")}${esc(c.from)} → ${esc(c.to)}`
      : c.kind === "register" ? `REGISTER ${esc(c.from)}` : `${esc(c.method)} ${esc(c.caller)} → ${esc(c.callee)}`;
    return `<div class="citem ${on ? "on" : ""} ${!on && rel.has(c.id) ? "rel" : ""}" data-id="${c.id}">
      <div class="l1"><span class="dot ${c.worst}"></span><span class="num" title="${esc(c.call_id)}">${label}</span>
        <span class="tag kind">${esc(c.kind)}</span></div>
      <div class="l2"><span>${fmtTime(c.start)}</span><span class="st">${esc(c.state)}</span>${c.duration != null ? `<span>${fmtDur(c.duration)}</span>` : ""}</div>
      <div class="tags">${nC ? `<span class="tag critical">${nC} critical</span>` : ""}${nW ? `<span class="tag warning">${nW} warning</span>` : ""}
        ${c.codec ? `<span class="tag">${esc(c.codec)}</span>` : ""}${c.streams.length ? `<span class="tag">${c.streams.length} RTP</span>` : ""}
        ${c.related ? `<span class="tag" title="Related legs (same number / Session-ID)">⛓ ${c.related.length} legs</span>` : ""}
        <span class="tag">${esc(c.caller)} → ${esc(c.callee)}</span></div>
    </div>`;
  }).join("");
  $$(".citem").forEach(el => el.onclick = e => {
    const id = +el.dataset.id;
    if (e.ctrlKey || e.metaKey) {
      S.sel = S.sel.includes(id) ? S.sel.filter(x => x !== id) : [...S.sel, id];
    } else S.sel = [id];
    S.msg = null;
    renderList();
    renderTab();
  });
  $("#selAll").onclick = () => { S.sel = items.map(c => c.id); S.msg = null; renderList(); renderTab(); };
  $("#selNone").onclick = () => { S.sel = []; S.msg = null; renderList(); renderTab(); };
}

/* ------------------------------------------------------------------ tabs */
function renderTab() {
  $$("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === S.tab));
  $$(".pane").forEach(p => p.classList.toggle("on", p.id === "pane-" + S.tab));
  const iss = issuesFor(S.issueScope === "sel");
  const nc = iss.filter(i => i.severity === "critical").length, nw = iss.filter(i => i.severity === "warning").length;
  const b = $("#issueCount");
  b.textContent = nc || nw || "";
  b.className = "badge " + (nc ? "" : nw ? "warning" : "");
  const sts = selectedStreams();
  const ab = $("#audioCount");
  const bad = sts.filter(s => s.issues.length).length;
  ab.textContent = sts.length ? (bad ? `${bad}/${sts.length}` : sts.length) : "";
  ab.className = "badge " + (bad ? "warning" : "ok");
  const gw = S.data.gateway || [];
  const gwBad = gw.filter(g => g.worst === "critical" || g.worst === "warning").length;
  $("#gwCount").textContent = gw.length ? (gwBad ? `${gwBad}/${gw.length}` : gw.length) : "";
  $("#gwCount").className = "badge " + (gwBad ? "warning" : "ok");
  const cs = selectedCalls();
  $("#selInfo").textContent = S.sel.length ? `${cs.length} dialog${cs.length > 1 ? "s" : ""} selected${S.sel.length === 1 ? " · Call-ID " + S.data.calls[S.sel[0]].call_id : ""}` : "Nothing selected – showing everything";
  if (S.tab === "ladder") renderLadder();
  else if (S.tab === "issues") renderIssues();
  else if (S.tab === "audio") renderAudio();
  else if (S.tab === "gateway") renderGateway();
  else renderMessages();
}

/* ------------------------------------------------------------------ ladder */
function ladderItems() {
  const d = S.data;
  const cs = S.sel.length ? selectedCalls() : d.calls.map(c => c.id);
  const msgIdx = new Set();
  cs.forEach(c => d.calls[c].msgs.forEach(i => msgIdx.add(i)));
  const items = [];
  [...msgIdx].sort((a, b) => a - b).forEach(i => {
    const m = d.messages[i];
    if (!S.showRetrans && m.retrans) return;
    items.push({ type: "msg", ts: m.ts, m });
  });
  if (S.showRtp) {
    const csSet = new Set(cs);
    d.streams.filter(s => s.call != null ? csSet.has(s.call) : !S.sel.length).forEach(s => items.push({ type: "rtp", ts: s.start, s }));
    d.issues.filter(i => i.ghost && csSet.has(i.call)).forEach(i => items.push({ type: "ghost", ts: i.ghost.ts, i }));
  }
  items.sort((a, b) => a.ts - b.ts || (a.type === "msg" ? a.m.idx : 1e9) - (b.type === "msg" ? b.m.idx : 1e9));
  return { items, calls: cs };
}

function renderLadder() {
  const d = S.data;
  const { items, calls } = ladderItems();
  const body = $("#ladderBody"), head = $("#ladderHead");
  if (!items.length) {
    body.innerHTML = `<div class="empty">No messages for this selection.</div>`;
    head.innerHTML = "";
    return;
  }
  // columns in order of appearance
  const cols = [];
  const colOf = {};
  const addCol = ip => { if (!(ip in colOf)) { colOf[ip] = cols.length; cols.push(ip); } };
  items.forEach(it => {
    if (it.type === "msg") { addCol(it.m.src); addCol(it.m.dst); }
  });
  items.forEach(it => {
    if (it.type === "rtp") { addCol(it.s.src); addCol(it.s.dst); }
    if (it.type === "ghost") { addCol(it.i.ghost.from); addCol(it.i.ghost.to); }
  });
  // issue map
  const visIssues = issuesFor(true);
  const msgIss = {}, strIss = {};
  visIssues.forEach(i => {
    i.msgs.forEach(m => (msgIss[m] = msgIss[m] || []).push(i));
    i.streams.forEach(s => (strIss[s] = strIss[s] || []).push(i));
  });
  const worst = arr => arr && arr.length ? arr.reduce((a, b) => SEV[a.severity] <= SEV[b.severity] ? a : b).severity : null;

  const TW = 128, CW = Math.max(190, Math.min(260, 1100 / Math.max(cols.length, 1))), RH = 34, HEAD = 54;
  const W = TW + cols.length * CW + 20;
  const x = i => TW + i * CW + CW / 2;
  const callIdx = {};
  calls.forEach((c, i) => callIdx[c] = i);
  const multi = calls.length > 1;

  // rows with optional gap rows
  const rows = [];
  let prevTs = null;
  items.forEach(it => {
    if (prevTs != null) {
      const gap = it.ts - prevTs;
      if (gap > 3 || (S.timeScale && gap > 0.5)) rows.push({ type: "gap", gap, h: S.timeScale ? Math.min(160, 18 + Math.log2(1 + gap) * 16) : 20 });
    }
    rows.push(it);
    prevTs = it.ts;
  });
  let y = 8;
  rows.forEach(r => { r.y = y; y += r.type === "gap" ? r.h : RH; });
  const H = y + 16;

  // header
  head.innerHTML = `<svg width="${W}" height="${HEAD}">${cols.map((ip, i) => {
    const ep = d.endpoints[ip] || {};
    const ua = shortUA(ep.ua);
    return `<g class="colhead"><rect x="${x(i) - CW / 2 + 8}" y="6" width="${CW - 16}" height="${HEAD - 12}" rx="8"></rect>
      <text class="ip" x="${x(i)}" y="${ua ? 25 : 32}" text-anchor="middle">${esc(ip)}${ep.private ? "" : ep.ip ? " 🌐" : ""}</text>
      ${ua ? `<text class="ua" x="${x(i)}" y="40" text-anchor="middle">${esc(ua)}</text>` : `<text class="ua" x="${x(i)}" y="44" text-anchor="middle">${ep.ip ? "" : "media"}</text>`}
      <title>${esc(ip)}\n${esc(ep.ua || "")}${ep.ports ? "\nports: " + ep.ports.join(", ") : ""}</title></g>`;
  }).join("")}<text x="10" y="32" font-size="11" fill="var(--muted)">time  (+delta)</text></svg>`;

  // body
  let svg = `<svg width="${W}" height="${H}" id="ladderSvg"><defs>
    ${["req", "ok", "prov", "err", "redir", "rtp", "crit"].map(k => `<marker id="ah-${k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="var(--${k === "crit" ? "crit" : k})"/></marker>`).join("")}
    </defs>`;
  cols.forEach((ip, i) => svg += `<line class="lifeline" x1="${x(i)}" y1="0" x2="${x(i)}" y2="${H}"/>`);
  let lastTs = null;
  rows.forEach((r, ri) => {
    if (r.type === "gap") {
      svg += `<g class="gaprow"><line x1="${TW}" x2="${W}" y1="${r.y + r.h / 2}" y2="${r.y + r.h / 2}"/><text x="${TW + 6}" y="${r.y + r.h / 2 - 3}">… ${fmtDur(r.gap)} …</text></g>`;
      return;
    }
    const yy = r.y + RH / 2 + 5;
    const delta = lastTs == null ? "" : `+${(r.ts - lastTs).toFixed(3)}`;
    lastTs = r.ts;
    let a, b, color, marker, label, sub = "", cls = "row", iss = null, dash = "", width = 1.6, data = "";
    if (r.type === "msg") {
      const m = r.m;
      a = colOf[m.src]; b = colOf[m.dst];
      color = msgColor(m);
      marker = m.req ? "req" : m.status < 200 ? "prov" : m.status < 300 ? "ok" : m.status < 400 ? "redir" : "err";
      label = m.label.length > 34 ? m.label.slice(0, 33) + "…" : m.label;
      if (m.has_sdp) label += "  ▣SDP";
      if (m.retrans) { label += `  ↻${m.retrans}`; dash = "6 4"; cls += " retrans"; }
      sub = m.has_sdp ? m.sdp_summary : (m.req ? "" : m.cseq);
      iss = msgIss[m.idx];
      data = `data-m="${m.idx}"`;
      if (S.msg === m.idx) cls += " sel";
    } else if (r.type === "rtp") {
      const s = r.s;
      a = colOf[s.src]; b = colOf[s.dst];
      color = "var(--rtp)"; marker = "rtp"; width = 4; dash = "10 5";
      label = `RTP ${s.codec} · ${s.packets} pkts · ${fmtDur(s.duration)}`;
      sub = `loss ${s.loss_pct}% · jitter ${s.jitter_mean}/${s.jitter_max} ms · MOS ${s.mos}${s.digits.length ? " · DTMF " + s.digits.map(x => x.digit).join("") : ""}`;
      iss = strIss[s.id];
      data = `data-s="${s.id}"`;
      if (S.stream === s.id) cls += " sel";
    } else {
      const g = r.i.ghost;
      a = colOf[g.from]; b = colOf[g.to];
      color = "var(--crit)"; marker = "crit"; width = 3; dash = "3 5";
      label = `✕ ${g.label}`;
      sub = r.i.title;
      iss = [r.i];
      data = `data-i="${r.i.id}"`;
    }
    const w = worst(iss);
    if (w && w !== "info") cls += " iss-" + w;
    if (r.type === "ghost") cls += " iss-critical";
    const x1 = x(a), x2 = x(b);
    const dir = x2 >= x1 ? 1 : -1;
    const mid = (x1 + x2) / 2;
    svg += `<g class="${cls}" ${data}><rect class="hit" x="0" y="${r.y}" width="${W}" height="${RH}"></rect>`;
    if (multi && r.type === "msg") {
      const cidx = callIdx[S.msgCall[r.m.idx]] ?? 0;
      svg += `<rect class="callbar" x="0" y="${r.y + 3}" width="4" height="${RH - 6}" fill="${CALL_COLORS[cidx % CALL_COLORS.length]}"></rect>`;
    }
    svg += `<text class="t" x="10" y="${yy - 2}">${fmtTime(r.ts)}</text><text class="t" x="10" y="${yy + 10}" opacity=".7">${delta}</text>`;
    if (a === b) {
      svg += `<path d="M${x1},${yy - 6} h28 v12 h-28" fill="none" stroke="${color}" stroke-width="${width}" marker-end="url(#ah-${marker})"/>`;
      svg += `<text class="lbl" x="${x1 + 34}" y="${yy}" fill="${color}">${esc(label)}</text>`;
    } else {
      svg += `<line x1="${x1}" y1="${yy}" x2="${x2 - dir * 2}" y2="${yy}" stroke="${color}" stroke-width="${width}" ${dash ? `stroke-dasharray="${dash}"` : ""} marker-end="url(#ah-${marker})"/>`;
      svg += `<text class="lbl" x="${mid}" y="${yy - 5}" text-anchor="middle" fill="${color}">${esc(label)}</text>`;
      if (sub) svg += `<text class="sub" x="${mid}" y="${yy + 12}" text-anchor="middle">${esc(sub.length > 60 ? sub.slice(0, 59) + "…" : sub)}</text>`;
    }
    if (w) {
      const mx = a === b ? x1 + 22 : mid - Math.min(Math.abs(x2 - x1) / 2 - 14, label.length * 3.4 + 14), col = w === "critical" ? "var(--crit)" : w === "warning" ? "var(--warn)" : "var(--info)";
      svg += `<g class="mark"><circle cx="${mx}" cy="${yy - 9}" r="7.5" fill="${col}"></circle><text x="${mx}" y="${yy - 5.5}" text-anchor="middle">!</text></g>`;
    }
    svg += `</g>`;
  });
  svg += `</svg>`;
  body.innerHTML = svg;
  body.onscroll = () => { head.scrollLeft = body.scrollLeft; };

  // interactions
  const tip = $("#tip");
  $$("#ladderSvg .row").forEach(g => {
    g.onclick = () => {
      if (g.dataset.m != null) { S.msg = +g.dataset.m; S.stream = null; showMsg(S.msg); }
      else if (g.dataset.s != null) { S.stream = +g.dataset.s; S.msg = null; showStream(S.stream); }
      else if (g.dataset.i != null) { showIssueDetail(+g.dataset.i); }
      $$("#ladderSvg .row.sel").forEach(x => x.classList.remove("sel"));
      g.classList.add("sel");
    };
    g.onmousemove = e => {
      let t = "";
      if (g.dataset.m != null) {
        const m = d.messages[+g.dataset.m];
        t = `${m.label}\n${m.src}:${m.sport} → ${m.dst}:${m.dport} (${m.transport}${m.size ? ", " + m.size + " bytes" : ""})\nCSeq: ${m.cseq}${m.sdp_summary ? "\nSDP: " + m.sdp_summary : ""}`;
        (msgIss[m.idx] || []).forEach(i => t += `\n⚠ ${i.title}`);
      } else if (g.dataset.s != null) {
        const s = d.streams[+g.dataset.s];
        t = `RTP ${s.src}:${s.sport} → ${s.dst}:${s.dport}\nSSRC ${s.ssrc} · ${s.codec} · ${s.packets} pkts\nloss ${s.lost} (${s.loss_pct}%) · max gap ${s.delta_max} ms · MOS ${s.mos}`;
        (strIss[s.id] || []).forEach(i => t += `\n⚠ ${i.title}`);
      } else if (g.dataset.i != null) t = d.issues[+g.dataset.i].title;
      tip.textContent = t;
      tip.classList.remove("hidden");
      tip.style.left = Math.min(e.clientX + 14, innerWidth - 440) + "px";
      tip.style.top = (e.clientY + 14) + "px";
    };
    g.onmouseleave = () => tip.classList.add("hidden");
  });
  if (S.msg != null && d.messages[S.msg]) showMsg(S.msg);
  else if (S.stream != null) showStream(S.stream);
  else {
    // show issues of the selection in the side panel
    const iss = visIssues.filter(i => i.severity !== "info").slice(0, 8);
    $("#detail").innerHTML = iss.length
      ? `<h4>Issues in this selection</h4>${iss.map(miniIssue).join("")}<div class="detail-empty">Click an arrow for the full message.</div>`
      : `<div class="detail-empty">${S.sel.length ? "✔ No problems detected for this selection." : ""}<br><br>Click an arrow to see the full SIP message, SDP and related issues.</div>`;
    bindMini();
  }
}

function miniIssue(i) {
  return `<div class="issue ${i.severity} iss-mini" data-iid="${i.id}"><div class="ih"><span class="sev ${i.severity}">${i.severity}</span><span class="title">${esc(i.title)}</span></div>
    <div class="desc">${esc(i.detail)}</div>
    ${i.recommendations.length ? `<div class="recs-h">Recommendation</div><ul class="recs">${i.recommendations.slice(0, 3).map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
    <div class="foot"><a href="#" data-goto="${i.id}">Show in ladder</a> · <a href="#" data-full="${i.id}">all details</a></div></div>`;
}

function bindMini(root = document) {
  $$("[data-goto]", root).forEach(a => a.onclick = e => { e.preventDefault(); gotoIssue(+a.dataset.goto); });
  $$("[data-full]", root).forEach(a => a.onclick = e => { e.preventDefault(); S.tab = "issues"; renderTab(); const el = $(`#iss-${a.dataset.full}`); if (el) { el.scrollIntoView({ block: "center" }); el.classList.add("flash"); } });
}

function highlightRaw(raw, hlWords) {
  const lines = raw.split(/\r?\n/);
  let inBody = false;
  return lines.map((ln, i) => {
    let h;
    if (i === 0) h = `<span class="sl">${esc(ln)}</span>`;
    else if (!ln.trim()) { inBody = true; h = ""; }
    else if (inBody) h = /^[a-z]=/.test(ln) ? `<span class="sdp">${esc(ln.slice(0, 2))}</span>${esc(ln.slice(2))}` : esc(ln);
    else {
      const c = ln.indexOf(":");
      h = c > 0 ? `<span class="hn">${esc(ln.slice(0, c))}</span>${esc(ln.slice(c))}` : esc(ln);
    }
    if (hlWords.some(w => w && ln.toLowerCase().includes(w))) h = `<span class="hl">${h}</span>`;
    return h;
  }).join("\n");
}

function showMsg(idx) {
  const d = S.data, m = d.messages[idx];
  const iss = d.issues.filter(i => i.msgs.includes(idx));
  const hl = [];
  iss.forEach(i => {
    const t = (i.title + " " + i.detail).toLowerCase();
    ["reason:", "warning:", "contact:", "via:", "c=in", "session-expires", "require:", "unsupported:", "retry-after", "a=sendonly", "a=inactive", "m=audio", "authorization"].forEach(k => { if (t.includes(k.replace(":", "").replace("c=in", "sdp")) || (k === "c=in" && /sdp|nat|private/.test(t))) hl.push(k); });
  });
  const call = d.calls[S.msgCall[idx]];
  $("#detail").innerHTML = `<h4><span>#${idx + 1} ${esc(m.label)}</span><button class="small" id="copyMsg">Copy</button></h4>
    <div class="meta"><b>${fmtTime(m.ts, true)}</b> · ${esc(m.src)}:${m.sport} → ${esc(m.dst)}:${m.dport} · ${m.transport}${m.size ? " · " + m.size + " B" : ""}${m.frame != null ? ` · ${m.transport === "LOG" ? "line" : "frame"} ${m.frame}` : ""}
      ${m.retrans ? `<br><b style="color:var(--warn)">Retransmission #${m.retrans}</b>` : ""}
      ${call ? `<br>Dialog: ${esc(call.state)}` : ""}</div>
    ${iss.map(miniIssue).join("")}
    <pre>${highlightRaw(m.raw, hl)}</pre>`;
  $("#copyMsg").onclick = () => navigator.clipboard && navigator.clipboard.writeText(m.raw);
  bindMini($("#detail"));
}

function showStream(id) {
  const s = S.data.streams[id];
  const iss = S.data.issues.filter(i => i.streams.includes(id));
  $("#detail").innerHTML = `<h4><span>RTP ${esc(s.codec)} · SSRC ${s.ssrc}</span><button class="small" id="toAudio">Audio tab</button></h4>
    <div class="meta">${esc(s.src)}:${s.sport} → ${esc(s.dst)}:${s.dport}<br>${fmtTime(s.start, true)} · ${fmtDur(s.duration)}</div>
    <div class="metrics">${streamMetrics(s)}</div>${iss.map(miniIssue).join("")}`;
  $("#toAudio").onclick = () => { S.tab = "audio"; renderTab(); const el = $(`#st-${id}`); if (el) { el.scrollIntoView({ block: "start" }); el.classList.add("flash"); } };
  bindMini($("#detail"));
}

function showIssueDetail(id) {
  $("#detail").innerHTML = `<h4>Issue</h4>${miniIssue(S.data.issues[id])}`;
  bindMini($("#detail"));
}

function gotoIssue(id) {
  const d = S.data, i = d.issues[id];
  if (i.call != null && !selectedCalls().includes(i.call)) { S.sel = [i.call]; renderList(); }
  S.tab = "ladder";
  S.msg = i.msgs.length ? i.msgs[0] : null;
  S.stream = !i.msgs.length && i.streams.length ? i.streams[0] : null;
  if (S.msg != null && d.messages[S.msg].retrans && !S.showRetrans) { S.showRetrans = true; $("#showRetrans").checked = true; }
  if (S.stream != null && !S.showRtp) { S.showRtp = true; $("#showRtp").checked = true; }
  renderTab();
  const sel = S.msg != null ? `[data-m="${S.msg}"]` : S.stream != null ? `[data-s="${S.stream}"]` : `[data-i="${id}"]`;
  const el = $(`#ladderSvg ${sel}`);
  if (el) { el.scrollIntoView({ block: "center" }); }
  if (S.msg == null && S.stream == null) showIssueDetail(id);
}

/* ------------------------------------------------------------------ issues tab */
function renderIssues() {
  const d = S.data;
  let iss = issuesFor(S.issueScope === "sel").filter(i => S.sevOn[i.severity]);
  const all = issuesFor(S.issueScope === "sel");
  const cnt = k => all.filter(i => i.severity === k).length;
  const pane = $("#pane-issues");
  pane.innerHTML = `<div class="iss-filter">
      <span class="chip ${S.issueScope === "sel" ? "on" : ""}" data-scope="sel">Selected dialogs</span>
      <span class="chip ${S.issueScope === "all" ? "on" : ""}" data-scope="all">Whole trace</span>
      <span style="width:12px"></span>
      ${["critical", "warning", "info"].map(k => `<label class="chk"><input type="checkbox" data-sev="${k}" ${S.sevOn[k] ? "checked" : ""}><span class="sev ${k}">${k} ${cnt(k)}</span></label>`).join("")}
    </div>
    ${!all.filter(i => i.severity !== "info").length ? `<div class="allgood">✔ No problems detected ${S.issueScope === "sel" && S.sel.length ? "for the selected dialog(s)" : "in this trace"}.</div>` : ""}
    ${iss.map(i => {
      const c = i.call != null ? d.calls[i.call] : null;
      return `<div class="issue ${i.severity}" id="iss-${i.id}"><div class="ih"><span class="sev ${i.severity}">${i.severity}</span>
        <span class="title">${esc(i.title)}</span><span class="cat">${esc(i.category)}</span></div>
        <div class="desc">${esc(i.detail)}</div>
        ${i.recommendations.length ? `<div class="recs-h">Recommendations</div><ul class="recs">${i.recommendations.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
        <div class="foot">${i.ts ? `<span>${fmtTime(i.ts, true)}</span>` : ""}${c ? `<span>${esc(c.kind)}: ${esc(c.from)} → ${esc(c.to)} (${esc(c.state)})</span>` : ""}
          ${i.gw != null ? `<a href="#" data-gw="${i.gw}">Show dial-peer trace →</a>` : ""}
          ${i.msgs.length || i.streams.length || i.ghost ? `<a href="#" data-goto="${i.id}">Show in ladder →</a>` : ""}</div></div>`;
    }).join("")}`;
  $$("[data-scope]", pane).forEach(el => el.onclick = () => { S.issueScope = el.dataset.scope; renderTab(); });
  $$("[data-sev]", pane).forEach(el => el.onchange = () => { S.sevOn[el.dataset.sev] = el.checked; renderIssues(); });
  $$("[data-gw]", pane).forEach(a => a.onclick = e => { e.preventDefault(); S.tab = "gateway"; renderTab(); const el = $(`#gw-${a.dataset.gw}`); if (el) { el.querySelector("details").open = true; el.scrollIntoView({ block: "start" }); el.classList.add("flash"); } });
  bindMini(pane);
}

/* ------------------------------------------------------------------ dial-peer / CCAPI tab */
function renderGateway() {
  const d = S.data, gw = d.gateway || [];
  const pane = $("#pane-gateway");
  if (!gw.length) {
    pane.innerHTML = `<div class="empty">No dial-peer or CCAPI debugs found.<br>Collect them on the gateway with <code>debug voip ccapi inout</code> and <code>debug voip dialpeer inout</code>, then open the log here.</div>`;
    return;
  }
  const step = (label, on) => `<span class="tag ${on ? "info" : ""}" style="${on ? "" : "opacity:.45"}">${label}</span>`;
  pane.innerHTML = `<table class="msgs"><thead><tr><th>#</th><th>Time</th><th>Calling</th><th>Called</th><th>In DP</th><th>Out DP tried</th><th>Result</th></tr></thead><tbody>
    ${gw.map(g => `<tr data-row="${g.id}"><td>${g.id + 1} <span class="dot ${g.worst}" style="display:inline-block"></span></td><td class="mono">${fmtTime(g.start)}</td>
      <td class="mono">${esc(g.calling || "?")}</td><td class="mono">${esc(g.called || g.called_out || "?")}</td><td>${g.in_dp ?? "–"}</td>
      <td>${g.tried.join(" → ") || g.out_dps.join(", ") || "–"}</td><td>${esc(g.state)}</td></tr>`).join("")}</tbody></table>
    ${gw.map(g => {
      const iss = d.issues.filter(i => i.gw === g.id);
      return `<div class="stream ${g.worst}" id="gw-${g.id}">
        <div class="sh"><span class="dot ${g.worst}"></span><span class="dir">#${g.id + 1} ${esc(g.calling || "?")} → ${esc(g.called || g.called_out || "?")}</span>
          <span class="tag">${esc(g.state)}</span>${g.guid ? `<span class="tag" title="Call GUID">${esc(g.guid)}</span>` : ""}${g.cids.length ? `<span class="tag">call-id ${g.cids.join(", ")}</span>` : ""}</div>
        <div class="metrics">
          <div class="metric"><div class="k">Incoming dial-peer</div><div class="v">${g.in_dp ?? "–"}</div><div class="k">${esc(g.in_rule || "")}</div></div>
          <div class="metric"><div class="k">Outgoing matches</div><div class="v">${g.out_dps.join(", ") || "–"}</div></div>
          <div class="metric"><div class="k">Tried</div><div class="v">${g.tried.join(" → ") || "–"}</div></div>
          <div class="metric"><div class="k">Number sent</div><div class="v">${esc(g.called_out || "–")}</div></div>
          <div class="metric"><div class="k">Cause</div><div class="v">${g.legs.filter(l => l.cause != null).map(l => `${l.cause} <small>(dp ${l.dp})</small>`).join(" → ") || (g.cause ?? "–")}</div></div></div>
        <p>${step("Setup", g.setup)} › ${step("Outbound", g.outbound)} › ${step("Proceeding", g.proceeding)} › ${step("Alerting", g.alerted)} › ${step("Connected", g.connected)}</p>
        ${iss.map(i => `<div class="issue ${i.severity}"><div class="ih"><span class="sev ${i.severity}">${i.severity}</span><span class="title">${esc(i.title)}</span></div>
          <div class="desc">${esc(i.detail)}</div>${i.recommendations.length ? `<ul class="recs">${i.recommendations.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}</div>`).join("")}
        <details><summary>Debug trace (${g.events.length} entries)</summary>
          ${g.events.map(v => `<details style="margin-left:14px"><summary class="mono">${fmtTime(v.ts)} · line ${v.line} · ${v.module}/${esc(v.func)}${v.note ? ` — <b>${esc(v.note)}</b>` : ""}</summary><pre>${esc(v.text)}</pre></details>`).join("")}
        </details></div>`;
    }).join("")}`;
  $$("tr[data-row]", pane).forEach(tr => tr.onclick = () => $(`#gw-${tr.dataset.row}`).scrollIntoView({ block: "start" }));
}

/* ------------------------------------------------------------------ audio tab */
function cls(v, warn, bad, higherBetter) {
  if (v == null) return "";
  if (higherBetter) return v < bad ? "bad" : v < warn ? "meh" : "good";
  return v >= bad ? "bad" : v >= warn ? "meh" : "good";
}

function streamMetrics(s) {
  const m = (k, v, c = "") => `<div class="metric ${c}"><div class="k">${k}</div><div class="v">${v}</div></div>`;
  return [
    m("Est. MOS", `<span class="mos">${s.mos.toFixed(2)} <span class="mosbar"><i style="left:${Math.max(0, Math.min(100, (s.mos - 1) / 3.5 * 100))}%"></i></span></span>`, cls(s.mos, 4.0, 3.6, true)),
    m("Packet loss", `${s.loss_pct}% <small>(${s.lost})</small>`, cls(s.loss_pct, 1, 5)),
    m("Jitter mean / max", `${s.jitter_mean} / ${s.jitter_max} ms`, cls(s.jitter_mean, 20, 30)),
    m("Max gap", `${s.delta_max} ms`, cls(s.delta_max, 100, 250)),
    m("Packets", s.packets),
    m("Duration", fmtDur(s.duration)),
    m("Codec / ptime", `${s.codec}${s.ptime ? " · " + s.ptime + " ms" : ""}`),
    m("Out of order / dups", `${s.out_of_order} / ${s.dups}`, s.out_of_order > 5 ? "meh" : ""),
    s.level ? m("Silence", `${s.level.silent_pct}%`, cls(s.level.silent_pct, 70, 95)) : "",
    s.digits.length ? m("DTMF (RFC 2833)", s.digits.map(x => x.digit).join(" ")) : "",
  ].join("");
}

function chart(series, key, opts) {
  const W = 600, H = 90, P = 22;
  if (!series || series.length < 2) return `<div class="chart"><div class="ct">${opts.title}</div><svg viewBox="0 0 ${W} ${H}"><text x="10" y="45">not enough data</text></svg></div>`;
  const xs = series.map(p => p[opts.x || "t"]);
  const ys = series.map(p => p[key]);
  const x0 = Math.min(...xs), x1 = Math.max(...xs) || 1;
  let ymax = Math.max(opts.min || 0, ...ys, opts.thr || 0) * 1.1 || 1;
  let ymin = opts.ymin ?? 0;
  const sx = v => P + (v - x0) / Math.max(1e-9, x1 - x0) * (W - P - 6);
  const sy = v => H - 14 - (v - ymin) / Math.max(1e-9, ymax - ymin) * (H - 22);
  const pts = series.map(p => `${sx(p[opts.x || "t"]).toFixed(1)},${sy(p[key]).toFixed(1)}`).join(" ");
  let bars = "";
  if (opts.bars) {
    const bw = Math.max(1, (W - P) / series.length - 0.5);
    bars = series.map(p => p[opts.bars] ? `<rect x="${sx(p.t) - bw / 2}" y="${sy(Math.min(ymax, p[opts.bars]))}" width="${bw}" height="${H - 14 - sy(Math.min(ymax, p[opts.bars]))}" fill="var(--crit)"/>` : "").join("");
  }
  const thr = opts.thr != null ? `<line class="thr" x1="${P}" x2="${W - 6}" y1="${sy(opts.thr)}" y2="${sy(opts.thr)}"/><text x="${W - 8}" y="${sy(opts.thr) - 3}" text-anchor="end">${opts.thr}${opts.unit}</text>` : "";
  return `<div class="chart"><div class="ct"><span>${opts.title}</span><span>max ${Math.max(...ys).toFixed(1)}${opts.unit}</span></div>
    <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
      <line class="axis" x1="${P}" x2="${W - 6}" y1="${H - 14}" y2="${H - 14}"/>
      <text x="2" y="12">${ymax.toFixed(0)}</text><text x="2" y="${H - 15}">${ymin}</text>
      <text x="${P}" y="${H - 2}">0 s</text><text x="${W - 6}" y="${H - 2}" text-anchor="end">${(x1 - x0).toFixed(0)} s</text>
      ${thr}${bars}
      <polygon class="ar" fill="${opts.color}" points="${sx(x0)},${H - 14} ${pts} ${sx(x1)},${H - 14}"/>
      <polyline class="ln" stroke="${opts.color}" points="${pts}"/></svg></div>`;
}

function renderAudio() {
  const d = S.data;
  const sts = selectedStreams();
  const pane = $("#pane-audio");
  if (!d.summary.has_pcap) {
    pane.innerHTML = `<div class="empty">Audio analysis needs a packet capture (pcap/pcapng) that includes RTP.<br>Text logs only contain signalling.</div>`;
    return;
  }
  if (!sts.length) {
    pane.innerHTML = `<div class="empty">No RTP streams for this selection.${d.streams.length ? "" : "<br>The capture contains no RTP – capture without a port filter to include media."}</div>`;
    return;
  }
  pane.innerHTML = `<div class="audiohead">${sts.length} stream${sts.length > 1 ? "s" : ""}${S.sel.length ? " for the selected dialog(s)" : " in the trace"}.
      MOS is an E-model estimate from codec, loss and jitter. G.711 streams can be played back (lost packets = silence).</div>` +
    sts.map(s => {
      const iss = s.issues.map(i => d.issues[i]);
      const w = iss.reduce((a, i) => SEV[i.severity] < SEV[a] ? i.severity : a, "ok");
      const call = s.call != null ? d.calls[s.call] : null;
      const lvl = s.level ? s.level.dbov.map((v, i) => ({ t: i * s.level.win_ms / 1000 * (s.duration / Math.max(1, s.level.dbov.length * s.level.win_ms / 1000)), db: v })) : null;
      return `<div class="stream ${w}" id="st-${s.id}">
        <div class="sh"><span class="dot ${w}"></span><span class="dir">${esc(s.src)}:${s.sport} → ${esc(s.dst)}:${s.dport}</span>
          <span class="tag">SSRC ${s.ssrc}</span><span class="tag">${esc(s.codec)}</span>
          ${call ? `<span class="tag">${esc(call.from)} → ${esc(call.to)}</span>` : `<span class="tag warning">not matched to a call</span>`}
          <span class="grow"></span>
          ${s.playable && !S.report ? `<span class="player"><button class="small" data-play="${s.id}">▶ Play</button><button class="small" data-wav="${s.id}">Save WAV</button><span id="pl-${s.id}"></span></span>` : s.playable ? "" : `<span class="tag" title="Only G.711 can be decoded">no playback for ${esc(s.codec)}</span>`}
        </div>
        <div class="metrics">${streamMetrics(s)}</div>
        ${iss.length ? `<div class="issues-inline">${iss.map(i => `<span class="tag ${i.severity}" title="${esc(i.detail)}">${esc(i.title)}</span>`).join("")}</div>` : ""}
        <div class="charts">
          ${chart(s.series, "jit", { title: "Jitter (ms, max per second)", color: "var(--accent)", thr: 30, unit: " ms" })}
          ${chart(s.series, "pkts", { title: "Packets / s  (red = lost)", color: "var(--rtp)", bars: "lost", unit: "" })}
          ${chart(s.series, "delta", { title: "Max inter-arrival gap (ms)", color: "var(--warn)", thr: 100, unit: " ms" })}
          ${lvl ? chart(lvl, "db", { title: "Audio level (dBov, 100 ms)", color: "var(--good)", ymin: -96, thr: -55, unit: " dB", min: -96 }) : ""}
        </div></div>`;
    }).join("");
  $$("[data-play]", pane).forEach(b => b.onclick = async () => {
    const id = +b.dataset.play;
    const a = api();
    if (!a) return;
    b.disabled = true;
    const r = await a.get_wav(id);
    b.disabled = false;
    if (r && r.wav) $(`#pl-${id}`).innerHTML = `<audio controls autoplay src="data:audio/wav;base64,${r.wav}"></audio>`;
  });
  $$("[data-wav]", pane).forEach(b => b.onclick = () => api() && api().save_wav(+b.dataset.wav));
}

/* ------------------------------------------------------------------ messages tab */
function renderMessages() {
  const d = S.data;
  const cs = S.sel.length ? selectedCalls() : d.calls.map(c => c.id);
  const idx = [...new Set(cs.flatMap(c => d.calls[c].msgs))].sort((a, b) => a - b);
  const iss = {};
  d.issues.forEach(i => i.msgs.forEach(m => { if (!iss[m] || SEV[i.severity] < SEV[iss[m]]) iss[m] = i.severity; }));
  $("#pane-messages").innerHTML = `<table class="msgs"><thead><tr><th>#</th><th>Time</th><th>Source</th><th></th><th>Destination</th><th>Message</th><th>CSeq</th><th>SDP</th><th>Size</th><th>Call-ID</th></tr></thead><tbody>
    ${idx.map(i => {
      const m = d.messages[i];
      return `<tr data-m="${i}"><td>${i + 1}${iss[i] ? ` <span class="dot ${iss[i]}" style="display:inline-block"></span>` : ""}</td><td class="mono">${fmtTime(m.ts)}</td><td class="mono">${esc(m.src)}:${m.sport}</td><td>→</td>
        <td class="mono">${esc(m.dst)}:${m.dport}</td><td style="color:${msgColor(m)};font-weight:600">${esc(m.label)}${m.retrans ? " ↻" + m.retrans : ""}</td><td>${esc(m.cseq)}</td>
        <td>${esc(m.sdp_summary)}</td><td>${m.size || ""}</td><td class="mono">${esc(m.call_id.slice(0, 28))}</td></tr>`;
    }).join("")}</tbody></table>`;
  $$("#pane-messages tr[data-m]").forEach(tr => tr.onclick = () => { S.msg = +tr.dataset.m; S.tab = "ladder"; renderTab(); const el = $(`#ladderSvg [data-m="${S.msg}"]`); if (el) el.scrollIntoView({ block: "center" }); });
}

/* ------------------------------------------------------------------ actions */
function busy(on, text) {
  $("#busy").classList.toggle("hidden", !on);
  if (text) $("#busyText").textContent = text;
}

async function run(fn, ...args) {
  const a = api();
  if (!a) return;
  busy(true, "Analysing…");
  try {
    const r = await a[fn](...args);
    if (r && r.error) alert(r.error);
    else if (r && r.data) load(r.data);
  } catch (e) {
    alert("Error: " + e);
  } finally { busy(false); }
}

const UI = {
  open: () => run("open_files"),
  demo: () => run("open_demo"),
  paste: () => { $("#modal").classList.remove("hidden"); $("#pasteText").focus(); },
  closeModal: () => { $("#modal").classList.add("hidden"); $("#licModal").classList.add("hidden"); },
  license: () => { $("#licText").textContent = LICENSE_TEXT; $("#licModal").classList.remove("hidden"); },
  analysePaste: () => { const t = $("#pasteText").value; UI.closeModal(); if (t.trim()) run("analyse_text", t); },
  export: async () => { const a = api(); if (a && S.data) { const r = await a.export_report(); if (r && r.error) alert(r.error); } },
};
window.UI = UI;

function wire() {
  $("#ver").textContent = "v" + VERSION;
  $("#licLink").onclick = e => { e.preventDefault(); UI.license(); };
  $("#btnOpen").onclick = UI.open;
  $("#btnPaste").onclick = UI.paste;
  $("#btnDemo").onclick = UI.demo;
  $("#btnExport").onclick = UI.export;
  $("#btnTheme").onclick = () => {
    const r = document.documentElement;
    const dark = r.dataset.theme ? r.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    r.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("calltrace-theme", r.dataset.theme); } catch (e) { /* ignore */ }
  };
  try { const t = localStorage.getItem("calltrace-theme"); if (t) document.documentElement.dataset.theme = t; } catch (e) { /* ignore */ }
  $$("#tabs button").forEach(b => b.onclick = () => { S.tab = b.dataset.tab; renderTab(); });
  $("#q").oninput = e => { S.q = e.target.value.trim(); renderList(); };
  $("#withRelated").onchange = e => { S.withRelated = e.target.checked; renderList(); renderTab(); };
  $("#showRtp").onchange = e => { S.showRtp = e.target.checked; renderLadder(); };
  $("#showRetrans").onchange = e => { S.showRetrans = e.target.checked; renderLadder(); };
  $("#timeScale").onchange = e => { S.timeScale = e.target.checked; renderLadder(); };
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") UI.closeModal();
    if (e.ctrlKey && e.key.toLowerCase() === "o" && !S.report) { e.preventDefault(); UI.open(); }
    if (!S.data || e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA") return;
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && S.tab === "ladder") {
      const rows = $$("#ladderSvg .row[data-m]");
      if (!rows.length) return;
      e.preventDefault();
      let i = rows.findIndex(r => +r.dataset.m === S.msg);
      i = Math.max(0, Math.min(rows.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)));
      rows[i].dispatchEvent(new MouseEvent("click"));
      rows[i].scrollIntoView({ block: "nearest" });
    }
  });
}

wire();
if (window.CALLTRACE_DATA) {
  S.report = true;
  document.body.classList.add("report-mode");
  load(window.CALLTRACE_DATA);
} else {
  window.addEventListener("pywebviewready", async () => {
    const r = await api().initial();
    if (r && r.data) load(r.data);
  });
}
