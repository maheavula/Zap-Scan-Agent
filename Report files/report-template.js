"use strict";

const OWASP_MAP = {
  352:  { id: "A01:2021", name: "Broken Access Control" },
  693:  { id: "A05:2021", name: "Security Misconfiguration" },
  264:  { id: "A05:2021", name: "Security Misconfiguration" },
  1021: { id: "A05:2021", name: "Security Misconfiguration" },
  614:  { id: "A05:2021", name: "Security Misconfiguration" },
  311:  { id: "A02:2021", name: "Cryptographic Failures" },
  200:  { id: "A05:2021", name: "Security Misconfiguration" },
  16:   { id: "A05:2021", name: "Security Misconfiguration" },
  79:   { id: "A03:2021", name: "Injection" },
  89:   { id: "A03:2021", name: "Injection" },
  116:  { id: "A03:2021", name: "Injection" },
  1004: { id: "A02:2021", name: "Cryptographic Failures" },
  319:  { id: "A02:2021", name: "Cryptographic Failures" },
};

const ANALYSIS_KB = {
  "Absence of Anti-CSRF Tokens": { context: "HTML forms submit state-changing requests without an unpredictable token. An attacker can craft a malicious page that silently submits these forms on behalf of a logged-in victim.", impact: "Forced transactions (fund transfers, account changes) without user knowledge. High business risk on financial or admin interfaces.", exploitability: "Medium — requires victim to visit attacker-controlled page while authenticated." },
  "Content Security Policy (CSP) Header Not Set": { context: "No Content-Security-Policy header is returned. CSP controls which scripts, styles and frames a page may load. Without it, any injected script runs with full page privileges.", impact: "Amplifies every XSS vulnerability. Removes the browser's last line of defence against malicious content injection and data exfiltration.", exploitability: "Low standalone — but elevates the severity of all other findings on the page." },
  "Cross-Domain Misconfiguration": { context: "Server responds with Access-Control-Allow-Origin: * allowing any origin to read responses cross-domain. For authenticated endpoints this becomes critical.", impact: "Third-party sites can silently read sensitive responses. Combined with PII endpoints this enables credential/data exfiltration.", exploitability: "Medium — requires a user to visit an attacker-controlled page." },
  "Missing Anti-clickjacking Header": { context: "No X-Frame-Options or CSP frame-ancestors header. Any site can embed this application in an invisible iframe and trick users into clicking buttons.", impact: "Account credential theft, forced fund transfers, UI redressing. Especially dangerous on login and transaction pages.", exploitability: "Medium — requires a socially-engineered click." },
  "Cookie without SameSite Attribute": { context: "Session cookies issued without the SameSite attribute. Absence leaves older browsers open to cross-site cookie transmission.", impact: "Cookies may be sent in cross-site requests, contributing to CSRF risk and session leakage.", exploitability: "Low-Medium — browser-version dependent." },
  "Cross-Domain JavaScript Source File Inclusion": { context: "Application loads JavaScript from external origins. If those hosts are compromised, the script runs with full DOM access.", impact: "Supply-chain risk: a compromised CDN can inject code harvesting credentials or card numbers at scale.", exploitability: "High if third-party host is compromised — no user interaction needed beyond normal page load." },
  "Server Leaks Version Information": { context: "HTTP Server header discloses web server type and version. Attackers use this to rapidly identify known CVEs.", impact: "Accelerates targeted exploitation — attacker skips fingerprinting.", exploitability: "Low — purely an information-gathering aid." },
  "X-Content-Type-Options Header Missing": { context: "X-Content-Type-Options: nosniff absent. Browsers may MIME-sniff responses and execute them as a different content type.", impact: "Enables content-injection attacks where an attacker-supplied file is sniffed and executed as script.", exploitability: "Low-Medium — mainly affects older browsers." },
  "Information Disclosure - Suspicious Comments": { context: "Source comments contain developer notes, credentials hints, or internal names served to all clients.", impact: "Exposes internal infrastructure hints or partial credentials to anyone viewing source.", exploitability: "Low — passive information gathering." },
};

function getKB(name) {
  for (const [k, v] of Object.entries(ANALYSIS_KB)) {
    if (name.toLowerCase().includes(k.toLowerCase()) || k.toLowerCase().includes(name.toLowerCase().slice(0, 25)))
      return v;
  }
  return { context: "Identified by ZAP based on observable HTTP request/response patterns.", impact: "Review manually to determine business impact.", exploitability: "See OWASP/CWE reference for this vulnerability class." };
}

function esc(s) {
  return String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}

function riskLabel(counts) {
  if (counts.High > 0) return "HIGH";
  if (counts.Medium > 0) return "MEDIUM";
  if (counts.Low > 0) return "LOW";
  return "INFORMATIONAL";
}

function riskColor(risk) {
  return { High:"#dc2626", Medium:"#d97706", Low:"#ca8a04", Informational:"#2563eb" }[risk] || "#64748b";
}

function confColor(pct) {
  if (pct >= 85) return "#16a34a";
  if (pct >= 70) return "#d97706";
  return "#dc2626";
}

// ── SVG Donut Chart ──────────────────────────────────────────────────────────
function donutChart(counts, total) {
  const R = 52, CX = 80, CY = 80, SW = 22;
  const C = 2 * Math.PI * R;
  const order = ["High","Medium","Low","Informational"];
  const colors = { High:"#dc2626", Medium:"#d97706", Low:"#ca8a04", Informational:"#2563eb" };
  let cum = 0;

  if (total === 0) {
    return `<svg viewBox="0 0 160 160" width="160" height="160">
      <circle cx="${CX}" cy="${CY}" r="${R}" fill="none" stroke="#e2e8f0" stroke-width="${SW}"/>
      <text x="${CX}" y="${CY}" text-anchor="middle" dy="0.35em" font-size="13" fill="#94a3b8" font-family="inherit">No findings</text>
    </svg>`;
  }

  const segs = order.map(risk => {
    const cnt = counts[risk] || 0;
    const len = (cnt / total) * C;
    const offset = C - cum;
    cum += len;
    if (len < 0.5) return "";
    return `<circle cx="${CX}" cy="${CY}" r="${R}" fill="none" stroke="${colors[risk]}" stroke-width="${SW}" stroke-dasharray="${len.toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}" transform="rotate(-90 ${CX} ${CY})"/>`;
  }).join("");

  return `<svg viewBox="0 0 160 160" width="160" height="160">
    <circle cx="${CX}" cy="${CY}" r="${R}" fill="none" stroke="#f1f5f9" stroke-width="${SW}"/>
    ${segs}
    <text x="${CX}" y="${CY - 8}" text-anchor="middle" font-size="22" font-weight="700" fill="#0f172a" font-family="inherit">${total}</text>
    <text x="${CX}" y="${CY + 12}" text-anchor="middle" font-size="10" fill="#64748b" font-family="inherit">FINDINGS</text>
  </svg>`;
}

// ── Per-finding card ─────────────────────────────────────────────────────────
function findingCard(f, idx) {
  const v      = f.validation || {};
  const kb     = getKB(f.type);
  const rem    = f.remediation || {};
  const cweRef = f.cweid ? String(f.cweid) : (rem.cwe ? rem.cwe.replace("CWE-","") : null);
  const owasp  = OWASP_MAP[parseInt(cweRef)] || null;
  const eps    = (f.endpoints || []).slice(0, 8);
  const ev     = f.evidence || f.request_sample || "";
  const refs   = rem.references || [];

  const decision   = v.decision || "TP";
  const confidence = typeof v.confidence === "number" ? v.confidence : 75;
  const reasoning  = v.reasoning || kb.context;
  const aiImpact   = v.impact    || kb.impact;
  const aiExploit  = v.exploitability || kb.exploitability;
  const isZapOnly  = (reasoning || "").includes("ZAP-only") || (reasoning || "").includes("ZAP scan confirmed");

  const decisionBg  = decision === "TP" ? "#f0fdf4" : "#f8fafc";
  const decisionBdr = decision === "TP" ? "#86efac" : "#e2e8f0";
  const decisionClr = decision === "TP" ? "#15803d" : "#64748b";
  const decisionLbl = decision === "TP" ? "✓ True Positive" : "✗ False Positive";
  const cPct        = confidence;
  const cClr        = confColor(cPct);

  return `<div class="finding" id="f${idx}">
  <div class="fhdr" onclick="toggle(${idx})">
    <span class="fnum">#${idx}</span>
    <span class="rbadge r${f.risk}">${esc(f.risk)}</span>
    <span class="fname">${esc(f.type)}</span>
    <span class="dtag" style="background:${decisionBg};color:${decisionClr};border-color:${decisionBdr}">${decisionLbl}</span>
    <span class="conf-inline" style="color:${cClr}">${cPct}%</span>
    <span class="finst">${f.instances} instance${f.instances !== 1 ? "s" : ""}</span>
    <span class="ftog" id="tog${idx}">▸</span>
  </div>
  <div class="fbody" id="body${idx}">
    <div class="pills">
      ${cweRef ? `<span class="pill p-cwe">CWE-${esc(cweRef)}</span>` : ""}
      ${owasp   ? `<span class="pill p-owasp">${esc(owasp.id)} · ${esc(owasp.name)}</span>` : ""}
      ${f.wascid ? `<span class="pill p-wasc">WASC-${esc(String(f.wascid))}</span>` : ""}
    </div>

    <div class="grid2">
      <div><div class="slabel">Description</div><p class="stext">${esc(kb.context)}</p></div>
      <div><div class="slabel">Business Impact</div><p class="stext">${esc(aiImpact)}</p></div>
    </div>

    <div class="ai-panel" style="border-color:${decisionBdr};background:${decisionBg}">
      <div class="ai-header">
        <span class="ai-title">AI Analysis</span>
        <span class="ai-badge" style="color:${decisionClr}">${decisionLbl}</span>
        ${isZapOnly ? '<span class="ai-mode">ZAP-only mode</span>' : ''}
      </div>
      <div class="conf-row">
        <span class="conf-label">Confidence</span>
        <div class="conf-track"><div class="conf-fill" style="width:${cPct}%;background:${cClr}"></div></div>
        <span class="conf-pct" style="color:${cClr}">${cPct}%</span>
      </div>
      <div class="ai-reasoning"><span class="ai-reason-label">Reasoning:</span> ${esc(reasoning)}</div>
      <div class="grid2" style="margin-top:0.75rem">
        <div><div class="slabel">Exploitability</div><p class="stext">${esc(aiExploit)}</p></div>
        <div><div class="slabel">Affected Endpoints</div>
          <div class="ep-list">${eps.map(e => `<span class="ep">${esc(e)}</span>`).join("") || '<span class="muted-sm">See ZAP report for full list</span>'}</div>
        </div>
      </div>
    </div>

    ${ev ? `<div style="margin-bottom:1.25rem"><div class="slabel">Evidence / Proof of Concept</div><pre class="ev-block">${esc(ev)}</pre></div>` : ""}

    <div class="rem-panel">
      <div class="rem-title">Remediation Guidance</div>
      <div class="rem-row"><span class="rem-key">Short-term</span><span class="rem-val">${esc(rem.short_term || "Implement the recommended control for this vulnerability class.")}</span></div>
      <div class="rem-row"><span class="rem-key">Long-term</span><span class="rem-val">${esc(rem.long_term || "Engage security team for a comprehensive fix strategy and security testing verification.")}</span></div>
      ${refs.length ? `<div class="rem-row"><span class="rem-key">References</span><span class="rem-val refs">${refs.map(r => `<a href="${esc(r)}" target="_blank" rel="noopener">${esc(r.replace(/^https?:\/\//,"").substring(0,55))}${r.length > 60 ? "…" : ""}</a>`).join(" ")}</span></div>` : ""}
    </div>
  </div>
</div>`;
}

// ── Remediation table ────────────────────────────────────────────────────────
function remTable(items) {
  if (!items.length) return "<p class='muted-sm' style='text-align:center;padding:2rem'>No items.</p>";
  const pFor = r => r === "High" ? ["Immediate","p-imm"] : r === "Medium" ? ["Short-term","p-short"] : r === "Low" ? ["Planned","p-plan"] : ["Monitor","p-mon"];
  return `<table><thead><tr><th>#</th><th>Severity</th><th>Vulnerability</th><th>Priority</th><th>Recommended Fix</th><th>CWE</th></tr></thead><tbody>${
    items.map((f, i) => {
      const [pl, pc] = pFor(f.risk);
      return `<tr><td class="muted-sm">#${i+1}</td><td><span class="rbadge r${f.risk}">${esc(f.risk)}</span></td><td class="fw6">${esc(f.type)}</td><td><span class="ptag ${pc}">${pl}</span></td><td class="stext">${esc((f.remediation||{}).short_term || "Review manually")}</td><td class="mono">${f.cweid ? "CWE-"+esc(String(f.cweid)) : "—"}</td></tr>`;
    }).join("")
  }</tbody></table>`;
}

// ── Dynamic key observations ─────────────────────────────────────────────────
function keyObs(items, riskCounts, authType) {
  const obs = [];
  const has = name => items.some(f => f.type.toLowerCase().includes(name.toLowerCase()));

  if (has("csrf") || has("anti-csrf")) obs.push({ color: "#dc2626", text: "<strong>No CSRF protection</strong> — state-changing forms are vulnerable to cross-site request forgery." });
  if (has("csp") || has("content security policy")) obs.push({ color: "#d97706", text: "<strong>Missing Content Security Policy</strong> — amplifies all XSS vulnerabilities; browser injection protection absent." });
  if (has("clickjacking") || has("x-frame")) obs.push({ color: "#d97706", text: "<strong>Clickjacking possible</strong> — no frame-ancestors header; pages can be embedded in malicious iframes." });
  if (has("cors") || has("cross-domain misconfiguration")) obs.push({ color: "#d97706", text: "<strong>CORS wildcard</strong> — any origin can read cross-domain responses; PII exfiltration risk." });
  if (has("cookie") && has("samesite")) obs.push({ color: "#ca8a04", text: "<strong>SameSite cookies missing</strong> — session cookies may be transmitted in cross-site requests." });
  if (has("version") || has("server leaks")) obs.push({ color: "#ca8a04", text: "<strong>Server version disclosure</strong> — accelerates attacker reconnaissance against known CVEs." });
  if (riskCounts.High > 0) obs.push({ color: "#dc2626", text: `<strong>${riskCounts.High} high-severity finding${riskCounts.High > 1 ? "s" : ""}</strong> — immediate remediation required before next release.` });
  if (authType === "none" || authType === "unauthenticated") obs.push({ color: "#2563eb", text: "<strong>Unauthenticated scan</strong> — authenticated endpoints and post-login vulnerabilities were not assessed. A credentialed scan is recommended." });
  if (!obs.length) obs.push({ color: "#16a34a", text: "No critical patterns identified in this scan. Continue monitoring and schedule periodic assessments." });

  return obs.slice(0, 4).map(o =>
    `<li style="font-size:0.83rem;color:#334155;padding:0.55rem 0.8rem;background:var(--bg);border-radius:6px;border-left:3px solid ${o.color}">${o.text}</li>`
  ).join("");
}

// ── Main export ──────────────────────────────────────────────────────────────
function generateHtmlReport({ findings, scanMetadata }) {
  const { totalFindings, validatedTP, validatedFP, items } = findings;
  const { targetUrl, scanId, duration, generatedAt, authType = "none", claudeEnabled = true } = scanMetadata;

  const counts = { High: 0, Medium: 0, Low: 0, Informational: 0 };
  for (const f of items) counts[f.risk] = (counts[f.risk] || 0) + 1;

  const sorted   = [...items].sort((a, b) => (b.riskCode || 0) - (a.riskCode || 0));
  const scanDate = new Date(generatedAt).toLocaleDateString("en-GB", { day:"2-digit", month:"long", year:"numeric" });
  const scanTime = new Date(generatedAt).toLocaleTimeString("en-GB", { hour:"2-digit", minute:"2-digit" });
  const durStr   = `${Math.floor(duration/60)}m ${duration%60}s`;
  const overall  = riskLabel(counts);
  const riskClr  = { HIGH:"#dc2626", MEDIUM:"#d97706", LOW:"#ca8a04", INFORMATIONAL:"#2563eb" }[overall];

  const authLabel = (authType === "none" || authType === "unauthenticated")
    ? "Unauthenticated" : "Authenticated";
  const authBg  = authLabel === "Authenticated" ? "#f0fdf4" : "#fff7ed";
  const authClr = authLabel === "Authenticated" ? "#15803d"  : "#c2410c";

  const fpItems  = sorted.filter(f => f.validation?.decision === "FP");
  const tpItems  = sorted.filter(f => f.validation?.decision !== "FP");
  const avgConf  = items.length ? Math.round(items.reduce((s, f) => s + (f.validation?.confidence || 75), 0) / items.length) : 0;

  const chart    = donutChart(counts, validatedTP || items.length);
  const cards    = sorted.map((f, i) => findingCard(f, i + 1)).join("\n");
  const remTbl   = remTable(sorted);
  const obsHtml  = keyObs(items, counts, authType);

  const barW = (n) => totalFindings > 0 ? Math.round((n / totalFindings) * 100) : 0;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Report — ${esc(targetUrl)}</title>
<style>
:root{--navy:#0f172a;--navy2:#1e293b;--navy3:#334155;--accent:#3b82f6;--bg:#f8fafc;--surface:#fff;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--subtle:#94a3b8}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;font-size:14px}
a{color:#3b82f6;text-decoration:none}a:hover{text-decoration:underline}
.container{max-width:1120px;margin:0 auto;padding:2rem 1.5rem}
/* Header */
.rpt-header{background:linear-gradient(135deg,#0f172a 0%,#1e3a5f 100%);color:#fff;padding:2.5rem 3rem}
.hdr-top{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap}
.hdr-title{font-size:0.68rem;text-transform:uppercase;letter-spacing:0.1em;color:#94a3b8;margin-bottom:0.4rem}
.hdr-h1{font-size:1.65rem;font-weight:700;margin-bottom:0.3rem}
.hdr-url{color:#93c5fd;font-size:0.88rem;word-break:break-all}
.hdr-badges{display:flex;gap:0.6rem;flex-shrink:0;flex-wrap:wrap;align-items:flex-start}
.badge-conf{background:#ef4444;color:#fff;font-size:0.68rem;font-weight:700;letter-spacing:0.1em;padding:0.3rem 0.8rem;border-radius:4px;text-transform:uppercase}
.badge-auth{font-size:0.68rem;font-weight:700;letter-spacing:0.08em;padding:0.3rem 0.8rem;border-radius:4px;text-transform:uppercase}
.badge-risk{font-size:0.68rem;font-weight:700;padding:0.3rem 0.8rem;border-radius:4px;text-transform:uppercase;letter-spacing:0.08em}
.hdr-meta{display:flex;flex-wrap:wrap;gap:2rem;margin-top:1.5rem;padding-top:1.5rem;border-top:1px solid rgba(255,255,255,0.1)}
.hdr-meta-item .ml{font-size:0.68rem;text-transform:uppercase;letter-spacing:0.08em;color:#64748b}
.hdr-meta-item .mv{font-size:0.85rem;color:#e2e8f0;font-weight:500;margin-top:0.15rem}
/* Section */
.section{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.75rem 2rem;margin-bottom:1.5rem}
.stitle{font-size:0.95rem;font-weight:700;color:var(--navy);margin-bottom:1.5rem;padding-bottom:0.75rem;border-bottom:2px solid var(--bg);display:flex;align-items:center;gap:0.5rem}
.stitle .num{background:var(--navy);color:#fff;width:22px;height:22px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:0.68rem;font-weight:700;flex-shrink:0}
/* Stat cards */
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:1rem;margin-bottom:1.5rem}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:1.1rem 1.25rem}
.stat .sl{font-size:0.68rem;font-weight:600;text-transform:uppercase;letter-spacing:0.06em;color:var(--muted)}
.stat .sv{font-size:2rem;font-weight:700;line-height:1.1;margin-top:0.3rem}
.stat .ss{font-size:0.72rem;color:var(--muted);margin-top:0.2rem}
.stat.s-tot{border-left:4px solid #334155}.stat.s-tot .sv{color:#0f172a}
.stat.s-h{border-left:4px solid #dc2626}.stat.s-h .sv{color:#dc2626}
.stat.s-m{border-left:4px solid #d97706}.stat.s-m .sv{color:#d97706}
.stat.s-l{border-left:4px solid #ca8a04}.stat.s-l .sv{color:#ca8a04}
.stat.s-i{border-left:4px solid #2563eb}.stat.s-i .sv{color:#2563eb}
.stat.s-tp{border-left:4px solid #16a34a}.stat.s-tp .sv{color:#16a34a}
.stat.s-fp{border-left:4px solid #94a3b8}.stat.s-fp .sv{color:#94a3b8}
/* Risk overview */
.risk-row{display:grid;grid-template-columns:1fr 1fr;gap:2rem}
@media(max-width:620px){.risk-row{grid-template-columns:1fr}}
.bar-list{list-style:none;display:flex;flex-direction:column;gap:0.85rem}
.bar-hdr{display:flex;justify-content:space-between;margin-bottom:0.3rem}
.bar-lbl{font-size:0.78rem;font-weight:600}
.bar-cnt{font-size:0.78rem;font-weight:700;color:var(--muted)}
.bar-track{background:var(--bg);border-radius:4px;height:8px;overflow:hidden}
.bar-fill{height:100%;border-radius:4px}
/* AI overview */
.ai-overview{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:1rem;margin-top:1rem}
.ai-stat{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:0.85rem 1rem;text-align:center}
.ai-stat .an{font-size:1.6rem;font-weight:700}
.ai-stat .al{font-size:0.7rem;font-weight:600;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted);margin-top:0.2rem}
/* Scan config */
.cfg-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem}
.cfg-item{background:var(--bg);border-radius:8px;padding:0.9rem 1rem}
.cfg-lbl{font-size:0.68rem;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:var(--muted);margin-bottom:0.35rem}
.cfg-val{font-size:0.88rem;font-weight:600;color:var(--text)}
/* Finding cards */
.finding{border:1px solid var(--border);border-radius:10px;margin-bottom:1rem;overflow:hidden}
.fhdr{display:grid;grid-template-columns:28px auto 1fr auto auto auto 20px;align-items:center;gap:0.65rem;padding:0.85rem 1.1rem;background:var(--bg);cursor:pointer;user-select:none;transition:background 0.15s}
.fhdr:hover{background:#f1f5f9}
.fnum{font-size:0.68rem;font-weight:700;color:var(--subtle)}
.fname{font-weight:600;font-size:0.9rem}
.dtag{font-size:0.68rem;font-weight:700;padding:0.2rem 0.55rem;border-radius:12px;border:1px solid;white-space:nowrap;letter-spacing:0.04em}
.conf-inline{font-size:0.78rem;font-weight:700;white-space:nowrap}
.finst{font-size:0.72rem;color:var(--muted);white-space:nowrap}
.ftog{color:var(--muted);font-size:0.9rem;transition:transform 0.2s}
.rbadge{display:inline-flex;align-items:center;padding:0.18rem 0.6rem;border-radius:20px;font-size:0.68rem;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;white-space:nowrap}
.rHigh{background:#fef2f2;color:#dc2626;border:1px solid #fca5a5}
.rMedium{background:#fffbeb;color:#d97706;border:1px solid #fcd34d}
.rLow{background:#fefce8;color:#ca8a04;border:1px solid #fde047}
.rInformational{background:#eff6ff;color:#2563eb;border:1px solid #93c5fd}
.fbody{padding:1.4rem;border-top:1px solid var(--border);display:none}
.fbody.open{display:block}
/* Finding body */
.pills{display:flex;flex-wrap:wrap;gap:0.4rem;margin-bottom:1.1rem}
.pill{font-size:0.7rem;font-weight:600;padding:0.18rem 0.55rem;border-radius:4px;border:1px solid}
.p-cwe{background:#ede9fe;color:#5b21b6;border-color:#c4b5fd}
.p-owasp{background:#e0f2fe;color:#0369a1;border-color:#bae6fd}
.p-wasc{background:#f0fdf4;color:#15803d;border-color:#bbf7d0}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:1.1rem;margin-bottom:1.1rem}
@media(max-width:600px){.grid2{grid-template-columns:1fr}}
.slabel{font-size:0.68rem;font-weight:700;text-transform:uppercase;letter-spacing:0.07em;color:var(--muted);margin-bottom:0.4rem}
.stext{font-size:0.83rem;color:#334155;line-height:1.65}
/* AI panel */
.ai-panel{border:1px solid;border-radius:8px;padding:1.1rem 1.25rem;margin-bottom:1.1rem}
.ai-header{display:flex;align-items:center;gap:0.75rem;margin-bottom:0.75rem;flex-wrap:wrap}
.ai-title{font-size:0.72rem;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:var(--muted)}
.ai-badge{font-size:0.78rem;font-weight:700}
.ai-mode{font-size:0.68rem;background:#f1f5f9;color:#64748b;border:1px solid #e2e8f0;border-radius:4px;padding:0.15rem 0.5rem}
.conf-row{display:flex;align-items:center;gap:0.75rem;margin-bottom:0.75rem}
.conf-label{font-size:0.72rem;font-weight:600;color:var(--muted);white-space:nowrap;min-width:75px}
.conf-track{flex:1;background:#e2e8f0;border-radius:4px;height:7px;overflow:hidden}
.conf-fill{height:100%;border-radius:4px;transition:width 0.4s}
.conf-pct{font-size:0.78rem;font-weight:700;white-space:nowrap;min-width:35px;text-align:right}
.ai-reasoning{font-size:0.82rem;color:#334155;line-height:1.6}
.ai-reason-label{font-weight:700;color:var(--muted)}
/* Endpoints */
.ep-list{display:flex;flex-wrap:wrap;gap:0.3rem;margin-top:0.35rem}
.ep{background:#f0f9ff;color:#0369a1;border:1px solid #bae6fd;border-radius:4px;padding:0.15rem 0.5rem;font-size:0.7rem;font-family:'Consolas','Cascadia Code',monospace;word-break:break-all}
.ev-block{background:#0f172a;color:#e2e8f0;border-radius:8px;padding:0.85rem 1rem;font-family:'Consolas','Cascadia Code',monospace;font-size:0.73rem;line-height:1.6;overflow-x:auto;white-space:pre-wrap;word-break:break-all;margin-top:0.4rem;margin-bottom:1.1rem}
.muted-sm{font-size:0.75rem;color:var(--muted)}
/* Remediation panel */
.rem-panel{background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:1.1rem 1.25rem}
.rem-title{font-size:0.72rem;font-weight:700;text-transform:uppercase;letter-spacing:0.07em;color:#15803d;margin-bottom:0.75rem}
.rem-row{display:grid;grid-template-columns:85px 1fr;gap:0.5rem;margin-bottom:0.55rem}
.rem-key{font-size:0.72rem;font-weight:700;color:#166534;padding-top:0.1rem}
.rem-val{font-size:0.82rem;color:#14532d;line-height:1.55}
.refs{display:flex;flex-wrap:wrap;gap:0.35rem}
.refs a{font-size:0.7rem;color:#3b82f6;background:#eff6ff;border:1px solid #bae6fd;border-radius:4px;padding:0.12rem 0.45rem}
/* Table */
table{width:100%;border-collapse:collapse;font-size:0.82rem}
thead tr{background:var(--navy);color:#fff}
thead th{padding:0.7rem 0.9rem;text-align:left;font-weight:600;font-size:0.7rem;text-transform:uppercase;letter-spacing:0.05em}
tbody tr{border-bottom:1px solid var(--border)}
tbody tr:hover{background:var(--bg)}
tbody td{padding:0.7rem 0.9rem;vertical-align:top}
.fw6{font-weight:600}
.mono{font-family:monospace;font-size:0.75rem}
.ptag{display:inline-block;padding:0.15rem 0.5rem;border-radius:4px;font-size:0.68rem;font-weight:700;text-transform:uppercase}
.p-imm{background:#fee2e2;color:#991b1b}.p-short{background:#ffedd5;color:#9a3412}
.p-plan{background:#fef9c3;color:#854d0e}.p-mon{background:#dbeafe;color:#1e40af}
/* Footer */
footer{text-align:center;padding:2rem;color:var(--subtle);font-size:0.75rem;border-top:1px solid var(--border);margin-top:1rem}
@media print{body{background:#fff}.fbody{display:block!important}.ftog{display:none}.section{break-inside:avoid}}
</style>
</head>
<body>

<div class="rpt-header">
  <div class="hdr-top">
    <div>
      <div class="hdr-title">Web Application Security Assessment Report</div>
      <div class="hdr-h1">Security Scan Report</div>
      <div class="hdr-url">${esc(targetUrl)}</div>
    </div>
    <div class="hdr-badges">
      <span class="badge-conf">Confidential</span>
      <span class="badge-auth" style="background:${authBg};color:${authClr}">${authLabel} Scan</span>
      <span class="badge-risk" style="background:${riskClr};color:#fff">${overall} Risk</span>
    </div>
  </div>
  <div class="hdr-meta">
    <div class="hdr-meta-item"><div class="ml">Scan Date</div><div class="mv">${esc(scanDate)} at ${esc(scanTime)}</div></div>
    <div class="hdr-meta-item"><div class="ml">Scan ID</div><div class="mv" style="font-family:monospace;font-size:0.78rem">${esc(scanId)}</div></div>
    <div class="hdr-meta-item"><div class="ml">Duration</div><div class="mv">${esc(durStr)}</div></div>
    <div class="hdr-meta-item"><div class="ml">Scanner</div><div class="mv">OWASP ZAP 2.16.1</div></div>
    <div class="hdr-meta-item"><div class="ml">AI Analysis</div><div class="mv">${claudeEnabled ? "Claude AI (CLI)" : "ZAP-only mode"}</div></div>
    <div class="hdr-meta-item"><div class="ml">Auth Type</div><div class="mv">${esc(authType)}</div></div>
  </div>
</div>

<div class="container">

<!-- 1 · Executive Summary -->
<div class="section">
  <div class="stitle"><span class="num">1</span> Executive Summary</div>
  <p style="font-size:0.87rem;color:#334155;line-height:1.7;margin-bottom:1.4rem">
    An automated security assessment of <strong>${esc(targetUrl)}</strong> was conducted using OWASP ZAP with ${authLabel.toLowerCase()} access.
    The scan identified <strong>${totalFindings} security findings</strong>, validated by ${claudeEnabled ? "Claude AI analysis" : "ZAP scanner (no AI filtering)"}.
    The application presents a <strong style="color:${riskClr}">${overall}-risk security posture</strong> requiring attention across multiple OWASP Top 10 categories.
  </p>
  <div class="stat-grid">
    <div class="stat s-tot"><div class="sl">Total Findings</div><div class="sv">${totalFindings}</div><div class="ss">All severity levels</div></div>
    <div class="stat s-h"><div class="sl">High Risk</div><div class="sv">${counts.High}</div><div class="ss">Immediate action</div></div>
    <div class="stat s-m"><div class="sl">Medium Risk</div><div class="sv">${counts.Medium}</div><div class="ss">Within 30 days</div></div>
    <div class="stat s-l"><div class="sl">Low Risk</div><div class="sv">${counts.Low}</div><div class="ss">Plan remediation</div></div>
    <div class="stat s-i"><div class="sl">Informational</div><div class="sv">${counts.Informational}</div><div class="ss">Monitor</div></div>
    <div class="stat s-tp"><div class="sl">True Positives</div><div class="sv">${tpItems.length}</div><div class="ss">Confirmed issues</div></div>
    <div class="stat s-fp"><div class="sl">False Positives</div><div class="sv">${fpItems.length}</div><div class="ss">Filtered out</div></div>
  </div>
  <div class="risk-row">
    <div style="display:flex;flex-direction:column;align-items:center;gap:1rem">
      ${chart}
      <div style="display:flex;flex-wrap:wrap;gap:0.5rem;justify-content:center">
        ${["High","Medium","Low","Informational"].map(r => `<span style="display:inline-flex;align-items:center;gap:0.3rem;font-size:0.72rem;font-weight:600;color:${riskColor(r)}"><span style="width:10px;height:10px;border-radius:50%;background:${riskColor(r)};display:inline-block"></span>${r}: ${counts[r]}</span>`).join("")}
      </div>
    </div>
    <div>
      <div class="slabel" style="margin-bottom:0.75rem">Risk Breakdown</div>
      <ul class="bar-list" style="margin-bottom:1.5rem">
        ${["High","Medium","Low","Informational"].map(r => `<li>
          <div class="bar-hdr"><span class="bar-lbl" style="color:${riskColor(r)}">${r}</span><span class="bar-cnt">${counts[r]} (${barW(counts[r])}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${barW(counts[r])}%;background:${riskColor(r)}"></div></div>
        </li>`).join("")}
      </ul>
      <div class="slabel" style="margin-bottom:0.5rem">Key Observations</div>
      <ul style="list-style:none;display:flex;flex-direction:column;gap:0.45rem">${obsHtml}</ul>
    </div>
  </div>
</div>

<!-- 2 · AI Analysis Overview -->
<div class="section">
  <div class="stitle"><span class="num">2</span> AI Analysis Overview</div>
  ${!claudeEnabled ? `<div style="background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:1rem 1.25rem;font-size:0.85rem;color:#92400e">
    <strong>ZAP-only mode</strong> — Claude AI analysis was not performed. All ZAP findings are included for manual review. Set <code>CLAUDE_ANALYSIS_ENABLED=true</code> to enable AI validation.
  </div>` : `
  <p style="font-size:0.85rem;color:#334155;margin-bottom:1rem">Claude AI analysed all ${totalFindings} ZAP findings for true positive / false positive classification. Each finding shows the AI decision, confidence score, and reasoning in its detail panel.</p>
  <div class="ai-overview">
    <div class="ai-stat"><div class="an" style="color:#16a34a">${tpItems.length}</div><div class="al">True Positives</div></div>
    <div class="ai-stat"><div class="an" style="color:#94a3b8">${fpItems.length}</div><div class="al">False Positives</div></div>
    <div class="ai-stat"><div class="an" style="color:${confColor(avgConf)}">${avgConf}%</div><div class="al">Avg Confidence</div></div>
    <div class="ai-stat"><div class="an" style="color:#2563eb">${totalFindings}</div><div class="al">Total Analysed</div></div>
  </div>
  ${fpItems.length > 0 ? `<div style="margin-top:1rem;font-size:0.82rem;color:var(--muted);background:var(--bg);border-radius:6px;padding:0.75rem 1rem">
    <strong>Filtered FP findings:</strong> ${fpItems.map(f => `<span class="rbadge rInformational" style="margin:0 0.2rem">${esc(f.type)}</span>`).join("")}
  </div>` : ""}
  `}
</div>

<!-- 3 · Scan Configuration -->
<div class="section">
  <div class="stitle"><span class="num">3</span> Scan Configuration</div>
  <div class="cfg-grid">
    <div class="cfg-item"><div class="cfg-lbl">Target URL</div><div class="cfg-val" style="word-break:break-all;font-size:0.82rem">${esc(targetUrl)}</div></div>
    <div class="cfg-item"><div class="cfg-lbl">Authentication</div><div class="cfg-val" style="color:${authClr}">${esc(authType === "none" ? "Unauthenticated" : authType)}</div></div>
    <div class="cfg-item"><div class="cfg-lbl">Scanner</div><div class="cfg-val">OWASP ZAP 2.16.1</div></div>
    <div class="cfg-item"><div class="cfg-lbl">Scan Type</div><div class="cfg-val">Active + Passive</div></div>
    <div class="cfg-item"><div class="cfg-lbl">AI Analysis</div><div class="cfg-val">${claudeEnabled ? "Claude AI (claude CLI)" : "Disabled"}</div></div>
    <div class="cfg-item"><div class="cfg-lbl">Duration</div><div class="cfg-val">${esc(durStr)}</div></div>
    <div class="cfg-item"><div class="cfg-lbl">Scan Date</div><div class="cfg-val">${esc(scanDate)}</div></div>
    <div class="cfg-item"><div class="cfg-lbl">Scan ID</div><div class="cfg-val" style="font-family:monospace;font-size:0.75rem">${esc(scanId)}</div></div>
  </div>
</div>

<!-- 4 · Detailed Findings -->
<div class="section">
  <div class="stitle"><span class="num">4</span> Detailed Findings</div>
  ${sorted.length === 0
    ? '<p class="muted-sm" style="text-align:center;padding:2rem">No findings to display.</p>'
    : `<p style="font-size:0.82rem;color:var(--muted);margin-bottom:1.25rem">Click any finding to expand details including AI analysis, evidence, affected endpoints, and remediation guidance.</p>` + cards}
</div>

<!-- 5 · Remediation Plan -->
<div class="section">
  <div class="stitle"><span class="num">5</span> Remediation Plan</div>
  <p style="font-size:0.83rem;color:var(--muted);margin-bottom:1.25rem">Findings ordered by risk. Immediate = within 7 days · Short-term = 30 days · Planned = 90 days · Monitor = ongoing.</p>
  ${remTbl}
</div>

</div><!-- /container -->

<footer>
  Generated by ZAP Scan Agent &nbsp;·&nbsp; OWASP ZAP 2.16.1 &nbsp;·&nbsp; Claude AI &nbsp;·&nbsp; ${esc(scanDate)}
  <br>This report is <strong>confidential</strong> and intended for authorised recipients only. Do not distribute without approval.
</footer>

<script>
function toggle(i) {
  var b = document.getElementById('body'+i);
  var t = document.getElementById('tog'+i);
  var open = b.classList.toggle('open');
  t.textContent = open ? '▾' : '▸';
}
// Auto-open first 3 findings
[1,2,3].forEach(function(i){ var el = document.getElementById('body'+i); if(el){ el.classList.add('open'); var t=document.getElementById('tog'+i); if(t) t.textContent='▾'; }});
</script>
</body>
</html>`;
}

module.exports = { generateHtmlReport };
