"""Generates client-ready self-contained HTML, Markdown, and JSON security reports.

Built directly from the project's Report files/report_generator.py template with:
- Input schema normalization supporting both triage.py/orchestrator.js output and sample_report_data.json
- Strict offline Content-Security-Policy meta tag & full HTML escaping
- Compatible write_reports(), generate_reports(), generate_html(), generate_markdown(), generate_json() APIs
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from .skill_mapper import RISK_COLORS, RISK_ORDER, get_cvss, get_skill_for_finding, normalize_risk
except ImportError:
    from skill_mapper import RISK_COLORS, RISK_ORDER, get_cvss, get_skill_for_finding, normalize_risk


SEVERITY_BADGE = {
    "Critical": "danger",
    "High": "danger",
    "Medium": "warning",
    "Low": "secondary",
    "Informational": "info",
}
RISK_BADGE = {
    "High": "danger",
    "Medium": "warning",
    "Low": "secondary",
    "Informational": "info",
}

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]
SEV_COLORS = {
    "Critical": "#7F1D1D",
    "High": "#DC2626",
    "Medium": "#EA580C",
    "Low": "#CA8A04",
    "Informational": "#2563EB",
}
STATUS_LABEL = {"TP": "Confirmed", "Unverified": "Needs Validation", "FP": "False Positive"}
STATUS_RANK = {"TP": 0, "Unverified": 1, "FP": 2}
SCORE_RANGE = {
    "Critical": (9.0, 10.0),
    "High": (7.0, 8.9),
    "Medium": (4.0, 6.9),
    "Low": (0.1, 3.9),
    "Informational": (0.0, 0.0),
}

REPORT_CSS = """
:root{--navy:#0B1F3A;--navy2:#13335C;--ink:#1F2937;--muted:#6B7280;--line:#E5E7EB;--soft:#F3F6FA;
--tp:#15803D;--uv:#B45309;--fp:#6B7280;--accent:#1D4ED8}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:#EEF2F7;color:var(--ink);font:14px/1.55 "Segoe UI",system-ui,-apple-system,Arial,sans-serif}
a{color:var(--accent)}
.cover{background:radial-gradient(900px 300px at 85% -10%,rgba(56,189,248,.28),transparent 60%),linear-gradient(120deg,#07162C,#0B1F3A 55%,#14407A);color:#fff;position:relative;overflow:hidden;border-bottom:4px solid #2563EB}
.cover:before{content:"";position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.045) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.045) 1px,transparent 1px);background-size:34px 34px;-webkit-mask-image:linear-gradient(to bottom,#000,transparent 85%);mask-image:linear-gradient(to bottom,#000,transparent 85%)}
.cover .wrap{position:relative}
.wrap{max-width:1100px;margin:0 auto;padding:0 28px}
.topline{border-bottom:1px solid rgba(255,255,255,.12);padding:16px 0}
.topline .wrap{display:flex;align-items:center;justify-content:space-between}
.brand{display:flex;align-items:center;gap:13px}
.brand-name{font-size:20px;font-weight:800;letter-spacing:.14em;line-height:1.1}
.brand-name span{color:#38BDF8}
.brand-sub{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#9FB3CC;margin-top:3px}
.logo{filter:drop-shadow(0 4px 10px rgba(37,99,235,.55))}
.hero{padding:38px 28px 40px}
.cover .eyebrow{letter-spacing:.16em;text-transform:uppercase;font-size:12px;font-weight:700;color:#7DD3FC}
.cover h1{margin:8px 0 8px;font-size:34px;line-height:1.18;font-weight:700;letter-spacing:-.01em}
.cover .sub{color:#CBD5E1;font-size:16px;overflow-wrap:anywhere}
.chips{display:flex;flex-wrap:wrap;gap:10px;margin-top:22px}
.chip{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.18);border-radius:999px;padding:5px 14px;font-size:12.5px;color:#E2E8F0;overflow-wrap:anywhere}
.chip b{color:#7DD3FC;font-weight:700;text-transform:uppercase;letter-spacing:.08em;font-size:10.5px;margin-right:6px}
.conf{border:1px solid rgba(255,255,255,.4);border-radius:4px;padding:3px 11px;font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#E2E8F0}
.nav{position:sticky;top:0;z-index:10;background:#fff;border-bottom:1px solid var(--line)}
.nav .wrap{display:flex;gap:4px;flex-wrap:wrap;padding-top:0;padding-bottom:0}
.nav a{padding:13px 14px;color:#374151;text-decoration:none;font-weight:600;font-size:13px;border-bottom:3px solid transparent}
.nav a:hover{color:var(--accent);border-bottom-color:var(--accent)}
main{padding:26px 0 40px}
section.block{background:#fff;border:1px solid var(--line);border-radius:10px;padding:26px 28px;margin-bottom:22px;scroll-margin-top:60px}
h2{margin:0 0 16px;font-size:19px;color:var(--navy);padding-bottom:10px;border-bottom:2px solid var(--line)}
h3{margin:18px 0 8px;font-size:13px;text-transform:uppercase;letter-spacing:.07em;color:var(--navy2)}
p{margin:0 0 10px}
.meta{display:grid;grid-template-columns:repeat(3,1fr);gap:0;border:1px solid var(--line);border-radius:8px;overflow:hidden}
.meta div{padding:12px 16px;border-bottom:1px solid var(--line);border-right:1px solid var(--line)}
.meta div:nth-child(3n){border-right:0}
.meta div:nth-last-child(-n+3){border-bottom:0}
.meta dt{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:700}
.meta dd{margin:2px 0 0;font-weight:600;overflow-wrap:anywhere}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0}
.kpi{border:1px solid var(--line);border-top:4px solid var(--navy2);border-radius:8px;padding:14px 16px;background:var(--soft)}
.kpi.tp{border-top-color:var(--tp)}.kpi.uv{border-top-color:var(--uv)}.kpi.fp{border-top-color:var(--fp)}
.kpi b{display:block;font-size:30px;line-height:1.1;color:var(--navy)}
.kpi span{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;font-weight:700}
.rating{display:inline-block;padding:4px 14px;border-radius:999px;color:#fff;font-weight:700;font-size:13px;vertical-align:middle}
.two{display:grid;grid-template-columns:1fr 1fr;gap:26px;align-items:start}
.chart-title{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:700;margin-bottom:10px}
.bar-row{display:grid;grid-template-columns:110px 1fr 34px;gap:10px;align-items:center;margin:9px 0;font-size:13px}
.track{height:12px;background:#EDF1F6;border-radius:6px;overflow:hidden}
.fill{display:block;height:100%;border-radius:6px}
.donut-wrap{display:flex;align-items:center;gap:22px}
.legend div{display:flex;align-items:center;gap:8px;margin:7px 0;font-size:13px}
.dot{width:11px;height:11px;border-radius:3px;display:inline-block}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:var(--soft);text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:#4B5563;padding:9px 10px;border-bottom:2px solid var(--line)}
td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:0}
td.num,th.num{text-align:center;width:90px}
.sev{display:inline-block;padding:2px 10px;border-radius:4px;color:#fff;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;white-space:nowrap}
.st{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700;white-space:nowrap;border:1px solid}
.st-TP{color:var(--tp);background:#ECFDF3;border-color:#A7F3D0}
.st-Unverified{color:var(--uv);background:#FFFBEB;border-color:#FDE68A}
.st-FP{color:var(--fp);background:#F3F4F6;border-color:#D1D5DB}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:14px}
.tabs{display:flex;flex-wrap:wrap;gap:6px}
.tab{border:1px solid #CBD5E1;background:#fff;color:#374151;border-radius:6px;padding:7px 12px;font:600 13px "Segoe UI",sans-serif;cursor:pointer}
.tab:hover{border-color:var(--accent);color:var(--accent)}
.tab.active{background:var(--navy);border-color:var(--navy);color:#fff}
.tab small{opacity:.8;font-weight:600}
.toolbar select,.toolbar input{border:1px solid #CBD5E1;border-radius:6px;padding:7px 10px;font:13px "Segoe UI",sans-serif;background:#fff;color:var(--ink)}
.toolbar input{min-width:220px;flex:1}
.btn{border:1px solid #CBD5E1;background:#fff;border-radius:6px;padding:7px 12px;font:600 13px "Segoe UI",sans-serif;cursor:pointer;color:#374151}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.count{color:var(--muted);font-size:13px;margin:0 0 12px}
.empty{padding:24px;text-align:center;color:var(--muted);border:1px dashed #CBD5E1;border-radius:8px}
details.finding{border:1px solid var(--line);border-left:5px solid var(--sevc);border-radius:8px;margin-bottom:12px;background:#fff}
details.finding>summary,.fhead{display:grid;grid-template-columns:20px 84px minmax(0,1fr) 84px 118px 160px;gap:12px;align-items:center}
details.finding>summary{list-style:none;cursor:pointer;padding:13px 16px}
.fhead{padding:0 21px 8px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.fhead span:nth-child(n+4),details.finding>summary>span:nth-child(n+4){text-align:center}
details.finding>summary .sev,details.finding>summary .st{display:block;width:100%;text-align:center}
.finst{color:var(--muted);font-weight:600}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:0 0 22px}
.stat{border:1px solid var(--line);border-radius:8px;padding:12px 16px;background:#fff}
.stat b{display:block;font-size:22px;color:var(--navy)}.stat span{font-size:12px;color:var(--muted)}
.tag{display:inline-block;font-size:10px;letter-spacing:.1em;text-transform:uppercase;font-weight:700;color:#1D4ED8;background:#EFF6FF;border:1px solid #BFDBFE;border-radius:4px;padding:1px 7px;margin-left:8px;vertical-align:middle}
.lead{font-size:15px;line-height:1.65}
ol.prio{padding-left:20px}ol.prio li{margin:6px 0}
details.finding>summary::-webkit-details-marker{display:none}
details.finding>summary:hover{background:var(--soft)}
.chev{width:7px;height:7px;border-right:2px solid #6B7280;border-bottom:2px solid #6B7280;transform:rotate(-45deg);transition:transform .2s;justify-self:center}
details[open]>summary .chev{transform:rotate(45deg)}
.fid{font-family:Consolas,monospace;font-weight:700;color:var(--muted);font-size:12px}
.fname{font-weight:700;color:var(--navy);overflow-wrap:anywhere}
.fbody{padding:4px 22px 20px;border-top:1px solid var(--line)}
.facts{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0 4px}
.facts div{background:var(--soft);border-radius:6px;padding:8px 12px}
.facts dt{font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:700}
.facts dd{margin:1px 0 0;font-weight:600;overflow-wrap:anywhere}
code{font-family:Consolas,"Courier New",monospace;font-size:12px;background:#F1F5F9;border:1px solid #E2E8F0;border-radius:4px;padding:1px 5px;overflow-wrap:anywhere}
ol,ul{margin:0 0 8px;padding-left:22px}
li{margin:3px 0}
.note{background:#F8FAFC;border-left:4px solid #94A3B8;padding:10px 14px;border-radius:0 6px 6px 0;margin:0 0 10px}
.sevdef td:first-child{width:130px}
.inst-wrap{max-height:460px;overflow:auto;border:1px solid var(--line);border-radius:8px}
.inst-wrap th{position:sticky;top:0;z-index:1}
td code{white-space:pre-wrap;word-break:break-word}
details.more{margin:-2px 0 10px}
details.more>summary{cursor:pointer;color:var(--accent);font-size:12.5px;font-weight:600;list-style:none}
details.more>summary::-webkit-details-marker{display:none}
details.more>summary:before{content:"+ ";font-weight:700}
details.more[open]>summary:before{content:"- "}
details.more p{margin:8px 0 0;color:#4B5563;font-size:13px}
footer{color:var(--muted);font-size:12px;text-align:center;padding:6px 0 30px}
@media (max-width:860px){.meta,.kpis,.two,.facts,.stats{grid-template-columns:1fr 1fr}.meta div{border-right:0!important}
.fhead{display:none}details.finding>summary{display:flex;flex-wrap:wrap}details.finding>summary .fname{flex:1 1 60%}details.finding>summary .sev,details.finding>summary .st{width:auto}}
@media (max-width:560px){.meta,.kpis,.two,.facts,.stats{grid-template-columns:1fr}}
@media print{body{background:#fff;font-size:12px}.nav,.toolbar,.no-print{display:none!important}
.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}
section.block{border:0;padding:0;margin-bottom:18px;break-inside:auto}
details.finding{break-inside:avoid}.sev,.rating,.fill,.dot{-webkit-print-color-adjust:exact;print-color-adjust:exact}
@page{margin:14mm}}
"""

REPORT_JS = """
(function(){
  var state={status:'actionable',sev:'',q:''};
  var tabs=document.querySelectorAll('[data-tab]');
  var items=document.querySelectorAll('[data-finding]');
  var sevSel=document.getElementById('sevFilter');
  var search=document.getElementById('searchBox');
  function matchStatus(st){
    if(state.status==='all')return true;
    if(state.status==='actionable')return st==='TP'||st==='Unverified';
    return st===state.status;
  }
  function apply(){
    var q=state.q.toLowerCase(),shown=0;
    items.forEach(function(el){
      var ok=matchStatus(el.dataset.status)&&(!state.sev||el.dataset.sev===state.sev)&&(!q||el.dataset.text.indexOf(q)>-1);
      el.hidden=!ok;
      if(ok&&el.tagName==='DETAILS')shown++;
    });
    document.getElementById('visibleCount').textContent=shown;
    document.getElementById('noMatch').hidden=shown>0||items.length===0;
  }
  tabs.forEach(function(t){t.addEventListener('click',function(){
    tabs.forEach(function(b){b.classList.remove('active')});
    t.classList.add('active');state.status=t.dataset.tab;apply();
  })});
  sevSel.addEventListener('change',function(){state.sev=sevSel.value;apply()});
  search.addEventListener('input',function(){state.q=search.value.trim();apply()});
  function setAll(open){document.querySelectorAll('details.finding').forEach(function(d){if(!d.hidden)d.open=open})}
  document.getElementById('expandAll').addEventListener('click',function(){setAll(true)});
  document.getElementById('collapseAll').addEventListener('click',function(){setAll(false)});
  document.getElementById('printBtn').addEventListener('click',function(){window.print()});
  document.querySelectorAll('a.jump').forEach(function(a){a.addEventListener('click',function(){
    var d=document.getElementById(a.getAttribute('href').slice(1));
    if(d){
      if(d.hidden){state.status='all';state.sev='';state.q='';sevSel.value='';search.value='';
        tabs.forEach(function(b){b.classList.toggle('active',b.dataset.tab==='all')});apply()}
      d.open=true}
  })});
  window.addEventListener('beforeprint',function(){document.querySelectorAll('details.finding').forEach(function(d){d.open=true})});
  apply();
})();
"""


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _short(text: Any, limit: int = 240) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _norm_risk(value: Any) -> str:
    text = str(value or "").strip().title()
    if text in ("Info", "Informational", "Information"):
        return "Informational"
    if text in SEV_ORDER:
        return text
    return normalize_risk(value)


def _normalize_finding(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize both orchestrator/triage.py dicts and sample_report_data.json dicts."""
    f = dict(raw)
    risk = _norm_risk(f.get("risk"))
    f["risk"] = risk

    # Normalize status -> TP / FP / Unverified
    dec = f.get("tpfp_decision")
    if dec not in ("TP", "FP", "Unverified"):
        status_str = str(f.get("status") or "").strip().lower()
        if status_str in ("confirmed", "tp", "true positive"):
            dec = "TP"
        elif status_str in ("false positive", "fp"):
            dec = "FP"
        else:
            dec = "Unverified"
    f["tpfp_decision"] = dec

    # Normalize confidence -> 0..100 int
    if f.get("tpfp_confidence") is None:
        ai_conf = f.get("ai_confidence")
        if ai_conf is not None:
            try:
                val = float(ai_conf)
                f["tpfp_confidence"] = int(round(val * 100)) if val <= 1.0 else int(round(val))
            except (TypeError, ValueError):
                pass
    if not f.get("tpfp_reasoning"):
        f["tpfp_reasoning"] = f.get("reason") or ""

    # Normalize CWE, plugin ID, solution, instances
    if not f.get("cwe_id") and f.get("cweid"):
        f["cwe_id"] = str(f["cweid"])
    if not f.get("plugin_id") and f.get("pluginId"):
        f["plugin_id"] = str(f["pluginId"])
    if not f.get("solution") and f.get("remediation"):
        f["solution"] = str(f["remediation"])

    ev_list = f.get("evidence_list") or f.get("instances") or []
    all_inst = f.get("all_instances") or ev_list
    f["evidence_list"] = ev_list
    f["all_instances"] = all_inst
    f["instance_count"] = int(f.get("instance_count") or f.get("instanceCount") or len(all_inst) or 0)

    # Normalize CVSS
    if not f.get("cvss"):
        score = f.get("cvss_score")
        if score is None and risk != "Informational":
            skill = get_skill_for_finding(f.get("name", ""), f.get("plugin_id"))
            score = get_cvss(skill, risk)
        if score is not None:
            f["cvss"] = {"score": float(score), "vector": "", "severity": risk}

    return f


def _normalize_report_data(report_data: dict[str, Any]) -> dict[str, Any]:
    """Accept both {scanMetadata, findings} and sample_report_data.json structure."""
    meta = report_data.get("scanMetadata") or report_data.get("metadata") or {}
    norm_findings = [_normalize_finding(f) for f in (report_data.get("findings") or []) if isinstance(f, dict)]

    by_risk: dict[str, int] = {}
    for f in norm_findings:
        by_risk[f["risk"]] = by_risk.get(f["risk"], 0) + 1

    tp_count = sum(1 for f in norm_findings if f["tpfp_decision"] == "TP")
    fp_count = sum(1 for f in norm_findings if f["tpfp_decision"] == "FP")
    uv_count = sum(1 for f in norm_findings if f["tpfp_decision"] == "Unverified")
    total = len(norm_findings)

    return {
        **report_data,
        "target_url": report_data.get("target_url") or meta.get("targetUrl") or "Unknown target",
        "scan_date": report_data.get("scan_date") or meta.get("startedAt") or datetime.now().isoformat(),
        "scan_id": report_data.get("scan_id") or report_data.get("scanId") or meta.get("runId") or "N/A",
        "authentication": report_data.get("authentication") or meta.get("authMethod") or _auth_label(),
        "coverage": report_data.get("coverage") or meta.get("coverage"),
        "total_findings": total,
        "findings_by_risk": report_data.get("findings_by_risk") or by_risk,
        "tp_count": tp_count,
        "fp_count": fp_count,
        "unverified_count": uv_count,
        "fp_rate": round((fp_count / total) * 100, 1) if total else 0.0,
        "findings": norm_findings,
    }


def _score_from_risk(risk: str | None) -> float:
    return {"Critical": 9.8, "High": 8.0, "Medium": 5.5, "Low": 2.5, "Informational": 0.0}.get(str(risk), 0.0)


def _display_cvss(finding: dict[str, Any], risk: str) -> tuple[str, str]:
    low, high = SCORE_RANGE[risk]
    if risk == "Informational":
        return "N/A", ""
    cvss = finding.get("cvss") or {}
    try:
        score = float(cvss.get("score"))
    except (TypeError, ValueError):
        score = -1.0
    if not (low <= score <= high):
        score = _score_from_risk(risk)
    return f"{score:.1f}", str(cvss.get("vector") or "")


def _format_date(raw: Any) -> str:
    text = str(raw or "")
    try:
        return datetime.fromisoformat(text[:19]).strftime("%d %B %Y, %H:%M")
    except ValueError:
        return text[:19].replace("T", " ") or "N/A"


def _extract_links(reference: Any) -> list[str]:
    urls = re.findall(r"https?://[^\s<>\"']+", str(reference or ""))
    seen: list[str] = []
    for url in urls:
        url = url.rstrip(".,;)")
        if url not in seen:
            seen.append(url)
    return seen


def _clean_text(value: Any) -> str:
    text = re.sub(r"<[^>]+>", " ", str(value or ""))
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")


def _concise(text: Any, max_chars: int = 320, max_sentences: int = 2) -> str:
    text = _clean_text(text)
    if len(text) <= max_chars:
        return text
    kept: list[str] = []
    for sentence in _SENTENCE_SPLIT.split(text):
        candidate = " ".join(kept + [sentence])
        if kept and (len(candidate) > max_chars or len(kept) >= max_sentences):
            break
        kept.append(sentence)
    result = " ".join(kept)
    if len(result) > max_chars + 120:
        cut = max(result.rfind("; ", 0, max_chars), result.rfind(", ", 0, max_chars), result.rfind(" ", 0, max_chars))
        result = result[: cut if cut > 40 else max_chars].rstrip(",;: ") + "."
    return result


def _short_description(finding: dict[str, Any]) -> str:
    ai = _concise(finding.get("short_description") or "", 400, 3)
    return ai or _concise(finding.get("description") or "", 320, 2) or "No description was provided by the scanner."


def _full_description(finding: dict[str, Any]) -> str:
    full = _clean_text(finding.get("description") or "")
    return full if len(full) > len(_short_description(finding)) + 40 else ""


def _impact_text(finding: dict[str, Any]) -> str:
    text = _concise(finding.get("business_impact") or "", 300, 2)
    return text or "The business impact depends on the affected asset and the sensitivity of the data it handles."


def _owasp_label(finding: dict[str, Any]) -> str:
    name = str(finding.get("name") or "").lower()
    rules = [
        (("injection", "sql", "cross site scripting", "xss", "command", "template"), "A03:2021 Injection"),
        (("ssrf", "server side request"), "A10:2021 Server-Side Request Forgery"),
        (("csrf", "anti-csrf", "access control", "cors", "path traversal", "directory browsing", "idor"), "A01:2021 Broken Access Control"),
        (("tls", "ssl", "cipher", "hsts", "strict-transport", "insecure transport", "cryptograph"), "A02:2021 Cryptographic Failures"),
        (("auth", "session", "password", "credential"), "A07:2021 Identification and Authentication Failures"),
        (("vulnerable", "outdated", "component", "library", "js library"), "A06:2021 Vulnerable and Outdated Components"),
        (
            ("cookie", "header", "content security policy", "csp", "clickjack", "x-frame", "x-content-type",
             "cache", "information disclosure", "leaks", "version information", "suspicious comments",
             "misconfig", "debug", "error message"),
            "A05:2021 Security Misconfiguration",
        ),
    ]
    for needles, label in rules:
        if any(n in name for n in needles):
            return "OWASP: " + label
    return "OWASP category requires contextual review"


def _owasp_short(finding: dict[str, Any]) -> str:
    label = _owasp_label(finding).replace("OWASP: ", "")
    return "Not mapped to OWASP Top 10" if "requires contextual review" in label else label


def _url_path(uri: Any) -> str:
    try:
        parsed = urlparse(str(uri))
        return (parsed.path or "/")[:80]
    except ValueError:
        return str(uri)[:80]


def _theoretical_remediation(finding: dict[str, Any]) -> list[str]:
    source = _clean_text(finding.get("solution") or finding.get("remediation") or "")
    if source:
        sentences = [s.strip(" -") for s in re.split(r"(?<=[.!?])\s+", source) if s.strip()]
        if sentences:
            return sentences
    fix_focus = _clean_text(finding.get("fix_focus") or "")
    if fix_focus:
        return [fix_focus]
    return [
        "Review the affected feature with the application owner and confirm the intended security boundary.",
        "Apply the relevant OWASP control for this vulnerability class across all similar endpoints.",
        "Retest after remediation to confirm the exposure is closed without breaking expected business behavior.",
    ]


def _html_finding_model(finding: dict[str, Any]) -> dict[str, Any]:
    risk = _norm_risk(finding.get("risk"))
    decision = finding.get("tpfp_decision") or "Unverified"
    if decision not in ("TP", "FP"):
        decision = "Unverified"
    evidence = [e for e in (finding.get("evidence_list") or []) if isinstance(e, dict)]
    try:
        confidence = int(float(finding.get("tpfp_confidence")))
    except (TypeError, ValueError):
        confidence = None
    if confidence is not None and confidence <= 0:
        confidence = None
    score, vector = _display_cvss(finding, risk)
    reasoning = re.sub(r"^\[[^\]]+\]\s*", "", _clean_text(finding.get("tpfp_reasoning") or ""))
    cwe = str(finding.get("cwe_id") or "").strip()
    if cwe in ("", "0", "-1"):
        cwe = ""
    poc = [_clean_text(s) for s in (finding.get("poc_steps") or []) if _clean_text(s)]
    all_instances = [i for i in (finding.get("all_instances") or evidence) if isinstance(i, dict)]
    return {
        "name": re.sub(r"\s+", " ", str(finding.get("name") or "Unknown Vulnerability")).strip(),
        "risk": risk,
        "status": decision,
        "confidence": confidence,
        "score": score,
        "vector": vector,
        "description": _short_description(finding),
        "full_description": _full_description(finding),
        "impact": _impact_text(finding),
        "remediation": _theoretical_remediation(finding),
        "poc": poc,
        "owasp": _owasp_short(finding),
        "paths": sorted({_url_path(e.get("uri") or e.get("url")) for e in all_instances if (e.get("uri") or e.get("url"))}),
        "cwe": cwe,
        "evidence": evidence,
        "all_instances": all_instances,
        "instances": int(finding.get("instance_count") or len(all_instances) or 0),
        "reasoning": reasoning,
        "links": _extract_links(finding.get("reference")),
    }


def _render_donut(tp: int, uv: int, fp: int) -> str:
    total = tp + uv + fp
    radius, circ = 52, 2 * 3.14159265 * 52
    parts = [f'<circle cx="70" cy="70" r="{radius}" fill="none" stroke="#EDF1F6" stroke-width="18"/>']
    offset = 0.0
    if total:
        for value, color in ((tp, "#15803D"), (uv, "#D97706"), (fp, "#9CA3AF")):
            if not value:
                continue
            length = circ * value / total
            parts.append(
                f'<circle cx="70" cy="70" r="{radius}" fill="none" stroke="{color}" stroke-width="18" '
                f'stroke-dasharray="{length:.2f} {circ - length:.2f}" stroke-dashoffset="{-offset:.2f}" '
                f'transform="rotate(-90 70 70)"/>'
            )
            offset += length
    parts.append(f'<text x="70" y="68" text-anchor="middle" font-size="24" font-weight="700" fill="#0B1F3A">{total}</text>')
    parts.append('<text x="70" y="86" text-anchor="middle" font-size="10" fill="#6B7280">FINDINGS</text>')
    return f'<svg width="140" height="140" viewBox="0 0 140 140" role="img" aria-label="Validation status distribution">{"".join(parts)}</svg>'


def _render_bars(counts: dict[str, int]) -> str:
    peak = max(list(counts.values()) + [1])
    rows = []
    for label, count in counts.items():
        rows.append(
            f'<div class="bar-row"><span>{_esc(label)}</span>'
            f'<span class="track"><span class="fill" style="width:{count / peak * 100:.1f}%;background:{SEV_COLORS.get(label, "#1D4ED8")}"></span></span>'
            f'<strong>{count}</strong></div>'
        )
    return "".join(rows)


def _render_finding(f: dict[str, Any], fid: str) -> str:
    color = SEV_COLORS[f["risk"]]
    conf = f"{f['confidence']}%" if f["confidence"] is not None else "N/A"
    cwe_html = (
        f'<a href="https://cwe.mitre.org/data/definitions/{_esc(f["cwe"])}.html" target="_blank" rel="noopener noreferrer">CWE-{_esc(f["cwe"])}</a>'
        if f["cwe"].isdigit()
        else "Not mapped"
    )
    rows = []
    for ev in f["all_instances"]:
        url = ev.get("uri") or ev.get("url") or "N/A"
        attack = str(ev.get("attack") or "")
        proof = str(ev.get("evidence") or "")
        rows.append(
            "<tr>"
            f"<td>{_esc(ev.get('method') or 'GET')}</td>"
            f"<td>{_esc(url)}</td>"
            f"<td>{_esc(ev.get('param') or ev.get('parameter') or '-')}</td>"
            f"<td>{'<code>' + _esc(attack) + '</code>' if attack else '-'}</td>"
            f"<td>{'<code>' + _esc(proof) + '</code>' if proof else '-'}</td>"
            "</tr>"
        )
    inst_html = (
        '<div class="inst-wrap"><table><thead><tr><th>Method</th><th>URL</th><th>Parameter</th><th>Attack / Payload</th><th>Evidence</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
        if rows
        else '<p class="note">No instance-level detail was captured by the scanner.</p>'
    )
    poc_items = "".join("<li>" + _esc(step) + "</li>" for step in f["poc"])
    poc_html = "<h3>Steps to Reproduce</h3><ol>" + poc_items + "</ol>" if poc_items else ""
    link_items = "".join(
        '<li><a href="' + _esc(u) + '" target="_blank" rel="noopener noreferrer">' + _esc(u) + "</a></li>"
        for u in f["links"]
    )
    links_html = "<h3>References</h3><ul>" + link_items + "</ul>" if link_items else ""
    rem_html = "".join("<li>" + _esc(step) + "</li>" for step in f["remediation"])
    more_html = (
        '<details class="more"><summary>Full scanner description</summary><p>' + _esc(f["full_description"]) + "</p></details>"
        if f["full_description"]
        else ""
    )
    validation_html = f'<h3>Validation Assessment</h3><p>{_esc(f["reasoning"])}</p>' if f["reasoning"] else ""
    cvss_value = f["score"] + (' <small style="color:#6B7280">(estimated)</small>' if f["score"] != "N/A" else "")
    search_text = f"{fid} {f['name']} {f['risk']} {' '.join(str(e.get('uri') or '') for e in f['all_instances'])}".lower()
    return f"""
<details class="finding" id="{fid}" style="--sevc:{color}" data-finding data-status="{f['status']}" data-sev="{f['risk']}" data-text="{_esc(search_text)}">
  <summary><span class="chev"></span><span class="fid">{fid}</span><span class="fname">{_esc(f['name'])}</span><span class="finst">{f['instances']}</span>
    <span class="sev" style="background:{color}">{f['risk']}</span><span class="st st-{f['status']}">{STATUS_LABEL[f['status']]}</span></summary>
  <div class="fbody">
    <dl class="facts">
      <div><dt>Severity</dt><dd>{f['risk']}</dd></div>
      <div><dt>CVSS v3.1</dt><dd>{cvss_value}</dd></div>
      <div><dt>Validation Confidence</dt><dd>{conf}</dd></div>
      <div><dt>Affected Instances</dt><dd>{f['instances']}</dd></div>
      <div><dt>CWE</dt><dd>{cwe_html}</dd></div>
      <div style="grid-column:span 3"><dt>OWASP Top 10 Mapping</dt><dd>{_esc(f['owasp'])}</dd></div>
    </dl>
    <h3>Description</h3><p>{_esc(f['description'])}</p>{more_html}
    <h3>Business Impact</h3><p>{_esc(f['impact'])}</p>
    <h3>Affected Instances</h3>{inst_html}
    {poc_html}
    <h3>Recommended Remediation</h3><ul>{rem_html}</ul>
    {validation_html}
    {links_html}
  </div>
</details>"""


def _application_name_from_url(target: str) -> str:
    try:
        host = re.sub(r"^www\.", "", urlparse(target).netloc)
        return host or target
    except Exception:
        return target or "Security Assessment"


def _with_coverage(items: list[tuple[str, str]], coverage: Any) -> list[tuple[str, str]]:
    if not isinstance(coverage, dict):
        return items
    mode = "Deep scan" if coverage.get("mode") == "deep" else "Quick scan"
    auth_raw = str(coverage.get("authentication") or "none")
    login = {"none": "No login (public scan)", "not applied": "Login could not be applied to the scanner"}.get(
        auth_raw, auth_raw
    )

    urls = coverage.get("urlsFound") or {}
    js_urls, spider_urls = urls.get("javascriptSpider"), urls.get("spider")
    if js_urls is not None:
        crawled = f"{js_urls} (JavaScript crawl), {spider_urls if spider_urls is not None else 'n/a'} (standard crawl)"
    elif spider_urls is not None:
        crawled = f"{spider_urls} (standard crawl)"
    elif coverage.get("urlsReached") is not None:
        crawled = f"{coverage.get('urlsReached')} (standard crawl)"
    else:
        crawled = "Not reported by the quick scan"

    findings = coverage.get("findings") or {}
    limit_notes = [str(n) for n in (coverage.get("limitNotes") or []) if str(n).strip()]
    if coverage.get("activeScanRan", True):
        active = f"Completed ({findings.get('attackPayloads', 0)} attack payloads recorded)"
    else:
        active = "Did not run"
    seconds = int(coverage.get("durationSeconds") or coverage.get("elapsedSec") or 0)
    duration = f"{seconds // 60:02d}:{seconds % 60:02d}"

    out = []
    for key, value in items:
        if key == "Scan Type":
            value = mode
        elif key == "Authentication":
            value = login
        out.append((key, value))
    out += [("URLs Crawled", crawled), ("Active Scan", active), ("Scan Duration", duration)]
    if limit_notes:
        out.append(("Coverage Notes", "; ".join(limit_notes)))
    return out


def _infer_scan_type(report_data: dict[str, Any]) -> str:
    findings = report_data.get("findings", [])
    evidence = json.dumps([f.get("evidence_list", []) for f in findings[:10]], default=str).lower()
    return "API" if "/api/" in evidence or "application/json" in evidence else "Web"


def _auth_label() -> str:
    auth_type = (os.environ.get("ZAP_AUTH_TYPE") or "auto").strip().lower()
    if auth_type in ("none", "public"):
        return "No"
    if auth_type == "mfa":
        return "Yes - MFA flow"
    if auth_type == "form":
        return "Yes - Form login"
    return "Auto-detected"


def _generate_professional_html(raw_report_data: dict[str, Any]) -> str:
    report_data = _normalize_report_data(raw_report_data)
    target = str(report_data.get("target_url", "Unknown target"))
    scan_date = _format_date(report_data.get("scan_date") or datetime.now().isoformat())
    application = str(report_data.get("application_name") or _application_name_from_url(target))
    scan_type = str(report_data.get("scan_type") or _infer_scan_type(report_data))
    authentication = str(report_data.get("authentication") or _auth_label())
    scan_id = str(report_data.get("scan_id") or "N/A")

    models = [_html_finding_model(f) for f in report_data.get("findings", []) if isinstance(f, dict)]
    models.sort(key=lambda m: (SEV_ORDER.index(m["risk"]), STATUS_RANK[m["status"]], m["name"].lower()))
    for i, m in enumerate(models, 1):
        m["id"] = f"VULN-{i:03d}"

    total = len(models)
    tp = sum(m["status"] == "TP" for m in models)
    uv = sum(m["status"] == "Unverified" for m in models)
    fp = sum(m["status"] == "FP" for m in models)
    actionable = tp + uv

    matrix = {sev: {"TP": 0, "Unverified": 0, "FP": 0} for sev in SEV_ORDER}
    for m in models:
        matrix[m["risk"]][m["status"]] += 1
    active_by_sev = {sev: matrix[sev]["TP"] + matrix[sev]["Unverified"] for sev in SEV_ORDER}

    details_html = (
        "".join(_render_finding(m, m["id"]) for m in models)
        or '<div class="empty">No findings were reported.</div>'
    )
    tabs = (
        f'<button class="tab active" data-tab="actionable">Actionable <small>({actionable})</small></button>'
        f'<button class="tab" data-tab="TP">Confirmed <small>({tp})</small></button>'
        f'<button class="tab" data-tab="Unverified">Needs Validation <small>({uv})</small></button>'
        f'<button class="tab" data-tab="FP">False Positives <small>({fp})</small></button>'
        f'<button class="tab" data-tab="all">All <small>({total})</small></button>'
    )
    meta_items = [
        ("Target URL", target),
        ("Application", application),
        ("Assessment Date", scan_date),
        ("Scan Type", scan_type),
        ("Authentication", authentication),
        ("Scan ID", scan_id),
    ]
    meta_items = _with_coverage(meta_items, report_data.get("coverage"))
    meta_html = "".join(f"<div><dt>{_esc(k)}</dt><dd>{_esc(v)}</dd></div>" for k, v in meta_items)
    sev_options = "".join('<option value="' + s + '">' + s + "</option>" for s in SEV_ORDER)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Security Assessment Report - {_esc(application)}</title>
<style>{REPORT_CSS}</style>
</head>
<body>
<header class="cover">
  <div class="topline"><div class="wrap">
    <div class="brand">
      <svg class="logo" viewBox="0 0 64 64" width="42" height="42" role="img" aria-label="ZAP Scan shield logo">
        <defs><linearGradient id="sg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#38BDF8"/><stop offset="1" stop-color="#2563EB"/></linearGradient></defs>
        <path d="M32 3 L57 12 V31 C57 46 46 57 32 61 C18 57 7 46 7 31 V12 Z" fill="url(#sg)"/>
        <path d="M32 9 L51 16 V31 C51 42 43 51 32 55 C21 51 13 42 13 31 V16 Z" fill="none" stroke="rgba(255,255,255,.35)" stroke-width="1.5"/>
        <path d="M21 32 L29 40 L44 23" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div><div class="brand-name">ZAP <span>SCAN</span></div><div class="brand-sub">Automated Application Security Testing</div></div>
    </div>
    <span class="conf">Confidential</span>
  </div></div>
  <div class="wrap hero">
    <div class="eyebrow">Dynamic Application Security Testing</div>
    <h1>Web Application Security Assessment Report</h1>
    <div class="sub">{_esc(application)} &middot; {_esc(scan_date)}</div>
    <div class="chips"><span class="chip"><b>Target</b> {_esc(target)}</span><span class="chip"><b>Scan ID</b> {_esc(scan_id)}</span><span class="chip"><b>Scanner</b> OWASP ZAP</span></div>
  </div>
</header>
<nav class="nav"><div class="wrap">
  <a href="#overview">Overview</a><a href="#summary">Executive Summary</a><a href="#findings">Findings</a>
</div></nav>
<main><div class="wrap">

<section class="block" id="overview"><h2>Assessment Overview</h2><dl class="meta">{meta_html}</dl></section>

<section class="block" id="summary"><h2>Executive Summary</h2>
  <div class="kpis">
    <div class="kpi"><b>{total}</b><span>Total Findings</span></div>
    <div class="kpi tp"><b>{tp}</b><span>Confirmed</span></div>
    <div class="kpi uv"><b>{uv}</b><span>Needs Validation</span></div>
    <div class="kpi fp"><b>{fp}</b><span>False Positives</span></div>
  </div>
  <div class="two">
    <div><div class="chart-title">Active findings by severity</div>{_render_bars(active_by_sev)}</div>
    <div><div class="chart-title">Validation outcome</div>
      <div class="donut-wrap">{_render_donut(tp, uv, fp)}
        <div class="legend"><div><span class="dot" style="background:#15803D"></span>Confirmed ({tp})</div>
        <div><span class="dot" style="background:#D97706"></span>Needs validation ({uv})</div>
        <div><span class="dot" style="background:#9CA3AF"></span>False positive ({fp})</div></div></div></div>
  </div>
</section>

<section class="block" id="findings"><h2>Findings</h2>
  <div class="toolbar no-print">
    <div class="tabs">{tabs}</div>
  </div>
  <div class="toolbar no-print">
    <input id="searchBox" type="search" placeholder="Search by name, ID or URL" aria-label="Search findings"/>
    <select id="sevFilter" aria-label="Filter by severity"><option value="">All severities</option>
      {sev_options}</select>
    <button class="btn" id="expandAll" type="button">Expand all</button>
    <button class="btn" id="collapseAll" type="button">Collapse all</button>
    <button class="btn" id="printBtn" type="button">Print / Save PDF</button>
  </div>
  <p class="count"><strong id="visibleCount">{actionable}</strong> finding(s) shown</p>
  <div class="fhead"><span></span><span>ID</span><span>Vulnerability</span><span>Instances</span><span>Severity</span><span>Status</span></div>
  {details_html}
  <div id="noMatch" class="empty" hidden>No findings match the current filters.</div>
</section>
</div></main>
<footer>Generated {_esc(scan_date)} &middot; ZAP Scan Agent &middot; Confidential &mdash; for authorised recipients only</footer>
<script>{REPORT_JS}</script>
</body>
</html>"""


def generate_html(report_data: dict[str, Any]) -> str:
    return _generate_professional_html(report_data)


def _markdown_clean_finding(finding: dict[str, Any]) -> dict[str, Any]:
    f = dict(finding)
    f["risk"] = _norm_risk(f.get("risk"))
    cwe = str(f.get("cwe_id") or "").strip()
    f["cwe_id"] = cwe if cwe.isdigit() and cwe != "0" else ""
    score, vector = _display_cvss(f, f["risk"])
    f["cvss"] = {} if score == "N/A" else {"score": float(score), "vector": vector, "severity": f["risk"]}
    f["instance_count"] = int(f.get("instance_count") or len(f.get("evidence_list") or []) or 0)
    return f


def generate_markdown(raw_report_data: dict[str, Any]) -> str:
    report_data = _normalize_report_data(raw_report_data)
    report_data["findings"] = [
        _markdown_clean_finding(f) for f in report_data.get("findings", []) if isinstance(f, dict)
    ]
    target = report_data.get("target_url", "Unknown")
    date = str(report_data.get("scan_date", datetime.now().isoformat()))[:19].replace("T", " ")
    total = report_data.get("total_findings", 0)
    by_risk = report_data.get("findings_by_risk", {})

    md: list[str] = [
        "# DAST Security Assessment Report",
        "",
        f"**Target:** `{target}`  ",
        f"**Date:** {date}  ",
        f"**Total Findings:** {total}",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
        f"Automated DAST assessment of `{target}` using OWASP ZAP with Antigravity AI-assisted validation.",
        "",
        "| Risk Level    | Count |",
        "|---------------|-------|",
    ]
    for risk in RISK_ORDER:
        count = by_risk.get(risk, 0)
        md.append(f"| {risk:<13} | {count:>5} |")

    tp_count = report_data.get("tp_count", 0)
    fp_count = report_data.get("fp_count", 0)
    unverified_count = report_data.get("unverified_count", 0)
    fp_rate = report_data.get("fp_rate", 0.0)

    md += [
        "",
        "## AI Triage Summary",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| True Positives (Confirmed) | **{tp_count}** |",
        f"| False Positives | **{fp_count}** |",
        f"| Needs Validation | **{unverified_count}** |",
        f"| FP Rate | **{fp_rate}%** |",
        "",
        "---",
        "",
        "## Vulnerability Matrix",
        "",
        "| # | Status | Risk | Finding | Instances | CVSS Score | CVSS Severity | CWE |",
        "|---|--------|------|---------|-----------|------------|---------------|-----|",
    ]
    for i, f in enumerate(report_data.get("findings", []), 1):
        cvss = f.get("cvss", {})
        score = f"**{cvss.get('score', 0):.1f}**" if cvss.get("score") else "—"
        sev = cvss.get("severity", "—")
        cwe = f"CWE-{f['cwe_id']}" if f.get("cwe_id") else "—"
        decision = f.get("tpfp_decision") or "Unverified"
        status = "TP" if decision == "TP" else ("FP" if decision == "FP" else "Unverified")
        md.append(
            f"| {i} | {status} | {f['risk']} | {f['name']} | {f['instance_count']} | {score} | {sev} | {cwe} |"
        )

    md += ["", "---", "", "## Detailed Findings", ""]
    for f in report_data.get("findings", []):
        cvss = f.get("cvss", {})
        score_str = f"{cvss.get('score', 0):.1f} ({cvss.get('severity', '')})" if cvss else "N/A"
        cwe_str = f"CWE-{f['cwe_id']}" if f.get("cwe_id") else "N/A"
        decision = f.get("tpfp_decision") or "Unverified"
        confidence = f.get("tpfp_confidence", "")
        tpfp_label = (
            f"**CONFIRMED (TP)** ({confidence}% confidence)"
            if decision == "TP"
            else f"**FALSE POSITIVE (FP)** ({confidence}% confidence)"
            if decision == "FP"
            else "**NEEDS VALIDATION** — manual review required"
        )
        md += [
            f"### {f['name']}",
            "",
            f"**AI Triage:** {tpfp_label}  ",
            f"**Risk:** {f['risk']} | **CVSS:** {score_str} | **CWE:** {cwe_str}  ",
            f"**Instances:** {f['instance_count']}",
            "",
            f.get("tpfp_reasoning") or "_No reasoning provided_",
            "",
            "#### Description",
            "",
            _short_description(f),
            "",
            "#### Remediation",
            "",
            _clean_text(f.get("solution") or "_See OWASP guidance_"),
            "",
            "---",
            "",
        ]

    md.append(f"*Generated by ZAP Scan Agent | {date} | Target: {target}*")
    return "\n".join(md)


def generate_json(raw_report_data: dict[str, Any]) -> str:
    norm = _normalize_report_data(raw_report_data)
    return json.dumps(norm, indent=2, default=str)


def generate_reports(
    raw_report_data: dict[str, Any],
    output_dir: Path,
    prefix: str | None = None,
) -> tuple[Path, Path, Path]:
    report_data = _normalize_report_data(raw_report_data)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = (
        "".join(ch for ch in prefix if ch.isalnum() or ch in ("_", "-"))
        if prefix
        else f"security_report_{ts}"
    )

    html_path = output_dir / f"{base}.html"
    md_path = output_dir / f"{base}.md"
    json_path = output_dir / f"{base}.json"

    html_path.write_text(generate_html(report_data), encoding="utf-8")
    md_path.write_text(generate_markdown(report_data), encoding="utf-8")
    json_path.write_text(json.dumps(report_data, indent=2, default=str), encoding="utf-8")

    summary = {
        "html_path": str(html_path),
        "md_path": str(md_path),
        "json_path": str(json_path),
        "total_findings": report_data.get("total_findings", 0),
        "totalFindings": report_data.get("total_findings", 0),
        "tp_count": report_data.get("tp_count", 0),
        "fp_count": report_data.get("fp_count", 0),
        "unverified_count": report_data.get("unverified_count", 0),
    }
    (output_dir / "triage-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return html_path, md_path, json_path


def write_reports(
    report_data: dict[str, Any],
    output_dir: str | Path,
    prefix: str | None = None,
) -> dict[str, str]:
    out_path = Path(output_dir)
    html_path, md_path, json_path = generate_reports(report_data, out_path, prefix=prefix)
    return {
        "html": str(html_path),
        "markdown": str(md_path),
        "json": str(json_path),
        "summary": str(out_path / "triage-summary.json"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate HTML/MD/JSON ZAP reports")
    parser.add_argument("--input", required=True, help="Path to triaged findings JSON")
    parser.add_argument("--output-dir", required=True, help="Directory to write report files")
    parser.add_argument("--prefix", default=None, help="Optional filename prefix")
    args = parser.parse_args()

    raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
    write_reports(raw, args.output_dir, prefix=args.prefix)
    return 0


if __name__ == "__main__":
    sys.exit(main())
