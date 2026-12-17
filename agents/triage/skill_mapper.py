"""Skill mapper for OWASP ZAP findings -> C01..C21 families, guidance, and clamped scores.

Follows 05_SKILL_MAPPER_GUIDE.md:
1. Numeric rule ID lookup first.
2. Whole-word lowercase title matching (longest title word/phrase first; first match wins).
3. Fallback to C21 (General).
4. Starting scores clamped to the scanner's risk band and labeled "estimated".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


RULE_ID_TO_FAMILY: Dict[str, str] = {
    # C01 Database query handling
    "40018": "C01",
    "40019": "C01",
    "40020": "C01",
    "40021": "C01",
    "40022": "C01",
    "40024": "C01",
    # C02 Script content in pages
    "40012": "C02",
    "40014": "C02",
    "40026": "C02",
    # C03 Server fetching supplied addresses
    "40046": "C03",
    # C04 Template evaluation from input
    "90035": "C04",
    "90036": "C04",
    # C05 XML entity handling
    "90023": "C05",
    # C06 Command or code running from input
    "90019": "C06",
    "90020": "C06",
    # C10 Redirect target control
    "20019": "C10",
    # C11 Missing request-origin check
    "10202": "C11",
}

RISK_ORDER = ["High", "Medium", "Low", "Informational"]

RISK_COLORS = {
    "High": "red",
    "Medium": "orange",
    "Low": "yellow",
    "Informational": "grey",
}

RISK_BANDS: Dict[str, Optional[Tuple[float, float]]] = {
    "High": (7.0, 8.9),
    "Medium": (4.0, 6.9),
    "Low": (0.1, 3.9),
    "Informational": None,
}


@dataclass(frozen=True)
class SkillFamily:
    id: str
    name: str
    real_signal: str
    noise_signal: str
    fix_focus: str
    starting_score: float


FAMILIES: Dict[str, SkillFamily] = {
    "C01": SkillFamily(
        id="C01",
        name="Database query handling",
        real_signal="A database error message in the response, a response that clearly differs from the normal one, or a steady delay linked to the input.",
        noise_signal="Generic error pages, gateway block pages, or the same answer for every value.",
        fix_focus="Parameterised queries, least-rights database accounts, input checks.",
        starting_score=10.0,
    ),
    "C02": SkillFamily(
        id="C02",
        name="Script content in pages",
        real_signal="The input comes back unencoded in a part of the page that is rendered.",
        noise_signal="The value is encoded, sits in a part that is not rendered, or the content is not a web page. Also note any content-policy response header that limits the impact.",
        fix_focus="Output encoding that fits the context, a strict content-policy header, input checks.",
        starting_score=6.1,
    ),
    "C03": SkillFamily(
        id="C03",
        name="Server fetching supplied addresses",
        real_signal="The response shows the server went and fetched the address given (returned content, timing, error text).",
        noise_signal="A redirect done by the browser, or a value that is only echoed back.",
        fix_focus="Allow-lists of destinations, blocking internal address ranges, controls on outbound traffic.",
        starting_score=9.3,
    ),
    "C04": SkillFamily(
        id="C04",
        name="Template evaluation from input",
        real_signal="An expression was worked out by the server, for example a calculated number appears.",
        noise_signal="The expression is shown as plain text, or the page is built in the browser.",
        fix_focus="Never build templates from user input; use sandboxed templates.",
        starting_score=9.8,
    ),
    "C05": SkillFamily(
        id="C05",
        name="XML entity handling",
        real_signal="The endpoint accepts XML and the response or error shows that entities were processed.",
        noise_signal="The parser refuses document-type declarations or the endpoint ignores XML.",
        fix_focus="Switch off external entities, prefer JSON.",
        starting_score=7.5,
    ),
    "C06": SkillFamily(
        id="C06",
        name="Command or code running from input",
        real_signal="Command output in the response, a distinct delay, or a call-back recorded by the scanner.",
        noise_signal="The input is only echoed, or the delay is normal.",
        fix_focus="Avoid shell calls with user data, use safe interfaces, strict checks, least-rights service accounts.",
        starting_score=9.8,
    ),
    "C07": SkillFamily(
        id="C07",
        name="Object loading from input",
        real_signal="Caller-controlled serialised data that the server processes.",
        noise_signal="Signed or encrypted data that is verified before use.",
        fix_focus="Avoid loading untrusted objects, use data-only formats, add integrity checks.",
        starting_score=8.1,
    ),
    "C08": SkillFamily(
        id="C08",
        name="Request framing mismatch",
        real_signal="The front end and back end read the length or encoding headers differently.",
        noise_signal="Timing noise, or a front end that rejects unclear requests.",
        fix_focus="Consistent versions, end-to-end HTTP/2, reject ambiguous requests.",
        starting_score=8.7,
    ),
    "C09": SkillFamily(
        id="C09",
        name="Repeated-parameter handling",
        real_signal="Sending the same parameter twice changes the outcome or the value used.",
        noise_signal="Duplicates are ignored or rejected the same way everywhere.",
        fix_focus="One agreed parameter rule across all layers, strict validation.",
        starting_score=5.3,
    ),
    "C10": SkillFamily(
        id="C10",
        name="Redirect target control",
        real_signal="A parameter becomes the redirect target and the Location header points to another domain.",
        noise_signal="Redirects stay on the same site or use an allow-list.",
        fix_focus="Allow-listed destinations, relative paths only, a warning page for outside links.",
        starting_score=6.1,
    ),
    "C11": SkillFamily(
        id="C11",
        name="Missing request-origin check",
        real_signal="A request that changes data carries no request-origin value and no origin check, and the session cookie has a weak same-site setting.",
        noise_signal="Read-only requests, or public forms such as search or sign-in with no sensitive action.",
        fix_focus="Request-origin values, same-site cookies, Origin and Referer checks.",
        starting_score=6.5,
    ),
    "C12": SkillFamily(
        id="C12",
        name="Session or signed-document handling",
        real_signal="A weak signing method, no expiry, or a wrong audience.",
        noise_signal="Short-lived values with strong methods, or identifiers that are not signed documents.",
        fix_focus="Fix the allowed methods, strong keys, enforce expiry and audience.",
        starting_score=7.4,
    ),
    "C13": SkillFamily(
        id="C13",
        name="Delegated sign-in flows",
        real_signal="Loose matching of redirect addresses or a missing state value.",
        noise_signal="Exact registered redirects and correct state handling.",
        fix_focus="Exact redirect matching, state and PKCE, the authorisation-code flow, minimal scopes.",
        starting_score=8.1,
    ),
    "C14": SkillFamily(
        id="C14",
        name="Object-reference access checks",
        real_signal="Data belonging to another user or object is returned when an identifier is changed.",
        noise_signal="Public data, or identifiers the server checks against the session.",
        fix_focus="Ownership checks on the server for every access.",
        starting_score=7.1,
    ),
    "C15": SkillFamily(
        id="C15",
        name="Business-rule and workflow enforcement",
        real_signal="A skipped step, a changed value, or access beyond the user's role.",
        noise_signal="Behaviour the business allows.",
        fix_focus="Enforce order, values and roles on the server.",
        starting_score=7.1,
    ),
    "C16": SkillFamily(
        id="C16",
        name="Duplicate-request races",
        real_signal="An action meant to happen once succeeds more than once.",
        noise_signal="Actions that are safe to repeat or are locked.",
        fix_focus="Atomic database operations, unique constraints, idempotency keys.",
        starting_score=5.3,
    ),
    "C17": SkillFamily(
        id="C17",
        name="Query-language API endpoints",
        real_signal="The schema can be listed, errors are verbose, and no sign-in is needed.",
        noise_signal="A deliberately public, non-production schema.",
        fix_focus="Switch off schema listing in production, depth and complexity limits, field-level authorisation.",
        starting_score=7.5,
    ),
    "C18": SkillFamily(
        id="C18",
        name="API field and volume handling",
        real_signal="The client controls sensitive fields such as roles, prices or ownership, or unlimited data is returned.",
        noise_signal="Fields the server ignores or overwrites.",
        fix_focus="Allow only listed fields, server-side authorisation, page limits, rate limits.",
        starting_score=8.1,
    ),
    "C19": SkillFamily(
        id="C19",
        name="General API protection",
        real_signal="Missing sign-in, over-exposed data, or uneven authorisation.",
        noise_signal="Endpoints that are meant to be public, or documentation pages with nothing sensitive.",
        fix_focus="Sign-in on every route, object-level and function-level authorisation, filtered responses, rate limits.",
        starting_score=8.2,
    ),
    "C20": SkillFamily(
        id="C20",
        name="File acceptance",
        real_signal="File type or size is not checked and files land in a web-served folder where they could run or display.",
        noise_signal="Files stored outside the web folder or only offered as downloads.",
        fix_focus="Allow-listed types checked by content, renamed files, storage outside the web folder, malware scans.",
        starting_score=8.8,
    ),
    "C21": SkillFamily(
        id="C21",
        name="General",
        real_signal="The actual response shown in the evidence confirms the point.",
        noise_signal="Headers that do not matter for static files or redirects, and values that are not sensitive.",
        fix_focus="Apply the recommended header, cookie flag or setting consistently.",
        starting_score=6.5,
    ),
}


def _load_sorted_keywords() -> List[Tuple[str, str, re.Pattern[str]]]:
    kw_path = Path(__file__).with_name("skill_keywords.json")
    raw_families: Dict[str, List[str]] = {}
    if kw_path.exists():
        data = json.loads(kw_path.read_text(encoding="utf-8"))
        raw_families = data.get("families", {})

    pairs: List[Tuple[str, str]] = []
    for fam_id in sorted(raw_families.keys()):
        if fam_id not in FAMILIES:
            continue
        for kw in raw_families[fam_id]:
            cleaned = str(kw).strip().lower()
            if cleaned:
                pairs.append((cleaned, fam_id))

    # Longer title words/phrases are tried first; deterministic tie-break by family ID.
    pairs.sort(key=lambda item: (-len(item[0]), item[1], item[0]))

    compiled: List[Tuple[str, str, re.Pattern[str]]] = []
    for kw, fam_id in pairs:
        # Whole-word boundaries: "api" never matches inside "capital"
        pattern = re.compile(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", re.IGNORECASE)
        compiled.append((kw, fam_id, pattern))
    return compiled


_SORTED_KEYWORDS = _load_sorted_keywords()


def normalize_risk(raw: Any) -> str:
    """Normalize ZAP numeric or text risk level to High / Medium / Low / Informational."""
    if raw is None:
        return "Informational"
    val = str(raw).strip().lower()
    if val in {"3", "high"} or val.startswith("high"):
        return "High"
    if val in {"2", "medium", "med"} or val.startswith("med"):
        return "Medium"
    if val in {"1", "low"} or val.startswith("low"):
        return "Low"
    if val in {"0", "info", "informational"} or val.startswith("info"):
        return "Informational"
    return "Informational"


def get_skill_for_finding(alert_name: str, plugin_id: Optional[Any] = None) -> SkillFamily:
    """Sort a finding into C01..C21 using rule ID first, then longest whole-word title match."""
    if plugin_id is not None:
        pid = str(plugin_id).strip()
        if pid in RULE_ID_TO_FAMILY:
            return FAMILIES[RULE_ID_TO_FAMILY[pid]]

    title_lower = str(alert_name or "").lower()
    for _, fam_id, pattern in _SORTED_KEYWORDS:
        if pattern.search(title_lower):
            return FAMILIES[fam_id]

    return FAMILIES["C21"]


def get_methodology(skill: SkillFamily) -> str:
    """Return short family review guidance placed into the first-pass AI prompt."""
    return (
        f"[{skill.id} - {skill.name}] "
        f"Real finding signals: {skill.real_signal} "
        f"Likely noise: {skill.noise_signal} "
        f"Fix focus: {skill.fix_focus}"
    )


def get_cvss(skill: SkillFamily, risk: Any) -> Optional[float]:
    """Clamp the family's starting score into the ZAP risk band (None for Informational)."""
    norm_risk = normalize_risk(risk)
    band = RISK_BANDS.get(norm_risk)
    if band is None:
        return None
    low, high = band
    clamped = max(low, min(high, skill.starting_score))
    return round(clamped, 1)
