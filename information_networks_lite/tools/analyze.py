#!/usr/bin/env python3
"""Explain security-scanner findings (Bandit / Semgrep / ZAP JSON) with the LLM, or offline.

    python tools/analyze.py --bandit reports/bandit.json --semgrep reports/semgrep.json --zap reports/zap.json
    python tools/analyze.py ... --offline --fail-on high

Privacy: code snippets and HTTP evidence are dropped, and anything secret-looking is redacted, before
anything leaves this machine. Without LLM_API_KEY (or on any API error) the built-in CWE
knowledge base (tools/knowledge.py) is used instead. Needs `pip install anthropic` only for the LLM path.
"""
import argparse
import html
import json
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import knowledge  # noqa: E402

API_KEY = os.environ.get("LLM_API_KEY", "")
MODEL = os.environ.get("LLM_MODEL", "claude-sonnet-5-5")

# ---------------------------------------------------------------- 1. normalize scanner reports
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_TAG = re.compile(r"<[^>]+>")


def _plain(text):
    """ZAP descriptions are HTML fragments; reduce them to plain text."""
    return " ".join(html.unescape(_TAG.sub(" ", text or "")).split())

_SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def _finding(tool, rule_id, title, severity, location="", cwe="", description=""):
    severity = (severity or "info").lower()
    if severity not in SEVERITY_ORDER:
        severity = "info"
    return {
        "tool": tool,
        "rule_id": str(rule_id)[:200],
        "title": str(title)[:300],
        "severity": severity,
        "location": str(location)[:300],
        "cwe": str(cwe)[:40],
        "description": str(description)[:2000],
    }


def parse_bandit(report):
    findings = []
    for r in report.get("results", []):
        cwe = r.get("issue_cwe", {}) or {}
        findings.append(
            _finding(
                "bandit",
                r.get("test_id", ""),
                r.get("test_name", ""),
                r.get("issue_severity", "info"),
                f"{r.get('filename', '')}:{r.get('line_number', '')}",
                f"CWE-{cwe['id']}" if cwe.get("id") else "",
                r.get("issue_text", ""),
            )
        )
    return findings


def parse_semgrep(report):
    findings = []
    for r in report.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        findings.append(
            _finding(
                "semgrep",
                r.get("check_id", ""),
                r.get("check_id", "").rsplit(".", 1)[-1],
                _SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "info"),
                f"{r.get('path', '')}:{(r.get('start') or {}).get('line', '')}",
                str(cwe).split(":")[0],
                extra.get("message", ""),
            )
        )
    return findings


def parse_zap(report):
    findings = []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            instances = alert.get("instances", []) or []
            uri = instances[0].get("uri", "") if instances else ""
            findings.append(
                _finding(
                    "zap",
                    alert.get("pluginid", ""),
                    alert.get("name") or alert.get("alert", ""),
                    _ZAP_RISK.get(str(alert.get("riskcode", "0")), "info"),
                    uri,
                    f"CWE-{alert['cweid']}" if str(alert.get("cweid", "")) not in ("", "-1", "0") else "",
                    _plain(alert.get("desc", "")),
                )
            )
    return findings


PARSERS = {"bandit": parse_bandit, "semgrep": parse_semgrep, "zap": parse_zap}


def normalize(reports):
    """reports: {"bandit": {...}, "semgrep": {...}, "zap": {...}, "findings": [...]}"""
    findings = []
    for name, parser in PARSERS.items():
        if isinstance(reports.get(name), dict):
            findings.extend(parser(reports[name]))
    for raw in reports.get("findings", []) or []:
        if isinstance(raw, dict):
            findings.append(
                _finding(
                    raw.get("tool", "manual"), raw.get("rule_id", ""), raw.get("title", ""),
                    raw.get("severity", "info"), raw.get("location", ""), raw.get("cwe", ""),
                    raw.get("description", ""),
                )
            )
    # De-duplicate identical rule+location pairs (ZAP in particular repeats a lot).
    seen, unique = set(), []
    for f in findings:
        key = (f["tool"], f["rule_id"], f["location"])
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    return unique


# ---------------------------------------------------------------- 2. redact secrets
REDACTED = "[REDACTED]"

PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),  # JWT
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{10,}\b"),  # LLM provider API keys
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b"),  # Stripe-style keys
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),  # GitHub tokens
    re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]+@", re.I),  # creds in URLs
    re.compile(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?hash|private[_-]?key|access[_-]?key)"
        r"(\s*[:=]\s*)(['\"]?)[^\s'\",;]+\3"
    ),
]


def _entropy(s):
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


HIGH_ENTROPY = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def redact_text(text):
    if not text:
        return text
    for pattern in PATTERNS:
        if pattern.groups >= 2:
            text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
        else:
            text = pattern.sub(REDACTED, text)
    # Long random-looking tokens (base64 ciphertext, keys, hashes).
    return HIGH_ENTROPY.sub(lambda m: REDACTED if _looks_random(m.group(0)) else m.group(0), text)


def _looks_random(token):
    # Mixed case + digits + high entropy: base64 keys/ciphertext, not file paths or words.
    return (
        any(c.isdigit() for c in token)
        and any(c.isupper() for c in token)
        and any(c.islower() for c in token)
        and _entropy(token) > 4.0
    )


def redact_finding(finding):
    return {k: redact_text(v) if isinstance(v, str) else v for k, v in finding.items()}


# ---------------------------------------------------------------- 3. explain
OFFLINE_ENGINE = "offline-knowledge-base"
MAX_FINDINGS_PER_CALL = 40
FALLBACK_MODEL_PREFIXES = ("claude-opus-5", "claude-fable-5")

SYSTEM_PROMPT = (
    "You are an application-security reviewer for a zero-knowledge password vault built with "
    "Django REST Framework and browser-side WebCrypto (Argon2id, AES-256-GCM, RSA-OAEP, RSA-PSS). "
    "You receive scanner findings from Bandit, Semgrep and OWASP ZAP. Secrets and code snippets "
    "have been removed; never ask for them. For each finding, explain the vulnerability in two or "
    "three plain sentences for a student developer, give your own severity assessment for this "
    "specific application (it may differ from the scanner's, e.g. a test file or a false positive "
    "can be 'info'), say whether it is likely a false positive, and give concrete remediation steps "
    "that fit Django/DRF and vanilla JavaScript."
)

RESULT_SCHEMA = {
    "type": "object",
    "properties": {
        "results": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "index": {"type": "integer"},
                    "explanation": {"type": "string"},
                    "severity": {"type": "string", "enum": SEVERITY_ORDER},
                    "likely_false_positive": {"type": "boolean"},
                    "remediation": {"type": "string"},
                },
                "required": ["index", "explanation", "severity", "likely_false_positive", "remediation"],
                "additionalProperties": False,
            },
        },
        "overall_summary": {"type": "string"},
    },
    "required": ["results", "overall_summary"],
    "additionalProperties": False,
}


def _offline(findings):
    results = []
    for f in findings:
        cwe, (explanation, remediation) = knowledge.lookup(f)
        results.append(
            {
                **f,
                "cwe": f["cwe"] or cwe,
                "explanation": explanation,
                "ai_severity": f["severity"],
                "likely_false_positive": False,
                "remediation": remediation,
            }
        )
    return results, ""


def _call_llm(findings):
    import anthropic

    client = anthropic.Anthropic(api_key=API_KEY or None, timeout=120.0)
    payload = [{"index": i, **f} for i, f in enumerate(findings)]
    request = dict(
        model=MODEL,
        max_tokens=16000,
        system=SYSTEM_PROMPT,
        output_config={"effort": "medium", "format": {"type": "json_schema", "schema": RESULT_SCHEMA}},
        messages=[
            {
                "role": "user",
                "content": "Analyze these findings:\n" + json.dumps(payload, indent=1),
            }
        ],
    )
    if MODEL.startswith(FALLBACK_MODEL_PREFIXES):
        # Server-side refusal fallback is documented for these models only.
        response = client.beta.messages.create(
            betas=["server-side-fallback-2026-07-01"], fallbacks="default", **request
        )
    else:
        response = client.messages.create(**request)
    if response.stop_reason == "refusal":
        raise RuntimeError("model declined the request")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("model output was truncated")
    text = next(b.text for b in response.content if b.type == "text")
    return json.loads(text)


def _llm(findings):
    merged, summaries = [], []
    for start in range(0, len(findings), MAX_FINDINGS_PER_CALL):
        batch = findings[start : start + MAX_FINDINGS_PER_CALL]
        data = _call_llm(batch)
        by_index = {r["index"]: r for r in data["results"]}
        for i, f in enumerate(batch):
            r = by_index.get(i)
            if r is None:  # model skipped one: fall back to the knowledge base for it
                merged.extend(_offline([f])[0])
                continue
            merged.append(
                {
                    **f,
                    "explanation": r["explanation"],
                    "ai_severity": r["severity"],
                    "likely_false_positive": r["likely_false_positive"],
                    "remediation": r["remediation"],
                }
            )
        summaries.append(data["overall_summary"])
    return merged, "\n\n".join(summaries)


def analyze(reports, *, use_llm=True):
    """Return (engine, results, summary_dict)."""
    findings = [redact_finding(f) for f in normalize(reports)]
    engine = OFFLINE_ENGINE
    results, overall = _offline(findings)
    if findings and use_llm and API_KEY:
        try:
            results, overall = _llm(findings)
            engine = MODEL
        except Exception as exc:  # any LLM failure degrades to the offline explanations
            print(f"warning: LLM analysis failed, using offline knowledge base: {type(exc).__name__}", file=sys.stderr)
    counts = {s: 0 for s in SEVERITY_ORDER}
    for r in results:
        counts[r["ai_severity"]] += 1
    summary = {
        "total": len(results),
        "by_severity": counts,
        "overall": overall or _default_overall(counts),
    }
    return engine, results, summary


def _default_overall(counts):
    serious = counts["critical"] + counts["high"]
    if serious:
        return f"{serious} critical/high finding(s) need attention before release."
    if sum(counts.values()):
        return "No critical or high findings; review the medium/low items below."
    return "No findings reported by the scanners."


def to_markdown(engine, results, summary):
    lines = [
        "# AI Security Analysis",
        "",
        f"Engine: `{engine}`  ",
        f"Total findings: **{summary['total']}** - "
        + ", ".join(f"{k}: {v}" for k, v in summary["by_severity"].items() if v),
        "",
        summary["overall"],
        "",
    ]
    for i, r in enumerate(results, 1):
        fp = " _(likely false positive)_" if r.get("likely_false_positive") else ""
        lines += [
            f"## {i}. [{r['ai_severity'].upper()}] {r['title']}{fp}",
            "",
            f"- **Tool / rule:** {r['tool']} `{r['rule_id']}`" + (f" ({r['cwe']})" if r.get("cwe") else ""),
            f"- **Location:** `{r['location']}`",
            f"- **Scanner severity:** {r['severity']}",
            "",
            f"**What it means:** {r['explanation']}",
            "",
            f"**How to fix:** {r['remediation']}",
            "",
        ]
    return "\n".join(lines)


# ---------------------------------------------------------------- 4. command line

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("bandit", "semgrep", "zap"):
        ap.add_argument(f"--{name}", help=f"{name} JSON report")
    ap.add_argument("--out", default="reports/ai-analysis.md")
    ap.add_argument("--json-out", default="reports/ai-analysis.json")
    ap.add_argument("--offline", action="store_true", help="don't call the LLM")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "none"], default="none",
                    help="exit 1 if any non-false-positive finding is at or above this severity")
    args = ap.parse_args()

    reports = {}
    for name in ("bandit", "semgrep", "zap"):
        path = getattr(args, name)
        if not path:
            continue
        if not Path(path).exists():
            print(f"skipping {name}: {path} not found", file=sys.stderr)
            continue
        try:
            reports[name] = json.loads(Path(path).read_text())
        except json.JSONDecodeError:
            sys.exit(f"{path} is not valid JSON")

    engine, results, summary = analyze(reports, use_llm=not args.offline)
    markdown = to_markdown(engine, results, summary)
    for target, content in ((args.out, markdown),
                            (args.json_out, json.dumps({"engine": engine, "summary": summary, "results": results}, indent=2))):
        Path(target).parent.mkdir(parents=True, exist_ok=True)
        Path(target).write_text(content)
    print(markdown)

    if args.fail_on != "none":
        blocking = ["critical", "high", "medium"][: ["critical", "high", "medium"].index(args.fail_on) + 1]
        bad = [r for r in results if r["ai_severity"] in blocking and not r.get("likely_false_positive")]
        if bad:
            sys.exit(f"{len(bad)} finding(s) at or above '{args.fail_on}'")


if __name__ == "__main__":
    main()
