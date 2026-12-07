"""Renders a scan report as a self-contained HTML dashboard or a console table."""
from html import escape

COLORS = {"CRITICAL": "#b42318", "HIGH": "#d9480f", "MEDIUM": "#b08800", "LOW": "#2f6f9f"}


def to_html(report: dict) -> str:
    score = report["score"]
    grade_color = "#1a7f37" if score >= 80 else "#b08800" if score >= 50 else "#b42318"
    cards = "".join(
        f'<div class="card"><div class="n" style="color:{COLORS[s]}">{n}</div><div>{s}</div></div>'
        for s, n in report["summary"].items())
    rows = "".join(
        f'<tr><td><span class="sev" style="background:{COLORS[f["severity"]]}">{f["severity"]}</span></td>'
        f'<td>{escape(f["check_id"])}</td><td>{escape(f["title"])}</td><td><code>{escape(f["resource"])}</code></td>'
        f'<td>{escape(f["region"])}</td><td>{escape(f["detail"])}</td><td>{escape(f["remediation"])}</td></tr>'
        for f in report["findings"]) or '<tr><td colspan="7">No findings. Nice work!</td></tr>'
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>CloudAudit report</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;color:#1f2328;background:#f6f8fa}}
.top{{display:flex;gap:16px;align-items:center;flex-wrap:wrap}}.card{{background:#fff;border:1px solid #d0d7de;
border-radius:10px;padding:14px 22px;text-align:center}}.n{{font-size:28px;font-weight:700}}
table{{border-collapse:collapse;width:100%;background:#fff;margin-top:20px;font-size:14px}}
td,th{{border-bottom:1px solid #d0d7de;padding:8px;text-align:left;vertical-align:top}}
.sev{{color:#fff;border-radius:6px;padding:2px 8px;font-size:12px;font-weight:600}}</style></head><body>
<h1>CloudAudit — AWS Security Posture</h1>
<p>Generated {escape(report['generated_at'])} · Regions: {escape(', '.join(report['regions']))} ·
{report['checks_run']} CIS-mapped checks</p>
<div class="top"><div class="card"><div class="n" style="color:{grade_color}">{score}/100</div>
<div>Security score</div></div>{cards}</div>
<table><tr><th>Severity</th><th>Check</th><th>Issue</th><th>Resource</th><th>Region</th><th>Detail</th>
<th>Remediation</th></tr>{rows}</table></body></html>"""


def to_console(report: dict) -> str:
    lines = [f"Security score: {report['score']}/100   " +
             "  ".join(f"{k}:{v}" for k, v in report["summary"].items()), ""]
    for f in report["findings"]:
        lines.append(f"[{f['severity']:<8}] {f['check_id']:<11} {f['resource']:<40} {f['detail']}")
    if report["errors"]:
        lines += ["", "Skipped (permissions/service):"] + [f"  - {e}" for e in report["errors"]]
    return "\n".join(lines)
