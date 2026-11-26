"""Security report generation (HTML, CSV and JSON) for a completed scan.

Finding text comes from scanned repositories and external advisory
databases, so it is untrusted: everything inserted into the HTML report
is escaped, and CSV cells are protected against formula injection.
"""

import csv
import io
import json
from html import escape

from app.schemas.scan import FindingOut, ScanOut

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Unknown"]

SCANNER_LABELS = {
    "workflow": "Workflow configuration",
    "secrets": "Hardcoded secrets",
    "dependencies": "Vulnerable dependencies",
}

SEVERITY_COLOURS = {
    "Critical": "#9b1c1c",
    "High": "#d1462f",
    "Medium": "#b7791f",
    "Low": "#2b6cb0",
    "Unknown": "#6b7280",
}

CSV_COLUMNS = [
    "severity", "scanner", "rule_id", "title", "file", "line",
    "description", "recommendation", "details",
]


def sort_findings(findings):
    def key(finding):
        severity = finding.severity
        rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 99
        return (rank, finding.scanner, finding.file, finding.id)

    return sorted(findings, key=key)


def format_time(value):
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "—"


def build_json_report(scan):
    return json.dumps({
        "scan": ScanOut.model_validate(scan).model_dump(mode="json"),
        "findings": [
            FindingOut.model_validate(finding).model_dump(mode="json")
            for finding in sort_findings(scan.findings)
        ],
    }, indent=2)


def safe_csv_cell(value):
    """Stop spreadsheet apps treating text such as '=HYPERLINK(...)' as a
    formula when the CSV is opened (CSV/formula injection)."""

    if value is None:
        return ""

    text = value if isinstance(value, str) else str(value)

    if text and text[0] in "=+-@\t\r":
        return "'" + text

    return text


def build_csv_report(scan):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(CSV_COLUMNS)

    for finding in sort_findings(scan.findings):
        writer.writerow([
            safe_csv_cell(finding.severity),
            safe_csv_cell(finding.scanner),
            safe_csv_cell(finding.rule_id),
            safe_csv_cell(finding.title),
            safe_csv_cell(finding.file),
            safe_csv_cell(finding.line),
            safe_csv_cell(finding.description),
            safe_csv_cell(finding.recommendation),
            safe_csv_cell(
                json.dumps(finding.details, sort_keys=True)
                if finding.details else ""
            ),
        ])

    return output.getvalue()


def render_details(details):
    if not details:
        return ""

    rows = []

    for key, value in details.items():
        if value in (None, "", []):
            continue

        if isinstance(value, list):
            value = ", ".join(str(item) for item in value)

        label = key.replace("_", " ").capitalize()
        rows.append(
            f"<dt>{escape(label)}</dt><dd>{escape(str(value))}</dd>"
        )

    return f"<dl class=\"details\">{''.join(rows)}</dl>" if rows else ""


def render_finding(finding):
    colour = SEVERITY_COLOURS.get(finding.severity, SEVERITY_COLOURS["Unknown"])
    location = escape(finding.file)

    if finding.line:
        location += f":{finding.line}"

    return f"""
    <article class="finding">
      <header>
        <span class="badge" style="background:{colour}">{escape(finding.severity)}</span>
        <h3>{escape(finding.title)}</h3>
      </header>
      <p class="meta">
        <code>{escape(finding.rule_id)}</code> ·
        {escape(SCANNER_LABELS.get(finding.scanner, finding.scanner))} ·
        <code>{location}</code>
      </p>
      <p>{escape(finding.description)}</p>
      <p class="fix"><strong>Recommendation:</strong> {escape(finding.recommendation)}</p>
      {render_details(finding.details)}
    </article>"""


def build_html_report(scan):
    repository = scan.repository
    summary = scan.summary
    findings = sort_findings(scan.findings)

    summary_cells = "".join(
        f"""<div class="stat"><span class="num" style="color:{SEVERITY_COLOURS[level]}">
        {summary[level.lower()]}</span><span>{level}</span></div>"""
        for level in SEVERITY_ORDER
    )

    per_scanner = "".join(
        f"<tr><td>{escape(label)}</td>"
        f"<td>{sum(1 for f in findings if f.scanner == key)}</td>"
        f"<td>{escape(scan.scanner_errors.get(key, 'Completed'))}</td></tr>"
        for key, label in SCANNER_LABELS.items()
    )

    sections = []

    for level in SEVERITY_ORDER:
        level_findings = [f for f in findings if f.severity == level]

        if level_findings:
            sections.append(
                f"<h2>{level} ({len(level_findings)})</h2>"
                + "".join(render_finding(f) for f in level_findings)
            )

    if not sections:
        sections.append("<p class=\"empty\">No security findings were detected.</p>")

    error_banner = ""

    if scan.error_message:
        error_banner = (
            f"<p class=\"error\"><strong>Scan failed:</strong> "
            f"{escape(scan.error_message)}</p>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report – {escape(repository.name)} – scan #{scan.id}</title>
<style>
  body {{ font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
         color: #1f2328; max-width: 960px; margin: 0 auto; padding: 32px 20px; }}
  h1 {{ margin: 0 0 4px; font-size: 26px; }}
  h2 {{ margin-top: 36px; border-bottom: 1px solid #d0d7de; padding-bottom: 6px; }}
  h3 {{ margin: 0; font-size: 16px; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;
          background: #f3f4f6; padding: 1px 5px; border-radius: 4px; word-break: break-all; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 12px; }}
  th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #e5e7eb; }}
  .subtitle {{ color: #57606a; margin: 0 0 24px; }}
  .info {{ display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0; }}
  .info dt {{ color: #57606a; }}
  .info dd {{ margin: 0; word-break: break-all; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 12px; margin-top: 16px; }}
  .stat {{ flex: 1 1 110px; border: 1px solid #d0d7de; border-radius: 8px; padding: 12px;
           display: flex; flex-direction: column; }}
  .stat .num {{ font-size: 28px; font-weight: 700; }}
  .finding {{ border: 1px solid #d0d7de; border-radius: 8px; padding: 14px 16px;
              margin: 12px 0; break-inside: avoid; }}
  .finding header {{ display: flex; gap: 10px; align-items: center; }}
  .badge {{ color: #fff; font-size: 12px; font-weight: 600; padding: 2px 8px;
            border-radius: 999px; white-space: nowrap; }}
  .meta {{ color: #57606a; font-size: 13px; margin: 6px 0; }}
  .fix {{ background: #f6f8fa; padding: 8px 10px; border-radius: 6px; }}
  .details {{ display: grid; grid-template-columns: max-content 1fr; gap: 2px 12px;
              font-size: 13px; color: #57606a; margin: 8px 0 0; }}
  .details dd {{ margin: 0; word-break: break-all; }}
  .error {{ background: #fdecea; color: #9b1c1c; padding: 10px 12px; border-radius: 6px; }}
  .empty {{ color: #57606a; }}
  footer {{ margin-top: 40px; color: #57606a; font-size: 13px; }}
  @media print {{ body {{ padding: 0; }} .finding {{ page-break-inside: avoid; }} }}
</style>
</head>
<body>
  <h1>CI/CD Pipeline Security Report</h1>
  <p class="subtitle">{escape(repository.name)} · Scan #{scan.id}</p>

  <dl class="info">
    <dt>Repository</dt><dd>{escape(repository.url)}</dd>
    <dt>Commit</dt><dd>{escape(scan.commit_sha or "—")}</dd>
    <dt>Status</dt><dd>{escape(scan.status)}</dd>
    <dt>Started</dt><dd>{format_time(scan.started_at)}</dd>
    <dt>Completed</dt><dd>{format_time(scan.completed_at)}</dd>
  </dl>
  {error_banner}

  <h2>Summary — {summary["total"]} findings</h2>
  <div class="stats">{summary_cells}</div>

  <table>
    <thead><tr><th>Scanner</th><th>Findings</th><th>Status</th></tr></thead>
    <tbody>{per_scanner}</tbody>
  </table>

  {"".join(sections)}

  <footer>Generated by CI/CD Pipeline Security Auditor.</footer>
</body>
</html>"""
