"""Security report generation (HTML, PDF, Excel, CSV and JSON) for a scan.

Finding text comes from scanned repositories and external advisory
databases, so it is untrusted: everything inserted into the HTML report
is escaped (HTML and PDF), and CSV/Excel cells are protected against
formula injection.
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


def details_text(details):
    """Details as 'Label: value' lines, skipping empty values."""

    lines = []

    for key, value in (details or {}).items():
        if value in (None, "", []):
            continue

        if isinstance(value, list):
            value = ", ".join(str(item) for item in value)

        lines.append(f"{key.replace('_', ' ').capitalize()}: {value}")

    return lines


def build_pdf_report(scan):
    """A printable PDF version of the HTML report."""

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    )

    def text(value):
        # Paragraph understands a small markup language, so untrusted
        # text must be escaped before it is inserted.
        return escape(str(value if value is not None else "—"))

    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8.5, leading=11,
                           textColor=colors.HexColor("#57606a"))
    code = ParagraphStyle("code", parent=small, fontName="Courier", wordWrap="CJK")
    heading = ParagraphStyle("heading", parent=styles["Heading2"], spaceBefore=14)
    finding_title = ParagraphStyle("finding", parent=styles["Heading4"],
                                   spaceBefore=0, spaceAfter=2)

    repository = scan.repository
    summary = scan.summary
    findings = sort_findings(scan.findings)

    story = [
        Paragraph("CI/CD Pipeline Security Report", styles["Title"]),
        Paragraph(f"{text(repository.name)} · Scan #{scan.id}", small),
        Spacer(1, 10),
    ]

    info = [
        ("Repository", repository.url),
        ("Commit", scan.commit_sha or "—"),
        ("Status", scan.status),
        ("Started", format_time(scan.started_at)),
        ("Completed", format_time(scan.completed_at)),
    ]
    info_table = Table(
        [[Paragraph(label, small), Paragraph(text(value), code if label in ("Repository", "Commit") else body)]
         for label, value in info],
        colWidths=[28 * mm, None],
        hAlign="LEFT",
    )
    info_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    story.append(info_table)

    if scan.error_message:
        story += [Spacer(1, 6), Paragraph(
            f"<b>Scan failed:</b> {text(scan.error_message)}",
            ParagraphStyle("error", parent=body, textColor=colors.HexColor("#9b1c1c")))]

    story.append(Paragraph(f"Summary — {summary['total']} findings", heading))

    summary_table = Table(
        [SEVERITY_ORDER, [str(summary[level.lower()]) for level in SEVERITY_ORDER]],
        hAlign="LEFT",
    )
    summary_style = [
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d0d7de")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 14),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    for column, level in enumerate(SEVERITY_ORDER):
        summary_style.append(("TEXTCOLOR", (column, 1), (column, 1),
                              colors.HexColor(SEVERITY_COLOURS[level])))
    summary_table.setStyle(TableStyle(summary_style))
    story += [summary_table, Spacer(1, 10)]

    scanner_table = Table(
        [["Scanner", "Findings", "Status"]] + [
            [label, str(sum(1 for f in findings if f.scanner == key)),
             Paragraph(text(scan.scanner_errors.get(key, "Completed")), small)]
            for key, label in SCANNER_LABELS.items()
        ],
        colWidths=[55 * mm, 22 * mm, None],
        hAlign="LEFT",
    )
    scanner_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(scanner_table)

    for level in SEVERITY_ORDER:
        level_findings = [f for f in findings if f.severity == level]

        if not level_findings:
            continue

        colour = SEVERITY_COLOURS[level]
        story.append(Paragraph(
            f'<font color="{colour}">{level}</font> ({len(level_findings)})', heading))

        for finding in level_findings:
            location = finding.file + (f":{finding.line}" if finding.line else "")
            parts = [
                Paragraph(
                    f'<font color="{colour}"><b>[{text(finding.severity)}]</b></font> '
                    f"{text(finding.title)}", finding_title),
                Paragraph(
                    f"{text(finding.rule_id)} · "
                    f"{text(SCANNER_LABELS.get(finding.scanner, finding.scanner))} · "
                    f"{text(location)}", code),
                Spacer(1, 3),
                Paragraph(text(finding.description), body),
                Paragraph(f"<b>Recommendation:</b> {text(finding.recommendation)}", body),
            ]
            details = details_text(finding.details)
            if details:
                parts += [Spacer(1, 3),
                          Paragraph(" · ".join(text(line) for line in details), small)]

            box = Table([[parts]], colWidths=["100%"])
            box.setStyle(TableStyle([
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#d0d7de")),
                ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(colour)),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story += [KeepTogether(box), Spacer(1, 6)]

    if not findings:
        story += [Spacer(1, 12), Paragraph("No security findings were detected.", body)]

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#57606a"))
        canvas.drawString(document.leftMargin, 10 * mm,
                          "Generated by CI/CD Pipeline Security Auditor")
        canvas.drawRightString(A4[0] - document.rightMargin, 10 * mm,
                               f"Page {document.page}")
        canvas.restoreState()

    output = io.BytesIO()
    SimpleDocTemplate(
        output, pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm,
        topMargin=16 * mm, bottomMargin=18 * mm,
        title=f"Security report - {repository.name} - scan #{scan.id}",
    ).build(story, onFirstPage=footer, onLaterPages=footer)

    return output.getvalue()


def build_excel_report(scan):
    """An Excel workbook: a summary sheet and a filterable findings sheet."""

    from openpyxl import Workbook
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill

    def set_text(cell, value):
        if value is None:
            return

        if isinstance(value, str):
            value = ILLEGAL_CHARACTERS_RE.sub("", value)

        cell.value = value

        # openpyxl stores text starting with "=" as a formula; force text
        # so content from scanned repositories can never run as one.
        if isinstance(value, str):
            cell.data_type = "s"

    bold = Font(bold=True)
    header_fill = PatternFill("solid", fgColor="E5E7EB")
    repository = scan.repository
    summary = scan.summary
    findings = sort_findings(scan.findings)

    workbook = Workbook()
    overview = workbook.active
    overview.title = "Summary"

    rows = [
        ("CI/CD Pipeline Security Report", None),
        (None, None),
        ("Repository", repository.name),
        ("URL", repository.url),
        ("Scan", f"#{scan.id}"),
        ("Commit", scan.commit_sha or "—"),
        ("Status", scan.status),
        ("Started", format_time(scan.started_at)),
        ("Completed", format_time(scan.completed_at)),
    ]
    if scan.error_message:
        rows.append(("Error", scan.error_message))

    rows += [(None, None), ("Severity", "Findings")]
    rows += [(level, summary[level.lower()]) for level in SEVERITY_ORDER]
    rows += [("Total", summary["total"]), (None, None), ("Scanner", "Findings")]
    rows += [
        (label, sum(1 for f in findings if f.scanner == key))
        for key, label in SCANNER_LABELS.items()
    ]

    for row_number, (label, value) in enumerate(rows, start=1):
        set_text(overview.cell(row_number, 1), label)
        set_text(overview.cell(row_number, 2), value)

        if label in ("Severity", "Scanner", "Total"):
            overview.cell(row_number, 1).font = bold
            overview.cell(row_number, 2).font = bold
        elif label in SEVERITY_COLOURS:
            overview.cell(row_number, 1).font = Font(
                bold=True, color=SEVERITY_COLOURS[label].lstrip("#"))

    overview["A1"].font = Font(bold=True, size=14)
    overview.column_dimensions["A"].width = 26
    overview.column_dimensions["B"].width = 70

    sheet = workbook.create_sheet("Findings")
    headers = ["Severity", "Scanner", "Rule", "Title", "File", "Line",
               "Description", "Recommendation", "Details"]
    widths = [11, 24, 26, 40, 40, 7, 60, 60, 45]

    for column, (header, width) in enumerate(zip(headers, widths), start=1):
        cell = sheet.cell(1, column, header)
        cell.font = bold
        cell.fill = header_fill
        sheet.column_dimensions[cell.column_letter].width = width

    wrap = Alignment(wrap_text=True, vertical="top")

    for row_number, finding in enumerate(findings, start=2):
        values = [
            finding.severity,
            SCANNER_LABELS.get(finding.scanner, finding.scanner),
            finding.rule_id,
            finding.title,
            finding.file,
            finding.line,
            finding.description,
            finding.recommendation,
            "\n".join(details_text(finding.details)),
        ]

        for column, value in enumerate(values, start=1):
            cell = sheet.cell(row_number, column)
            set_text(cell, value)
            cell.alignment = wrap

        colour = SEVERITY_COLOURS.get(finding.severity)
        if colour:
            sheet.cell(row_number, 1).font = Font(bold=True, color=colour.lstrip("#"))

    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:I{max(len(findings) + 1, 2)}"

    output = io.BytesIO()
    workbook.save(output)

    return output.getvalue()
