"""Standard finding format shared by all scanners.

Every scanner returns a list of dictionaries with the same core keys,
so the API, database and dashboard can treat findings uniformly:

    scanner         which component produced the finding
    rule_id         identifier of the rule or advisory
    title           short human-readable summary
    severity        one of SEVERITY_LEVELS
    file            path of the affected file (relative where possible)
    line            line number, or None when not applicable
    description     what was found
    recommendation  how to fix it

Scanner-specific details (e.g. package name, commit) are added as
extra keys alongside the core ones.
"""

SCANNER_WORKFLOW = "workflow"
SCANNER_SECRETS = "secrets"
SCANNER_DEPENDENCIES = "dependencies"

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Unknown")


def create_finding(scanner, rule_id, title, severity, file_path,
                   description, recommendation, line=None, **details):
    """Build a finding in the standard format."""

    if severity not in SEVERITY_LEVELS:
        severity = "Unknown"

    finding = {
        "scanner": scanner,
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "file": str(file_path),
        "line": line,
        "description": description,
        "recommendation": recommendation,
    }

    finding.update(details)

    return finding
