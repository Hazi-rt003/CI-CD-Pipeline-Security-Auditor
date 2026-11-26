import json
import re
import subprocess
from pathlib import Path

from app.scanners.findings import SCANNER_DEPENDENCIES, create_finding


def determine_severity(vulnerability):
    """Extract and normalize severity from OSV vulnerability data."""

    database_specific = vulnerability.get("database_specific", {})

    if isinstance(database_specific, dict):
        severity = database_specific.get("severity")

        if isinstance(severity, str):
            severity = severity.upper()

            severity_mapping = {
                "CRITICAL": "Critical",
                "HIGH": "High",
                "MODERATE": "Medium",
                "MEDIUM": "Medium",
                "LOW": "Low"
            }

            return severity_mapping.get(severity, "Unknown")

    return "Unknown"


def cvss_to_severity(score):
    """Map a CVSS base score (e.g. "9.8") to a severity level, using the
    standard CVSS v3 qualitative rating scale."""

    try:
        score = float(score)
    except (TypeError, ValueError):
        return "Unknown"

    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"

    return "Unknown"


def group_vulnerabilities(package_result):
    """Merge advisories that describe the same vulnerability.

    One vulnerability is often published under several IDs (e.g. a
    PYSEC and a GHSA advisory for the same CVE). OSV-Scanner lists
    these alias groups in "groups"; each group becomes one finding.

    Returns a list of (advisories, group) pairs, where advisories is
    the list of OSV records in the group, best-described first.
    """

    vulnerabilities = {
        vulnerability["id"]: vulnerability
        for vulnerability in package_result.get("vulnerabilities", [])
        # Every OSV record has a string id; skip malformed ones.
        if isinstance(vulnerability, dict)
        and isinstance(vulnerability.get("id"), str)
    }

    groups = package_result.get("groups") or [
        {"ids": [vulnerability_id]} for vulnerability_id in vulnerabilities
    ]

    grouped = []
    seen = set()

    for group in groups:
        ids = [i for i in group.get("ids", []) if i in vulnerabilities]

        if not ids:
            continue

        # GitHub (GHSA) advisories usually carry a severity label and a
        # short summary, so prefer them as the representative record.
        ids.sort(key=lambda i: (not i.startswith("GHSA-"), i))

        seen.update(ids)
        grouped.append(([vulnerabilities[i] for i in ids], group))

    # Anything the groups did not mention is reported on its own.
    for vulnerability_id, vulnerability in vulnerabilities.items():
        if vulnerability_id not in seen:
            grouped.append(([vulnerability], {"ids": [vulnerability_id]}))

    return grouped


def group_severity(advisories, group):
    """Use a database severity label if any advisory has one, otherwise
    the highest CVSS score OSV-Scanner reported for the group."""

    for advisory in advisories:
        severity = determine_severity(advisory)

        if severity != "Unknown":
            return severity

    return cvss_to_severity(group.get("max_severity"))


def version_key(version):
    """Rough sort key for version strings: "2.2.10" -> (2, 2, 10).

    Good enough to compare release versions such as 2.2 and 2.2.4
    without depending on ecosystem-specific version libraries.
    """

    return tuple(int(part) for part in re.findall(r"\d+", str(version)))


def get_fixed_versions(vulnerability):
    """Extract every fixed version listed in OSV vulnerability data."""

    fixed_versions = []

    for affected in vulnerability.get("affected", []):
        if not isinstance(affected, dict):
            continue

        for version_range in affected.get("ranges", []):
            if not isinstance(version_range, dict):
                continue

            for event in version_range.get("events", []):
                if isinstance(event, dict) and event.get("fixed"):
                    fixed_versions.append(event["fixed"])

    return fixed_versions


def get_fixed_version(advisories, installed_version=None):
    """Return the lowest fixed version newer than the installed one.

    Advisories often list a fix for several release lines (e.g. 2.1.10
    and 2.2.4); only a fix above the installed version is useful.
    """

    fixed_versions = [
        version
        for advisory in advisories
        for version in get_fixed_versions(advisory)
    ]

    if installed_version and version_key(installed_version):
        fixed_versions = [
            version for version in fixed_versions
            if version_key(version) > version_key(installed_version)
        ]

    if not fixed_versions:
        return None

    return min(fixed_versions, key=version_key)


def convert_vulnerability_to_finding(
    vulnerability,
    package,
    source_path,
    related=(),
    group=None
):
    """Convert OSV vulnerability information into our finding format.

    `related` are other advisories for the same vulnerability and
    `group` is OSV-Scanner's alias group, when available.
    """

    advisories = [vulnerability, *related]
    group = group or {}

    vulnerability_id = vulnerability.get("id", "UNKNOWN")

    aliases = sorted(
        (
            set(group.get("aliases", []))
            | {alias for a in advisories for alias in a.get("aliases", [])}
            | {a.get("id") for a in advisories}
        )
        - {vulnerability_id, None}
    )

    package_name = package.get("name", "Unknown package")
    package_version = package.get("version", "Unknown version")
    ecosystem = package.get("ecosystem", "Unknown ecosystem")

    fixed_version = get_fixed_version(advisories, package_version)

    description = vulnerability.get(
        "summary",
        vulnerability.get(
            "details",
            "A known vulnerability affects this dependency."
        )
    )

    if fixed_version:
        recommendation = (
            f"Upgrade {package_name} from {package_version} "
            f"to at least version {fixed_version}, after verifying "
            "compatibility."
        )
    else:
        recommendation = (
            f"Review the advisory for {package_name} and determine "
            "whether a patched version or alternative package is available."
        )

    return create_finding(
        SCANNER_DEPENDENCIES,
        f"OSV-{vulnerability_id}",
        f"Vulnerable dependency: {package_name}",
        group_severity(advisories, group),
        source_path,
        description,
        recommendation,
        package=package_name,
        version=package_version,
        ecosystem=ecosystem,
        vulnerability_id=vulnerability_id,
        aliases=aliases,
        fixed_version=fixed_version
    )


def relative_path(file_path, repository_path):
    """Return file_path relative to the repository when possible."""

    try:
        return Path(file_path).resolve().relative_to(repository_path).as_posix()
    except (ValueError, OSError):
        return str(file_path)


def scan_dependencies(repository_path):
    """Scan project dependencies using OSV-Scanner."""

    repository_path = Path(repository_path).resolve()

    if not repository_path.exists():
        raise FileNotFoundError(
            f"Repository not found: {repository_path}"
        )

    command = [
        "osv-scanner",
        "scan",
        "source",
        "--recursive",
        "--format",
        "json",
        str(repository_path)
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180
        )

    except FileNotFoundError:
        raise RuntimeError(
            "OSV-Scanner was not found. "
            "Check that it is installed and available in PATH."
        )

    except subprocess.TimeoutExpired:
        raise RuntimeError("OSV-Scanner execution timed out.")

    # Exit code 0: no vulnerabilities found.
    # Exit code 1: vulnerabilities/findings found.
    # Exit code 128: no packages found.
    if result.returncode not in (0, 1, 128):
        raise RuntimeError(
            f"OSV-Scanner execution failed: {result.stderr}"
        )

    if not result.stdout.strip():
        return []

    try:
        scan_data = json.loads(result.stdout)

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Could not parse OSV-Scanner JSON output."
        ) from error

    findings = []
    # The same manifest can be read by more than one OSV extractor
    # (e.g. requirements.txt as both "lockfile" and "unknown"), which
    # reports the same package twice. Keep one finding per
    # (file, package, vulnerability).
    reported = set()

    for scan_result in scan_data.get("results", []):

        source = scan_result.get("source", {})
        source_path = relative_path(
            source.get("path", "Unknown file"), repository_path
        )

        for package_result in scan_result.get("packages", []):

            package = package_result.get("package", {})
            package_key = (
                source_path,
                str(package.get("ecosystem", "")).lower(),
                str(package.get("name", "")).lower(),
            )

            for advisories, group in group_vulnerabilities(package_result):

                key = package_key + (advisories[0].get("id"),)

                if key in reported:
                    continue

                reported.add(key)

                findings.append(convert_vulnerability_to_finding(
                    advisories[0],
                    package,
                    source_path,
                    related=advisories[1:],
                    group=group
                ))

    return findings
