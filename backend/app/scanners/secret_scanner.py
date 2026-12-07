import json
import os
import subprocess
from pathlib import Path

from app.scanners.findings import SCANNER_SECRETS, create_finding

# Exit code Gitleaks should use when it finds leaks. Gitleaks itself
# exits with 1 on errors, so a distinct value lets us tell them apart.
LEAKS_FOUND_EXIT_CODE = 2

# Gitleaks does not assign severities. Any exposed credential is
# treated as High, since it can give direct access to other systems.
SECRET_SEVERITY = "High"


def history_is_complete(repository_path):
    """Check that every file version in the Git history was downloaded.

    Large files are skipped when cloning. Git cannot show the history
    of a skipped file, and Gitleaks would then silently report nothing,
    so only the current files are scanned in that case.
    """

    try:
        result = subprocess.run(
            ["git", "-C", str(repository_path), "rev-list", "--objects",
             "--all", "--missing=print"],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False

    if result.returncode != 0:
        return False

    return not any(
        line.startswith("?") for line in result.stdout.splitlines()
    )


def build_command(repository_path, include_history):
    """Build the Gitleaks command for a repository.

    If the repository has a .git directory and history scanning is
    enabled, every commit is scanned (secrets that were committed and
    later deleted are still exposed). Otherwise only the current files
    are scanned.
    """

    if (
        include_history
        and (repository_path / ".git").exists()
        and history_is_complete(repository_path)
    ):
        mode = "git"
    else:
        mode = "dir"

    return [
        "gitleaks",
        mode,
        str(repository_path),
        "--report-format", "json",
        "--report-path", "-",
        "--redact",
        "--no-banner",
        "--log-level", "error",
        "--exit-code", str(LEAKS_FOUND_EXIT_CODE),
    ]


def relative_path(file_path, repository_path):
    """Return file_path relative to the repository when possible."""

    try:
        return str(Path(file_path).resolve().relative_to(repository_path))
    except (ValueError, OSError):
        return str(file_path)


def convert_leak_to_finding(leak, repository_path):
    """Convert one Gitleaks result into our standard finding format."""

    rule_id = leak.get("RuleID", "unknown")
    rule_description = leak.get("Description") or rule_id
    commit = leak.get("Commit") or None

    file_path = relative_path(leak.get("File", "Unknown file"), repository_path)

    description = rule_description

    if commit:
        description += f" Found in commit {commit[:12]}."
        recommendation = (
            "Revoke and rotate this credential immediately. Removing it "
            "from the latest code is not enough: it remains in the Git "
            "history. Store secrets in a secrets manager or CI/CD "
            "secret store instead of the repository."
        )
    else:
        recommendation = (
            "Revoke and rotate this credential, remove it from the "
            "repository, and load it from a secrets manager or CI/CD "
            "secret store instead."
        )

    # The secret value is never stored: --redact makes Gitleaks replace
    # it, and only metadata is copied into the finding.
    return create_finding(
        SCANNER_SECRETS,
        f"GITLEAKS-{rule_id}",
        f"Hardcoded secret: {rule_id.replace('-', ' ')}",
        SECRET_SEVERITY,
        file_path,
        description,
        recommendation,
        line=leak.get("StartLine"),
        commit=commit,
        author=leak.get("Author") or None,
        commit_date=leak.get("Date") or None,
        fingerprint=leak.get("Fingerprint"),
    )


def scan_secrets(repository_path, include_history=True):
    """Scan a repository for hardcoded secrets using Gitleaks."""

    repository_path = Path(repository_path).resolve()

    if not repository_path.exists():
        raise FileNotFoundError(
            f"Repository not found: {repository_path}"
        )

    command = build_command(repository_path, include_history)

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=300
        )

    except FileNotFoundError:
        raise RuntimeError(
            "Gitleaks was not found. "
            "Check that it is installed and available in PATH."
        )

    except subprocess.TimeoutExpired:
        raise RuntimeError("Gitleaks execution timed out.")

    # Exit code 0: no leaks found.
    # Exit code LEAKS_FOUND_EXIT_CODE: leaks found.
    # Anything else: Gitleaks failed.
    if result.returncode not in (0, LEAKS_FOUND_EXIT_CODE):
        raise RuntimeError(
            f"Gitleaks execution failed: {result.stderr}"
        )

    if not result.stdout.strip():
        return []

    try:
        leaks = json.loads(result.stdout)

    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Could not parse Gitleaks JSON output."
        ) from error

    if not isinstance(leaks, list):
        return []

    # In history mode Gitleaks reports a secret once for every commit
    # that contains it. Report each (rule, file, line) once, with the
    # number of commits it was seen in.
    findings = {}

    for leak in leaks:
        if not isinstance(leak, dict):
            continue

        finding = convert_leak_to_finding(leak, repository_path)
        key = (finding["rule_id"], finding["file"], finding["line"])

        if key in findings:
            findings[key]["occurrences"] += 1
        else:
            finding["occurrences"] = 1
            findings[key] = finding

    return list(findings.values())
