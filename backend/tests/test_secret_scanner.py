import json
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from app.scanners.secret_scanner import (
    LEAKS_FOUND_EXIT_CODE,
    build_command,
    scan_secrets,
)


def make_leak(repository, **overrides):
    leak = {
        "RuleID": "generic-api-key",
        "Description": "Detected a Generic API Key.",
        "StartLine": 4,
        "File": str(repository / "config.py"),
        "Secret": "REDACTED",
        "Match": "api_key = \"REDACTED\"",
        "Commit": "",
        "Author": "",
        "Date": "",
        "Fingerprint": "config.py:generic-api-key:4",
    }
    leak.update(overrides)
    return leak


def run_with_output(repository, returncode, stdout, stderr=""):
    mocked_result = subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr=stderr
    )

    with patch(
        "app.scanners.secret_scanner.subprocess.run",
        return_value=mocked_result
    ):
        return scan_secrets(repository)


def test_secret_detection(tmp_path):
    output = json.dumps([make_leak(tmp_path)])

    findings = run_with_output(tmp_path, LEAKS_FOUND_EXIT_CODE, output)

    assert len(findings) == 1

    finding = findings[0]

    assert finding["scanner"] == "secrets"
    assert finding["rule_id"] == "GITLEAKS-generic-api-key"
    assert finding["severity"] == "High"
    assert finding["file"] == "config.py"
    assert finding["line"] == 4
    assert finding["commit"] is None


def test_secret_value_is_never_stored(tmp_path):
    leak = make_leak(tmp_path, Secret="super-secret-value",
                     Match="api_key = \"super-secret-value\"")

    findings = run_with_output(
        tmp_path, LEAKS_FOUND_EXIT_CODE, json.dumps([leak])
    )

    assert "super-secret-value" not in json.dumps(findings)


def test_secret_in_git_history(tmp_path):
    leak = make_leak(tmp_path, Commit="a1b2c3d4e5f6a7b8c9d0",
                     Author="Dev", Date="2026-01-01T00:00:00Z")

    findings = run_with_output(
        tmp_path, LEAKS_FOUND_EXIT_CODE, json.dumps([leak])
    )

    assert findings[0]["commit"] == "a1b2c3d4e5f6a7b8c9d0"
    assert "history" in findings[0]["recommendation"]


def test_no_secrets_found(tmp_path):
    assert run_with_output(tmp_path, 0, "[]") == []


def test_gitleaks_failure_raises(tmp_path):
    with pytest.raises(RuntimeError):
        run_with_output(tmp_path, 1, "", stderr="fatal error")


def test_history_mode_selected_for_git_repository(tmp_path):
    assert build_command(tmp_path, include_history=True)[1] == "dir"

    (tmp_path / ".git").mkdir()

    with patch(
        "app.scanners.secret_scanner.history_is_complete",
        return_value=True
    ):
        assert build_command(tmp_path, include_history=True)[1] == "git"
        assert build_command(tmp_path, include_history=False)[1] == "dir"
        assert "--redact" in build_command(tmp_path, include_history=True)


def test_incomplete_history_falls_back_to_current_files(tmp_path):
    # Large files skipped while cloning make Git history unreadable.
    (tmp_path / ".git").mkdir()

    with patch(
        "app.scanners.secret_scanner.history_is_complete",
        return_value=False
    ):
        assert build_command(tmp_path, include_history=True)[1] == "dir"


@pytest.mark.skipif(
    shutil.which("gitleaks") is None,
    reason="Gitleaks is not installed"
)
def test_vulnerable_repository_contains_secret():
    project_root = Path(__file__).resolve().parents[2]
    repository = project_root / "test_repositories" / "vulnerable"

    findings = scan_secrets(repository, include_history=False)

    files = {finding["file"] for finding in findings}

    assert "settings.py" in files


def test_same_secret_in_several_commits_reported_once(tmp_path):
    leaks = [
        make_leak(tmp_path, Commit="a" * 40),
        make_leak(tmp_path, Commit="b" * 40),
        make_leak(tmp_path, Commit="c" * 40, StartLine=9),
    ]

    findings = run_with_output(
        tmp_path, LEAKS_FOUND_EXIT_CODE, json.dumps(leaks)
    )

    assert len(findings) == 2
    assert findings[0]["occurrences"] == 2
    assert findings[1]["occurrences"] == 1
