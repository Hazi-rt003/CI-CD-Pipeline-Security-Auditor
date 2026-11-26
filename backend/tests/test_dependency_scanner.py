import json
from pathlib import Path
from unittest.mock import patch

import subprocess

import pytest

from app.scanners.dependency_scanner import (
    cvss_to_severity,
    get_fixed_version,
    scan_dependencies,
)


def test_dependency_vulnerability_detection(tmp_path):

    repository = tmp_path / "test-repository"
    repository.mkdir()

    sample_output = {
        "results": [
            {
                "source": {
                    "path": "requirements.txt",
                    "type": "lockfile"
                },
                "packages": [
                    {
                        "package": {
                            "name": "Django",
                            "version": "2.2",
                            "ecosystem": "PyPI"
                        },
                        "vulnerabilities": [
                            {
                                "id": "GHSA-TEST-1234",
                                "summary": "Test vulnerability",
                                "database_specific": {
                                    "severity": "HIGH"
                                },
                                "affected": [
                                    {
                                        "ranges": [
                                            {
                                                "events": [
                                                    {"introduced": "0"},
                                                    {"fixed": "2.2.1"}
                                                ]
                                            }
                                        ]
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        ]
    }

    mocked_result = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout=json.dumps(sample_output),
        stderr=""
    )

    with patch(
        "app.scanners.dependency_scanner.subprocess.run",
        return_value=mocked_result
    ):

        findings = scan_dependencies(repository)

    assert len(findings) == 1

    finding = findings[0]

    assert finding["rule_id"] == "OSV-GHSA-TEST-1234"
    assert finding["severity"] == "High"
    assert finding["package"] == "Django"
    assert finding["version"] == "2.2"
    assert finding["fixed_version"] == "2.2.1"


def test_no_vulnerabilities_found(tmp_path):

    repository = tmp_path / "secure-repository"
    repository.mkdir()

    mocked_result = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=json.dumps({"results": []}),
        stderr=""
    )

    with patch(
        "app.scanners.dependency_scanner.subprocess.run",
        return_value=mocked_result
    ):

        findings = scan_dependencies(repository)

    assert findings == []


def run_osv(repository, output):
    mocked_result = subprocess.CompletedProcess(
        args=[], returncode=1, stdout=json.dumps(output), stderr=""
    )

    with patch(
        "app.scanners.dependency_scanner.subprocess.run",
        return_value=mocked_result
    ):
        return scan_dependencies(repository)


def test_aliases_and_duplicate_sources_are_merged(tmp_path):
    """Real OSV output lists one CVE under several advisory IDs, and can
    report the same requirements.txt twice via different extractors."""

    manifest = str(tmp_path / "requirements.txt")

    def package_result(version):
        return {
            "package": {"name": "django", "version": version,
                        "ecosystem": "PyPI"},
            "vulnerabilities": [
                {"id": "PYSEC-2019-11", "aliases": ["CVE-2019-14232"],
                 "details": "Long PYSEC text."},
                {"id": "GHSA-c4qh-4vgv-qc6g", "summary": "Denial of service",
                 "affected": [{"ranges": [{"events": [
                     {"introduced": "0"}, {"fixed": "2.2.4"}]}]}]},
                {"id": "PYSEC-2020-35", "details": "Unlabelled issue."},
            ],
            "groups": [
                {"ids": ["PYSEC-2019-11", "GHSA-c4qh-4vgv-qc6g"],
                 "aliases": ["CVE-2019-14232", "GHSA-c4qh-4vgv-qc6g",
                             "PYSEC-2019-11"],
                 "max_severity": "8.7"},
                {"ids": ["PYSEC-2020-35"], "max_severity": "9.8"},
            ],
        }

    output = {"results": [
        {"source": {"path": manifest, "type": "lockfile"},
         "packages": [package_result("2.2")]},
        {"source": {"path": manifest, "type": "unknown"},
         "packages": [package_result("2.2.0")]},
    ]}

    findings = run_osv(tmp_path, output)

    assert len(findings) == 2

    by_id = {f["vulnerability_id"]: f for f in findings}

    merged = by_id["GHSA-c4qh-4vgv-qc6g"]
    assert merged["file"] == "requirements.txt"
    assert merged["description"] == "Denial of service"
    assert merged["severity"] == "High"          # from CVSS 8.7
    assert merged["fixed_version"] == "2.2.4"
    assert merged["aliases"] == ["CVE-2019-14232", "PYSEC-2019-11"]

    assert by_id["PYSEC-2020-35"]["severity"] == "Critical"  # CVSS 9.8


@pytest.mark.parametrize("score, expected", [
    ("9.8", "Critical"), ("7.0", "High"), ("6.9", "Medium"),
    ("0.1", "Low"), ("", "Unknown"), (None, "Unknown"),
])
def test_cvss_to_severity(score, expected):
    assert cvss_to_severity(score) == expected


def test_fixed_version_is_above_installed_version():
    advisory = {"affected": [{"ranges": [{"events": [
        {"introduced": "0"}, {"fixed": "2.1.10"},
        {"introduced": "2.2"}, {"fixed": "2.2.10"},
        {"introduced": "3.0"}, {"fixed": "3.0.1"},
    ]}]}]}

    assert get_fixed_version([advisory], "2.2") == "2.2.10"
    assert get_fixed_version([advisory], "4.0") is None
