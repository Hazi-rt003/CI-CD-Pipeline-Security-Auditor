import csv
import io
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.scanners.findings import create_finding
from app.services import scan_service
from tests.test_scan_api import (
    VULNERABLE_REPOSITORY, create_user, log_in, reset_test_database,
)


def malicious_scanner(repository_path):
    """Findings whose text comes from an attacker-controlled repository."""

    return [create_finding(
        "workflow", "WF999", "<script>alert('xss')</script>", "High",
        ".github/workflows/<img src=x onerror=alert(1)>.yml",
        "=HYPERLINK(\"http://evil.example\",\"click\")", "Fix it.",
        line=3, package="demo"
    )]


def empty_scanner(repository_path):
    return []


@pytest.fixture
def scan_id():
    reset_test_database()

    scanners = {
        "workflow": malicious_scanner,
        "secrets": empty_scanner,
        "dependencies": empty_scanner,
    }

    with patch.dict(scan_service.SCANNERS, scanners, clear=True):
        with TestClient(app) as client:
            create_user("alice@example.com")
            log_in(client, "alice@example.com")
            response = client.post(
                "/api/scans", json={"repository_url": VULNERABLE_REPOSITORY}
            )
            yield client, response.json()["id"]


def test_html_report_escapes_untrusted_text(scan_id):
    client, scan = scan_id

    response = client.get(f"/api/scans/{scan}/report", params={"format": "html"})

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "attachment" in response.headers["content-disposition"]
    assert "script-src" not in response.headers["content-security-policy"]

    html = response.text

    assert "<script>" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html
    assert "Critical" in html


def test_csv_report_prevents_formula_injection(scan_id):
    client, scan = scan_id

    response = client.get(f"/api/scans/{scan}/report", params={"format": "csv"})
    rows = list(csv.DictReader(io.StringIO(response.text)))

    assert len(rows) == 1
    assert rows[0]["description"].startswith("'=HYPERLINK")
    assert rows[0]["line"] == "3"


def test_json_report_and_inline_view(scan_id):
    client, scan = scan_id

    data = client.get(
        f"/api/scans/{scan}/report", params={"format": "json"}
    ).json()

    assert data["scan"]["id"] == scan
    assert data["scan"]["created_at"].endswith("Z") or "+00:00" in data["scan"]["created_at"]
    assert data["findings"][0]["details"] == {"package": "demo"}

    inline = client.get(
        f"/api/scans/{scan}/report", params={"download": "false"}
    )

    assert "content-disposition" not in inline.headers


def test_report_rejects_unknown_format_and_missing_scan(scan_id):
    client, scan = scan_id

    assert client.get(
        f"/api/scans/{scan}/report", params={"format": "xml"}
    ).status_code == 422
    assert client.get("/api/scans/9999/report").status_code == 404


def test_pdf_report(scan_id):
    client, scan = scan_id

    response = client.get(f"/api/scans/{scan}/report", params={"format": "pdf"})

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"].endswith('.pdf"')
    assert response.content.startswith(b"%PDF")


def test_excel_report_prevents_formula_injection(scan_id):
    from openpyxl import load_workbook

    client, scan = scan_id

    response = client.get(
        f"/api/scans/{scan}/report", params={"format": "excel"}
    )

    assert response.status_code == 200
    assert response.headers["content-disposition"].endswith('.xlsx"')

    workbook = load_workbook(io.BytesIO(response.content))
    findings = workbook["Findings"]
    description = findings["G2"]

    assert findings["A2"].value == "High"
    assert description.data_type == "s"
    assert description.value.startswith("=HYPERLINK")
    assert "Summary" in workbook.sheetnames
