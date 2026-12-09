from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.auth_routes import limiter
from app.auth.security import hash_password
from app.core import config
from app.database import models
from app.database.session import Base, SessionLocal, engine
from app.main import app
from app.scanners.findings import SCANNER_DEPENDENCIES, create_finding
from app.services import scan_service
from app.services.repository_service import RepositoryError, normalise_location
from app.scanners.workflow_scanner import scan_repository as scan_workflows

VULNERABLE_REPOSITORY = str(
    Path(__file__).resolve().parents[2] / "test_repositories" / "vulnerable"
)


def fake_dependency_scanner(repository_path):
    return [create_finding(
        SCANNER_DEPENDENCIES, "OSV-TEST-1", "Vulnerable dependency: demo",
        "Critical", "requirements.txt", "Test vulnerability.", "Upgrade.",
        package="demo", version="1.0"
    )]


def failing_secret_scanner(repository_path):
    raise RuntimeError("Gitleaks was not found.")


# Real workflow scanner; the external tools are replaced so tests run
# offline and do not depend on Gitleaks/OSV-Scanner being installed.
TEST_SCANNERS = {
    "workflow": scan_workflows,
    "secrets": failing_secret_scanner,
    "dependencies": fake_dependency_scanner,
}


def reset_test_database():
    """Drop all tables, but only in the throwaway test database."""

    if "auditor-tests-" not in str(engine.url):
        pytest.exit(
            f"Refusing to wipe {engine.url}: it is not the test database. "
            "Check that backend/tests/conftest.py exists (exact name).",
            returncode=1
        )

    Base.metadata.drop_all(bind=engine)
    limiter.reset()


TEST_PASSWORD = "correct-horse-battery"


def create_user(email, password=TEST_PASSWORD):
    with SessionLocal() as db:
        user = models.User(email=email, password_hash=hash_password(password))
        db.add(user)
        db.commit()
        return user.id


def log_in(client, email, password=TEST_PASSWORD, remember_me=False):
    """Log in through the API and send the token with later requests."""

    response = client.post("/api/auth/login", data={
        "username": email, "password": password,
        "remember_me": str(remember_me).lower(),
    })
    assert response.status_code == 200, response.text
    client.headers["Authorization"] = f"Bearer {response.json()['access_token']}"
    return response.json()


@pytest.fixture
def anonymous_client():
    reset_test_database()

    with patch.dict(scan_service.SCANNERS, TEST_SCANNERS, clear=True):
        with TestClient(app) as test_client:
            yield test_client


@pytest.fixture
def client(anonymous_client):
    create_user("alice@example.com")
    log_in(anonymous_client, "alice@example.com")
    return anonymous_client


def test_full_scan_workflow(client):
    response = client.post(
        "/api/scans", json={"repository_url": VULNERABLE_REPOSITORY}
    )

    assert response.status_code == 202
    assert response.json()["status"] == "pending"

    scan_id = response.json()["id"]

    # TestClient runs background tasks before returning, so the scan
    # has finished by now.
    scan = client.get(f"/api/scans/{scan_id}").json()

    assert scan["status"] == "completed"
    assert scan["repository"]["name"] == "vulnerable"
    assert scan["scanner_errors"] == {"secrets": "Gitleaks was not found."}
    assert scan["summary"]["critical"] == 1
    assert scan["summary"]["high"] >= 2
    assert scan["completed_at"] is not None

    findings = client.get(f"/api/scans/{scan_id}/findings").json()

    assert len(findings) == scan["summary"]["total"]
    assert findings[0]["severity"] == "Critical"
    assert findings[0]["details"] == {"package": "demo", "version": "1.0"}

    workflow_only = client.get(
        f"/api/scans/{scan_id}/findings", params={"scanner": "workflow"}
    ).json()

    assert workflow_only
    assert {f["scanner"] for f in workflow_only} == {"workflow"}

    high_only = client.get(
        f"/api/scans/{scan_id}/findings", params={"severity": "high"}
    ).json()

    assert {f["severity"] for f in high_only} == {"High"}


def test_scan_history(client):
    for _ in range(2):
        client.post("/api/scans", json={"repository_url": VULNERABLE_REPOSITORY})

    history = client.get("/api/scans").json()
    repositories = client.get("/api/repositories").json()

    assert len(history) == 2
    assert history[0]["id"] > history[1]["id"]
    assert len(repositories) == 1

    filtered = client.get(
        "/api/scans", params={"repository_id": repositories[0]["id"]}
    ).json()

    assert len(filtered) == 2


@pytest.mark.parametrize("location", [
    "file:///etc",
    "ssh://git@github.com/owner/project.git",
    "ext::sh -c touch% /tmp/pwned",
    "https://user:token@github.com/owner/project",
    "https://github.com",
    "/this/path/does/not/exist",
])
def test_invalid_repository_rejected(client, location):
    response = client.post("/api/scans", json={"repository_url": location})

    assert response.status_code == 400


def test_local_paths_rejected_when_disabled(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_LOCAL_REPOSITORIES", False)

    with pytest.raises(RepositoryError):
        normalise_location(VULNERABLE_REPOSITORY)

    assert normalise_location(
        "https://github.com/owner/project/"
    ) == "https://github.com/owner/project"


def test_clone_failure_marks_scan_failed(client):
    with patch(
        "app.services.scan_service.checkout_repository",
        side_effect=RepositoryError("Could not clone the repository.")
    ):
        response = client.post(
            "/api/scans",
            json={"repository_url": "https://github.com/owner/missing"}
        )

    scan = client.get(f"/api/scans/{response.json()['id']}").json()

    assert scan["status"] == "failed"
    assert scan["error_message"] == "Could not clone the repository."


def test_all_scanners_failing_marks_scan_failed(client):
    with patch.dict(scan_service.SCANNERS, {
        name: failing_secret_scanner for name in TEST_SCANNERS
    }):
        response = client.post(
            "/api/scans", json={"repository_url": VULNERABLE_REPOSITORY}
        )

    scan = client.get(f"/api/scans/{response.json()['id']}").json()

    assert scan["status"] == "failed"
    assert len(scan["scanner_errors"]) == 3


def test_unknown_scan_returns_404(client):
    assert client.get("/api/scans/9999").status_code == 404
    assert client.get("/api/scans/9999/findings").status_code == 404
