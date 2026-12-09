"""Scan orchestration: runs the three scanners and stores the results."""

import logging
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select

from app.database import models
from app.database.session import SessionLocal
from app.scanners.dependency_scanner import scan_dependencies
from app.scanners.findings import (
    SCANNER_DEPENDENCIES,
    SCANNER_SECRETS,
    SCANNER_WORKFLOW,
)
from app.scanners.secret_scanner import scan_secrets
from app.scanners.workflow_scanner import scan_repository as scan_workflows
from app.services.repository_service import (
    RepositoryError,
    checkout_repository,
    get_commit_sha,
    normalise_location,
    repository_name,
)

logger = logging.getLogger(__name__)

SCANNERS = {
    SCANNER_WORKFLOW: scan_workflows,
    SCANNER_SECRETS: scan_secrets,
    SCANNER_DEPENDENCIES: scan_dependencies,
}

# Keys every finding has; anything else is stored in Finding.details.
CORE_FINDING_KEYS = {
    "scanner", "rule_id", "title", "severity", "file", "line",
    "description", "recommendation",
}


class ScanAlreadyRunning(Exception):
    def __init__(self, scan):
        super().__init__(f"Scan {scan.id} is already in progress.")
        self.scan = scan


def create_scan(db, location, user):
    """Register a repository (if new) and create a pending scan for it,
    owned by the given user.

    Raises RepositoryError for invalid locations and ScanAlreadyRunning
    if this user already has a scan of the repository in progress.
    """

    location = normalise_location(location)

    repository = db.scalar(
        select(models.Repository).where(models.Repository.url == location)
    )

    if repository is None:
        repository = models.Repository(
            name=repository_name(location),
            url=location
        )
        db.add(repository)

    else:
        active_scan = db.scalar(
            select(models.Scan).where(
                models.Scan.repository_id == repository.id,
                models.Scan.user_id == user.id,
                models.Scan.status.in_(models.ACTIVE_STATUSES)
            )
        )

        if active_scan is not None:
            raise ScanAlreadyRunning(active_scan)

    scan = models.Scan(
        repository=repository, user_id=user.id, status=models.STATUS_PENDING
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan


def run_scanners(repository_path):
    """Run all scanners in parallel.

    Returns (findings, errors). One scanner failing does not stop the
    others; its error message is returned in `errors` instead.
    """

    findings = []
    errors = {}

    with ThreadPoolExecutor(max_workers=len(SCANNERS)) as executor:
        futures = {
            name: executor.submit(scanner, repository_path)
            for name, scanner in SCANNERS.items()
        }

        for name, future in futures.items():
            try:
                findings.extend(future.result())

            except Exception as error:
                logger.exception("Scanner '%s' failed", name)
                errors[name] = str(error) or type(error).__name__

    return findings, errors


def to_model(finding):
    """Convert a scanner finding dictionary into a Finding row."""

    return models.Finding(
        scanner=finding["scanner"],
        rule_id=finding["rule_id"],
        title=finding["title"],
        severity=finding["severity"],
        file=finding["file"],
        line=finding.get("line"),
        description=finding["description"],
        recommendation=finding["recommendation"],
        details={
            key: value
            for key, value in finding.items()
            if key not in CORE_FINDING_KEYS
        },
    )


def record_summary(scan, findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Unknown": 0}

    for finding in findings:
        severity = finding["severity"]
        counts[severity if severity in counts else "Unknown"] += 1

    scan.total_findings = len(findings)
    scan.critical_count = counts["Critical"]
    scan.high_count = counts["High"]
    scan.medium_count = counts["Medium"]
    scan.low_count = counts["Low"]
    scan.unknown_count = counts["Unknown"]


def execute_scan(scan_id):
    """Run a pending scan and store its findings.

    Runs as a background task, so it uses its own database session and
    never raises: any failure is recorded on the scan instead.
    """

    db = SessionLocal()

    try:
        scan = db.get(models.Scan, scan_id)

        if scan is None:
            return

        scan.status = models.STATUS_RUNNING
        scan.started_at = models.utc_now()
        db.commit()

        try:
            with checkout_repository(scan.repository.url) as path:
                scan.commit_sha = get_commit_sha(path)
                findings, errors = run_scanners(path)

            scan.findings = [to_model(finding) for finding in findings]
            scan.scanner_errors = errors
            record_summary(scan, findings)

            if len(errors) == len(SCANNERS):
                scan.status = models.STATUS_FAILED
                scan.error_message = "All scanners failed."
            else:
                scan.status = models.STATUS_COMPLETED

        except RepositoryError as error:
            scan.status = models.STATUS_FAILED
            scan.error_message = str(error)

        except Exception:
            logger.exception("Scan %s failed unexpectedly", scan_id)
            db.rollback()
            scan.findings = []
            scan.status = models.STATUS_FAILED
            scan.error_message = "An unexpected error occurred during the scan."

        scan.completed_at = models.utc_now()
        db.commit()

    finally:
        db.close()


def fail_interrupted_scans():
    """Mark scans left pending/running by a server restart as failed."""

    db = SessionLocal()

    try:
        interrupted = db.scalars(
            select(models.Scan).where(
                models.Scan.status.in_(models.ACTIVE_STATUSES)
            )
        ).all()

        for scan in interrupted:
            scan.status = models.STATUS_FAILED
            scan.error_message = "The scan was interrupted by a server restart."
            scan.completed_at = models.utc_now()

        db.commit()

    finally:
        db.close()
