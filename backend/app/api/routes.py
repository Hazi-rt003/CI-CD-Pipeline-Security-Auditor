from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import case, select

from app.auth.dependencies import get_current_user, oauth2_scheme_optional
from app.auth.security import REPORT, InvalidToken, create_token, decode_token
from app.database import models
from app.database.session import get_db
from app.schemas.scan import FindingOut, RepositoryOut, ScanCreate, ScanOut
from app.services.report_service import (
    build_csv_report,
    build_excel_report,
    build_html_report,
    build_json_report,
    build_pdf_report,
)
from app.services.repository_service import RepositoryError
from app.services.scan_service import (
    ScanAlreadyRunning,
    create_scan,
    execute_scan,
)

# Every route needs a logged-in user, and only ever shows that user's own
# scans. The report download also accepts a short-lived link token (see
# create_report_link) because browsers cannot add headers to a link.
router = APIRouter(prefix="/api")

# Most severe first when listing findings.
SEVERITY_ORDER = case(
    {"Critical": 0, "High": 1, "Medium": 2, "Low": 3},
    value=models.Finding.severity,
    else_=4
)


def get_scan_or_404(db, scan_id, user_id):
    """Return the user's scan. Another user's scan is reported as missing
    (404, not 403) so scan ids cannot be probed."""

    scan = db.scalar(
        select(models.Scan).where(
            models.Scan.id == scan_id, models.Scan.user_id == user_id
        )
    )

    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    return scan


@router.post(
    "/scans",
    response_model=ScanOut,
    status_code=202,
    tags=["scans"],
    summary="Submit a repository for scanning"
)
def submit_scan(
    request: ScanCreate,
    background_tasks: BackgroundTasks,
    db=Depends(get_db),
    user=Depends(get_current_user)
):
    """Start a scan. It runs in the background: poll GET /api/scans/{id}
    until its status is `completed` or `failed`."""

    try:
        scan = create_scan(db, request.repository_url, user)

    except RepositoryError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except ScanAlreadyRunning as error:
        raise HTTPException(
            status_code=409,
            detail={"message": str(error), "scan_id": error.scan.id}
        )

    background_tasks.add_task(execute_scan, scan.id)

    return scan


@router.get(
    "/scans",
    response_model=list[ScanOut],
    tags=["scans"],
    summary="List scan history"
)
def list_scans(
    repository_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db=Depends(get_db),
    user=Depends(get_current_user)
):
    query = (
        select(models.Scan)
        .where(models.Scan.user_id == user.id)
        .order_by(models.Scan.id.desc())
    )

    if repository_id is not None:
        query = query.where(models.Scan.repository_id == repository_id)

    return db.scalars(query.limit(limit).offset(offset)).all()


@router.get(
    "/scans/{scan_id}",
    response_model=ScanOut,
    tags=["scans"],
    summary="Get a scan's status and severity summary"
)
def get_scan(scan_id: int, db=Depends(get_db), user=Depends(get_current_user)):
    return get_scan_or_404(db, scan_id, user.id)


@router.get(
    "/scans/{scan_id}/findings",
    response_model=list[FindingOut],
    tags=["scans"],
    summary="List a scan's findings, most severe first"
)
def list_findings(
    scan_id: int,
    severity: str | None = None,
    scanner: str | None = None,
    db=Depends(get_db),
    user=Depends(get_current_user)
):
    get_scan_or_404(db, scan_id, user.id)

    query = (
        select(models.Finding)
        .where(models.Finding.scan_id == scan_id)
        .order_by(SEVERITY_ORDER, models.Finding.id)
    )

    if severity:
        query = query.where(models.Finding.severity == severity.title())

    if scanner:
        query = query.where(models.Finding.scanner == scanner.lower())

    return db.scalars(query).all()


REPORT_FORMATS = {
    "html": ("text/html; charset=utf-8", "html", build_html_report),
    "pdf": ("application/pdf", "pdf", build_pdf_report),
    "excel": (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xlsx",
        build_excel_report,
    ),
    "csv": ("text/csv; charset=utf-8", "csv", build_csv_report),
    "json": ("application/json", "json", build_json_report),
}


REPORT_LINK_SECONDS = 120


@router.post(
    "/scans/{scan_id}/report-link",
    tags=["reports"],
    summary="Get a short-lived link for downloading or viewing a report"
)
def create_report_link(
    scan_id: int, db=Depends(get_db), user=Depends(get_current_user)
):
    """Browsers cannot send the Authorization header when following a
    link or opening a new tab, so the dashboard asks for a token that
    works for this one scan's report for two minutes."""

    get_scan_or_404(db, scan_id, user.id)
    token = create_token(
        user.id, REPORT, timedelta(seconds=REPORT_LINK_SECONDS), scan=scan_id
    )

    return {"token": token, "expires_in": REPORT_LINK_SECONDS}


def report_user_id(scan_id, token, bearer, db):
    """User allowed to read this scan's report: from a report-link token
    (for this scan only) or a normal login token."""

    if token:
        try:
            claims = decode_token(token, REPORT)
        except InvalidToken:
            claims = None

        if claims and claims.get("scan") == scan_id:
            return claims["user_id"]

        raise HTTPException(
            status_code=401,
            detail="This report link has expired. Open the report again "
                   "from the dashboard."
        )

    if bearer:
        return get_current_user(bearer, db).id

    raise HTTPException(
        status_code=401,
        detail="Not authenticated.",
        headers={"WWW-Authenticate": "Bearer"}
    )


@router.get(
    "/scans/{scan_id}/report",
    tags=["reports"],
    summary="Download a security report for a scan"
)
def download_report(
    scan_id: int,
    format: Literal["html", "pdf", "excel", "csv", "json"] = "html",
    download: bool = True,
    token: str | None = Query(None, description="Token from report-link"),
    bearer: str | None = Depends(oauth2_scheme_optional),
    db=Depends(get_db)
):
    """Generate a report. Use `download=false` to view the HTML report
    in the browser (e.g. to print it to PDF)."""

    user_id = report_user_id(scan_id, token, bearer, db)
    scan = get_scan_or_404(db, scan_id, user_id)

    if scan.status in models.ACTIVE_STATUSES:
        raise HTTPException(
            status_code=409, detail="The scan has not finished yet."
        )

    media_type, extension, build = REPORT_FORMATS[format]
    headers = {
        # The report shows untrusted text; forbid scripts as a second
        # line of defence behind HTML escaping.
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        "X-Content-Type-Options": "nosniff",
        # The URL may hold a report-link token: never cache the report or
        # send its URL to other sites.
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
    }

    if download:
        headers["Content-Disposition"] = (
            f'attachment; filename="security-report-scan-{scan.id}.{extension}"'
        )

    return Response(build(scan), media_type=media_type, headers=headers)


@router.get(
    "/repositories",
    response_model=list[RepositoryOut],
    tags=["repositories"],
    summary="List scanned repositories"
)
def list_repositories(db=Depends(get_db), user=Depends(get_current_user)):
    """Repositories the user has scanned."""

    return db.scalars(
        select(models.Repository)
        .where(models.Repository.scans.any(models.Scan.user_id == user.id))
        .order_by(models.Repository.name)
    ).all()
