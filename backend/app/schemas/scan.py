from datetime import datetime, timezone
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def assume_utc(value):
    """SQLite drops timezone information; all stored times are UTC."""

    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value


UtcDatetime = Annotated[datetime, AfterValidator(assume_utc)]


class ScanCreate(BaseModel):
    repository_url: str = Field(
        min_length=1,
        max_length=1000,
        examples=["https://github.com/owner/project"]
    )


class RepositoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    url: str
    created_at: UtcDatetime


class SeveritySummary(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int
    unknown: int


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    repository: RepositoryOut
    status: str
    commit_sha: str | None
    created_at: UtcDatetime
    started_at: UtcDatetime | None
    completed_at: UtcDatetime | None
    error_message: str | None
    scanner_errors: dict[str, str]
    summary: SeveritySummary


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    scanner: str
    rule_id: str
    title: str
    severity: str
    file: str
    line: int | None
    description: str
    recommendation: str
    details: dict
