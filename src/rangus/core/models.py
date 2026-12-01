"""Shared data models for rangus results."""

from datetime import UTC, datetime

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(UTC)


class EmailResult(BaseModel):
    email: str
    source: str = Field(..., description="Where this email was found (e.g. google_dork)")
    dork: str | None = None
    url: str | None = None
    first_seen: datetime = Field(default_factory=_utcnow)


class SubdomainResult(BaseModel):
    subdomain: str
    source: str = Field(..., description="Data source (e.g. crt.sh)")
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class ReconReport(BaseModel):
    target: str
    generated_at: datetime = Field(default_factory=_utcnow)
    emails: list[EmailResult] = []
    subdomains: list[SubdomainResult] = []
    notes: list[str] = []
