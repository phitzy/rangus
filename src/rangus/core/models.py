"""Shared data models for rangus results."""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr, Field


class EmailResult(BaseModel):
    email: str
    source: str = Field(..., description="Where this email was found (e.g. google_dork)")
    dork: Optional[str] = None
    url: Optional[str] = None
    first_seen: datetime = Field(default_factory=datetime.utcnow)


class SubdomainResult(BaseModel):
    subdomain: str
    source: str = Field(..., description="Data source (e.g. crt.sh)")
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class ReconReport(BaseModel):
    target: str
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    emails: list[EmailResult] = []
    subdomains: list[SubdomainResult] = []
    notes: list[str] = []
