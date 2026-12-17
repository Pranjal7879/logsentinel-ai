"""Core data types: parsed log events, detector findings and the triage report."""

from datetime import datetime
from enum import Enum
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class AuthEvent(BaseModel):
    """One sshd line from auth.log / secure."""

    timestamp: datetime
    host: str
    action: Literal["failed", "accepted", "invalid_user"]
    user: str
    ip: str
    method: Optional[str] = None
    raw: str


class HttpEvent(BaseModel):
    """One request from an nginx/Apache combined-format access log."""

    timestamp: datetime
    ip: str
    method: str
    path: str
    status: int
    size: int
    referrer: str
    user_agent: str
    raw: str


class Finding(BaseModel):
    detector: str
    title: str
    severity: Severity
    source_ip: Optional[str] = None
    mitre_technique: str = Field(..., description="MITRE ATT&CK technique id, e.g. T1110.001")
    first_seen: datetime
    last_seen: datetime
    count: int
    details: Dict[str, object] = Field(default_factory=dict)
    evidence: List[str] = Field(default_factory=list, description="A few raw log lines")


class IncidentReport(BaseModel):
    overall_severity: Severity
    executive_summary: str
    attack_narrative: str
    recommended_actions: List[str]
    iocs: List[str] = Field(default_factory=list, description="Indicators of compromise, e.g. attacker IPs")
    generated_by: str


class AnalysisResult(BaseModel):
    log_type: str
    lines_total: int
    lines_parsed: int
    findings: List[Finding]
    report: Optional[IncidentReport] = None
