from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Any, Dict, List

class CloudTrailEvent(BaseModel):
    event_time: str = ""
    event_name: str = ""
    event_source: str = ""
    aws_region: str = ""
    source_ip: str = ""
    user_type: str = ""
    principal_id: str = ""
    user_name: str = ""
    error_code: str = ""
    resources: List[str] = Field(default_factory=list)
    raw: Dict[str, Any] = Field(default_factory=dict)

class SecurityFinding(BaseModel):
    finding_id: str
    source: str
    title: str
    service: str = "Unknown"
    resource: str = "Unknown"
    region: str = "global"
    severity: str = "Informational"
    status: str = "FAILED"
    description: str = ""
    risk: str = ""
    remediation: str = ""
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    correlated_events: List[CloudTrailEvent] = Field(default_factory=list)
    soc_score: int = 0
    score_reasons: List[str] = Field(default_factory=list)

class InputDiagnostic(BaseModel):
    filename: str
    detected_kind: str
    status: str
    records_found: int = 0
    findings_created: int = 0
    saved_to: str = ""
    message: str = ""

class DashboardSummary(BaseModel):
    sources_loaded: Dict[str, int]
    total_findings: int
    total_cloudtrail_events: int
    average_soc_score: float
    critical_count: int
    high_count: int
    top_services: List[Dict[str, Any]]
    top_events: List[Dict[str, Any]]
    findings: List[SecurityFinding]
    attack_timeline: List[CloudTrailEvent]
    input_diagnostics: List[InputDiagnostic] = Field(default_factory=list)
    technical_summary: Dict[str, Any] = Field(default_factory=dict)
