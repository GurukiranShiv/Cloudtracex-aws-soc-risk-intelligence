from __future__ import annotations
from collections import Counter
from typing import List
from .models import CloudTrailEvent, DashboardSummary, SecurityFinding
from .parsers import (
    SUSPICIOUS_EVENT_MAP,
    derive_activity_findings,
    load_cloudtrail_events,
    load_guardduty_findings,
    load_prowler_findings,
    load_securityhub_findings,
)

SEVERITY_BASE = {
    "CRITICAL": 78,
    "HIGH": 64,
    "MEDIUM": 43,
    "LOW": 22,
    "INFORMATIONAL": 8,
    "INFO": 8,
}
EXPOSURE_TERMS = ["0.0.0.0/0", "public", "anonymous", "internet", "external", "open to the world", "unprotected"]
IAM_TERMS = ["admin", "administrator", "iam", "access key", "assumerole", "policy", "privilege", "root", "attachrolepolicy"]
DATA_TERMS = ["s3", "bucket", "snapshot", "rds", "database", "secret", "kms", "object", "customer", "backup", "decrypt"]
DEFENSE_EVASION_TERMS = ["stoplogging", "delete trail", "deletetrail", "impair defenses", "logging disabled"]


def _text(finding: SecurityFinding) -> str:
    return " ".join([
        finding.title,
        finding.service,
        finding.resource,
        finding.description,
        finding.risk,
        finding.remediation,
    ]).lower()


def correlate_events(findings: List[SecurityFinding], events: List[CloudTrailEvent]) -> None:
    for f in findings:
        # CloudTrail derived findings already carry their own evidence.
        if f.source.startswith("CloudTrail") and f.correlated_events:
            continue
        hay = _text(f)
        matches = []
        for e in events:
            e_text = " ".join([e.event_name, e.event_source, e.source_ip, e.user_name, " ".join(e.resources)]).lower()
            resource_hit = any(r and r.lower() in hay for r in e.resources)
            service_hit = f.service.lower() != "aws" and f.service.lower() in e_text
            keyword_hit = any(k in hay and k in e_text for k in ["s3", "iam", "ec2", "cloudtrail", "securitygroup", "bucket", "trail", "kms", "secret"])
            if resource_hit or service_hit or keyword_hit:
                matches.append(e)
            if len(matches) >= 8:
                break
        f.correlated_events = list({m.event_time + m.event_name + m.source_ip + "/".join(m.resources): m for m in matches}.values())[:8]


def score_finding(f: SecurityFinding) -> SecurityFinding:
    reasons = []
    score = SEVERITY_BASE.get(f.severity.upper(), 38)
    t = _text(f)
    if any(term in t for term in EXPOSURE_TERMS):
        score += 12
        reasons.append("Internet/public exposure indicator")
    if any(term in t for term in IAM_TERMS):
        score += 9
        reasons.append("IAM or privilege-related risk")
    if any(term in t for term in DATA_TERMS):
        score += 8
        reasons.append("Sensitive data or storage impact")
    if f.correlated_events:
        score += min(14, 4 + 2 * len(f.correlated_events))
        reasons.append(f"{len(f.correlated_events)} correlated CloudTrail event(s)")
    if any(term in t for term in DEFENSE_EVASION_TERMS):
        score += 10
        reasons.append("Logging/defense evasion behavior")
    if f.source == "GuardDuty":
        score += 6
        reasons.append("Native AWS threat-detection finding")
    if not reasons:
        reasons.append("Baseline score from source severity")
    f.soc_score = max(0, min(100, int(score)))
    f.score_reasons = reasons
    return f


def build_summary() -> DashboardSummary:
    events = load_cloudtrail_events()
    prowler = load_prowler_findings()
    guardduty = load_guardduty_findings()
    securityhub = load_securityhub_findings()
    derived = derive_activity_findings(events)

    findings: List[SecurityFinding] = []
    findings.extend(prowler)
    findings.extend(guardduty)
    findings.extend(securityhub)
    findings.extend(derived)

    correlate_events(findings, events)
    findings = [score_finding(f) for f in findings]
    findings.sort(key=lambda f: f.soc_score, reverse=True)

    services = Counter(f.service for f in findings)
    top_events = Counter(e.event_name for e in events)
    critical = sum(1 for f in findings if f.soc_score >= 90)
    high = sum(1 for f in findings if 70 <= f.soc_score < 90)
    avg = round(sum(f.soc_score for f in findings) / len(findings), 1) if findings else 0.0
    suspicious_names = set(SUSPICIOUS_EVENT_MAP)
    attack_timeline = sorted([e for e in events if e.event_name in suspicious_names], key=lambda e: e.event_time)[:120]
    sources_loaded = {
        "prowler_findings": len(prowler),
        "guardduty_findings": len(guardduty),
        "securityhub_findings": len(securityhub),
        "cloudtrail_derived_findings": len(derived),
        "cloudtrail_events": len(events),
    }
    technical_summary = {
        "what_was_analyzed": sources_loaded,
        "risk_model": "Severity + exposure + IAM risk + data impact + CloudTrail correlation + defense-evasion indicators + GuardDuty context",
        "supported_inputs": ["CloudTrail JSON/JSONL/GZ", "Prowler CSV/JSON-OCSF/JSON-ASFF", "GuardDuty JSON", "Security Hub ASFF JSON"],
        "top_suspicious_api_calls_detected": [dict(event=k, count=v) for k, v in top_events.most_common(10) if k in suspicious_names],
        "highest_risk_resources": [
            {"resource": f.resource, "service": f.service, "score": f.soc_score, "title": f.title, "reason": "; ".join(f.score_reasons)}
            for f in findings[:8]
        ],
    }
    return DashboardSummary(
        sources_loaded=sources_loaded,
        total_findings=len(findings),
        total_cloudtrail_events=len(events),
        average_soc_score=avg,
        critical_count=critical,
        high_count=high,
        top_services=[{"service": k, "count": v} for k, v in services.most_common(8)],
        top_events=[{"event": k, "count": v} for k, v in top_events.most_common(10)],
        findings=findings[:80],
        attack_timeline=attack_timeline,
        technical_summary=technical_summary,
    )
