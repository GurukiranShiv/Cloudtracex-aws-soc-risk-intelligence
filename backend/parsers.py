from __future__ import annotations
import csv
import gzip
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple
from .models import CloudTrailEvent, InputDiagnostic, SecurityFinding

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "inputs"

SUSPICIOUS_EVENT_MAP = {
    "StopLogging": ("Defense Evasion", "Impair Defenses", "CloudTrail logging was stopped"),
    "DeleteTrail": ("Defense Evasion", "Impair Defenses", "CloudTrail trail was deleted"),
    "UpdateTrail": ("Defense Evasion", "Impair Defenses", "CloudTrail configuration was changed"),
    "CreateAccessKey": ("Persistence", "Account Manipulation", "New IAM access key was created"),
    "AttachUserPolicy": ("Privilege Escalation", "Additional Cloud Credentials", "Policy attached to IAM user"),
    "AttachRolePolicy": ("Privilege Escalation", "Additional Cloud Credentials", "Policy attached to IAM role"),
    "PutUserPolicy": ("Privilege Escalation", "Additional Cloud Credentials", "Inline IAM user policy added"),
    "AssumeRole": ("Credential Access", "Valid Accounts", "Role assumption activity observed"),
    "AuthorizeSecurityGroupIngress": ("Initial Access", "External Remote Services", "Inbound security group rule changed"),
    "PutBucketPolicy": ("Exfiltration", "Data from Cloud Storage Object", "S3 bucket policy changed"),
    "GetObject": ("Exfiltration", "Data from Cloud Storage Object", "S3 object access observed"),
    "RunInstances": ("Execution", "Cloud Administration Command", "EC2 instance launched"),
    "CreateSnapshot": ("Collection", "Data from Cloud Storage", "Snapshot created"),
    "CreateLoginProfile": ("Persistence", "Account Manipulation", "Console login profile created"),
    "UpdateAssumeRolePolicy": ("Privilege Escalation", "Additional Cloud Credentials", "IAM role trust policy changed"),
    "PutRolePolicy": ("Privilege Escalation", "Additional Cloud Credentials", "Inline IAM role policy added"),
    "ConsoleLogin": ("Initial Access", "Valid Accounts", "Console login activity observed"),
    "GetSecretValue": ("Credential Access", "Secrets Manager", "Secret value accessed"),
    "Decrypt": ("Credential Access", "Cloud Service Dashboard", "KMS decrypt activity observed"),
}

SERVICE_KEYWORDS = {
    "s3": ["S3", "Bucket", "GetObject", "PutBucket", "ListBuckets"],
    "iam": ["IAM", "AccessKey", "UserPolicy", "RolePolicy", "AssumeRole", "LoginProfile", "policy", "role"],
    "ec2": ["EC2", "SecurityGroup", "RunInstances", "AuthorizeSecurityGroup", "snapshot", "instance"],
    "cloudtrail": ["CloudTrail", "Trail", "StopLogging", "DeleteTrail"],
    "lambda": ["Lambda", "Function"],
    "rds": ["RDS", "DBInstance", "database"],
    "kms": ["KMS", "Decrypt", "Encrypt"],
    "secretsmanager": ["SecretsManager", "GetSecretValue", "Secret"],
    "guardduty": ["GuardDuty", "Detector", "Finding"],
}

CSV_PROWLER_HEADERS = {"CHECK_ID", "CHECK_TITLE", "STATUS", "SEVERITY", "RESOURCE_UID"}
JSON_SUFFIXES = {".json", ".jsonl", ".ndjson", ".gz"}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]


def _open_text(path: Path):
    if path.suffix == ".gz" or path.name.endswith(".json.gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="ignore")
    return path.open("r", encoding="utf-8", errors="ignore")


def _read_json(path: Path) -> Any:
    with _open_text(path) as f:
        return json.load(f)


def _read_jsonl(path: Path) -> List[Any]:
    items: List[Any] = []
    with _open_text(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return items


def _json_paths(base: Path) -> Iterable[Path]:
    if not base.exists():
        return []
    paths: List[Path] = []
    for pattern in ("*.json", "*.json.gz", "*.jsonl", "*.ndjson", "*.gz"):
        paths.extend(base.rglob(pattern))
    return list(dict.fromkeys(paths))


def _detect_service(*values: Any) -> str:
    combined = " ".join(str(v or "") for v in values).lower()
    for service, terms in SERVICE_KEYWORDS.items():
        if service in combined or any(t.lower() in combined for t in terms):
            return service.upper() if service not in {"iam", "kms"} else service.upper()
    return "AWS"


def _severity_label(value: Any, default: str = "Medium") -> str:
    if isinstance(value, dict):
        label = value.get("Label") or value.get("label")
        if label:
            return str(label).title()
        value = value.get("Normalized") or value.get("normalized") or value.get("Original") or value.get("original")
    if value is None or value == "":
        return default
    try:
        n = float(value)
        # GuardDuty scale: 1.0-10.0. ASFF normalized scale: 0-100.
        if n <= 10:
            return "Critical" if n >= 8.9 else "High" if n >= 7 else "Medium" if n >= 4 else "Low"
        return "Critical" if n >= 90 else "High" if n >= 70 else "Medium" if n >= 40 else "Low"
    except Exception:
        text = str(value).strip().title()
        aliases = {"Informational": "Informational", "Info": "Informational", "Crit": "Critical"}
        return aliases.get(text, text or default)


def _extract_resources(event: Dict[str, Any]) -> List[str]:
    resources: List[str] = []
    for item in event.get("resources", []) or event.get("Resources", []) or []:
        if isinstance(item, dict):
            resources.append(str(item.get("ARN") or item.get("arn") or item.get("resourceName") or item.get("Id") or item.get("Type") or ""))
        elif item:
            resources.append(str(item))
    rp = event.get("requestParameters") or event.get("request_parameters") or {}
    if isinstance(rp, str):
        try:
            rp = json.loads(rp)
        except Exception:
            rp = {}
    if isinstance(rp, dict):
        for key in [
            "bucketName", "key", "groupId", "groupName", "userName", "roleName", "policyArn", "trailName",
            "instanceId", "snapshotId", "functionName", "secretId", "secretName", "keyId", "name", "roleArn",
        ]:
            val = rp.get(key)
            if isinstance(val, str) and val:
                resources.append(val)
        # EC2 RunInstances can carry nested instance IDs in responseElements, handled below too.
    response = event.get("responseElements") or {}
    if isinstance(response, dict):
        instances = (((response.get("instancesSet") or {}).get("items")) or [])
        for inst in instances if isinstance(instances, list) else []:
            if isinstance(inst, dict) and inst.get("instanceId"):
                resources.append(str(inst["instanceId"]))
    return list(dict.fromkeys([r for r in resources if r and r != "None"]))


def _cloudtrail_event_from_raw(raw: Dict[str, Any]) -> CloudTrailEvent | None:
    if "CloudTrailEvent" in raw and isinstance(raw["CloudTrailEvent"], str):
        try:
            raw = json.loads(raw["CloudTrailEvent"])
        except Exception:
            return None
    if not isinstance(raw, dict):
        return None
    if "eventName" not in raw or "eventSource" not in raw:
        return None
    identity = raw.get("userIdentity") or {}
    user_name = identity.get("userName") or identity.get("arn") or raw.get("Username") or ""
    return CloudTrailEvent(
        event_time=str(raw.get("eventTime") or raw.get("EventTime") or ""),
        event_name=str(raw.get("eventName") or raw.get("EventName") or ""),
        event_source=str(raw.get("eventSource") or raw.get("EventSource") or ""),
        aws_region=str(raw.get("awsRegion") or raw.get("AwsRegion") or raw.get("Region") or ""),
        source_ip=str(raw.get("sourceIPAddress") or raw.get("SourceIPAddress") or ""),
        user_type=str(identity.get("type", "")),
        principal_id=str(identity.get("principalId", "")),
        user_name=str(user_name),
        error_code=str(raw.get("errorCode") or raw.get("ErrorCode") or ""),
        resources=_extract_resources(raw),
        raw=raw,
    )


def _cloudtrail_records(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if not isinstance(data, dict):
        return []
    for key in ["Records", "records", "Events", "events", "EventHistoryEvents"]:
        value = data.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
        if isinstance(value, dict):
            return [value]
    if "CloudTrailEvent" in data or {"eventName", "eventSource"}.issubset(data.keys()):
        return [data]
    return []


def load_cloudtrail_events(base: Path = INPUTS / "cloudtrail") -> List[CloudTrailEvent]:
    events: List[CloudTrailEvent] = []
    if not base.exists():
        return events
    for path in _json_paths(base):
        parsed = parse_cloudtrail_file(path)
        events.extend(parsed)
    # Remove exact duplicates that commonly appear in sample/event-history exports.
    unique = {e.event_time + e.event_name + e.source_ip + "/".join(e.resources): e for e in events}
    return list(unique.values())


def parse_cloudtrail_file(path: Path) -> List[CloudTrailEvent]:
    try:
        data = _read_jsonl(path) if path.suffix in {".jsonl", ".ndjson"} else _read_json(path)
    except Exception:
        return []
    records = _cloudtrail_records(data)
    events: List[CloudTrailEvent] = []
    for raw in records:
        event = _cloudtrail_event_from_raw(raw)
        if event:
            events.append(event)
    return events


def _resource_from_asff(item: Dict[str, Any]) -> str:
    resources = item.get("Resources") or item.get("resources") or []
    if isinstance(resources, list) and resources:
        r0 = resources[0]
        if isinstance(r0, dict):
            return str(r0.get("Id") or r0.get("uid") or r0.get("name") or r0.get("Type") or "Unknown")
        return str(r0)
    return str(item.get("Resource") or item.get("resource") or item.get("resourceId") or "Unknown")


def _resource_from_guardduty(value: Any) -> str:
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        return "Unknown"
    rtype = value.get("ResourceType") or value.get("resourceType") or "AWS"
    details = value.get("InstanceDetails") or value.get("AccessKeyDetails") or value.get("S3BucketDetails") or {}
    if isinstance(details, list) and details:
        details = details[0]
    if isinstance(details, dict):
        for key in ["InstanceId", "AccessKeyId", "UserName", "Arn", "Name"]:
            if details.get(key):
                return str(details.get(key))
    return str(rtype)


def _as_list_of_findings(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if not isinstance(data, dict):
        return []
    for key in ["Findings", "findings", "Results", "results", "items", "Resources"]:
        value = data.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
    return [data]


def _get_nested(d: Dict[str, Any], *path: str, default: Any = None) -> Any:
    cur: Any = d
    for key in path:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(key)
    return cur if cur is not None else default


def parse_prowler_csv(path: Path) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    try:
        with path.open("r", encoding="utf-8", errors="ignore", newline="") as f:
            reader = csv.DictReader(f)
            headers = {h.upper() for h in (reader.fieldnames or [])}
            if not (CSV_PROWLER_HEADERS & headers):
                return []
            for row in reader:
                status = (row.get("STATUS") or row.get("status") or "").upper()
                if status and status not in {"FAIL", "FAILED", "ERROR", "MANUAL"}:
                    continue
                fid = row.get("FINDING_UID") or row.get("finding_uid") or _hash(json.dumps(row, sort_keys=True))
                title = row.get("CHECK_TITLE") or row.get("check_title") or row.get("CHECK_ID") or "Prowler finding"
                findings.append(SecurityFinding(
                    finding_id=f"prowler-{fid}",
                    source="Prowler",
                    title=str(title),
                    service=str(row.get("SERVICE_NAME") or row.get("SERVICE") or _detect_service(title, row.get("RESOURCE_TYPE", ""))),
                    resource=str(row.get("RESOURCE_UID") or row.get("RESOURCE_NAME") or row.get("RESOURCE_ARN") or "Unknown"),
                    region=str(row.get("REGION") or row.get("AWS_REGION") or "global"),
                    severity=_severity_label(row.get("SEVERITY") or "Medium"),
                    status=status or "FAILED",
                    description=str(row.get("DESCRIPTION") or row.get("STATUS_EXTENDED") or ""),
                    risk=str(row.get("RISK") or ""),
                    remediation=str(row.get("REMEDIATION_RECOMMENDATION_TEXT") or row.get("REMEDIATION_CODE_CLI") or ""),
                    mitre_tactics=[row.get("COMPLIANCE") or ""] if row.get("COMPLIANCE") else [],
                ))
    except Exception:
        return []
    return findings


def parse_prowler_json(path: Path) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    try:
        data = _read_jsonl(path) if path.suffix in {".jsonl", ".ndjson"} else _read_json(path)
    except Exception:
        return []
    for item in _as_list_of_findings(data):
        # Prowler JSON-OCSF often uses finding_info, resources, severity_id/label, metadata.product.name.
        product = str(_get_nested(item, "metadata", "product", "name", default="") or item.get("ProductName", "") or item.get("CompanyName", ""))
        if product and "prowler" not in product.lower() and "prowler" not in str(path).lower():
            # Still allow generic OCSF if it has finding_info; otherwise skip to prevent false positives.
            if "finding_info" not in item and "CHECK_ID" not in item and "CheckTitle" not in item:
                continue
        title = (
            _get_nested(item, "finding_info", "title") or item.get("Title") or item.get("title") or item.get("message") or
            item.get("CHECK_TITLE") or item.get("CheckTitle") or item.get("check_title") or item.get("CHECK_ID") or "Prowler finding"
        )
        severity = item.get("severity") or item.get("severity_label") or item.get("Severity") or item.get("severity_id") or "Medium"
        resource = _resource_from_asff(item)
        if resource == "Unknown" and isinstance(item.get("resources"), list) and item["resources"]:
            resource = str(item["resources"][0].get("uid") or item["resources"][0].get("name") or "Unknown")
        service = item.get("service_name") or item.get("service") or _detect_service(title, resource, str(item.get("class_name", "")), str(item.get("category_name", "")))
        remediation = item.get("remediation") or item.get("Remediation") or _get_nested(item, "remediation", "desc") or _get_nested(item, "remediation", "references", default="") or ""
        risk = item.get("risk") or item.get("Risk") or item.get("Types") or item.get("type_name") or ""
        findings.append(SecurityFinding(
            finding_id="prowler-" + str(item.get("finding_id") or item.get("Id") or item.get("uid") or _hash(json.dumps(item, sort_keys=True, default=str))),
            source="Prowler",
            title=str(title),
            service=str(service).upper() if str(service).lower() in {"iam", "kms"} else str(service),
            resource=str(resource),
            region=str(item.get("region") or item.get("Region") or ((item.get("cloud") or {}).get("region") if isinstance(item.get("cloud"), dict) else None) or "global"),
            severity=_severity_label(severity),
            description=str(item.get("description") or item.get("Description") or item.get("message") or ""),
            risk=str(risk),
            remediation=str(remediation),
        ))
    return findings


def load_prowler_findings(base: Path = INPUTS / "prowler") -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    if not base.exists():
        return findings
    for path in base.rglob("*.csv"):
        findings.extend(parse_prowler_csv(path))
    for path in _json_paths(base):
        findings.extend(parse_prowler_json(path))
    return _dedupe_findings(findings)


def parse_guardduty_file(path: Path) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    try:
        data = _read_jsonl(path) if path.suffix in {".jsonl", ".ndjson"} else _read_json(path)
    except Exception:
        return []
    for item in _as_list_of_findings(data):
        gtype = item.get("Type") or item.get("type") or item.get("FindingType") or "GuardDuty finding"
        severity = _severity_label(item.get("Severity") or item.get("severity") or item.get("severity_label"), "Low")
        resource_obj = item.get("Resource") or item.get("resource") or {}
        resource = _resource_from_guardduty(resource_obj)
        service = _detect_service(gtype, json.dumps(resource_obj, default=str))
        findings.append(SecurityFinding(
            finding_id="guardduty-" + str(item.get("Id") or item.get("id") or _hash(json.dumps(item, sort_keys=True, default=str))),
            source="GuardDuty",
            title=str(item.get("Title") or item.get("title") or gtype),
            service=service,
            resource=resource,
            region=str(item.get("Region") or item.get("region") or item.get("AwsRegion") or "global"),
            severity=severity,
            description=str(item.get("Description") or item.get("description") or ""),
            risk=str(gtype),
            remediation="Validate GuardDuty finding, inspect related CloudTrail/VPC/endpoint evidence, and follow AWS incident response guidance.",
        ))
    return _dedupe_findings(findings)


def load_guardduty_findings(base: Path = INPUTS / "guardduty") -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    if not base.exists():
        return findings
    for path in _json_paths(base):
        findings.extend(parse_guardduty_file(path))
    return _dedupe_findings(findings)


def parse_securityhub_file(path: Path) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    try:
        data = _read_jsonl(path) if path.suffix in {".jsonl", ".ndjson"} else _read_json(path)
    except Exception:
        return []
    for item in _as_list_of_findings(data):
        if not isinstance(item, dict):
            continue
        title = item.get("Title") or item.get("title") or item.get("GeneratorId") or "Security Hub finding"
        resource = _resource_from_asff(item)
        service = _detect_service(title, resource, item.get("ProductName", ""), item.get("Types", ""))
        product = str(item.get("ProductName") or item.get("CompanyName") or "Security Hub")
        findings.append(SecurityFinding(
            finding_id="securityhub-" + str(item.get("Id") or item.get("id") or _hash(json.dumps(item, sort_keys=True, default=str))),
            source=product,
            title=str(title),
            service=service,
            resource=resource,
            region=str(item.get("Region") or item.get("region") or "global"),
            severity=_severity_label(item.get("Severity") or item.get("severity"), "Medium"),
            description=str(item.get("Description") or item.get("description") or ""),
            risk=str(item.get("Types") or item.get("type") or ""),
            remediation=str(item.get("Remediation") or item.get("remediation") or ""),
        ))
    return _dedupe_findings(findings)


def load_securityhub_findings(base: Path = INPUTS / "securityhub") -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    if not base.exists():
        return findings
    for path in _json_paths(base):
        findings.extend(parse_securityhub_file(path))
    return _dedupe_findings(findings)


def _dedupe_findings(findings: List[SecurityFinding]) -> List[SecurityFinding]:
    unique = {}
    for f in findings:
        key = (f.source, f.title, f.resource, f.region)
        unique[key] = f
    return list(unique.values())


def derive_activity_findings(events: List[CloudTrailEvent]) -> List[SecurityFinding]:
    grouped: Dict[Tuple[str, str, str], List[CloudTrailEvent]] = {}
    for event in events:
        if event.event_name not in SUSPICIOUS_EVENT_MAP:
            continue
        resource = event.resources[0] if event.resources else event.user_name or event.event_source
        grouped.setdefault((event.event_name, resource, event.aws_region or "global"), []).append(event)

    findings: List[SecurityFinding] = []
    for (event_name, resource, region), group in grouped.items():
        tactic, technique, title = SUSPICIOUS_EVENT_MAP[event_name]
        service = _detect_service(event_name, group[0].event_source, resource)
        severity = "Critical" if event_name in {"StopLogging", "DeleteTrail", "PutUserPolicy", "AttachUserPolicy", "AttachRolePolicy"} else "High"
        plural = "event" if len(group) == 1 else "events"
        findings.append(SecurityFinding(
            finding_id="cloudtrail-" + _hash(event_name + resource + region),
            source="CloudTrail derived detection",
            title=f"{title} ({len(group)} {plural})" if len(group) > 1 else title,
            service=service,
            resource=resource,
            region=region,
            severity=severity,
            description=f"{event_name} observed {len(group)} time(s). First source: {group[0].source_ip}; first user: {group[0].user_name or group[0].principal_id}.",
            risk=f"Sensitive AWS API activity: {event_name}",
            remediation="Review CloudTrail context, validate the identity, confirm change authorization, and apply least privilege or rollback if unauthorized.",
            mitre_tactics=[tactic],
            mitre_techniques=[technique],
            correlated_events=group[:5],
        ))
    return findings


def analyze_file(kind: str, path: Path) -> InputDiagnostic:
    records = 0
    findings_created = 0
    message = "Parsed successfully."
    try:
        if kind == "cloudtrail":
            events = parse_cloudtrail_file(path)
            records = len(events)
            findings_created = len(derive_activity_findings(events))
            if records == 0:
                message = "No CloudTrail events found. Expected JSON with Records[], Events[], or eventName/eventSource fields."
        elif kind == "prowler":
            findings = parse_prowler_csv(path) if path.suffix.lower() == ".csv" else parse_prowler_json(path)
            records = len(findings)
            findings_created = len(findings)
            if records == 0:
                message = "No Prowler findings found. Upload real Prowler CSV/JSON output, not CloudFormation/templates/documentation files."
        elif kind == "guardduty":
            findings = parse_guardduty_file(path)
            records = len(findings)
            findings_created = len(findings)
            if records == 0:
                message = "No GuardDuty findings found. Expected GuardDuty JSON with Type, Severity, Resource, and Id fields."
        elif kind == "securityhub":
            findings = parse_securityhub_file(path)
            records = len(findings)
            findings_created = len(findings)
            if records == 0:
                message = "No ASFF/Security Hub findings found. Expected JSON with Findings[] or ASFF fields such as SchemaVersion, ProductArn, Resources."
        else:
            message = "Unsupported input type."
    except Exception as exc:
        message = f"Parser error: {exc}"
    return InputDiagnostic(
        filename=path.name,
        detected_kind=kind,
        status="accepted" if records > 0 or findings_created > 0 else "rejected",
        records_found=records,
        findings_created=findings_created,
        saved_to=str(path.relative_to(ROOT)) if path.exists() else "",
        message=message,
    )
