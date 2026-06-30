from __future__ import annotations
import csv
import gzip
import json
import re
import shutil
import time
from pathlib import Path
from typing import Any, List
from fastapi import FastAPI, File, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from .engine import build_summary
from .models import InputDiagnostic
from .parsers import INPUTS, ROOT, analyze_file

FRONTEND = ROOT / "frontend"
MANIFEST = INPUTS / ".ingestion_manifest.json"

app = FastAPI(
    title="CloudSentinelX API",
    description="AWS SOC Risk Correlation and Attack Path Visualization Platform",
    version="3.0.0",
)
app.mount("/static", StaticFiles(directory=str(FRONTEND)), name="static")

ALLOWED_KINDS = {"cloudtrail", "prowler", "guardduty", "securityhub"}
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
SUPPORTED_EXTENSIONS = {".json", ".jsonl", ".ndjson", ".csv", ".gz"}
REJECT_EXTENSIONS = {".yml", ".yaml", ".html", ".htm", ".txt", ".md", ".pdf", ".png", ".jpg", ".jpeg"}


def _safe_name(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).name)
    return clean[:160] or f"upload-{int(time.time())}.json"


def _maybe_decompress(data: bytes, filename: str) -> bytes:
    if filename.lower().endswith(".gz") or data[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(data)
        except Exception:
            return data
    return data


def _loads_json_preview(data: bytes, filename: str) -> Any | None:
    raw = _maybe_decompress(data[:MAX_UPLOAD_BYTES], filename)
    text = raw.decode("utf-8", errors="ignore").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return None


def _csv_headers(data: bytes, filename: str) -> set[str]:
    raw = _maybe_decompress(data[:16000], filename)
    text = raw.decode("utf-8", errors="ignore")
    try:
        reader = csv.reader(text.splitlines()[:5])
        headers = next(reader, [])
        return {h.strip().upper() for h in headers}
    except Exception:
        return set()


def _first_item(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        for key in ["Records", "Events", "EventHistoryEvents", "Findings", "findings", "Results", "items"]:
            if isinstance(value.get(key), list) and value[key]:
                first = value[key][0]
                return first if isinstance(first, dict) else {}
        return value
    if isinstance(value, list) and value:
        return value[0] if isinstance(value[0], dict) else {}
    return {}


def detect_upload_kind(filename: str, data: bytes) -> tuple[str, str]:
    """Return (kind, reason). Kind can be unsupported."""
    lower = filename.lower()
    suffixes = Path(lower).suffixes
    final_suffix = suffixes[-1] if suffixes else ""

    if final_suffix in REJECT_EXTENSIONS:
        return "unsupported", f"Unsupported file extension {final_suffix}. Upload actual JSON/CSV/GZ outputs, not templates/docs."
    if final_suffix not in SUPPORTED_EXTENSIONS:
        return "unsupported", "Unsupported file type. Supported: .json, .jsonl, .ndjson, .csv, .json.gz/.gz."

    headers = _csv_headers(data, filename) if final_suffix == ".csv" else set()
    prowler_header_hits = {"CHECK_ID", "CHECK_TITLE", "STATUS", "SEVERITY", "RESOURCE_UID", "RESOURCE_NAME"} & headers
    if final_suffix == ".csv":
        if len(prowler_header_hits) >= 3 or ({"CHECK_ID", "STATUS"} <= headers):
            return "prowler", "Detected Prowler-style CSV headers."
        return "unsupported", "CSV accepted only when it has Prowler headers such as CHECK_ID, STATUS, SEVERITY."

    preview = _loads_json_preview(data, filename)
    if preview is None:
        return "unsupported", "File is not valid JSON/JSONL/GZ content."

    item = _first_item(preview)
    keys = {str(k) for k in item.keys()}

    if "CloudTrailEvent" in keys or {"eventName", "eventSource"}.issubset(keys):
        return "cloudtrail", "Detected CloudTrail event fields."
    if isinstance(preview, dict) and isinstance(preview.get("Records"), list):
        first = _first_item(preview)
        if {"eventName", "eventSource"}.issubset(first.keys()) or "CloudTrailEvent" in first:
            return "cloudtrail", "Detected CloudTrail Records array."
    if isinstance(preview, dict) and isinstance(preview.get("Events"), list):
        first = _first_item(preview)
        if "CloudTrailEvent" in first or "EventName" in first:
            return "cloudtrail", "Detected AWS CLI CloudTrail lookup-events export."

    # ASFF / Security Hub, including Prowler forwarded to Security Hub.
    if "SchemaVersion" in keys and ("ProductArn" in keys or "Resources" in keys or "AwsAccountId" in keys):
        product = str(item.get("ProductName", "") or item.get("CompanyName", "")).lower()
        if "prowler" in product:
            return "prowler", "Detected Prowler Security Hub/ASFF JSON."
        if "guardduty" in product:
            return "guardduty", "Detected GuardDuty Security Hub/ASFF JSON."
        return "securityhub", "Detected Security Hub ASFF JSON."

    # GuardDuty native finding export.
    if ("Type" in keys or "type" in keys) and ("Severity" in keys or "severity" in keys) and ("Resource" in keys or "resource" in keys or "DetectorId" in keys):
        return "guardduty", "Detected GuardDuty native finding JSON."

    # Prowler JSON / OCSF.
    if "finding_info" in keys or "CHECK_ID" in keys or "CHECK_TITLE" in keys or "CheckTitle" in keys:
        return "prowler", "Detected Prowler JSON/OCSF finding fields."
    product = str((item.get("metadata") or {}).get("product", {}).get("name", "") if isinstance(item.get("metadata"), dict) else "").lower()
    if "prowler" in product:
        return "prowler", "Detected Prowler OCSF metadata."

    return "unsupported", "JSON is valid, but it does not look like CloudTrail, Prowler, GuardDuty, or Security Hub output."


def _read_manifest() -> list[dict[str, Any]]:
    try:
        return json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else []
    except Exception:
        return []


def _write_manifest(rows: list[dict[str, Any]]) -> None:
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(rows[-200:], indent=2), encoding="utf-8")


@app.get("/", response_class=HTMLResponse)
def index():
    return FileResponse(FRONTEND / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "project": "CloudSentinelX", "data_root": str(INPUTS)}


@app.get("/api/summary")
def summary():
    summary_model = build_summary()
    # Attach last upload diagnostics so users know what parsed and what did not.
    summary_model.input_diagnostics = [InputDiagnostic(**row) for row in _read_manifest()[-25:]]
    return summary_model.model_dump()


@app.get("/api/report")
def report():
    summary_model = build_summary()
    summary_model.input_diagnostics = [InputDiagnostic(**row) for row in _read_manifest()[-25:]]
    return JSONResponse(summary_model.model_dump())


@app.post("/api/analyze-upload")
async def analyze_upload(files: List[UploadFile] = File(...)):
    upload_batch = str(int(time.time()))
    saved = []
    rejected = []
    diagnostics = []
    manifest_rows = _read_manifest()

    for uploaded in files:
        filename = uploaded.filename or "upload"
        data = await uploaded.read()
        if len(data) > MAX_UPLOAD_BYTES:
            row = {"filename": filename, "detected_kind": "unsupported", "status": "rejected", "records_found": 0, "findings_created": 0, "message": f"File larger than {MAX_UPLOAD_BYTES // (1024*1024)}MB."}
            rejected.append(row)
            diagnostics.append(row)
            manifest_rows.append(row)
            continue

        kind, reason = detect_upload_kind(filename, data)
        if kind not in ALLOWED_KINDS:
            row = {"filename": filename, "detected_kind": kind, "status": "rejected", "records_found": 0, "findings_created": 0, "message": reason}
            rejected.append(row)
            diagnostics.append(row)
            manifest_rows.append(row)
            continue

        dest = INPUTS / kind / "web_uploads" / upload_batch
        dest.mkdir(parents=True, exist_ok=True)
        target = dest / _safe_name(filename)
        target.write_bytes(data)

        diag = analyze_file(kind, target)
        row = diag.model_dump()
        row["message"] = f"{reason} {row.get('message', '')}".strip()
        if diag.records_found == 0 and diag.findings_created == 0:
            # Prevent bad files from polluting future results.
            try:
                target.unlink()
            except Exception:
                pass
            row["status"] = "rejected"
            row["saved_to"] = ""
            rejected.append(row)
        else:
            saved.append(row)
        diagnostics.append(row)
        manifest_rows.append(row)

    _write_manifest(manifest_rows)
    summary_model = build_summary()
    summary_model.input_diagnostics = [InputDiagnostic(**row) for row in manifest_rows[-25:]]
    return {"saved": saved, "rejected": rejected, "diagnostics": diagnostics, "summary": summary_model.model_dump()}


@app.post("/api/clear-uploads")
def clear_uploads():
    for kind in ALLOWED_KINDS:
        for subdir in [INPUTS / kind / "web_uploads", INPUTS / kind / "manual_uploads"]:
            if subdir.exists():
                shutil.rmtree(subdir)
    _write_manifest([])
    return {"status": "cleared", "summary": build_summary().model_dump()}


@app.post("/api/import/{kind}")
async def import_files(kind: str, files: List[UploadFile] = File(...)):
    if kind not in ALLOWED_KINDS:
        return {"error": f"kind must be one of {sorted(ALLOWED_KINDS)}"}
    dest = INPUTS / kind / "manual_uploads"
    dest.mkdir(parents=True, exist_ok=True)
    saved = []
    for uploaded in files:
        target = dest / _safe_name(uploaded.filename or "upload.json")
        with target.open("wb") as f:
            shutil.copyfileobj(uploaded.file, f)
        diag = analyze_file(kind, target)
        saved.append(diag.model_dump())
    return {"saved": saved, "summary": build_summary().model_dump()}
