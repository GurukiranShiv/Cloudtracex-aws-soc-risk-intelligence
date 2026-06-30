# Cloudtracex-aws-soc-risk-intelligence

## AWS SOC Risk Intelligence and Attack Path Visualization Platform

CloudSentinelX is an AWS-focused SOC investigation platform that helps analysts convert raw cloud security outputs into prioritized, evidence-backed investigation decisions.

Instead of only showing separate AWS findings and logs, CloudSentinelX correlates multiple sources such as CloudTrail activity, Prowler findings, GuardDuty alerts, and Security Hub ASFF findings. It then calculates SOC risk scores, highlights suspicious AWS API activity, builds an investigation timeline, and presents analyst-ready evidence in a visual dashboard.

---

## Project Goal

Cloud security teams often receive many findings from different tools, but the difficult part is deciding:

- Which issue should be investigated first?
- Is the finding only a misconfiguration, or is there suspicious activity connected to it?
- Which AWS resource is affected?
- What evidence supports the risk?
- What action should the SOC analyst take next?

CloudSentinelX solves this by combining cloud posture findings and AWS activity logs into one SOC-focused workflow.

---

## Key Features

- Drag-and-drop upload interface for AWS security outputs
- Automatic file type detection
- CloudTrail event parsing and suspicious API detection
- Prowler CSV / JSON-style finding ingestion
- GuardDuty finding ingestion
- Security Hub ASFF finding ingestion
- File ingestion diagnostics with accepted/rejected status
- SOC risk scoring engine
- Risk-ranked SOC triage queue
- Evidence correlation between findings and CloudTrail events
- Service risk heatmap
- Top suspicious AWS API event summary
- Attack path visualization
- CloudTrail investigation timeline
- Technical JSON output for explainability
- JSON report download
- Clear uploads option for resetting previous results
- FastAPI Swagger documentation

---

## Supported Input Types

CloudSentinelX supports the following security outputs:

| Input Type | Supported Formats | Example Use |
|---|---|---|
| CloudTrail | `.json`, `.jsonl`, `.ndjson`, `.json.gz` | AWS API activity, suspicious API calls, investigation timeline |
| Prowler | `.csv`, `.json` | AWS misconfiguration and compliance findings |
| GuardDuty | `.json` | Native AWS threat-detection findings |
| Security Hub | ASFF `.json` | Centralized AWS security findings |

Invalid inputs such as CloudFormation templates, screenshots, PDFs, HTML pages, README files, and general documentation files should not be uploaded because they are not security output data.

---

## Architecture

```text
CloudSentinelX
│
├── Frontend
│   ├── Drag-and-drop upload UI
│   ├── Animated SOC dashboard
│   ├── Risk cards
│   ├── Triage queue
│   ├── Attack path view
│   └── Technical output panel
│
├── Backend
│   ├── FastAPI application
│   ├── Upload API
│   ├── File type detector
│   ├── CloudTrail parser
│   ├── Prowler parser
│   ├── GuardDuty parser
│   ├── Security Hub parser
│   ├── Correlation engine
│   └── SOC risk scoring engine
│
├── Inputs
│   ├── cloudtrail/
│   ├── prowler/
│   ├── guardduty/
│   └── securityhub/
│
└── Outputs
    ├── SOC risk dashboard
    ├── Investigation timeline
    ├── Attack path view
    ├── Evidence-backed findings
    └── Downloadable JSON report
```

---

## SOC Risk Scoring Logic

CloudSentinelX calculates a SOC risk score using multiple signals:

```text
SOC Risk Score =
Base severity
+ public exposure indicator
+ IAM or privilege risk
+ sensitive data or storage impact
+ correlated CloudTrail activity
+ defense evasion indicators
+ GuardDuty or Security Hub context
```

Example:

```text
Finding:
S3 bucket allows public read access

Correlated CloudTrail event:
PutBucketPolicy

Result:
High SOC risk because public exposure and suspicious policy modification are connected.
```

---

## Suspicious AWS API Events Detected

CloudSentinelX detects and highlights AWS API calls commonly associated with cloud security incidents, such as:

```text
AuthorizeSecurityGroupIngress
StopLogging
DeleteTrail
AssumeRole
AttachRolePolicy
PutBucketPolicy
CreateAccessKey
CreateSnapshot
RunInstances
GetSecretValue
```

These events can indicate cloud exposure, privilege escalation, defense evasion, suspicious IAM activity, or potential data exposure.

---

## Screenshots

### 1. Backend Running

Shows the FastAPI backend running locally with Uvicorn.

![Backend Running](screenshots/01-backend-running.png)

---

### 2. Dashboard Overview

Shows total findings, CloudTrail events, average SOC score, and Critical/High findings.

![Dashboard Overview](screenshots/02-dashboard-overview.png)

---

### 3. Drag-and-Drop Upload

Shows the upload area where analysts can drag AWS security output files into the web interface.

![Drag and Drop Upload](screenshots/03-drag-drop-upload.png)

---

### 4. File Ingestion Diagnostics

Shows parser status for each uploaded file, including accepted file type, record count, finding count, and storage path.

![File Ingestion Diagnostics](screenshots/04-file-ingestion-diagnostics.png)

---

### 5. Service Risk and API Events

Shows service risk distribution and top AWS API events detected from CloudTrail.

![Service Risk and API Events](screenshots/05-service-risk-api-events.png)

---

### 6. SOC Triage Queue

Shows prioritized SOC findings with risk scores, affected resources, reasons, and correlated evidence.

![SOC Triage Queue](screenshots/06-soc-triage-queue.png)

---

### 7. Attack Path View

Shows a simplified attack-path style investigation flow from risky service/resource to remediation.

![Attack Path View](screenshots/07-attack-path-view.png)

---

### 8. CloudTrail Investigation Timeline

Shows suspicious AWS API activity in chronological order.

![CloudTrail Investigation Timeline](screenshots/08-cloudtrail-investigation-timeline.png)

---

### 9. Technical Output JSON

Shows explainable backend output including source counts, risk model, top suspicious events, and highest-risk resources.

![Technical Output](screenshots/09-technical-output-json.png)

---

### 10. API Documentation

Shows FastAPI Swagger documentation for backend endpoints.

![API Docs](screenshots/10-api-docs.png)

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/CloudSentinelX.git
cd CloudSentinelX
```

If you are running from a downloaded ZIP, open PowerShell or terminal inside the extracted project folder.

---

### 2. Create a Virtual Environment

#### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

#### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

### 3. Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

### 4. Run the Application

```bash
uvicorn backend.main:app --reload
```

Open the dashboard:

```text
http://127.0.0.1:8000
```

Open API documentation:

```text
http://127.0.0.1:8000/docs
```

---

## How to Use

### Option 1: Drag and Drop Files

1. Start the backend.
2. Open `http://127.0.0.1:8000`.
3. Drag and drop supported AWS security output files into the upload area.
4. Review the File Ingestion Diagnostics section.
5. Review the SOC Triage Queue and Technical Output.

Recommended upload examples:

```text
cloudtrail_attack_events.jsonl
prowler_findings_ocsf.json
guardduty_findings.json
securityhub_asff_findings.json
```

---

### Option 2: Use Existing Input Folders

You can also manually place files into:

```text
inputs/cloudtrail/
inputs/prowler/
inputs/guardduty/
inputs/securityhub/
```

Then refresh the dashboard.

---

## Expected Output

After uploading valid files, the dashboard should display:

```text
Total Findings
CloudTrail Events
Average SOC Score
Critical / High Count
File Ingestion Diagnostics
Service Risk Heatmap
Top AWS API Events
SOC Triage Queue
Attack Path View
CloudTrail Investigation Timeline
Technical Output JSON
```

Example analyzed result:

```text
CloudTrail events: 5
CloudTrail-derived detections: 5
Prowler findings: 4
GuardDuty findings: 2
Security Hub findings: 2
Total findings: 13
Average SOC score: 90.1
Critical / High findings: 7 / 6
```

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Main dashboard |
| `/api/health` | GET | Health check |
| `/api/summary` | GET | Current analyzed SOC summary |
| `/api/analyze-upload` | POST | Upload and analyze AWS security output files |
| `/api/clear-inputs` | POST | Clear uploaded files/results |
| `/api/report` | GET | Download JSON report |
| `/docs` | GET | Swagger API documentation |

---

## Clearing Old Results

Use the **Clear Uploads** button in the dashboard.

You can also manually delete uploaded input folders:

```powershell
Remove-Item -Recurse -Force .\inputs\cloudtrail\web_uploads
Remove-Item -Recurse -Force .\inputs\prowler\web_uploads
Remove-Item -Recurse -Force .\inputs\guardduty\web_uploads
Remove-Item -Recurse -Force .\inputs\securityhub\web_uploads
```

Then restart the server:

```powershell
uvicorn backend.main:app --reload
```

---

## Testing

Run:

```bash
pytest -q
```

Expected result:

```text
All tests passed
```

---

## Project Value

CloudSentinelX demonstrates hands-on skills in:

- SOC engineering
- AWS security monitoring
- CloudTrail investigation
- GuardDuty and Security Hub analysis
- Prowler finding ingestion
- Detection engineering
- Cloud misconfiguration analysis
- Risk-based alert prioritization
- Evidence correlation
- FastAPI backend development
- Security dashboard design
- Analyst workflow automation

---

## Resume Description

```text
Built CloudSentinelX, an AWS SOC Risk Intelligence platform that ingests CloudTrail, Prowler, GuardDuty, and Security Hub outputs through a drag-and-drop dashboard and correlates findings with suspicious AWS API activity to generate SOC risk scores, attack timelines, and analyst-ready investigation evidence.
```

---

## Resume Bullet Points

- Developed an AWS SOC risk intelligence platform using FastAPI and a custom dashboard to ingest CloudTrail, Prowler, GuardDuty, and Security Hub outputs.
- Built a correlation engine that links AWS misconfigurations with suspicious CloudTrail activity such as `StopLogging`, `AssumeRole`, `PutBucketPolicy`, and `AuthorizeSecurityGroupIngress`.
- Designed a SOC risk scoring model using severity, public exposure, IAM risk, data impact, threat-detection context, and correlated evidence.
- Implemented drag-and-drop file upload, parser diagnostics, attack-path visualization, investigation timeline, and downloadable JSON reporting.
- Created a portfolio-ready SOC workflow that helps analysts prioritize cloud risks based on evidence instead of reviewing isolated alerts.

---

## Interview Explanation

CloudWatch can collect and monitor logs, and AWS security tools can generate findings, but the challenge for SOC teams is connecting those findings with activity evidence. CloudSentinelX acts as a SOC correlation layer. It does not replace AWS tools; it takes their outputs and turns them into prioritized investigation decisions.

In an interview, explain it like this:

```text
CloudSentinelX is an AWS SOC correlation platform. It ingests CloudTrail activity, Prowler misconfiguration findings, GuardDuty alerts, and Security Hub ASFF findings. The platform automatically classifies uploaded files, parses the security data, correlates findings with suspicious AWS API activity, calculates SOC risk scores, and generates an analyst-ready triage queue with evidence, timeline, and remediation context.
```

---

## Disclaimer

CloudSentinelX is a portfolio and educational security analysis project. It should only be used with AWS accounts, logs, and security outputs that you own or are authorized to analyze. Do not upload sensitive production data unless it has been approved for analysis and properly sanitized.

---

## Future Enhancements

- MITRE ATT&CK cloud technique mapping
- Asset criticality input file
- EPSS and CISA KEV enrichment
- AWS Config snapshot ingestion
- Multi-account AWS support
- PDF report export
- Role-based dashboard views
- Real-time CloudTrail stream ingestion
- Slack or email notification integration
- Neo4j-based attack path graph
