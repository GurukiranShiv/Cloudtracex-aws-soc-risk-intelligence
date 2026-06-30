CloudSentinelX Valid Demo Input Pack
====================================

Upload these files into the CloudSentinelX web UI drag-and-drop area.
They are safe demo files designed to trigger useful dashboard output in the old project.

Recommended upload order:
1. cloudtrail/cloudtrail_attack_records.json
2. prowler/prowler_findings.csv
3. guardduty/guardduty_findings.json
4. securityhub/securityhub_asff_findings.json

Expected output:
- CloudTrail Events > 0
- Total Findings > 0
- Prowler findings > 0 after uploading prowler_findings.csv
- GuardDuty findings > 0 after uploading guardduty_findings.json
- Security Hub findings > 0 after uploading securityhub_asff_findings.json
- SOC Triage Queue should show high/critical items such as public SSH, public S3, CloudTrail logging stopped, IAM admin policy attachment.

Notes:
- Do not upload CloudFormation YAML files as Prowler output. They are deployment templates, not scan results.
- For Prowler, the best file here is prowler/prowler_findings.csv.
- For CloudTrail, the best file here is cloudtrail/cloudtrail_attack_records.json.
