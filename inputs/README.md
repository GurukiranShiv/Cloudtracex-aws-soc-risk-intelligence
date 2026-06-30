# CloudSentinelX Inputs

This folder is intentionally shipped without fake sample AWS logs.

Run the downloader to fetch real public AWS security datasets where they are available:

```bash
python scripts/download_public_inputs.py --source invictus --limit 25
```

Optional large dataset:

```bash
python scripts/download_public_inputs.py --source flaws --include-large
```

You can also place your own real files here:

- `inputs/prowler/*.csv` or `*.json` — Prowler CSV / JSON-OCSF / JSON-ASFF exports
- `inputs/cloudtrail/**/*.json` — CloudTrail logs
- `inputs/guardduty/*.json` — GuardDuty finding exports
- `inputs/securityhub/*.json` — AWS Security Hub ASFF findings
