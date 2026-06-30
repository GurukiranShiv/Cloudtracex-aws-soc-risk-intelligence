# Public data sources used by CloudSentinelX

CloudSentinelX does not ship invented AWS logs. It uses real public datasets when available and accepts private AWS security outputs from the user.

## Public downloadable sources

1. Invictus `aws_dataset`
   - URL: https://github.com/invictus-ir/aws_dataset
   - Purpose: CloudTrail events from a Stratus Red Team AWS attack simulation.
   - Used for: attack timeline, CloudTrail event analytics, suspicious API detection.
   - License: MIT license in upstream repository.

2. Invictus `Sigma-AWS`
   - URL: https://github.com/invictus-ir/Sigma-AWS
   - Purpose: AWS Sigma/Athena/Splunk detection research with a Stratus CloudTrail dataset.
   - Used for: detection-engineering reference and AWS attack behavior validation.
   - License: MIT license in upstream repository.

3. flAWS.cloud public CloudTrail dataset
   - URL: https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/
   - Download URL: http://summitroute.com/downloads/flaws_cloudtrail_logs.tar
   - Purpose: anonymized CloudTrail logs from the public flAWS training environment.
   - Used for: large-scale realistic CloudTrail testing. This is optional because it is roughly 240MB.

4. CISA Known Exploited Vulnerabilities catalog
   - URL: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
   - JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
   - Purpose: vulnerability exploitation context.

## User-provided but real private outputs

Some required inputs are normally private to an AWS account, so the project does not fake them:

- Prowler CSV / JSON-OCSF / JSON-ASFF reports
- GuardDuty finding exports
- Security Hub ASFF exports
- AWS asset inventory from your lab account

Use the import endpoints or place files in the corresponding `inputs/` folders.
