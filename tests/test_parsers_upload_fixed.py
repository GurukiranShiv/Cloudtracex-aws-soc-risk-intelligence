import json
from pathlib import Path
from backend.main import detect_upload_kind
from backend.parsers import parse_cloudtrail_file, parse_guardduty_file, parse_prowler_csv


def test_reject_cloudformation_yaml():
    kind, reason = detect_upload_kind('ProwlerToSecurityHub_CloudFormation.yml', b'AWSTemplateFormatVersion: 2010-09-09\nResources: {}')
    assert kind == 'unsupported'
    assert 'Unsupported' in reason


def test_cloudtrail_records_parse(tmp_path: Path):
    path = tmp_path / 'cloudtrail.json'
    path.write_text(json.dumps({
        'Records': [{
            'eventTime': '2024-01-01T00:00:00Z',
            'eventName': 'StopLogging',
            'eventSource': 'cloudtrail.amazonaws.com',
            'awsRegion': 'us-east-1',
            'sourceIPAddress': '198.51.100.10',
            'userIdentity': {'type': 'IAMUser', 'userName': 'analyst'},
            'requestParameters': {'trailName': 'prod-trail'}
        }]
    }))
    events = parse_cloudtrail_file(path)
    assert len(events) == 1
    assert events[0].event_name == 'StopLogging'
    assert events[0].resources == ['prod-trail']


def test_cloudtrail_lookup_events_parse(tmp_path: Path):
    nested = {'eventTime': '2024-01-01T00:00:00Z', 'eventName': 'AssumeRole', 'eventSource': 'sts.amazonaws.com'}
    path = tmp_path / 'lookup.json'
    path.write_text(json.dumps({'Events': [{'CloudTrailEvent': json.dumps(nested)}]}))
    assert len(parse_cloudtrail_file(path)) == 1


def test_guardduty_native_parse(tmp_path: Path):
    path = tmp_path / 'gd.json'
    path.write_text(json.dumps({
        'Id': 'finding-1',
        'Type': 'Recon:EC2/PortProbeUnprotectedPort',
        'Severity': 8,
        'Region': 'us-east-1',
        'Resource': {'ResourceType': 'Instance', 'InstanceDetails': {'InstanceId': 'i-123'}}
    }))
    findings = parse_guardduty_file(path)
    assert len(findings) == 1
    assert findings[0].severity == 'High'
    assert findings[0].resource == 'i-123'


def test_prowler_csv_parse(tmp_path: Path):
    path = tmp_path / 'prowler.csv'
    path.write_text('CHECK_ID,CHECK_TITLE,STATUS,SEVERITY,SERVICE_NAME,RESOURCE_UID,REGION,RISK,REMEDIATION_RECOMMENDATION_TEXT\naws_s3_bucket_public,Public S3 bucket,FAIL,high,s3,arn:aws:s3:::demo,us-east-1,Public exposure,Block public access\n')
    findings = parse_prowler_csv(path)
    assert len(findings) == 1
    assert findings[0].source == 'Prowler'
    assert findings[0].severity == 'High'
