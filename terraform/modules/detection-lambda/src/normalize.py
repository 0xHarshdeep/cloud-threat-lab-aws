"""Normalize an AWS CloudTrail record into the flat schema indexed in local OpenSearch."""

import json


def normalize(record: dict) -> dict:
    identity = record.get("userIdentity") or {}
    params = record.get("requestParameters") or {}
    response = record.get("responseElements") or {}
    extra = record.get("additionalEventData") or {}
    return {
        "event_id": record.get("eventID"),
        "event_time": record.get("eventTime"),
        "event_source": record.get("eventSource"),
        "event_name": record.get("eventName"),
        "aws_region": record.get("awsRegion"),
        "source_ip": record.get("sourceIPAddress"),
        "user_agent": record.get("userAgent"),
        "error_code": record.get("errorCode"),
        "user_identity_type": identity.get("type"),
        "user_identity_arn": identity.get("arn"),
        "user_identity_name": identity.get("userName") or identity.get("principalId"),
        "account_id": identity.get("accountId") or record.get("recipientAccountId"),
        "access_key_id": identity.get("accessKeyId"),
        "request_parameters": params,
        "response_elements": response,
        "additional_event_data": extra,
    }


def handler(event, _context):
    for record in event.get("Records", []):
        body = record.get("body") or record
        if isinstance(body, str):
            body = json.loads(body)
        normalized = normalize(body)
        print(json.dumps(normalized, sort_keys=True))
    return {"status": "ok"}
