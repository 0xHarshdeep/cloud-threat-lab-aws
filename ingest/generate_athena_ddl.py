"""Print a CREATE EXTERNAL TABLE statement for CloudTrail logs in S3.

Offline helper only: Athena has no free tier and bills per TB scanned. Partition
projection avoids the `ALTER TABLE ADD PARTITION` loop and uses the CloudTrail
`AWSLogs/<account>/CloudTrail/<region>/<year>/<month>/<day>/` layout.
"""

from __future__ import annotations

import argparse
from string import Template

DDL = Template(
    """CREATE EXTERNAL TABLE IF NOT EXISTS ${database}.${table} (
  eventVersion STRING,
  eventID STRING,
  eventTime STRING,
  eventSource STRING,
  eventName STRING,
  awsRegion STRING,
  sourceIPAddress STRING,
  userAgent STRING,
  errorCode STRING,
  errorMessage STRING,
  userIdentity STRUCT<
    type: STRING,
    principalId: STRING,
    arn: STRING,
    accountId: STRING,
    accessKeyId: STRING,
    userName: STRING,
    sessionContext: STRUCT<
      sessionIssuer: STRUCT<type: STRING, principalId: STRING, arn: STRING, accountId: STRING, userName: STRING>,
      attributes: STRUCT<mfaAuthenticated: STRING, creationDate: STRING>
    >
  >,
  requestParameters STRING,
  responseElements STRING,
  additionalEventData STRING,
  requestID STRING,
  eventType STRING,
  readOnly STRING,
  recipientAccountId STRING
)
PARTITIONED BY (
  account STRING, region STRING, year STRING, month STRING, day STRING
)
ROW FORMAT SERDE 'com.amazon.emr.hive.serde.CloudTrailSerde'
STORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://${bucket}/cloudtrail/'
TBLPROPERTIES (
  'projection.enabled' = 'true',
  'projection.account.type' = 'enum',
  'projection.account.values' = '${account_id}',
  'projection.region.type' = 'enum',
  'projection.region.values' = '${region}',
  'projection.year.type' = 'integer',
  'projection.year.range' = '2024,2030',
  'projection.month.type' = 'integer',
  'projection.month.range' = '1,12',
  'projection.month.digits' = '2',
  'projection.day.type' = 'integer',
  'projection.day.range' = '1,31',
  'projection.day.digits' = '2',
  'storage.location.template' = 's3://${bucket}/cloudtrail/AWSLogs/${account_id}/CloudTrail/${region}/$${year}/$${month}/$${day}'
);"""
)


def build_ddl(database: str, table: str, bucket: str, account_id: str, region: str) -> str:
    return DDL.substitute(database=database, table=table, bucket=bucket, account_id=account_id, region=region)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="cloudtrail_lab")
    parser.add_argument("--table", default="events")
    parser.add_argument("--bucket", required=True, help="CloudTrail log bucket (terraform output log_bucket)")
    parser.add_argument("--account-id", required=True)
    parser.add_argument("--region", default="ap-south-1")
    args = parser.parse_args()
    print(build_ddl(args.database, args.table, args.bucket, args.account_id, args.region))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
