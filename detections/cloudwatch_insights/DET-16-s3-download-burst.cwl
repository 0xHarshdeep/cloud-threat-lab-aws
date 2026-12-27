fields @timestamp, userIdentity.arn as caller, requestParameters.bucketName as bucket,
       eventName, sourceIPAddress
| filter eventSource = "s3.amazonaws.com" and eventName = "GetObject"
| stats count(*) as gets, dc(requestParameters.key) as objects by caller, bucket, bin(5m)
| filter gets >= 20
| sort gets desc
