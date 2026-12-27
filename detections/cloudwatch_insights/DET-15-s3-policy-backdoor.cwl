fields @timestamp, userIdentity.arn as actor, requestParameters.bucketName as bucket,
       requestParameters.bucketPolicy as policy, sourceIPAddress
| filter eventSource = "s3.amazonaws.com" and eventName = "PutBucketPolicy"
| filter policy like /"Principal"\s*:\s*"\*"/
| sort @timestamp desc
