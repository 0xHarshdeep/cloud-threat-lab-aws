fields @timestamp, eventSource, eventName, userIdentity.arn as actor,
       requestParameters.bucketName as bucket, requestParameters.acl as acl,
       requestParameters.x-amz-acl as canned_acl
| filter eventSource = "s3.amazonaws.com"
| filter eventName in ["PutBucketAcl", "PutBucketPolicy", "DeletePublicAccessBlock", "PutBucketPublicAccessBlock"]
| sort @timestamp desc
