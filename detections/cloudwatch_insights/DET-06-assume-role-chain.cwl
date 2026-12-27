fields @timestamp, userIdentity.arn as caller, requestParameters.roleArn as role,
       requestParameters.roleSessionName as session, sourceIPAddress
| filter eventSource = "sts.amazonaws.com" and eventName = "AssumeRole"
| filter userIdentity.type = "AssumedRole"
| sort @timestamp asc
