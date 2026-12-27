fields @timestamp, eventName, userIdentity.userName as actor,
       requestParameters.userName as target, sourceIPAddress, userAgent
| filter eventSource = "iam.amazonaws.com" and eventName = "CreateAccessKey"
| filter actor != target
| sort @timestamp desc
