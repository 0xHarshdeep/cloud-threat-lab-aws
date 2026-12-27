fields @timestamp, userIdentity.userName as actor, requestParameters.userName as target,
       requestParameters.passwordResetRequired as mustReset, sourceIPAddress
| filter eventSource = "iam.amazonaws.com" and eventName = "CreateLoginProfile"
| sort @timestamp desc
