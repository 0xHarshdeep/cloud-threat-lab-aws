fields @timestamp, userIdentity.userName as actor, requestParameters.roleName as role,
       requestParameters.policyDocument as newTrust, sourceIPAddress
| filter eventSource = "iam.amazonaws.com" and eventName = "UpdateAssumeRolePolicy"
| sort @timestamp desc
