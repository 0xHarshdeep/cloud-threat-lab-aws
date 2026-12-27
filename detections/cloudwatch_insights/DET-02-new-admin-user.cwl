fields @timestamp, eventName, userIdentity.userName as actor,
       requestParameters.userName as newUser, requestParameters.policyArn as policy
| filter eventSource = "iam.amazonaws.com"
| filter eventName in ["CreateUser", "CreateLoginProfile", "AttachUserPolicy"]
| sort @timestamp asc
