fields @timestamp, eventName, userIdentity.userName as actor,
       requestParameters.userName as target, requestParameters.policyName as policyName
| filter eventSource = "iam.amazonaws.com"
| filter eventName in ["PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"]
| sort @timestamp desc
