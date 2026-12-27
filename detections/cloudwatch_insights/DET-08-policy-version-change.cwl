fields @timestamp, eventName, userIdentity.userName as actor,
       requestParameters.policyArn as policy, requestParameters.versionId as version
| filter eventSource = "iam.amazonaws.com"
| filter eventName in ["CreatePolicyVersion", "SetDefaultPolicyVersion"]
| sort @timestamp desc
