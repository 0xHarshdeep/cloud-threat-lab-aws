fields @timestamp, userIdentity.userName as actor, requestParameters.userName as target,
       requestParameters.policyArn as policyArn
| filter eventSource = "iam.amazonaws.com" and eventName = "AttachUserPolicy"
| filter policyArn like /AdministratorAccess/
