fields @timestamp, userIdentity.userName as actor, requestParameters.groupName as group,
       requestParameters.userName as target
| filter eventSource = "iam.amazonaws.com" and eventName = "AddUserToGroup"
| sort @timestamp desc
