fields @timestamp, userIdentity.arn as actor, eventName, requestParameters.FlowLogId as flowLogId,
       requestParameters.FlowLogIds as ids, sourceIPAddress
| filter eventSource = "ec2.amazonaws.com"
| filter eventName in ["DeleteFlowLogs", "CreateFlowLogs"]
| sort @timestamp desc
