fields @timestamp, eventSource, eventName, userIdentity.arn as actor,
       requestParameters.name as trailName, sourceIPAddress, errorCode
| filter eventSource = "cloudtrail.amazonaws.com"
| filter eventName in ["StopLogging", "DeleteTrail", "UpdateTrail"]
| sort @timestamp desc
