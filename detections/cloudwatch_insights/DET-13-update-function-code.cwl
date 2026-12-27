fields @timestamp, userIdentity.arn as caller, requestParameters.functionName as fn,
       sourceIPAddress, userAgent
| filter eventSource = "lambda.amazonaws.com" and eventName = "UpdateFunctionCode"
| sort @timestamp desc
