fields @timestamp, eventSource, eventName, userIdentity.arn as caller,
       requestParameters.role as role, requestParameters.functionName as fn
| filter (eventName = "PassRole" or eventName = "CreateFunction" or eventName = "InvokeFunction")
| filter eventSource in ["iam.amazonaws.com", "lambda.amazonaws.com"]
| sort @timestamp asc
