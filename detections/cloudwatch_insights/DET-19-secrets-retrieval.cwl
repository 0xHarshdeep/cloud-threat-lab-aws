fields @timestamp, eventSource, eventName, userIdentity.arn as caller, sourceIPAddress
| filter (eventSource = "ssm.amazonaws.com" and eventName in ["GetParameter", "GetParameters", "GetParametersByPath"])
      or (eventSource = "secretsmanager.amazonaws.com" and eventName in ["GetSecretValue", "ListSecrets", "DescribeSecret"])
| stats count(*) as calls, dc(eventName) as apis by caller, sourceIPAddress, bin(5m)
| sort calls desc
