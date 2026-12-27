fields @timestamp, userIdentity.arn as caller, eventName, sourceIPAddress
| filter eventSource = "iam.amazonaws.com"
| filter eventName like /^(List|Get|Generate)/
| stats count(*) as api_calls, dc(eventName) as distinct_apis by caller, bin(5m) as window
| filter api_calls >= 10 and distinct_apis >= 6
| sort api_calls desc
