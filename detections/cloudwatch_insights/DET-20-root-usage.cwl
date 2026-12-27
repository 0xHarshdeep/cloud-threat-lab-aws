fields @timestamp, eventSource, eventName, userIdentity.type as identityType,
       sourceIPAddress, userAgent, errorCode
| filter userIdentity.type = "Root"
| sort @timestamp desc
