fields @timestamp, eventName, userIdentity.userName as user,
       additionalEventData.MFAUsed as mfa, sourceIPAddress, userAgent, responseElements.ConsoleLogin as result
| filter eventSource = "signin.amazonaws.com" and eventName = "ConsoleLogin"
| filter mfa = "No"
| sort @timestamp desc
