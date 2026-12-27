variable "project_name" {
  type    = string
  default = "lab"
}

variable "log_group_arn" {
  description = "CloudTrail trail CloudWatch Logs group ARN"
  type        = string
}

variable "event_name_allowlist" {
  description = "CloudTrail event names routed to the normalizer"
  type        = list(string)
  default = [
    "CreateAccessKey", "CreateUser", "CreateLoginProfile", "AttachUserPolicy",
    "UpdateAssumeRolePolicy", "ConsoleLogin", "AssumeRole", "CreatePolicyVersion",
    "SetDefaultPolicyVersion", "PutUserPolicy", "AddUserToGroup", "PassRole",
    "CreateFunction", "InvokeFunction", "UpdateFunctionCode", "PutBucketAcl",
    "PutBucketPolicy", "DeletePublicAccessBlock", "StopLogging", "DeleteTrail",
    "UpdateTrail", "DeleteFlowLogs", "GetSecretValue", "ListSecrets",
  ]
}
