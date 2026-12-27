variable "project_name" {
  type    = string
  default = "lab"
}

variable "account_id" {
  description = "Lab account ID, used in the CloudTrail bucket policy SourceAccount condition"
  type        = string
}

variable "log_retention_days" {
  type    = number
  default = 7
}

variable "log_expiration_days" {
  type    = number
  default = 14
}
