variable "region" {
  description = "Single AWS region for the lab"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Prefix for every lab resource and the cost tag"
  type        = string
  default     = "lab"
}

variable "lab_account_id" {
  description = "Account ID of the dedicated lab account; apply fails if the credentials belong to another account"
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.lab_account_id)) && var.lab_account_id != "123456789012"
    error_message = "Set lab_account_id to your real 12-digit dedicated lab account ID."
  }
}

variable "alert_email" {
  description = "Email address for budget and billing alarm notifications"
  type        = string
  validation {
    condition     = can(regex("^[^@]+@[^@]+\\.[^@]+$", var.alert_email)) && var.alert_email != "you@example.com"
    error_message = "Set alert_email to an address you read."
  }
}

variable "budget_limit_usd" {
  description = "Monthly AWS Budgets limit in USD"
  type        = number
  default     = 5
}

variable "enable_guardduty" {
  description = "Enable GuardDuty (30-day trial only; disable and delete the detector after experiments)"
  type        = bool
  default     = false
}
