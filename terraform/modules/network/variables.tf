variable "project_name" {
  type    = string
  default = "lab"
}

variable "vpc_cidr" {
  type    = string
  default = "10.10.0.0/16"
}

variable "flow_log_expiration_days" {
  type    = number
  default = 14
}
