output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "trail_name" {
  value = module.logging.trail_name
}

output "log_bucket" {
  value = module.logging.log_bucket
}

output "log_group_name" {
  value = module.logging.log_group_name
}

output "victim_bucket" {
  value = module.s3_sandbox.victim_bucket
}

output "vpc_id" {
  value = module.network.vpc_id
}

output "flow_log_group_name" {
  value = module.network.flow_log_group_name
}

output "guardduty_detector_id" {
  value = module.guardduty.detector_id
}
