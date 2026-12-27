output "trail_name" {
  value = aws_cloudtrail.lab.name
}

output "trail_arn" {
  value = aws_cloudtrail.lab.arn
}

output "log_bucket" {
  value = aws_s3_bucket.trail_logs.bucket
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.trail.name
}

output "log_group_arn" {
  value = aws_cloudwatch_log_group.trail.arn
}
