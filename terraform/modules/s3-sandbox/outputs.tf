output "victim_bucket" {
  value = aws_s3_bucket.victim.bucket
}

output "victim_bucket_arn" {
  value = aws_s3_bucket.victim.arn
}
