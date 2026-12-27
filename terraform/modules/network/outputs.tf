output "vpc_id" {
  value = aws_vpc.lab.id
}

output "private_subnet_ids" {
  value = aws_subnet.private[*].id
}

output "flow_log_group_name" {
  value = aws_cloudwatch_log_group.flow_logs.name
}

output "flow_log_id" {
  value = aws_flow_log.lab.id
}

output "empty_security_group_id" {
  value = aws_security_group.empty.id
}
