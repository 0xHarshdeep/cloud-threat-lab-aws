output "function_name" {
  value = aws_lambda_function.normalize.function_name
}

output "rule_name" {
  value = aws_cloudwatch_event_rule.selected.name
}
