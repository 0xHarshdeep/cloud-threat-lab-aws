output "dev_user" {
  value = aws_iam_user.dev.name
}

output "target_user" {
  value = aws_iam_user.target.name
}

output "admin_role_arn" {
  value = aws_iam_role.admin.arn
}

output "lambda_role_arn" {
  value = aws_iam_role.lambda.arn
}

output "user_names" {
  value = [aws_iam_user.dev.name, aws_iam_user.target.name, aws_iam_user.admin.name]
}
