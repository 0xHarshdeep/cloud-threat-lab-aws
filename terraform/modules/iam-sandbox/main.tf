locals {
  lambda_role_arn = aws_iam_role.lambda.arn
  mid_role_arn    = aws_iam_role.mid.arn
  admin_role_arn  = aws_iam_role.admin.arn

  dev_policy      = replace(file("${path.module}/policies/lab-dev.json"), "REPLACE_LAMBDA_ROLE_ARN", local.lambda_role_arn)
  role_low_policy = replace(file("${path.module}/policies/lab-role-low.json"), "REPLACE_MID_ROLE_ARN", local.mid_role_arn)
  role_mid_policy = replace(file("${path.module}/policies/lab-role-mid.json"), "REPLACE_ADMIN_ROLE_ARN", local.admin_role_arn)
}

resource "aws_iam_user" "admin" {
  name = "${var.project_name}-admin"
}

resource "aws_iam_user" "dev" {
  name = "${var.project_name}-dev"
}

resource "aws_iam_user" "target" {
  name = "${var.project_name}-target"
}

# Deliberately weak: lab-dev can rewrite its own inline policy, manipulate other
# users, pass the Lambda role and assume the low role.
resource "aws_iam_user_policy" "dev" {
  name   = "${var.project_name}-dev-policy"
  user   = aws_iam_user.dev.name
  policy = local.dev_policy
}

resource "aws_iam_user_policy" "target" {
  name   = "${var.project_name}-target-policy"
  user   = aws_iam_user.target.name
  policy = file("${path.module}/policies/lab-target.json")
}

resource "aws_iam_group" "admins" {
  name = "${var.project_name}-group"
}

resource "aws_iam_group_policy_attachment" "admins" {
  group      = aws_iam_group.admins.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_group_membership" "admins" {
  name  = "${var.project_name}-group-membership"
  group = aws_iam_group.admins.name
  users = [aws_iam_user.admin.name]
}

resource "aws_iam_role" "low" {
  name = "${var.project_name}-role-low"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.account_id}:user/${var.project_name}-dev" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "low" {
  name   = "${var.project_name}-role-low-policy"
  role   = aws_iam_role.low.id
  policy = local.role_low_policy
}

resource "aws_iam_role" "mid" {
  name = "${var.project_name}-role-mid"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.low.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "mid" {
  name   = "${var.project_name}-role-mid-policy"
  role   = aws_iam_role.mid.id
  policy = local.role_mid_policy
}

resource "aws_iam_role" "admin" {
  name = "${var.project_name}-role-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.mid.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Trusted only by Lambda: lab-dev can pass it but cannot assume it directly.
resource "aws_iam_role" "lambda" {
  name = "${var.project_name}-lambda-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "lambda" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
