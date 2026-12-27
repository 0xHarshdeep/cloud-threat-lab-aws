data "archive_file" "normalize" {
  type        = "zip"
  source_file = "${path.module}/src/normalize.py"
  output_path = "${path.module}/normalize.zip"
}

data "aws_iam_policy_document" "assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "normalize" {
  name               = "${var.project_name}-normalize-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "normalize" {
  name = "logs"
  role = aws_iam_role.normalize.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], Resource = "*" }]
  })
}

resource "aws_lambda_function" "normalize" {
  function_name    = "${var.project_name}-normalize"
  role             = aws_iam_role.normalize.arn
  handler          = "normalize.handler"
  runtime          = "python3.12"
  filename         = data.archive_file.normalize.output_path
  source_code_hash = data.archive_file.normalize.output_base64sha256
  timeout          = 5
  memory_size      = 128
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.project_name}-normalize"
  retention_in_days = 7
}

resource "aws_cloudwatch_event_rule" "selected" {
  name        = "${var.project_name}-cloudtrail-events"
  description = "CloudTrail API calls with names in the lab allowlist"
  # No `source` filter: CloudTrail API events use aws.<service> sources (aws.iam,
  # aws.s3, aws.signin, ...). The detail-type + eventName allowlist keeps the volume
  # small and matches every service in the list.
  event_pattern = jsonencode({
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = var.event_name_allowlist
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.selected.name
  arn  = aws_lambda_function.normalize.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.normalize.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.selected.arn
}
