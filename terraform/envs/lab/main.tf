data "aws_caller_identity" "current" {}

# Hard account guard: no plan/apply against a non-lab account can succeed.
resource "terraform_data" "account_guard" {
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.lab_account_id
      error_message = "Refusing to deploy: credentials are not for the dedicated lab account."
    }
  }
}

module "logging" {
  source       = "../../modules/logging"
  project_name = var.project_name
  account_id   = var.lab_account_id
}

module "iam_sandbox" {
  source       = "../../modules/iam-sandbox"
  project_name = var.project_name
  account_id   = var.lab_account_id
}

module "s3_sandbox" {
  source       = "../../modules/s3-sandbox"
  project_name = var.project_name
}

module "network" {
  source       = "../../modules/network"
  project_name = var.project_name
}

module "detection_lambda" {
  source        = "../../modules/detection-lambda"
  project_name  = var.project_name
  log_group_arn = module.logging.log_group_arn
}

module "guardduty" {
  source           = "../../modules/guardduty"
  enable_guardduty = var.enable_guardduty
}

module "budget" {
  source = "../../modules/budget"
  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1
  }
  project_name     = var.project_name
  budget_limit_usd = var.budget_limit_usd
  alert_email      = var.alert_email
}
