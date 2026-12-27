provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project     = var.project_name
      Owner       = "lab"
      AutoDestroy = "true"
    }
  }
}

# AWS/Billing metrics are only published in us-east-1.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  default_tags {
    tags = {
      Project     = var.project_name
      Owner       = "lab"
      AutoDestroy = "true"
    }
  }
}
