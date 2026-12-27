variable "enable_guardduty" {
  description = "GuardDuty is trial-only: enable during experiments, delete the detector afterwards"
  type        = bool
  default     = false
}

resource "aws_guardduty_detector" "lab" {
  count  = var.enable_guardduty ? 1 : 0
  enable = true

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = false
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = false
        }
      }
    }
  }
}

output "detector_id" {
  value = var.enable_guardduty ? aws_guardduty_detector.lab[0].id : null
}
