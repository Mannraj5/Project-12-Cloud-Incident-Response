# Dev account: the automated containment and the GuardDuty trial.
# Applied with the p12-IR-Responder profile, never with the attacker's.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

provider "aws" {
  region              = "ap-southeast-2"
  profile             = var.aws_profile
  allowed_account_ids = [var.dev_account_id]
  default_tags {
    tags = { project = "p12-cloud-incident-response", managed-by = "terraform" }
  }
}

module "key_containment" {
  source           = "../../modules/key-containment"
  enabled          = var.containment_enabled
  mode             = var.containment_mode
  interval_minutes = var.containment_interval_minutes
  allowed_users    = var.containment_allowed_users
}

# GuardDuty 30-day free trial. Set guardduty_enabled = false (or destroy) before day 30:
# after the trial it bills per event analysed.
resource "aws_guardduty_detector" "this" {
  count                        = var.guardduty_enabled ? 1 : 0
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}
