# S1 remediation: the organisation guardrail SCP from Project 8, which incident S1 showed
# had never been attached. Its own root and state, so P12 teardown never removes it.
#
# Changes from the Project 8 file (config/aws/scp-guardrails.json):
#   - a break-glass exemption: OrganizationAccountAccessRole (reached only from the
#     management account) may still manage trails and work in other Regions
#   - s3:ListMultiRegionAccessPoints added to the global list: that API only exists in
#     us-west-2, and the P11 Prowler scan calls it (seen in CloudTrail on 2026-12-11)
#   - LeaveOrganization dropped: already denied by the existing DenyLeaveAndCloseAccount SCP

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region              = "ap-southeast-2"
  profile             = var.aws_profile
  allowed_account_ids = [var.management_account_id]
  default_tags {
    tags = { project = "p12-cloud-incident-response", managed-by = "terraform", purpose = "org-guardrail" }
  }
}

data "aws_organizations_organization" "this" {}

locals {
  break_glass = ["arn:aws:iam::*:role/${var.break_glass_role_name}"]

  policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyOutsideSydneyExceptGlobalServices"
        Effect = "Deny"
        NotAction = [
          "iam:*", "organizations:*", "sso:*", "sso-directory:*", "identitystore:*",
          "sts:*", "support:*", "budgets:*", "ce:*", "cloudfront:*", "route53:*",
          "health:*", "account:*", "trustedadvisor:*", "s3:ListAllMyBuckets",
          "s3:ListMultiRegionAccessPoints",
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = { "aws:RequestedRegion" = var.allowed_regions }
          ArnNotLike      = { "aws:PrincipalArn" = local.break_glass }
        }
      },
      {
        Sid      = "ProtectAuditTrail"
        Effect   = "Deny"
        Action   = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors"]
        Resource = "*"
        Condition = {
          ArnNotLike = { "aws:PrincipalArn" = local.break_glass }
        }
      },
    ]
  }
}

resource "aws_organizations_policy" "guardrails" {
  name        = "harbourline-guardrails"
  description = "Sydney only + CloudTrail protection for member accounts. Break-glass: ${var.break_glass_role_name}. Source: P8, attached after P12 incident S1."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(local.policy)
}

resource "aws_organizations_policy_attachment" "root" {
  policy_id = aws_organizations_policy.guardrails.id
  target_id = data.aws_organizations_organization.this.roots[0].id
}

output "policy_id" {
  value = aws_organizations_policy.guardrails.id
}

output "attached_to" {
  value = aws_organizations_policy_attachment.root.target_id
}
