# Management account: the three P12 permission sets, the evidence vault and the Athena
# workgroup. Applied once with a temporary admin session, like P11's bootstrap.
#
# Assignments are switched on and off with variables, so "remove the attacker's access"
# is one apply: terraform apply -var red_team_active=false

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
    tags = local.tags
  }
}

locals {
  tags = { project = "p12-cloud-incident-response", managed-by = "terraform" }
}

data "aws_ssoadmin_instances" "this" {}

locals {
  instance_arn      = one(data.aws_ssoadmin_instances.this.arns)
  identity_store_id = one(data.aws_ssoadmin_instances.this.identity_store_ids)
}

data "aws_identitystore_user" "operator" {
  identity_store_id = local.identity_store_id
  alternate_identifier {
    unique_attribute {
      attribute_path  = "UserName"
      attribute_value = var.operator_user_name
    }
  }
}

# --- Attacker: full admin in Dev, short sessions, only while a window is open
resource "aws_ssoadmin_permission_set" "red_team" {
  name             = "p12-RedTeamOperator"
  description      = "P12 Stratus Red Team operator. Dev only, attack windows only."
  instance_arn     = local.instance_arn
  session_duration = "PT1H"
}

resource "aws_ssoadmin_managed_policy_attachment" "red_team" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.red_team.arn
  managed_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# --- Responder: separate identity so attacker and defender actions are easy to tell apart
resource "aws_ssoadmin_permission_set" "responder" {
  name             = "p12-IR-Responder"
  description      = "P12 incident responder in Dev: deploy containment, GuardDuty, contain and clean up."
  instance_arn     = local.instance_arn
  session_duration = "PT2H"
}

resource "aws_ssoadmin_managed_policy_attachment" "responder" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.responder.arn
  managed_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# --- Investigator: management account, Athena over the trail + write-only evidence
resource "aws_ssoadmin_permission_set" "investigator" {
  name             = "p12-IR-Investigator"
  description      = "P12 investigator: Athena over the org trail, evidence bucket, CloudTrail event history."
  instance_arn     = local.instance_arn
  session_duration = "PT2H"
}

data "aws_iam_policy_document" "investigator" {
  statement {
    sid       = "EventHistory"
    actions   = ["cloudtrail:LookupEvents", "cloudtrail:GetTrailStatus", "cloudtrail:DescribeTrails"]
    resources = ["*"]
  }
  statement {
    sid = "AthenaWorkgroup"
    actions = [
      "athena:StartQueryExecution", "athena:StopQueryExecution", "athena:GetQueryExecution",
      "athena:GetQueryResults", "athena:ListQueryExecutions", "athena:GetWorkGroup",
      "athena:BatchGetQueryExecution", "athena:ListNamedQueries", "athena:CreateNamedQuery",
      "athena:GetNamedQuery",
    ]
    resources = [aws_athena_workgroup.ir.arn]
  }
  statement {
    sid       = "AthenaConsole"
    actions   = ["athena:ListWorkGroups", "athena:ListDataCatalogs", "athena:ListEngineVersions", "athena:GetDataCatalog"]
    resources = ["*"]
  }
  statement {
    sid = "GlueCatalog"
    actions = [
      "glue:GetDatabase", "glue:GetDatabases", "glue:CreateDatabase",
      "glue:GetTable", "glue:GetTables", "glue:CreateTable", "glue:UpdateTable",
      "glue:GetPartition", "glue:GetPartitions",
    ]
    resources = [
      "arn:aws:glue:ap-southeast-2:${var.management_account_id}:catalog",
      "arn:aws:glue:ap-southeast-2:${var.management_account_id}:database/p12_ir",
      "arn:aws:glue:ap-southeast-2:${var.management_account_id}:table/p12_ir/*",
    ]
  }
  statement {
    sid       = "ReadTrailBucket"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = ["arn:aws:s3:::${var.trail_bucket}"]
  }
  statement {
    sid       = "ReadTrailObjects"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.trail_bucket}/AWSLogs/*"]
  }
  statement {
    sid       = "AthenaResults"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
    resources = [aws_s3_bucket.athena_results.arn, "${aws_s3_bucket.athena_results.arn}/*"]
  }
  statement {
    sid = "EvidenceAddAndRead"
    actions = [
      "s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation", "s3:GetBucketObjectLockConfiguration",
      "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention", "s3:GetObjectAttributes",
    ]
    resources = [module.evidence_vault.bucket_arn, "${module.evidence_vault.bucket_arn}/*"]
  }
  # Teardown only. Recorded as a deliberate exception in docs/design-notes.md.
  statement {
    sid       = "EvidenceTeardown"
    actions   = ["s3:BypassGovernanceRetention", "s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${module.evidence_vault.bucket_arn}/*"]
  }
}

resource "aws_ssoadmin_permission_set_inline_policy" "investigator" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.investigator.arn
  inline_policy      = data.aws_iam_policy_document.investigator.json
}

# --- Assignments (switches)
resource "aws_ssoadmin_account_assignment" "red_team" {
  count              = var.red_team_active ? 1 : 0
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.red_team.arn
  principal_type     = "USER"
  principal_id       = data.aws_identitystore_user.operator.user_id
  target_type        = "AWS_ACCOUNT"
  target_id          = var.dev_account_id
  depends_on         = [aws_ssoadmin_managed_policy_attachment.red_team]
}

resource "aws_ssoadmin_account_assignment" "responder" {
  count              = var.responder_active ? 1 : 0
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.responder.arn
  principal_type     = "USER"
  principal_id       = data.aws_identitystore_user.operator.user_id
  target_type        = "AWS_ACCOUNT"
  target_id          = var.dev_account_id
  depends_on         = [aws_ssoadmin_managed_policy_attachment.responder]
}

resource "aws_ssoadmin_account_assignment" "investigator" {
  count              = var.investigator_active ? 1 : 0
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.investigator.arn
  principal_type     = "USER"
  principal_id       = data.aws_identitystore_user.operator.user_id
  target_type        = "AWS_ACCOUNT"
  target_id          = var.management_account_id
  depends_on         = [aws_ssoadmin_permission_set_inline_policy.investigator]
}

# --- Evidence vault
module "evidence_vault" {
  source         = "../../modules/evidence-vault"
  retention_days = var.evidence_retention_days
  custodian_principal_arns = [
    "arn:aws:iam::${var.management_account_id}:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_p12-IR-Investigator_*",
    "arn:aws:iam::${var.management_account_id}:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_Admin_*",
  ]
}

# --- Athena results: short-lived, private
# Query results only, deleted after 7 days. Access logging and a paid KMS key are
# accepted risks for this lab (docs/design-notes.md, "Accepted scanner findings").
#trivy:ignore:AVD-AWS-0089
#trivy:ignore:AVD-AWS-0132
resource "aws_s3_bucket" "athena_results" {
  bucket        = "p12-athena-results-${var.management_account_id}"
  force_destroy = true # query results only; nothing here is evidence
}

resource "aws_s3_bucket_ownership_controls" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "athena_results" {
  bucket                  = aws_s3_bucket.athena_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

#trivy:ignore:AVD-AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id
  rule {
    id     = "expire-results"
    status = "Enabled"
    filter {}
    expiration {
      days = 7
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
  depends_on = [aws_s3_bucket_versioning.athena_results]
}

resource "aws_s3_bucket_policy" "athena_results" {
  bucket = aws_s3_bucket.athena_results.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.athena_results.arn, "${aws_s3_bucket.athena_results.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.athena_results]
}

resource "aws_athena_workgroup" "ir" {
  name          = "p12-ir"
  description   = "P12 incident investigation. Results encrypted, 1 GB scan cap per query."
  force_destroy = true

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = false
    # 1 GB per query = at most about half a US cent. A runaway query cannot cost real money.
    bytes_scanned_cutoff_per_query = 1073741824

    result_configuration {
      output_location = "s3://${aws_s3_bucket.athena_results.bucket}/results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}
