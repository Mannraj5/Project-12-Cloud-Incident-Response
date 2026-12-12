mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::p12-ir-evidence-111111111111" }
  }
}

variables {
  custodian_principal_arns = ["arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_p12-IR-Investigator_*"]
}

run "locked_private_and_encrypted" {
  command = plan

  assert {
    condition     = aws_s3_bucket.this.object_lock_enabled == true
    error_message = "Object Lock must be on."
  }
  assert {
    condition     = aws_s3_bucket.this.bucket == "p12-ir-evidence-111111111111"
    error_message = "Bucket name should carry the account ID."
  }
  assert {
    condition     = one(aws_s3_bucket_object_lock_configuration.this.rule).default_retention[0].mode == "GOVERNANCE"
    error_message = "Lab default is GOVERNANCE."
  }
  assert {
    condition     = one(aws_s3_bucket_object_lock_configuration.this.rule).default_retention[0].days == 30
    error_message = "Default retention 30 days."
  }
  assert {
    condition     = aws_s3_bucket_public_access_block.this.restrict_public_buckets && aws_s3_bucket_public_access_block.this.block_public_policy
    error_message = "Public access must be blocked."
  }
  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    error_message = "SSE-S3 when no KMS key is given."
  }
}

run "kms_when_given" {
  command = plan
  variables {
    kms_key_arn = "arn:aws:kms:ap-southeast-2:111111111111:key/00000000-0000-0000-0000-000000000000"
  }
  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    error_message = "KMS when a key is given."
  }
}

run "no_custodian_rejected" {
  command = plan
  variables {
    custodian_principal_arns = []
  }
  expect_failures = [var.custodian_principal_arns]
}
