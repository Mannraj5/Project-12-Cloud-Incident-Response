# Automated containment: every few minutes a Lambda in Sydney deactivates access keys
# created by anyone not on the allowlist. See lambda/handler.py for why this polls
# instead of reacting to a us-east-1 CloudTrail event.
#
# Kill switch: set enabled = false (schedule DISABLED) or mode = "dry-run" (log only).

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/lambda/handler.py"
  output_path = "${path.module}/build/handler.zip"
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

# --- Lambda execution role: read users and keys, deactivate keys, tag users. Nothing else.
data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.name}-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
  tags               = var.tags
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid       = "ReadIdentities"
    actions   = ["iam:ListUsers", "iam:ListAccessKeys", "iam:ListUserTags"]
    resources = ["*"]
  }
  statement {
    sid       = "ContainKeys"
    actions   = ["iam:UpdateAccessKey", "iam:TagUser"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/*"]
  }
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }
  statement {
    sid       = "XRay"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "containment"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

# The logs hold user names and the last 4 characters of key IDs only. CloudWatch
# encrypts them at rest by default; a customer managed key is not worth US$1/month here.
#trivy:ignore:AVD-AWS-0017
resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
  tags              = var.tags
}

resource "aws_lambda_function" "this" {
  function_name    = var.name
  description      = "P12: deactivate recently created IAM access keys (mode=${var.mode})"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.13"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 60
  memory_size      = 128

  # Optional. New accounts have a concurrency quota of 10 and AWS keeps all 10 unreserved,
  # so reserving any is refused there. Overlapping runs only repeat an idempotent call.
  reserved_concurrent_executions = var.reserved_concurrency

  environment {
    variables = {
      MODE             = var.mode
      LOOKBACK_MINUTES = tostring(var.lookback_minutes)
      ALLOWED_USERS    = join(",", var.allowed_users)
      EXEMPT_TAG       = var.exempt_tag
    }
  }

  tracing_config {
    mode = "Active"
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.lambda.name
  }

  tags = var.tags

  depends_on = [aws_iam_role_policy.lambda]
}

# --- Schedule (EventBridge Scheduler, Sydney)
data "aws_iam_policy_document" "scheduler_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.name}-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_trust.json
  tags               = var.tags
}

resource "aws_iam_role_policy" "scheduler" {
  name = "invoke"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.this.arn
    }]
  })
}

resource "aws_scheduler_schedule" "this" {
  name                         = var.name
  description                  = "P12 key containment every ${var.interval_minutes} min"
  state                        = var.enabled ? "ENABLED" : "DISABLED"
  schedule_expression          = "rate(${var.interval_minutes} minutes)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.this.arn
    role_arn = aws_iam_role.scheduler.arn
    retry_policy {
      maximum_retry_attempts = 0 # the next run is only minutes away
    }
  }
}
