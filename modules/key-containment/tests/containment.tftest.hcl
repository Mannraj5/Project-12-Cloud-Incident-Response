# Mocked AWS: no credentials, no real calls.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:ap-southeast-2:111111111111:log-group:/aws/lambda/p12-key-containment" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:ap-southeast-2:111111111111:function:p12-key-containment" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111111111111:role/p12-key-containment-lambda" }
  }
}

run "defaults_are_safe" {
  command = plan

  assert {
    condition     = aws_lambda_function.this.environment[0].variables.MODE == "dry-run"
    error_message = "Default must be dry-run."
  }
  assert {
    condition     = aws_scheduler_schedule.this.state == "ENABLED"
    error_message = "Schedule should run by default."
  }
  assert {
    condition     = aws_scheduler_schedule.this.schedule_expression == "rate(5 minutes)"
    error_message = "Default interval is 5 minutes."
  }
  assert {
    condition     = aws_lambda_function.this.reserved_concurrent_executions == -1 || aws_lambda_function.this.reserved_concurrent_executions == null
    error_message = "No reserved concurrency by default (new accounts refuse it)."
  }
}

run "kill_switch_disables_schedule" {
  command = plan
  variables {
    enabled = false
    mode    = "enforce"
  }
  assert {
    condition     = aws_scheduler_schedule.this.state == "DISABLED"
    error_message = "enabled = false must disable the schedule."
  }
}

run "allowlist_reaches_the_function" {
  command = plan
  variables {
    allowed_users = ["ci-deployer", "backup"]
  }
  assert {
    condition     = aws_lambda_function.this.environment[0].variables.ALLOWED_USERS == "ci-deployer,backup"
    error_message = "Allowlist not passed through."
  }
}

run "bad_mode_is_rejected" {
  command = plan
  variables {
    mode = "on"
  }
  expect_failures = [var.mode]
}
