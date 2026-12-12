output "function_name" {
  value = aws_lambda_function.this.function_name
}

output "log_group" {
  value = aws_cloudwatch_log_group.lambda.name
}

output "schedule_state" {
  value = aws_scheduler_schedule.this.state
}

output "lambda_role_arn" {
  value = aws_iam_role.lambda.arn
}
