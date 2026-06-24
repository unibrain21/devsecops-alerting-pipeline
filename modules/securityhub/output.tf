output "account_id" {
  description = "The Security Hub account ID (ARN)"
  value       = var.enable ? aws_securityhub_account.primary[0].id : null
}

output "slack_lambda_arn" {
  description = "ARN of the SecurityHub Slack Notifier Lambda function"
  value       = aws_lambda_function.slack_notifier.arn
}