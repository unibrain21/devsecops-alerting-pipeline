output "detector_id" {
  description = "The GuardDuty detector ID"
  value       = aws_guardduty_detector.primary.id
}

output "slack_lambda_arn" {
  description = "ARN of the GuardDuty Slack Notifier Lambda function"
  value       = aws_lambda_function.slack_notifier.arn
}
