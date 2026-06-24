output "guardduty_detector_id" {
  description = "GuardDuty Detector ID"
  value       = module.guardduty.detector_id
}

output "guardduty_slack_lambda_arn" {
  description = "ARN of the GuardDuty Slack Notifier Lambda function"
  value       = module.guardduty.slack_lambda_arn
}

output "securityhub_account_id" {
  description = "SecurityHub Account ID"
  value       = module.securityhub.account_id
}

output "securityhub_slack_lambda_arn" {
  description = "ARN of the SecurityHub Slack Notifier Lambda function"
  value       = module.securityhub.slack_lambda_arn
}