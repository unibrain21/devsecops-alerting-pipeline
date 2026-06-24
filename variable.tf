variable "region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "lambda_role_name" {
  description = "Name of the IAM role for the Lambda function"
  type        = string
  default     = "lambda_securityhub_eventbridge_role"
}

variable "slack_secret_id" {
  description = "Secrets Manager Secret ID for Slack Bot Token"
  type        = string
  default     = "slack_bot_token"
}

variable "slack_channel" {
  description = "Slack channel ID or name to post findings to"
  type        = string
  default     = "#security-alerts"
}
