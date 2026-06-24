variable "enable" {
  description = "Enable Security Hub"
  type        = bool
  default     = true
}

variable "region" {
  description = "AWS region for Security Hub subscriptions"
  type        = string
}

variable "lambda_role_name" {
  description = "Name of the IAM role for the Lambda function"
  type        = string
}

variable "tags" {
  description = "Tags to apply to Security Hub resources"
  type        = map(string)
  default     = {}
}

variable "slack_secret_id" {
  description = "Secrets Manager Secret ID for Slack Bot Token"
  type        = string
}

variable "slack_channel" {
  description = "Slack channel ID or name to post findings to"
  type        = string
}