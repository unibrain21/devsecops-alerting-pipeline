variable "enable" {
  description = "Enable GuardDuty"
  type        = bool
  default     = true
}

variable "lambda_role_name" {
  description = "Name of the IAM role for the Lambda function"
  type        = string
}

variable "finding_publishing_frequency" {
  description = "Specifies the frequency of notifications sent for subsequent finding occurrences"
  type        = string
  default     = "FIFTEEN_MINUTES"
}

variable "tags" {
  description = "Tags to apply to GuardDuty resources"
  type        = map(string)
  default     = {}
}
