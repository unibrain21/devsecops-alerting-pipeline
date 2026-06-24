terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }
}

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

resource "aws_securityhub_account" "primary" {
  count                    = var.enable ? 1 : 0
  enable_default_standards = true
}

resource "aws_securityhub_standards_subscription" "aws_best_practices" {
  count         = var.enable ? 1 : 0
  standards_arn = "arn:aws:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.primary]
}

resource "aws_securityhub_standards_subscription" "cis" {
  count         = var.enable ? 1 : 0
  standards_arn = "arn:aws:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.primary]
}

data "archive_file" "slack_lambda_zip" {
  type        = "zip"
  output_path = "${path.module}/securityhub_slack_notifier.zip"
  source {
    content  = file("${path.module}/alert_pipeline.py")
    filename = "index.py"
  }
}

data "aws_iam_role" "lambda_exec" {
  name = var.lambda_role_name
}

resource "aws_lambda_function" "slack_notifier" {
  filename         = data.archive_file.slack_lambda_zip.output_path
  function_name    = "securityhub-slack-notifier-${data.aws_region.current.name}"
  role             = data.aws_iam_role.lambda_exec.name
  handler          = "index.handler"
  runtime          = "python3.12"
  source_code_hash = data.archive_file.slack_lambda_zip.output_base64sha256

  environment {
    variables = {
      SLACK_SECRET_ID = var.slack_secret_id
      SLACK_CHANNEL   = var.slack_channel
    }
  }
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.slack_notifier.function_name
  principal     = "events.amazonaws.com"
}

resource "aws_cloudwatch_event_rule" "findings" {
  name        = "securityhub-findings-to-slack-${data.aws_region.current.name}"
  description = "Capture SecurityHub findings and route to Slack Lambda"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = {
          Label = ["CRITICAL"]
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule      = aws_cloudwatch_event_rule.findings.name
  target_id = "SendToAlertpipelineLambda"
  arn       = aws_lambda_function.slack_notifier.arn
}