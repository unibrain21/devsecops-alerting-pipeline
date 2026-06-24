data "aws_secretsmanager_secret" "secops" {
  name = "SECURITY-WOFKFLOW" # Replace with your secret name
}

# Data source to get the secret value
data "aws_secretsmanager_secret_version" "secops_version" {
  secret_id = data.aws_secretsmanager_secret.secops.id
}


module "guardduty" {
  source = "./modules/guardduty"
  lambda_role_name = var.lambda_role_name

  enable = true
  tags = {
    Environment = "development"
  }

  slack_secret_id = jsondecode(data.aws_secretsmanager_secret_version.secops_version.secret_string)["slackbottoken"]
  slack_channel   = jsondecode(data.aws_secretsmanager_secret_version.secops_version.secret_string)["slackdevsecopschannel"]
}
  
module "securityhub" {
  source = "./modules/securityhub"
  lambda_role_name = var.lambda_role_name

  enable = true
  region = var.region

  slack_secret_id = jsondecode(data.aws_secretsmanager_secret_version.secops_version.secret_string)["slackbottoken"]
  slack_channel   = jsondecode(data.aws_secretsmanager_secret_version.secops_version.secret_string)["slackdevsecopschannel"]
}