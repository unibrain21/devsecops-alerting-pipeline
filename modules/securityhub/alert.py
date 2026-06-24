import json
import urllib3
import os
import boto3

def get_secret(secret_id, region):
    client = boto3.client('secretsmanager', region_name=region)
    try:
        response = client.get_secret_value(SecretId=secret_id)
        return response['SecretString']
    except Exception as e:
        print(f"Error fetching secret: {e}")
        return None

def handler(event, context):
    aws_region = os.environ.get('AWS_REGION', 'us-east-2')
    secret = get_secret("SECURITY-WOFKFLOW", aws_region)

    if not secret:
        print("Failed to retrieve secret")
        return {
            'statusCode': 500,
            'body': json.dumps('Failed to retrieve secret')
        }

    bot_token = secret.get('slackbottoken1')
    channel = secret.get('slackdevsecopschannel')

    if not bot_token or not channel:
        print("Missing slackbottoken1 or slackdevsecopschannel1 in secret")
        return {
            'statusCode': 500,
            'body': json.dumps('Missing required keys in secret')
        }

    findings = event.get('detail', {}).get('findings', [])
    if not findings:
        return {'statusCode': 200, 'body': 'No findings in event'}

    finding = findings[0]
    
    title = finding.get('Title', 'Unknown Security Hub Finding')
    description = finding.get('Description', 'No description provided')
    severity = finding.get('Severity', {}).get('Label', 'INFORMATIONAL')
    compliance_status = finding.get('Compliance', {}).get('Status', 'UNKNOWN')
    account_id = finding.get('AwsAccountId', 'Unknown')
    resource_ids = [res.get('Id', 'Unknown') for res in finding.get('Resources', [])]

    if severity == 'CRITICAL':
        color = "#FF0000"
    elif severity == 'HIGH':
        color = "#FF6600"
    elif severity == 'MEDIUM':
        color = "#FFCC00"
    else:
        color = "#00CC00"

    message_lines = [
        f"*[Security Hub] {severity} - {aws_region}*",
        "",
        f"*Finding:* {title}",
        f"*Compliance Status:* {compliance_status}",
        f"*Resources Affected:*",
    ]
    for rid in resource_ids:
        message_lines.append(f"  - `{rid}`")
        
    message_lines.extend([
        "",
        "*Description:*",
        f"{description}"
    ])

    remediation = finding.get('Remediation', {}).get('Recommendation', {})
    remediation_text = remediation.get('Text')
    remediation_url = remediation.get('Url')

    if remediation_text or remediation_url:
        message_lines.extend(["", "*Remediation:*"])
        if remediation_text:
            message_lines.append(f"{remediation_text}")
        if remediation_url:
            message_lines.append(f"<{remediation_url}|View Remediation Documentation>")

    message = {
        "channel": channel,
        "text": f"SecurityHub {severity} - {aws_region} - {title}",
        "attachments": [{
            "color": color,
            "text": "\n".join(message_lines),
            "footer": f"Account: {account_id} | <https://console.aws.amazon.com/securityhub/home?region={aws_region}#/findings|View in Console>",
        }]
    }

    http = urllib3.PoolManager()
    try:
        response = http.request(
            'POST',
            "https://slack.com/api/chat.postMessage",
            body=json.dumps(message),
            headers={
                'Content-Type': 'application/json; charset=utf-8',
                'Authorization': f'Bearer {bot_token}'
            }
        )
        return {'statusCode': 200, 'body': json.dumps('Slack alert sent')}
    except Exception as e:
        print(f"Error: {e}")
        return {'statusCode': 500, 'body': json.dumps(f'Error: {e}')}


