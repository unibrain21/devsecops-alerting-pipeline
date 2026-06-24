import json
import urllib3
import os
import boto3

def get_secret(secret_id, region):
    client = boto3.client('secretsmanager', region_name=region)
    try:
        response = client.get_secret_value(SecretId=secret_id)
        return json.loads(response['SecretString'])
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
        print("Missing slackbottoken1 or slackdevsecopschannel in secret")
        return {
            'statusCode': 500,
            'body': json.dumps('Missing required keys in secret')
        }

    detail = event.get('detail', {})
    severity = detail.get('severity', 0)
    finding_type = detail.get('type', 'Unknown')
    count = detail.get('service', {}).get('count', 1)

    if 'PortProbeUnprotectedPort' in finding_type:
        service = detail.get('service', {})
        action = service.get('action', {})
        port_probe = action.get('portProbeAction', {})
        port_details = port_probe.get('portProbeDetails', [])

        local_port = None
        if port_details:
            local_port = port_details[0].get('localPortDetails', {}).get('port')

        sensitive_ports = [22, 3306, 5432, 1433, 27017, 6379, 1521]
        threshold = 9000

        try:
            if local_port and int(local_port) in sensitive_ports:
                threshold = 300
        except (ValueError, TypeError):
            pass

        if count < threshold:
            print(f"Skipping PortProbe finding on port {local_port} with count {count} (threshold: {threshold})")
            return {
                'statusCode': 200,
                'body': json.dumps(f'Skipped PortProbe finding, port={local_port}, count={count}')
            }

    elif severity < 4 and count < 40:
        print(f"Skipping LOW severity finding with count {count} (threshold: 40)")
        return {
            'statusCode': 200,
            'body': json.dumps(f'Skipped LOW finding, count={count}')
        }

    if severity >= 8:
        severity_label = "CRITICAL"
        color = "#FF0000"
    elif severity >= 7:
        severity_label = "HIGH"
        color = "#FF6600"
    elif severity >= 4:
        severity_label = "MEDIUM"
        color = "#FFCC00"
    else:
        severity_label = "LOW"
        color = "#00CC00"

    account_id = detail.get('accountId', 'Unknown')
    description = detail.get('description', 'No description')
    finding_id = detail.get('id', 'Unknown')[:8]

    type_parts = finding_type.split(':')
    category = type_parts[0] if len(type_parts) > 0 else 'Unknown'
    resource_type = type_parts[1].split('/')[0] if len(type_parts) > 1 and '/' in type_parts[1] else 'Unknown'
    attack_type = type_parts[1].split('/')[1] if len(type_parts) > 1 and '/' in type_parts[1] else finding_type

    message_lines = [
        f"*[GuardDuty] {severity_label} - {aws_region}*",
        "",
        f"*Attack Category:* {category}",
        f"*Attack Type:* {attack_type}",
        f"*Target Resource:* {resource_type}",
        f"*Severity:* {severity} ({severity_label})",
        f"*Count:* {count} occurrences",
        "",
        "*Description:*",
        f"{description}",
    ]

    resource = detail.get('resource', {})
    if resource.get('resourceType') == 'Instance':
        instance_details = resource.get('instanceDetails', {})
        instance_id = instance_details.get('instanceId', 'Unknown')
        instance_type = instance_details.get('instanceType', 'Unknown')
        instance_state = instance_details.get('instanceState', 'Unknown')

        instance_tags = instance_details.get('tags', [])
        instance_name = next((t['value'] for t in instance_tags if t.get('key') == 'Name'), 'N/A')

        network_interfaces = instance_details.get('networkInterfaces', [])
        private_ip = network_interfaces[0].get('privateIpAddress', 'N/A') if network_interfaces else 'N/A'
        public_ip = network_interfaces[0].get('publicIp', 'N/A') if network_interfaces else 'N/A'

        message_lines.extend([
            "",
            "*Target Instance:*",
            f"  Instance ID: {instance_id}",
            f"  Name: {instance_name}",
            f"  Type: {instance_type}",
            f"  State: {instance_state}",
            f"  Private IP: {private_ip}",
            f"  Public IP: {public_ip}",
        ])

    service = detail.get('service', {})
    action = service.get('action', {})

    if action.get('actionType') == 'NETWORK_CONNECTION':
        network_action = action.get('networkConnectionAction', {})
        remote_ip_details = network_action.get('remoteIpDetails', {})

        attacker_ip = remote_ip_details.get('ipAddressV4', 'Unknown')
        country = remote_ip_details.get('country', {}).get('countryName', 'Unknown')
        city = remote_ip_details.get('city', {}).get('cityName', 'Unknown')
        org = remote_ip_details.get('organization', {})
        asn = org.get('asn', 'Unknown')
        isp = org.get('isp', 'Unknown')
        org_name = org.get('org', 'Unknown')

        local_port = network_action.get('localPortDetails', {}).get('port', 'Unknown')
        remote_port = network_action.get('remotePortDetails', {}).get('port', 'Unknown')
        protocol = network_action.get('protocol', 'Unknown')
        direction = network_action.get('connectionDirection', 'Unknown')
        blocked = network_action.get('blocked', 'Unknown')

        message_lines.extend([
            "",
            "*Attacker Details:*",
            f"  IP Address: {attacker_ip}",
            f"  Location: {city}, {country}",
            f"  ISP: {isp}",
            f"  Organization: {org_name}",
            f"  ASN: {asn}",
            "",
            "*Connection Details:*",
            f"  Direction: {direction}",
            f"  Protocol: {protocol}",
            f"  Local Port: {local_port}",
            f"  Remote Port: {remote_port}",
            f"  Blocked: {blocked}",
        ])

    elif action.get('actionType') == 'PORT_PROBE':
        port_probe = action.get('portProbeAction', {})
        port_details = port_probe.get('portProbeDetails', [])
        blocked = port_probe.get('blocked', 'Unknown')

        if port_details:
            probe = port_details[0]
            local_port = probe.get('localPortDetails', {}).get('port', 'Unknown')
            port_name = probe.get('localPortDetails', {}).get('portName', 'Unknown')
            remote_ip_details = probe.get('remoteIpDetails', {})

            attacker_ip = remote_ip_details.get('ipAddressV4', 'Unknown')
            country = remote_ip_details.get('country', {}).get('countryName', 'Unknown')
            org = remote_ip_details.get('organization', {})
            isp = org.get('isp', 'Unknown')
            org_name = org.get('org', 'Unknown')

            message_lines.extend([
                "",
                f"*Target Port:* {local_port} ({port_name})",
                f"*Blocked:* {blocked}",
                "",
                "*Attacker Details:*",
                f"  IP Address: {attacker_ip}",
                f"  Location: {country}",
                f"  ISP: {isp}",
                f"  Organization: {org_name}",
            ])

    updated_at = detail.get('updatedAt', 'Unknown')

    message_lines.extend([
        "",
        f"*Last Seen:* {updated_at}",
        f"*Finding ID:* {finding_id}...",
    ])

    message = {
        "channel": channel,
        "text": f"GuardDuty {severity_label} - {aws_region} - {attack_type}",
        "attachments": [{
            "color": color,
            "text": "\n".join(message_lines),
            "footer": f"Account: {account_id} | <https://console.aws.amazon.com/guardduty/home?region={aws_region}#/findings|View in Console>",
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
        print(f"Response: {response.data.decode('utf-8')}")
        return {
            'statusCode': 200,
            'body': json.dumps(f'Slack alert sent from {aws_region}')
        }
    except Exception as e:
        print(f"Error: {str(e)}")
        return {
            'statusCode': 500,
            'body': json.dumps(f'Error: {str(e)}')
        }
