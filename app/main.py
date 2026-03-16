import json
import os
from datetime import datetime

import boto3

dynamodb = boto3.resource("dynamodb")
sns = boto3.client("sns")

TABLE_NAME = os.environ.get("TABLE_NAME")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
SEVERITY_THRESHOLD = os.environ.get("SEVERITY_THRESHOLD", "5")

table = dynamodb.Table(TABLE_NAME)


def calculate_risk(findings: list[dict]) -> tuple[int, str]:
    """
    Simple rule-based risk scoring that simulates AI-assisted threat evaluation.
    """
    score = 0
    reasons = []

    for finding in findings:
        severity = float(finding.get("Severity", 0))
        title = finding.get("Title", "").lower()
        resource_type = finding.get("ResourceType", "").lower()
        account = finding.get("AccountId", "")

        if severity >= 7:
            score += 40
            reasons.append("high GuardDuty severity")
        elif severity >= 4:
            score += 20
            reasons.append("moderate GuardDuty severity")

        if "credential" in title or "unauthorized" in title:
            score += 25
            reasons.append("credential misuse indicator")

        if "iam" in resource_type or "accesskey" in resource_type:
            score += 15
            reasons.append("identity-related resource targeted")

        if account:
            score += 5

    if score >= 70:
        level = "CRITICAL"
    elif score >= 40:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    return score, f"{level}: " + ", ".join(reasons) if reasons else f"{level}: baseline risk"


def save_finding(findings: list[dict], risk_score: int, risk_reason: str) -> None:
    timestamp = datetime.utcnow().isoformat()

    for finding in findings:
        item = {
            "finding_id": finding.get("Id", f"finding-{timestamp}"),
            "event_time": timestamp,
            "account_id": finding.get("AccountId", ""),
            "severity": str(finding.get("Severity", "")),
            "title": finding.get("Title", ""),
            "type": finding.get("Type", ""),
            "resource_type": finding.get("ResourceType", ""),
            "risk_score": risk_score,
            "risk_reason": risk_reason,
        }
        table.put_item(Item=item)


def send_alert(findings: list[dict], risk_score: int, risk_reason: str) -> None:
    message = {
        "summary": "AWS AI Threat Detection Alert",
        "risk_score": risk_score,
        "risk_reason": risk_reason,
        "finding_count": len(findings),
        "findings": findings,
        "recommended_action": "Review suspicious activity and investigate affected identities/resources.",
    }

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject="AWS Threat Detection Alert",
        Message=json.dumps(message, indent=2),
    )


def lambda_handler(event, context):
    """
    Lambda entry point for GuardDuty / EventBridge findings.
    """
    print("Received event:", json.dumps(event))

    findings = event.get("detail", {}).get("findings", [])
    if not findings:
        return {
            "statusCode": 200,
            "body": json.dumps("No findings to process"),
        }

    risk_score, risk_reason = calculate_risk(findings)
    save_finding(findings, risk_score, risk_reason)

    if risk_score >= int(SEVERITY_THRESHOLD) * 10:
        send_alert(findings, risk_score, risk_reason)

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "message": "Threat findings processed successfully",
                "risk_score": risk_score,
                "risk_reason": risk_reason,
            }
        ),
    }