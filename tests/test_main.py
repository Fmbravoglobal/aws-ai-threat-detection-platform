"""
Unit tests for AWS AI Threat Detection Platform.
Tests cover risk scoring logic, finding storage, and alert dispatch.
"""

import json
import sys
import os
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Patch boto3 before importing app
sys.modules["boto3"] = MagicMock()

from app.main import calculate_risk, save_finding, send_alert, lambda_handler


class TestCalculateRisk(unittest.TestCase):

    def test_high_severity_finding_returns_critical(self):
        findings = [{"Severity": 9.0, "Title": "Unauthorized API call", "ResourceType": "ec2", "AccountId": "123456789"}]
        score, reason = calculate_risk(findings)
        self.assertGreaterEqual(score, 70)
        self.assertIn("CRITICAL", reason)

    def test_credential_misuse_detected(self):
        findings = [{"Severity": 3.0, "Title": "Credential compromise detected", "ResourceType": "s3", "AccountId": "123"}]
        score, reason = calculate_risk(findings)
        self.assertIn("credential misuse indicator", reason)
        self.assertGreaterEqual(score, 25)

    def test_iam_resource_adds_score(self):
        findings = [{"Severity": 2.0, "Title": "Normal activity", "ResourceType": "IAMUser", "AccountId": "123"}]
        score, reason = calculate_risk(findings)
        self.assertIn("identity-related resource targeted", reason)

    def test_low_severity_returns_low_level(self):
        findings = [{"Severity": 1.0, "Title": "Info event", "ResourceType": "s3", "AccountId": ""}]
        score, reason = calculate_risk(findings)
        self.assertIn("LOW", reason)

    def test_multiple_findings_accumulate_score(self):
        findings = [
            {"Severity": 7.5, "Title": "Unauthorized access", "ResourceType": "IAMAccessKey", "AccountId": "123"},
            {"Severity": 8.0, "Title": "Credential theft attempt", "ResourceType": "IAMUser", "AccountId": "456"},
        ]
        score, reason = calculate_risk(findings)
        self.assertGreaterEqual(score, 70)
        self.assertIn("CRITICAL", reason)

    def test_empty_findings_returns_zero_score(self):
        score, reason = calculate_risk([])
        self.assertEqual(score, 0)

    def test_moderate_severity_returns_high_or_medium(self):
        findings = [{"Severity": 5.0, "Title": "Suspicious activity", "ResourceType": "ec2", "AccountId": "123"}]
        score, reason = calculate_risk(findings)
        self.assertTrue("HIGH" in reason or "MEDIUM" in reason)

    def test_accesskey_resource_flagged(self):
        findings = [{"Severity": 1.0, "Title": "Key used", "ResourceType": "AccessKey", "AccountId": "123"}]
        score, reason = calculate_risk(findings)
        self.assertIn("identity-related resource targeted", reason)

    def test_unauthorized_in_title_raises_score(self):
        findings = [{"Severity": 2.0, "Title": "Unauthorized console login", "ResourceType": "ec2", "AccountId": "123"}]
        score_base, _ = calculate_risk([{"Severity": 2.0, "Title": "Normal", "ResourceType": "ec2", "AccountId": "123"}])
        score_unauth, _ = calculate_risk(findings)
        self.assertGreater(score_unauth, score_base)

    def test_reason_string_contains_details(self):
        findings = [{"Severity": 8.0, "Title": "Unauthorized credential use", "ResourceType": "IAMUser", "AccountId": "123"}]
        _, reason = calculate_risk(findings)
        self.assertIsInstance(reason, str)
        self.assertGreater(len(reason), 5)


class TestLambdaHandler(unittest.TestCase):

    def setUp(self):
        import app.main as main_module
        main_module.TABLE_NAME = "test-table"
        main_module.SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:123:test"
        main_module.SEVERITY_THRESHOLD = "5"
        main_module.table = MagicMock()
        main_module.sns = MagicMock()

    def test_no_findings_returns_200(self):
        event = {"detail": {"findings": []}}
        result = lambda_handler(event, {})
        self.assertEqual(result["statusCode"], 200)
        body = json.loads(result["body"])
        self.assertIn("No findings", body)

    def test_valid_finding_returns_200_with_score(self):
        event = {
            "detail": {
                "findings": [
                    {"Severity": 8.0, "Title": "Unauthorized access", "ResourceType": "IAMUser", "AccountId": "123", "Id": "f1"}
                ]
            }
        }
        result = lambda_handler(event, {})
        self.assertEqual(result["statusCode"], 200)
        body = json.loads(result["body"])
        self.assertIn("risk_score", body)
        self.assertGreater(body["risk_score"], 0)

    def test_missing_detail_key_returns_200(self):
        event = {}
        result = lambda_handler(event, {})
        self.assertEqual(result["statusCode"], 200)


if __name__ == "__main__":
    unittest.main()
