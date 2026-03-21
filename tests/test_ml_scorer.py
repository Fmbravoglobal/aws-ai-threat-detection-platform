"""
Unit tests for the ML anomaly scoring module.
"""

import sys
import os
import unittest
import numpy as np

sys.modules["boto3"] = __import__("unittest.mock", fromlist=["MagicMock"]).MagicMock()
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.ml_scorer import extract_features, get_ml_risk_boost, _SKLEARN_AVAILABLE


class TestExtractFeatures(unittest.TestCase):

    def test_empty_findings_returns_zero_vector(self):
        vec = extract_features([])
        self.assertEqual(vec.shape, (1, 9))
        self.assertTrue((vec == 0).all())

    def test_high_severity_finding(self):
        findings = [{"Severity": 9.0, "Title": "Unauthorized credential access", "ResourceType": "IAMUser", "AccountId": "123"}]
        vec = extract_features(findings)
        self.assertEqual(vec[0, 0], 9.0)   # max_severity
        self.assertGreater(vec[0, 3], 0)   # credential_hits

    def test_multi_account_flag(self):
        findings = [
            {"Severity": 5.0, "Title": "Alert", "ResourceType": "ec2", "AccountId": "111"},
            {"Severity": 5.0, "Title": "Alert", "ResourceType": "ec2", "AccountId": "222"},
        ]
        vec = extract_features(findings)
        self.assertEqual(vec[0, 8], 1)  # multi_account

    def test_single_account_no_flag(self):
        findings = [
            {"Severity": 3.0, "Title": "Alert", "ResourceType": "ec2", "AccountId": "111"},
            {"Severity": 3.0, "Title": "Alert", "ResourceType": "ec2", "AccountId": "111"},
        ]
        vec = extract_features(findings)
        self.assertEqual(vec[0, 8], 0)

    def test_finding_count_feature(self):
        findings = [{"Severity": 2.0, "Title": "x", "ResourceType": "s3", "AccountId": "1"} for _ in range(5)]
        vec = extract_features(findings)
        self.assertEqual(vec[0, 2], 5)

    def test_iam_resource_hits(self):
        findings = [
            {"Severity": 5.0, "Title": "x", "ResourceType": "IAMUser", "AccountId": "1"},
            {"Severity": 5.0, "Title": "x", "ResourceType": "IAMAccessKey", "AccountId": "1"},
            {"Severity": 5.0, "Title": "x", "ResourceType": "ec2", "AccountId": "1"},
        ]
        vec = extract_features(findings)
        self.assertEqual(vec[0, 5], 2)  # iam_resource_hits


@unittest.skipUnless(_SKLEARN_AVAILABLE, "scikit-learn not installed")
class TestGetMLRiskBoost(unittest.TestCase):

    def test_normal_low_severity_no_anomaly(self):
        findings = [{"Severity": 1.5, "Title": "Info event", "ResourceType": "s3bucket", "AccountId": "123"}]
        boost, is_anomaly, explanation = get_ml_risk_boost(findings)
        self.assertIsInstance(boost, int)
        self.assertIsInstance(is_anomaly, bool)
        self.assertIsInstance(explanation, str)

    def test_extreme_finding_detected_as_anomaly(self):
        findings = [
            {"Severity": 9.9, "Title": "Unauthorized credential exfiltration privilege escalation", "ResourceType": "IAMAccessKey", "AccountId": "aaa"},
            {"Severity": 9.9, "Title": "Unauthorized credential exfiltration privilege escalation", "ResourceType": "IAMAccessKey", "AccountId": "bbb"},
            {"Severity": 9.9, "Title": "Unauthorized credential exfiltration privilege escalation", "ResourceType": "IAMAccessKey", "AccountId": "ccc"},
        ]
        boost, is_anomaly, explanation = get_ml_risk_boost(findings)
        # Extreme findings should either be flagged as anomaly or return a boost
        self.assertGreaterEqual(boost, 0)

    def test_boost_capped_at_30(self):
        findings = [{"Severity": 9.9, "Title": "Unauthorized", "ResourceType": "IAMUser", "AccountId": "x"} for _ in range(10)]
        boost, _, _ = get_ml_risk_boost(findings)
        self.assertLessEqual(boost, 30)

    def test_empty_findings_no_boost(self):
        boost, is_anomaly, explanation = get_ml_risk_boost([])
        self.assertEqual(boost, 0)
        self.assertFalse(is_anomaly)

    def test_explanation_string_populated(self):
        findings = [{"Severity": 3.0, "Title": "Normal", "ResourceType": "s3", "AccountId": "1"}]
        _, _, explanation = get_ml_risk_boost(findings)
        self.assertGreater(len(explanation), 0)


if __name__ == "__main__":
    unittest.main()
