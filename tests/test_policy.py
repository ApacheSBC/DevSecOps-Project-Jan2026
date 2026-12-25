import unittest

from scripts.redact_trivy import redact
from scripts.verify_rejection import verify


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.report = {"results": [{"test_id": "B301", "issue_severity": "MEDIUM", "issue_confidence": "HIGH"}]}

    def test_confirm_rejection(self):
        self.assertEqual(verify("bandit", 1, self.report), 1)

    def test_no_false_success(self):
        with self.assertRaises(ValueError):
            verify("bandit", 0, self.report)

    def test_no_tool_error_as_rejection(self):
        with self.assertRaises(ValueError):
            verify("bandit", 2, self.report)

    def test_no_empty_report_as_rejection(self):
        with self.assertRaises(ValueError):
            verify("bandit", 1, {"results": []})

    def test_redact_secret_content(self):
        report = {"Results": [{"Secrets": [{"RuleID": "fixture", "Match": "synthetic-only", "Code": {"Lines": []}}]}]}
        self.assertEqual(redact(report)["Results"][0]["Secrets"], [{"RuleID": "fixture"}])


if __name__ == "__main__":
    unittest.main()
