import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class GateFixtureTest(unittest.TestCase):
    def test_valid_fixture_passes_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "tests").mkdir()
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / ".well-known").mkdir()
            (repo / "package.json").write_text('{"dependencies":{"@x402/core":"^1.0.0"}}\n')
            (repo / "server.py").write_text(
                "payment_requirements = {'price_usdc': '0.01', 'network': 'base', 'payTo': '0xabc', 'asset': 'USDC'}\n"
                "return {'status': 402, 'header': 'PAYMENT-REQUIRED'}\n"
            )
            (repo / "tests" / "test_payment.py").write_text(
                "def test_unpaid_challenge():\n"
                "    response = {'status_code': 402, 'x402Version': 2, 'accepts': []}\n"
                "    assert response['status_code'] == 402\n"
                "    assert 'accepts' in response\n"
            )
            (repo / "README.md").write_text(
                "# Paid API\n\nHTTP 402 x402 endpoint, price 0.01 USDC on Base.\n"
            )
            (repo / "openapi.json").write_text('{"openapi":"3.1.0"}\n')
            (repo / ".well-known" / "x402.json").write_text('{"x402Version":2}\n')
            (repo / ".github" / "workflows" / "x402.yml").write_text(
                "name: x402\non: [push]\njobs: {}\n"
            )
            report = repo / ".ontario" / "report.json"
            sarif = repo / ".ontario" / "report.sarif"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scan.py"),
                    "--path",
                    str(repo),
                    "--threshold",
                    "70",
                    "--report",
                    str(report),
                    "--sarif",
                    str(sarif),
                    "--no-annotations",
                    "--quiet",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads(report.read_text())
            self.assertEqual(payload["grade"], "launch_evidence_ready")
            self.assertEqual(payload["sensitive_filenames"]["count"], 0)

    def test_sensitive_filename_is_reported_without_reading_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "service-account.json").write_text("DO_NOT_READ_THIS_VALUE\n")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scan.py"),
                    "--path",
                    str(repo),
                    "--threshold",
                    "0",
                    "--report",
                    str(repo / "report.json"),
                    "--sarif",
                    str(repo / "report.sarif"),
                    "--no-annotations",
                    "--quiet",
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotIn("DO_NOT_READ_THIS_VALUE", result.stdout + result.stderr)
            payload = json.loads((repo / "report.json").read_text())
            self.assertEqual(payload["sensitive_filenames"]["paths"], ["service-account.json"])
            self.assertFalse(payload["sensitive_filenames"]["contents_fetched"])


if __name__ == "__main__":
    unittest.main()
