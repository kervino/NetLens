import json
import subprocess
import sys
import unittest
from pathlib import Path

from lab.run_validation import make_packets
from lab.run_triage_validation import make_completed_connections
from src.alerts import build_security_alerts
from src.detections import detect_syn_scans
from src.triage import enrich_syn_findings

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestAlerts(unittest.TestCase):

    def test_alert_schema_and_evidence(self):
        packets = make_packets([21, 22, 23, 80, 443])
        findings = enrich_syn_findings(packets, detect_syn_scans(packets))
        alerts = build_security_alerts("sample.pcap", findings)

        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["rule_id"], "NL-SYN-001")
        self.assertEqual(alert["review_priority"], "review")
        self.assertEqual(alert["evidence"]["unique_destination_ports"], 5)
        self.assertEqual(alert["evidence"]["completed_handshakes"], 0)
        self.assertTrue(alert["recommended_action"])
        self.assertTrue(alert["window_start_utc"].endswith("+00:00"))

    def test_alert_id_is_repeatable(self):
        packets = make_packets([21, 22, 23, 80, 443])
        findings = enrich_syn_findings(packets, detect_syn_scans(packets))
        first = build_security_alerts("sample.pcap", findings)
        second = build_security_alerts("sample.pcap", findings)
        self.assertEqual(first[0]["alert_id"], second[0]["alert_id"])

    def test_context_alert_is_preserved(self):
        packets = make_completed_connections([22, 80, 443, 8080, 8443])
        findings = enrich_syn_findings(packets, detect_syn_scans(packets))
        alerts = build_security_alerts("service-check.pcap", findings)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["review_priority"], "context_review")
        self.assertEqual(alerts[0]["evidence"]["completed_handshakes"], 5)

    def test_cli_report_keeps_findings_and_adds_alerts(self):
        capture = (
            PROJECT_ROOT / "tests" / "fixtures"
            / "netlens-concept24-portscan.pcap"
        )
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "src" / "analyze.py"), str(capture)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Security Alert Triage", result.stdout)
        path = PROJECT_ROOT / "reports" / "netlens-concept24-portscan_summary.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(len(report["scan_findings"]), 1)
        self.assertEqual(len(report["alerts"]), 1)
        self.assertEqual(report["alert_schema_version"], 1)
        self.assertEqual(report["alerts"][0]["source"], report["scan_findings"][0]["source"])


if __name__ == "__main__":
    unittest.main()
