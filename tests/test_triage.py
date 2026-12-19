import unittest

from scapy.all import TCP
from lab.run_validation import make_packets
from lab.run_triage_validation import make_completed_connections
from src.detections import detect_syn_scans
from src.triage import enrich_syn_findings


class TestTriage(unittest.TestCase):

    def setUp(self):
        self.ports = [22, 80, 443, 8080, 8443]

    def test_complete_handshakes(self):
        packets = make_completed_connections(self.ports)
        findings = detect_syn_scans(packets)
        enriched = enrich_syn_findings(packets, findings)
        self.assertEqual(len(enriched), 1)
        self.assertEqual(enriched[0]["triage"]["completed_handshakes"], 5)
        self.assertEqual(enriched[0]["triage"]["review_priority"], "context_review")

    def test_missing_handshake_evidence(self):
        packets = make_packets(self.ports)
        enriched = enrich_syn_findings(packets, detect_syn_scans(packets))
        self.assertEqual(enriched[0]["triage"]["completed_handshakes"], 0)
        self.assertEqual(enriched[0]["triage"]["review_priority"], "review")

    def test_incomplete_handshake(self):
        packets = make_completed_connections(self.ports)
        packets.pop()  # omit the last ACK
        enriched = enrich_syn_findings(packets, detect_syn_scans(packets))
        self.assertEqual(enriched[0]["triage"]["completed_handshakes"], 4)
        self.assertEqual(enriched[0]["triage"]["review_priority"], "review")

    def test_invalid_ack(self):
        packets = make_completed_connections(self.ports)
        packets[-1][TCP].ack += 100
        enriched = enrich_syn_findings(packets, detect_syn_scans(packets))
        self.assertEqual(enriched[0]["triage"]["completed_handshakes"], 4)
        self.assertEqual(enriched[0]["triage"]["review_priority"], "review")

    def test_original_findings_preserved(self):
        packets = make_completed_connections(self.ports)
        original = detect_syn_scans(packets)
        enriched = enrich_syn_findings(packets, original)
        self.assertEqual(len(original), len(enriched))
        self.assertNotIn("triage", original[0])
        self.assertEqual(
            {k: v for k, v in enriched[0].items() if k != "triage"},
            original[0]
        )


if __name__ == "__main__":
    unittest.main()
