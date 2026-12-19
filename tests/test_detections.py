import unittest

from scapy.all import IP, TCP

from src.detections import detect_syn_scans


def make_packet(port, flags="S", destination="198.51.100.50"):
    """Construct an in-memory test packet; no traffic is transmitted."""
    packet = IP(
        src="192.0.2.10",
        dst=destination
    ) / TCP(
        dport=port,
        flags=flags
    )

    packet.time = 120.0

    return packet


class TestDetections(unittest.TestCase):

    def test_scan_at_threshold(self):
        packets = [
            make_packet(port)
            for port in [21, 22, 23, 80, 443]
        ]

        findings = detect_syn_scans(packets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["unique_ports"], 5)

    def test_below_threshold(self):
        packets = [
            make_packet(port)
            for port in [21, 22, 23, 80]
        ]

        findings = detect_syn_scans(packets)

        self.assertEqual(findings, [])

    def test_repeated_destination_port(self):
        packets = [
            make_packet(443)
            for _ in range(10)
        ]

        findings = detect_syn_scans(packets)

        self.assertEqual(findings, [])

    def test_syn_ack_packets_ignored(self):
        packets = [
            make_packet(port, flags="SA")
            for port in [21, 22, 23, 80, 443]
        ]

        findings = detect_syn_scans(packets)

        self.assertEqual(findings, [])

    def test_separate_destinations(self):
        packets = [
            make_packet(port, destination=destination)
            for destination in [
                "198.51.100.50",
                "198.51.100.51"
            ]
            for port in [21, 22, 80]
        ]

        findings = detect_syn_scans(packets)

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
