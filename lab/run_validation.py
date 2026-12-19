"""NetLens: offline synthetic validation of the TCP SYN scan detector.

All packets are synthetic, using documentation-only IP addresses.
This script writes and reads PCAP files. It never sends network traffic.
Run from the project root: python -m lab.run_validation
"""

import json
from pathlib import Path

from scapy.all import Ether, IP, TCP, rdpcap, wrpcap

from src.detections import detect_syn_scans


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
REPORT_DIR = PROJECT_ROOT / "reports"

SRC_IP = "192.0.2.10"
DST_IP = "198.51.100.50"


def make_packets(ports, flags="S"):
    """Create an offline packet sequence with deterministic timestamps."""
    packets = []

    for index, port in enumerate(ports):
        packet = (
            Ether(
                src="02:00:00:00:00:01",
                dst="02:00:00:00:00:02"
            )
            / IP(src=SRC_IP, dst=DST_IP)
            / TCP(sport=49152 + index, dport=port, flags=flags)
        )
        packet.time = 120.0 + index
        packets.append(packet)

    return packets


def build_scenarios():
    """Labels reflect the intended simulated behaviour, not detector output."""
    return [
        ("normal_web", False,
         "Benign attempts to access two web services.",
         make_packets([80, 443, 443])),
        ("repeated_service", False,
         "Repeated benign attempts to the same HTTPS service.",
         make_packets([443] * 8)),
        ("syn_ack_replies", False,
         "Benign SYN-ACK samples should not count as initial SYN attempts.",
         make_packets([21, 22, 23, 80, 443], flags="SA")),
        ("simulated_scan", True,
         "Synthetic sequence representing a scan of seven ports.",
         make_packets([21, 22, 23, 25, 80, 443, 8080])),
        ("threshold_scan", True,
         "Synthetic sequence representing a scan of five ports.",
         make_packets([21, 22, 23, 80, 443])),
        ("benign_service_check", False,
         "Benign multi-service health-check simulation; deliberately tests overlap with scan behaviour.",
         make_packets([22, 80, 443, 8080, 8443])),
    ]


def classify(expected, detected):
    if expected and detected:
        return "TP"
    if not expected and detected:
        return "FP"
    if expected and not detected:
        return "FN"
    return "TN"


def safe_ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def main():
    DATA_DIR.mkdir(exist_ok=True)
    REPORT_DIR.mkdir(exist_ok=True)

    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    results = []

    print("NETLENS | OFFLINE DETECTION VALIDATION")
    print("Synthetic traffic only. No network packets are transmitted.\n")
    print(f"{'Scenario':<24} {'Expected':<10} {'Detected':<10} {'Outcome'}")
    print("-" * 57)

    for name, expected, description, packets in build_scenarios():
        capture_path = DATA_DIR / f"netlens_lab_{name}.pcap"
        wrpcap(str(capture_path), packets)

        # Re-read the actual generated PCAP, like the normal NetLens workflow.
        findings = detect_syn_scans(rdpcap(str(capture_path)))
        detected = bool(findings)
        outcome = classify(expected, detected)
        counts[outcome] += 1

        results.append({
            "scenario": name,
            "description": description,
            "capture": capture_path.relative_to(PROJECT_ROOT).as_posix(),
            "expected_suspicious": expected,
            "detected": detected,
            "outcome": outcome,
            "findings": findings,
        })

        print(f"{name:<24} {str(expected):<10} {str(detected):<10} {outcome}")

    tp, tn, fp, fn = (counts[key] for key in ("TP", "TN", "FP", "FN"))
    metrics = {
        "accuracy": safe_ratio(tp + tn, len(results)),
        "precision": safe_ratio(tp, tp + fp),
        "recall": safe_ratio(tp, tp + fn),
        "false_positive_rate": safe_ratio(fp, fp + tn),
    }

    print("\nConfusion matrix:", counts)
    for name, value in metrics.items():
        print(f"{name}: {value:.1%}" if value is not None else f"{name}: N/A")

    report = {
        "detector": "TCP SYN scan",
        "dataset": "six labelled synthetic scenarios",
        "limitation": "Toy dataset only. Results do not establish real-world detection performance.",
        "counts": counts,
        "metrics": metrics,
        "scenarios": results,
    }

    report_path = REPORT_DIR / "netlens_lab_validation.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nReport saved to: {report_path}")


if __name__ == "__main__":
    main()
