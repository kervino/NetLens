"""Compare existing SYN alerts with additional connection evidence.

Run from the project root: python -m lab.run_triage_validation
Uses synthetic offline PCAPs only; never sends packets.
"""

import json
from scapy.all import Ether, IP, TCP, rdpcap, wrpcap

from lab.run_validation import (
    build_scenarios, DATA_DIR, REPORT_DIR, SRC_IP, DST_IP
)
from src.detections import detect_syn_scans
from src.triage import enrich_syn_findings


def make_completed_connections(ports):
    packets = []

    for index, port in enumerate(ports):
        sport = 50000 + index
        cseq = 1000 + 100 * index
        sseq = 2000 + 100 * index
        t = 120.0 + index

        syn = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=SRC_IP, dst=DST_IP)
            / TCP(sport=sport, dport=port, flags="S", seq=cseq)
        )
        syn_ack = (
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / IP(src=DST_IP, dst=SRC_IP)
            / TCP(sport=port, dport=sport, flags="SA", seq=sseq, ack=cseq + 1)
        )
        ack = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=SRC_IP, dst=DST_IP)
            / TCP(sport=sport, dport=port, flags="A", seq=cseq + 1, ack=sseq + 1)
        )
        for packet, timestamp in [(syn, t), (syn_ack, t + 0.1), (ack, t + 0.2)]:
            packet.time = timestamp
            packets.append(packet)

    return packets


def main():
    DATA_DIR.mkdir(exist_ok=True)
    REPORT_DIR.mkdir(exist_ok=True)
    scenarios = build_scenarios()
    scenarios.append((
        "completed_service_check", False,
        "Synthetic benign service check with observed complete TCP handshakes.",
        make_completed_connections([22, 80, 443, 8080, 8443]),
    ))
    results = []

    print("NETLENS | CONTEXT-AWARE SYN ALERT TRIAGE")
    print("All original alerts are retained. Synthetic offline traffic only.\n")
    print(f"{'Scenario':<25} {'Alerts':<8} {'Completed':<11} {'Review'}")
    print("-" * 65)

    for name, expected, description, packets in scenarios:
        path = DATA_DIR / f"netlens_triage_{name}.pcap"
        wrpcap(str(path), packets)
        captured = rdpcap(str(path))
        baseline = detect_syn_scans(captured)
        enriched = enrich_syn_findings(captured, baseline)
        assert len(baseline) == len(enriched)
        completed = sum(f["triage"]["completed_handshakes"] for f in enriched)
        priority = (
            "review"
            if any(f["triage"]["review_priority"] == "review" for f in enriched)
            else "context_review" if enriched else "no alert"
        )
        print(f"{name:<25} {len(baseline):<8} {completed:<11} {priority}")
        results.append({
            "scenario": name,
            "expected_suspicious": expected,
            "description": description,
            "baseline_alert_count": len(baseline),
            "triage_findings": enriched,
        })

    report = REPORT_DIR / "netlens_triage_validation.json"
    report.write_text(json.dumps({
        "dataset": "seven synthetic scenarios",
        "limitations": "Observed completion informs review priority only; does not prove intent or change baseline detection metrics.",
        "scenarios": results
    }, indent=2) + "\n", encoding="utf-8")
    print(f"\nReport saved to: {report}")


if __name__ == "__main__":
    main()
