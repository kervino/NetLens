from collections import defaultdict
from scapy.all import IP, TCP


def detect_syn_scans(packets, threshold=5, window_seconds=60):
    """Return potential TCP SYN scan findings for fixed time windows."""
    scan_attempts = defaultdict(set)

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        flags = int(packet[TCP].flags)

        is_syn = bool(flags & 0x02)
        is_ack = bool(flags & 0x10)

        if is_syn and not is_ack:
            source = packet[IP].src
            destination = packet[IP].dst
            port = int(packet[TCP].dport)

            window_id = int(
                float(packet.time) // window_seconds
            )

            key = (source, destination, window_id)

            scan_attempts[key].add(port)

    scan_findings = []

    for (source, destination, window_id), ports in sorted(
        scan_attempts.items()
    ):
        if len(ports) >= threshold:
            finding = {
                "source": source,
                "destination": destination,
                "unique_ports": len(ports),
                "ports": sorted(ports),
                "window_seconds": window_seconds,
                "window_start_unix": window_id * window_seconds
            }

            scan_findings.append(finding)

    return scan_findings
