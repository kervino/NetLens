from pathlib import Path
from scapy.all import rdpcap, IP, TCP, UDP
from argparse import ArgumentParser
from scapy.error import Scapy_Exception
import json
from detections import detect_syn_scans
from triage import enrich_syn_findings
from alerts import build_security_alerts


def analyze_protocols(packets):
    tcp_count = 0
    udp_count = 0
    packet_types = []

    for packet in packets:

        if TCP in packet:
            packet_types.append("TCP")
            tcp_count += 1

        elif UDP in packet:
            packet_types.append("UDP")
            udp_count += 1

        else:
            packet_types.append("Other")

    return packet_types, tcp_count, udp_count



# Accept a PCAP filename from the terminal
parser = ArgumentParser(
    description="NetLens Network Traffic Analyzer"
)

parser.add_argument(
    "pcap",
    type=Path,
    help="Path to the PCAP file to analyze"
)

args = parser.parse_args()

pcap_path = args.pcap.expanduser().resolve()

# Ensure the file exists
if not pcap_path.is_file():
    parser.error(f"File not found: {pcap_path}")


# Read packets from the capture
try:
    packets = rdpcap(str(pcap_path))

except (Scapy_Exception, OSError) as error:
    parser.error(
        f"Unable to read capture '{pcap_path}': {error}"
    )


# Display our first analysis results
print("Welcome to NetLens!")
print("Total packets:", len(packets))
print("First packet:", packets[0].summary())


print("\nIP Address Analysis")
print("-------------------")

for index, packet in enumerate(packets, start=1):

    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst

        print(f"Packet {index}: {source} -> {destination}")




# Analyze network protocols
packet_types, tcp_count, udp_count = analyze_protocols(packets)

other_count = len(packets) - tcp_count - udp_count


print("\nProtocol Analysis")
print("-----------------")

for index, protocol in enumerate(packet_types, start=1):
    print(f"Packet {index}: {protocol}")

print("\nProtocol Summary")
print("----------------")
print(f"TCP packets: {tcp_count}")
print(f"UDP packets: {udp_count}")
print(f"Other packets: {other_count}")



print("\nPort Analysis")
print("-------------")

for index, packet in enumerate(packets, start=1):

    if TCP in packet:
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        protocol = "TCP"

    elif UDP in packet:
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
        protocol = "UDP"

    else:
        continue

    print(
        f"Packet {index} ({protocol}): "
        f"{source_port} -> {destination_port}"
    )


print("\nSource IP Summary")
print("-----------------")

source_counts = {}

for packet in packets:

    if IP in packet:
        source = packet[IP].src

        source_counts[source] = source_counts.get(source, 0) + 1

for ip, count in source_counts.items():
    print(f"{ip}: {count} packets")


print("\nMost Active Source IP")
print("---------------------")

if source_counts:
    most_active_ip = max(
        source_counts,
        key=source_counts.get
    )

    packet_count = source_counts[most_active_ip]

    print(f"IP Address: {most_active_ip}")
    print(f"Packets Sent: {packet_count}")
else:
    print("No IPv4 source addresses found.")


print("\nDestination IP Summary")
print("----------------------")

destination_counts = {}

for packet in packets:

    if IP in packet:
        destination = packet[IP].dst

        destination_counts[destination] = (
            destination_counts.get(destination, 0) + 1
        )

for ip, count in destination_counts.items():
    print(f"{ip}: {count} packets")


print("\nMost Contacted Destination IP")
print("-----------------------------")

if destination_counts:

    highest_count = max(destination_counts.values())

    for ip, count in destination_counts.items():
        if count == highest_count:
            print(f"IP Address: {ip}")
            print(f"Packets Received: {count}")
else:
    print("No IPv4 destination addresses found.")


# Time-window-based TCP SYN scan detection
print("\nPotential Port Scan Detection")
print("-----------------------------")

scan_findings = detect_syn_scans(packets)

for finding in scan_findings:
    print("Potential TCP SYN port scan detected!")
    print(f"Source: {finding['source']}")
    print(f"Destination: {finding['destination']}")
    print(f"Unique destination ports: {finding['unique_ports']}")
    print(f"Ports: {finding['ports']}")

if not scan_findings:
    print("No potential TCP SYN port scans detected.")


# Enrich potential scan findings without suppressing original alerts.
enriched_findings = enrich_syn_findings(packets, scan_findings)
security_alerts = build_security_alerts(pcap_path.name, enriched_findings)

print("\nSecurity Alert Triage")
print("---------------------")
if security_alerts:
    for alert in security_alerts:
        print(f"Alert: {alert['alert_id']} | {alert['title']}")
        print(f"Review priority: {alert['review_priority']}")
        print(
            "Completed handshakes: "
            f"{alert['evidence']['completed_handshakes']} / "
            f"{alert['evidence']['observed_syn_attempts']}"
        )
        print(f"Assessment: {alert['assessment']}")
else:
    print("No security alerts generated.")


# Generate a network traffic report
print("\nGenerating NetLens Report...")

# Create the reports folder if necessary
report_dir = (
    Path(__file__).resolve().parent.parent / "reports"
)

report_dir.mkdir(exist_ok=True)


# Generate a report filename based on the PCAP
report_filename = f"{pcap_path.stem}_summary.txt"

report_path = report_dir / report_filename


# Build the report
report_lines = [
    "NETLENS — NETWORK TRAFFIC REPORT",
    "================================",
    "",
    f"Capture: {pcap_path.name}",
    "",
    "TRAFFIC OVERVIEW",
    "----------------",
    f"Total Packets: {len(packets)}",
    f"TCP Packets: {tcp_count}",
    f"UDP Packets: {udp_count}",
    f"Other Packets: {other_count}",
    "",
    "SOURCE IP SUMMARY",
    "-----------------"
]

for ip, count in source_counts.items():
    report_lines.append(f"{ip}: {count} packets")

report_lines.extend([
    "",
    "DESTINATION IP SUMMARY",
    "----------------------"
])

for ip, count in destination_counts.items():
    report_lines.append(f"{ip}: {count} packets")

report_lines.extend([
    "",
    "Note: Packet counts alone do not establish malicious activity."
])


# Add detection findings to the text report
report_lines.extend([
    "",
    "POTENTIAL PORT SCAN FINDINGS",
    "----------------------------"
])

if scan_findings:
    for finding in scan_findings:
        report_lines.append(
            f"Source: {finding['source']} | "
            f"Destination: {finding['destination']} | "
            f"Unique ports: {finding['unique_ports']} | "
            f"Window: {finding['window_seconds']} seconds | "
            f"Ports: {finding['ports']}"
        )
else:
    report_lines.append(
        "No potential TCP SYN port scans detected."
    )



# Append structured alert evidence to the text report.
report_lines.extend(["", "SECURITY ALERT TRIAGE", "---------------------"])
if security_alerts:
    for alert in security_alerts:
        report_lines.extend([
            "",
            f"Alert: {alert['alert_id']} | {alert['title']}",
            f"Rule: {alert['rule_id']}",
            f"Review priority: {alert['review_priority']}",
            f"Window start (UTC): {alert['window_start_utc']}",
            f"Source: {alert['source']} | Destination: {alert['destination']}",
            (
                f"Completed handshakes: {alert['evidence']['completed_handshakes']} / "
                f"{alert['evidence']['observed_syn_attempts']}"
            ),
            f"Assessment: {alert['assessment']}",
            f"Recommended action: {alert['recommended_action']}",
            f"Limitation: {alert['limitation']}",
        ])
else:
    report_lines.append("No security alerts generated.")


# Save the report
report_path.write_text(
    "\n".join(report_lines) + "\n",
    encoding="utf-8"
)

print(f"Report saved to: {report_path}")



# Generate JSON report
print("\nGenerating JSON Report...")

json_report = {
    "capture": pcap_path.name,
    "total_packets": len(packets),
    "protocol_counts": {
        "TCP": tcp_count,
        "UDP": udp_count,
        "Other": len(packets) - tcp_count - udp_count
    },
    "source_ip_counts": source_counts,
    "destination_ip_counts": destination_counts,
    "scan_findings": scan_findings,
    "alert_schema_version": 1,
    "alerts": security_alerts
}

json_filename = f"{pcap_path.stem}_summary.json"
json_path = report_dir / json_filename

json_path.write_text(
    json.dumps(json_report, indent=2) + "\n",
    encoding="utf-8"
)

print(f"JSON report saved to: {json_path}")
